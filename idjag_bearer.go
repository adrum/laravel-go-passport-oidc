package passportoidc

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.laravel.com/cache"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/model"
	"go.laravel.com/str"
	"go.laravel.com/web"

	passport "github.com/reusserdesign/laravel-go-passport"
)

const (
	// GrantTypeJWTBearer is the JWT bearer grant (RFC 7523) an ID-JAG is
	// presented in, which a client must hold to present one.
	GrantTypeJWTBearer = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	// GrantProfileIDJAG is the grant profile an authorization server that
	// accepts ID-JAGs advertises in authorization_grant_profiles_supported.
	GrantProfileIDJAG = "urn:ietf:params:oauth:grant-profile:id-jag"
)

// idjagRequiredClaims are those every ID-JAG must have.
var idjagRequiredClaims = []string{"iss", "sub", "aud", "client_id", "jti", "exp", "iat"}

// idjagAlgorithms are the algorithms an ID-JAG may be signed with, the same
// as openid-connect's.
var idjagAlgorithms = []string{"RS256", "RS384", "RS512", "ES256", "ES384"}

// maxResponse bounds an issuer's metadata or keys the provider reads.
const maxResponse = 1 << 20

// keysRefetchCooldown is how soon an issuer's keys may be fetched again for
// an ID-JAG signed by a key they lack, so made-up key IDs can't become a
// stream of requests to the issuer.
const keysRefetchCooldown = time.Minute

// TrustedIssuer is an IdP whose ID-JAGs the provider accepts.
type TrustedIssuer struct {
	// Name is what the issuer's variables are named after. It's only used
	// to read and report the settings.
	Name string
	// Issuer is the IdP's issuer identifier, which an ID-JAG's iss must
	// equal exactly. {NAME}_ISSUER sets it.
	Issuer string
	// JWKSURI is where the IdP publishes its keys. When empty, it's read
	// from the IdP's metadata: RFC 8414 authorization server metadata first,
	// then OpenID Connect discovery. {NAME}_JWKS_URI sets it.
	JWKSURI string
	// AllowedClientIDs are the clients that may present the IdP's ID-JAGs.
	// When empty, any client may. {NAME}_ALLOWED_CLIENT_IDS sets them,
	// separated by commas or spaces.
	AllowedClientIDs []string
	// SubjectClaim is the claim that identifies the user, sub unless set,
	// such as public_id for an IdP whose sub may change.
	// {NAME}_SUBJECT_CLAIM sets it.
	SubjectClaim string
	// AllowEmailFallback lets the [SubjectResolver] find the user by the
	// ID-JAG's email when the subject claim matches no one. The email must be
	// verified (email_verified is true) unless TrustUnverifiedEmail is set.
	// {NAME}_ALLOW_EMAIL_FALLBACK sets it.
	AllowEmailFallback bool
	// TrustUnverifiedEmail allows the email fallback for an IdP that doesn't
	// send email_verified. Only set it for an IdP that verifies every email
	// it vouches for. {NAME}_TRUST_UNVERIFIED_EMAIL sets it.
	TrustUnverifiedEmail bool
}

// AllowsClient reports whether clientID may present the issuer's ID-JAGs.
func (t TrustedIssuer) AllowsClient(clientID string) bool {
	return len(t.AllowedClientIDs) == 0 || slices.Contains(t.AllowedClientIDs, clientID)
}

// SubjectResolver returns the ID of the Passport user an ID-JAG is for, as
// their AuthIdentifier gives it, or "" when there's none, which refuses the request with access_denied. It may
// create the user. Match the subject first, and fall back to the email only
// when [IDJAGSubject.EmailFallbackAllowed] is set.
//
// Two requests replaying one ID-JAG at once can both reach the resolver,
// though only one gets a token, so it must be safe to call twice for the
// same user: find the user first, and only then create them.
type SubjectResolver func(ctx context.Context, subject IDJAGSubject) (string, error)

// IDJAGSubject is who an ID-JAG is for, as the [SubjectResolver] sees it.
type IDJAGSubject struct {
	// Issuer is the trusted issuer that vouched for the user.
	Issuer TrustedIssuer
	// Subject is the value of the issuer's SubjectClaim, or "" when the
	// ID-JAG lacks it.
	Subject string
	// Email is the ID-JAG's email claim, or "".
	Email string
	// EmailFallbackAllowed is set when the issuer allows the email fallback
	// and the ID-JAG has an email that's verified, or that the issuer is
	// trusted to have verified.
	EmailFallbackAllowed bool
	// ClientID is the client the ID-JAG was issued to.
	ClientID string
	// Claims are all of the ID-JAG's claims.
	Claims map[string]any
}

// IDJAG is a verified ID-JAG.
type IDJAG struct {
	// Issuer is the trusted issuer that signed it.
	Issuer TrustedIssuer
	// Subject is its sub claim.
	Subject  string
	ClientID string
	JTI      string
	// ExpiresAt is its exp.
	ExpiresAt time.Time
	// Resources are its resource claim's values.
	Resources []string
	// Scopes are its scope claim's values.
	Scopes []string
	// Claims are all of its claims.
	Claims map[string]any
}

// IDJAGError is why an ID-JAG was refused. Reason is the code that
// openid-connect, openid-connect-go and openid-connect-rust log for the same
// refusal: malformed, typ, alg, iss, cnf, kid, jwks, jwk, signature, claims,
// aud, exp, iat, nbf, lifetime, client_id, resource or scope. A replayed
// ID-JAG is logged as replay. Report the reason to the log only: telling a
// client which check failed tells it which to work on.
type IDJAGError struct {
	Reason  string
	Message string
	Err     error
}

func (e *IDJAGError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("passportoidc: ID-JAG refused (%s): %s: %v", e.Reason, e.Message, e.Err)
	}

	return fmt.Sprintf("passportoidc: ID-JAG refused (%s): %s", e.Reason, e.Message)
}

func (e *IDJAGError) Unwrap() error { return e.Err }

func refuseIDJAG(reason, message string) *IDJAGError {
	return &IDJAGError{Reason: reason, Message: message}
}

// idjagVerifier checks ID-JAGs against the trusted issuers.
type idjagVerifier struct {
	cfg  JWTBearerIDJAGConfig
	keys map[string]*issuerKeys
}

func newIDJAGVerifier(cfg JWTBearerIDJAGConfig) *idjagVerifier {
	v := &idjagVerifier{cfg: cfg, keys: map[string]*issuerKeys{}}
	client := idjagHTTPClient(&v.cfg)
	for _, trusted := range v.cfg.TrustedIssuers {
		v.keys[trusted.Issuer] = &issuerKeys{issuer: trusted, cfg: &v.cfg, client: client}
	}

	return v
}

// VerifyIDJAG checks an ID-JAG that clientID, which has authenticated,
// presented. It returns an [*IDJAGError] when the ID-JAG is refused, and an
// error when ID-JAGs aren't accepted. It doesn't spend the ID-JAG's jti,
// which the JWT bearer grant does last, once it issues a token.
func VerifyIDJAG(ctx context.Context, assertion, clientID string) (*IDJAG, error) {
	v := From(ctx).idjag
	if v == nil {
		return nil, errors.New("passportoidc: ID-JAGs aren't accepted: set OIDC_JWT_BEARER_ID_JAG_ENABLED")
	}

	return v.verify(ctx, assertion, clientID, date.Now(ctx))
}

// audience is the aud an ID-JAG must name: the configured one, or else the
// provider's issuer.
func (v *idjagVerifier) audience(ctx context.Context) string {
	return cmp.Or(v.cfg.Audience, passport.From(ctx).Issuer())
}

func (v *idjagVerifier) verify(ctx context.Context, assertion, clientID string, now time.Time) (*IDJAG, error) {
	token, err := decodeJWS(assertion)
	if err != nil {
		return nil, &IDJAGError{Reason: "malformed", Message: "the assertion isn't a signed JWT", Err: err}
	}
	if token.header.Typ != IDJAGType {
		return nil, refuseIDJAG("typ", "the assertion's typ isn't "+IDJAGType)
	}
	alg := token.header.Alg
	if !slices.Contains(v.cfg.Algorithms, alg) || !slices.Contains(idjagAlgorithms, alg) {
		return nil, refuseIDJAG("alg", fmt.Sprintf("the assertion is signed with %q, which isn't allowed", alg))
	}
	claims := token.claims
	keys := v.keys[text(claims, "iss")]
	if keys == nil {
		return nil, refuseIDJAG("iss", fmt.Sprintf("the issuer %q isn't trusted", text(claims, "iss")))
	}
	// A cnf claim binds the ID-JAG to a key the client must prove it holds.
	// Without checking that proof, accepting it would make it a plain
	// bearer token again, so it's refused.
	if _, ok := claims["cnf"]; ok {
		return nil, refuseIDJAG("cnf", "sender-constrained ID-JAGs aren't supported")
	}

	key, err := keys.find(ctx, token.header.Kid, now)
	switch {
	case err != nil:
		return nil, &IDJAGError{Reason: "jwks", Message: "the issuer's keys couldn't be fetched", Err: err}
	case key == nil:
		return nil, refuseIDJAG("kid", fmt.Sprintf("the issuer has no key %q", token.header.Kid))
	case key.err != nil:
		return nil, &IDJAGError{Reason: "jwk", Message: "the issuer's key can't be used", Err: key.err}
	case !key.key.fits(alg):
		return nil, refuseIDJAG("jwk", "the issuer's key can't verify "+alg)
	}
	if err := token.verify(key.key); err != nil {
		return nil, &IDJAGError{Reason: "signature", Message: "the assertion's signature doesn't verify", Err: err}
	}

	for _, claim := range idjagRequiredClaims {
		if _, ok := claims[claim]; !ok {
			return nil, refuseIDJAG("claims", "the assertion has no "+claim+" claim")
		}
	}
	// A string, or an array of exactly one, naming this server. More than
	// one would make the ID-JAG usable at another server too.
	aud, ok := claims["aud"].(string)
	if list, isList := claims["aud"].([]any); isList && len(list) == 1 {
		aud, ok = list[0].(string)
	}
	if !ok || aud != v.audience(ctx) {
		return nil, refuseIDJAG("aud", "the assertion's audience isn't this authorization server")
	}
	if err := v.checkTimes(claims, now); err != nil {
		return nil, err
	}
	asserted, ok := claims["client_id"].(string)
	if !ok || subtle.ConstantTimeCompare([]byte(asserted), []byte(clientID)) != 1 {
		return nil, refuseIDJAG("client_id", "the assertion was issued to another client")
	}
	subject, jti := text(claims, "sub"), text(claims, "jti")
	if subject == "" || jti == "" {
		return nil, refuseIDJAG("claims", "the assertion's sub or jti is empty")
	}
	resources, err := resourceClaim(claims["resource"])
	if err != nil {
		return nil, err
	}
	scopes, err := scopeClaim(claims["scope"])
	if err != nil {
		return nil, err
	}
	expires, _ := numericDate(claims, "exp")

	return &IDJAG{
		Issuer:    keys.issuer,
		Subject:   subject,
		ClientID:  clientID,
		JTI:       jti,
		ExpiresAt: expires,
		Resources: resources,
		Scopes:    scopes,
		Claims:    claims,
	}, nil
}

func (v *idjagVerifier) checkTimes(claims map[string]any, now time.Time) error {
	issuedAt, okIAT := numericDate(claims, "iat")
	expires, okEXP := numericDate(claims, "exp")
	if !okIAT || !okEXP {
		return refuseIDJAG("claims", "the assertion's iat or exp isn't a time")
	}
	leeway := v.cfg.Leeway
	if !expires.After(now.Add(-leeway)) {
		return refuseIDJAG("exp", "the assertion has expired")
	}
	if issuedAt.After(now.Add(leeway)) {
		return refuseIDJAG("iat", "the assertion was issued in the future")
	}
	if _, present := claims["nbf"]; present {
		notBefore, ok := numericDate(claims, "nbf")
		if !ok || notBefore.After(now.Add(leeway)) {
			return refuseIDJAG("nbf", "the assertion isn't valid yet")
		}
	}
	if expires.Sub(issuedAt) > v.cfg.MaxLifetime {
		return refuseIDJAG("lifetime", "the assertion is valid for longer than allowed")
	}

	return nil
}

// resourceClaim reads a resource claim, one value or a list of them.
func resourceClaim(claim any) ([]string, error) {
	var values []any
	switch claim := claim.(type) {
	case nil:
		return nil, nil
	case []any:
		values = claim
	default:
		values = []any{claim}
	}
	resources := make([]string, 0, len(values))
	for _, value := range values {
		resource, ok := value.(string)
		if !ok || resource == "" {
			return nil, refuseIDJAG("resource", "the assertion's resource claim is malformed")
		}
		resources = append(resources, resource)
	}

	return resources, nil
}

// scopeClaim reads a scope claim, a string of scopes separated by spaces.
func scopeClaim(claim any) ([]string, error) {
	if claim == nil {
		return nil, nil
	}
	scope, ok := claim.(string)
	if !ok {
		return nil, refuseIDJAG("scope", "the assertion's scope claim isn't a string")
	}

	return scopesOf(scope), nil
}

// bearerRequest is a JWT bearer token request presenting an ID-JAG, from a
// client that has authenticated.
type bearerRequest struct {
	assertion string
	// scope and resource are the request's parameters.
	scope    string
	resource string
	clientID string
	// confidential is set when the client authenticated with a secret.
	confidential bool
	// allowedScopes are those the server grants. Nil allows any.
	allowedScopes []string
	// mayConnect reports whether the user the resolver found may connect
	// the client. Nil lets every user.
	mayConnect func(ctx context.Context, userID string) (bool, error)
}

// bearerGrant is what the access token for an accepted ID-JAG is for.
type bearerGrant struct {
	idjag  *IDJAG
	userID string
	// resource is the one resource the token is for.
	resource string
	// scopes may be empty, for the server's defaults.
	scopes       []string
	refreshToken bool
}

// invalidAssertion is the only thing a client learns about a refused ID-JAG.
var invalidAssertion = badRequest("invalid_grant", "The assertion is invalid.")

// grant decides a JWT bearer token request presenting an ID-JAG: it
// verifies the ID-JAG, checks that the client may use it, settles the
// token's resource and scopes, finds the user, and spends the ID-JAG's jti.
// A refusal is an *oauthError: invalid_request, unauthorized_client,
// invalid_grant for anything wrong with the ID-JAG (whose reason is only
// logged), access_denied for a valid ID-JAG whose client or user isn't
// served here, invalid_target or invalid_scope.
func (v *idjagVerifier) grant(ctx context.Context, req bearerRequest, now time.Time) (*bearerGrant, *oauthError, error) {
	if req.assertion == "" {
		return nil, badRequest("invalid_request", "The request has no assertion."), nil
	}
	if v.cfg.RequireConfidentialClient && !req.confidential {
		return nil, badRequest("unauthorized_client", "Only confidential clients may present an ID-JAG."), nil
	}

	idjag, err := v.verify(ctx, req.assertion, req.clientID, now)
	var refused *IDJAGError
	if errors.As(err, &refused) {
		slog.InfoContext(ctx, "passportoidc: refused an ID-JAG", "reason", refused.Reason, "client_id", req.clientID, "error", refused.Error())

		return nil, invalidAssertion, nil
	}
	if err != nil {
		return nil, nil, err
	}

	// A valid ID-JAG for a client or user this server won't serve is
	// access_denied, which a new ID-JAG won't cure.
	if !idjag.Issuer.AllowsClient(req.clientID) {
		return nil, badRequest("access_denied", "This client may not use ID-JAGs from this issuer."), nil
	}
	resource, failure := v.resource(idjag, req.resource)
	if failure != nil {
		return nil, failure, nil
	}
	scopes := idjag.Scopes
	if requested := scopesOf(req.scope); len(requested) > 0 {
		for _, scope := range requested {
			if !slices.Contains(idjag.Scopes, scope) {
				return nil, badRequest("invalid_scope", "The scope "+scope+" wasn't granted by the ID-JAG."), nil
			}
		}
		scopes = requested
	}
	if req.allowedScopes != nil {
		for _, scope := range scopes {
			if !slices.Contains(req.allowedScopes, scope) {
				return nil, badRequest("invalid_scope", "The scope "+scope+" isn't one this server grants."), nil
			}
		}
	}

	userID, err := v.cfg.SubjectResolver(ctx, subjectOf(idjag))
	if err != nil {
		return nil, nil, err
	}
	if userID != "" && req.mayConnect != nil {
		allowed, err := req.mayConnect(ctx, userID)
		if err != nil {
			return nil, nil, err
		}
		if !allowed {
			userID = ""
		}
	}
	if userID == "" {
		return nil, badRequest("access_denied", "The user isn't known to this server."), nil
	}

	// Last, so every refusal above leaves the ID-JAG usable for a corrected
	// request. The jti is kept until the ID-JAG expires past the leeway.
	key := "oidc:id-jag:jti:" + digest(idjag.Issuer.Issuer) + ":" + digest(idjag.JTI)
	first, err := cache.Add(ctx, key, true, max(idjag.ExpiresAt.Add(v.cfg.Leeway).Sub(now), time.Second))
	if err != nil {
		return nil, nil, fmt.Errorf("passportoidc: the ID-JAG couldn't be checked for replays: %w", err)
	}
	if !first {
		slog.WarnContext(ctx, "passportoidc: refused a replayed ID-JAG", "reason", "replay", "iss", idjag.Issuer.Issuer, "client_id", req.clientID)

		return nil, invalidAssertion, nil
	}

	return &bearerGrant{idjag: idjag, userID: userID, resource: resource, scopes: scopes, refreshToken: v.cfg.IssueRefreshToken}, nil, nil
}

// resource returns the one resource the token will be for: the ID-JAG's,
// else the request's, else the default.
func (v *idjagVerifier) resource(idjag *IDJAG, requested string) (string, *oauthError) {
	if len(idjag.Resources) > 1 {
		return "", badRequest("invalid_target", "Only one resource may be requested.")
	}
	resource := requested
	if len(idjag.Resources) == 1 {
		if requested != "" && requested != idjag.Resources[0] {
			return "", badRequest("invalid_target", "The resource doesn't match the assertion.")
		}
		resource = idjag.Resources[0]
	}
	resource = cmp.Or(resource, v.cfg.DefaultResource)
	if resource == "" || !slices.Contains(v.cfg.Resources, resource) {
		return "", badRequest("invalid_target", "The resource isn't one this server serves.")
	}

	return resource, nil
}

// subjectOf is who idjag is for, as the SubjectResolver sees it.
func subjectOf(idjag *IDJAG) IDJAGSubject {
	var subject string
	switch value := idjag.Claims[cmp.Or(idjag.Issuer.SubjectClaim, "sub")].(type) {
	case string:
		subject = value
	case float64:
		if value == float64(int64(value)) {
			subject = strconv.FormatInt(int64(value), 10)
		}
	}
	email := text(idjag.Claims, "email")
	// A JSON true and nothing else: "true", 1 and a missing claim are all
	// unverified.
	verified, _ := idjag.Claims["email_verified"].(bool)

	return IDJAGSubject{
		Issuer:               idjag.Issuer,
		Subject:              subject,
		Email:                email,
		EmailFallbackAllowed: idjag.Issuer.AllowEmailFallback && email != "" && (verified || idjag.Issuer.TrustUnverifiedEmail),
		ClientID:             idjag.ClientID,
		Claims:               idjag.Claims,
	}
}

func digest(value string) string {
	sum := sha256.Sum256([]byte(value))

	return hex.EncodeToString(sum[:16])
}

// bearer answers a JWT bearer token request presenting an ID-JAG with a
// Passport access token for the user, bound to one resource.
func (g tokenEndpoint[U]) bearer(r *web.Request, form url.Values) (map[string]any, *oauthError, error) {
	client, failure, err := authenticateClient(r, form.Get("client_id"), form.Get("client_secret"))
	if failure != nil || err != nil {
		return nil, failure, err
	}
	if !client.HasGrantType(GrantTypeJWTBearer) {
		return nil, badRequest("unauthorized_client", "The client may not use this grant type."), nil
	}

	server := passport.From(r)
	allowed := []string{}
	for _, scope := range server.Config().Scopes {
		allowed = append(allowed, scope.ID)
	}
	decided, failure, err := From(r).idjag.grant(r, bearerRequest{
		assertion:     form.Get("assertion"),
		scope:         form.Get("scope"),
		resource:      form.Get("resource"),
		clientID:      client.ID.String(),
		confidential:  client.Confidential(),
		allowedScopes: allowed,
		mayConnect: func(ctx context.Context, userID string) (bool, error) {
			user, err := g.o.passport.Users().Find(ctx, userID)
			if user == nil || err != nil {
				return false, err
			}
			connector, ok := any(user).(passport.Connector)

			return !ok || connector.MayConnect(ctx, client), nil
		},
	}, date.Now(r))
	if failure != nil || err != nil {
		return nil, failure, err
	}

	answer, err := issueBearerToken(r, client, decided)

	return answer, nil, err
}

// issueBearerToken makes the access token for an accepted ID-JAG, as
// Passport makes its own, with the grant's resource as its aud, so
// Passport's guard accepts it only on that resource's routes.
func issueBearerToken(ctx context.Context, client *passport.Client, decided *bearerGrant) (map[string]any, error) {
	server := passport.From(ctx)
	cfg := server.Config()
	keys, err := server.Keys()
	if err != nil {
		return nil, err
	}
	scopes := decided.scopes
	if len(scopes) == 0 {
		scopes = slices.Clone(cfg.DefaultScopes)
	}
	if scopes == nil {
		scopes = []string{}
	}

	userID := decided.userID
	// The OAuth tables keep user_id as a big integer unless the user's ID is
	// text, as Passport decides.
	if _, err := strconv.ParseInt(userID, 10, 64); err != nil && !cfg.TextUserIDs {
		return nil, fmt.Errorf("passportoidc: the SubjectResolver returned %q, which isn't an integer, as Passport's user IDs are", userID)
	}
	now := date.Now(ctx)
	expiresAt := now.Add(cfg.AccessTokenLifetime)
	resource := decided.resource
	token := passport.AccessToken{
		ID:        str.Random(80),
		UserID:    &userID,
		ClientID:  client.ID,
		Scopes:    db.NewJSON(scopes),
		Resource:  &resource,
		ExpiresAt: expiresAt,
	}
	if err := model.Create(ctx, &token); err != nil {
		return nil, err
	}
	if err := event.Dispatch(ctx, passport.AccessTokenCreated{TokenID: token.ID, UserID: token.UserID, ClientID: token.ClientID}); err != nil {
		return nil, err
	}
	signed, err := keys.Sign(map[string]any{
		"iss":       server.Issuer(),
		"aud":       resource,
		"client_id": client.ID.String(),
		"jti":       token.ID,
		"sub":       userID,
		"iat":       now.Unix(),
		"nbf":       now.Unix(),
		"exp":       expiresAt.Unix(),
		"scopes":    scopes,
	})
	if err != nil {
		return nil, err
	}

	answer := map[string]any{
		"token_type":   "Bearer",
		"expires_in":   expiresAt.Unix() - now.Unix(),
		"access_token": signed,
		"scope":        strings.Join(scopes, " "),
	}
	if decided.refreshToken {
		refresh := str.Random(64)
		sum := sha256.Sum256([]byte(refresh))
		record := passport.RefreshToken{
			ID:            hex.EncodeToString(sum[:]),
			AccessTokenID: token.ID,
			ExpiresAt:     now.Add(cfg.RefreshTokenLifetime),
		}
		if err := model.Create(ctx, &record); err != nil {
			return nil, err
		}
		if err := event.Dispatch(ctx, passport.RefreshTokenCreated{RefreshTokenID: record.ID, AccessTokenID: token.ID}); err != nil {
			return nil, err
		}
		answer["refresh_token"] = refresh
	}

	// The hooks other packages set, such as the one that adds an id_token
	// for openid.
	if hook := cfg.Hooks.Issuing; hook != nil {
		issuance := &passport.Issuance{
			GrantType:   GrantTypeJWTBearer,
			Client:      client,
			UserID:      token.UserID,
			Scopes:      scopes,
			AccessToken: signed,
			Token:       &token,
			Response:    map[string]any{},
		}
		if err := hook(ctx, issuance); err != nil {
			return nil, err
		}
		for name, value := range issuance.Response {
			if _, taken := answer[name]; !taken {
				answer[name] = value
			}
		}
	}

	return answer, nil
}

// issuerKey is one key in a trusted issuer's JWKS, kept even when it doesn't
// parse, so an ID-JAG naming it is refused for its key (jwk) rather than for
// naming no key (kid).
type issuerKey struct {
	kid string
	key *signingKey
	err error
}

// issuerKeys is a trusted issuer's JWKS, fetched and cached.
type issuerKeys struct {
	issuer TrustedIssuer
	cfg    *JWTBearerIDJAGConfig
	client *http.Client

	mu        sync.Mutex
	keys      []issuerKey
	fetchedAt time.Time
	// fetching lets one request at a time fetch the keys.
	fetching sync.Mutex
}

// find returns the key that signed an ID-JAG with kid, or nil when the JWKS
// has none. Without a kid, the key is only unambiguous when the JWKS holds
// exactly one. A missing key fetches the JWKS again, at most once per
// keysRefetchCooldown.
func (k *issuerKeys) find(ctx context.Context, kid string, now time.Time) (*issuerKey, error) {
	k.mu.Lock()
	keys, at := k.keys, k.fetchedAt
	k.mu.Unlock()

	stale := at.IsZero() || now.Sub(at) >= k.cfg.JWKSCacheTTL
	if !stale {
		if key := matchKey(keys, kid); key != nil || now.Sub(at) < keysRefetchCooldown {
			return key, nil
		}
	}

	k.fetching.Lock()
	defer k.fetching.Unlock()
	k.mu.Lock()
	keys, fetchedAt := k.keys, k.fetchedAt
	k.mu.Unlock()
	if fetchedAt.After(at) {
		// Another request fetched the keys while this one waited.
		return matchKey(keys, kid), nil
	}

	keys, err := k.fetch(ctx)
	if err != nil {
		return nil, err
	}
	k.mu.Lock()
	k.keys, k.fetchedAt = keys, now
	k.mu.Unlock()

	return matchKey(keys, kid), nil
}

func matchKey(keys []issuerKey, kid string) *issuerKey {
	if kid == "" {
		if len(keys) == 1 {
			return &keys[0]
		}

		return nil
	}
	for i := range keys {
		if keys[i].kid == kid {
			return &keys[i]
		}
	}

	return nil
}

// fetch reads the issuer's JWKS, from its JWKSURI or its metadata.
func (k *issuerKeys) fetch(ctx context.Context) ([]issuerKey, error) {
	uri := k.issuer.JWKSURI
	if uri == "" {
		found, err := k.discover(ctx)
		if err != nil {
			return nil, err
		}
		uri = found
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := k.getJSON(ctx, uri, &set); err != nil {
		return nil, err
	}
	if set.Keys == nil {
		return nil, fmt.Errorf("the JWKS at %s has no keys", uri)
	}

	keys := make([]issuerKey, 0, len(set.Keys))
	for _, raw := range set.Keys {
		kid, key, err := parseJWK(raw)
		keys = append(keys, issuerKey{kid: kid, key: key, err: err})
	}

	return keys, nil
}

// discover returns the issuer's jwks_uri from its RFC 8414 metadata, or else
// its OpenID Connect discovery document. A document naming another issuer
// isn't the issuer's, whoever serves it (RFC 8414 section 3.3, OpenID
// Connect Discovery section 4.3).
func (k *issuerKeys) discover(ctx context.Context) (string, error) {
	issuer, err := url.Parse(k.issuer.Issuer)
	if err != nil {
		return "", err
	}
	path := strings.TrimRight(issuer.EscapedPath(), "/")
	candidates := []string{
		// RFC 8414 section 3.1: the well-known segment goes between the host
		// and the issuer's path.
		issuer.Scheme + "://" + issuer.Host + "/.well-known/oauth-authorization-server" + path,
		strings.TrimRight(k.issuer.Issuer, "/") + "/.well-known/openid-configuration",
	}

	var errs []error
	for _, candidate := range candidates {
		var metadata struct {
			Issuer  string `json:"issuer"`
			JWKSURI string `json:"jwks_uri"`
		}
		if err := k.getJSON(ctx, candidate, &metadata); err != nil {
			errs = append(errs, err)
			continue
		}
		switch {
		case metadata.Issuer != k.issuer.Issuer:
			errs = append(errs, fmt.Errorf("%s names the issuer %q", candidate, metadata.Issuer))
		case metadata.JWKSURI == "":
			errs = append(errs, fmt.Errorf("%s has no jwks_uri", candidate))
		default:
			return metadata.JWKSURI, nil
		}
	}

	return "", fmt.Errorf("found no metadata with a jwks_uri: %w", errors.Join(errs...))
}

// getJSON fetches uri, which must answer HTTP 200 with JSON.
func (k *issuerKeys) getJSON(ctx context.Context, uri string, into any) error {
	parsed, err := url.Parse(uri)
	if err != nil || parsed.Host == "" {
		return fmt.Errorf("%q isn't a URL", uri)
	}
	if parsed.Scheme != "https" && !k.cfg.AllowPrivateHosts {
		return fmt.Errorf("%s isn't https", uri)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	res, err := k.client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxResponse))
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered HTTP %d", uri, res.StatusCode)
	}

	return json.Unmarshal(body, into)
}

// idjagHTTPClient returns the client that fetches issuers' metadata and
// keys. It doesn't follow redirects, and unless private hosts are allowed,
// it only connects to public addresses: the check runs on the address being
// dialed, so a name can't resolve to a public address for a check and a
// private one for the connection.
func idjagHTTPClient(cfg *JWTBearerIDJAGConfig) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if !cfg.AllowPrivateHosts {
		dialer.Control = refusePrivate
	}
	transport := &http.Transport{
		Proxy:               nil,
		DialContext:         dialer.DialContext,
		TLSHandshakeTimeout: 5 * time.Second,
		ForceAttemptHTTP2:   true,
	}

	return &http.Client{
		Timeout:       5 * time.Second,
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}
