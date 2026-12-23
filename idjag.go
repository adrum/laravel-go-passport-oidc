package passportoidc

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/event"
	"go.laravel.com/hash"
	"go.laravel.com/rate"
	"go.laravel.com/web"

	passport "github.com/reusserdesign/laravel-go-passport"
)

// The identifiers of the ID-JAG token exchange (RFC 8693, and
// draft-ietf-oauth-identity-assertion-authz-grant).
const (
	// GrantTypeTokenExchange is the token exchange grant type, which a
	// client must hold to ask for an ID-JAG.
	GrantTypeTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	// TokenTypeIDJAG is the requested_token_type of an ID-JAG, and the
	// issued_token_type of the answer.
	TokenTypeIDJAG = "urn:ietf:params:oauth:token-type:id-jag"
	// TokenTypeIDToken is the subject_token_type of an ID token.
	TokenTypeIDToken = "urn:ietf:params:oauth:token-type:id_token"
	// IDJAGType is the typ of an ID-JAG's header.
	IDJAGType = "oauth-id-jag+jwt"
)

// idjagReservedClaims are the claims the grant sets itself, which a policy's
// extra claims can't replace: the registered ones, and those the other
// authorization server decides on.
var idjagReservedClaims = []string{"iss", "sub", "aud", "exp", "nbf", "iat", "jti", "client_id", "resource", "scope", "auth_time", "amr", "acr"}

// idjagAuthenticationClaims are copied from the ID token, when it has them,
// so the other authorization server can apply its own rules to how the user
// signed in.
var idjagAuthenticationClaims = []string{"auth_time", "amr", "acr"}

// maxTokenRequest bounds the token request body the ID-JAG grants read. An
// ID-JAG or ID token is at most 64 KiB, and the other parameters are short.
const maxTokenRequest = 72 << 10

// IDJAGPolicy decides whether a client may have an ID-JAG for another
// authorization server, and what it says. An error fails the request with a
// server error; a refusal is a [DenyIDJAG] decision.
type IDJAGPolicy func(ctx context.Context, request IDJAGRequest) (IDJAGDecision, error)

// IDJAGRequest is a token exchange request for an ID-JAG, once everything
// the provider checks on its own has been checked: the client authenticated
// and may use the grant, and the ID token is one this provider issued to it
// about a user who may still connect it.
type IDJAGRequest struct {
	Client *passport.Client
	// UserID is the user the ID token is about, as their AuthIdentifier
	// gives it, and User is them, as a *U of the application's user type.
	UserID string
	User   any
	// SubjectToken is the ID token's claims.
	SubjectToken Claims
	// Audience is the other authorization server's issuer.
	Audience string
	// Resource is the resource at that server, or "" when the request names
	// none.
	Resource string
	// Scopes are the scopes asked for at that server.
	Scopes []string
}

// IDJAGDecision is what an [IDJAGPolicy] decided. Make one with [AllowIDJAG]
// or [DenyIDJAG]. The zero value refuses with invalid_target.
type IDJAGDecision struct {
	Allowed bool
	// TargetClientID is the client's ID at the other authorization server,
	// the ID-JAG's client_id.
	TargetClientID string
	// Scopes are those granted, at most those asked for. With none asked
	// for, they're what the other server should grant the client.
	Scopes []string
	// TTL is how long the ID-JAG lasts, at most the configured MaxTTL,
	// which zero means.
	TTL time.Duration
	// ExtraClaims are added to the ID-JAG, such as email and
	// email_verified. They can't replace the claims the grant sets.
	ExtraClaims Claims

	// Error is the refusal's OAuth error: invalid_target, invalid_scope,
	// invalid_grant or unauthorized_client.
	Error       string
	Description string
}

// AllowIDJAG allows the exchange, for the client targetClientID at the other
// authorization server, with scopes, lasting ttl, with extra claims.
func AllowIDJAG(targetClientID string, scopes []string, ttl time.Duration, extra Claims) IDJAGDecision {
	return IDJAGDecision{Allowed: true, TargetClientID: targetClientID, Scopes: scopes, TTL: ttl, ExtraClaims: extra}
}

// DenyIDJAG refuses the exchange with an OAuth error: invalid_target for an
// audience or resource the client may not reach, invalid_scope for scopes
// it may not have there, invalid_grant when the user may not, and
// unauthorized_client when the client may not use the grant at all.
func DenyIDJAG(code, description string) IDJAGDecision {
	return IDJAGDecision{Error: code, Description: description}
}

// IDJAGIssued is dispatched for each ID-JAG issued. Nothing is stored for
// one, so it's the only record of it, such as for an audit log.
type IDJAGIssued struct {
	ClientID       string   `json:"client_id"`
	UserID         string   `json:"user_id"`
	Audience       string   `json:"audience"`
	TargetClientID string   `json:"target_client_id"`
	Resource       string   `json:"resource,omitempty"`
	Scopes         []string `json:"scopes"`
	JTI            string   `json:"jti"`
	ExpiresIn      int64    `json:"expires_in"`
}

// oauthError is an OAuth error response (RFC 6749 section 5.2).
type oauthError struct {
	status      int
	code        string
	description string
	// basic asks the client for HTTP Basic credentials, when it sent them.
	basic bool
}

func badRequest(code, description string) *oauthError {
	return &oauthError{status: http.StatusBadRequest, code: code, description: description}
}

func (e *oauthError) response() *web.Response {
	res := noStore(web.JSON(map[string]string{"error": e.code, "error_description": e.description}).WithStatus(e.status))
	if e.basic {
		res.WithHeader("WWW-Authenticate", `Basic realm="oauth"`)
	}

	return res
}

func noStore(res *web.Response) *web.Response {
	return res.WithHeader("Cache-Control", "no-store").WithHeader("Pragma", "no-cache")
}

// tokenEndpoint is the global middleware that answers POST /oauth/token for
// the ID-JAG grants that are on, the token exchange and the JWT bearer
// grant, and the authorization server metadata, which names them. It passes
// every other request on to Passport.
type tokenEndpoint[U auth.Authenticatable] struct {
	o *OIDC[U]
}

// Handle answers the ID-JAG grants' requests.
func (g tokenEndpoint[U]) Handle(r *web.Request, next web.Next) *web.Response {
	cfg := From(r).config
	path := strings.TrimRight(r.URL.Path, "/")
	switch {
	case r.Method == http.MethodPost && path == "/oauth/token":
		form, ok := tokenForm(r)
		if !ok {
			return next(r)
		}
		var answer map[string]any
		var failure *oauthError
		var err error
		switch form.Get("grant_type") {
		case GrantTypeTokenExchange:
			if !cfg.TokenExchange.IDJAG.Enabled {
				return next(r)
			}
			answer, failure, err = g.exchange(r, form)
		case GrantTypeJWTBearer:
			if !cfg.JWTBearer.IDJAG.Enabled {
				return next(r)
			}
			answer, failure, err = g.bearer(r, form)
		default:
			return next(r)
		}
		if err != nil {
			return web.Fail(err)
		}
		if failure != nil {
			return failure.response()
		}

		return noStore(web.JSON(answer))
	case (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
		(path == "/.well-known/oauth-authorization-server" || strings.HasPrefix(path, "/.well-known/oauth-authorization-server/")):
		return web.JSON(From(r).AuthorizationServerMetadata(r))
	}

	return next(r)
}

// tokenForm returns a token request's form when its grant type is one of
// the ID-JAG grants. It only peeks at the body, so Passport still reads every
// other request in full.
func tokenForm(r *web.Request) (url.Values, bool) {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		return nil, false
	}
	body, err := r.PeekBody(maxTokenRequest)
	if err != nil {
		return nil, false
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, false
	}
	switch form.Get("grant_type") {
	case GrantTypeTokenExchange, GrantTypeJWTBearer:
		return form, true
	}

	return nil, false
}

// exchange trades an ID token this provider issued the client for an
// ID-JAG addressed to another authorization server.
func (g tokenEndpoint[U]) exchange(r *web.Request, form url.Values) (map[string]any, *oauthError, error) {
	cfg := From(r).config.TokenExchange.IDJAG

	// Checked before the client authenticates, so a request for another
	// kind of exchange is told plainly that this provider doesn't do it.
	for _, param := range [][2]string{{"requested_token_type", TokenTypeIDJAG}, {"subject_token_type", TokenTypeIDToken}} {
		name, want := param[0], param[1]
		switch got := form.Get(name); {
		case got == "":
			return nil, badRequest("invalid_request", "The "+name+" parameter is required."), nil
		case got != want:
			return nil, badRequest("invalid_request", "Only "+want+" is supported for "+name+"."), nil
		}
	}
	subjectToken, audience := form.Get("subject_token"), form.Get("audience")
	if subjectToken == "" {
		return nil, badRequest("invalid_request", "The subject_token parameter is required."), nil
	}
	if audience == "" {
		return nil, badRequest("invalid_request", "The audience parameter is required."), nil
	}
	resource := form.Get("resource")
	requested := scopesOf(form.Get("scope"))

	client, failure, err := authenticateClient(r, form.Get("client_id"), form.Get("client_secret"))
	if failure != nil || err != nil {
		return nil, failure, err
	}
	if !client.HasGrantType(GrantTypeTokenExchange) {
		return nil, badRequest("unauthorized_client", "The client may not use this grant type."), nil
	}
	if cfg.RequireConfidentialClient && !client.Confidential() {
		return nil, badRequest("unauthorized_client", "Only confidential clients may request an ID-JAG."), nil
	}

	// The ID token must have been issued to the client presenting it, or
	// any client holding another's could turn it into an assertion of its
	// own.
	claims, ok := verifySubjectToken(r, subjectToken, client.ID.String(), cfg.Leeway)
	if !ok {
		return nil, badRequest("invalid_grant", "The subject_token is invalid."), nil
	}
	sub, _ := claims["sub"].(string)
	if sub == "" {
		return nil, badRequest("invalid_grant", "The subject_token has no subject."), nil
	}
	userID := sub
	// A user who was deleted, suspended or may no longer connect the client
	// since the ID token was issued has no grant left to exchange.
	user, err := g.o.passport.Users().Find(r, sub)
	if err != nil {
		return nil, nil, err
	}
	if user == nil {
		return nil, badRequest("invalid_grant", "The subject_token's subject isn't a known user."), nil
	}
	if connector, ok := any(user).(passport.Connector); ok && !connector.MayConnect(r, client) {
		return nil, badRequest("invalid_grant", "The user may not connect this client."), nil
	}

	decision, err := cfg.Policy(r, IDJAGRequest{
		Client:       client,
		UserID:       userID,
		User:         user,
		SubjectToken: claims,
		Audience:     audience,
		Resource:     resource,
		Scopes:       requested,
	})
	if err != nil {
		return nil, nil, err
	}
	if !decision.Allowed {
		refusal, err := refusalOf(decision)

		return nil, refusal, err
	}
	if decision.TargetClientID == "" {
		return nil, nil, errors.New("passportoidc: the ID-JAG policy allowed an exchange without the client's ID at the target")
	}

	granted := unique(decision.Scopes)
	// A policy may narrow what was asked for, never widen it.
	if len(requested) > 0 {
		var extra []string
		for _, scope := range granted {
			if !slices.Contains(requested, scope) {
				extra = append(extra, scope)
			}
		}
		if len(extra) > 0 {
			return nil, badRequest("invalid_scope", "The scope "+strings.Join(extra, " ")+" wasn't requested."), nil
		}
	}
	ttl := cfg.MaxTTL
	if decision.TTL > 0 {
		ttl = min(decision.TTL, cfg.MaxTTL)
	}
	expiresIn := max(int64(ttl/time.Second), 1)

	jti := hex.EncodeToString(randomBytes(20))
	assertion, err := mintIDJAG(r, claims, sub, audience, decision, resource, granted, expiresIn, jti)
	if err != nil {
		return nil, nil, err
	}
	issued := IDJAGIssued{
		ClientID:       client.ID.String(),
		UserID:         userID,
		Audience:       audience,
		TargetClientID: decision.TargetClientID,
		Resource:       resource,
		Scopes:         granted,
		JTI:            jti,
		ExpiresIn:      expiresIn,
	}
	if err := event.Dispatch(r, issued); err != nil {
		return nil, nil, err
	}

	// The ID-JAG isn't an access token for anything, so its token_type is
	// N_A (RFC 8693 section 2.2.1).
	answer := map[string]any{
		"access_token":      assertion,
		"issued_token_type": TokenTypeIDJAG,
		"token_type":        "N_A",
		"expires_in":        expiresIn,
	}
	// RFC 8693 section 2.2.1: scope is required when it differs from what
	// was requested.
	if !slices.Equal(granted, requested) {
		answer["scope"] = strings.Join(granted, " ")
	}

	return answer, nil, nil
}

// verifySubjectToken returns the claims of an ID token this provider issued
// to clientID, if it's current, give or take leeway. An ID token's header is
// a plain JWT's, unlike a logout token's or an ID-JAG's, and its azp is its
// client, unlike an access token, which has none.
func verifySubjectToken(ctx context.Context, token, clientID string, leeway time.Duration) (Claims, bool) {
	header, _, _ := strings.Cut(token, ".")
	var fields struct {
		Typ string `json:"typ"`
	}
	if !decodeSegment(header, &fields) || fields.Typ != "JWT" {
		return nil, false
	}
	server := passport.From(ctx)
	keys, err := server.Keys()
	if err != nil {
		return nil, false
	}
	claims, ok := verifySignature(keys.PublicKey(), token)
	if !ok || claims["iss"] != server.Issuer() || claims["azp"] != clientID {
		return nil, false
	}
	if !slices.Contains(audiencesOf(claims), clientID) {
		return nil, false
	}
	now := date.Now(ctx).Unix()
	slack := int64(leeway / time.Second)
	exp, ok := claims["exp"].(float64)
	if !ok || now > int64(exp)+slack {
		return nil, false
	}
	for _, name := range []string{"iat", "nbf"} {
		if at, ok := claims[name].(float64); ok && int64(at) > now+slack {
			return nil, false
		}
	}

	return claims, true
}

// audiencesOf returns every audience a token names.
func audiencesOf(claims map[string]any) []string {
	switch aud := claims["aud"].(type) {
	case string:
		return []string{aud}
	case []any:
		var out []string
		for _, item := range aud {
			if text, ok := item.(string); ok {
				out = append(out, text)
			}
		}

		return out
	}

	return nil
}

// refusalOf returns the OAuth error a policy refused with.
func refusalOf(decision IDJAGDecision) (*oauthError, error) {
	description := decision.Description
	switch decision.Error {
	case "", "invalid_target":
		return badRequest("invalid_target", cmp.Or(description, "The audience or resource isn't one this client may reach.")), nil
	case "invalid_scope":
		return badRequest("invalid_scope", cmp.Or(description, "The requested scope is invalid.")), nil
	case "invalid_grant":
		return badRequest("invalid_grant", cmp.Or(description, "The user may not have an ID-JAG for this audience.")), nil
	case "unauthorized_client":
		return badRequest("unauthorized_client", cmp.Or(description, "The client may not request an ID-JAG for this audience.")), nil
	}

	return nil, fmt.Errorf("passportoidc: the ID-JAG policy refused with %q: use invalid_target, invalid_scope, invalid_grant or unauthorized_client", decision.Error)
}

// mintIDJAG signs the ID-JAG, with the key and kid that sign ID tokens.
func mintIDJAG(ctx context.Context, subject Claims, sub, audience string, decision IDJAGDecision, resource string, scopes []string, expiresIn int64, jti string) (string, error) {
	server := passport.From(ctx)
	keys, err := server.Keys()
	if err != nil {
		return "", err
	}
	now := date.Now(ctx).Unix()
	claims := map[string]any{
		"iss":       server.Issuer(),
		"sub":       sub,
		"aud":       audience,
		"client_id": decision.TargetClientID,
		"jti":       jti,
		"iat":       now,
		"exp":       now + expiresIn,
	}
	if resource != "" {
		claims["resource"] = resource
	}
	if len(scopes) > 0 {
		claims["scope"] = strings.Join(scopes, " ")
	}
	for _, name := range idjagAuthenticationClaims {
		if value, ok := subject[name]; ok {
			claims[name] = value
		}
	}
	for name, value := range decision.ExtraClaims {
		if slices.Contains(idjagReservedClaims, name) {
			return "", fmt.Errorf("passportoidc: the ID-JAG policy may not set the reserved claim %q", name)
		}
		claims[name] = value
	}

	return keys.SignWithType(IDJAGType, claims)
}

// scopesOf splits a scope parameter, without repeats.
func scopesOf(scope string) []string {
	return unique(strings.Fields(scope))
}

// unique returns values without repeats or empty ones, in their order.
func unique(values []string) []string {
	out := []string{}
	for _, value := range values {
		if value != "" && !slices.Contains(out, value) {
			out = append(out, value)
		}
	}

	return out
}

// authenticateClient returns the client the request authenticates as, as
// Passport's token endpoint does: by HTTP Basic, by client_secret in the
// body, or, for a public client, by client_id alone. Failed secrets share
// Passport's limit, so failures here and at Passport's grants count
// together.
func authenticateClient(r *web.Request, id, secret string) (*passport.Client, *oauthError, error) {
	basicID, basicSecret, basic := basicCredentials(r)
	if basic {
		id, secret = basicID, basicSecret
	}
	invalid := &oauthError{status: http.StatusUnauthorized, code: "invalid_client", description: "Client authentication failed.", basic: basic}
	if id == "" {
		return nil, invalid, nil
	}
	client, err := passport.FindClient(r, id)
	if client == nil || err != nil {
		return nil, invalid, err
	}
	if client.Secret == nil {
		return client, nil, nil
	}

	// The key is Passport's, so both endpoints share one limit. An IPv6
	// address counts with the rest of its /64, as Passport counts it.
	key := "passport.client-auth:" + client.ID.String() + ":" + r.IPNetwork()
	var full *rate.TooManyAttemptsError
	quota, err := rate.Check(r, key, failedClientAuthLimit)
	if err != nil && !errors.As(err, &full) {
		return nil, nil, err
	}
	if full != nil || quota.Remaining <= 0 {
		return nil, &oauthError{status: http.StatusTooManyRequests, code: "invalid_client", description: "Too many failed attempts. Try again in a minute.", basic: basic}, nil
	}
	if secret == "" || !hash.Check(secret, *client.Secret) {
		if err := rate.Hit(r, key, failedClientAuthLimit); err != nil && !errors.As(err, &full) {
			return nil, nil, err
		}

		return nil, invalid, nil
	}

	return client, nil, nil
}

// failedClientAuthLimit is Passport's: how many wrong secrets a client may
// get from one address.
var failedClientAuthLimit = rate.PerMinute(10)

// basicCredentials reads HTTP Basic credentials, which are form-encoded first
// (RFC 6749 section 2.3.1).
func basicCredentials(r *web.Request) (id, secret string, ok bool) {
	encoded, found := strings.CutPrefix(r.Header.Get("Authorization"), "Basic ")
	if !found {
		return "", "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return "", "", false
	}
	rawID, rawSecret, found := strings.Cut(string(decoded), ":")
	if !found {
		return "", "", false
	}
	id, idErr := url.QueryUnescape(rawID)
	secret, secretErr := url.QueryUnescape(rawSecret)

	return id, secret, idErr == nil && secretErr == nil
}
