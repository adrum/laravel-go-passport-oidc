package passportoidc

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/model"
	"go.laravel.com/web"

	passport "github.com/reusserdesign/laravel-go-passport"
)

var b64 = base64.RawURLEncoding

// authorization is what the provider knew when the user approved a client,
// kept until the code is exchanged, since the token request comes from the
// client's server without the user's session.
type authorization struct {
	// ID is the code's record ID, the hash of the code.
	ID string `json:"id"`
	// Nonce is the authorization request's, which the ID token repeats.
	Nonce *string `json:"nonce"`
	// SessionID is the sid of the user's session, kept when back-channel
	// logout is on.
	SessionID *string    `json:"session_id"`
	AuthTime  *time.Time `json:"auth_time"`
	// AMR and ACR are how the user signed in.
	AMR       db.JSON[[]string] `json:"amr"`
	ACR       *string           `json:"acr"`
	ExpiresAt time.Time         `json:"expires_at"`
}

func (authorization) TableName() string { return "oidc_authorizations" }

// remember keeps what an ID token for an approval will need: the nonce, the
// session's sid, and when the user signed in. It's Passport's Approved hook.
func remember(r *web.Request, approval passport.Approval) error {
	if !slices.Contains(approval.Scopes, ScopeOpenID) {
		return nil
	}
	if approval.Parameters["max_age"] != "" || approval.Parameters["acr_values"] != "" {
		if !From(r).reauthenticating.Load() {
			return errors.New("passportoidc: an authorization request asked for max_age or acr_values, which need passportoidc.Reauthenticate in the web middleware after auth.Session")
		}
	}
	session := sessionOf(r)
	authTime := time.Unix(session.AuthTime, 0)
	record := authorization{
		ID:        approval.CodeID,
		AuthTime:  &authTime,
		AMR:       db.NewJSON(session.AMR),
		ExpiresAt: date.Now(r).Add(codeLifetime(r)),
	}
	if session.ACR != "" {
		record.ACR = &session.ACR
	}
	// A device never visits the authorization endpoint, so it sends no nonce,
	// and its session is the browser's that approved it rather than its own:
	// its ID token names neither.
	if approval.GrantType == "authorization_code" {
		if nonce := approval.Parameters["nonce"]; nonce != "" {
			record.Nonce = &nonce
		}
		if From(r).config.BackchannelLogout.Enabled {
			record.SessionID = &session.ID
		}
	}

	return model.Create(r, &record)
}

// addIDToken adds an id_token to a token response whose grant holds the
// openid scope and acts for a user. It's Passport's Issuing hook.
func addIDToken(ctx context.Context, issuance *passport.Issuance) error {
	if issuance.UserID == nil || !slices.Contains(issuance.Scopes, ScopeOpenID) {
		return nil
	}
	details := idTokenDetails{accessToken: issuance.AccessToken}
	if issuance.CodeID != "" {
		record, err := takeAuthorization(ctx, issuance.CodeID)
		if err != nil {
			return err
		}
		if record != nil {
			details.nonce = record.Nonce
			details.sessionID = record.SessionID
			details.authTime = record.AuthTime
			details.amr = record.AMR.V
			if record.ACR != nil {
				details.acr = *record.ACR
			}
		}
	}
	if issuance.GrantType == "refresh_token" {
		// A refreshed ID token says when and how the user first signed in
		// (OpenID Connect Core section 12.2), as the token it replaces did.
		signIn, err := signInBefore(ctx)
		if err != nil {
			return err
		}
		if signIn != nil {
			details.authTime = signIn.AuthTime
			details.amr = signIn.AMR.V
			if signIn.ACR != nil {
				details.acr = *signIn.ACR
			}
		}
	}
	token, err := From(ctx).idToken(ctx, issuance.Client, *issuance.UserID, issuance.Scopes, details)
	if err != nil {
		return err
	}
	issuance.Response["id_token"] = token
	if details.authTime != nil && issuance.Token != nil {
		if err := keepSignIn(ctx, issuance.Token.ID, details); err != nil {
			return err
		}
	}

	// Recorded now rather than at approval: this is when the client holds an
	// ID token for the session, and so has something to log out of.
	if details.sessionID != nil && From(ctx).config.BackchannelLogout.Enabled {
		return rememberClient(ctx, *details.sessionID, issuance.Client.ID.String())
	}

	return nil
}

// signIn is when and how the user signed in for a grant, kept for each
// access token that has a refresh token, so the ID tokens of the refreshes
// can say so too.
type signIn struct {
	// ID is the grant's latest access token's.
	ID       string            `json:"id"`
	AuthTime *time.Time        `json:"auth_time"`
	AMR      db.JSON[[]string] `json:"amr"`
	ACR      *string           `json:"acr"`
}

func (signIn) TableName() string { return "oidc_sign_ins" }

// keepSignIn records the sign-in behind the access token accessTokenID.
func keepSignIn(ctx context.Context, accessTokenID string, details idTokenDetails) error {
	record := signIn{ID: accessTokenID, AuthTime: details.authTime, AMR: db.NewJSON(details.amr)}
	if details.acr != "" {
		record.ACR = &details.acr
	}

	return model.Create(ctx, &record)
}

// signInBefore returns the sign-in behind the access token that a refresh
// request's refresh token belonged to, or nil. Passport has already checked
// the refresh token, and kept the request's form.
func signInBefore(ctx context.Context) (*signIn, error) {
	r, ok := ctx.(*web.Request)
	if !ok {
		return nil, nil
	}
	form, _ := r.Bind[struct {
		RefreshToken string `json:"refresh_token"`
	}]()
	if form.RefreshToken == "" {
		return nil, nil
	}
	sum := sha256.Sum256([]byte(form.RefreshToken))
	refreshed, err := model.Query[passport.RefreshToken]().WhereEq("id", hex.EncodeToString(sum[:])).First(ctx)
	if db.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	record, err := model.Query[signIn]().WhereEq("id", refreshed.AccessTokenID).First(ctx)
	if db.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	return &record, nil
}

// takeAuthorization returns and deletes the details kept for a code.
func takeAuthorization(ctx context.Context, codeID string) (*authorization, error) {
	record, err := model.Find[authorization](ctx, codeID)
	if db.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if _, err := model.Query[authorization]().WhereEq("id", codeID).Delete(ctx); err != nil {
		return nil, err
	}

	return &record, nil
}

// idTokenDetails are the claims an ID token has from its grant, if any.
type idTokenDetails struct {
	accessToken string
	nonce       *string
	sessionID   *string
	authTime    *time.Time
	amr         []string
	acr         string
}

// idToken signs an ID token for client about the user userID, with the
// claims scopes release.
func (s *Server) idToken(ctx context.Context, client *passport.Client, userID int64, scopes []string, details idTokenDetails) (string, error) {
	userClaims, err := s.claims(ctx, userID)
	if err != nil {
		return "", err
	}
	if userClaims == nil {
		return "", fmt.Errorf("passportoidc: the user %d can't be found for their ID token", userID)
	}
	server := passport.From(ctx)
	keys, err := server.Keys()
	if err != nil {
		return "", err
	}

	expanded := server.Config().Expand(scopes)
	claims := map[string]any(release(s.config.claimSets(), expanded, userClaims))
	now := date.Now(ctx)
	clientID := client.ID.String()
	claims["iss"] = server.Issuer()
	claims["sub"] = strconv.FormatInt(userID, 10)
	claims["aud"] = clientID
	claims["azp"] = clientID
	claims["iat"] = now.Unix()
	claims["exp"] = now.Add(s.config.IDTokenLifetime).Unix()
	if details.accessToken != "" {
		claims["at_hash"] = tokenHash(details.accessToken)
	}
	if details.authTime != nil {
		claims["auth_time"] = details.authTime.Unix()
	}
	if details.nonce != nil {
		claims["nonce"] = *details.nonce
	}
	if len(details.amr) > 0 {
		claims["amr"] = details.amr
	}
	if details.acr != "" {
		claims["acr"] = details.acr
	}
	if details.sessionID != nil {
		claims["sid"] = *details.sessionID
	}

	return keys.Sign(claims)
}

// tokenHash is an access token's at_hash (OpenID Connect Core section
// 3.1.3.6): the left half of its SHA-256 hash, as base64url.
func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))

	return b64.EncodeToString(sum[:len(sum)/2])
}

// IssueIDToken signs an ID token for client about the user userID, with the
// claims scopes release, as the token endpoint would for a refresh: without
// a nonce, sid, auth_time or at_hash. It skips the grants' checks: it's for
// tests, such as an id_token_hint for the end session endpoint, and for
// trusted code.
func IssueIDToken(ctx context.Context, client *passport.Client, userID int64, scopes ...string) (string, error) {
	if client == nil {
		return "", errors.New("passportoidc: IssueIDToken needs a client")
	}

	return From(ctx).idToken(ctx, client, userID, scopes, idTokenDetails{})
}
