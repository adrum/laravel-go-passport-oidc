package passportoidc

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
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
	Nonce     *string    `json:"nonce"`
	AuthTime  *time.Time `json:"auth_time"`
	ExpiresAt time.Time  `json:"expires_at"`
}

func (authorization) TableName() string { return "oidc_authorizations" }

// remember keeps what an ID token for an approval will need: the nonce, and
// when the user signed in. It's Passport's Approved hook.
func remember(r *web.Request, approval passport.Approval) error {
	if !slices.Contains(approval.Scopes, ScopeOpenID) {
		return nil
	}
	session := sessionOf(r)
	authTime := time.Unix(session.AuthTime, 0)
	record := authorization{
		ID:        approval.CodeID,
		AuthTime:  &authTime,
		ExpiresAt: date.Now(r).Add(codeLifetime(r)),
	}
	// A device never visits the authorization endpoint, so it sends no nonce.
	if nonce := approval.Parameters["nonce"]; nonce != "" && approval.GrantType == "authorization_code" {
		record.Nonce = &nonce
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
			details.authTime = record.AuthTime
		}
	}
	token, err := From(ctx).idToken(ctx, issuance.Client, *issuance.UserID, issuance.Scopes, details)
	if err != nil {
		return err
	}
	issuance.Response["id_token"] = token

	return nil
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
	authTime    *time.Time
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
// a nonce, auth_time or at_hash. It skips the grants' checks: it's for
// tests, such as an id_token_hint for the end session endpoint, and for
// trusted code.
func IssueIDToken(ctx context.Context, client *passport.Client, userID int64, scopes ...string) (string, error) {
	if client == nil {
		return "", errors.New("passportoidc: IssueIDToken needs a client")
	}

	return From(ctx).idToken(ctx, client, userID, scopes, idTokenDetails{})
}
