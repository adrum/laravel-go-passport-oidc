package passportoidc

import (
	"fmt"
	"net/http"
	"strconv"

	"go.laravel.com/web"

	passport "github.com/reusserdesign/laravel-go-passport"
)

// userInfo answers GET and POST /oauth/userinfo (OpenID Connect Core section
// 5.3): the claims about the user an access token acts for, as its scopes
// release them. The token comes in the Authorization header.
func (o *OIDC[U]) userInfo(r *web.Request) *web.Response {
	token, err := passport.TokenOf(r)
	if err != nil {
		return web.Fail(err)
	}
	if token == nil || token.UserID == nil {
		return bearerError(http.StatusUnauthorized, "invalid_token", "")
	}
	if !token.Can(ScopeOpenID) {
		return bearerError(http.StatusForbidden, "insufficient_scope", ScopeOpenID)
	}
	userClaims, err := o.claimsOf(r, *token.UserID)
	if err != nil {
		return web.Fail(err)
	}
	if userClaims == nil {
		return bearerError(http.StatusUnauthorized, "invalid_token", "")
	}

	claims := map[string]any(release(From(r).config.claimSets(), passport.From(r).Config().Expand(token.Scopes), userClaims))
	claims["sub"] = strconv.FormatInt(*token.UserID, 10)

	return web.JSON(claims).WithHeader("Cache-Control", "no-store").WithHeader("Pragma", "no-cache")
}

// bearerError answers with an RFC 6750 error.
func bearerError(status int, code, scope string) *web.Response {
	challenge := fmt.Sprintf("Bearer error=%q", code)
	if scope != "" {
		challenge += fmt.Sprintf(", scope=%q", scope)
	}

	return web.JSON(map[string]string{"error": code}).
		WithStatus(status).
		WithHeader("WWW-Authenticate", challenge)
}
