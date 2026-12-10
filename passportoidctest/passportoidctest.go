// Package passportoidctest helps an application's tests check the ID tokens
// and logout tokens its OpenID Connect provider issues, as a relying party
// would, and make ID tokens to send back, such as an id_token_hint:
//
//	tokens := client.Post("/oauth/token", form).AssertOK().JSON[map[string]any]()
//	claims := passportoidctest.VerifyIDToken(t, client, tokens["id_token"].(string), clientID)
//	if claims["email"] != "taylor@example.com" {
//		t.Errorf("the ID token's email is %v", claims["email"])
//	}
package passportoidctest

import (
	"encoding/base64"
	"strconv"
	"strings"
	"testing"

	"go.laravel.com/auth"
	"go.laravel.com/laraveltest"

	passportoidc "github.com/adrum/laravel-go-passport-oidc"
	passport "github.com/reusserdesign/laravel-go-passport"
)

// VerifyIDToken checks an ID token as a relying party would, failing the
// test unless the application's keys signed it, its issuer is the
// application's, it's current on the test's clock, and, when clientID isn't
// empty, it's for that client alone. It returns the token's claims.
func VerifyIDToken(t testing.TB, c *laraveltest.Client, token, clientID string) map[string]any {
	t.Helper()
	claims := verify(t, c, token, "ID token")
	if clientID != "" && (claims["aud"] != clientID || claims["azp"] != clientID) {
		t.Fatalf("passportoidctest: the ID token is for %v (azp %v), want %s", claims["aud"], claims["azp"], clientID)
	}
	if _, ok := claims["sub"].(string); !ok {
		t.Fatalf("passportoidctest: the ID token has no sub")
	}

	return claims
}

// VerifyLogoutToken checks a logout token as a relying party would (OpenID
// Connect Back-Channel Logout section 2.6), failing the test unless the
// application's keys signed it, its issuer is the application's, it's
// current, it's for clientID when that isn't empty, it names the logout
// event, it has a sub or a sid, and it has no nonce. It returns the token's
// claims.
func VerifyLogoutToken(t testing.TB, c *laraveltest.Client, token, clientID string) map[string]any {
	t.Helper()
	claims := verify(t, c, token, "logout token")
	if header, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[0]); err != nil || !strings.Contains(string(header), `"typ":"logout+jwt"`) {
		t.Fatalf("passportoidctest: the logout token's header %s isn't typed logout+jwt", header)
	}
	if clientID != "" && claims["aud"] != clientID {
		t.Fatalf("passportoidctest: the logout token is for %v, want %s", claims["aud"], clientID)
	}
	events, _ := claims["events"].(map[string]any)
	if _, ok := events[passportoidc.LogoutEvent].(map[string]any); !ok {
		t.Fatalf("passportoidctest: the logout token's events are %v, without the logout event", claims["events"])
	}
	if claims["sub"] == nil && claims["sid"] == nil {
		t.Fatal("passportoidctest: the logout token has neither a sub nor a sid")
	}
	if _, ok := claims["nonce"]; ok {
		t.Fatal("passportoidctest: the logout token has a nonce, which only ID tokens may have")
	}
	if _, ok := claims["jti"].(string); !ok {
		t.Fatal("passportoidctest: the logout token has no jti")
	}

	return claims
}

// IDToken returns an ID token for client about user, with the claims scopes
// release, as the token endpoint would issue on a refresh. Send it as an
// id_token_hint to test the end session endpoint.
func IDToken[U auth.Authenticatable](t testing.TB, c *laraveltest.Client, client *passport.Client, user *U, scopes ...string) string {
	t.Helper()
	ctx := c.Context()
	key := (*user).AuthIdentifier()
	userID, err := strconv.ParseInt(key, 10, 64)
	if err != nil {
		t.Fatalf("passportoidctest: the user's ID %q isn't an integer, which Passport needs", key)
	}
	token, err := passportoidc.IssueIDToken(ctx, client, userID, scopes...)
	if err != nil {
		t.Fatal(err)
	}

	return token
}

func verify(t testing.TB, c *laraveltest.Client, token, kind string) map[string]any {
	t.Helper()
	server := passport.From(c.Context())
	keys, err := server.Keys()
	if err != nil {
		t.Fatal(err)
	}
	claims, ok := keys.Verify(token, c.Now().Unix())
	if !ok {
		t.Fatalf("passportoidctest: the %s isn't signed by the application's keys, or has expired: %s", kind, token)
	}
	if claims["iss"] != server.Issuer() {
		t.Fatalf("passportoidctest: the %s's issuer is %v, want %s", kind, claims["iss"], server.Issuer())
	}
	if _, ok := claims["iat"].(float64); !ok {
		t.Fatalf("passportoidctest: the %s has no iat", kind)
	}

	return claims
}
