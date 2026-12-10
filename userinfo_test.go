package passportoidc_test

import (
	"net/http"
	"strconv"
	"testing"

	"go.laravel.com/db"
	"go.laravel.com/model"

	passport "github.com/reusserdesign/laravel-go-passport"
)

func TestUserInfoReturnsTheClaimsTheScopesRelease(t *testing.T) {
	client := newApp(t, nil)
	user := taylor(t, client)
	_, tokens := connect(t, client, user, "openid email")

	for _, method := range []string{"GET", "POST"} {
		bearer(client, method, "/oauth/userinfo", tokens["access_token"]).AssertOK().
			AssertHeader("Cache-Control", "no-store").
			AssertJSON(map[string]any{
				"sub":            strconv.FormatInt(user.ID, 10),
				"email":          "taylor@example.com",
				"email_verified": true,
			})
	}
}

func TestUserInfoWithEveryScope(t *testing.T) {
	client := newApp(t, nil)
	user := taylor(t, client)
	_, tokens := connect(t, client, user, "openid profile email address phone")

	bearer(client, "GET", "/oauth/userinfo", tokens["access_token"]).AssertOK().
		AssertJSONPath("name", "Taylor Otwell").
		AssertJSONPath("given_name", "Taylor").
		AssertJSONPath("phone_number", "+1 501 555 0100").
		AssertJSONPath("address.locality", "Little Rock").
		AssertJSONMissingPath("company_name")
}

func TestUserInfoNeedsALiveTokenWithOpenID(t *testing.T) {
	client := newApp(t, nil)
	user := taylor(t, client)
	_, tokens := connect(t, client, user, "email")

	bearer(client, "GET", "/oauth/userinfo", tokens["access_token"]).
		AssertStatus(http.StatusForbidden).
		AssertHeader("WWW-Authenticate", `Bearer error="insufficient_scope", scope="openid"`)
	client.NewBrowser().Get("/oauth/userinfo").
		AssertUnauthorized().
		AssertHeader("WWW-Authenticate", `Bearer error="invalid_token"`)
	bearer(client, "GET", "/oauth/userinfo", "not-a-token").AssertUnauthorized()
}

func TestUserInfoRefusesUsersWhoMayNoLongerConnect(t *testing.T) {
	client := newApp(t, nil)
	user := taylor(t, client)
	_, tokens := connect(t, client, user, "openid email")

	if err := model.Update(client.Context(), user, map[string]any{"email": "blocked@example.com"}); err != nil {
		t.Fatal(err)
	}

	bearer(client, "GET", "/oauth/userinfo", tokens["access_token"]).AssertUnauthorized()
}

func TestUserInfoRefusesTokensOfRevokedClients(t *testing.T) {
	client := newApp(t, nil)
	clientID, tokens := connect(t, client, taylor(t, client), "openid")
	bearer(client, "GET", "/oauth/userinfo", tokens["access_token"]).AssertOK()

	if _, err := model.Query[passport.Client]().WhereEq("id", clientID).Update(client.Context(), db.Values{"revoked": true}); err != nil {
		t.Fatal(err)
	}
	bearer(client, "GET", "/oauth/userinfo", tokens["access_token"]).AssertUnauthorized()
}
