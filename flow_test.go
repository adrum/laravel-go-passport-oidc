package passportoidc_test

import (
	"context"
	"net/http"
	"testing"

	"go.laravel.com/db"
	"go.laravel.com/httpclienttest"

	passport "github.com/reusserdesign/laravel-go-passport"
	passportoidc "github.com/reusserdesign/laravel-go-passport-oidc"
	"github.com/reusserdesign/laravel-go-passport-oidc/passportoidctest"
)

// A relying party's whole life with the provider: discovery, sign-in, the
// tokens, userinfo, and single sign-out.
func TestARelyingPartySignsInAndOut(t *testing.T) {
	client := newApp(t, withBackchannel(func(cfg *passportoidc.Config) { cfg.EndSession.Confirm = passportoidc.ConfirmUnverified }))
	received := httpclienttest.New(client).PreventStrayRequests().Respond("rp.example.com/*", httpclienttest.Status(http.StatusOK))
	user := taylor(t, client)

	metadata := client.NewBrowser().Get("/.well-known/openid-configuration").AssertOK().JSON[map[string]any]()
	if metadata["end_session_endpoint"] != "http://localhost/oauth/logout" || metadata["userinfo_endpoint"] != "http://localhost/oauth/userinfo" {
		t.Fatalf("discovery is %v", metadata)
	}

	signIn(t, client, user)
	clientID := register(t, client)
	settings := &passportoidc.ClientSettings{
		ID:                     findClient(t, client, clientID).ID,
		PostLogoutRedirectURIs: db.NewJSON([]string{afterLogout}),
		BackchannelLogoutURI:   ptr(logoutURI),
	}
	if err := passportoidc.SaveClientSettings(client.Context(), settings); err != nil {
		t.Fatal(err)
	}
	code := authorize(t, client, authorizeURL(clientID, "openid profile email", "nonce", nonce))
	tokens := exchange(client, clientID, code).AssertOK().JSON[map[string]any]()
	idToken := tokens["id_token"].(string)
	claims := passportoidctest.VerifyIDToken(t, client, idToken, clientID)
	if claims["nonce"] != nonce || claims["email"] != "taylor@example.com" || claims["sid"] == nil {
		t.Fatalf("the ID token is %v", claims)
	}

	bearer(client, "GET", "/oauth/userinfo", tokens["access_token"]).AssertOK().
		AssertJSONPath("sub", claims["sub"]).
		AssertJSONPath("name", "Taylor Otwell")

	// The relying party sends the user to log out with their ID token, which
	// skips the confirmation.
	res := client.WithoutRedirects().Get(logoutURL("id_token_hint", idToken, "post_logout_redirect_uri", afterLogout, "state", "s1"))
	assertLocation(t, res, afterLogout+"?state=s1")
	assertSignedIn(t, client, false)

	received.AssertSentCount(1)
	logout := passportoidctest.VerifyLogoutToken(t, client, received.Sent()[0].Data()["logout_token"].(string), clientID)
	if logout["sid"] != claims["sid"] || logout["sub"] != claims["sub"] {
		t.Errorf("the logout token is %v, want the ID token's sid and sub", logout)
	}
}

func TestPassportsOwnHooksStillRun(t *testing.T) {
	pkg := passport.New[User](func(cfg *passport.Config) {
		cfg.Hooks.Issuing = func(_ context.Context, issuance *passport.Issuance) error {
			issuance.Response["tenant"] = "acme"

			return nil
		}
	})
	client := newAppFor(t, passportoidc.New(pkg))
	_, tokens := connect(t, client, taylor(t, client), "openid")

	if tokens["tenant"] != "acme" || tokens["id_token"] == nil {
		t.Errorf("the token response is %v, want both hooks' members", tokens)
	}
}

func ptr[T any](value T) *T {
	return &value
}
