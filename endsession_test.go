package passportoidc_test

import (
	"net/url"
	"strconv"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/webtest"

	passport "github.com/reusserdesign/laravel-go-passport"
	passportoidc "github.com/reusserdesign/laravel-go-passport-oidc"
	"github.com/reusserdesign/laravel-go-passport-oidc/passportoidctest"
)

const afterLogout = "https://claude.ai/signed-out"

func withEndSession(configure ...func(cfg *passportoidc.Config)) func(cfg *passportoidc.Config) {
	return func(cfg *passportoidc.Config) {
		cfg.EndSession.Enabled = true
		for _, change := range configure {
			change(cfg)
		}
	}
}

// relyingParty registers a client with afterLogout as its post-logout
// redirect URI, and signs user in, returning the client's ID and an ID token
// to hint with.
func relyingParty(t testing.TB, client *laraveltest.Client, user *User) (string, string) {
	t.Helper()
	signIn(t, client, user)
	clientID := register(t, client)
	settings := &passportoidc.ClientSettings{ID: findClient(t, client, clientID).ID, PostLogoutRedirectURIs: db.NewJSON([]string{afterLogout})}
	if err := passportoidc.SaveClientSettings(client.Context(), settings); err != nil {
		t.Fatal(err)
	}

	return clientID, passportoidctest.IDToken(t, client, findClient(t, client, clientID), user, "openid")
}

func logoutURL(values ...string) string {
	query := url.Values{}
	for i := 0; i+1 < len(values); i += 2 {
		query.Set(values[i], values[i+1])
	}

	return "/oauth/logout?" + query.Encode()
}

func assertSignedIn(t testing.TB, client *laraveltest.Client, signedIn bool) {
	t.Helper()
	body := client.Get("/home").AssertOK().Body
	if got := string(body) != "Hello, guest"; got != signedIn {
		t.Errorf("signed in is %v, want %v: %s", got, signedIn, body)
	}
}

func assertLocation(t testing.TB, res *webtest.Response, want string) {
	t.Helper()
	res.AssertFound()
	if got := res.Header.Get("Location"); got != want {
		t.Errorf("the logout redirects to %q, want %q", got, want)
	}
}

func TestAVerifiedHintLogsOutAndReturnsToTheClient(t *testing.T) {
	client := newApp(t, withEndSession())
	user := taylor(t, client)
	_, hint := relyingParty(t, client, user)

	res := client.WithoutRedirects().Get(logoutURL("id_token_hint", hint, "post_logout_redirect_uri", afterLogout, "state", "abc"))

	assertLocation(t, res, afterLogout+"?state=abc")
	assertSignedIn(t, client, false)
}

func TestARelyingPartyMayPostTheLogoutWithoutACSRFToken(t *testing.T) {
	client := newApp(t, withEndSession())
	user := taylor(t, client)
	_, hint := relyingParty(t, client, user)

	res := client.WithoutRedirects().WithHeader("Sec-Fetch-Site", "cross-site").
		Post("/oauth/logout", url.Values{"id_token_hint": {hint}, "post_logout_redirect_uri": {afterLogout}})

	assertLocation(t, res, afterLogout)
	assertSignedIn(t, client, false)
}

func TestAnExpiredHintStillNamesTheClient(t *testing.T) {
	client := newApp(t, withEndSession())
	user := taylor(t, client)
	_, hint := relyingParty(t, client, user)
	client.Travel(3 * time.Hour)
	signIn(t, client, user)

	assertLocation(t, client.WithoutRedirects().Get(logoutURL("id_token_hint", hint, "post_logout_redirect_uri", afterLogout)), afterLogout)
}

func TestAnUnregisteredRedirectFallsBackToTheDefault(t *testing.T) {
	client := newApp(t, withEndSession(func(cfg *passportoidc.Config) { cfg.EndSession.DefaultRedirect = "/goodbye" }))
	user := taylor(t, client)
	_, hint := relyingParty(t, client, user)

	for _, uri := range []string{"https://claude.ai/signed-out/", "https://claude.ai.attacker.test/signed-out", "https://attacker.test"} {
		signIn(t, client, user)
		res := client.WithoutRedirects().Get(logoutURL("id_token_hint", hint, "post_logout_redirect_uri", uri, "state", "abc"))
		assertLocation(t, res, "/goodbye")
		assertSignedIn(t, client, false)
	}
}

func TestAHintForAnotherUserMustBeConfirmed(t *testing.T) {
	client := newApp(t, withEndSession())
	user := taylor(t, client)
	clientID, _ := relyingParty(t, client, user)
	other := createUser(t, client, User{Name: "Abigail Otwell", Email: "abigail@example.com"})
	hint := passportoidctest.IDToken(t, client, findClient(t, client, clientID), other, "openid")

	client.WithHeader("X-Inertia", "true").Get(logoutURL("id_token_hint", hint)).AssertOK().
		AssertInertia("oauth/logout").
		AssertProp("client.name", "Claude")
	assertSignedIn(t, client, true)
}

func TestWithoutAHintTheUserConfirms(t *testing.T) {
	client := newApp(t, withEndSession(func(cfg *passportoidc.Config) { cfg.EndSession.RequireIDTokenHint = false }))
	user := taylor(t, client)
	clientID, _ := relyingParty(t, client, user)

	// Another site's <img src> ends nothing by itself.
	screen := client.WithHeader("X-Inertia", "true").
		Get(logoutURL("client_id", clientID, "post_logout_redirect_uri", afterLogout, "state", "abc")).AssertOK().
		AssertInertia("oauth/logout").
		AssertProp("client.id", clientID).
		AssertProp("confirmUrl", "http://localhost/oauth/logout")
	assertSignedIn(t, client, true)

	// The confirmed logout is the one shown, whatever the form says.
	res := client.WithoutRedirects().Post("/oauth/logout", url.Values{
		"confirmation":             {screen.Prop[string]("confirmation")},
		"post_logout_redirect_uri": {"https://attacker.test"},
	})
	assertLocation(t, res, afterLogout+"?state=abc")
	assertSignedIn(t, client, false)
}

func TestAConfirmationWorksOnce(t *testing.T) {
	client := newApp(t, withEndSession())
	user := taylor(t, client)
	relyingParty(t, client, user)

	confirmation := client.WithHeader("X-Inertia", "true").Get(logoutURL()).AssertOK().Prop[string]("confirmation")
	client.WithHeader("X-Inertia", "true").Post("/oauth/logout", url.Values{"confirmation": {"wrong"}}).AssertOK().
		AssertInertia("oauth/logout")
	assertSignedIn(t, client, true)

	// The wrong guess spent the parked logout, so the right token is stale.
	client.WithHeader("X-Inertia", "true").Post("/oauth/logout", url.Values{"confirmation": {confirmation}}).AssertOK().
		AssertInertia("oauth/logout")
	assertSignedIn(t, client, true)
}

func TestAForgedHintNamesNoClient(t *testing.T) {
	client := newApp(t, withEndSession(func(cfg *passportoidc.Config) { cfg.EndSession.Confirm = passportoidc.ConfirmNever }))
	user := taylor(t, client)
	clientID, hint := relyingParty(t, client, user)
	forged := hint[:len(hint)-4] + "AAAA"

	res := client.WithoutRedirects().Get(logoutURL("id_token_hint", forged, "client_id", clientID, "post_logout_redirect_uri", afterLogout))

	assertLocation(t, res, "/")
	assertSignedIn(t, client, false)
}

func TestAHintFromAnotherIssuerIsRefused(t *testing.T) {
	client := newApp(t, withEndSession())
	user := taylor(t, client)
	clientID, _ := relyingParty(t, client, user)
	keys, err := passport.From(client.Context()).Keys()
	if err != nil {
		t.Fatal(err)
	}
	// Signed with the right key, but for another issuer.
	hint, err := keys.Sign(map[string]any{"iss": "https://id.example.com", "aud": clientID, "sub": strconv.FormatInt(user.ID, 10), "exp": client.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}

	client.WithHeader("X-Inertia", "true").Get(logoutURL("id_token_hint", hint, "post_logout_redirect_uri", afterLogout)).AssertOK().
		AssertInertia("oauth/logout").
		AssertProp("client", nil)
	assertSignedIn(t, client, true)
}

func TestClientIDAloneNeedsTheSettingToRedirect(t *testing.T) {
	client := newApp(t, withEndSession(func(cfg *passportoidc.Config) { cfg.EndSession.Confirm = passportoidc.ConfirmNever }))
	user := taylor(t, client)
	clientID, _ := relyingParty(t, client, user)

	assertLocation(t, client.WithoutRedirects().Get(logoutURL("client_id", clientID, "post_logout_redirect_uri", afterLogout)), "/")
}

func TestAGuestIsNotAsked(t *testing.T) {
	client := newApp(t, withEndSession())

	assertLocation(t, client.WithoutRedirects().Get(logoutURL()), "/")
}

func TestConfirmAlwaysAsksEvenWithAVerifiedHint(t *testing.T) {
	client := newApp(t, withEndSession(func(cfg *passportoidc.Config) { cfg.EndSession.Confirm = passportoidc.ConfirmAlways }))
	user := taylor(t, client)
	_, hint := relyingParty(t, client, user)

	client.WithHeader("X-Inertia", "true").Get(logoutURL("id_token_hint", hint)).AssertOK().AssertInertia("oauth/logout")
	assertSignedIn(t, client, true)
}

func TestTheEndSessionPathIsConfigurable(t *testing.T) {
	client := newApp(t, nil, laraveltestEnv("OIDC_END_SESSION", "true", "OIDC_END_SESSION_PATH", "/sso/logout"))

	assertLocation(t, client.WithoutRedirects().Get("/sso/logout"), "/")
	client.Get("/.well-known/openid-configuration").AssertJSONPath("end_session_endpoint", "http://localhost/sso/logout")
}
