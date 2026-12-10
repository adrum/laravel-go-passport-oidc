package passportoidc_test

import (
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"go.laravel.com/laraveltest"
	"go.laravel.com/webtest"

	passportoidc "github.com/adrum/laravel-go-passport-oidc"
	"github.com/adrum/laravel-go-passport-oidc/passportoidctest"
	passport "github.com/reusserdesign/laravel-go-passport"
)

// signInWith signs user in with the methods amr and the acr.
func signInWith(t testing.TB, client *laraveltest.Client, user *User, acr string, amr ...string) {
	t.Helper()
	client.Post("/login", url.Values{"email": {user.Email}, "amr": {strings.Join(amr, ",")}, "acr": {acr}}).AssertOK()
}

// codeFlow approves uri on the client's signed-in browser and exchanges the
// code, returning the ID token's claims.
func codeFlow(t testing.TB, client *laraveltest.Client, clientID, uri string) map[string]any {
	t.Helper()
	code := authorize(t, client, uri)
	tokens := exchange(client, clientID, code).AssertOK().JSON[map[string]any]()

	return passportoidctest.VerifyIDToken(t, client, tokens["id_token"].(string), clientID)
}

// sentToLogIn reports whether the response sent the browser to the login
// page.
func sentToLogIn(res *webtest.Response) bool {
	location := res.Header.Get("Location")
	if len(res.Redirects) > 0 {
		location = res.Redirects[0].Header.Get("Location")
	}

	return strings.HasSuffix(location, "/login")
}

func TestIDTokensSayHowTheUserSignedIn(t *testing.T) {
	client := newApp(t, nil)
	user := taylor(t, client)
	signInWith(t, client, user, "urn:example:mfa", "pwd", "otp", "mfa")
	clientID := register(t, client)

	claims := codeFlow(t, client, clientID, authorizeURL(clientID, "openid"))
	if !slices.Equal(toStrings(claims["amr"]), []string{"pwd", "otp", "mfa"}) || claims["acr"] != "urn:example:mfa" {
		t.Errorf("the ID token says amr %v and acr %v", claims["amr"], claims["acr"])
	}

	metadata := client.Get("/.well-known/openid-configuration").AssertOK().JSON[map[string]any]()
	if !slices.Contains(toStrings(metadata["claims_supported"]), "amr") || !slices.Contains(toStrings(metadata["claims_supported"]), "acr") {
		t.Errorf("claims_supported is %v", metadata["claims_supported"])
	}
}

func TestIDTokensWithoutMethodsHaveNoAMR(t *testing.T) {
	client := newApp(t, nil)
	clientID, tokens := connect(t, client, taylor(t, client), "openid")
	claims := passportoidctest.VerifyIDToken(t, client, tokens["id_token"].(string), clientID)

	if _, ok := claims["amr"]; ok {
		t.Errorf("amr is %v", claims["amr"])
	}
	if _, ok := claims["acr"]; ok {
		t.Errorf("acr is %v", claims["acr"])
	}
}

func TestAnOldSignInIsAskedForAgainPastMaxAge(t *testing.T) {
	client := newApp(t, func(cfg *passportoidc.Config) { cfg.BackchannelLogout.Enabled = true })
	user := taylor(t, client)
	signInWith(t, client, user, "", "pwd")
	clientID := register(t, client)
	first := codeFlow(t, client, clientID, authorizeURL(clientID, "openid"))

	// Within max_age, the user goes straight on.
	fresh := codeFlow(t, client, clientID, authorizeURL(clientID, "openid", "max_age", "600"))
	if fresh["auth_time"] != first["auth_time"] {
		t.Errorf("a fresh sign-in changed auth_time from %v to %v", first["auth_time"], fresh["auth_time"])
	}

	client.Travel(15 * time.Minute)
	uri := authorizeURL(clientID, "openid", "max_age", "600")
	if res := client.Get(uri); !sentToLogIn(res) {
		t.Fatalf("an old sign-in wasn't sent to log in: %d %s", res.Status, res.Body)
	}
	client.Get("/home").AssertSee("Hello, guest")

	signInWith(t, client, user, "", "pwd", "otp")
	again := codeFlow(t, client, clientID, uri)
	if again["auth_time"].(float64) <= first["auth_time"].(float64) {
		t.Errorf("auth_time stayed %v after signing in again", again["auth_time"])
	}
	if again["sid"] != first["sid"] {
		t.Errorf("signing in again changed the sid from %v to %v", first["sid"], again["sid"])
	}
	if !slices.Equal(toStrings(again["amr"]), []string{"pwd", "otp"}) {
		t.Errorf("amr is %v", again["amr"])
	}
}

func TestMaxAgeZeroAsksForASignInOnce(t *testing.T) {
	client := newApp(t, nil)
	user := taylor(t, client)
	signIn(t, client, user)
	clientID := register(t, client)
	client.Travel(time.Second)

	uri := authorizeURL(clientID, "openid", "max_age", "0")
	if res := client.Get(uri); !sentToLogIn(res) {
		t.Fatalf("max_age=0 wasn't sent to log in: %d", res.Status)
	}
	// A login page that doesn't call Authenticated still counts as the
	// sign-in, rather than sending the user round again.
	client.Post("/login", url.Values{"email": {user.Email}}).AssertOK()
	client.Travel(time.Second)
	codeFlow(t, client, clientID, uri)
}

func TestAnOldSignInWithPromptNoneIsLoginRequired(t *testing.T) {
	client := newApp(t, nil)
	user := taylor(t, client)
	signIn(t, client, user)
	clientID := register(t, client)
	client.Travel(time.Hour)

	res := client.Get(authorizeURL(clientID, "openid", "max_age", "60", "prompt", "none"))
	if got := param(t, res, "error"); got != "login_required" {
		t.Fatalf("got %q", got)
	}
	if param(t, res, "state") != "xyz" {
		t.Errorf("the state is %q", param(t, res, "state"))
	}
	client.Get("/home").AssertSee("Hello, Taylor")
}

func TestACRValuesAskForAStrongerSignInOnce(t *testing.T) {
	client := newApp(t, nil)
	user := taylor(t, client)
	signInWith(t, client, user, "urn:example:pwd", "pwd")
	clientID := register(t, client)

	uri := authorizeURL(clientID, "openid", "acr_values", "urn:example:mfa urn:example:hwk")
	if res := client.Get(uri); !sentToLogIn(res) {
		t.Fatalf("a weaker acr wasn't sent to log in: %d", res.Status)
	}
	if requested := client.Get("/requested-acr").AssertOK().JSON[[]string](); !slices.Equal(requested, []string{"urn:example:mfa", "urn:example:hwk"}) {
		t.Errorf("the login page sees %v", requested)
	}

	// Asked once, whatever acr the user signs in with then is used.
	signInWith(t, client, user, "urn:example:pwd", "pwd")
	if requested := client.Get("/requested-acr").AssertOK().JSON[[]string](); len(requested) != 0 {
		t.Errorf("after signing in, the login page sees %v", requested)
	}
	claims := codeFlow(t, client, clientID, uri)
	if claims["acr"] != "urn:example:pwd" {
		t.Errorf("acr is %v", claims["acr"])
	}

	// One that's met goes straight on.
	signInWith(t, client, user, "urn:example:mfa", "pwd", "otp")
	if claims := codeFlow(t, client, clientID, uri); claims["acr"] != "urn:example:mfa" {
		t.Errorf("acr is %v", claims["acr"])
	}
}

func TestMaxAgeNeedsReauthenticate(t *testing.T) {
	client := newAppWith(t, passportoidc.New(passport.New[User]()), false)
	signIn(t, client, taylor(t, client))
	clientID := register(t, client)

	screen := client.WithHeader("X-Inertia", "true").Get(authorizeURL(clientID, "openid", "max_age", "60")).AssertOK()
	client.Post("/oauth/authorize", url.Values{"auth_token": {screen.Prop[string]("authToken")}}).AssertStatus(500)

	// Without them, nothing needs it.
	if param(t, client.Post("/oauth/authorize", url.Values{"auth_token": {client.WithHeader("X-Inertia", "true").Get(authorizeURL(clientID, "openid")).AssertOK().Prop[string]("authToken")}}), "code") == "" {
		t.Error("a request without max_age or acr_values wasn't approved")
	}
}

func TestASignInTheProviderDidntSeeDoesntMeetMaxAge(t *testing.T) {
	client := newApp(t, nil)
	user := taylor(t, client)
	signIn(t, client, user)
	clientID := register(t, client)
	client.Post("/forget-sign-in", nil).AssertOK()

	// Without max_age, the session is taken as it is.
	codeFlow(t, client, clientID, authorizeURL(clientID, "openid"))

	// With it, the time the provider first saw the session isn't a sign-in.
	client.Post("/forget-sign-in", nil).AssertOK()
	uri := authorizeURL(clientID, "openid", "max_age", "3600")
	if res := client.Get(uri); !sentToLogIn(res) {
		t.Fatalf("a sign-in the provider didn't see met max_age: %d", res.Status)
	}
	signIn(t, client, user)
	codeFlow(t, client, clientID, uri)
}

func TestOnlyARealAuthorizationRequestSignsTheUserOut(t *testing.T) {
	client := newApp(t, nil)
	user := taylor(t, client)
	signIn(t, client, user)
	clientID := register(t, client)
	client.Travel(time.Hour)

	for name, uri := range map[string]string{
		"an unknown client":           authorizeURL("9f3c0000-0000-0000-0000-000000000000", "openid", "max_age", "0"),
		"a malformed client":          authorizeURL("bogus", "openid", "max_age", "0"),
		"an unregistered redirect":    authorizeURL(clientID, "openid", "max_age", "0", "redirect_uri", "https://evil.example.com/callback"),
		"an unknown client's acr":     authorizeURL("bogus", "openid", "acr_values", "urn:example:mfa"),
		"prompt=none, unknown client": authorizeURL("bogus", "openid", "max_age", "0", "prompt", "none"),
	} {
		client.Get(uri)
		client.Get("/home").AssertSee("Hello, Taylor")
		if t.Failed() {
			t.Fatalf("%s signed the user out", name)
		}
	}
}

func TestPromptNoneShowsARegisteredClientAPageWhenAnyRedirectDomainIsAllowed(t *testing.T) {
	client := newApp(t, nil, laraveltestEnv("PASSPORT_REDIRECT_DOMAINS", "*"))
	signIn(t, client, taylor(t, client))
	clientID := register(t, client)
	client.Travel(time.Hour)

	res := client.WithoutRedirects().Get(authorizeURL(clientID, "openid", "max_age", "60", "prompt", "none")).AssertBadRequest()
	if location := res.Header.Get("Location"); location != "" {
		t.Errorf("login_required redirected to %s", location)
	}
	client.Get("/home").AssertSee("Hello, Taylor")
}
