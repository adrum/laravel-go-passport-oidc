package passportoidc_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"

	"go.laravel.com/httpclienttest"
	"go.laravel.com/laraveltest"

	passportoidc "github.com/reusserdesign/laravel-go-passport-oidc"
	"github.com/reusserdesign/laravel-go-passport-oidc/passportoidctest"
)

const logoutURI = "https://rp.example.com/backchannel-logout"

func withBackchannel(configure ...func(cfg *passportoidc.Config)) func(cfg *passportoidc.Config) {
	return func(cfg *passportoidc.Config) {
		cfg.BackchannelLogout.Enabled = true
		cfg.EndSession.Enabled = true
		cfg.EndSession.Confirm = passportoidc.ConfirmNever
		for _, change := range configure {
			change(cfg)
		}
	}
}

// listening registers a client that takes logout tokens at uri, and has it
// connect for user, returning its ID and its ID token's claims.
func listening(t testing.TB, client *laraveltest.Client, user *User, uri string) (string, map[string]any) {
	t.Helper()
	clientID := register(t, client)
	settings := &passportoidc.ClientSettings{ID: findClient(t, client, clientID).ID, BackchannelLogoutURI: &uri, BackchannelLogoutSessionRequired: true}
	if err := passportoidc.SaveClientSettings(client.Context(), settings); err != nil {
		t.Fatal(err)
	}
	code := authorize(t, client, authorizeURL(clientID, "openid", "nonce", nonce))
	tokens := exchange(client, clientID, code).AssertOK().JSON[map[string]any]()

	return clientID, passportoidctest.VerifyIDToken(t, client, tokens["id_token"].(string), clientID)
}

func TestLoggingOutTellsTheRelyingPartiesInTheSession(t *testing.T) {
	client := newApp(t, withBackchannel())
	received := httpclienttest.New(client).PreventStrayRequests().Respond("rp.example.com/*", httpclienttest.Status(http.StatusOK))
	user := taylor(t, client)
	signIn(t, client, user)

	first, claims := listening(t, client, user, logoutURI)
	second, secondClaims := listening(t, client, user, logoutURI+"?rp=2")
	// A client that registered nothing wants nothing.
	silent := register(t, client)
	authorize(t, client, authorizeURL(silent, "openid"))
	sid, _ := claims["sid"].(string)
	if sid == "" || secondClaims["sid"] != sid {
		t.Fatalf("the ID tokens' sids are %v and %v, want one session's", claims["sid"], secondClaims["sid"])
	}
	client.AssertDatabaseCount("oidc_session_clients", 2)

	client.Post("/logout", nil).AssertOK()

	received.AssertSentCount(2)
	for i, clientID := range []string{first, second} {
		req := received.Sent()[i]
		if req.Method != http.MethodPost || !req.HasHeader("Cache-Control", "no-cache, no-store") || !req.HasHeader("Pragma", "no-cache") {
			t.Errorf("the logout token was sent as %s with %v", req.Method, req.Header)
		}
		token := passportoidctest.VerifyLogoutToken(t, client, req.Data()["logout_token"].(string), clientID)
		if token["sid"] != sid || token["sub"] != strconv.FormatInt(user.ID, 10) {
			t.Errorf("the logout token is %v, want the session's sid and the user", token)
		}
		if exp, iat := token["exp"].(float64), token["iat"].(float64); exp-iat != 120 {
			t.Errorf("the logout token lasts %v seconds, want 120", exp-iat)
		}
	}
	client.AssertDatabaseCount("oidc_session_clients", 0)
	assertSignedIn(t, client, false)
}

func TestTheEndSessionEndpointTellsTheRelyingPartiesToo(t *testing.T) {
	client := newApp(t, withBackchannel())
	received := httpclienttest.New(client).PreventStrayRequests().Respond("rp.example.com/*", httpclienttest.Status(http.StatusOK))
	user := taylor(t, client)
	signIn(t, client, user)
	clientID, claims := listening(t, client, user, logoutURI)

	client.WithoutRedirects().Get(logoutURL()).AssertFound()

	received.AssertSentCount(1)
	token := passportoidctest.VerifyLogoutToken(t, client, received.Sent()[0].Data()["logout_token"].(string), clientID)
	if token["sid"] != claims["sid"] {
		t.Errorf("the logout token's sid is %v, want %v", token["sid"], claims["sid"])
	}
}

func TestOnlyTheSessionThatEndedIsReported(t *testing.T) {
	client := newApp(t, withBackchannel())
	received := httpclienttest.New(client).PreventStrayRequests().Respond("rp.example.com/*", httpclienttest.Status(http.StatusOK))
	user := taylor(t, client)
	signIn(t, client, user)
	_, laptop := listening(t, client, user, logoutURI)

	phone := client.NewBrowser()
	signIn(t, phone, user)
	_, other := listening(t, phone, user, logoutURI)
	if laptop["sid"] == other["sid"] {
		t.Fatal("two browsers share a sid")
	}

	phone.Post("/logout", nil).AssertOK()

	received.AssertSentCount(1)
	if token := passportoidctest.VerifyLogoutToken(t, client, received.Sent()[0].Data()["logout_token"].(string), ""); token["sid"] != other["sid"] {
		t.Errorf("the phone's logout named %v", token["sid"])
	}
	assertSignedIn(t, client, true)
	client.AssertDatabaseCount("oidc_session_clients", 1)
}

func TestSigningInAgainKeepsTheSessionsSid(t *testing.T) {
	client := newApp(t, withBackchannel())
	user := taylor(t, client)
	signIn(t, client, user)
	_, before := listening(t, client, user, logoutURI)
	client.Travel(10 * time.Minute)
	signIn(t, client, user)
	_, after := listening(t, client, user, logoutURI)

	if before["sid"] != after["sid"] {
		t.Errorf("the sid changed from %v to %v", before["sid"], after["sid"])
	}
	if after["auth_time"].(float64)-before["auth_time"].(float64) != 600 {
		t.Errorf("auth_time went from %v to %v, want the second sign-in", before["auth_time"], after["auth_time"])
	}
}

func TestLogoutTokensCanLeaveOutTheSubject(t *testing.T) {
	client := newApp(t, withBackchannel(func(cfg *passportoidc.Config) { cfg.BackchannelLogout.IncludeSubject = false }))
	received := httpclienttest.New(client).Respond("rp.example.com/*", httpclienttest.Status(http.StatusOK))
	user := taylor(t, client)
	signIn(t, client, user)
	listening(t, client, user, logoutURI)

	client.Post("/logout", nil).AssertOK()

	token := passportoidctest.VerifyLogoutToken(t, client, received.Sent()[0].Data()["logout_token"].(string), "")
	if _, ok := token["sub"]; ok {
		t.Errorf("the logout token has a sub: %v", token)
	}
}

func TestWithoutBackchannelLogoutThereIsNoSid(t *testing.T) {
	client := newApp(t, withEndSession())
	received := httpclienttest.New(client)
	user := taylor(t, client)
	signIn(t, client, user)
	_, claims := listening(t, client, user, logoutURI)

	if _, ok := claims["sid"]; ok {
		t.Errorf("the ID token has a sid with back-channel logout off: %v", claims)
	}
	client.Post("/logout", nil).AssertOK()

	received.AssertNothingSent()
	client.AssertDatabaseCount("oidc_session_clients", 0)
}

func TestARefusedDeliveryFailsTheJobForARetry(t *testing.T) {
	client := newApp(t, withBackchannel())
	httpclienttest.New(client).
		Respond("rp.example.com/down", httpclienttest.Status(http.StatusServiceUnavailable)).
		Respond("rp.example.com/moved", httpclienttest.Status(http.StatusFound).WithHeader("Location", "https://elsewhere.example.com")).
		Respond("rp.example.com/up", httpclienttest.Status(http.StatusOK))

	client.Attempt(passportoidc.SendLogoutToken{URI: "https://rp.example.com/down", LogoutToken: "t", ClientID: "c"}).AssertFailed()
	// A redirect isn't followed, so the token isn't delivered.
	client.Attempt(passportoidc.SendLogoutToken{URI: "https://rp.example.com/moved", LogoutToken: "t", ClientID: "c"}).AssertFailed()
	client.Attempt(passportoidc.SendLogoutToken{URI: "https://rp.example.com/up", LogoutToken: "t", ClientID: "c"}).AssertSucceeded()

	options := passportoidc.SendLogoutToken{}.JobOptions()
	if options.Tries != 4 || len(options.Backoff) != 3 || options.Backoff[2] != 45*time.Second {
		t.Errorf("the job's options are %+v", options)
	}
}

// relyingPartyServer is a relying party's back-channel logout endpoint.
type relyingPartyServer struct {
	*httptest.Server
	mu       sync.Mutex
	received []*http.Request
	bodies   []url.Values
}

func newRelyingPartyServer(t testing.TB, status int) *relyingPartyServer {
	rp := &relyingPartyServer{}
	rp.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(body))
		rp.mu.Lock()
		rp.received = append(rp.received, r)
		rp.bodies = append(rp.bodies, form)
		rp.mu.Unlock()
		if status == http.StatusFound {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)

			return
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(rp.Close)

	return rp
}

func TestALogoutTokenReachesARealEndpoint(t *testing.T) {
	rp := newRelyingPartyServer(t, http.StatusOK)
	client := newApp(t, withBackchannel(func(cfg *passportoidc.Config) {
		cfg.BackchannelLogout.AllowPrivateHosts = true
		cfg.BackchannelLogout.Transport = rp.Client().Transport.(*http.Transport)
	}))
	user := taylor(t, client)
	signIn(t, client, user)
	clientID, claims := listening(t, client, user, rp.URL+"/logout")

	client.Post("/logout", nil).AssertOK()

	if len(rp.received) != 1 {
		t.Fatalf("the relying party received %d requests", len(rp.received))
	}
	if got := rp.received[0].Header.Get("Content-Type"); got != "application/x-www-form-urlencoded" {
		t.Errorf("the logout token came as %s", got)
	}
	token := passportoidctest.VerifyLogoutToken(t, client, rp.bodies[0].Get("logout_token"), clientID)
	if token["sid"] != claims["sid"] {
		t.Errorf("the logout token's sid is %v", token["sid"])
	}
}

func TestARealEndpointsRedirectIsNotFollowed(t *testing.T) {
	rp := newRelyingPartyServer(t, http.StatusFound)
	client := newApp(t, withBackchannel(func(cfg *passportoidc.Config) {
		cfg.BackchannelLogout.AllowPrivateHosts = true
		cfg.BackchannelLogout.Transport = rp.Client().Transport.(*http.Transport)
	}))

	client.Attempt(passportoidc.SendLogoutToken{URI: rp.URL + "/logout", LogoutToken: "t", ClientID: "c"}).AssertFailed()
	if len(rp.received) != 1 {
		t.Errorf("the relying party received %d requests, want the one that redirected", len(rp.received))
	}
}

func TestPrivateAddressesGetNoLogoutTokens(t *testing.T) {
	rp := newRelyingPartyServer(t, http.StatusOK)
	client := newApp(t, withBackchannel(func(cfg *passportoidc.Config) {
		cfg.BackchannelLogout.Transport = rp.Client().Transport.(*http.Transport)
	}))

	// The relying party listens on loopback, which isn't public: the job
	// gives up at once rather than retrying.
	client.Attempt(passportoidc.SendLogoutToken{URI: rp.URL + "/logout", LogoutToken: "t", ClientID: "c"}).AssertDeleted()
	if len(rp.received) != 0 {
		t.Errorf("the relying party received %d requests", len(rp.received))
	}
}

func TestPruningDropsExpiredSessionsAndCodes(t *testing.T) {
	client := newApp(t, withBackchannel())
	httpclienttest.New(client)
	user := taylor(t, client)
	signIn(t, client, user)
	listening(t, client, user, logoutURI)
	// A code approved but never exchanged.
	unexchanged := register(t, client)
	authorize(t, client, authorizeURL(unexchanged, "openid"))
	client.AssertDatabaseCount("oidc_authorizations", 1)

	client.Command("oidc:prune").AssertSuccessful()
	client.AssertDatabaseCount("oidc_session_clients", 1).AssertDatabaseCount("oidc_authorizations", 1)

	client.Travel(5 * time.Hour)
	client.Command("oidc:prune").AssertSuccessful()
	client.AssertDatabaseCount("oidc_session_clients", 0).AssertDatabaseCount("oidc_authorizations", 0)

	// Passport prunes registered clients without a live token.
	client.AssertDatabaseCount("oidc_clients", 1)
	// Past its refresh token's 60 days.
	client.Travel(61 * 24 * time.Hour)
	client.Command("passport:prune-clients --force").AssertSuccessful()
	client.Command("oidc:prune").AssertSuccessful()
	client.AssertDatabaseCount("oidc_clients", 0)
}

func TestPruningTakesHours(t *testing.T) {
	client := newApp(t, withBackchannel())
	user := taylor(t, client)
	signIn(t, client, user)
	listening(t, client, user, logoutURI)

	client.Travel(2 * time.Hour)
	client.Command("oidc:prune --hours=3").AssertSuccessful()
	client.AssertDatabaseCount("oidc_session_clients", 1)
	client.Command("oidc:prune --hours=1").AssertSuccessful()
	client.AssertDatabaseCount("oidc_session_clients", 0)
}
