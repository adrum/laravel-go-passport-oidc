package passportoidc_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/eventtest"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/webtest"

	passportoidc "github.com/adrum/laravel-go-passport-oidc"
	passport "github.com/reusserdesign/laravel-go-passport"
)

const (
	idjagSecret   = "s3cret-s3cret-s3cret"
	idjagAudience = "https://as.example.com"
	idjagResource = "https://as.example.com/mcp"
)

// idjagPolicy allows every exchange for the client "hub-at-target", with
// the scopes asked for, for two minutes, adding the user's email, unless a
// test replaces it.
var idjagPolicy passportoidc.IDJAGPolicy = func(_ context.Context, request passportoidc.IDJAGRequest) (passportoidc.IDJAGDecision, error) {
	user := request.User.(*User)

	return passportoidc.AllowIDJAG("hub-at-target", request.Scopes, 2*time.Minute, passportoidc.Claims{
		"email":          user.Email,
		"email_verified": true,
	}), nil
}

// newIDJAGApp builds a host application that issues ID-JAGs with policy.
func newIDJAGApp(t testing.TB, policy passportoidc.IDJAGPolicy) *laraveltest.Client {
	t.Helper()

	return newApp(t, func(cfg *passportoidc.Config) {
		cfg.TokenExchange.IDJAG.Enabled = true
		cfg.TokenExchange.IDJAG.Policy = policy
	})
}

// idjagClient creates a client that may exchange ID tokens, confidential
// unless public is set.
func idjagClient(t testing.TB, client *laraveltest.Client, public bool, grants ...string) *passport.Client {
	t.Helper()
	if grants == nil {
		grants = []string{"authorization_code", "refresh_token", passportoidc.GrantTypeTokenExchange}
	}
	record := passport.Client{
		Name:         "Hub",
		GrantTypes:   db.NewJSON(grants),
		RedirectURIs: db.NewJSON([]string{redirectURI}),
	}
	if !public {
		hashed, err := hash.Make(client.Context(), idjagSecret)
		if err != nil {
			t.Fatal(err)
		}
		record.Secret = &hashed
	}
	if err := model.Create(client.Context(), &record); err != nil {
		t.Fatal(err)
	}

	return &record
}

func idToken(t testing.TB, client *laraveltest.Client, oauthClient *passport.Client, user *User) string {
	t.Helper()
	token, err := passportoidc.IssueIDToken(client.Context(), oauthClient, user.ID, "openid")
	if err != nil {
		t.Fatal(err)
	}

	return token
}

func idjagRequest(subjectToken string, extra ...string) url.Values {
	form := url.Values{
		"grant_type":           {passportoidc.GrantTypeTokenExchange},
		"requested_token_type": {passportoidc.TokenTypeIDJAG},
		"subject_token":        {subjectToken},
		"subject_token_type":   {passportoidc.TokenTypeIDToken},
		"audience":             {idjagAudience},
		"resource":             {idjagResource},
		"scope":                {"mcp:read mcp:write"},
	}
	for i := 0; i+1 < len(extra); i += 2 {
		if extra[i+1] == "" {
			form.Del(extra[i])
		} else {
			form.Set(extra[i], extra[i+1])
		}
	}

	return form
}

// exchangeIDToken posts a token exchange request as oauthClient, with its
// secret in HTTP Basic unless it's public.
func exchangeIDToken(client *laraveltest.Client, oauthClient *passport.Client, form url.Values) *webtest.Response {
	browser := client.NewBrowser()
	if oauthClient.Confidential() {
		credentials := base64.StdEncoding.EncodeToString([]byte(oauthClient.ID.String() + ":" + idjagSecret))
		browser = browser.WithHeader("Authorization", "Basic "+credentials)
	} else {
		form.Set("client_id", oauthClient.ID.String())
	}

	return browser.Post("/oauth/token", form)
}

// verifyIDJAG checks an ID-JAG's signature and header, returning its
// claims.
func verifyIDJAG(t testing.TB, client *laraveltest.Client, token string) map[string]any {
	t.Helper()
	keys, err := passport.From(client.Context()).Keys()
	if err != nil {
		t.Fatal(err)
	}
	claims, ok := keys.Verify(token, client.Now().Unix())
	if !ok {
		t.Fatalf("the ID-JAG doesn't verify: %s", token)
	}
	header, _, _ := strings.Cut(token, ".")
	data, _ := base64.RawURLEncoding.DecodeString(header)
	var fields map[string]string
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	if fields["typ"] != passportoidc.IDJAGType || fields["kid"] != keys.KID() || fields["alg"] != "RS256" {
		t.Errorf("the ID-JAG's header is %v", fields)
	}

	return claims
}

func TestAnIDTokenIsExchangedForAnIDJAG(t *testing.T) {
	client := newIDJAGApp(t, idjagPolicy)
	events := eventtest.New(client, eventtest.Only(passportoidc.IDJAGIssued{}))
	user := taylor(t, client)
	hub := idjagClient(t, client, false)

	res := exchangeIDToken(client, hub, idjagRequest(idToken(t, client, hub, user))).AssertOK()
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control is %q", res.Header.Get("Cache-Control"))
	}
	answer := res.JSON[map[string]any]()
	if answer["issued_token_type"] != passportoidc.TokenTypeIDJAG || answer["token_type"] != "N_A" || answer["expires_in"] != float64(120) {
		t.Errorf("the answer is %v", answer)
	}
	if _, echoed := answer["scope"]; echoed {
		t.Errorf("the scope granted as asked was echoed: %v", answer["scope"])
	}

	claims := verifyIDJAG(t, client, answer["access_token"].(string))
	want := map[string]any{
		"iss":            passport.From(client.Context()).Issuer(),
		"sub":            strconv.FormatInt(user.ID, 10),
		"aud":            idjagAudience,
		"client_id":      "hub-at-target",
		"resource":       idjagResource,
		"scope":          "mcp:read mcp:write",
		"email":          "taylor@example.com",
		"email_verified": true,
	}
	for name, value := range want {
		if claims[name] != value {
			t.Errorf("%s is %v, want %v", name, claims[name], value)
		}
	}
	if exp, iat := claims["exp"].(float64), claims["iat"].(float64); exp-iat != 120 {
		t.Errorf("the ID-JAG lasts %v seconds", exp-iat)
	}
	jti, _ := claims["jti"].(string)
	if len(jti) != 40 {
		t.Errorf("jti is %q", jti)
	}

	issued := events.Dispatched[passportoidc.IDJAGIssued]()
	if len(issued) != 1 || issued[0].JTI != jti || issued[0].UserID != user.AuthIdentifier() || issued[0].TargetClientID != "hub-at-target" || issued[0].ClientID != hub.ID.String() {
		t.Errorf("IDJAGIssued was %+v", issued)
	}
}

func TestAnIDJAGCarriesHowTheUserSignedIn(t *testing.T) {
	client := newIDJAGApp(t, idjagPolicy)
	user := taylor(t, client)
	hub := idjagClient(t, client, false)

	// The code flow, which other grants still take through Passport.
	signInWith(t, client, user, "urn:example:mfa", "pwd", "otp")
	code := authorize(t, client, authorizeURL(hub.ID.String(), "openid"))
	credentials := base64.StdEncoding.EncodeToString([]byte(hub.ID.String() + ":" + idjagSecret))
	tokens := client.NewBrowser().WithHeader("Authorization", "Basic "+credentials).Post("/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}).AssertOK().JSON[map[string]any]()

	answer := exchangeIDToken(client, hub, idjagRequest(tokens["id_token"].(string))).AssertOK().JSON[map[string]any]()
	claims := verifyIDJAG(t, client, answer["access_token"].(string))
	if _, ok := claims["auth_time"].(float64); !ok {
		t.Errorf("the ID-JAG has no auth_time: %v", claims)
	}
	if !slices.Equal(toStrings(claims["amr"]), []string{"pwd", "otp"}) || claims["acr"] != "urn:example:mfa" {
		t.Errorf("the ID-JAG says amr %v and acr %v", claims["amr"], claims["acr"])
	}
}

func TestDiscoveryNamesTheTokenExchange(t *testing.T) {
	client := newIDJAGApp(t, idjagPolicy)
	metadata := client.Get("/.well-known/openid-configuration").AssertOK().JSON[map[string]any]()

	if !slices.Contains(toStrings(metadata["grant_types_supported"]), passportoidc.GrantTypeTokenExchange) ||
		!slices.Contains(toStrings(metadata["grant_types_supported"]), "authorization_code") {
		t.Errorf("grant_types_supported is %v", metadata["grant_types_supported"])
	}
	if !slices.Equal(toStrings(metadata["identity_chaining_requested_token_types_supported"]), []string{passportoidc.TokenTypeIDJAG}) {
		t.Errorf("identity_chaining_requested_token_types_supported is %v", metadata["identity_chaining_requested_token_types_supported"])
	}

	rfc8414 := client.Get("/.well-known/oauth-authorization-server").AssertOK().JSON[map[string]any]()
	if !slices.Contains(toStrings(rfc8414["grant_types_supported"]), passportoidc.GrantTypeTokenExchange) || rfc8414["identity_chaining_requested_token_types_supported"] == nil {
		t.Errorf("the authorization server metadata is %v", rfc8414)
	}

	off := newApp(t, nil).Get("/.well-known/openid-configuration").AssertOK().JSON[map[string]any]()
	if slices.Contains(toStrings(off["grant_types_supported"]), passportoidc.GrantTypeTokenExchange) || off["identity_chaining_requested_token_types_supported"] != nil {
		t.Errorf("discovery names the token exchange while it's off: %v", off)
	}
}

func TestTheTokenExchangeIsOffUnlessEnabled(t *testing.T) {
	client := newApp(t, nil)
	user := taylor(t, client)
	hub := idjagClient(t, client, false)

	exchangeIDToken(client, hub, idjagRequest(idToken(t, client, hub, user))).
		AssertStatus(400).AssertJSONPath("error", "unsupported_grant_type")
}

func TestTheTokenExchangeRefusesBadRequests(t *testing.T) {
	client := newIDJAGApp(t, idjagPolicy)
	user := taylor(t, client)
	hub := idjagClient(t, client, false)
	other := idjagClient(t, client, false)
	good := idToken(t, client, hub, user)
	userID := user.AuthIdentifier()
	access, err := passport.IssueToken(client.Context(), hub, &userID, "openid")
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name   string
		form   url.Values
		status int
		error  string
	}{
		{"another requested token type", idjagRequest(good, "requested_token_type", "urn:ietf:params:oauth:token-type:access_token"), 400, "invalid_request"},
		{"no subject token type", idjagRequest(good, "subject_token_type", ""), 400, "invalid_request"},
		{"no subject token", idjagRequest(""), 400, "invalid_request"},
		{"no audience", idjagRequest(good, "audience", ""), 400, "invalid_request"},
		{"an ID token for another client", idjagRequest(idToken(t, client, other, user)), 400, "invalid_grant"},
		{"an access token", idjagRequest(access), 400, "invalid_grant"},
		{"a tampered ID token", idjagRequest(good[:len(good)-4] + "AAAA"), 400, "invalid_grant"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			exchangeIDToken(client, hub, c.form).AssertStatus(c.status).AssertJSONPath("error", c.error)
		})
	}
}

func TestTheTokenExchangeChecksTheClient(t *testing.T) {
	client := newIDJAGApp(t, idjagPolicy)
	user := taylor(t, client)

	withoutGrant := idjagClient(t, client, false, "authorization_code")
	exchangeIDToken(client, withoutGrant, idjagRequest(idToken(t, client, withoutGrant, user))).
		AssertStatus(400).AssertJSONPath("error", "unauthorized_client")

	public := idjagClient(t, client, true)
	exchangeIDToken(client, public, idjagRequest(idToken(t, client, public, user))).
		AssertStatus(400).AssertJSONPath("error", "unauthorized_client")

	hub := idjagClient(t, client, false)
	credentials := base64.StdEncoding.EncodeToString([]byte(hub.ID.String() + ":wrong"))
	res := client.NewBrowser().WithHeader("Authorization", "Basic "+credentials).
		Post("/oauth/token", idjagRequest(idToken(t, client, hub, user))).
		AssertStatus(401).AssertJSONPath("error", "invalid_client")
	if res.Header.Get("WWW-Authenticate") == "" {
		t.Error("a failed Basic authentication doesn't ask for credentials")
	}
}

func TestWrongSecretsAreLimitedForEachIPv6Network(t *testing.T) {
	client := newIDJAGApp(t, idjagPolicy)
	user := taylor(t, client)
	hub := idjagClient(t, client, false)
	credentials := base64.StdEncoding.EncodeToString([]byte(hub.ID.String() + ":wrong"))
	exchange := func(ip string) *webtest.Response {
		return client.NewBrowser().WithIP(ip).WithHeader("Authorization", "Basic "+credentials).
			Post("/oauth/token", idjagRequest(idToken(t, client, hub, user)))
	}

	// Rotating through the addresses of one /64 doesn't buy more guesses.
	for i := range 10 {
		exchange("2001:db8:1:2::" + strconv.Itoa(i+1)).AssertStatus(401)
	}
	exchange("2001:db8:1:2:ffff::1").AssertStatus(429).AssertJSONPath("error", "invalid_client")
	// Another network has its own limit.
	exchange("2001:db8:1:3::1").AssertStatus(401)
}

func TestAPublicClientMayExchangeWhenAllowed(t *testing.T) {
	client := newApp(t, func(cfg *passportoidc.Config) {
		cfg.TokenExchange.IDJAG.Enabled = true
		cfg.TokenExchange.IDJAG.Policy = idjagPolicy
		cfg.TokenExchange.IDJAG.RequireConfidentialClient = false
	})
	user := taylor(t, client)
	public := idjagClient(t, client, true)

	exchangeIDToken(client, public, idjagRequest(idToken(t, client, public, user))).AssertOK()
}

func TestTheTokenExchangeAllowsLeewayOnExpiry(t *testing.T) {
	client := newIDJAGApp(t, idjagPolicy)
	user := taylor(t, client)
	hub := idjagClient(t, client, false)
	token := idToken(t, client, hub, user)

	client.Travel(time.Hour + 30*time.Second)
	exchangeIDToken(client, hub, idjagRequest(token)).AssertOK()
	client.Travel(time.Minute)
	exchangeIDToken(client, hub, idjagRequest(token)).AssertStatus(400).AssertJSONPath("error", "invalid_grant")
}

func TestTheTokenExchangeChecksTheUser(t *testing.T) {
	client := newIDJAGApp(t, idjagPolicy)
	blocked := createUser(t, client, User{Name: "Blocked User", Email: "blocked@example.com"})
	hub := idjagClient(t, client, false)

	exchangeIDToken(client, hub, idjagRequest(idToken(t, client, hub, blocked))).
		AssertStatus(400).AssertJSONPath("error", "invalid_grant")

	gone := taylor(t, client)
	token := idToken(t, client, hub, gone)
	if _, err := model.Query[User]().WhereEq("id", gone.ID).Delete(client.Context()); err != nil {
		t.Fatal(err)
	}
	exchangeIDToken(client, hub, idjagRequest(token)).AssertStatus(400).AssertJSONPath("error", "invalid_grant")
}

func TestThePolicyDecides(t *testing.T) {
	var seen passportoidc.IDJAGRequest
	decision := passportoidc.DenyIDJAG("invalid_target", "Not that server.")
	client := newIDJAGApp(t, func(_ context.Context, request passportoidc.IDJAGRequest) (passportoidc.IDJAGDecision, error) {
		seen = request

		return decision, nil
	})
	user := taylor(t, client)
	hub := idjagClient(t, client, false)
	request := func() *webtest.Response {
		return exchangeIDToken(client, hub, idjagRequest(idToken(t, client, hub, user)))
	}

	request().AssertStatus(400).AssertJSONPath("error", "invalid_target").AssertJSONPath("error_description", "Not that server.")
	if seen.Audience != idjagAudience || seen.Resource != idjagResource || !slices.Equal(seen.Scopes, []string{"mcp:read", "mcp:write"}) ||
		seen.UserID != user.AuthIdentifier() || seen.Client.ID != hub.ID || seen.User.(*User).Email != user.Email || seen.SubjectToken["azp"] != hub.ID.String() {
		t.Errorf("the policy saw %+v", seen)
	}

	for _, code := range []string{"invalid_scope", "invalid_grant", "unauthorized_client"} {
		decision = passportoidc.DenyIDJAG(code, "")
		request().AssertStatus(400).AssertJSONPath("error", code)
	}

	// A policy may narrow the scopes, which the answer then names.
	decision = passportoidc.AllowIDJAG("hub-at-target", []string{"mcp:read"}, 0, nil)
	answer := request().AssertOK().JSON[map[string]any]()
	if answer["scope"] != "mcp:read" || answer["expires_in"] != float64(300) {
		t.Errorf("a narrowed exchange answered %v", answer)
	}

	// But not widen them.
	decision = passportoidc.AllowIDJAG("hub-at-target", []string{"mcp:read", "admin"}, time.Minute, nil)
	request().AssertStatus(400).AssertJSONPath("error", "invalid_scope")

	// Nor last longer than MaxTTL.
	decision = passportoidc.AllowIDJAG("hub-at-target", nil, time.Hour, nil)
	if answer := request().AssertOK().JSON[map[string]any](); answer["expires_in"] != float64(300) {
		t.Errorf("an hour-long ID-JAG lasts %v", answer["expires_in"])
	}

	// Nor replace the claims the grant sets.
	decision = passportoidc.AllowIDJAG("hub-at-target", nil, time.Minute, passportoidc.Claims{"sub": "someone-else"})
	request().AssertStatus(500)

	// Nor refuse with an error of its own making.
	decision = passportoidc.DenyIDJAG("access_denied", "")
	request().AssertStatus(500)
}
