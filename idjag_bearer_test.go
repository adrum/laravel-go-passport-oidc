package passportoidc_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/webtest"

	passportoidc "github.com/adrum/laravel-go-passport-oidc"
	passport "github.com/reusserdesign/laravel-go-passport"
)

const (
	appURL      = "http://localhost"
	mcpResource = appURL + "/mcp"
	idpIssuer   = "https://idp.example.com"
)

// idp is an enterprise IdP that signs ID-JAGs with a key of its own,
// published at keysURL.
type idp struct {
	key     *rsa.PrivateKey
	keysURL string
}

var idpKey = sync.OnceValue(func() *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}

	return key
})

func newIDP(t testing.TB) *idp {
	t.Helper()
	key := idpKey()
	jwks, _ := json.Marshal(map[string]any{"keys": []map[string]any{{
		"kty": "RSA", "kid": "idp-1", "use": "sig", "alg": "RS256",
		"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}}})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwks)
	}))
	t.Cleanup(server.Close)

	return &idp{key: key, keysURL: server.URL}
}

// sign returns an ID-JAG for clientID about Taylor, for the app's MCP
// server, scoped mcp:use, as change leaves it.
func (p *idp) sign(t testing.TB, now time.Time, clientID string, change func(claims map[string]any)) string {
	t.Helper()
	claims := map[string]any{
		"iss":            idpIssuer,
		"sub":            "usr_01TAYLOR",
		"aud":            appURL,
		"client_id":      clientID,
		"jti":            strconv.FormatInt(now.UnixNano(), 36) + strconv.Itoa(len(clientID)) + randomID(),
		"iat":            now.Unix(),
		"exp":            now.Add(5 * time.Minute).Unix(),
		"resource":       mcpResource,
		"scope":          "mcp:use",
		"email":          "taylor@example.com",
		"email_verified": true,
	}
	if change != nil {
		change(claims)
	}
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": passportoidc.IDJAGType, "kid": "idp-1"})
	payload, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(nil, p.key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}

	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func randomID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)

	return base64.RawURLEncoding.EncodeToString(b)
}

// byEmail finds the user by a verified email, as an application's
// SubjectResolver might.
func byEmail(ctx context.Context, subject passportoidc.IDJAGSubject) (string, error) {
	if !subject.EmailFallbackAllowed {
		return "", nil
	}
	user, err := model.Query[User]().WhereEq("email", subject.Email).First(ctx)
	if db.IsNotFound(err) {
		return "", nil
	}

	return user.AuthIdentifier(), err
}

// newBearerApp builds a host application that accepts p's ID-JAGs for its
// MCP servers.
func newBearerApp(t testing.TB, p *idp, change func(cfg *passportoidc.JWTBearerIDJAGConfig)) *laraveltest.Client {
	t.Helper()

	return newApp(t, func(cfg *passportoidc.Config) {
		idjag := &cfg.JWTBearer.IDJAG
		idjag.Enabled = true
		idjag.Resources = []string{mcpResource, appURL + "/mcp/other"}
		idjag.AllowPrivateHosts = true
		idjag.SubjectResolver = byEmail
		idjag.TrustedIssuers = []passportoidc.TrustedIssuer{{Issuer: idpIssuer, JWKSURI: p.keysURL, AllowEmailFallback: true}}
		if change != nil {
			change(idjag)
		}
	}, laraveltestEnv("APP_URL", appURL))
}

// presentIDJAG posts a JWT bearer token request as oauthClient.
func presentIDJAG(client *laraveltest.Client, oauthClient *passport.Client, assertion string, extra ...string) *webtest.Response {
	form := url.Values{"grant_type": {passportoidc.GrantTypeJWTBearer}, "assertion": {assertion}, "client_id": {oauthClient.ID.String()}}
	if oauthClient.Confidential() {
		form.Set("client_secret", idjagSecret)
	}
	for i := 0; i+1 < len(extra); i += 2 {
		form.Set(extra[i], extra[i+1])
	}

	return client.NewBrowser().Post("/oauth/token", form)
}

func bearerClient(t testing.TB, client *laraveltest.Client) *passport.Client {
	t.Helper()

	return idjagClient(t, client, false, passportoidc.GrantTypeJWTBearer, "refresh_token")
}

func TestAnIDJAGGetsAnAccessTokenForItsResourceOnly(t *testing.T) {
	p := newIDP(t)
	client := newBearerApp(t, p, nil)
	user := taylor(t, client)
	hub := bearerClient(t, client)

	answer := presentIDJAG(client, hub, p.sign(t, client.Now(), hub.ID.String(), nil)).AssertOK().
		AssertHeader("Cache-Control", "no-store").JSON[map[string]any]()
	token, _ := answer["access_token"].(string)
	if token == "" || answer["token_type"] != "Bearer" || answer["scope"] != "mcp:use" {
		t.Fatalf("the answer is %v", answer)
	}
	if _, ok := answer["refresh_token"]; ok {
		t.Fatalf("the answer has a refresh token: %v", answer)
	}

	bearer(client, "GET", "/mcp", token).AssertOK().AssertJSONPath("email", user.Email)
	bearer(client, "GET", "/mcp/other", token).AssertUnauthorized()
	client.AssertDatabaseHas("oauth_access_tokens", db.Values{"user_id": user.ID, "client_id": hub.ID.String(), "resource": mcpResource})
}

func TestAnIDJAGForOpenIDGetsAnIDTokenToo(t *testing.T) {
	p := newIDP(t)
	client := newBearerApp(t, p, nil)
	taylor(t, client)
	hub := bearerClient(t, client)

	answer := presentIDJAG(client, hub, p.sign(t, client.Now(), hub.ID.String(), func(claims map[string]any) { claims["scope"] = "openid mcp:use" })).
		AssertOK().JSON[map[string]any]()
	if _, ok := answer["id_token"].(string); !ok {
		t.Fatalf("the answer has no id_token: %v", answer)
	}
}

func TestTheJWTBearerGrantRefusesBadRequests(t *testing.T) {
	p := newIDP(t)
	client := newBearerApp(t, p, nil)
	taylor(t, client)
	hub := bearerClient(t, client)
	sign := func(change func(claims map[string]any)) string {
		return p.sign(t, client.Now(), hub.ID.String(), change)
	}

	presentIDJAG(client, hub, "not-a-jwt").AssertBadRequest().
		AssertJSONPath("error", "invalid_grant").
		AssertJSONPath("error_description", "The assertion is invalid.")
	presentIDJAG(client, hub, sign(nil), "client_secret", "wrong").AssertUnauthorized().AssertJSONPath("error", "invalid_client")
	presentIDJAG(client, hub, sign(func(claims map[string]any) { claims["scope"] = "mcp:use admin" }), "scope", "admin").
		AssertBadRequest().AssertJSONPath("error", "invalid_scope")
	presentIDJAG(client, hub, sign(nil), "resource", appURL+"/mcp/other").AssertBadRequest().AssertJSONPath("error", "invalid_target")
	presentIDJAG(client, hub, sign(func(claims map[string]any) { claims["aud"] = "https://elsewhere.example.com" })).
		AssertBadRequest().AssertJSONPath("error", "invalid_grant")

	assertion := sign(nil)
	presentIDJAG(client, hub, assertion).AssertOK()
	presentIDJAG(client, hub, assertion).AssertBadRequest().AssertJSONPath("error", "invalid_grant")
}

func TestTheJWTBearerGrantChecksTheClient(t *testing.T) {
	p := newIDP(t)
	client := newBearerApp(t, p, nil)
	taylor(t, client)

	withoutGrant := idjagClient(t, client, false, "authorization_code")
	presentIDJAG(client, withoutGrant, p.sign(t, client.Now(), withoutGrant.ID.String(), nil)).
		AssertBadRequest().AssertJSONPath("error", "unauthorized_client")

	public := idjagClient(t, client, true, passportoidc.GrantTypeJWTBearer)
	presentIDJAG(client, public, p.sign(t, client.Now(), public.ID.String(), nil)).
		AssertBadRequest().AssertJSONPath("error", "unauthorized_client")

	// An ID-JAG names the client it was issued to.
	hub, other := bearerClient(t, client), bearerClient(t, client)
	presentIDJAG(client, hub, p.sign(t, client.Now(), other.ID.String(), nil)).
		AssertBadRequest().AssertJSONPath("error", "invalid_grant")
}

func TestAnUnknownOrBlockedUserIsAccessDenied(t *testing.T) {
	p := newIDP(t)
	client := newBearerApp(t, p, nil)
	createUser(t, client, User{Name: "Blocked User", Email: "blocked@example.com"})
	hub := bearerClient(t, client)

	presentIDJAG(client, hub, p.sign(t, client.Now(), hub.ID.String(), func(claims map[string]any) { claims["email"] = "someone@example.com" })).
		AssertBadRequest().AssertJSONPath("error", "access_denied")
	presentIDJAG(client, hub, p.sign(t, client.Now(), hub.ID.String(), func(claims map[string]any) { claims["email"] = "blocked@example.com" })).
		AssertBadRequest().AssertJSONPath("error", "access_denied")
	presentIDJAG(client, hub, p.sign(t, client.Now(), hub.ID.String(), func(claims map[string]any) { claims["email_verified"] = "true" })).
		AssertBadRequest().AssertJSONPath("error", "access_denied")
}

func TestARefreshTokenIsIssuedOnlyWhenAllowedAndStaysBound(t *testing.T) {
	p := newIDP(t)
	client := newBearerApp(t, p, func(cfg *passportoidc.JWTBearerIDJAGConfig) { cfg.IssueRefreshToken = true })
	taylor(t, client)
	hub := bearerClient(t, client)

	answer := presentIDJAG(client, hub, p.sign(t, client.Now(), hub.ID.String(), nil)).AssertOK().JSON[map[string]any]()
	refreshToken, _ := answer["refresh_token"].(string)
	if refreshToken == "" {
		t.Fatalf("the answer is %v", answer)
	}
	refreshed := client.NewBrowser().Post("/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"client_id":     {hub.ID.String()},
		"client_secret": {idjagSecret},
	}).AssertOK().JSON[map[string]any]()
	bearer(client, "GET", "/mcp", refreshed["access_token"]).AssertOK()
	bearer(client, "GET", "/mcp/other", refreshed["access_token"]).AssertUnauthorized()
}

func TestTheMetadataAdvertisesTheJWTBearerGrant(t *testing.T) {
	p := newIDP(t)
	client := newBearerApp(t, p, nil)

	for _, path := range []string{"/.well-known/oauth-authorization-server", "/.well-known/oauth-authorization-server/mcp", "/.well-known/openid-configuration"} {
		metadata := client.Get(path).AssertOK().JSON[map[string]any]()
		grants := toStrings(metadata["grant_types_supported"])
		if !slices.Contains(grants, passportoidc.GrantTypeJWTBearer) || !slices.Contains(grants, "authorization_code") ||
			!slices.Equal(toStrings(metadata["authorization_grant_profiles_supported"]), []string{passportoidc.GrantProfileIDJAG}) ||
			metadata["issuer"] != appURL {
			t.Fatalf("%s is %v", path, metadata)
		}
	}
}

func TestNothingChangesWhileIDJAGsArentAccepted(t *testing.T) {
	p := newIDP(t)
	client := newApp(t, nil, laraveltestEnv("APP_URL", appURL))
	taylor(t, client)
	hub := bearerClient(t, client)

	presentIDJAG(client, hub, p.sign(t, client.Now(), hub.ID.String(), nil)).AssertBadRequest().AssertJSONPath("error", "unsupported_grant_type")
	metadata := client.Get("/.well-known/oauth-authorization-server").AssertOK().JSON[map[string]any]()
	if _, ok := metadata["authorization_grant_profiles_supported"]; ok {
		t.Fatalf("the metadata is %v", metadata)
	}
}

// TestAnIDJAGFromOneProviderIsAcceptedByAnother has this package play both
// roles: one application issues an ID-JAG for its user, and another, which
// trusts it, accepts the ID-JAG for an access token for its own user.
func TestAnIDJAGFromOneProviderIsAcceptedByAnother(t *testing.T) {
	const idpURL = "https://id.example.com"
	var target, email string
	issuing := newApp(t, func(cfg *passportoidc.Config) {
		cfg.TokenExchange.IDJAG.Enabled = true
		cfg.TokenExchange.IDJAG.Policy = func(_ context.Context, request passportoidc.IDJAGRequest) (passportoidc.IDJAGDecision, error) {
			// The IdP asserts the email the person has at the other
			// application, which resolves them by it.
			return passportoidc.AllowIDJAG(target, request.Scopes, time.Minute, passportoidc.Claims{"email": email, "email_verified": true}), nil
		}
	}, laraveltestEnv("OIDC_ISSUER", idpURL))
	keys, err := passport.From(issuing.Context()).Keys()
	if err != nil {
		t.Fatal(err)
	}
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(keys.JWKS())
	}))
	t.Cleanup(jwks.Close)

	accepting := newBearerApp(t, &idp{}, func(cfg *passportoidc.JWTBearerIDJAGConfig) {
		cfg.TrustedIssuers = []passportoidc.TrustedIssuer{{Issuer: idpURL, JWKSURI: jwks.URL, AllowEmailFallback: true}}
	})
	local := taylor(t, accepting)
	hub := bearerClient(t, accepting)
	target, email = hub.ID.String(), local.Email

	user := taylorAt(t, issuing, "taylor@id.example.com")
	gateway := idjagClient(t, issuing, false)
	answer := exchangeIDToken(issuing, gateway, idjagRequest(idToken(t, issuing, gateway, user),
		"audience", appURL, "resource", mcpResource, "scope", "mcp:use")).AssertOK().JSON[map[string]any]()

	issued := presentIDJAG(accepting, hub, answer["access_token"].(string)).AssertOK().JSON[map[string]any]()
	bearer(accepting, "GET", "/mcp", issued["access_token"]).AssertOK().AssertJSONPath("id", float64(local.ID))
}

func TestAResolverIDThatIsntAUserIsAccessDenied(t *testing.T) {
	p := newIDP(t)
	client := newBearerApp(t, p, func(cfg *passportoidc.JWTBearerIDJAGConfig) {
		cfg.SubjectResolver = func(context.Context, passportoidc.IDJAGSubject) (string, error) { return "usr_01TAYLOR", nil }
	})
	taylor(t, client)
	hub := bearerClient(t, client)

	presentIDJAG(client, hub, p.sign(t, client.Now(), hub.ID.String(), nil)).AssertBadRequest().AssertJSONPath("error", "access_denied")
	client.AssertDatabaseCount("oauth_access_tokens", 0)
}
