package passportoidc_test

import (
	"crypto/sha256"
	"encoding/base64"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.laravel.com/laraveltest"
	"go.laravel.com/model"

	passportoidc "github.com/adrum/laravel-go-passport-oidc"
	"github.com/adrum/laravel-go-passport-oidc/passportoidctest"
	passport "github.com/reusserdesign/laravel-go-passport"
)

func atHash(token string) string {
	sum := sha256.Sum256([]byte(token))

	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

func TestTheCodeFlowIssuesAnIDToken(t *testing.T) {
	client := newApp(t, nil)
	user := taylor(t, client)
	signedInAt := client.Now().Unix()
	client.Travel(5 * time.Minute)

	clientID, tokens := connect(t, client, user, "openid")
	claims := passportoidctest.VerifyIDToken(t, client, tokens["id_token"].(string), clientID)

	want := map[string]any{
		"iss":       "http://localhost",
		"sub":       strconv.FormatInt(user.ID, 10),
		"aud":       clientID,
		"azp":       clientID,
		"nonce":     nonce,
		"at_hash":   atHash(tokens["access_token"].(string)),
		"auth_time": float64(signedInAt + 300),
	}
	for name, value := range want {
		if claims[name] != value {
			t.Errorf("the ID token's %s is %v, want %v", name, claims[name], value)
		}
	}
	if exp, iat := claims["exp"].(float64), claims["iat"].(float64); exp-iat != 3600 {
		t.Errorf("the ID token lasts %v seconds, want an hour", exp-iat)
	}
	// openid alone releases no claims about the user, and the user can't
	// replace sub.
	for _, name := range []string{"email", "name", "sid", "phone_number"} {
		if _, ok := claims[name]; ok {
			t.Errorf("the ID token has %s with only openid", name)
		}
	}
	if tokens["scope"] != "openid" {
		t.Errorf("the scope is %v", tokens["scope"])
	}
}

func TestTheIDTokenHeaderNamesTheJWKSKey(t *testing.T) {
	client := newApp(t, nil)
	_, tokens := connect(t, client, taylor(t, client), "openid")

	header, err := base64.RawURLEncoding.DecodeString(strings.Split(tokens["id_token"].(string), ".")[0])
	if err != nil {
		t.Fatal(err)
	}
	keys, err := passport.From(client.Context()).Keys()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(header), `"kid":"`+keys.KID()+`"`) || !strings.Contains(string(header), `"alg":"RS256"`) {
		t.Errorf("the header is %s, want RS256 and the key's ID", header)
	}
	client.Get("/oauth/jwks").AssertOK().AssertJSONPath("keys.0.kid", keys.KID())
}

func TestEachScopeReleasesItsClaims(t *testing.T) {
	tests := []struct {
		scope string
		want  []string
		not   []string
	}{
		{"openid profile", []string{"name", "given_name", "updated_at"}, []string{"email", "address", "phone_number"}},
		{"openid email", []string{"email", "email_verified"}, []string{"name", "address", "phone_number"}},
		{"openid address", []string{"address"}, []string{"name", "email", "phone_number"}},
		{"openid phone", []string{"phone_number", "phone_number_verified"}, []string{"name", "email", "address"}},
		{"openid profile email address phone", []string{"name", "email", "address", "phone_number"}, []string{"company_name"}},
	}
	for _, test := range tests {
		t.Run(test.scope, func(t *testing.T) {
			client := newApp(t, nil)
			user := taylor(t, client)
			clientID, tokens := connect(t, client, user, test.scope)
			claims := passportoidctest.VerifyIDToken(t, client, tokens["id_token"].(string), clientID)

			for _, name := range test.want {
				if _, ok := claims[name]; !ok {
					t.Errorf("%s doesn't release %s: %v", test.scope, name, claims)
				}
			}
			for _, name := range test.not {
				if _, ok := claims[name]; ok {
					t.Errorf("%s releases %s", test.scope, name)
				}
			}
			if claims["sub"] != strconv.FormatInt(user.ID, 10) {
				t.Errorf("the user replaced sub with %v", claims["sub"])
			}
		})
	}
}

func TestClaimValuesKeepTheirTypes(t *testing.T) {
	client := newApp(t, nil)
	clientID, tokens := connect(t, client, taylor(t, client), "openid profile email address phone")
	claims := passportoidctest.VerifyIDToken(t, client, tokens["id_token"].(string), clientID)

	if claims["email_verified"] != true || claims["phone_number_verified"] != true {
		t.Errorf("the verified claims are %v and %v, want booleans", claims["email_verified"], claims["phone_number_verified"])
	}
	address, _ := claims["address"].(map[string]any)
	if address["locality"] != "Little Rock" || address["country"] != "US" {
		t.Errorf("the address is %v", claims["address"])
	}
	if _, ok := claims["updated_at"].(float64); !ok {
		t.Errorf("updated_at is %T, want a number", claims["updated_at"])
	}
}

func TestCustomClaimSetsAddScopes(t *testing.T) {
	client := newApp(t, func(cfg *passportoidc.Config) {
		cfg.ClaimSets = append(cfg.ClaimSets, passportoidc.ClaimSet{Scope: "company", Claims: []string{"company_name"}})
	})
	clientID, tokens := connect(t, client, taylor(t, client), "openid company")
	claims := passportoidctest.VerifyIDToken(t, client, tokens["id_token"].(string), clientID)

	if claims["company_name"] != "Laravel" {
		t.Errorf("company releases company_name %v", claims["company_name"])
	}
	metadata := client.Get("/.well-known/openid-configuration").AssertOK().JSON[map[string]any]()
	if !slices.Contains(toStrings(metadata["scopes_supported"]), "company") || !slices.Contains(toStrings(metadata["claims_supported"]), "company_name") {
		t.Errorf("discovery doesn't name the company scope and its claim: %v", metadata)
	}
}

func TestAnOpenIDClaimSetReleasesToEveryIDToken(t *testing.T) {
	client := newApp(t, func(cfg *passportoidc.Config) {
		cfg.ClaimSets = append(cfg.ClaimSets, passportoidc.ClaimSet{Scope: "openid", Claims: []string{"company_name", "sub"}})
	})
	user := taylor(t, client)
	clientID, tokens := connect(t, client, user, "openid")
	claims := passportoidctest.VerifyIDToken(t, client, tokens["id_token"].(string), clientID)

	if claims["company_name"] != "Laravel" {
		t.Errorf("openid releases company_name %v", claims["company_name"])
	}
	if claims["sub"] != strconv.FormatInt(user.ID, 10) {
		t.Errorf("an openid claim set replaced sub with %v", claims["sub"])
	}
	if claims["email"] != nil {
		t.Errorf("openid alone released email %v", claims["email"])
	}
	bearer(client, "GET", "/oauth/userinfo", tokens["access_token"]).AssertOK().
		AssertJSONPath("company_name", "Laravel")
}

func toStrings(value any) []string {
	var out []string
	items, _ := value.([]any)
	for _, item := range items {
		text, _ := item.(string)
		out = append(out, text)
	}

	return out
}

func TestWithoutOpenIDThereIsNoIDToken(t *testing.T) {
	client := newApp(t, nil)
	_, tokens := connect(t, client, taylor(t, client), "email")

	if _, ok := tokens["id_token"]; ok {
		t.Error("a grant without openid got an ID token")
	}
}

func TestANonceIsOnlyRepeatedWhenSent(t *testing.T) {
	client := newApp(t, nil)
	user := taylor(t, client)
	signIn(t, client, user)
	clientID := register(t, client)

	code := authorize(t, client, authorizeURL(clientID, "openid"))
	tokens := exchange(client, clientID, code).AssertOK().JSON[map[string]any]()
	claims := passportoidctest.VerifyIDToken(t, client, tokens["id_token"].(string), clientID)

	if _, ok := claims["nonce"]; ok {
		t.Errorf("the ID token has the nonce %v that wasn't sent", claims["nonce"])
	}
}

func TestEachCodeKeepsItsOwnNonce(t *testing.T) {
	client := newApp(t, nil)
	signIn(t, client, taylor(t, client))
	clientID := register(t, client)

	// Two consent screens open at once, approved out of order.
	first := client.WithHeader("X-Inertia", "true").Get(authorizeURL(clientID, "openid", "nonce", "first")).AssertOK().Prop[string]("authToken")
	second := client.WithHeader("X-Inertia", "true").Get(authorizeURL(clientID, "openid", "nonce", "second")).AssertOK().Prop[string]("authToken")
	secondCode := param(t, client.Post("/oauth/authorize", url.Values{"auth_token": {second}}), "code")
	firstCode := param(t, client.Post("/oauth/authorize", url.Values{"auth_token": {first}}), "code")

	for code, want := range map[string]string{firstCode: "first", secondCode: "second"} {
		tokens := exchange(client, clientID, code).AssertOK().JSON[map[string]any]()
		if got := passportoidctest.VerifyIDToken(t, client, tokens["id_token"].(string), clientID)["nonce"]; got != want {
			t.Errorf("the nonce is %v, want %s", got, want)
		}
	}
}

func TestARefreshIssuesAnIDTokenWithoutTheNonce(t *testing.T) {
	client := newApp(t, func(cfg *passportoidc.Config) { cfg.BackchannelLogout.Enabled = true })
	user := taylor(t, client)
	clientID, tokens := connect(t, client, user, "openid email")
	first := passportoidctest.VerifyIDToken(t, client, tokens["id_token"].(string), clientID)

	refreshed := refresh(client, clientID, tokens["refresh_token"].(string)).AssertOK().JSON[map[string]any]()
	claims := passportoidctest.VerifyIDToken(t, client, refreshed["id_token"].(string), clientID)

	if claims["sub"] != first["sub"] || claims["email"] != "taylor@example.com" {
		t.Errorf("the refreshed ID token is %v", claims)
	}
	if claims["at_hash"] != atHash(refreshed["access_token"].(string)) {
		t.Error("the refreshed ID token's at_hash isn't the new access token's")
	}
	// Section 12.2: no nonce. And no sid, since the session it would name
	// may be long gone.
	for _, name := range []string{"nonce", "sid"} {
		if _, ok := claims[name]; ok {
			t.Errorf("the refreshed ID token has %s", name)
		}
	}
}

func TestARefreshedIDTokenSaysWhenAndHowTheUserFirstSignedIn(t *testing.T) {
	client := newApp(t, nil)
	user := taylor(t, client)
	signInWith(t, client, user, "urn:example:mfa", "pwd", "otp")
	clientID := register(t, client)
	code := authorize(t, client, authorizeURL(clientID, "openid"))
	tokens := exchange(client, clientID, code).AssertOK().JSON[map[string]any]()
	first := passportoidctest.VerifyIDToken(t, client, tokens["id_token"].(string), clientID)

	// Section 12.2: the original sign-in, through every refresh.
	for range 2 {
		client.Travel(time.Hour)
		tokens = refresh(client, clientID, tokens["refresh_token"].(string)).AssertOK().JSON[map[string]any]()
		claims := passportoidctest.VerifyIDToken(t, client, tokens["id_token"].(string), clientID)
		if claims["auth_time"] != first["auth_time"] || !slices.Equal(toStrings(claims["amr"]), []string{"pwd", "otp"}) || claims["acr"] != "urn:example:mfa" {
			t.Fatalf("the refreshed ID token says auth_time %v (want %v), amr %v and acr %v", claims["auth_time"], first["auth_time"], claims["amr"], claims["acr"])
		}
	}

	// Once Passport purges the grant's tokens, so does oidc:prune.
	if _, err := model.Query[passport.AccessToken]().Delete(client.Context()); err != nil {
		t.Fatal(err)
	}
	client.Command("oidc:prune").AssertSuccessful()
	client.AssertDatabaseCount("oidc_sign_ins", 0)
}

func TestTheIssuerComesFromOIDCIssuer(t *testing.T) {
	client := newApp(t, nil, laraveltest.Env(map[string]string{"OIDC_ISSUER": "https://id.example.com/"}))
	clientID, tokens := connect(t, client, taylor(t, client), "openid")
	claims := passportoidctest.VerifyIDToken(t, client, tokens["id_token"].(string), clientID)

	if claims["iss"] != "https://id.example.com" {
		t.Errorf("the issuer is %v", claims["iss"])
	}
	access, _ := passport.From(client.Context()).Keys()
	accessClaims, _ := access.Verify(tokens["access_token"].(string), client.Now().Unix())
	if accessClaims["iss"] != "https://id.example.com" {
		t.Errorf("the access token's issuer is %v, want the same", accessClaims["iss"])
	}
	client.Get("/.well-known/openid-configuration").AssertOK().AssertJSONPath("issuer", "https://id.example.com")
}

func TestTheIDTokenLifetimeComesFromTheEnvironment(t *testing.T) {
	client := newApp(t, nil, laraveltest.Env(map[string]string{"OIDC_ID_TOKEN_MINUTES": "5"}))
	clientID, tokens := connect(t, client, taylor(t, client), "openid")
	claims := passportoidctest.VerifyIDToken(t, client, tokens["id_token"].(string), clientID)

	if exp, iat := claims["exp"].(float64), claims["iat"].(float64); exp-iat != 300 {
		t.Errorf("the ID token lasts %v seconds, want 300", exp-iat)
	}
	client.Travel(6 * time.Minute)
	keys, _ := passport.From(client.Context()).Keys()
	if _, ok := keys.Verify(tokens["id_token"].(string), client.Now().Unix()); ok {
		t.Error("the ID token is still valid after it expired")
	}
}

func TestTheApprovalDetailsAreSpentWithTheCode(t *testing.T) {
	client := newApp(t, nil)
	_, _ = connect(t, client, taylor(t, client), "openid")

	client.AssertDatabaseCount("oidc_authorizations", 0)
}

func TestAClientActingForItselfGetsNoIDToken(t *testing.T) {
	client := newApp(t, nil)
	out := client.CommandArgs([]string{"passport:client", "--name", "Service", "--client-credentials"}).AssertSuccessful()
	created, err := model.Query[passport.Client]().WhereEq("name", "Service").First(client.Context())
	if err != nil {
		t.Fatal(err)
	}
	_, after, _ := strings.Cut(out.Stderr, "Client secret")
	secret := strings.Fields(after)[0]

	tokens := client.Post("/oauth/token", url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {created.ID.String()},
		"client_secret": {secret},
		"scope":         {"openid"},
	}).AssertOK().JSON[map[string]any]()
	if _, ok := tokens["id_token"]; ok {
		t.Error("a client credentials token came with an ID token")
	}
}

func TestIssueIDTokenSignsForTests(t *testing.T) {
	client := newApp(t, nil)
	user := taylor(t, client)
	clientID := register(t, client)

	token := passportoidctest.IDToken(t, client, findClient(t, client, clientID), user, "openid", "email")
	claims := passportoidctest.VerifyIDToken(t, client, token, clientID)
	if claims["email"] != "taylor@example.com" {
		t.Errorf("the ID token is %v", claims)
	}
}
