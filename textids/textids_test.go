// Package textids_test covers users whose IDs are text, such as UUIDs. It's a
// package of its own because Passport then keeps the OAuth tables' user_id
// columns as text, and a package's tests share one database.
package textids_test

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
	"uuid"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/mysql"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/hash"
	"go.laravel.com/inertia"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/schema"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	passportoidc "github.com/adrum/laravel-go-passport-oidc"
	"github.com/adrum/laravel-go-passport-oidc/passportoidctest"
	passport "github.com/reusserdesign/laravel-go-passport"
)

// The PKCE pair from RFC 7636, appendix B.
const (
	verifier    = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge   = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	redirectURI = "https://claude.ai/api/mcp/auth_callback"
	appURL      = "http://localhost"
	resource    = appURL + "/mcp"
	issuer      = "https://id.example.com"
	secret      = "s3cret-s3cret-s3cret"
)

// Member is a user whose ID is a UUID.
type Member struct {
	ID            string    `json:"id" db:",uuid"`
	Email         string    `json:"email"`
	Password      *string   `json:"-"`
	RememberToken *string   `json:"-"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

func (m Member) AuthIdentifier() string { return m.ID }

func (m Member) AuthPassword() string { return valueOf(m.Password) }

func (m Member) AuthRememberToken() string { return valueOf(m.RememberToken) }

func (m Member) OpenIDClaims(context.Context) (passportoidc.Claims, error) {
	return passportoidc.Claims{"email": m.Email, "email_verified": true}, nil
}

func valueOf(value *string) string {
	if value == nil {
		return ""
	}

	return *value
}

func createMembersTable(ctx context.Context) error {
	return schema.Create(ctx, "members", func(table *schema.Blueprint) {
		table.String("id").Length(36).Primary()
		table.String("email").Unique()
		table.String("password").Nullable()
		table.RememberToken()
		table.Timestamps()
	})
}

// newMemberApp builds a host application whose users have UUIDs, which
// issues ID-JAGs and accepts its own, finding its keys at keysURL.
func newMemberApp(t testing.TB, keysURL string, policy passportoidc.IDJAGPolicy) (*laraveltest.Client, *Member) {
	t.Helper()
	logIn := func(r *web.Request) *web.Response {
		form, _ := r.Bind[struct {
			Email string `json:"email"`
		}]()
		member, err := model.Query[Member]().WhereEq("email", form.Email).First(r)
		if err != nil {
			return web.Fail(err)
		}
		if err := auth.Login(r, &member, false); err != nil {
			return web.Fail(err)
		}
		passportoidc.Authenticated(r, "pwd")

		return web.Text("Signed in")
	}
	showMember := func(r *web.Request) *web.Response {
		return web.JSON(map[string]any{"id": r.User[Member]().ID})
	}
	configure := func(cfg *passportoidc.Config) {
		cfg.TokenExchange.IDJAG.Enabled = true
		cfg.TokenExchange.IDJAG.Policy = policy
		idjag := &cfg.JWTBearer.IDJAG
		idjag.Enabled = true
		idjag.Resources = []string{resource}
		idjag.AllowPrivateHosts = true
		idjag.TrustedIssuers = []passportoidc.TrustedIssuer{{Issuer: issuer, JWKSURI: keysURL}}
		idjag.SubjectResolver = func(ctx context.Context, subject passportoidc.IDJAGSubject) (string, error) {
			member, err := model.Query[Member]().WhereEq("id", subject.Subject).First(ctx)
			if db.IsNotFound(err) {
				return "", nil
			}

			return member.ID, err
		}
	}

	client := laraveltest.New(t, laravel.Options{
		Drivers:    []db.Driver{sqlite.Driver, postgres.Driver, mysql.Driver},
		Packages:   []laravel.Package{passportoidc.New(passport.New[Member](), configure)},
		Migrations: []db.Migration{{Name: "0001_01_01_000000_create_members_table", Run: createMembersTable}},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(auth.Session[Member]{}, passportoidc.Reauthenticate{}, inertia.Middleware{})
		},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Get("/login", func(*web.Request) *web.Response { return web.Text("Log in") }).Name("login")
				route.Post("/login", logIn)
			},
			Bare: func(route *routing.Router, _ *config.Config) {
				route.Middleware(passport.Authenticate[Member]()).Get("/mcp", showMember)
			},
		},
	},
		laraveltest.Env(map[string]string{
			"DATABASE_URL": cmp.Or(os.Getenv("PASSPORT_OIDC_TEST_DATABASE_URL"), "sqlite::memory:"),
			"APP_URL":      appURL,
			"OIDC_ISSUER":  issuer,
		}),
		laraveltest.RefreshDatabase,
	)

	member := Member{Email: "taylor@example.com"}
	if err := model.Create(client.Context(), &member); err != nil {
		t.Fatal(err)
	}
	if _, err := uuid.Parse(member.ID); err != nil {
		t.Fatalf("the member's ID %q isn't a UUID", member.ID)
	}

	return client, &member
}

// newClient creates a confidential client with grants.
func newClient(t testing.TB, client *laraveltest.Client, grants ...string) *passport.Client {
	t.Helper()
	hashed, err := hash.Make(client.Context(), secret)
	if err != nil {
		t.Fatal(err)
	}
	record := passport.Client{Name: "Hub", Secret: &hashed, GrantTypes: db.NewJSON(grants), RedirectURIs: db.NewJSON([]string{redirectURI})}
	if err := model.Create(client.Context(), &record); err != nil {
		t.Fatal(err)
	}

	return &record
}

func post(client *laraveltest.Client, form url.Values) *webtest.Response {
	return client.NewBrowser().Post("/oauth/token", form)
}

// connect signs member in and walks the code flow with scope, returning
// the token response.
func connect(t testing.TB, client *laraveltest.Client, member *Member, oauthClient *passport.Client, scope string) map[string]any {
	t.Helper()
	client.Post("/login", url.Values{"email": {member.Email}}).AssertOK()
	screen := client.WithHeader("X-Inertia", "true").Get("/oauth/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {oauthClient.ID.String()},
		"redirect_uri":          {redirectURI},
		"scope":                 {scope},
		"state":                 {"xyz"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}.Encode()).AssertOK()
	approved := client.Post("/oauth/authorize", url.Values{"auth_token": {screen.Prop[string]("authToken")}})
	location := approved.Header.Get("Location")
	if len(approved.Redirects) > 0 {
		location = approved.Redirects[0].Header.Get("Location")
	}
	parsed, err := url.Parse(location)
	if err != nil || parsed.Query().Get("code") == "" {
		t.Fatalf("approving didn't redirect with a code: %q (status %d)", location, approved.Status)
	}

	return post(client, url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {oauthClient.ID.String()},
		"client_secret": {secret},
		"code":          {parsed.Query().Get("code")},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}).AssertOK().JSON[map[string]any]()
}

func bearer(client *laraveltest.Client, path string, token any) *webtest.Response {
	return client.NewBrowser().WithHeader("Accept", "application/json").WithToken(token.(string)).Get(path)
}

func TestAMemberWithAUUIDGetsIDTokensUserInfoAndRefreshes(t *testing.T) {
	client, member := newMemberApp(t, "http://127.0.0.1:1/jwks", func(context.Context, passportoidc.IDJAGRequest) (passportoidc.IDJAGDecision, error) {
		return passportoidc.DenyIDJAG("invalid_target", ""), nil
	})
	hub := newClient(t, client, "authorization_code", "refresh_token")

	tokens := connect(t, client, member, hub, "openid email")
	claims := passportoidctest.VerifyIDToken(t, client, tokens["id_token"].(string), hub.ID.String())
	if claims["sub"] != member.ID || claims["email"] != member.Email {
		t.Fatalf("the ID token is %v", claims)
	}

	bearer(client, "/oauth/userinfo", tokens["access_token"]).AssertOK().
		AssertJSONPath("sub", member.ID).
		AssertJSONPath("email", member.Email)

	refreshed := post(client, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {hub.ID.String()},
		"client_secret": {secret},
		"refresh_token": {tokens["refresh_token"].(string)},
	}).AssertOK().JSON[map[string]any]()
	again := passportoidctest.VerifyIDToken(t, client, refreshed["id_token"].(string), hub.ID.String())
	if again["sub"] != member.ID || again["auth_time"] != claims["auth_time"] {
		t.Fatalf("the refreshed ID token is %v", again)
	}

	if hint := passportoidctest.IDToken(t, client, hub, member, "openid"); hint == "" {
		t.Fatal("passportoidctest.IDToken made no token for a UUID member")
	}
}

func TestAMemberWithAUUIDGetsAndPresentsAnIDJAG(t *testing.T) {
	var client *laraveltest.Client
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		keys, err := passport.From(client.Context()).Keys()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)

			return
		}
		_ = json.NewEncoder(w).Encode(keys.JWKS())
	}))
	t.Cleanup(jwks.Close)

	var seen passportoidc.IDJAGRequest
	var target string
	client, member := newMemberApp(t, jwks.URL, func(_ context.Context, request passportoidc.IDJAGRequest) (passportoidc.IDJAGDecision, error) {
		seen = request

		return passportoidc.AllowIDJAG(target, request.Scopes, time.Minute, nil), nil
	})
	gateway := newClient(t, client, "authorization_code", passportoidc.GrantTypeTokenExchange)
	hub := newClient(t, client, passportoidc.GrantTypeJWTBearer)
	target = hub.ID.String()

	tokens := connect(t, client, member, gateway, "openid")
	exchanged := post(client, url.Values{
		"grant_type":           {passportoidc.GrantTypeTokenExchange},
		"requested_token_type": {passportoidc.TokenTypeIDJAG},
		"subject_token":        {tokens["id_token"].(string)},
		"subject_token_type":   {passportoidc.TokenTypeIDToken},
		"audience":             {issuer},
		"resource":             {resource},
		"scope":                {"mcp:use"},
		"client_id":            {gateway.ID.String()},
		"client_secret":        {secret},
	}).AssertOK().JSON[map[string]any]()
	if seen.UserID != member.ID || seen.User.(*Member).Email != member.Email {
		t.Fatalf("the policy saw user %q (%+v)", seen.UserID, seen.User)
	}
	assertion := exchanged["access_token"].(string)
	parts := strings.Split(assertion, ".")
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil || claims["sub"] != member.ID {
		t.Fatalf("the ID-JAG's claims are %v (%v)", claims, err)
	}

	answer := post(client, url.Values{
		"grant_type":    {passportoidc.GrantTypeJWTBearer},
		"assertion":     {assertion},
		"client_id":     {hub.ID.String()},
		"client_secret": {secret},
	}).AssertOK().JSON[map[string]any]()
	bearer(client, "/mcp", answer["access_token"]).AssertOK().AssertJSONPath("id", member.ID)
	client.AssertDatabaseHas("oauth_access_tokens", db.Values{"user_id": member.ID, "client_id": hub.ID.String(), "resource": resource})
}
