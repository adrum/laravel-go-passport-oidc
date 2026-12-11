package passportoidc_test

import (
	"cmp"
	"context"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/mysql"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/inertia"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/schema"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	passportoidc "github.com/adrum/laravel-go-passport-oidc"
	passport "github.com/reusserdesign/laravel-go-passport"
)

// The PKCE pair from RFC 7636, appendix B.
const (
	verifier    = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge   = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	redirectURI = "https://claude.ai/api/mcp/auth_callback"
	nonce       = "n-0S6_WzA2Mj"
)

type User struct {
	ID            int64      `json:"id"`
	Name          string     `json:"name"`
	Email         string     `json:"email"`
	Phone         *string    `json:"phone"`
	Company       *string    `json:"company"`
	VerifiedAt    *time.Time `json:"verified_at"`
	Password      *string    `json:"-"`
	RememberToken *string    `json:"-"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

func (u User) OpenIDClaims(context.Context) (passportoidc.Claims, error) {
	claims := passportoidc.Claims{
		"name":           u.Name,
		"given_name":     strings.Fields(u.Name)[0],
		"email":          u.Email,
		"email_verified": u.VerifiedAt != nil,
		"updated_at":     u.UpdatedAt.Unix(),
		"address":        passportoidc.Address{Locality: "Little Rock", Country: "US"},
		// The provider sets sub itself, whatever the user says.
		"sub": "spoofed",
	}
	if u.Phone != nil {
		claims["phone_number"] = *u.Phone
		claims["phone_number_verified"] = true
	}
	if u.Company != nil {
		claims["company_name"] = *u.Company
	}

	return claims, nil
}

func (u User) AuthIdentifier() string { return strconv.FormatInt(u.ID, 10) }

func (u User) AuthPassword() string {
	if u.Password == nil {
		return ""
	}

	return *u.Password
}

func (u User) AuthRememberToken() string {
	if u.RememberToken == nil {
		return ""
	}

	return *u.RememberToken
}

func (u User) MayConnect(context.Context, *passport.Client) bool {
	return u.Email != "blocked@example.com"
}

func createUsersTable(ctx context.Context) error {
	return schema.Create(ctx, "users", func(table *schema.Blueprint) {
		table.ID()
		table.String("name")
		table.String("email").Unique()
		table.String("phone").Nullable()
		table.String("company").Nullable()
		table.Timestamp("verified_at").Nullable()
		table.String("password").Nullable()
		table.RememberToken()
		table.Timestamps()
	})
}

// newApp builds a host application: a User model, Passport with OpenID
// Connect, and login and logout routes.
func newApp(t testing.TB, configure func(cfg *passportoidc.Config), with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	var changes []func(cfg *passportoidc.Config)
	if configure != nil {
		changes = append(changes, configure)
	}

	return newAppFor(t, passportoidc.New(passport.New[User](), changes...), with...)
}

func newAppFor(t testing.TB, pkg laravel.Package, with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	return newAppWith(t, pkg, true, with...)
}

// newAppWith builds a host application, with passportoidc.Reauthenticate in
// its web middleware when reauthenticate is set.
func newAppWith(t testing.TB, pkg laravel.Package, reauthenticate bool, with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	with = append([]laraveltest.Option{
		// PASSPORT_OIDC_TEST_DATABASE_URL runs the tests on another database,
		// such as a Postgres or MySQL database kept for them, which they wipe.
		laraveltest.Env(map[string]string{"DATABASE_URL": cmp.Or(os.Getenv("PASSPORT_OIDC_TEST_DATABASE_URL"), "sqlite::memory:")}),
		laraveltest.RefreshDatabase,
	}, with...)

	return laraveltest.New(t, laravel.Options{
		Drivers:    []db.Driver{sqlite.Driver, postgres.Driver, mysql.Driver},
		Packages:   []laravel.Package{pkg},
		Migrations: []db.Migration{{Name: "0001_01_01_000000_create_users_table", Run: createUsersTable}},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(auth.Session[User]{})
			if reauthenticate {
				m.Web.Append(passportoidc.Reauthenticate{})
			}
			m.Web.Append(inertia.Middleware{})
		},
		Routes: laravel.Routes{
			// Resources that take Passport's tokens, such as an MCP server.
			Bare: func(route *routing.Router, _ *config.Config) {
				guarded := passport.Authenticate[User]()
				route.Middleware(guarded).Get("/mcp", me)
				route.Middleware(guarded).Get("/mcp/other", me)
			},
			Web: func(route *routing.Router, _ *config.Config) {
				route.Get("/login", func(*web.Request) *web.Response { return web.Text("Log in") }).Name("login")
				route.Post("/login", logIn)
				route.Post("/logout", logOut)
				// As a remember cookie leaves a session: signed in, without
				// the provider's record of the sign-in.
				route.Post("/forget-sign-in", func(r *web.Request) *web.Response {
					r.Session().Forget("oidc.session")

					return web.Text("Forgotten")
				})
				route.Get("/requested-acr", func(r *web.Request) *web.Response {
					return web.JSON(append([]string{}, passportoidc.RequestedACR(r)...))
				})
				route.Get("/home", func(r *web.Request) *web.Response {
					if user := r.User[User](); user != nil {
						return web.Text("Hello, " + user.Name)
					}

					return web.Text("Hello, guest")
				})
			},
		},
	}, with...)
}

func me(r *web.Request) *web.Response {
	user := r.User[User]()

	return web.JSON(map[string]any{"id": user.ID, "email": user.Email})
}

// logIn signs a user in by email alone, as a test login, with the methods
// in amr, separated by commas, and the acr, if any.
func logIn(r *web.Request) *web.Response {
	form, _ := r.Bind[struct {
		Email string `json:"email"`
		AMR   string `json:"amr"`
		ACR   string `json:"acr"`
	}]()
	user, err := model.Query[User]().WhereEq("email", form.Email).First(r)
	if err != nil {
		return web.Fail(err)
	}
	if err := auth.Login(r, &user, false); err != nil {
		return web.Fail(err)
	}
	var amr []string
	if form.AMR != "" {
		amr = strings.Split(form.AMR, ",")
	}
	passportoidc.AuthenticatedWithACR(r, form.ACR, amr...)

	return web.Text("Signed in")
}

func logOut(r *web.Request) *web.Response {
	if err := passportoidc.Logout(r); err != nil {
		return web.Fail(err)
	}

	return web.Text("Signed out")
}

func createUser(t testing.TB, client *laraveltest.Client, user User) *User {
	t.Helper()
	if err := model.Create(client.Context(), &user); err != nil {
		t.Fatal(err)
	}

	return &user
}

func taylor(t testing.TB, client *laraveltest.Client) *User {
	t.Helper()

	return taylorAt(t, client, "taylor@example.com")
}

// taylorAt creates Taylor with email. A test with two applications gives the
// second its own address: on a shared Postgres or MySQL test database, both
// applications' open test transactions would otherwise wait on each other for
// the same unique email.
func taylorAt(t testing.TB, client *laraveltest.Client, email string) *User {
	t.Helper()
	phone, company, verified := "+1 501 555 0100", "Laravel", client.Now()

	return createUser(t, client, User{Name: "Taylor Otwell", Email: email, Phone: &phone, Company: &company, VerifiedAt: &verified})
}

// signIn signs user in on the client's browser, with a real session.
func signIn(t testing.TB, client *laraveltest.Client, user *User) {
	t.Helper()
	client.Post("/login", url.Values{"email": {user.Email}}).AssertOK()
}

// register registers a client the way Claude does, returning its ID.
func register(t testing.TB, client *laraveltest.Client) string {
	t.Helper()
	body := map[string]any{"client_name": "Claude", "redirect_uris": []string{redirectURI}}
	res := client.PostJSON("/oauth/register", body).AssertCreated()

	return res.JSON[map[string]any]()["client_id"].(string)
}

func findClient(t testing.TB, client *laraveltest.Client, id string) *passport.Client {
	t.Helper()
	found, err := passport.FindClient(client.Context(), id)
	if err != nil || found == nil {
		t.Fatalf("there's no client %s: %v", id, err)
	}

	return found
}

func authorizeURL(clientID, scope string, extra ...string) string {
	query := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {scope},
		"state":                 {"xyz"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	for i := 0; i+1 < len(extra); i += 2 {
		query.Set(extra[i], extra[i+1])
	}

	return "/oauth/authorize?" + query.Encode()
}

// authorize opens the consent screen on the client's signed-in browser and
// approves it, returning the code.
func authorize(t testing.TB, client *laraveltest.Client, uri string) string {
	t.Helper()
	screen := client.WithHeader("X-Inertia", "true").Get(uri).AssertOK()
	authToken := screen.Prop[string]("authToken")
	approved := client.Post("/oauth/authorize", url.Values{"auth_token": {authToken}})

	return param(t, approved, "code")
}

// param returns a query parameter of the redirect's Location.
func param(t testing.TB, res *webtest.Response, name string) string {
	t.Helper()
	location := res.Header.Get("Location")
	if len(res.Redirects) > 0 {
		location = res.Redirects[0].Header.Get("Location")
	}
	parsed, err := url.Parse(location)
	if err != nil || location == "" {
		t.Fatalf("the response doesn't redirect to a URL: %q (status %d, body %s)", location, res.Status, res.Body)
	}

	return parsed.Query().Get(name)
}

func exchange(client *laraveltest.Client, clientID, code string) *webtest.Response {
	return client.NewBrowser().Post("/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	})
}

func refresh(client *laraveltest.Client, clientID, refreshToken string) *webtest.Response {
	return client.NewBrowser().Post("/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"refresh_token": {refreshToken},
	})
}

// connect signs user in, registers a client, and walks the authorization
// code flow with scope and the nonce, returning the client ID and the token
// response.
func connect(t testing.TB, client *laraveltest.Client, user *User, scope string) (string, map[string]any) {
	t.Helper()
	signIn(t, client, user)
	clientID := register(t, client)
	code := authorize(t, client, authorizeURL(clientID, scope, "nonce", nonce))
	tokens := exchange(client, clientID, code).AssertOK().JSON[map[string]any]()

	return clientID, tokens
}

// bearer calls path from a browser of its own with token.
func bearer(client *laraveltest.Client, method, path string, token any) *webtest.Response {
	browser := client.NewBrowser().WithHeader("Accept", "application/json").WithToken(token.(string))
	if method == "POST" {
		return browser.Post(path, nil)
	}

	return browser.Get(path)
}

// laraveltestEnv sets environment variables, given as names and values.
func laraveltestEnv(pairs ...string) laraveltest.Option {
	vars := map[string]string{}
	for i := 0; i+1 < len(pairs); i += 2 {
		vars[pairs[i]] = pairs[i+1]
	}

	return laraveltest.Env(vars)
}
