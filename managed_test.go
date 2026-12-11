package passportoidc_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"testing"
	"time"

	"go.laravel.com/laraveltest"
	"go.laravel.com/webtest"

	passportoidc "github.com/adrum/laravel-go-passport-oidc"
	passport "github.com/reusserdesign/laravel-go-passport"
)

// TestManagedSignInAsTheGatewayDoesIt walks MCP enterprise-managed sign-in
// the way Reusser's gateway does, with this package as both the IdP and the
// app: the gateway signs the user in at the IdP, exchanges the ID token for
// an ID-JAG (refreshing the ID token once when it's stale), and presents the
// ID-JAG at the app, which finds the IdP's keys through its metadata.
func TestManagedSignInAsTheGatewayDoesIt(t *testing.T) {
	// The IdP is served over HTTP, so the app fetches its metadata and keys
	// as it would in production.
	var issuer *laraveltest.Client
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res := issuer.NewBrowser().Get(r.URL.RequestURI())
		w.Header().Set("Content-Type", res.Header.Get("Content-Type"))
		w.WriteHeader(res.Status)
		_, _ = w.Write([]byte(res.Body))
	}))
	t.Cleanup(server.Close)

	// The app, with the gateway's client registered for the JWT bearer grant.
	var subjects []passportoidc.IDJAGSubject
	app := newBearerApp(t, &idp{}, func(cfg *passportoidc.JWTBearerIDJAGConfig) {
		cfg.TrustedIssuers = []passportoidc.TrustedIssuer{{Issuer: server.URL, SubjectClaim: "public_id", AllowEmailFallback: true}}
		cfg.SubjectResolver = func(ctx context.Context, subject passportoidc.IDJAGSubject) (string, error) {
			subjects = append(subjects, subject)

			return byEmail(ctx, subject)
		}
	})
	local := taylor(t, app)
	appClient := idjagClient(t, app, false, passportoidc.GrantTypeJWTBearer)

	// The gateway reads the app's authorization server metadata: its issuer
	// is the ID-JAG's audience.
	metadata := app.Get("/.well-known/oauth-authorization-server/mcp").AssertOK().JSON[map[string]any]()
	audience, _ := metadata["issuer"].(string)
	if audience != appURL || !slices.Contains(toStrings(metadata["grant_types_supported"]), passportoidc.GrantTypeJWTBearer) {
		t.Fatalf("the app's metadata is %v", metadata)
	}

	// The IdP, whose policy maps the app's issuer to the gateway's client
	// there, and adds the claims the app resolves users by.
	issuer = newAppWith(t, passportoidc.New(passport.New[User](), func(cfg *passportoidc.Config) {
		cfg.TokenExchange.IDJAG.Enabled = true
		cfg.TokenExchange.IDJAG.Policy = func(_ context.Context, request passportoidc.IDJAGRequest) (passportoidc.IDJAGDecision, error) {
			if request.Audience != appURL {
				return passportoidc.DenyIDJAG("invalid_target", ""), nil
			}
			user := request.User.(*User)
			// Taylor has another address at the IdP than at the app, which
			// resolves people by email: the IdP's directory maps it.
			email := user.Email
			if email == "taylor@id.example.com" {
				email = local.Email
			}

			return passportoidc.AllowIDJAG(appClient.ID.String(), request.Scopes, 5*time.Minute, passportoidc.Claims{
				"public_id":      "usr_" + strconv.FormatInt(user.ID, 10),
				"email":          email,
				"email_verified": true,
			}), nil
		}
	}), true, laraveltestEnv("APP_URL", server.URL, "OIDC_ISSUER", server.URL))
	user := taylorAt(t, issuer, "taylor@id.example.com")
	gateway := idjagClient(t, issuer, false)
	idpMetadata := issuer.Get("/.well-known/openid-configuration").AssertOK().JSON[map[string]any]()
	if !slices.Equal(toStrings(idpMetadata["identity_chaining_requested_token_types_supported"]), []string{passportoidc.TokenTypeIDJAG}) {
		t.Fatalf("the IdP's discovery is %v", idpMetadata)
	}

	// The gateway signs the user in at the IdP, authenticating with
	// client_secret_post, as it does everywhere.
	signInWith(t, issuer, user, "", "pwd", "mfa")
	code := authorize(t, issuer, authorizeURL(gateway.ID.String(), "openid email"))
	tokens := issuer.NewBrowser().Post("/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
		"client_id":     {gateway.ID.String()},
		"client_secret": {idjagSecret},
	}).AssertOK().JSON[map[string]any]()

	exchangeAt := func(idToken string) *webtest.Response {
		return issuer.NewBrowser().Post("/oauth/token", url.Values{
			"grant_type":           {passportoidc.GrantTypeTokenExchange},
			"requested_token_type": {passportoidc.TokenTypeIDJAG},
			"subject_token":        {idToken},
			"subject_token_type":   {passportoidc.TokenTypeIDToken},
			"audience":             {audience},
			"resource":             {mcpResource},
			"scope":                {"mcp:read mcp:write"},
			"client_id":            {gateway.ID.String()},
			"client_secret":        {idjagSecret},
		})
	}

	// Later, the ID token has expired: the exchange fails with
	// invalid_grant, so the gateway refreshes it once and tries again.
	issuer.Travel(2 * time.Hour)
	app.Travel(2 * time.Hour)
	exchangeAt(tokens["id_token"].(string)).AssertBadRequest().AssertJSONPath("error", "invalid_grant")
	refreshed := issuer.NewBrowser().Post("/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tokens["refresh_token"].(string)},
		"client_id":     {gateway.ID.String()},
		"client_secret": {idjagSecret},
	}).AssertOK().JSON[map[string]any]()
	exchanged := exchangeAt(refreshed["id_token"].(string)).AssertOK().JSON[map[string]any]()
	assertion := exchanged["access_token"].(string)

	// At the app: client_secret_post, the same resource, and no scope.
	answer := app.NewBrowser().Post("/oauth/token", url.Values{
		"grant_type":    {passportoidc.GrantTypeJWTBearer},
		"assertion":     {assertion},
		"resource":      {mcpResource},
		"client_id":     {appClient.ID.String()},
		"client_secret": {idjagSecret},
	}).AssertOK().JSON[map[string]any]()
	if answer["scope"] != "mcp:read mcp:write" || answer["expires_in"] == nil || answer["refresh_token"] != nil {
		t.Fatalf("the app answered %v", answer)
	}
	bearer(app, "GET", "/mcp", answer["access_token"]).AssertOK().AssertJSONPath("id", float64(local.ID))
	bearer(app, "GET", "/mcp/other", answer["access_token"]).AssertUnauthorized()

	// The app saw who the IdP vouched for, and how they signed in, through
	// the refresh.
	seen := subjects[len(subjects)-1]
	if seen.Subject != "usr_"+strconv.FormatInt(user.ID, 10) || !seen.EmailFallbackAllowed || seen.Issuer.Issuer != server.URL {
		t.Errorf("the app's resolver saw %+v", seen)
	}
	if !slices.Equal(toStrings(seen.Claims["amr"]), []string{"pwd", "mfa"}) || seen.Claims["auth_time"] == nil {
		t.Errorf("the ID-JAG says amr %v and auth_time %v", seen.Claims["amr"], seen.Claims["auth_time"])
	}

	// A member the app doesn't know is access_denied, which the gateway
	// answers by sending them through the app's own OAuth.
	stranger := createUser(t, issuer, User{Name: "Stranger", Email: "stranger@example.com"})
	signInWith(t, issuer, stranger, "", "pwd")
	code = authorize(t, issuer, authorizeURL(gateway.ID.String(), "openid"))
	theirs := issuer.NewBrowser().Post("/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
		"client_id":     {gateway.ID.String()},
		"client_secret": {idjagSecret},
	}).AssertOK().JSON[map[string]any]()
	strangerAssertion := exchangeAt(theirs["id_token"].(string)).AssertOK().JSON[map[string]any]()["access_token"].(string)
	app.NewBrowser().Post("/oauth/token", url.Values{
		"grant_type":    {passportoidc.GrantTypeJWTBearer},
		"assertion":     {strangerAssertion},
		"resource":      {mcpResource},
		"client_id":     {appClient.ID.String()},
		"client_secret": {idjagSecret},
	}).AssertBadRequest().AssertJSONPath("error", "access_denied")
}
