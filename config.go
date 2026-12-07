package passportoidc

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"go.laravel.com/config"

	passport "github.com/reusserdesign/laravel-go-passport"
)

// Config is the OpenID Connect layer's settings. Register reads them from
// the environment, then hands them to each function given to [New]:
//
//	passportoidc.New(passport.New[models.User](), func(cfg *passportoidc.Config) {
//		cfg.ClaimSets = append(cfg.ClaimSets, passportoidc.ClaimSet{Scope: "company", Claims: []string{"company_name"}})
//	})
type Config struct {
	// Issuer is what this provider calls itself: the iss of every ID token
	// and access token, the issuer discovery names, and the one an
	// id_token_hint must carry. OIDC_ISSUER sets it, replacing
	// PASSPORT_ISSUER; when both are empty, it's APP_URL. It never comes
	// from the request, so a proxy that changes the scheme or host can't
	// make the provider disagree with itself.
	Issuer string
	// IDTokenLifetime is how long an ID token is valid:
	// OIDC_ID_TOKEN_MINUTES, an hour unless set.
	IDTokenLifetime time.Duration

	// Scopes describe openid and the standard claim scopes on the consent
	// screen. Passport learns each one it doesn't have already.
	Scopes []passport.Scope
	// ClaimSets are scopes of the application's own and the claims each
	// releases, added to the standard ones (profile, email, address and
	// phone), which they can't replace. A claim set's scope is registered
	// with Passport, described by its name, unless the application
	// registers it first.
	ClaimSets []ClaimSet

	// Discovery serves /.well-known/openid-configuration. OIDC_DISCOVERY
	// sets it; it's on unless set.
	Discovery bool
	// JWKS serves the signing keys at /oauth/jwks too, where Laravel
	// Passport's openid-connect package serves them, as well as at
	// Passport's /.well-known/jwks.json. OIDC_JWKS sets it; it's on unless
	// set.
	JWKS bool
	// UserInfo serves the userinfo endpoint at /oauth/userinfo.
	// OIDC_USERINFO sets it; it's on unless set.
	UserInfo bool

	EndSession EndSessionConfig
}

// EndSessionConfig is RP-Initiated Logout: an end session endpoint where a
// relying party sends the user to log out of the provider.
type EndSessionConfig struct {
	// Enabled serves the endpoint. OIDC_END_SESSION sets it; it's off unless
	// set, since it adds a route that ends sessions.
	Enabled bool
	// Path is where the endpoint is: OIDC_END_SESSION_PATH, /oauth/logout
	// unless set.
	Path string
	// Confirm is when the user is asked before their session ends:
	// OIDC_END_SESSION_CONFIRM, [ConfirmUnverified] unless set. true and
	// false read as always and never.
	Confirm Confirm
	// RequireIDTokenHint honors a post_logout_redirect_uri only for a
	// request with a verified id_token_hint, rather than also for one that
	// names its client_id, which anyone can. OIDC_END_SESSION_REQUIRE_ID_TOKEN_HINT
	// sets it; it's on unless set.
	RequireIDTokenHint bool
	// DefaultRedirect is where the browser goes when there's no
	// post_logout_redirect_uri to honor: OIDC_END_SESSION_DEFAULT_REDIRECT,
	// / unless set.
	DefaultRedirect string
}

// Confirm is when the end session endpoint asks the user to confirm.
type Confirm string

const (
	// ConfirmUnverified asks unless the request carries a verified
	// id_token_hint issued to the signed-in user, as RP-Initiated Logout
	// section 2 requires.
	ConfirmUnverified Confirm = "unverified"
	// ConfirmAlways always asks.
	ConfirmAlways Confirm = "always"
	// ConfirmNever never asks.
	ConfirmNever Confirm = "never"
)

// StandardScopes describes openid and the standard claim scopes.
func StandardScopes() []passport.Scope {
	return []passport.Scope{
		{ID: ScopeOpenID, Description: "Confirm who you are"},
		{ID: "profile", Description: "See your profile information"},
		{ID: "email", Description: "See your email address"},
		{ID: "address", Description: "See your address"},
		{ID: "phone", Description: "See your phone number"},
	}
}

func configFromEnv(env *config.Env) Config {
	return Config{
		Issuer:          env.String("OIDC_ISSUER", ""),
		IDTokenLifetime: time.Duration(max(env.Int("OIDC_ID_TOKEN_MINUTES", 60), 1)) * time.Minute,
		Scopes:          StandardScopes(),
		Discovery:       env.Bool("OIDC_DISCOVERY", true),
		JWKS:            env.Bool("OIDC_JWKS", true),
		UserInfo:        env.Bool("OIDC_USERINFO", true),
		EndSession: EndSessionConfig{
			Enabled:            env.Bool("OIDC_END_SESSION", false),
			Path:               env.String("OIDC_END_SESSION_PATH", "/oauth/logout"),
			Confirm:            confirmFrom(env.String("OIDC_END_SESSION_CONFIRM", "")),
			RequireIDTokenHint: env.Bool("OIDC_END_SESSION_REQUIRE_ID_TOKEN_HINT", true),
			DefaultRedirect:    env.String("OIDC_END_SESSION_DEFAULT_REDIRECT", "/"),
		},
	}
}

// confirmFrom reads OIDC_END_SESSION_CONFIRM, accepting true and false as
// always and never.
func confirmFrom(value string) Confirm {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "":
		return ConfirmUnverified
	case "true", "1", "yes":
		return ConfirmAlways
	case "false", "0", "no":
		return ConfirmNever
	}

	return Confirm(strings.ToLower(strings.TrimSpace(value)))
}

// check reports a setting that can't work.
func (c *Config) check() error {
	switch c.EndSession.Confirm {
	case ConfirmUnverified, ConfirmAlways, ConfirmNever:
	default:
		return fmt.Errorf("passportoidc: OIDC_END_SESSION_CONFIRM is %q: use unverified, always or never", c.EndSession.Confirm)
	}
	if !strings.HasPrefix(c.EndSession.Path, "/") {
		return fmt.Errorf("passportoidc: the end session path %q must start with /", c.EndSession.Path)
	}
	if c.IDTokenLifetime <= 0 {
		return errors.New("passportoidc: the ID token lifetime must be positive")
	}
	seen := map[string]bool{}
	for _, set := range c.ClaimSets {
		switch {
		case set.Scope == "" || strings.ContainsAny(set.Scope, " \t\n"):
			return fmt.Errorf("passportoidc: the claim set scope %q isn't a scope", set.Scope)
		case set.Scope == ScopeOpenID || slices.ContainsFunc(StandardClaimSets(), func(standard ClaimSet) bool { return standard.Scope == set.Scope }):
			return fmt.Errorf("passportoidc: the claim set %q would replace a standard scope, which can't be changed", set.Scope)
		case seen[set.Scope]:
			return fmt.Errorf("passportoidc: there are two claim sets for %q", set.Scope)
		}
		seen[set.Scope] = true
	}

	return nil
}

// claimSets returns the standard claim sets and the application's.
func (c *Config) claimSets() []ClaimSet {
	return append(StandardClaimSets(), c.ClaimSets...)
}
