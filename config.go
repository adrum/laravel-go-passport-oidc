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
	// and access token, and the issuer discovery names. OIDC_ISSUER sets it,
	// replacing PASSPORT_ISSUER; when both are empty, it's APP_URL. It never
	// comes from the request, so a proxy that changes the scheme or host
	// can't make the provider disagree with itself.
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
}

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
	}
}

// check reports a setting that can't work.
func (c *Config) check() error {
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
