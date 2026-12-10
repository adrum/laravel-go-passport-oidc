package passportoidc

import (
	"errors"
	"fmt"
	"net/http"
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
	// Issuer is what this provider calls itself: the iss of every ID token,
	// access token and logout token, the issuer discovery names, and the one
	// an id_token_hint must carry. OIDC_ISSUER sets it, replacing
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
	// registers it first. A claim set for openid releases its claims to
	// every ID token and userinfo answer, such as an ID of the user's that
	// isn't their sub.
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

	EndSession        EndSessionConfig
	BackchannelLogout BackchannelLogoutConfig
	TokenExchange     TokenExchangeConfig
}

// TokenExchangeConfig is the token exchange grant (RFC 8693) at
// /oauth/token.
type TokenExchangeConfig struct {
	IDJAG TokenExchangeIDJAGConfig
}

// TokenExchangeIDJAGConfig is issuing Identity Assertion JWT Authorization Grants
// (ID-JAGs): a client exchanges an ID token this provider issued it for an
// assertion it presents to another authorization server, which trusts this
// provider, to get an access token there for the same user.
type TokenExchangeIDJAGConfig struct {
	// Enabled issues ID-JAGs. OIDC_TOKEN_EXCHANGE_ID_JAG_ENABLED sets it;
	// it's off unless set.
	Enabled bool
	// Policy decides each exchange. It's required when Enabled.
	Policy IDJAGPolicy
	// MaxTTL is the longest an ID-JAG may last, which a policy can shorten:
	// OIDC_TOKEN_EXCHANGE_ID_JAG_MAX_TTL seconds, 300 unless set.
	MaxTTL time.Duration
	// Leeway is the clock drift allowed on the ID token's exp:
	// OIDC_TOKEN_EXCHANGE_ID_JAG_LEEWAY seconds, 60 unless set.
	Leeway time.Duration
	// RequireConfidentialClient refuses clients without a secret.
	// OIDC_TOKEN_EXCHANGE_ID_JAG_REQUIRE_CONFIDENTIAL_CLIENT sets it; it's on
	// unless set.
	RequireConfidentialClient bool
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

// BackchannelLogoutConfig is Back-Channel Logout: when a session ends, the
// relying parties that took part in it are told with a signed logout token,
// posted server to server.
type BackchannelLogoutConfig struct {
	// Enabled sends logout tokens, puts a sid claim in ID tokens, and says
	// so in discovery. OIDC_BACKCHANNEL_LOGOUT sets it; it's off unless set.
	Enabled bool
	// IncludeSubject adds the user's sub to logout tokens, beside sid.
	// OIDC_BACKCHANNEL_LOGOUT_INCLUDE_SUBJECT sets it; it's on unless set.
	IncludeSubject bool
	// Queue is the queue logout tokens are sent from:
	// OIDC_BACKCHANNEL_LOGOUT_QUEUE, the default queue unless set.
	Queue string
	// Timeout is how long to wait on a relying party:
	// OIDC_BACKCHANNEL_LOGOUT_TIMEOUT seconds, 5 unless set.
	Timeout time.Duration
	// TokenTTL is how long a logout token is valid:
	// OIDC_BACKCHANNEL_LOGOUT_TOKEN_TTL seconds, 120 unless set. It must
	// outlast the delivery retries, the last of which starts 65 seconds
	// after the logout, since every retry sends the same token.
	TokenTTL time.Duration
	// AllowPrivateHosts lets logout tokens go to loopback, private and other
	// non-public addresses, such as in local development.
	// OIDC_BACKCHANNEL_LOGOUT_ALLOW_PRIVATE_HOSTS sets it; it's off unless
	// set, since the provider would otherwise post wherever a client's
	// registration points from inside its own network.
	AllowPrivateHosts bool
	// Transport is the transport logout tokens are sent through, such as one
	// that trusts a private certificate authority. Its dialer is replaced
	// with one that refuses non-public addresses, unless AllowPrivateHosts
	// is set, and its proxy is dropped. Nil uses a clone of
	// http.DefaultTransport.
	Transport *http.Transport
}

// retrySchedule is the wait before each retry of a logout token's delivery.
// It spreads out, so relying parties that went down together aren't all
// retried at once.
var retrySchedule = []time.Duration{5 * time.Second, 15 * time.Second, 45 * time.Second}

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
		BackchannelLogout: BackchannelLogoutConfig{
			Enabled:           env.Bool("OIDC_BACKCHANNEL_LOGOUT", false),
			IncludeSubject:    env.Bool("OIDC_BACKCHANNEL_LOGOUT_INCLUDE_SUBJECT", true),
			Queue:             env.String("OIDC_BACKCHANNEL_LOGOUT_QUEUE", ""),
			Timeout:           time.Duration(max(env.Int("OIDC_BACKCHANNEL_LOGOUT_TIMEOUT", 5), 1)) * time.Second,
			TokenTTL:          time.Duration(max(env.Int("OIDC_BACKCHANNEL_LOGOUT_TOKEN_TTL", 120), 1)) * time.Second,
			AllowPrivateHosts: env.Bool("OIDC_BACKCHANNEL_LOGOUT_ALLOW_PRIVATE_HOSTS", false),
		},
		TokenExchange: TokenExchangeConfig{IDJAG: TokenExchangeIDJAGConfig{
			Enabled:                   env.Bool("OIDC_TOKEN_EXCHANGE_ID_JAG_ENABLED", false),
			MaxTTL:                    time.Duration(env.Int("OIDC_TOKEN_EXCHANGE_ID_JAG_MAX_TTL", 300)) * time.Second,
			Leeway:                    time.Duration(max(env.Int("OIDC_TOKEN_EXCHANGE_ID_JAG_LEEWAY", 60), 0)) * time.Second,
			RequireConfidentialClient: env.Bool("OIDC_TOKEN_EXCHANGE_ID_JAG_REQUIRE_CONFIDENTIAL_CLIENT", true),
		}},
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
	if idjag := c.TokenExchange.IDJAG; idjag.Enabled {
		if idjag.Policy == nil {
			return errors.New("passportoidc: issuing ID-JAGs needs a Policy in TokenExchange.IDJAG")
		}
		if idjag.MaxTTL < time.Second {
			return errors.New("passportoidc: the ID-JAG MaxTTL must be at least a second")
		}
		if idjag.Leeway < 0 {
			return errors.New("passportoidc: the ID-JAG Leeway can't be negative")
		}
	}
	seen := map[string]bool{}
	for _, set := range c.ClaimSets {
		switch {
		case set.Scope == "" || strings.ContainsAny(set.Scope, " \t\n"):
			return fmt.Errorf("passportoidc: the claim set scope %q isn't a scope", set.Scope)
		case slices.ContainsFunc(StandardClaimSets(), func(standard ClaimSet) bool { return standard.Scope == set.Scope }):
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
