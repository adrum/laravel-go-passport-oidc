package passportoidc

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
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
	JWTBearer         JWTBearerConfig

	// envErr is a setting in the environment that can't be read, which
	// check reports.
	envErr error
}

// TokenExchangeConfig is the token exchange grant (RFC 8693) at
// /oauth/token.
type TokenExchangeConfig struct {
	IDJAG TokenExchangeIDJAGConfig
}

// TokenExchangeIDJAGConfig is issuing Identity Assertion JWT Authorization
// Grants (ID-JAGs): a client exchanges an ID token this provider issued it for an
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

// JWTBearerConfig is the JWT bearer grant (RFC 7523) at /oauth/token.
type JWTBearerConfig struct {
	IDJAG JWTBearerIDJAGConfig
}

// JWTBearerIDJAGConfig is accepting ID-JAGs in the JWT bearer grant: an
// enterprise IdP vouches for one of its users to this provider, which then
// issues a Passport access token without the user signing in again. This is
// how MCP enterprise-managed authorization connects a user's MCP client to
// an MCP server.
//
// The variables that set each field are named after its key in
// openid-connect's jwt_bearer.id_jag settings, such as
// OIDC_JWT_BEARER_ID_JAG_MAX_LIFETIME for max_lifetime.
type JWTBearerIDJAGConfig struct {
	// Enabled accepts ID-JAGs. OIDC_JWT_BEARER_ID_JAG_ENABLED sets it; it's
	// off unless set.
	Enabled bool
	// Audience is this authorization server's issuer identifier, which an
	// ID-JAG's aud must equal exactly. OIDC_JWT_BEARER_ID_JAG_AUDIENCE sets
	// it; it's the provider's issuer unless set.
	Audience string
	// SubjectResolver finds the user an ID-JAG is for. It's required when
	// Enabled.
	SubjectResolver SubjectResolver
	// Algorithms are those an ID-JAG may be signed with, RS256 and ES256
	// unless set. RS384, RS512 and ES384 may be added; none, HMAC and
	// anything else are never accepted. OIDC_JWT_BEARER_ID_JAG_ALGORITHMS
	// sets them, separated by commas or spaces.
	Algorithms []string
	// Leeway is how far an issuer's clock may drift from the provider's
	// when checking an ID-JAG's exp, iat and nbf:
	// OIDC_JWT_BEARER_ID_JAG_LEEWAY seconds, 60 unless set.
	Leeway time.Duration
	// MaxLifetime is the longest an ID-JAG may be valid for, from its iat to
	// its exp: OIDC_JWT_BEARER_ID_JAG_MAX_LIFETIME seconds, 600 unless set.
	MaxLifetime time.Duration
	// Resources are the resources (RFC 8707) tokens may be for, such as the
	// MCP servers' URLs. OIDC_JWT_BEARER_ID_JAG_RESOURCES sets them,
	// separated by commas or spaces. At least one is required.
	Resources []string
	// DefaultResource is the resource a token is for when neither the
	// ID-JAG nor the request names one. It must be one of Resources.
	// OIDC_JWT_BEARER_ID_JAG_DEFAULT_RESOURCE sets it.
	DefaultResource string
	// IssueRefreshToken adds a refresh token to the answer. It's off unless
	// set, since a client should present a new ID-JAG instead, which keeps
	// the IdP's policy in the loop. OIDC_JWT_BEARER_ID_JAG_ISSUE_REFRESH_TOKEN
	// sets it.
	IssueRefreshToken bool
	// RequireConfidentialClient refuses clients without a secret.
	// OIDC_JWT_BEARER_ID_JAG_REQUIRE_CONFIDENTIAL_CLIENT sets it; it's on
	// unless set.
	RequireConfidentialClient bool
	// JWKSCacheTTL is how long an issuer's keys are kept before they're
	// fetched again: OIDC_JWT_BEARER_ID_JAG_JWKS_CACHE_TTL seconds, 3600
	// unless set. An ID-JAG signed by a key they lack fetches them again, at
	// most once a minute for each issuer.
	JWKSCacheTTL time.Duration
	// AllowPrivateHosts fetches issuers' metadata and keys from private
	// addresses and over plain HTTP, for local development only. Otherwise
	// they're fetched over HTTPS from public addresses only, without
	// following redirects. OIDC_JWT_BEARER_ID_JAG_ALLOW_PRIVATE_HOSTS sets it.
	AllowPrivateHosts bool
	// TrustedIssuers are the IdPs whose ID-JAGs are accepted. At least one
	// is required. OIDC_JWT_BEARER_ID_JAG_TRUSTED_ISSUERS names them,
	// separated by commas or spaces, and each reads its settings from
	// variables named after it: the issuer reusser-id reads
	// OIDC_JWT_BEARER_ID_JAG_REUSSER_ID_ISSUER,
	// OIDC_JWT_BEARER_ID_JAG_REUSSER_ID_SUBJECT_CLAIM, and so on.
	TrustedIssuers []TrustedIssuer
}

// jwtBearerPrefix begins the variables of the JWT bearer grant's settings.
const jwtBearerPrefix = "OIDC_JWT_BEARER_ID_JAG_"

// issuerName is what a trusted issuer's name may hold, since it's an
// environment variable prefix.
var issuerName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)

// jwtBearerFromEnv reads the JWT bearer grant's settings.
func jwtBearerFromEnv(env *config.Env) (JWTBearerIDJAGConfig, error) {
	const prefix = jwtBearerPrefix
	cfg := JWTBearerIDJAGConfig{
		Enabled:                   env.Bool(prefix+"ENABLED", false),
		Audience:                  env.String(prefix+"AUDIENCE", ""),
		Algorithms:                splitList(env.String(prefix+"ALGORITHMS", "RS256,ES256")),
		Leeway:                    time.Duration(env.Int(prefix+"LEEWAY", 60)) * time.Second,
		MaxLifetime:               time.Duration(env.Int(prefix+"MAX_LIFETIME", 600)) * time.Second,
		Resources:                 splitList(env.String(prefix+"RESOURCES", "")),
		DefaultResource:           env.String(prefix+"DEFAULT_RESOURCE", ""),
		IssueRefreshToken:         env.Bool(prefix+"ISSUE_REFRESH_TOKEN", false),
		RequireConfidentialClient: env.Bool(prefix+"REQUIRE_CONFIDENTIAL_CLIENT", true),
		JWKSCacheTTL:              time.Duration(env.Int(prefix+"JWKS_CACHE_TTL", 3600)) * time.Second,
		AllowPrivateHosts:         env.Bool(prefix+"ALLOW_PRIVATE_HOSTS", false),
	}
	for _, name := range splitList(env.String(prefix+"TRUSTED_ISSUERS", "")) {
		if !issuerName.MatchString(name) {
			return cfg, fmt.Errorf("passportoidc: %sTRUSTED_ISSUERS names %q, which isn't an issuer name: use letters, digits, dashes and underscores", prefix, name)
		}
		vars := prefix + envPrefix(name)
		issuer := env.String(vars+"_ISSUER", "")
		if issuer == "" {
			return cfg, fmt.Errorf("passportoidc: set %s_ISSUER to accept ID-JAGs from the trusted issuer %s, or remove it from %sTRUSTED_ISSUERS", vars, name, prefix)
		}
		cfg.TrustedIssuers = append(cfg.TrustedIssuers, TrustedIssuer{
			Name:                 name,
			Issuer:               issuer,
			JWKSURI:              env.String(vars+"_JWKS_URI", ""),
			AllowedClientIDs:     splitList(env.String(vars+"_ALLOWED_CLIENT_IDS", "")),
			SubjectClaim:         env.String(vars+"_SUBJECT_CLAIM", "sub"),
			AllowEmailFallback:   env.Bool(vars+"_ALLOW_EMAIL_FALLBACK", false),
			TrustUnverifiedEmail: env.Bool(vars+"_TRUST_UNVERIFIED_EMAIL", false),
		})
	}

	return cfg, nil
}

// envPrefix is the prefix of a trusted issuer's variables: reusser-id reads
// REUSSER_ID_*.
func envPrefix(name string) string {
	return strings.ReplaceAll(strings.ToUpper(name), "-", "_")
}

// splitList splits a list separated by commas or spaces.
func splitList(value string) []string {
	return strings.FieldsFunc(value, func(c rune) bool { return c == ',' || c == ' ' })
}

// defaults fills in the settings an application left at their zero value.
func (c *JWTBearerIDJAGConfig) defaults() {
	if len(c.Algorithms) == 0 {
		c.Algorithms = []string{"RS256", "ES256"}
	}
	if c.MaxLifetime <= 0 {
		c.MaxLifetime = 10 * time.Minute
	}
	if c.JWKSCacheTTL <= 0 {
		c.JWKSCacheTTL = time.Hour
	}
	c.Leeway = max(c.Leeway, 0)
	for i := range c.TrustedIssuers {
		if c.TrustedIssuers[i].SubjectClaim == "" {
			c.TrustedIssuers[i].SubjectClaim = "sub"
		}
	}
}

// check reports a setting that can't work while ID-JAGs are accepted.
func (c *JWTBearerIDJAGConfig) check() error {
	if !c.Enabled {
		return nil
	}
	const prefix = jwtBearerPrefix
	switch {
	case c.SubjectResolver == nil:
		return errors.New("passportoidc: accepting ID-JAGs needs a SubjectResolver in JWTBearer.IDJAG to find their users")
	case len(c.Resources) == 0:
		return fmt.Errorf("passportoidc: accepting ID-JAGs needs the resources tokens may be for: set %sRESOURCES", prefix)
	case len(c.TrustedIssuers) == 0:
		return fmt.Errorf("passportoidc: accepting ID-JAGs needs an issuer to trust: set %sTRUSTED_ISSUERS", prefix)
	case c.DefaultResource != "" && !slices.Contains(c.Resources, c.DefaultResource):
		return fmt.Errorf("passportoidc: the ID-JAG default resource %q isn't one of %sRESOURCES", c.DefaultResource, prefix)
	}
	for _, alg := range c.Algorithms {
		if !slices.Contains(idjagAlgorithms, alg) {
			return fmt.Errorf("passportoidc: ID-JAGs can't be signed with %q: use any of %s", alg, strings.Join(idjagAlgorithms, ", "))
		}
	}

	names, issuers := map[string]string{}, map[string]bool{}
	for _, trusted := range c.TrustedIssuers {
		label := cmp.Or(trusted.Name, trusted.Issuer)
		switch {
		case trusted.Issuer == "":
			return fmt.Errorf("passportoidc: the trusted issuer %s has no Issuer", label)
		case issuers[trusted.Issuer]:
			return fmt.Errorf("passportoidc: the issuer %s is trusted twice", trusted.Issuer)
		}
		issuers[trusted.Issuer] = true
		if trusted.Name != "" {
			// reusser-id and reusser_id would read the same variables.
			key := envPrefix(trusted.Name)
			if other, ok := names[key]; ok {
				return fmt.Errorf("passportoidc: the trusted issuers %s and %s read the same %s%s_* variables: rename one", other, trusted.Name, prefix, key)
			}
			names[key] = trusted.Name
		}
		for _, uri := range []string{trusted.Issuer, trusted.JWKSURI} {
			if uri == "" {
				continue
			}
			parsed, err := url.Parse(uri)
			if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && (parsed.Scheme != "http" || !c.AllowPrivateHosts)) {
				return fmt.Errorf("passportoidc: the trusted issuer %s has the URL %q: use an https URL", label, uri)
			}
		}
	}

	return nil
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
	jwtBearer, envErr := jwtBearerFromEnv(env)

	return Config{
		JWTBearer:       JWTBearerConfig{IDJAG: jwtBearer},
		envErr:          envErr,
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
	if c.envErr != nil {
		return c.envErr
	}
	c.JWTBearer.IDJAG.defaults()
	if err := c.JWTBearer.IDJAG.check(); err != nil {
		return err
	}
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
