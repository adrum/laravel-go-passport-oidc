// Package passportoidc is the OpenID Connect layer on Passport for Laravel
// for Go, after ronvanderheijden/openid-connect for Laravel Passport: ID
// tokens from the token endpoint, claims by scope, discovery, the userinfo
// endpoint, RP-Initiated Logout, Back-Channel Logout, and ID-JAGs: issuing
// them through a token exchange, and accepting them in the JWT bearer grant.
//
// Install it in bootstrap/app.go around the application's Passport, in place
// of Passport itself:
//
//	Packages: []laravel.Package{
//		passportoidc.New(passport.New[models.User]()),
//	},
//
// A token request whose grant holds the openid scope then answers with an
// id_token too.
package passportoidc

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/middleware"
	"go.laravel.com/routing"
	"go.laravel.com/schedule"
	"go.laravel.com/web"

	passport "github.com/reusserdesign/laravel-go-passport"

	"github.com/adrum/laravel-go-passport-oidc/migrations"
)

// OIDC is the package, around the Passport of the application's user type U.
type OIDC[U auth.Authenticatable] struct {
	passport  *passport.Passport[U]
	configure []func(cfg *Config)
	// config is the settings the last Register read.
	config Config
}

// New returns the package, which installs p with OpenID Connect added: its
// scopes, the nonce, and the hooks that issue ID tokens. Each configure
// function changes the settings read from the environment.
func New[U auth.Authenticatable](p *passport.Passport[U], configure ...func(cfg *Config)) *OIDC[U] {
	o := &OIDC[U]{passport: p, configure: configure}
	p.Configure(o.extendPassport)

	return o
}

// Server is the OpenID Connect layer's state that doesn't depend on the user
// type.
type Server struct {
	config Config
	appURL string
	// claims returns the claims of the user userID, or nil when there's no
	// such user.
	claims func(ctx context.Context, userID int64) (Claims, error)
	// transport sends logout tokens.
	transport func() http.RoundTripper
	// idjag checks the ID-JAGs presented, while they're accepted.
	idjag *idjagVerifier
	// reauthenticating is set once Reauthenticate has run, so an
	// authorization request with max_age or acr_values isn't approved
	// without it.
	reauthenticating atomic.Bool
}

// From returns the Server that ctx's application installed.
func From(ctx context.Context) *Server {
	return laravel.ServicesOf[*Server](ctx)
}

// Config returns the settings.
func (s *Server) Config() *Config {
	return &s.config
}

// Register installs Passport and the OpenID Connect layer. Its routes, beside
// Passport's:
//
//	GET          /.well-known/openid-configuration   bare, discovery
//	GET          /oauth/jwks                         bare, the signing keys
//	GET, POST    /oauth/userinfo                     bare, the user's claims
//	GET, POST    /oauth/logout                       web, RP-Initiated Logout, when enabled
//
// While it issues or accepts ID-JAGs, it answers POST /oauth/token for the
// token exchange or JWT bearer grant type, and the authorization server
// metadata, ahead of Passport, which answers every other grant type.
func (o *OIDC[U]) Register(app *laravel.Registrar) error {
	cfg := configFromEnv(app.Env())
	for _, change := range o.configure {
		change(&cfg)
	}
	if err := cfg.check(); err != nil {
		return err
	}
	o.config = cfg
	if err := o.passport.Register(app); err != nil {
		return err
	}

	server := &Server{config: cfg, appURL: strings.TrimRight(app.Config().App.URL, "/"), claims: o.claimsOf}
	server.transport = sync.OnceValue(func() http.RoundTripper { return logoutTransport(&server.config.BackchannelLogout) })
	app.Services(server)
	app.Migrations(migrations.All...)
	app.Jobs(SendLogoutToken{})
	app.Commands(&Prune{}, &SetClient{})
	app.Schedule(func(_ context.Context, s *schedule.Schedule) {
		s.Command("oidc:prune").Daily()
	})

	if cfg.JWTBearer.IDJAG.Enabled {
		server.idjag = newIDJAGVerifier(cfg.JWTBearer.IDJAG)
	}
	if cfg.TokenExchange.IDJAG.Enabled || cfg.JWTBearer.IDJAG.Enabled {
		// Passport answers /oauth/token and its metadata, so the ID-JAG
		// grants go in front of it.
		app.Middleware(func(m *laravel.Middleware) {
			m.Global.Append(tokenEndpoint[U]{o: o})
		})
	}

	app.Bare(func(route *routing.Router, _ *config.Config) {
		if cfg.Discovery {
			route.Get("/.well-known/openid-configuration", showConfiguration).Name("oidc.discovery")
		}
		if cfg.JWKS {
			route.Get("/oauth/jwks", showJWKS).Name("oidc.jwks")
		}
		if cfg.UserInfo {
			route.Get("/oauth/userinfo", o.userInfo).Name("oidc.userinfo")
			route.Post("/oauth/userinfo", o.userInfo)
		}
	})
	if cfg.EndSession.Enabled {
		app.Web(func(route *routing.Router, _ *config.Config) {
			route.Get(cfg.EndSession.Path, endSession).Name("oidc.end_session")
			// A relying party posts here from its own origin, without this
			// application's CSRF token. The confirmation it may lead to
			// carries a one-time token of its own instead.
			route.Post(cfg.EndSession.Path, endSession).Without(middleware.ValidateCSRFToken{})
		})
	}

	return nil
}

// extendPassport adds OpenID Connect to Passport's settings: the issuer, the
// scopes, the nonce, and the hooks, keeping hooks already set.
func (o *OIDC[U]) extendPassport(cfg *passport.Config) {
	if o.config.Issuer != "" {
		cfg.Issuer = o.config.Issuer
	}
	scopes := slices.Clone(o.config.Scopes)
	for _, set := range o.config.ClaimSets {
		scopes = append(scopes, passport.Scope{ID: set.Scope, Description: set.Scope})
	}
	for _, scope := range scopes {
		if _, ok := cfg.Scope(scope.ID); !ok {
			cfg.Scopes = append(cfg.Scopes, scope)
		}
	}

	for _, name := range []string{"nonce", "max_age", "acr_values"} {
		if !slices.Contains(cfg.Hooks.Parameters, name) {
			cfg.Hooks.Parameters = append(cfg.Hooks.Parameters, name)
		}
	}
	approved, issuing := cfg.Hooks.Approved, cfg.Hooks.Issuing
	cfg.Hooks.Approved = func(r *web.Request, approval passport.Approval) error {
		if approved != nil {
			if err := approved(r, approval); err != nil {
				return err
			}
		}

		return remember(r, approval)
	}
	cfg.Hooks.Issuing = func(ctx context.Context, issuance *passport.Issuance) error {
		if issuing != nil {
			if err := issuing(ctx, issuance); err != nil {
				return err
			}
		}

		return addIDToken(ctx, issuance)
	}
}

// claimsOf returns the claims of the user userID, or nil when Passport can't
// find them.
func (o *OIDC[U]) claimsOf(ctx context.Context, userID int64) (Claims, error) {
	user, err := o.passport.Users().Find(ctx, strconv.FormatInt(userID, 10))
	if user == nil || err != nil {
		return nil, err
	}

	return claimsOf(ctx, user)
}

// codeLifetime is how long the details of an approval are kept for its code:
// as long as the longer-lived kind of code.
func codeLifetime(ctx context.Context) time.Duration {
	cfg := passport.From(ctx).Config()

	return max(cfg.AuthCodeLifetime, cfg.DeviceCodeLifetime)
}

var _ laravel.Package = (*OIDC[noUser])(nil)

// noUser stands in for an application's user type.
type noUser struct{}

func (noUser) AuthIdentifier() string    { return "" }
func (noUser) AuthPassword() string      { return "" }
func (noUser) AuthRememberToken() string { return "" }
