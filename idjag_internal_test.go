package passportoidc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"go.laravel.com/config"
)

func TestJWTBearerSettingsComeFromTheEnvironment(t *testing.T) {
	cfg := configFromEnv(config.NewEnv(map[string]string{
		"OIDC_JWT_BEARER_ID_JAG_ENABLED":                         "true",
		"OIDC_JWT_BEARER_ID_JAG_AUDIENCE":                        "https://app.example.com",
		"OIDC_JWT_BEARER_ID_JAG_ALGORITHMS":                      "RS256 ES384",
		"OIDC_JWT_BEARER_ID_JAG_LEEWAY":                          "30",
		"OIDC_JWT_BEARER_ID_JAG_MAX_LIFETIME":                    "300",
		"OIDC_JWT_BEARER_ID_JAG_RESOURCES":                       "https://app.example.com/mcp, https://app.example.com/mcp/admin",
		"OIDC_JWT_BEARER_ID_JAG_DEFAULT_RESOURCE":                "https://app.example.com/mcp",
		"OIDC_JWT_BEARER_ID_JAG_JWKS_CACHE_TTL":                  "600",
		"OIDC_JWT_BEARER_ID_JAG_TRUSTED_ISSUERS":                 "reusser-id, claude",
		"OIDC_JWT_BEARER_ID_JAG_REUSSER_ID_ISSUER":               "https://id.reusser.com",
		"OIDC_JWT_BEARER_ID_JAG_REUSSER_ID_SUBJECT_CLAIM":        "public_id",
		"OIDC_JWT_BEARER_ID_JAG_REUSSER_ID_ALLOW_EMAIL_FALLBACK": "true",
		"OIDC_JWT_BEARER_ID_JAG_REUSSER_ID_ALLOWED_CLIENT_IDS":   "hub, cli",
		"OIDC_JWT_BEARER_ID_JAG_CLAUDE_ISSUER":                   "https://identity.anthropic.com/issuers/org",
		"OIDC_JWT_BEARER_ID_JAG_CLAUDE_JWKS_URI":                 "https://identity.anthropic.com/jwks",
		"OIDC_JWT_BEARER_ID_JAG_CLAUDE_TRUST_UNVERIFIED_EMAIL":   "true",
	}))
	if cfg.envErr != nil {
		t.Fatal(cfg.envErr)
	}

	idjag := cfg.JWTBearer.IDJAG
	if !idjag.Enabled || idjag.Audience != "https://app.example.com" || !slices.Equal(idjag.Algorithms, []string{"RS256", "ES384"}) ||
		idjag.Leeway != 30*time.Second || idjag.MaxLifetime != 5*time.Minute || len(idjag.Resources) != 2 ||
		idjag.DefaultResource != "https://app.example.com/mcp" || idjag.JWKSCacheTTL != 10*time.Minute ||
		!idjag.RequireConfidentialClient || idjag.IssueRefreshToken || idjag.AllowPrivateHosts {
		t.Fatalf("the settings are %+v", idjag)
	}
	reusser, claude := idjag.TrustedIssuers[0], idjag.TrustedIssuers[1]
	if reusser.Issuer != "https://id.reusser.com" || reusser.SubjectClaim != "public_id" || !reusser.AllowEmailFallback ||
		!slices.Equal(reusser.AllowedClientIDs, []string{"hub", "cli"}) || reusser.TrustUnverifiedEmail {
		t.Fatalf("reusser-id is %+v", reusser)
	}
	if claude.JWKSURI != "https://identity.anthropic.com/jwks" || claude.SubjectClaim != "sub" || !claude.TrustUnverifiedEmail || claude.AllowEmailFallback {
		t.Fatalf("claude is %+v", claude)
	}
}

func TestJWTBearerSettingsAreOffAndStrictUnlessSet(t *testing.T) {
	cfg := configFromEnv(config.NewEnv(nil))
	idjag := cfg.JWTBearer.IDJAG
	if idjag.Enabled || !slices.Equal(idjag.Algorithms, []string{"RS256", "ES256"}) || idjag.Leeway != time.Minute ||
		idjag.MaxLifetime != 10*time.Minute || idjag.JWKSCacheTTL != time.Hour || !idjag.RequireConfidentialClient {
		t.Fatalf("the defaults are %+v", idjag)
	}
	if err := cfg.check(); err != nil {
		t.Fatalf("the defaults fail: %v", err)
	}
}

func TestATrustedIssuerWithoutAnIssuerFailsToBoot(t *testing.T) {
	cfg := configFromEnv(config.NewEnv(map[string]string{"OIDC_JWT_BEARER_ID_JAG_TRUSTED_ISSUERS": "acme"}))
	if err := cfg.check(); err == nil || !strings.Contains(err.Error(), "OIDC_JWT_BEARER_ID_JAG_ACME_ISSUER") {
		t.Fatalf("got %v", err)
	}
}

func TestJWTBearerSettingsThatCantWorkFailToBoot(t *testing.T) {
	valid := func() JWTBearerIDJAGConfig {
		return JWTBearerIDJAGConfig{
			Enabled:         true,
			SubjectResolver: func(context.Context, IDJAGSubject) (string, error) { return "", nil },
			Algorithms:      []string{"RS256"},
			Resources:       []string{"https://app.example.com/mcp"},
			TrustedIssuers:  []TrustedIssuer{{Name: "reusser-id", Issuer: "https://id.reusser.com"}},
		}
	}
	if cfg := valid(); cfg.check() != nil {
		t.Fatalf("the valid settings fail: %v", cfg.check())
	}

	cases := map[string]func(cfg *JWTBearerIDJAGConfig){
		"no resolver":                 func(cfg *JWTBearerIDJAGConfig) { cfg.SubjectResolver = nil },
		"no resources":                func(cfg *JWTBearerIDJAGConfig) { cfg.Resources = nil },
		"no trusted issuers":          func(cfg *JWTBearerIDJAGConfig) { cfg.TrustedIssuers = nil },
		"HMAC":                        func(cfg *JWTBearerIDJAGConfig) { cfg.Algorithms = []string{"HS256"} },
		"none":                        func(cfg *JWTBearerIDJAGConfig) { cfg.Algorithms = []string{"none"} },
		"a default that isn't served": func(cfg *JWTBearerIDJAGConfig) { cfg.DefaultResource = "https://app.example.com/other" },
		"an issuer trusted twice": func(cfg *JWTBearerIDJAGConfig) {
			cfg.TrustedIssuers = append(cfg.TrustedIssuers, TrustedIssuer{Name: "again", Issuer: "https://id.reusser.com"})
		},
		"names that read the same variables": func(cfg *JWTBearerIDJAGConfig) {
			cfg.TrustedIssuers = append(cfg.TrustedIssuers, TrustedIssuer{Name: "reusser_id", Issuer: "https://other.example.com"})
		},
		"an http issuer":   func(cfg *JWTBearerIDJAGConfig) { cfg.TrustedIssuers[0].Issuer = "http://id.reusser.com" },
		"an http jwks_uri": func(cfg *JWTBearerIDJAGConfig) { cfg.TrustedIssuers[0].JWKSURI = "http://id.reusser.com/jwks" },
	}
	for name, change := range cases {
		cfg := valid()
		change(&cfg)
		if cfg.check() == nil {
			t.Errorf("%s boots", name)
		}
	}

	cfg := valid()
	cfg.AllowPrivateHosts = true
	cfg.TrustedIssuers[0].JWKSURI = "http://localhost:8000/jwks"
	if err := cfg.check(); err != nil {
		t.Fatalf("an http jwks_uri with private hosts allowed fails: %v", err)
	}
	cfg.Enabled = false
	cfg.SubjectResolver = nil
	if err := cfg.check(); err != nil {
		t.Fatalf("settings that are off fail: %v", err)
	}
}

func TestIssuersKeysAreOnlyFetchedOverHTTPSFromPublicAddresses(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	defer server.Close()
	tls := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	defer tls.Close()

	cfg := &JWTBearerIDJAGConfig{JWKSCacheTTL: time.Hour}
	keys := &issuerKeys{issuer: TrustedIssuer{Issuer: "https://idp.example.com", JWKSURI: server.URL}, cfg: cfg, client: idjagHTTPClient(cfg)}
	if _, err := keys.fetch(t.Context()); err == nil || !strings.Contains(err.Error(), "isn't https") {
		t.Fatalf("plain HTTP got %v", err)
	}
	keys.issuer.JWKSURI = tls.URL
	if _, err := keys.fetch(t.Context()); err == nil || !strings.Contains(err.Error(), errPrivateAddress.Error()) {
		t.Fatalf("a loopback address got %v", err)
	}

	cfg.AllowPrivateHosts = true
	keys.issuer.JWKSURI = server.URL
	keys.client = idjagHTTPClient(cfg)
	if _, err := keys.fetch(t.Context()); err != nil {
		t.Fatalf("with private hosts allowed: %v", err)
	}
}

func TestIssuersKeysAreFoundThroughTheirMetadata(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server/tenant":
			// Metadata naming another issuer isn't this one's.
			_, _ = w.Write([]byte(`{"issuer":"https://evil.example.com","jwks_uri":"` + server.URL + `/evil"}`))
		case "/tenant/.well-known/openid-configuration":
			_, _ = w.Write([]byte(`{"issuer":"` + server.URL + `/tenant","jwks_uri":"` + server.URL + `/jwks"}`))
		case "/jwks":
			_, _ = w.Write([]byte(`{"keys":[{"kty":"EC","kid":"ec-1","crv":"P-256","x":"dp8U173jUHQZXR0aXblTDXTn-nR1_jRPWdYILNjvnYw","y":"L2XemckfxsHqQHWKTHIcWt8zqzKYBHvInXO9j16jKaI"},{"kty":"RSA","kid":"weak","n":"AQAB","e":"AQAB"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	cfg := &JWTBearerIDJAGConfig{AllowPrivateHosts: true, JWKSCacheTTL: time.Hour}
	keys := &issuerKeys{issuer: TrustedIssuer{Issuer: server.URL + "/tenant"}, cfg: cfg, client: idjagHTTPClient(cfg)}
	found, err := keys.fetch(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 2 || found[0].kid != "ec-1" || found[0].err != nil || found[1].kid != "weak" || found[1].err == nil {
		t.Fatalf("found %+v", found)
	}
}
