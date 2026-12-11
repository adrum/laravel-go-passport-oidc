package passportoidc_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"go.laravel.com/laraveltest"

	passportoidc "github.com/adrum/laravel-go-passport-oidc"
)

// vectors are the ID-JAG conformance cases that openid-connect,
// openid-connect-go, openid-connect-rust and this package share.
type vectors struct {
	Now    int64 `json:"now"`
	Config struct {
		Audience       string   `json:"audience"`
		Algorithms     []string `json:"algorithms"`
		Leeway         int      `json:"leeway"`
		MaxLifetime    int      `json:"max_lifetime"`
		Resources      []string `json:"resources"`
		TrustedIssuers []struct {
			Issuer             string   `json:"issuer"`
			AllowedClientIDs   []string `json:"allowed_client_ids"`
			SubjectClaim       string   `json:"subject_claim"`
			AllowEmailFallback bool     `json:"allow_email_fallback"`
		} `json:"trusted_issuers"`
	} `json:"config"`
	Client struct {
		ClientID string `json:"client_id"`
	} `json:"client"`
	JWKS             json.RawMessage `json:"jwks"`
	ExpectedOnAccept struct {
		Subject              string   `json:"subject"`
		Email                string   `json:"email"`
		EmailFallbackAllowed bool     `json:"email_fallback_allowed"`
		Resource             string   `json:"resource"`
		Scopes               []string `json:"scopes"`
	} `json:"expected_on_accept"`
	Cases []struct {
		Name      string `json:"name"`
		Assertion string `json:"assertion"`
		Request   struct {
			Scope    string `json:"scope"`
			Resource string `json:"resource"`
		} `json:"request"`
		Expect struct {
			Outcome string   `json:"outcome"`
			Reason  string   `json:"reason"`
			Reasons []string `json:"reasons"`
		} `json:"expect"`
	} `json:"cases"`
}

func loadVectors(t *testing.T) *vectors {
	t.Helper()
	data, err := os.ReadFile("testdata/idjag/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}

	return &v
}

// resolver records the subjects it's asked about and answers with user.
type resolver struct {
	mu       sync.Mutex
	subjects []passportoidc.IDJAGSubject
	user     string
}

func (r *resolver) resolve(_ context.Context, subject passportoidc.IDJAGSubject) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.subjects = append(r.subjects, subject)

	return r.user, nil
}

func (r *resolver) last() passportoidc.IDJAGSubject {
	r.mu.Lock()
	defer r.mu.Unlock()

	return r.subjects[len(r.subjects)-1]
}

// vectorsApp accepts the vectors' ID-JAGs, with its clock at the vectors'
// now. keys counts the requests for the issuer's keys.
type vectorsApp struct {
	client   *laraveltest.Client
	resolver *resolver
	keys     *int
	mu       *sync.Mutex
}

func newVectorsApp(t *testing.T, v *vectors, change func(cfg *passportoidc.JWTBearerIDJAGConfig)) *vectorsApp {
	t.Helper()
	var mu sync.Mutex
	requests := 0
	keys := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		requests++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(v.JWKS)
	}))
	t.Cleanup(keys.Close)

	found := &resolver{user: "7"}
	client := newApp(t, func(cfg *passportoidc.Config) {
		idjag := &cfg.JWTBearer.IDJAG
		idjag.Enabled = true
		idjag.Audience = v.Config.Audience
		idjag.Algorithms = v.Config.Algorithms
		idjag.Leeway = time.Duration(v.Config.Leeway) * time.Second
		idjag.MaxLifetime = time.Duration(v.Config.MaxLifetime) * time.Second
		idjag.Resources = v.Config.Resources
		idjag.AllowPrivateHosts = true
		idjag.SubjectResolver = found.resolve
		for _, trusted := range v.Config.TrustedIssuers {
			idjag.TrustedIssuers = append(idjag.TrustedIssuers, passportoidc.TrustedIssuer{
				Issuer:             trusted.Issuer,
				JWKSURI:            keys.URL,
				AllowedClientIDs:   trusted.AllowedClientIDs,
				SubjectClaim:       trusted.SubjectClaim,
				AllowEmailFallback: trusted.AllowEmailFallback,
			})
		}
		if change != nil {
			change(idjag)
		}
	})
	client.TravelTo(time.Unix(v.Now, 0))

	return &vectorsApp{client: client, resolver: found, keys: &requests, mu: &mu}
}

func (a *vectorsApp) fetches() int {
	a.mu.Lock()
	defer a.mu.Unlock()

	return *a.keys
}

type grantResult struct {
	userID   string
	resource string
	scopes   []string
	code     string
}

func (a *vectorsApp) grant(t *testing.T, assertion, scope, resource string, confidential bool) grantResult {
	t.Helper()
	userID, tokenResource, scopes, code, err := passportoidc.GrantIDJAG(a.client.Context(), assertion, scope, resource, "client-1", confidential)
	if err != nil {
		t.Fatal(err)
	}

	return grantResult{userID: userID, resource: tokenResource, scopes: scopes, code: code}
}

func TestIDJAGConformanceCases(t *testing.T) {
	v := loadVectors(t)
	app := newVectorsApp(t, v, nil)
	ctx := app.client.Context()

	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			_, verifyErr := passportoidc.VerifyIDJAG(ctx, c.Assertion, v.Client.ClientID)
			got := app.grant(t, c.Assertion, c.Request.Scope, c.Request.Resource, true)

			if c.Expect.Outcome == "accept" {
				if got.code != "" || verifyErr != nil {
					t.Fatalf("refused: %s (verify: %v)", got.code, verifyErr)
				}
				want := v.ExpectedOnAccept
				subject := app.resolver.last()
				fallback := want.EmailFallbackAllowed && c.Name != "email-unverified-string"
				scopes := want.Scopes
				if c.Name == "scope-narrowed" {
					scopes = []string{"read"}
				}
				if subject.Subject != want.Subject || subject.Email != want.Email || subject.EmailFallbackAllowed != fallback {
					t.Fatalf("the resolver was asked about %+v", subject)
				}
				if got.userID != "7" || got.resource != want.Resource || !slices.Equal(got.scopes, scopes) {
					t.Fatalf("the grant is %+v", got)
				}

				return
			}

			if got.code != c.Expect.Outcome {
				t.Fatalf("got %q, want %s", got.code, c.Expect.Outcome)
			}
			if c.Expect.Outcome != "invalid_grant" {
				return
			}
			var refused *passportoidc.IDJAGError
			if !errors.As(verifyErr, &refused) {
				t.Fatalf("VerifyIDJAG returned %v", verifyErr)
			}
			reasons := c.Expect.Reasons
			if c.Expect.Reason != "" {
				reasons = []string{c.Expect.Reason}
			}
			if !slices.Contains(reasons, refused.Reason) {
				t.Fatalf("refused for %q (%v), want %v", refused.Reason, refused, reasons)
			}
		})
	}
}

func TestAnIDJAGCanOnlyBeUsedOnce(t *testing.T) {
	v := loadVectors(t)
	app := newVectorsApp(t, v, nil)

	if got := app.grant(t, v.Cases[0].Assertion, "", "", true); got.code != "" {
		t.Fatal(got.code)
	}
	if got := app.grant(t, v.Cases[0].Assertion, "", "", true); got.code != "invalid_grant" {
		t.Fatalf("the replay got %q", got.code)
	}
}

func TestARefusedRequestLeavesTheIDJAGUsable(t *testing.T) {
	v := loadVectors(t)
	app := newVectorsApp(t, v, nil)

	if got := app.grant(t, v.Cases[0].Assertion, "admin", "", true); got.code != "invalid_scope" {
		t.Fatalf("got %q", got.code)
	}
	if got := app.grant(t, v.Cases[0].Assertion, "read", "", true); got.code != "" {
		t.Fatalf("the corrected request got %q", got.code)
	}
}

func TestAValidIDJAGForAClientOrUserThatIsntServedIsAccessDenied(t *testing.T) {
	v := loadVectors(t)

	other := newVectorsApp(t, v, func(cfg *passportoidc.JWTBearerIDJAGConfig) {
		cfg.TrustedIssuers[0].AllowedClientIDs = []string{"client-2"}
	})
	if got := other.grant(t, v.Cases[0].Assertion, "", "", true); got.code != "access_denied" {
		t.Fatalf("another client got %q", got.code)
	}

	unknown := newVectorsApp(t, v, nil)
	unknown.resolver.user = ""
	if got := unknown.grant(t, v.Cases[0].Assertion, "", "", true); got.code != "access_denied" {
		t.Fatalf("an unknown user got %q", got.code)
	}
	// Neither spent the ID-JAG.
	unknown.resolver.user = "7"
	if got := unknown.grant(t, v.Cases[0].Assertion, "", "", true); got.code != "" {
		t.Fatalf("got %q", got.code)
	}
}

func TestAPublicClientCantPresentAnIDJAGUnlessAllowed(t *testing.T) {
	v := loadVectors(t)

	app := newVectorsApp(t, v, nil)
	if got := app.grant(t, v.Cases[0].Assertion, "", "", false); got.code != "unauthorized_client" {
		t.Fatalf("got %q", got.code)
	}

	allowed := newVectorsApp(t, v, func(cfg *passportoidc.JWTBearerIDJAGConfig) { cfg.RequireConfidentialClient = false })
	if got := allowed.grant(t, v.Cases[0].Assertion, "", "", false); got.code != "" {
		t.Fatalf("got %q", got.code)
	}
}

func TestTheIssuersKeysAreCachedAndRefetchedForAnUnknownKeyAtMostOnceAMinute(t *testing.T) {
	v := loadVectors(t)
	app := newVectorsApp(t, v, nil)
	ctx := app.client.Context()
	var unknown string
	for _, c := range v.Cases {
		if c.Name == "kid-unknown" {
			unknown = c.Assertion
		}
	}

	for range 2 {
		if _, err := passportoidc.VerifyIDJAG(ctx, v.Cases[0].Assertion, "client-1"); err != nil {
			t.Fatal(err)
		}
	}
	if app.fetches() != 1 {
		t.Fatalf("the keys were fetched %d times", app.fetches())
	}
	for range 3 {
		_, _ = passportoidc.VerifyIDJAG(ctx, unknown, "client-1")
	}
	if app.fetches() != 1 {
		t.Fatalf("an unknown key within the minute fetched the keys again: %d fetches", app.fetches())
	}
	app.client.Travel(61 * time.Second)
	_, _ = passportoidc.VerifyIDJAG(app.client.Context(), unknown, "client-1")
	if app.fetches() != 2 {
		t.Fatalf("an unknown key after a minute made %d fetches", app.fetches())
	}
}

func TestKeysThatCantBeFetchedRefuseTheIDJAG(t *testing.T) {
	v := loadVectors(t)
	app := newVectorsApp(t, v, func(cfg *passportoidc.JWTBearerIDJAGConfig) {
		cfg.TrustedIssuers[0].JWKSURI = "http://127.0.0.1:1/jwks"
	})

	_, err := passportoidc.VerifyIDJAG(app.client.Context(), v.Cases[0].Assertion, "client-1")
	var refused *passportoidc.IDJAGError
	if !errors.As(err, &refused) || refused.Reason != "jwks" {
		t.Fatalf("got %v", err)
	}
	if got := app.grant(t, v.Cases[0].Assertion, "", "", true); got.code != "invalid_grant" {
		t.Fatalf("the grant got %q", got.code)
	}
}
