package passportoidc

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
	"uuid"

	"go.laravel.com/console"
	"go.laravel.com/db"
	"go.laravel.com/model"

	passport "github.com/reusserdesign/laravel-go-passport"
)

// ClientSettings are a client's OpenID Connect logout registration, which
// Passport's clients don't have: where the end session endpoint may send the
// user back to, and where its logout tokens go.
type ClientSettings struct {
	// ID is the Passport client's ID.
	ID uuid.UUID `json:"id"`
	// PostLogoutRedirectURIs are where the end session endpoint may send the
	// user after logging out, compared exactly.
	PostLogoutRedirectURIs db.JSON[[]string] `json:"post_logout_redirect_uris" db:"post_logout_redirect_uris"`
	// BackchannelLogoutURI is where logout tokens are posted: an https URL
	// without a fragment.
	BackchannelLogoutURI *string `json:"backchannel_logout_uri" db:"backchannel_logout_uri"`
	// BackchannelLogoutSessionRequired records that the client needs a sid in
	// its logout tokens, which every logout token has.
	BackchannelLogoutSessionRequired bool      `json:"backchannel_logout_session_required" db:"backchannel_logout_session_required"`
	CreatedAt                        time.Time `json:"created_at"`
	UpdatedAt                        time.Time `json:"updated_at"`
}

func (ClientSettings) TableName() string { return "oidc_clients" }

// FindClientSettings returns the settings of the client with id, or nil when
// it has none.
func FindClientSettings(ctx context.Context, id string) (*ClientSettings, error) {
	key, err := uuid.Parse(id)
	if err != nil {
		return nil, nil
	}
	settings, err := model.Find[ClientSettings](ctx, key)
	if db.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	return &settings, nil
}

// SaveClientSettings checks and saves a client's settings, replacing any it
// had.
func SaveClientSettings(ctx context.Context, settings *ClientSettings) error {
	client, err := passport.FindClient(ctx, settings.ID.String())
	if err != nil {
		return err
	}
	if client == nil {
		return fmt.Errorf("passportoidc: there's no active client %s", settings.ID)
	}
	for _, uri := range settings.PostLogoutRedirectURIs.V {
		if err := checkRedirectURI(uri); err != nil {
			return err
		}
	}
	if settings.BackchannelLogoutURI != nil {
		if err := checkLogoutURI(*settings.BackchannelLogoutURI); err != nil {
			return err
		}
	}
	if settings.PostLogoutRedirectURIs.V == nil {
		settings.PostLogoutRedirectURIs = db.NewJSON([]string{})
	}

	if _, err := model.Query[ClientSettings]().WhereEq("id", settings.ID).Delete(ctx); err != nil {
		return err
	}

	return model.Create(ctx, settings)
}

// checkRedirectURI checks a post-logout redirect URI: an absolute URI without
// a fragment.
func checkRedirectURI(uri string) error {
	parsed, err := url.Parse(uri)
	if err != nil || parsed.Scheme == "" || parsed.Fragment != "" || strings.Contains(uri, "#") {
		return fmt.Errorf("passportoidc: the post-logout redirect URI %q must be absolute, without a fragment", uri)
	}

	return nil
}

// checkLogoutURI checks a back-channel logout URI: an https URL without a
// fragment (Back-Channel Logout section 2.2).
func checkLogoutURI(uri string) error {
	parsed, err := url.Parse(uri)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || strings.Contains(uri, "#") {
		return fmt.Errorf("passportoidc: the back-channel logout URI %q must be an https URL without a fragment", uri)
	}

	return nil
}

// postLogoutRedirectAllowed reports whether client registered uri, by exact
// comparison (RP-Initiated Logout section 2): no normalizing and no prefixes,
// which would let https://rp.example.com.attacker.test through.
func postLogoutRedirectAllowed(ctx context.Context, clientID, uri string) (bool, error) {
	client, err := passport.FindClient(ctx, clientID)
	if client == nil || err != nil {
		return false, err
	}
	settings, err := FindClientSettings(ctx, clientID)
	if settings == nil || err != nil {
		return false, err
	}

	return slices.Contains(settings.PostLogoutRedirectURIs.V, uri), nil
}

// SetClient is oidc:client, which sets a client's logout registration.
type SetClient struct {
	client            string
	redirects         listFlag
	logoutURI         string
	sessionRequired   bool
	clearLogoutURI    bool
	clearRedirectURIs bool
}

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

func (*SetClient) Name() string { return "oidc:client" }
func (*SetClient) Description() string {
	return "Set where a client's users return after logging out, and where its logout tokens go"
}

func (c *SetClient) Flags(f *flag.FlagSet) {
	f.StringVar(&c.client, "client", "", "The client's ID")
	f.Var(&c.redirects, "post-logout-redirect-uri", "A URI the end session endpoint may send users to. Repeat for several.")
	f.StringVar(&c.logoutURI, "backchannel-logout-uri", "", "The https URL logout tokens are posted to")
	f.BoolVar(&c.sessionRequired, "backchannel-logout-session-required", false, "The client needs a sid in its logout tokens")
	f.BoolVar(&c.clearRedirectURIs, "clear-post-logout-redirect-uris", false, "Remove the client's post-logout redirect URIs")
	f.BoolVar(&c.clearLogoutURI, "clear-backchannel-logout-uri", false, "Remove the client's back-channel logout URI")
}

func (c *SetClient) Run(ctx context.Context, out *console.Console) error {
	if c.client == "" {
		return errors.New("name the client with --client")
	}
	key, err := uuid.Parse(c.client)
	if err != nil {
		return fmt.Errorf("the client ID %q isn't a UUID", c.client)
	}
	settings, err := FindClientSettings(ctx, c.client)
	if err != nil {
		return err
	}
	if settings == nil {
		settings = &ClientSettings{ID: key, PostLogoutRedirectURIs: db.NewJSON([]string{})}
	}
	if c.clearRedirectURIs {
		settings.PostLogoutRedirectURIs = db.NewJSON([]string{})
	}
	for _, uri := range c.redirects {
		if !slices.Contains(settings.PostLogoutRedirectURIs.V, uri) {
			settings.PostLogoutRedirectURIs.V = append(settings.PostLogoutRedirectURIs.V, uri)
		}
	}
	if c.clearLogoutURI {
		settings.BackchannelLogoutURI = nil
	}
	if c.logoutURI != "" {
		settings.BackchannelLogoutURI = &c.logoutURI
	}
	settings.BackchannelLogoutSessionRequired = c.sessionRequired
	if err := SaveClientSettings(ctx, settings); err != nil {
		return err
	}

	out.Success("The client's logout settings are saved.")
	out.Table([]string{"Setting", "Value"}, [][]string{
		{"post_logout_redirect_uris", strings.Join(settings.PostLogoutRedirectURIs.V, " ")},
		{"backchannel_logout_uri", deref(settings.BackchannelLogoutURI)},
		{"backchannel_logout_session_required", fmt.Sprint(settings.BackchannelLogoutSessionRequired)},
	})

	return nil
}

func deref(value *string) string {
	if value == nil {
		return ""
	}

	return *value
}
