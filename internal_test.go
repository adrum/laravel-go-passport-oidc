package passportoidc

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"go.laravel.com/config"
)

type plainUser struct {
	ID              int64      `json:"id"`
	Name            string     `json:"name"`
	Email           string     `json:"email"`
	EmailVerifiedAt *time.Time `json:"email_verified_at"`
	Password        string     `json:"-"`
	Locale          *string    `json:"locale"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

func TestClaimsComeFromTheUsersJSONWithoutClaimer(t *testing.T) {
	updated := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	claims, err := claimsOf(context.Background(), &plainUser{ID: 1, Name: "Plain Person", Email: "plain@example.com", Password: "secret", UpdatedAt: updated})
	if err != nil {
		t.Fatal(err)
	}

	if claims["name"] != "Plain Person" || claims["email"] != "plain@example.com" {
		t.Errorf("the claims are %v", claims)
	}
	if claims["email_verified"] != false {
		t.Errorf("email_verified is %v, want false without email_verified_at", claims["email_verified"])
	}
	if claims["updated_at"] != updated.Unix() {
		t.Errorf("updated_at is %v, want seconds since the epoch", claims["updated_at"])
	}
	for _, name := range []string{"id", "password", "locale", "phone_number_verified"} {
		if _, ok := claims[name]; ok {
			t.Errorf("the claims have %s", name)
		}
	}

	verified := updated
	claims, _ = claimsOf(context.Background(), &plainUser{EmailVerifiedAt: &verified})
	if claims["email_verified"] != true {
		t.Errorf("email_verified is %v, want true with email_verified_at", claims["email_verified"])
	}
}

func TestReleaseOnlyGivesTheScopesClaims(t *testing.T) {
	claims := Claims{"email": "a@example.com", "name": "A", "sub": "spoofed", "nonce": "spoofed", "company": "Acme"}
	sets := append(StandardClaimSets(), ClaimSet{Scope: "company", Claims: []string{"company", "sub"}})

	released := release(sets, []string{"openid", "email", "company"}, claims)

	if len(released) != 2 || released["email"] != "a@example.com" || released["company"] != "Acme" {
		t.Errorf("released %v", released)
	}
}

func TestClaimSetsCantReplaceStandardScopes(t *testing.T) {
	for _, scope := range []string{"profile", "email", "address", "phone", "two words"} {
		cfg := configFromEnv(config.NewEnv(nil))
		cfg.ClaimSets = []ClaimSet{{Scope: scope, Claims: []string{"x"}}}
		if err := cfg.check(); err == nil {
			t.Errorf("a claim set for %q was accepted", scope)
		}
	}
	cfg := configFromEnv(config.NewEnv(nil))
	cfg.ClaimSets = []ClaimSet{{Scope: "company"}, {Scope: "company"}}
	if err := cfg.check(); err == nil || !strings.Contains(err.Error(), "two claim sets") {
		t.Errorf("two claim sets for one scope gave %v", err)
	}
}

func TestIssuingIDJAGsNeedsAPolicy(t *testing.T) {
	cfg := configFromEnv(config.NewEnv(map[string]string{"OIDC_TOKEN_EXCHANGE_ID_JAG_ENABLED": "true"}))
	if err := cfg.check(); err == nil || !strings.Contains(err.Error(), "Policy") {
		t.Errorf("issuing ID-JAGs without a policy gave %v", err)
	}
	cfg.TokenExchange.IDJAG.Policy = func(context.Context, IDJAGRequest) (IDJAGDecision, error) { return IDJAGDecision{}, nil }
	if err := cfg.check(); err != nil {
		t.Errorf("issuing ID-JAGs with a policy gave %v", err)
	}
}

func TestSettingsComeFromTheEnvironment(t *testing.T) {
	cfg := configFromEnv(config.NewEnv(map[string]string{
		"OIDC_ISSUER":                                 "https://id.example.com",
		"OIDC_ID_TOKEN_MINUTES":                       "15",
		"OIDC_END_SESSION":                            "true",
		"OIDC_END_SESSION_PATH":                       "/logout/oidc",
		"OIDC_END_SESSION_CONFIRM":                    "false",
		"OIDC_END_SESSION_REQUIRE_ID_TOKEN_HINT":      "false",
		"OIDC_END_SESSION_DEFAULT_REDIRECT":           "/bye",
		"OIDC_BACKCHANNEL_LOGOUT":                     "true",
		"OIDC_BACKCHANNEL_LOGOUT_INCLUDE_SUBJECT":     "false",
		"OIDC_BACKCHANNEL_LOGOUT_QUEUE":               "logout",
		"OIDC_BACKCHANNEL_LOGOUT_TIMEOUT":             "3",
		"OIDC_BACKCHANNEL_LOGOUT_TOKEN_TTL":           "300",
		"OIDC_BACKCHANNEL_LOGOUT_ALLOW_PRIVATE_HOSTS": "true",
	}))

	if cfg.Issuer != "https://id.example.com" || cfg.IDTokenLifetime != 15*time.Minute {
		t.Errorf("the issuer and lifetime are %q and %v", cfg.Issuer, cfg.IDTokenLifetime)
	}
	end := cfg.EndSession
	if !end.Enabled || end.Path != "/logout/oidc" || end.Confirm != ConfirmNever || end.RequireIDTokenHint || end.DefaultRedirect != "/bye" {
		t.Errorf("the end session settings are %+v", end)
	}
	back := cfg.BackchannelLogout
	if !back.Enabled || back.IncludeSubject || back.Queue != "logout" || back.Timeout != 3*time.Second || back.TokenTTL != 5*time.Minute || !back.AllowPrivateHosts {
		t.Errorf("the back-channel settings are %+v", back)
	}
	if err := cfg.check(); err != nil {
		t.Error(err)
	}

	defaults := configFromEnv(config.NewEnv(nil))
	if defaults.EndSession.Enabled || defaults.BackchannelLogout.Enabled || defaults.EndSession.Confirm != ConfirmUnverified ||
		!defaults.EndSession.RequireIDTokenHint || !defaults.Discovery || !defaults.UserInfo || defaults.IDTokenLifetime != time.Hour {
		t.Errorf("the defaults are %+v", defaults)
	}
	defaults.EndSession.Confirm = "sometimes"
	if err := defaults.check(); err == nil {
		t.Error("an unknown confirmation mode was accepted")
	}
}

func TestOnlyPublicAddressesTakeLogoutTokens(t *testing.T) {
	for address, public := range map[string]bool{
		"93.184.216.34":   true,
		"2606:4700::1111": true,
		"127.0.0.1":       false,
		"10.0.0.5":        false,
		"172.16.0.1":      false,
		"192.168.1.1":     false,
		"169.254.169.254": false,
		"100.64.0.1":      false,
		"0.0.0.0":         false,
		"::1":             false,
		"fe80::1":         false,
		"fc00::1":         false,
		"::ffff:10.0.0.1": false,
		"224.0.0.1":       false,
		"198.18.0.1":      false,
	} {
		if got := publicAddress(netip.MustParseAddr(address)); got != public {
			t.Errorf("publicAddress(%s) is %v, want %v", address, got, public)
		}
	}
	if err := refusePrivate("tcp", "127.0.0.1:443", nil); err != errPrivateAddress {
		t.Errorf("dialing loopback gave %v", err)
	}
	if err := refusePrivate("tcp", "93.184.216.34:443", nil); err != nil {
		t.Errorf("dialing a public address gave %v", err)
	}
}

func TestTheDefaultPruneKeepsTwiceTheSessionLifetime(t *testing.T) {
	if got := defaultPruneHours(120 * time.Minute); got != 4 {
		t.Errorf("a two-hour session keeps records %d hours", got)
	}
	if got := defaultPruneHours(90 * time.Minute); got != 4 {
		t.Errorf("a ninety-minute session keeps records %d hours", got)
	}
	if got := defaultPruneHours(0); got != 2 {
		t.Errorf("no lifetime keeps records %d hours", got)
	}
}

func TestStateIsAddedToTheRedirect(t *testing.T) {
	if got := withState("https://rp.example.com/bye?x=1", "a b"); got != "https://rp.example.com/bye?x=1&state=a+b" {
		t.Errorf("withState gave %s", got)
	}
	if got := withState("https://rp.example.com/bye", ""); got != "https://rp.example.com/bye" {
		t.Errorf("withState without state gave %s", got)
	}
}

func TestAHintsAudienceMustBeOneClient(t *testing.T) {
	for _, test := range []struct {
		aud  any
		want string
	}{
		{"client", "client"},
		{[]any{"client"}, "client"},
		{[]any{"client", "other"}, ""},
		{[]any{}, ""},
		{nil, ""},
		{42.0, ""},
	} {
		if got := audienceOf(map[string]any{"aud": test.aud}); got != test.want {
			t.Errorf("audienceOf(%v) is %q, want %q", test.aud, got, test.want)
		}
	}
}

func TestConfirmationReadsBooleans(t *testing.T) {
	for value, want := range map[string]Confirm{"": ConfirmUnverified, "true": ConfirmAlways, "FALSE": ConfirmNever, "Always": ConfirmAlways, "never": ConfirmNever, "unverified": ConfirmUnverified} {
		if got := confirmFrom(value); got != want {
			t.Errorf("confirmFrom(%q) is %q, want %q", value, got, want)
		}
	}
}
