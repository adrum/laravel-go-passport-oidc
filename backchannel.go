package passportoidc

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"syscall"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/httpclient"
	"go.laravel.com/queue"

	passport "github.com/reusserdesign/laravel-go-passport"
)

// LogoutEvent is the event a logout token's events claim names (Back-Channel
// Logout section 2.4).
const LogoutEvent = "http://schemas.openid.net/event/backchannel-logout"

// notify tells each relying party that took part in the session sid that it
// ended, with a logout token sent from the queue, then forgets the session.
// The session's records are kept by sid, not by user, so without one there's
// nobody to tell: telling every client the user ever authorized would reach
// applications they aren't signed in to.
func notify(ctx context.Context, sid, subject string) error {
	server := From(ctx)
	if !server.config.BackchannelLogout.Enabled || sid == "" {
		return nil
	}
	clients, err := clientsOf(ctx, sid)
	if err != nil || len(clients) == 0 {
		return err
	}
	if !server.config.BackchannelLogout.IncludeSubject {
		subject = ""
	}

	var errs []error
	for _, clientID := range clients {
		settings, err := FindClientSettings(ctx, clientID)
		if err != nil {
			errs = append(errs, err)

			continue
		}
		// A client that registered no URI wants no logout tokens, such as an
		// API with no browser session to end.
		if settings == nil || settings.BackchannelLogoutURI == nil {
			continue
		}
		uri := *settings.BackchannelLogoutURI
		if err := checkLogoutURI(uri); err != nil {
			slog.WarnContext(ctx, "oidc: refusing a back-channel logout URI", "client_id", clientID, "error", err)

			continue
		}
		token, err := LogoutToken(ctx, clientID, subject, sid)
		if err != nil {
			errs = append(errs, err)

			continue
		}
		job := SendLogoutToken{URI: uri, LogoutToken: token, ClientID: clientID}
		if name := server.config.BackchannelLogout.Queue; name != "" {
			_, err = queue.OnQueue(name).Dispatch(ctx, job)
		} else {
			_, err = queue.Dispatch(ctx, job)
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	errs = append(errs, forgetSession(ctx, sid))

	return errors.Join(errs...)
}

// LogoutToken signs a logout token (Back-Channel Logout section 2.4) for the
// client audience, about the session sid of the user subject. It needs a
// subject, a sid, or both, and has no nonce, so it can't pass for an ID
// token.
func LogoutToken(ctx context.Context, audience, subject, sid string) (string, error) {
	if subject == "" && sid == "" {
		return "", errors.New("passportoidc: a logout token needs a sub, a sid, or both")
	}
	server := passport.From(ctx)
	keys, err := server.Keys()
	if err != nil {
		return "", err
	}
	now := date.Now(ctx)
	claims := map[string]any{
		"iss": server.Issuer(),
		"aud": audience,
		"iat": now.Unix(),
		// Bounded, so a token copied off the wire can't be replayed for long
		// against a relying party that doesn't track jti.
		"exp": now.Add(From(ctx).config.BackchannelLogout.TokenTTL).Unix(),
		"jti": hex.EncodeToString(randomBytes(16)),
		// An empty JSON object, not an empty array, which relying parties
		// checking the shape refuse.
		"events": map[string]any{LogoutEvent: map[string]any{}},
	}
	if subject != "" {
		claims["sub"] = subject
	}
	if sid != "" {
		claims["sid"] = sid
	}

	// Back-Channel Logout section 2.4 recommends this typ, so a logout token
	// can't be taken for an ID token.
	return keys.SignWithType("logout+jwt", claims)
}

// SendLogoutToken is the queued job that posts a logout token to one relying
// party (Back-Channel Logout section 2.5). It's queued because the user's
// logout mustn't wait on, or fail with, a relying party that's slow or down.
type SendLogoutToken struct {
	URI         string `json:"uri"`
	LogoutToken string `json:"logout_token"`
	ClientID    string `json:"client_id"`
}

func (SendLogoutToken) JobName() string { return "passportoidc.send-logout-token" }

// JobOptions retries a failed delivery three times, after 5, 15 and 45
// seconds. Every retry sends the same token, so the schedule must end before
// the token expires.
func (SendLogoutToken) JobOptions() queue.Options {
	return queue.Options{Tries: len(retrySchedule) + 1, Backoff: retrySchedule}
}

// errPrivateAddress refuses a connection to a non-public address.
var errPrivateAddress = errors.New("passportoidc: the back-channel logout URI resolves to a non-public address")

func (j SendLogoutToken) Handle(ctx context.Context) error {
	cfg := &From(ctx).config.BackchannelLogout
	res, err := httpclient.Transport(From(ctx).transport()).
		// The provider doesn't follow redirects here: one would deliver the
		// token, and with it the news that this user's session ended,
		// somewhere the client never registered.
		CheckRedirect(func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }).
		Timeout(cfg.Timeout).
		// Neither the token nor the answer may be cached or logged along the
		// way (section 2.5).
		Header("Cache-Control", "no-cache, no-store").
		Header("Pragma", "no-cache").
		Form(url.Values{"logout_token": {j.LogoutToken}}).
		Post(ctx, j.URI)
	if errors.Is(err, errPrivateAddress) {
		slog.WarnContext(ctx, "oidc: refusing to send a logout token to a non-public address", "client_id", j.ClientID, "uri", j.URI)

		// Retrying would resolve the same way: it's a registration to fix,
		// not an outage.
		return queue.Delete()
	}
	if err != nil {
		return err
	}
	if !res.Successful() {
		return fmt.Errorf("passportoidc: the back-channel logout of client %s was refused with HTTP %d", j.ClientID, res.Status)
	}

	return nil
}

// Failed logs a relying party that never took its logout token. The URI is
// logged; the token, a credential that ends a session, isn't.
func (j SendLogoutToken) Failed(ctx context.Context, err error) error {
	slog.WarnContext(ctx, "oidc: giving up on a back-channel logout", "client_id", j.ClientID, "uri", j.URI, "error", err)

	return nil
}

// logoutTransport returns the transport logout tokens go through. Unless
// private hosts are allowed, it refuses to connect to an address that isn't
// public, checked as it connects, after the name resolves, so a name that
// resolves differently by then still can't reach the provider's own network.
func logoutTransport(cfg *BackchannelLogoutConfig) http.RoundTripper {
	base := cfg.Transport
	if base == nil {
		base = http.DefaultTransport.(*http.Transport)
	}
	transport := base.Clone()
	if cfg.AllowPrivateHosts {
		return transport
	}
	// A proxy would be the address checked, rather than the relying party.
	transport.Proxy = nil
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second, Control: refusePrivate}
	transport.DialContext = dialer.DialContext
	// A dialer of the base's own for TLS would skip the check.
	transport.DialTLSContext = nil

	return transport
}

// refusePrivate is a dialer's Control, which runs for each address the name
// resolved to before connecting.
func refusePrivate(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return errPrivateAddress
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !publicAddress(ip) {
		return errPrivateAddress
	}

	return nil
}

// nonPublic are the special-purpose ranges (RFC 6890 and its successors)
// beyond those netip already names.
var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
}

// publicAddress reports whether ip is a public unicast address.
func publicAddress(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	for _, prefix := range nonPublic {
		if prefix.Contains(ip) {
			return false
		}
	}

	return true
}
