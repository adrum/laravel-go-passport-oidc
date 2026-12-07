package passportoidc

import (
	"crypto/subtle"
	"encoding/hex"
	"log/slog"
	"net/http"
	"net/url"

	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/inertia"
	"go.laravel.com/web"

	passport "github.com/reusserdesign/laravel-go-passport"
)

const (
	// logoutKey is where a logout waiting for the user's confirmation is
	// kept in their session.
	logoutKey = "oidc.logout"
	// logoutLifetime is how long the confirmation stays valid, in seconds.
	logoutLifetime = 3600
)

// logoutRequest is an RP-Initiated Logout request's parameters.
type logoutRequest struct {
	IDTokenHint           string `json:"id_token_hint"`
	PostLogoutRedirectURI string `json:"post_logout_redirect_uri"`
	State                 string `json:"state"`
	ClientID              string `json:"client_id"`
	// Confirmation is the one-time token the confirmation page posts back.
	Confirmation string `json:"confirmation"`
}

// parkedLogout is a logout the user is being asked to confirm.
type parkedLogout struct {
	Token     string        `json:"token"`
	Request   logoutRequest `json:"request"`
	CreatedAt int64         `json:"created_at"`
}

// hint is what a verified id_token_hint says: the client it was issued to,
// and the user it's about.
type hint struct {
	client  string
	subject string
}

// endSession answers GET and POST at the end session endpoint (OpenID
// Connect RP-Initiated Logout 1.0). It always ends the session, once the
// user confirms when that's needed: the request's parameters only decide
// where the browser goes next, so a redirect must be one the client
// registered.
func endSession(r *web.Request) *web.Response {
	server := From(r)
	request, confirmed := confirmedLogout(r)
	if !confirmed {
		request = logoutRequestOf(r)
	}
	// Verified first, since whether to ask depends on what it says.
	verified := verifyHint(r, request.IDTokenHint)
	clientID := server.clientOf(request, verified)

	if !confirmed && server.mustConfirm(r, verified) {
		return askToConfirm(r, request, clientID)
	}

	if err := logout(r); err != nil {
		return web.Fail(err)
	}

	redirect, err := server.redirectAfterLogout(r, request, clientID)
	if err != nil {
		return web.Fail(err)
	}
	if redirect == "" {
		return web.Redirect(server.config.EndSession.DefaultRedirect)
	}

	return web.Redirect(withState(redirect, request.State))
}

func logoutRequestOf(r *web.Request) logoutRequest {
	if r.Method == http.MethodPost {
		request, _ := r.Bind[logoutRequest]()
		request.Confirmation = ""

		return request
	}
	query := r.URL.Query()

	return logoutRequest{
		IDTokenHint:           query.Get("id_token_hint"),
		PostLogoutRedirectURI: query.Get("post_logout_redirect_uri"),
		State:                 query.Get("state"),
		ClientID:              query.Get("client_id"),
	}
}

// confirmedLogout returns the logout the user confirmed, when this request is
// the confirmation page's answer. The parameters come from the session, not
// the form, so the logout that happens is the one the user was shown: a
// tampered form can't swap in another post_logout_redirect_uri.
func confirmedLogout(r *web.Request) (logoutRequest, bool) {
	if r.Method != http.MethodPost || !r.HasSession() {
		return logoutRequest{}, false
	}
	submitted, _ := r.Bind[logoutRequest]()
	if submitted.Confirmation == "" {
		return logoutRequest{}, false
	}
	// Taken whether or not it matches, so a wrong guess can't be retried
	// against the same logout.
	parked, ok := r.Session().Pull[parkedLogout](logoutKey)
	if !ok || parked.CreatedAt <= date.Now(r).Unix()-logoutLifetime ||
		subtle.ConstantTimeCompare([]byte(parked.Token), []byte(submitted.Confirmation)) != 1 {
		return logoutRequest{}, false
	}

	return parked.Request, true
}

// verifyHint returns what an id_token_hint says, if this provider signed it
// for this issuer. Its expiry isn't checked: by the time a user logs out,
// their ID token has usually expired, and it's still proof of which client
// is asking (section 2).
func verifyHint(r *web.Request, token string) *hint {
	if token == "" {
		return nil
	}
	server := passport.From(r)
	keys, err := server.Keys()
	if err != nil {
		slog.WarnContext(r, "oidc: the id_token_hint can't be checked", "error", err)

		return nil
	}
	claims, ok := verifySignature(keys.PublicKey(), token)
	if !ok {
		slog.DebugContext(r, "oidc: the id_token_hint isn't one this provider signed")

		return nil
	}
	if iss, _ := claims["iss"].(string); iss != server.Issuer() {
		// Most likely the issuer changed since the token was minted.
		slog.WarnContext(r, "oidc: the id_token_hint names another issuer", "expected", server.Issuer(), "actual", iss)

		return nil
	}
	client := audienceOf(claims)
	if client == "" {
		slog.WarnContext(r, "oidc: the id_token_hint has no single audience")

		return nil
	}
	subject, _ := claims["sub"].(string)

	return &hint{client: client, subject: subject}
}

// clientOf returns the client the logout is for, or "" when it can't be
// told.
func (s *Server) clientOf(request logoutRequest, verified *hint) string {
	if verified != nil {
		return verified.client
	}
	// A hint that didn't verify attributes the request to nobody. Falling
	// back to client_id would let a forged hint become an unauthenticated
	// one.
	if request.IDTokenHint != "" {
		return ""
	}
	// client_id alone is an assertion anyone can make, so it counts only
	// when the provider allows it. A redirect still has to be one that
	// client registered.
	if s.config.EndSession.RequireIDTokenHint {
		return ""
	}

	return request.ClientID
}

// mustConfirm reports whether to ask the user before ending their session.
// Section 2: the provider SHOULD ask, and MUST when there's no
// id_token_hint, or it isn't about the signed-in user. A GET carries no
// CSRF token, so a request without a hint may be another site's
// <img src="...">; a verified hint for the signed-in user can't be, and it's
// every legitimate RP-Initiated Logout.
func (s *Server) mustConfirm(r *web.Request, verified *hint) bool {
	switch {
	case s.config.EndSession.Confirm == ConfirmNever:
		return false
	// With no session to end, there's nothing to ask about, which also
	// keeps crawlers and prefetchers off the page.
	case !r.HasSession() || !auth.Check(r):
		return false
	case s.config.EndSession.Confirm == ConfirmAlways:
		return true
	}

	return verified == nil || verified.subject == "" ||
		subtle.ConstantTimeCompare([]byte(verified.subject), []byte(auth.ID(r))) != 1
}

// askToConfirm keeps the logout in the session and renders the oauth/logout
// Inertia page, whose form posts confirmation back to the endpoint.
func askToConfirm(r *web.Request, request logoutRequest, clientID string) *web.Response {
	token := hex.EncodeToString(randomBytes(32))
	r.Session().Put(logoutKey, parkedLogout{Token: token, Request: request, CreatedAt: date.Now(r).Unix()})

	// The client shown is the one the provider resolved, not one the request
	// merely named.
	// any, since a nil map would render as {} rather than null.
	var client any
	if clientID != "" {
		found, err := passport.FindClient(r, clientID)
		if err != nil {
			return web.Fail(err)
		}
		if found != nil {
			client = map[string]any{"id": found.ID.String(), "name": found.Name}
		}
	}

	return inertia.Render("oauth/logout", inertia.Props{
		"client":       client,
		"confirmation": token,
		"confirmUrl":   From(r).appURL + From(r).config.EndSession.Path,
	})
}

// redirectAfterLogout returns the post_logout_redirect_uri to send the
// browser to, or "" to send it to the default redirect instead.
func (s *Server) redirectAfterLogout(r *web.Request, request logoutRequest, clientID string) (string, error) {
	uri := request.PostLogoutRedirectURI
	if uri == "" {
		return "", nil
	}
	if clientID == "" {
		slog.WarnContext(r, "oidc: a post_logout_redirect_uri came with no verified client")

		return "", nil
	}
	allowed, err := postLogoutRedirectAllowed(r, clientID, uri)
	if err != nil || !allowed {
		if err == nil {
			slog.WarnContext(r, "oidc: the post_logout_redirect_uri isn't registered for the client", "client_id", clientID)
		}

		return "", err
	}

	return uri, nil
}

// withState adds state to uri's query, when there is one.
func withState(uri, state string) string {
	if state == "" {
		return uri
	}
	parsed, err := url.Parse(uri)
	if err != nil {
		return uri
	}
	query := parsed.RawQuery
	if query != "" {
		query += "&"
	}
	parsed.RawQuery = query + url.Values{"state": {state}}.Encode()

	return parsed.String()
}

// logout signs the user out, as auth.Logout does, and starts a guest's
// session afresh too.
func logout(r *web.Request) error {
	if auth.Check(r) {
		return auth.Logout(r)
	}
	if r.HasSession() {
		r.Session().Invalidate()
		r.Session().RegenerateToken()
	}

	return nil
}
