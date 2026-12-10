package passportoidc

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/web"

	passport "github.com/reusserdesign/laravel-go-passport"
)

const (
	// requestedACRKey keeps the acr_values of the authorization request
	// that sent the user to sign in again, for [RequestedACR].
	requestedACRKey = "oidc.requested_acr"
	// reauthenticatedAtKey is when the user was last sent to sign in again,
	// so a sign-in since then isn't asked for again.
	reauthenticatedAtKey = "oidc.reauthenticate_at"
)

// Reauthenticate is web middleware that honors an authorization request's
// max_age and acr_values (OpenID Connect Core section 3.1.2.1). Append it
// after auth.Session, which tells it who is signed in:
//
//	m.Web.Append(auth.Session[models.User]{}, passportoidc.Reauthenticate{})
//
// A signed-in user who authenticated longer than max_age seconds ago, or
// with an acr other than one acr_values names, is signed out and sent to the
// login page, which returns them to the request once they sign in. Their
// session's sid carries over, so relying parties aren't told of a logout.
// Since acr_values only asks, a user is sent once: whatever acr they sign
// in with then is used. The login page can read [RequestedACR] to step up.
// With prompt=none, a user whose sign-in is too old gets login_required
// instead.
//
// An authorization request with max_age or acr_values fails to be approved
// while the middleware isn't installed, rather than being answered without
// them.
type Reauthenticate struct{}

// Handle sends the user to sign in again when the request asks for a
// fresher or stronger sign-in than theirs.
func (Reauthenticate) Handle(r *web.Request, next web.Next) *web.Response {
	server := From(r)
	server.reauthenticating.Store(true)
	if r.Method != http.MethodGet || strings.TrimRight(r.URL.Path, "/") != "/oauth/authorize" || !r.HasSession() || !auth.Check(r) {
		return next(r)
	}
	query := r.URL.Query()
	maxAge, hasMaxAge := maxAgeOf(query)
	acrValues := strings.Fields(query.Get("acr_values"))
	if !hasMaxAge && len(acrValues) == 0 {
		return next(r)
	}

	session := sessionOf(r)
	now := date.Now(r).Unix()
	if at, ok := r.Session().Pull[int64](reauthenticatedAtKey); ok {
		// They were signed out and are signed in again, so this is that
		// sign-in, even if the login page didn't call Authenticated.
		if session.AuthTime < at || session.Estimated {
			session.AuthTime, session.Estimated = max(session.AuthTime, now), false
			r.Session().Put(sessionKey, session)
		}
		r.Session().Forget(requestedACRKey)

		return next(r)
	}
	// A sign-in the provider didn't see, such as by a remember cookie, is
	// as old as max_age can't trust.
	stale := hasMaxAge && (session.Estimated || now-session.AuthTime > maxAge)
	weak := len(acrValues) > 0 && !slices.Contains(acrValues, session.ACR)
	if !stale && !weak {
		return next(r)
	}
	// Only a request from a live client to a redirect URI it registered
	// may sign the user out, or any page could do it with a link. Passport
	// refuses the others.
	client, redirect, err := registeredRedirect(r, query)
	if err != nil {
		return web.Fail(err)
	}
	if redirect == nil {
		return next(r)
	}
	if slices.Contains(strings.Fields(query.Get("prompt")), "none") {
		if !stale {
			// acr_values only asks, and the user can't be asked to sign in.
			return next(r)
		}

		// With any redirect domain allowed, anyone can register a client
		// that sends users anywhere, so Passport shows a registered
		// client's errors as a page rather than redirecting, and so does
		// this.
		if client.Registered && slices.Contains(passport.From(r).Config().Registration.RedirectDomains, "*") {
			return web.Abortf(http.StatusBadRequest, "The user must sign in again.")
		}

		return loginRequired(r, query, redirect)
	}

	if err := auth.Logout(r); err != nil {
		return web.Fail(err)
	}
	// The same user signing in again keeps the session's sid.
	r.Session().Put(sessionKey, session)
	r.Session().Put(reauthenticatedAtKey, now)
	if len(acrValues) > 0 {
		r.Session().Put(requestedACRKey, acrValues)
	}

	return web.Fail(auth.ErrUnauthenticated)
}

// maxAgeOf reads max_age, a number of seconds.
func maxAgeOf(query url.Values) (int64, bool) {
	value := query.Get("max_age")
	if value == "" {
		return 0, false
	}
	seconds, err := strconv.ParseInt(value, 10, 64)
	if err != nil || seconds < 0 {
		return 0, false
	}

	return seconds, true
}

// registeredRedirect returns the authorization request's client and where
// its answer goes, when the client is live and registered that redirect URI,
// or a nil URL.
func registeredRedirect(r *web.Request, query url.Values) (*passport.Client, *url.URL, error) {
	client, err := passport.FindClient(r, query.Get("client_id"))
	if client == nil || err != nil {
		return nil, nil, err
	}
	redirect := query.Get("redirect_uri")
	if redirect == "" && len(client.RedirectURIs.V) == 1 {
		redirect = client.RedirectURIs.V[0]
	}
	if redirect == "" || !slices.Contains(client.RedirectURIs.V, redirect) {
		return client, nil, nil
	}
	target, err := url.Parse(redirect)
	if err != nil {
		return client, nil, nil
	}

	return client, target, nil
}

// loginRequired redirects to the client with login_required.
func loginRequired(r *web.Request, query url.Values, target *url.URL) *web.Response {
	params := target.Query()
	params.Set("error", "login_required")
	params.Set("error_description", "The user must sign in again.")
	if state := query.Get("state"); state != "" {
		params.Set("state", state)
	}
	params.Set("iss", passport.From(r).Issuer())
	target.RawQuery = params.Encode()

	return web.Redirect(target.String())
}

// RequestedACR returns the acr_values of the authorization request that
// sent the user to sign in again, for the login page to ask for a stronger
// sign-in, such as a second factor. It's empty once they sign in.
func RequestedACR(r *web.Request) []string {
	if !r.HasSession() {
		return nil
	}
	values, _ := r.Session().Value[[]string](requestedACRKey)

	return values
}
