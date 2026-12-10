package passportoidc

import (
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"slices"

	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/web"
)

// sessionKey is where the provider's session details live in the user's
// session.
const sessionKey = "oidc.session"

// opSession is the provider's view of a signed-in session.
type opSession struct {
	// ID is the session's sid: random, rather than the session's own ID,
	// which is its cookie and changes at sign-in. Relying parties keep the
	// sid, so it must reveal nothing and last as long as the session.
	ID string `json:"id"`
	// UserID is who the session is for.
	UserID string `json:"user_id"`
	// AuthTime is when they signed in, in seconds since the epoch.
	AuthTime int64 `json:"auth_time"`
	// AMR are the methods they signed in with, and ACR the assurance level
	// that reached, as the application named them.
	AMR []string `json:"amr,omitempty"`
	ACR string   `json:"acr,omitempty"`
	// Estimated is set when the provider didn't see the sign-in, such as
	// one by a remember cookie, which starts a session without its record:
	// AuthTime is then when the provider first saw the session, and max_age
	// can't trust it.
	Estimated bool `json:"estimated,omitempty"`
}

// Authenticated records that the signed-in user authenticated just now, for
// the auth_time of their ID tokens, and the methods they used, for amr (RFC
// 8176 names them, such as pwd, otp, mfa and hwk). Call it after
// auth.Attempt or auth.Login succeeds:
//
//	if err := auth.Attempt(r, form.Email, form.Password, form.Remember); err != nil {
//		return web.Fail(err)
//	}
//	passportoidc.Authenticated(r, "pwd")
//
// Without it, auth_time is when the provider first saw the session signed
// in, at the user's first approval, and ID tokens have no amr.
func Authenticated(r *web.Request, amr ...string) {
	AuthenticatedWithACR(r, "", amr...)
}

// AuthenticatedWithACR is [Authenticated] with the assurance level the
// sign-in reached, the acr of the user's ID tokens, such as one that a
// relying party's acr_values asks for:
//
//	passportoidc.AuthenticatedWithACR(r, "urn:example:mfa", "pwd", "otp", "mfa")
func AuthenticatedWithACR(r *web.Request, acr string, amr ...string) {
	if !r.HasSession() || !auth.Check(r) {
		return
	}
	now := date.Now(r).Unix()
	current, ok := r.Session().Value[opSession](sessionKey)
	if !ok || current.UserID != auth.ID(r) {
		current = opSession{ID: newSessionID(), UserID: auth.ID(r)}
	}
	// The same session, signed in again, keeps its sid, which relying
	// parties already hold.
	current.AuthTime, current.AMR, current.ACR, current.Estimated = now, slices.Clone(amr), acr, false
	r.Session().Put(sessionKey, current)
	r.Session().Forget(requestedACRKey)
}

// sessionOf returns the provider's details of the signed-in user's session,
// starting them if this is the first the provider has seen of it.
func sessionOf(r *web.Request) opSession {
	current, ok := r.Session().Value[opSession](sessionKey)
	if ok && current.UserID == auth.ID(r) {
		return current
	}
	current = opSession{ID: newSessionID(), UserID: auth.ID(r), AuthTime: date.Now(r).Unix(), Estimated: true}
	r.Session().Put(sessionKey, current)

	return current
}

func newSessionID() string {
	return hex.EncodeToString(randomBytes(16))
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	// crypto/rand.Read never fails.
	_, _ = rand.Read(b)

	return b
}

// Logout signs the user out, as auth.Logout does, then tells the relying
// parties that took part in their session, when back-channel logout is on.
// Use it in place of auth.Logout in the application's own logout handler,
// so signing out there signs the user out of those relying parties too:
//
//	func Logout(r *web.Request) *web.Response {
//		if err := passportoidc.Logout(r); err != nil {
//			return web.Fail(err)
//		}
//
//		return web.Redirect("/")
//	}
//
// The session ends whatever happens next. A relying party that can't be
// told is logged and retried from the queue, rather than failing the logout.
func Logout(r *web.Request) error {
	var ended opSession
	if r.HasSession() {
		// Read before the session is invalidated, which forgets it.
		ended, _ = r.Session().Value[opSession](sessionKey)
	}
	if auth.Check(r) {
		if err := auth.Logout(r); err != nil {
			return err
		}
	} else if r.HasSession() {
		r.Session().Invalidate()
		r.Session().RegenerateToken()
	}
	if err := notify(r, ended.ID, ended.UserID); err != nil {
		slog.WarnContext(r, "oidc: back-channel logout couldn't be queued", "error", err)
	}

	return nil
}
