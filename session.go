package passportoidc

import (
	"crypto/rand"
	"encoding/hex"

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
}

// Authenticated records that the signed-in user authenticated just now, for
// the auth_time of their ID tokens. Call it after auth.Attempt or
// auth.Login succeeds:
//
//	if err := auth.Attempt(r, form.Email, form.Password, form.Remember); err != nil {
//		return web.Fail(err)
//	}
//	passportoidc.Authenticated(r)
//
// Without it, auth_time is when the provider first saw the session signed
// in, at the user's first approval.
func Authenticated(r *web.Request) {
	if !r.HasSession() || !auth.Check(r) {
		return
	}
	now := date.Now(r).Unix()
	current, ok := r.Session().Value[opSession](sessionKey)
	if ok && current.UserID == auth.ID(r) {
		// The same session, signed in again: keep its sid, which relying
		// parties already hold.
		current.AuthTime = now
		r.Session().Put(sessionKey, current)

		return
	}
	r.Session().Put(sessionKey, opSession{ID: newSessionID(), UserID: auth.ID(r), AuthTime: now})
}

// sessionOf returns the provider's details of the signed-in user's session,
// starting them if this is the first the provider has seen of it.
func sessionOf(r *web.Request) opSession {
	current, ok := r.Session().Value[opSession](sessionKey)
	if ok && current.UserID == auth.ID(r) {
		return current
	}
	current = opSession{ID: newSessionID(), UserID: auth.ID(r), AuthTime: date.Now(r).Unix()}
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
