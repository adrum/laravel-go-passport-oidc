package passportoidc

import (
	"context"
	"flag"
	"math"
	"time"

	"go.laravel.com/config"
	"go.laravel.com/console"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/model"

	passport "github.com/reusserdesign/laravel-go-passport"
)

// sessionClientsTable records which clients received an ID token for which
// session, so a logout tells the relying parties that took part in the
// session, rather than every client or none.
const sessionClientsTable = "oidc_session_clients"

// rememberClient records that client received an ID token for the session
// sid. A client that goes through the flow again in the same session touches
// its row rather than adding one.
func rememberClient(ctx context.Context, sid, clientID string) error {
	now := date.Now(ctx)
	_, err := db.Table(sessionClientsTable).Upsert(ctx,
		[]db.Values{{"session_id": sid, "client_id": clientID, "created_at": now, "updated_at": now}},
		[]string{"session_id", "client_id"},
		[]string{"updated_at"},
	)

	return err
}

// clientsOf returns the clients that received an ID token for the session
// sid.
func clientsOf(ctx context.Context, sid string) ([]string, error) {
	return db.Table(sessionClientsTable).WhereEq("session_id", sid).OrderBy("id").Pluck[string](ctx, "client_id")
}

// forgetSession drops the session sid's clients once it's over, so a later
// session can't inherit them.
func forgetSession(ctx context.Context, sid string) error {
	_, err := db.Table(sessionClientsTable).WhereEq("session_id", sid).Delete(ctx)

	return err
}

// Prune is oidc:prune, which deletes the records of sessions that have
// expired, the details kept for codes never exchanged, and the settings of
// clients Passport deleted. A session that's logged out drops its records;
// most just expire, and without pruning the table keeps who signed in to
// what for as long as the database lives.
type Prune struct{ hours int }

func (*Prune) Name() string { return "oidc:prune" }
func (*Prune) Description() string {
	return "Delete expired sessions' records, unexchanged codes' details, purged grants' sign-ins, and deleted clients' settings"
}

func (c *Prune) Flags(f *flag.FlagSet) {
	f.IntVar(&c.hours, "hours", 0, "Delete session records untouched for this many hours. Twice SESSION_LIFETIME unless set.")
}

func (c *Prune) Run(ctx context.Context, out *console.Console) error {
	hours := c.hours
	if hours <= 0 {
		hours = defaultPruneHours(config.From(ctx).Session.Lifetime)
	}
	now := date.Now(ctx)
	cutoff := now.Add(-time.Duration(hours) * time.Hour)
	sessions, err := db.Table(sessionClientsTable).WhereLt("updated_at", cutoff).Delete(ctx)
	if err != nil {
		return err
	}
	codes, err := model.Query[authorization]().WhereLt("expires_at", now).Delete(ctx)
	if err != nil {
		return err
	}
	// Passport purges the access tokens of ended and expired grants.
	signIns, err := model.Query[signIn]().WhereNotIn("id", model.Query[passport.AccessToken]().Select("id")).Delete(ctx)
	if err != nil {
		return err
	}
	// Passport deletes clients, such as with passport:prune-clients, without
	// knowing about their logout settings.
	clients, err := model.Query[ClientSettings]().WhereNotIn("id", model.Query[passport.Client]().Select("id")).Delete(ctx)
	if err != nil {
		return err
	}

	out.Successf("Pruned %d session records untouched for %d hours, %d expired codes' details, %d purged grants' sign-ins, and %d deleted clients' settings.", sessions, hours, codes, signIns, clients)

	return nil
}

// defaultPruneHours is twice the session lifetime, in whole hours. Deleting a
// live session's record would stop its relying parties hearing of its
// logout, while keeping an expired one's costs nothing, so it errs long.
func defaultPruneHours(lifetime time.Duration) int {
	return max(1, int(math.Ceil(lifetime.Hours()))) * 2
}
