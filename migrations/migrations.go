// Package migrations creates the OpenID Connect layer's tables, beside
// Passport's.
package migrations

import (
	"context"

	"go.laravel.com/db"
	"go.laravel.com/schema"
)

var All = []db.Migration{
	{Name: "2026_12_06_000001_create_oidc_authorizations_table", Run: createAuthorizationsTable},
	{Name: "2026_12_06_000002_create_oidc_session_clients_table", Run: createSessionClientsTable},
	{Name: "2026_12_06_000003_create_oidc_clients_table", Run: createClientsTable},
	{Name: "2026_12_09_000001_add_amr_and_acr_to_oidc_authorizations_table", Run: addAuthenticationMethods},
	{Name: "2026_12_09_000002_create_oidc_sign_ins_table", Run: createSignInsTable},
}

// createAuthorizationsTable keeps what an approval knew, such as the nonce,
// until its code is exchanged.
func createAuthorizationsTable(ctx context.Context) error {
	return schema.Create(ctx, "oidc_authorizations", func(table *schema.Blueprint) {
		table.String("id").Length(80).Primary()
		table.Text("nonce").Nullable()
		table.String("session_id").Length(64).Nullable()
		table.Timestamp("auth_time").Nullable()
		table.Timestamp("expires_at").Index()
	})
}

// createSessionClientsTable records which clients took part in which
// session, so a logout tells only them.
func createSessionClientsTable(ctx context.Context) error {
	return schema.Create(ctx, "oidc_session_clients", func(table *schema.Blueprint) {
		table.ID()
		// The sid, not the framework's session ID. Every logout looks it up.
		table.String("session_id").Length(64).Index()
		table.UUID("client_id").Index()
		// A client may go through the flow more than once in a session; the
		// pair is what's unique, and the upsert relies on it.
		table.Unique("session_id", "client_id")
		table.Timestamps()
	})
}

// createClientsTable keeps the clients' logout registrations, which
// Passport's clients table doesn't have.
func createClientsTable(ctx context.Context) error {
	return schema.Create(ctx, "oidc_clients", func(table *schema.Blueprint) {
		table.UUID("id").Primary()
		table.JSON("post_logout_redirect_uris")
		table.String("backchannel_logout_uri").Length(2048).Nullable()
		table.Boolean("backchannel_logout_session_required").Default(false)
		table.Timestamps()
	})
}

// addAuthenticationMethods keeps how the user signed in with an approval,
// for the amr and acr of its ID token.
func addAuthenticationMethods(ctx context.Context) error {
	return schema.Alter(ctx, "oidc_authorizations", func(table *schema.Blueprint) {
		table.JSON("amr").Nullable()
		table.String("acr").Length(255).Nullable()
	})
}

// createSignInsTable keeps when and how the user signed in for each grant,
// by its latest access token, for the ID tokens of its refreshes.
func createSignInsTable(ctx context.Context) error {
	return schema.Create(ctx, "oidc_sign_ins", func(table *schema.Blueprint) {
		// The ID of the grant's latest access token.
		table.String("id").Length(100).Primary()
		table.Timestamp("auth_time").Nullable()
		table.JSON("amr").Nullable()
		table.String("acr").Length(255).Nullable()
	})
}
