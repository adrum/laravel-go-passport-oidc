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
	{Name: "2026_12_06_000002_create_oidc_clients_table", Run: createClientsTable},
}

// createAuthorizationsTable keeps what an approval knew, such as the nonce,
// until its code is exchanged.
func createAuthorizationsTable(ctx context.Context) error {
	return schema.Create(ctx, "oidc_authorizations", func(table *schema.Blueprint) {
		table.String("id").Length(80).Primary()
		table.Text("nonce").Nullable()
		table.Timestamp("auth_time").Nullable()
		table.Timestamp("expires_at").Index()
	})
}

// createClientsTable keeps the clients' logout registrations, which
// Passport's clients table doesn't have.
func createClientsTable(ctx context.Context) error {
	return schema.Create(ctx, "oidc_clients", func(table *schema.Blueprint) {
		table.UUID("id").Primary()
		table.JSON("post_logout_redirect_uris")
		table.Timestamps()
	})
}
