package passportoidc_test

import (
	"testing"

	"go.laravel.com/db"

	passportoidc "github.com/reusserdesign/laravel-go-passport-oidc"
)

func TestPostLogoutRedirectURIsMustBeAbsolute(t *testing.T) {
	client := newApp(t, nil)
	clientID := register(t, client)
	id := findClient(t, client, clientID).ID

	for _, uri := range []string{"/relative", "https://rp.example.com/#x"} {
		settings := &passportoidc.ClientSettings{ID: id, PostLogoutRedirectURIs: db.NewJSON([]string{uri})}
		if err := passportoidc.SaveClientSettings(client.Context(), settings); err == nil {
			t.Errorf("the post-logout redirect URI %q was accepted", uri)
		}
	}
}

func TestOIDCClientSetsTheLogoutRegistration(t *testing.T) {
	client := newApp(t, nil)
	clientID := register(t, client)

	client.CommandArgs([]string{"oidc:client", "--client", clientID,
		"--post-logout-redirect-uri", afterLogout, "--post-logout-redirect-uri", afterLogout + "/2"}).AssertSuccessful()

	settings, err := passportoidc.FindClientSettings(client.Context(), clientID)
	if err != nil || settings == nil {
		t.Fatalf("the settings weren't saved: %v", err)
	}
	if len(settings.PostLogoutRedirectURIs.V) != 2 {
		t.Errorf("the settings are %+v", settings)
	}

	client.CommandArgs([]string{"oidc:client", "--client", clientID, "--clear-post-logout-redirect-uris"}).AssertSuccessful()
	settings, _ = passportoidc.FindClientSettings(client.Context(), clientID)
	if len(settings.PostLogoutRedirectURIs.V) != 0 {
		t.Errorf("clearing the redirect URIs left %+v", settings)
	}

	client.CommandArgs([]string{"oidc:client", "--client", clientID, "--post-logout-redirect-uri", "/relative"}).AssertFailed()
	client.CommandArgs([]string{"oidc:client", "--client", "01a24ec4-ad90-7a66-9103-34add34010c2"}).AssertFailed()
	client.CommandArgs([]string{"oidc:client"}).AssertFailed()
}
