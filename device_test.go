package passportoidc_test

import (
	"net/url"
	"testing"
	"time"

	"go.laravel.com/model"

	passport "github.com/reusserdesign/laravel-go-passport"
	passportoidc "github.com/reusserdesign/laravel-go-passport-oidc"
	"github.com/reusserdesign/laravel-go-passport-oidc/passportoidctest"
)

func TestADeviceGetsAnIDTokenOnceItsUserApproves(t *testing.T) {
	client := newApp(t, func(cfg *passportoidc.Config) { cfg.BackchannelLogout.Enabled = true })
	user := taylor(t, client)
	signIn(t, client, user)
	signedInAt := client.Now().Unix()
	client.Travel(time.Minute)

	client.Command("passport:client --device --public --name=TV").AssertSuccessful()
	tv, err := model.Query[passport.Client]().WhereEq("name", "TV").First(client.Context())
	if err != nil {
		t.Fatal(err)
	}
	device := client.NewBrowser()
	started := device.Post("/oauth/device/code", url.Values{"client_id": {tv.ID.String()}, "scope": {"openid email"}}).AssertOK().JSON[map[string]any]()

	authToken := client.WithHeader("X-Inertia", "true").
		Get("/oauth/device/authorize?user_code=" + url.QueryEscape(started["user_code"].(string))).AssertOK().
		Prop[string]("authToken")
	client.WithHeader("X-Inertia", "true").Post("/oauth/device/authorize", url.Values{"auth_token": {authToken}}).AssertOK()

	tokens := device.Post("/oauth/token", url.Values{
		"grant_type":  {passport.GrantDeviceCode},
		"client_id":   {tv.ID.String()},
		"device_code": {started["device_code"].(string)},
	}).AssertOK().JSON[map[string]any]()
	claims := passportoidctest.VerifyIDToken(t, client, tokens["id_token"].(string), tv.ID.String())

	if claims["email"] != "taylor@example.com" || claims["at_hash"] != atHash(tokens["access_token"].(string)) {
		t.Errorf("the device's ID token is %v", claims)
	}
	if claims["auth_time"] != float64(signedInAt) {
		t.Errorf("auth_time is %v, want when the approving user signed in, %d", claims["auth_time"], signedInAt)
	}
	// The device never visited the authorization endpoint, and its session
	// isn't the browser's that approved it.
	for _, name := range []string{"nonce", "sid"} {
		if _, ok := claims[name]; ok {
			t.Errorf("the device's ID token has %s", name)
		}
	}
	client.AssertDatabaseCount("oidc_session_clients", 0)
}
