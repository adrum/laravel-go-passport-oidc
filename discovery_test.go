package passportoidc_test

import (
	"slices"
	"testing"

	passportoidc "github.com/adrum/laravel-go-passport-oidc"
)

func TestDiscoveryMergesPassportsMetadata(t *testing.T) {
	client := newApp(t, nil)

	metadata := client.Get("/.well-known/openid-configuration").AssertOK().
		AssertJSONPath("issuer", "http://localhost").
		AssertJSONPath("authorization_endpoint", "http://localhost/oauth/authorize").
		AssertJSONPath("token_endpoint", "http://localhost/oauth/token").
		AssertJSONPath("jwks_uri", "http://localhost/.well-known/jwks.json").
		AssertJSONPath("userinfo_endpoint", "http://localhost/oauth/userinfo").
		AssertJSONPath("device_authorization_endpoint", "http://localhost/oauth/device/code").
		AssertJSONPath("response_types_supported", []string{"code"}).
		AssertJSONPath("subject_types_supported", []string{"public"}).
		AssertJSONPath("id_token_signing_alg_values_supported", []string{"RS256"}).
		AssertJSONPath("code_challenge_methods_supported", []string{"S256"}).
		AssertJSONPath("request_uri_parameter_supported", false).
		AssertJSONMissingPath("end_session_endpoint").
		AssertJSONMissingPath("backchannel_logout_supported").
		JSON[map[string]any]()

	scopes := toStrings(metadata["scopes_supported"])
	for _, scope := range []string{"openid", "profile", "email", "address", "phone", "mcp:use"} {
		if !slices.Contains(scopes, scope) {
			t.Errorf("scopes_supported %v doesn't name %s", scopes, scope)
		}
	}
	claims := toStrings(metadata["claims_supported"])
	for _, claim := range []string{"sub", "iss", "auth_time", "nonce", "at_hash", "email", "phone_number", "address"} {
		if !slices.Contains(claims, claim) {
			t.Errorf("claims_supported %v doesn't name %s", claims, claim)
		}
	}
	if !slices.Contains(toStrings(metadata["grant_types_supported"]), "urn:ietf:params:oauth:grant-type:device_code") {
		t.Errorf("grant_types_supported is %v", metadata["grant_types_supported"])
	}
}

func TestDiscoveryNamesLogoutOnceEnabled(t *testing.T) {
	client := newApp(t, func(cfg *passportoidc.Config) {
		cfg.EndSession.Enabled = true
		cfg.BackchannelLogout.Enabled = true
	})

	client.Get("/.well-known/openid-configuration").AssertOK().
		AssertJSONPath("end_session_endpoint", "http://localhost/oauth/logout").
		AssertJSONPath("backchannel_logout_supported", true).
		AssertJSONPath("backchannel_logout_session_supported", true)

	metadata := client.Get("/.well-known/openid-configuration").AssertOK().JSON[map[string]any]()
	if !slices.Contains(toStrings(metadata["claims_supported"]), "sid") {
		t.Errorf("claims_supported %v doesn't name sid, which ID tokens carry once back-channel logout is on", metadata["claims_supported"])
	}
}

func TestClaimsSupportedLeavesOutSidWithoutBackchannelLogout(t *testing.T) {
	client := newApp(t, nil)

	metadata := client.Get("/.well-known/openid-configuration").AssertOK().JSON[map[string]any]()
	if slices.Contains(toStrings(metadata["claims_supported"]), "sid") {
		t.Errorf("claims_supported %v names sid", metadata["claims_supported"])
	}
}

func TestTheJWKSIsPassports(t *testing.T) {
	client := newApp(t, nil)

	passports := client.Get("/.well-known/jwks.json").AssertOK().JSON[map[string]any]()
	client.Get("/oauth/jwks").AssertOK().
		AssertJSONPath("keys.0.kty", "RSA").
		AssertJSONPath("keys.0.use", "sig").
		AssertJSONPath("keys.0.alg", "RS256").
		AssertJSON(passports)
}

func TestEndpointsCanBeTurnedOff(t *testing.T) {
	client := newApp(t, nil, laraveltestEnv("OIDC_DISCOVERY", "false", "OIDC_JWKS", "false", "OIDC_USERINFO", "false"))

	client.Get("/.well-known/openid-configuration").AssertNotFound()
	client.Get("/oauth/jwks").AssertNotFound()
	client.Get("/oauth/userinfo").AssertNotFound()
	client.Get("/oauth/logout").AssertNotFound()
}
