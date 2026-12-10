package passportoidc

import (
	"context"
	"slices"

	"go.laravel.com/web"

	passport "github.com/reusserdesign/laravel-go-passport"
)

// ProviderMetadata returns the OpenID Provider Metadata (OpenID Connect
// Discovery 1.0 section 3): the authorization server metadata of ctx's
// Passport, with what OpenID Connect adds.
func (s *Server) ProviderMetadata(ctx context.Context) map[string]any {
	metadata := s.AuthorizationServerMetadata(ctx)
	metadata["subject_types_supported"] = []string{"public"}
	metadata["id_token_signing_alg_values_supported"] = []string{"RS256"}
	metadata["claims_supported"] = supportedClaims(s.config.claimSets())
	// Discovery defaults these to true, and the provider supports neither.
	metadata["request_parameter_supported"] = false
	metadata["request_uri_parameter_supported"] = false
	if s.config.UserInfo {
		metadata["userinfo_endpoint"] = s.appURL + "/oauth/userinfo"
	}
	if s.config.EndSession.Enabled {
		metadata["end_session_endpoint"] = s.appURL + s.config.EndSession.Path
	}
	if s.config.BackchannelLogout.Enabled {
		metadata["backchannel_logout_supported"] = true
		// Every logout token carries a sid, which lets a relying party end
		// only the session that ended, rather than every session of the user.
		metadata["backchannel_logout_session_supported"] = true
		// ID tokens then carry the session's sid too.
		metadata["claims_supported"] = append(metadata["claims_supported"].([]string), "sid")
	}

	return metadata
}

// AuthorizationServerMetadata returns the authorization server metadata
// (RFC 8414) of ctx's Passport, with the ID-JAG grants that are on.
func (s *Server) AuthorizationServerMetadata(ctx context.Context) map[string]any {
	metadata := passport.From(ctx).AuthorizationServerMetadata()
	grants, _ := metadata["grant_types_supported"].([]string)
	grants = slices.Clone(grants)
	if s.config.TokenExchange.IDJAG.Enabled {
		grants = append(grants, GrantTypeTokenExchange)
		// So clients can tell this provider issues ID-JAGs
		// (draft-ietf-oauth-identity-assertion-authz-grant section 7.1).
		metadata["identity_chaining_requested_token_types_supported"] = []string{TokenTypeIDJAG}
	}
	if s.config.JWTBearer.IDJAG.Enabled {
		grants = append(grants, GrantTypeJWTBearer)
		// Advertising the profile requires listing the grant type too
		// (section 7.2).
		metadata["authorization_grant_profiles_supported"] = []string{GrantProfileIDJAG}
	}
	metadata["grant_types_supported"] = grants

	return metadata
}

// showConfiguration answers GET /.well-known/openid-configuration.
func showConfiguration(r *web.Request) *web.Response {
	return web.JSON(From(r).ProviderMetadata(r))
}

// showJWKS answers GET /oauth/jwks with the keys that sign ID tokens, the
// same as Passport's /.well-known/jwks.json.
func showJWKS(r *web.Request) *web.Response {
	keys, err := passport.From(r).Keys()
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(keys.JWKS())
}
