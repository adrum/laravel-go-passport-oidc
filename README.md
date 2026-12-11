# OpenID Connect for Passport for Laravel for Go

The OpenID Connect layer on [Passport for Laravel for Go](https://github.com/reusserdesign/laravel-go-passport), after [ronvanderheijden/openid-connect](https://github.com/ronvanderheijden/openid-connect) for Laravel Passport: ID tokens from the token endpoint, claims by scope, discovery, a userinfo endpoint, RP-Initiated Logout, Back-Channel Logout, and both sides of Identity Assertion JWT Authorization Grants (ID-JAGs): issuing them for other authorization servers, and accepting them from trusted IdPs.

ID tokens are RS256 JWTs signed with Passport's keys and named by Passport's key ID, which the JWKS publishes, so relying parties find the key there.

## Install

```shell
go get github.com/adrum/laravel-go-passport-oidc
```

In `bootstrap/app.go`, install it around the application's Passport, in place of Passport itself:

```go
import (
	passport "github.com/reusserdesign/laravel-go-passport"
	passportoidc "github.com/adrum/laravel-go-passport-oidc"
)

Packages: []laravel.Package{
	passportoidc.New(passport.New[models.User]()),
},
```

It installs Passport, with the `openid`, `profile`, `email`, `address` and `phone` scopes added. Passport's own requirements and settings still apply, including Laravel for Go v0.3.0's: the user type implements `auth.Authenticatable`. Users may have integer IDs or text ones, such as UUIDs, as Passport allows; every user ID this package hands the application, such as `IDJAGRequest.UserID`, is the user's `AuthIdentifier`.

In the application's login handler, record when and how the user signed in, for the `auth_time` and `amr` of their ID tokens. The methods are [RFC 8176](https://www.rfc-editor.org/rfc/rfc8176)'s, such as `pwd`, `otp`, `mfa` and `hwk`:

```go
if err := auth.Attempt(r, form.Email, form.Password, form.Remember); err != nil {
	return web.Fail(err)
}
passportoidc.Authenticated(r, "pwd")
```

`passportoidc.AuthenticatedWithACR(r, acr, methods...)` also records the assurance level the sign-in reached, for `acr`. Without either, `auth_time` is when the provider first saw the session signed in, at the user's first approval, and ID tokens have no `amr` or `acr`.

Add `passportoidc.Reauthenticate` to the web middleware after `auth.Session`, so authorization requests' `max_age` and `acr_values` are honored (see [Signing in again](#signing-in-again)):

```go
m.Web.Append(auth.Session[models.User]{}, passportoidc.Reauthenticate{})
```

Then run the migrations, which add four tables beside Passport's:

```shell
laravel migrate
```

## Configuration

| Variable | Default | |
| --- | --- | --- |
| `OIDC_ISSUER` | `PASSPORT_ISSUER`, then `APP_URL` | The `iss` of ID tokens, access tokens, logout tokens and discovery. It replaces `PASSPORT_ISSUER`, so they always agree. |
| `OIDC_ID_TOKEN_MINUTES` | `60` | |
| `OIDC_DISCOVERY`, `OIDC_JWKS`, `OIDC_USERINFO` | `true` | Serve `/.well-known/openid-configuration`, `/oauth/jwks` and `/oauth/userinfo` |
| `OIDC_END_SESSION` | `false` | Serve the RP-Initiated Logout endpoint |
| `OIDC_END_SESSION_PATH` | `/oauth/logout` | |
| `OIDC_END_SESSION_CONFIRM` | `unverified` | When to ask the user: `unverified`, `always` or `never`. `true` and `false` mean always and never. |
| `OIDC_END_SESSION_REQUIRE_ID_TOKEN_HINT` | `true` | Honor a `post_logout_redirect_uri` only with a verified `id_token_hint`, not a bare `client_id` |
| `OIDC_END_SESSION_DEFAULT_REDIRECT` | `/` | Where the user goes without a redirect to honor |
| `OIDC_BACKCHANNEL_LOGOUT` | `false` | Send logout tokens, and put `sid` in ID tokens |
| `OIDC_BACKCHANNEL_LOGOUT_INCLUDE_SUBJECT` | `true` | Put `sub` in logout tokens beside `sid` |
| `OIDC_BACKCHANNEL_LOGOUT_QUEUE` | the default queue | |
| `OIDC_BACKCHANNEL_LOGOUT_TIMEOUT` | `5` | Seconds to wait on a relying party |
| `OIDC_BACKCHANNEL_LOGOUT_TOKEN_TTL` | `120` | Seconds a logout token is valid. It must outlast the retries, the last of which starts 65 seconds after the logout. |
| `OIDC_BACKCHANNEL_LOGOUT_ALLOW_PRIVATE_HOSTS` | `false` | Send logout tokens to loopback and private addresses, as in local development |

The issuer never comes from the request, so a proxy that changes the scheme or host can't make ID tokens, discovery and `id_token_hint` checks disagree.

Change anything else in code, such as the scope descriptions on the consent screen, or the transport logout tokens are sent through:

```go
passportoidc.New(passport.New[models.User](), func(cfg *passportoidc.Config) {
	cfg.IDTokenLifetime = 15 * time.Minute
})
```

## Claims

Implement `passportoidc.Claimer` on the user type to give the claims about a user. Return every claim the user has: the scopes a token holds choose which it gets.

```go
func (u User) OpenIDClaims(ctx context.Context) (passportoidc.Claims, error) {
	return passportoidc.Claims{
		"name":           u.Name,
		"email":          u.Email,
		"email_verified": u.EmailVerifiedAt != nil,
		"updated_at":     u.UpdatedAt.Unix(),
		"address":        passportoidc.Address{Locality: u.City, Country: u.Country},
	}, nil
}
```

| Scope | Claims |
| --- | --- |
| `profile` | `name`, `family_name`, `given_name`, `middle_name`, `nickname`, `preferred_username`, `profile`, `picture`, `website`, `gender`, `birthdate`, `zoneinfo`, `locale`, `updated_at` |
| `email` | `email`, `email_verified` |
| `address` | `address` |
| `phone` | `phone_number`, `phone_number_verified` |

A user type without `OpenIDClaims` gives the standard claims its JSON has, such as `name` and `email`, with `email_verified` read from `email_verified_at`.

Add scopes of the application's own with claim sets. They're registered with Passport, described by their name unless the application registers them first. The standard scopes can't be replaced:

```go
passportoidc.New(passport.New[models.User](), func(cfg *passportoidc.Config) {
	cfg.ClaimSets = append(cfg.ClaimSets, passportoidc.ClaimSet{Scope: "company", Claims: []string{"company_name", "company_role"}})
})
```

A claim set for `openid` itself releases its claims with every ID token and userinfo answer, such as an ID of the user's other than `sub`:

```go
cfg.ClaimSets = append(cfg.ClaimSets, passportoidc.ClaimSet{Scope: "openid", Claims: []string{"public_id"}})
```

The provider sets `iss`, `sub`, `aud`, `exp`, `iat`, `auth_time`, `amr`, `acr`, `nonce`, `azp`, `at_hash` and `sid` itself, and a user's claims can't replace them.

## ID tokens

A token response whose grant holds `openid` and acts for a user comes with an `id_token`:

| Grant | `nonce` | `auth_time`, `amr`, `acr` | `sid` |
| --- | --- | --- | --- |
| Authorization code | the authorization request's, if it sent one | yes | with back-channel logout |
| Device code | no | the approving user's sign-in | no |
| Refresh token | no | the original sign-in's | no |

Every ID token has `iss`, `sub` (the user's ID), `aud` and `azp` (the client's ID), `iat`, `exp`, and `at_hash` for the access token beside it. A client credentials token acts for no user, so it gets no ID token.

The nonce travels through the consent screen in the session, and is kept with the code until it's exchanged. A refreshed ID token says when and how the user first signed in, as OpenID Connect Core section 12.2 asks, through every refresh, so an ID-JAG exchanged for one does too.

### Signing in again

An authorization request may ask for a recent sign-in with `max_age`, in seconds, or for a particular assurance level with `acr_values`. `passportoidc.Reauthenticate` honors both: a signed-in user who authenticated longer ago than `max_age`, or whose `acr` isn't one `acr_values` names, is signed out and sent to the `login` route, which returns them to the request once they sign in. Their session's `sid` carries over, so relying parties aren't sent logout tokens.

`acr_values` only asks, so the user is sent to sign in once: whatever `acr` they sign in with then goes in the ID token, and the relying party decides whether it's enough. The login page can read `passportoidc.RequestedACR(r)` to ask for a stronger sign-in, such as a second factor, and record what it got with `passportoidc.AuthenticatedWithACR`. A login page that doesn't call `Authenticated` still counts as the new sign-in.

A sign-in the provider didn't see, such as one by a remember cookie, which starts a session without the provider's record of it, doesn't meet `max_age`: the user is asked to sign in. Only a request from a live client, to a redirect URI it registered, signs the user out, so a link from another site can't.

With `prompt=none`, a user whose sign-in is older than `max_age` gets `login_required`, since they can't be asked to sign in.

An authorization request with `max_age` or `acr_values` can't be approved while the middleware isn't installed, rather than being answered without them.

## Endpoints

| Route | Group | |
| --- | --- | --- |
| `GET /.well-known/openid-configuration` | bare | Discovery: Passport's metadata, with `userinfo_endpoint`, `end_session_endpoint`, `subject_types_supported`, `id_token_signing_alg_values_supported`, `claims_supported` and the back-channel logout keys |
| `GET /oauth/jwks` | bare | The signing keys, as at Passport's `/.well-known/jwks.json`, which `jwks_uri` names |
| `GET`, `POST /oauth/userinfo` | bare | The claims about the user an access token with `openid` acts for, filtered by its scopes |
| `GET`, `POST /oauth/logout` | web | RP-Initiated Logout, when enabled |

Userinfo takes the access token in the `Authorization` header. It answers `401` without a live token and `403` with `WWW-Authenticate: Bearer error="insufficient_scope"` without `openid`.

Browser clients call the bare endpoints from another origin: allow `oauth/*` and `.well-known/*` in the application's CORS settings, as for Passport.

## Logout

With `OIDC_END_SESSION=true`, a relying party sends the user to `/oauth/logout` to log out of the provider. The endpoint always ends the session, once the user confirms when that's needed. Its parameters only decide where the browser goes next:

- `id_token_hint`, an ID token this provider issued, names the client. Its signature and issuer are checked, but not its expiry, since ID tokens have usually expired by the time a user logs out.
- `post_logout_redirect_uri` is honored only when it's exactly one the client registered. Anything else goes to `OIDC_END_SESSION_DEFAULT_REDIRECT`.
- `state` is added to the redirect.
- `client_id` names the client in place of a hint only with `OIDC_END_SESSION_REQUIRE_ID_TOKEN_HINT=false`.

Register a client's redirect URIs with `oidc:client`, or `passportoidc.SaveClientSettings`:

```shell
laravel oidc:client --client=9f3c... --post-logout-redirect-uri=https://app.example.com/signed-out
```

### Confirming

With `unverified`, the default, the user is asked unless the request carries a verified `id_token_hint` issued to the signed-in user, as RP-Initiated Logout section 2 requires. A `GET` carries no CSRF token, so a request without a hint may be another site's `<img src>`; a verified hint for the signed-in user can't be, and it's every legitimate RP-initiated logout. A guest is never asked.

The application renders the Inertia page `oauth/logout`, which gets `client` (`id` and `name`, or null when the request names no verified client), `confirmation` and `confirmUrl`. Its form posts `confirmation` to `confirmUrl`, natively rather than as an Inertia visit, since the answer may redirect to the client. The logout that happens is the one the page was shown, kept in the session, so a tampered form can't change where the user goes. Declining needs no endpoint: the page just leaves the user where they are, since the spec gives no way to tell the client.

The endpoint takes `POST` from relying parties without a CSRF token, since they post from their own origin.

### The application's own logout

Use `passportoidc.Logout` in place of `auth.Logout` in the application's logout handler, so signing out there signs the user out of the relying parties too:

```go
func Logout(r *web.Request) *web.Response {
	if err := passportoidc.Logout(r); err != nil {
		return web.Fail(err)
	}

	return web.Redirect("/")
}
```

## Back-channel logout

With `OIDC_BACKCHANNEL_LOGOUT=true`, ID tokens from the authorization code grant carry a `sid` naming the user's session, and the provider records which clients received one for which session. When the session ends, through the end session endpoint or `passportoidc.Logout`, each of those clients that registered a back-channel logout URI is sent a signed logout token: `iss`, `aud`, `iat`, `exp`, `jti`, `events`, `sid` and `sub`, with no `nonce`.

```shell
laravel oidc:client --client=9f3c... --backchannel-logout-uri=https://app.example.com/oidc/logout --backchannel-logout-session-required
```

The URI must be `https`, without a fragment. Logout tokens are posted from the queue, as `application/x-www-form-urlencoded` with `Cache-Control: no-cache, no-store`, so the user's logout doesn't wait on a slow relying party. A refused delivery is retried after 5, 15 and 45 seconds, and redirects aren't followed. Each delivery refuses to connect to a loopback, private or otherwise non-public address, checked as it connects, after the name resolves, so a client's registration can't point the provider at its own network. Set `OIDC_BACKCHANNEL_LOGOUT_ALLOW_PRIVATE_HOSTS=true` in local development.

The session's sid is random, not the session's ID, which is its cookie, and it lasts as long as the session, through signing in again. Discovery says `backchannel_logout_supported` and `backchannel_logout_session_supported`.

## Issuing ID-JAGs

The provider can issue [Identity Assertion JWT Authorization Grants](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/) (ID-JAGs), as an enterprise IdP does for [MCP enterprise-managed authorization](https://modelcontextprotocol.io/extensions/auth/enterprise-managed-authorization). A client exchanges an ID token this provider issued it for an assertion addressed to another authorization server, through an RFC 8693 token exchange, and presents it there for an access token for the same user:

```
POST /oauth/token
grant_type=urn:ietf:params:oauth:grant-type:token-exchange
&requested_token_type=urn:ietf:params:oauth:token-type:id-jag
&subject_token=<id_token>
&subject_token_type=urn:ietf:params:oauth:token-type:id_token
&audience=<the other authorization server's issuer>
&resource=<optional>
&scope=<scopes at that server>
```

Turn it on with `OIDC_TOKEN_EXCHANGE_ID_JAG_ENABLED=true` and a policy, which decides each exchange:

```go
passportoidc.New(passport.New[models.User](), func(cfg *passportoidc.Config) {
	cfg.TokenExchange.IDJAG.Policy = func(ctx context.Context, request passportoidc.IDJAGRequest) (passportoidc.IDJAGDecision, error) {
		user := request.User.(*models.User)
		if request.Audience != "https://tools.example.com" {
			return passportoidc.DenyIDJAG("invalid_target", ""), nil
		}

		return passportoidc.AllowIDJAG("client-id-at-tools", request.Scopes, 5*time.Minute, passportoidc.Claims{
			"email":          user.Email,
			"email_verified": user.EmailVerifiedAt != nil,
		}), nil
	}
})
```

A policy may narrow the scopes asked for, but not widen them, and refuse with `invalid_target`, `invalid_scope`, `invalid_grant` or `unauthorized_client`. Its extra claims can't replace the ones the grant sets. Send `email_verified` as a boolean, since receivers match users by email only when it's `true`.

Before asking the policy, the grant checks:

- the client authenticated, as at Passport's grants, and holds `urn:ietf:params:oauth:grant-type:token-exchange` among its grant types
- the client is confidential, unless `OIDC_TOKEN_EXCHANGE_ID_JAG_REQUIRE_CONFIDENTIAL_CLIENT=false`
- the ID token is one this provider signed, with its issuer, issued to that client (its `aud` and `azp`), and unexpired, give or take `OIDC_TOKEN_EXCHANGE_ID_JAG_LEEWAY` seconds (60)
- the user can still be found, and may still connect the client

The ID-JAG is signed with Passport's key and key ID, with the header `typ` `oauth-id-jag+jwt`, and carries `iss`, `sub`, `aud`, `client_id` (the client's ID at the other server), `jti`, `iat`, `exp`, `resource` and `scope` when set, and `auth_time`, `amr` and `acr` copied from the ID token. It lasts as long as the policy says, at most `OIDC_TOKEN_EXCHANGE_ID_JAG_MAX_TTL` seconds (300). The answer is `access_token`, `issued_token_type`, `token_type` `N_A` and `expires_in`, with `scope` when it differs from what was asked. Nothing is stored: `passportoidc.IDJAGIssued` is dispatched for each one, for an audit log.

Discovery and the authorization server metadata then list the grant type in `grant_types_supported`, and `identity_chaining_requested_token_types_supported`.

## Accepting ID-JAGs

The provider can also play the other side: accept ID-JAGs that a trusted enterprise IdP issued, in the JWT bearer grant (RFC 7523), and answer with a Passport access token for its own user, bound to one of its resources, such as its MCP server:

```
POST /oauth/token
grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
&assertion=<ID-JAG>
&scope=<optional, a subset of the ID-JAG's scope>
&resource=<optional, must match the ID-JAG's resource>
```

Turn it on, name the resources and the issuers to trust, and give a subject resolver, which finds the user an ID-JAG is for:

```
OIDC_JWT_BEARER_ID_JAG_ENABLED=true
OIDC_JWT_BEARER_ID_JAG_RESOURCES=https://app.example.com/mcp
OIDC_JWT_BEARER_ID_JAG_TRUSTED_ISSUERS=reusser-id
OIDC_JWT_BEARER_ID_JAG_REUSSER_ID_ISSUER=https://id.reusser.com
OIDC_JWT_BEARER_ID_JAG_REUSSER_ID_SUBJECT_CLAIM=public_id
OIDC_JWT_BEARER_ID_JAG_REUSSER_ID_ALLOW_EMAIL_FALLBACK=true
```

```go
passportoidc.New(passport.New[models.User](), func(cfg *passportoidc.Config) {
	cfg.JWTBearer.IDJAG.SubjectResolver = func(ctx context.Context, subject passportoidc.IDJAGSubject) (string, error) {
		user, err := model.Query[models.User]().WhereEq("reusser_id", subject.Subject).First(ctx)
		if db.IsNotFound(err) && subject.EmailFallbackAllowed {
			user, err = model.Query[models.User]().WhereEq("email", subject.Email).First(ctx)
		}
		if db.IsNotFound(err) {
			return "", nil
		}

		return user.AuthIdentifier(), err
	}
})
```

Match on `Subject` first, the value of the issuer's subject claim, and on `Email` only when `EmailFallbackAllowed`: the issuer allows the fallback, and `email_verified` is JSON `true`, or the issuer is trusted not to need it. Return the user's `AuthIdentifier`, or `""` when there's no user. The resolver may create the user, but two requests replaying one ID-JAG can both reach it, so find before creating. A user who may not connect the client, by `passport.Connector`, is refused too.

| Variable | Default | |
| --- | --- | --- |
| `OIDC_JWT_BEARER_ID_JAG_AUDIENCE` | the issuer | What an ID-JAG's `aud` must equal |
| `OIDC_JWT_BEARER_ID_JAG_ALGORITHMS` | `RS256,ES256` | Also `RS384`, `RS512` or `ES384`. Never `none` or HMAC. |
| `OIDC_JWT_BEARER_ID_JAG_LEEWAY` | `60` | Seconds of clock drift allowed on `exp`, `iat` and `nbf` |
| `OIDC_JWT_BEARER_ID_JAG_MAX_LIFETIME` | `600` | The longest an ID-JAG may be valid for, in seconds |
| `OIDC_JWT_BEARER_ID_JAG_RESOURCES` | none | The resources tokens may be for. Required. |
| `OIDC_JWT_BEARER_ID_JAG_DEFAULT_RESOURCE` | none | The resource when neither the ID-JAG nor the request names one |
| `OIDC_JWT_BEARER_ID_JAG_ISSUE_REFRESH_TOKEN` | `false` | Also issue a refresh token, which stays bound to the resource |
| `OIDC_JWT_BEARER_ID_JAG_REQUIRE_CONFIDENTIAL_CLIENT` | `true` | Refuse clients without a secret |
| `OIDC_JWT_BEARER_ID_JAG_JWKS_CACHE_TTL` | `3600` | Seconds an issuer's keys are kept |
| `OIDC_JWT_BEARER_ID_JAG_ALLOW_PRIVATE_HOSTS` | `false` | Fetch issuers' metadata and keys from private addresses and over plain HTTP, in local development |
| `OIDC_JWT_BEARER_ID_JAG_TRUSTED_ISSUERS` | none | The issuers to trust, by name. Required. |

Each trusted issuer reads `OIDC_JWT_BEARER_ID_JAG_{NAME}_ISSUER` (required), `_JWKS_URI` (found from the issuer's RFC 8414 metadata, then its OpenID Connect discovery, unless set), `_ALLOWED_CLIENT_IDS` (any client unless set), `_SUBJECT_CLAIM` (`sub`), `_ALLOW_EMAIL_FALLBACK` and `_TRUST_UNVERIFIED_EMAIL`.

Add `urn:ietf:params:oauth:grant-type:jwt-bearer` to the grant types of each client that presents ID-JAGs. Its ID must be the `client_id` the IdP puts in them for this provider.

An ID-JAG is refused with `invalid_grant`, `The assertion is invalid.`, unless its header's `typ` is `oauth-id-jag+jwt` and its `alg` allowed; its `iss` is trusted; it has no `cnf`; a key the issuer publishes signed it; it has `iss`, `sub`, `aud`, `client_id`, `jti`, `exp` and `iat`; its `aud` names this server alone; it's current, and valid no longer than the maximum; and its `client_id` is the client that authenticated. The reason is logged, as one of `malformed`, `typ`, `alg`, `iss`, `cnf`, `kid`, `jwks`, `jwk`, `signature`, `claims`, `aud`, `exp`, `iat`, `nbf`, `lifetime`, `client_id`, `resource`, `scope` or `replay`, the same as [openid-connect](https://github.com/adrum/openid-connect)'s, with whose conformance cases the grant is tested. Then:

- **`access_denied`:** a client the issuer doesn't allow, or a user the resolver doesn't find.
- **`invalid_target`:** a resource that isn't one of the resources. It's the ID-JAG's, which the request may repeat but not change, or else the request's, or else the default.
- **`invalid_scope`:** a requested scope that isn't in the ID-JAG's, or isn't one Passport knows.
- **Replay:** the `jti` is spent last, in the cache, until the ID-JAG expires, so a request refused for its scope or resource can be corrected and sent again. Use a shared cache store when more than one server runs.

The token's `aud` is the resource, so Passport's guard accepts it only on that resource's routes. With `openid` in its scopes, an ID token comes with it. Issuers' metadata and keys are fetched over HTTPS from public addresses only, checked as each connection is made, without following redirects.

The authorization server metadata, at `/.well-known/oauth-authorization-server` and in discovery, then lists the grant type and `authorization_grant_profiles_supported`.

## Commands

| Command | |
| --- | --- |
| `oidc:client --client=ID [--post-logout-redirect-uri=...]... [--backchannel-logout-uri=...] [--backchannel-logout-session-required] [--clear-post-logout-redirect-uris] [--clear-backchannel-logout-uri]` | Set a client's logout registration. |
| `oidc:prune [--hours=N]` | Delete session records untouched for `N` hours (twice `SESSION_LIFETIME` unless set), details of codes never exchanged, the sign-ins of grants whose tokens Passport purged, and the settings of clients Passport deleted. Scheduled daily. |

## Testing an application

Package `passportoidctest` checks tokens as a relying party would, and makes ID tokens to send back:

```go
import "github.com/adrum/laravel-go-passport-oidc/passportoidctest"

claims := passportoidctest.VerifyIDToken(t, client, tokens["id_token"].(string), clientID)
hint := passportoidctest.IDToken(t, client, oauthClient, user, "openid")
logout := passportoidctest.VerifyLogoutToken(t, client, token, clientID)
```

`passportoidc.IssueIDToken` issues an ID token directly, skipping the grants' checks, for tests and other trusted code.

## Compared with ronvanderheijden/openid-connect

- The same features: ID tokens for the authorization code, refresh token and device code grants, the nonce, claim sets by scope with custom ones, discovery, JWKS with an RFC 7638 `kid`, RP-Initiated Logout with conditional confirmation, Back-Channel Logout with a session-to-client registry and pruning, and one issuer everywhere.
- A userinfo endpoint is included, rather than left to the application.
- ID tokens also carry `auth_time`, `amr`, `acr`, `azp` and `at_hash`, and authorization requests' `max_age` and `acr_values` are honored.
- RS256 only, with Passport's keys, where the PHP package's signer is configurable.
- The issuer is `OIDC_ISSUER`, `PASSPORT_ISSUER` or `APP_URL`, never the request's host.
- Logout settings live in an `oidc_clients` table rather than columns the application adds to Passport's clients.
- A logout token's address is checked as the provider connects, rather than by resolving its name first, which a name that resolves differently by then would get past.
- ID-JAGs both ways, as openid-connect's `next` branch does: the token exchange that issues them, and the JWT bearer grant that accepts them.
- Only the `code` response type, as Passport supports: no implicit or hybrid flows.
- Not supported yet: `prompt=login`, the `claims` request parameter, request objects, front-channel logout, and dynamic registration of logout URIs.

## Testing this package

```shell
go test ./...
```

The tests use SQLite in memory. To run them on PostgreSQL or MySQL, name a database in `PASSPORT_OIDC_TEST_DATABASE_URL`, and they run in copies beside it, which they create and wipe:

```shell
PASSPORT_OIDC_TEST_DATABASE_URL=postgres://postgres@127.0.0.1/passport_oidc go test ./...
```
