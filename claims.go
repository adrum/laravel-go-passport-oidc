package passportoidc

import (
	"context"
	"encoding/json"
	"slices"
	"time"
)

// ScopeOpenID is the scope that makes a request an OpenID Connect one: a
// token holding it comes with an ID token, and may call the userinfo
// endpoint.
const ScopeOpenID = "openid"

// Claims are claims about a user, by name, such as "email".
type Claims map[string]any

// Claimer is implemented by a user type that gives the claims about its
// users, as Laravel's openid-connect package's IdentityEntity does. Return
// every claim the user has: the scopes a token holds choose which of them
// it gets, through the claim sets.
//
//	func (u User) OpenIDClaims(ctx context.Context) (passportoidc.Claims, error) {
//		return passportoidc.Claims{
//			"name":           u.Name,
//			"email":          u.Email,
//			"email_verified": u.EmailVerifiedAt != nil,
//			"updated_at":     u.UpdatedAt.Unix(),
//		}, nil
//	}
//
// A user type that doesn't implement it gives the standard claims its JSON
// has, such as name and email, with email_verified read from
// email_verified_at and updated_at as seconds since the epoch.
type Claimer interface {
	OpenIDClaims(ctx context.Context) (Claims, error)
}

// Address is the address claim's value (OpenID Connect Core section 5.1.1).
type Address struct {
	Formatted     string `json:"formatted,omitempty"`
	StreetAddress string `json:"street_address,omitempty"`
	Locality      string `json:"locality,omitempty"`
	Region        string `json:"region,omitempty"`
	PostalCode    string `json:"postal_code,omitempty"`
	Country       string `json:"country,omitempty"`
}

// ClaimSet is a scope and the claims it releases.
type ClaimSet struct {
	Scope  string
	Claims []string
}

// StandardClaimSets are the scopes OpenID Connect Core section 5.4 defines,
// and their claims.
func StandardClaimSets() []ClaimSet {
	return []ClaimSet{
		{Scope: "profile", Claims: []string{
			"name", "family_name", "given_name", "middle_name", "nickname", "preferred_username",
			"profile", "picture", "website", "gender", "birthdate", "zoneinfo", "locale", "updated_at",
		}},
		{Scope: "email", Claims: []string{"email", "email_verified"}},
		{Scope: "address", Claims: []string{"address"}},
		{Scope: "phone", Claims: []string{"phone_number", "phone_number_verified"}},
	}
}

// reservedClaims are the claims the provider sets on ID tokens itself, which
// a user's claims can't replace.
var reservedClaims = []string{"iss", "sub", "aud", "exp", "iat", "nbf", "jti", "auth_time", "nonce", "acr", "amr", "azp", "at_hash", "c_hash", "sid", "events"}

// release returns the claims that scopes release, from those the user has.
func release(sets []ClaimSet, scopes []string, claims Claims) Claims {
	released := Claims{}
	for _, set := range sets {
		if !slices.Contains(scopes, set.Scope) {
			continue
		}
		for _, name := range set.Claims {
			if value, ok := claims[name]; ok && !slices.Contains(reservedClaims, name) {
				released[name] = value
			}
		}
	}

	return released
}

// supportedClaims names every claim the provider may give, for discovery.
func supportedClaims(sets []ClaimSet) []string {
	names := []string{"sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "azp", "at_hash", "amr", "acr"}
	for _, set := range sets {
		for _, name := range set.Claims {
			if !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}

	return names
}

// claimsOf returns a user's claims: from OpenIDClaims, or else from the
// user's JSON.
func claimsOf(ctx context.Context, user any) (Claims, error) {
	if claimer, ok := user.(Claimer); ok {
		return claimer.OpenIDClaims(ctx)
	}
	data, err := json.Marshal(user)
	if err != nil {
		return nil, err
	}
	var fields map[string]any
	if err := json.Unmarshal(data, &fields); err != nil {
		// Not an object, so there's nothing to read claims from.
		return Claims{}, nil
	}

	claims := Claims{}
	for _, set := range StandardClaimSets() {
		for _, name := range set.Claims {
			if value, ok := fields[name]; ok && value != nil {
				claims[name] = value
			}
		}
	}
	for claim, column := range map[string]string{"email_verified": "email_verified_at", "phone_number_verified": "phone_number_verified_at"} {
		if _, given := claims[claim]; given {
			continue
		}
		if at, ok := fields[column]; ok {
			claims[claim] = at != nil
		}
	}
	// updated_at is a number of seconds (section 5.1), where JSON has text.
	if text, ok := claims["updated_at"].(string); ok {
		if at, err := time.Parse(time.RFC3339Nano, text); err == nil {
			claims["updated_at"] = at.Unix()
		} else {
			delete(claims, "updated_at")
		}
	}

	return claims, nil
}
