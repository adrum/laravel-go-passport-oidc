package passportoidc

import (
	"context"

	"go.laravel.com/date"
)

// GrantIDJAG runs the JWT bearer grant's decision for a client that has
// authenticated, without Passport's client or token, as the conformance
// vectors need: their client IDs aren't Passport's. It returns the user,
// resource and scopes of the token the grant would issue, or the OAuth
// error that refuses it.
func GrantIDJAG(ctx context.Context, assertion, scope, resource, clientID string, confidential bool) (userID string, tokenResource string, scopes []string, code string, err error) {
	decided, failure, err := From(ctx).idjag.grant(ctx, bearerRequest{
		assertion:    assertion,
		scope:        scope,
		resource:     resource,
		clientID:     clientID,
		confidential: confidential,
	}, date.Now(ctx))
	if failure != nil {
		return "", "", nil, failure.code, nil
	}
	if err != nil {
		return "", "", nil, "", err
	}

	return decided.userID, decided.resource, decided.scopes, "", nil
}
