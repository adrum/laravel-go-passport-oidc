package passportoidc

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"strings"
)

// verifySignature returns the claims of a JWT that key signed with RS256,
// without checking when it expires, which the caller decides.
func verifySignature(key *rsa.PublicKey, token string) (map[string]any, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || key == nil {
		return nil, false
	}
	var header struct {
		Alg string `json:"alg"`
	}
	if !decodeSegment(parts[0], &header) || header.Alg != "RS256" {
		return nil, false
	}
	signature, err := b64.DecodeString(parts[2])
	if err != nil {
		return nil, false
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature) != nil {
		return nil, false
	}
	var claims map[string]any
	if !decodeSegment(parts[1], &claims) || claims == nil {
		return nil, false
	}

	return claims, true
}

func decodeSegment(segment string, into any) bool {
	data, err := b64.DecodeString(segment)

	return err == nil && json.Unmarshal(data, into) == nil
}

// audienceOf returns a token's single audience, or "" when it has none or
// several, which leave the client it was issued to ambiguous.
func audienceOf(claims map[string]any) string {
	switch aud := claims["aud"].(type) {
	case string:
		return aud
	case []any:
		if len(aud) == 1 {
			only, _ := aud[0].(string)

			return only
		}
	}

	return ""
}
