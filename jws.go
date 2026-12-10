package passportoidc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"
)

// maxTokenSize bounds a compact JWS from another issuer that the provider
// decodes.
const maxTokenSize = 64 << 10

// minRSABits is the smallest RSA modulus another issuer's key may have.
const minRSABits = 2048

// algorithm is how one JWS alg signs.
type algorithm struct {
	kty   string
	hash  crypto.Hash
	curve elliptic.Curve
}

// algorithmsByName are the JWS algorithms another issuer's tokens may be
// signed with. none and the HMAC algorithms are never accepted: the first
// proves nothing, and the second would need a secret shared with the issuer.
var algorithmsByName = map[string]algorithm{
	"RS256": {kty: "RSA", hash: crypto.SHA256},
	"RS384": {kty: "RSA", hash: crypto.SHA384},
	"RS512": {kty: "RSA", hash: crypto.SHA512},
	"ES256": {kty: "EC", hash: crypto.SHA256, curve: elliptic.P256()},
	"ES384": {kty: "EC", hash: crypto.SHA384, curve: elliptic.P384()},
}

// jws is a signed JWT in compact serialization, decoded but not verified.
type jws struct {
	header       jwsHeader
	claims       map[string]any
	signingInput string
	signature    []byte
}

type jwsHeader struct {
	Alg  string   `json:"alg"`
	Kid  string   `json:"kid"`
	Typ  string   `json:"typ"`
	Crit []string `json:"crit"`
}

// decodeJWS splits and decodes token without checking its signature.
func decodeJWS(token string) (*jws, error) {
	if len(token) > maxTokenSize {
		return nil, errors.New("is too large")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("isn't a signed JWT")
	}
	var header jwsHeader
	if !decodeSegment(parts[0], &header) || header.Alg == "" {
		return nil, errors.New("has an unreadable header")
	}
	// RFC 7515 section 4.1.11: a token whose critical extensions aren't
	// understood must be refused, and the provider understands none.
	if len(header.Crit) > 0 {
		return nil, fmt.Errorf("needs the extensions %v, which aren't supported", header.Crit)
	}
	var claims map[string]any
	if !decodeSegment(parts[1], &claims) || claims == nil {
		return nil, errors.New("has unreadable claims")
	}
	signature, err := b64.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("has an unreadable signature")
	}

	return &jws{header: header, claims: claims, signingInput: parts[0] + "." + parts[1], signature: signature}, nil
}

// verify checks the token's signature with key.
func (t *jws) verify(key *signingKey) error {
	alg, ok := algorithmsByName[t.header.Alg]
	if !ok {
		return fmt.Errorf("is signed with %q, which isn't accepted", t.header.Alg)
	}
	if !key.fits(t.header.Alg) {
		return fmt.Errorf("is signed with %q, which its key can't verify", t.header.Alg)
	}
	h := alg.hash.New()
	h.Write([]byte(t.signingInput))
	digest := h.Sum(nil)

	switch public := key.public.(type) {
	case *rsa.PublicKey:
		if rsa.VerifyPKCS1v15(public, alg.hash, digest, t.signature) == nil {
			return nil
		}
	case *ecdsa.PublicKey:
		// JWS ECDSA signatures are R and S, each padded to the curve's size
		// (RFC 7518 section 3.4), not ASN.1.
		size := (public.Curve.Params().BitSize + 7) / 8
		if len(t.signature) == 2*size {
			r := new(big.Int).SetBytes(t.signature[:size])
			s := new(big.Int).SetBytes(t.signature[size:])
			if ecdsa.Verify(public, digest, r, s) {
				return nil
			}
		}
	}

	return errors.New("has an invalid signature")
}

// signingKey is another issuer's public key, from its JWKS.
type signingKey struct {
	alg    string
	use    string
	ops    []string
	public crypto.PublicKey
}

// fits reports whether the key may verify a signature made with alg.
func (k *signingKey) fits(alg string) bool {
	spec, ok := algorithmsByName[alg]
	if !ok || k.alg != "" && k.alg != alg || k.use != "" && k.use != "sig" {
		return false
	}
	if len(k.ops) > 0 && !slices.Contains(k.ops, "verify") {
		return false
	}

	switch key := k.public.(type) {
	case *rsa.PublicKey:
		return spec.kty == "RSA"
	case *ecdsa.PublicKey:
		return spec.kty == "EC" && key.Curve == spec.curve
	}

	return false
}

// jwk is one JSON Web Key as a JWKS lists it.
type jwk struct {
	Kty    string   `json:"kty"`
	Kid    string   `json:"kid"`
	Alg    string   `json:"alg"`
	Use    string   `json:"use"`
	KeyOps []string `json:"key_ops"`
	N      string   `json:"n"`
	E      string   `json:"e"`
	Crv    string   `json:"crv"`
	X      string   `json:"x"`
	Y      string   `json:"y"`
}

func (k jwk) parse() (*signingKey, error) {
	key := &signingKey{alg: k.Alg, use: k.Use, ops: k.KeyOps}

	switch k.Kty {
	case "RSA":
		n, err1 := b64.DecodeString(k.N)
		e, err2 := b64.DecodeString(k.E)
		if err1 != nil || err2 != nil || len(n) == 0 || len(e) == 0 || len(e) > 4 {
			return nil, errors.New("invalid RSA key")
		}
		exponent := int(new(big.Int).SetBytes(e).Int64())
		public := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: exponent}
		if public.N.BitLen() < minRSABits || exponent < 3 || exponent%2 == 0 {
			return nil, errors.New("weak RSA key")
		}
		key.public = public
	case "EC":
		curve := map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384()}[k.Crv]
		if curve == nil {
			return nil, fmt.Errorf("unsupported curve %q", k.Crv)
		}
		size := (curve.Params().BitSize + 7) / 8
		x, err1 := b64.DecodeString(k.X)
		y, err2 := b64.DecodeString(k.Y)
		if err1 != nil || err2 != nil || len(x) != size || len(y) != size {
			return nil, errors.New("invalid EC key")
		}
		public, err := ecdsa.ParseUncompressedPublicKey(curve, slices.Concat([]byte{4}, x, y))
		if err != nil {
			return nil, err
		}
		key.public = public
	default:
		return nil, fmt.Errorf("unsupported key type %q", k.Kty)
	}

	return key, nil
}

// parseJWK reads one key of a JWKS.
func parseJWK(raw json.RawMessage) (string, *signingKey, error) {
	var key jwk
	if err := json.Unmarshal(raw, &key); err != nil {
		return "", nil, err
	}
	parsed, err := key.parse()

	return key.Kid, parsed, err
}

// numericDate reads a NumericDate claim, seconds since the epoch.
func numericDate(claims map[string]any, name string) (time.Time, bool) {
	seconds, ok := claims[name].(float64)
	if !ok {
		return time.Time{}, false
	}

	return time.Unix(int64(seconds), 0), true
}

// text returns the string claim name, or "".
func text(claims map[string]any, name string) string {
	value, _ := claims[name].(string)

	return value
}
