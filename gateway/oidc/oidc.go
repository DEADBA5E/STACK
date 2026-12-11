package oidc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"slices"
	"strings"
	"time"

	"github.com/DEADBA5E/stack/gateway/db"
	"github.com/DEADBA5E/stack/gateway/kms"
	"github.com/cockroachdb/errors"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const TokenTTL = 15 * time.Minute

var ErrInvalidToken = errors.New("oidc: invalid token")

type Claims struct {
	jwt.Claims
	ClientID string `json:"client_id"`
	Scope    string `json:"scope"`
}

func (c Claims) HasScope(scope string) bool {
	return slices.Contains(strings.Fields(c.Scope), scope)
}

type Issuer struct {
	URL    string
	key    *ecdsa.PrivateKey
	keyID  string
	signer jose.Signer
}

func Open(ctx context.Context, url string, q *db.Queries, keys *kms.Keyring) (*Issuer, error) {
	row, err := q.LatestSigningKey(ctx)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return create(ctx, url, q, keys)
	case err != nil:
		return nil, errors.Wrap(err, "oidc: load signing key")
	}
	der, err := keys.Decrypt(row.KeyVersion, row.Ciphertext, kms.SigningKeyAAD(row.ID))
	if err != nil {
		return nil, err
	}
	key, err := x509.ParseECPrivateKey(der)
	if err != nil {
		return nil, errors.Wrap(err, "oidc: parse signing key")
	}
	return newIssuer(url, row.ID, key)
}

func create(ctx context.Context, url string, q *db.Queries, keys *kms.Keyring) (*Issuer, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, errors.Wrap(err, "oidc: generate signing key")
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, errors.Wrap(err, "oidc: encode signing key")
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, errors.Wrap(err, "oidc: encode public key")
	}
	sum := sha256.Sum256(pub)
	id := base64.RawURLEncoding.EncodeToString(sum[:12])
	version, ciphertext, err := keys.Encrypt(der, kms.SigningKeyAAD(id))
	if err != nil {
		return nil, err
	}
	if err := q.CreateSigningKey(ctx, db.CreateSigningKeyParams{Ciphertext: ciphertext, CreatedAt: db.Now(), ID: id, KeyVersion: version}); err != nil {
		return nil, errors.Wrap(err, "oidc: store signing key")
	}
	return newIssuer(url, id, key)
}

func newIssuer(url, keyID string, key *ecdsa.PrivateKey) (*Issuer, error) {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", keyID))
	if err != nil {
		return nil, errors.Wrap(err, "oidc: signer")
	}
	return &Issuer{URL: url, key: key, keyID: keyID, signer: signer}, nil
}

func (i *Issuer) Issue(clientID string, scopes []string) (string, error) {
	now := time.Now()
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return "", errors.Wrap(err, "oidc: token id")
	}
	claims := Claims{
		Claims: jwt.Claims{
			Expiry:   jwt.NewNumericDate(now.Add(TokenTTL)),
			ID:       base64.RawURLEncoding.EncodeToString(id),
			IssuedAt: jwt.NewNumericDate(now),
			Issuer:   i.URL,
			Subject:  clientID,
		},
		ClientID: clientID,
		Scope:    strings.Join(scopes, " "),
	}
	token, err := jwt.Signed(i.signer).Claims(claims).Serialize()
	return token, errors.Wrap(err, "oidc: sign token")
}

func (i *Issuer) Verify(token string) (Claims, error) {
	parsed, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return Claims{}, errors.Mark(errors.Wrap(err, "oidc: parse token"), ErrInvalidToken)
	}
	if len(parsed.Headers) != 1 || parsed.Headers[0].KeyID != i.keyID {
		return Claims{}, errors.Wrap(ErrInvalidToken, "oidc: unknown key")
	}
	var claims Claims
	if err := parsed.Claims(&i.key.PublicKey, &claims); err != nil {
		return Claims{}, errors.Mark(errors.Wrap(err, "oidc: verify token"), ErrInvalidToken)
	}
	if err := claims.ValidateWithLeeway(jwt.Expected{Issuer: i.URL, Time: time.Now()}, 0); err != nil {
		return Claims{}, errors.Mark(errors.Wrap(err, "oidc: validate token"), ErrInvalidToken)
	}
	return claims, nil
}

type JWK struct {
	Alg string `json:"alg"`
	Crv string `json:"crv"`
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Use string `json:"use"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type JWKS struct {
	Keys []JWK `json:"keys"`
}

func (i *Issuer) JWKS() (JWKS, error) {
	if i.key == nil {
		return JWKS{Keys: []JWK{}}, nil
	}
	point, err := i.key.PublicKey.Bytes()
	if err != nil {
		return JWKS{}, errors.Wrap(err, "oidc: public key")
	}
	encode := base64.RawURLEncoding.EncodeToString
	return JWKS{Keys: []JWK{{Alg: "ES256", Crv: "P-256", Kid: i.keyID, Kty: "EC", Use: "sig", X: encode(point[1:33]), Y: encode(point[33:])}}}, nil
}
