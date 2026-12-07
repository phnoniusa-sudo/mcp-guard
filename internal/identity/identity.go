// Package identity issues and verifies short-lived signed tokens for
// non-human (agent) identities.
//
// Tokens are "mgt1.<base64url(claims)>.<base64url(ed25519 signature)>".
// Keys are generated at runtime; nothing secret is shipped in the repo.
package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

const prefix = "mgt1"

// Audience is the only accepted aud claim.
const Audience = "mcp-guard"

// MaxTTL caps token lifetime so a leaked token is only briefly useful.
const MaxTTL = time.Hour

// Claims are the signed token contents.
type Claims struct {
	Sub string `json:"sub"`
	Aud string `json:"aud"`
	Iat int64  `json:"iat"`
	Exp int64  `json:"exp"`
	Jti string `json:"jti"`
}

// Errors returned by Verify.
var (
	ErrMalformed = errors.New("token malformed")
	ErrSignature = errors.New("token signature invalid")
	ErrExpired   = errors.New("token expired")
	ErrAudience  = errors.New("token audience invalid")
	ErrLifetime  = errors.New("token lifetime exceeds maximum")
)

// GenerateKey creates a fresh Ed25519 key pair.
func GenerateKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// Issue signs a token for subject valid for ttl.
func Issue(priv ed25519.PrivateKey, subject string, ttl time.Duration, now time.Time) (string, error) {
	if subject == "" {
		return "", errors.New("subject required")
	}
	if ttl <= 0 || ttl > MaxTTL {
		return "", fmt.Errorf("ttl must be in (0, %s]", MaxTTL)
	}
	jti := make([]byte, 8)
	if _, err := rand.Read(jti); err != nil {
		return "", err
	}
	c := Claims{Sub: subject, Aud: Audience, Iat: now.Unix(), Exp: now.Add(ttl).Unix(), Jti: hex.EncodeToString(jti)}
	payload, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	p := base64.RawURLEncoding.EncodeToString(payload)
	sig := ed25519.Sign(priv, []byte(prefix+"."+p))
	return prefix + "." + p + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// Verify checks signature, audience, lifetime and expiry.
func Verify(pub ed25519.PublicKey, token string, now time.Time) (Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != prefix {
		return Claims{}, ErrMalformed
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Claims{}, ErrMalformed
	}
	if !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig) {
		return Claims{}, ErrSignature
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Claims{}, ErrMalformed
	}
	var c Claims
	if err := json.Unmarshal(payload, &c); err != nil || c.Sub == "" {
		return Claims{}, ErrMalformed
	}
	if c.Aud != Audience {
		return Claims{}, ErrAudience
	}
	if time.Duration(c.Exp-c.Iat)*time.Second > MaxTTL {
		return Claims{}, ErrLifetime
	}
	if now.Unix() >= c.Exp {
		return Claims{}, ErrExpired
	}
	return c, nil
}

// SaveKey writes the private key seed (hex, mode 0600) and public key
// (hex, mode 0644). Use a temp or secrets directory; never commit keys.
func SaveKey(dir string, pub ed25519.PublicKey, priv ed25519.PrivateKey) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(dir+"/signing.key", []byte(hex.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
		return err
	}
	return os.WriteFile(dir+"/signing.pub", []byte(hex.EncodeToString(pub)+"\n"), 0o644)
}

// LoadPrivate reads a key written by SaveKey.
func LoadPrivate(file string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("invalid private key file")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// LoadPublic reads a public key written by SaveKey.
func LoadPublic(file string) (ed25519.PublicKey, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	k, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(k) != ed25519.PublicKeySize {
		return nil, errors.New("invalid public key file")
	}
	return ed25519.PublicKey(k), nil
}
