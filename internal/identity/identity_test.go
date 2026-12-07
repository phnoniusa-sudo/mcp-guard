package identity

import (
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIssueVerify(t *testing.T) {
	pub, priv, _ := GenerateKey()
	now := time.Unix(1_700_000_000, 0)
	tok, err := Issue(priv, "docs-agent", 5*time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Verify(pub, tok, now.Add(time.Minute))
	if err != nil || c.Sub != "docs-agent" {
		t.Fatalf("%+v %v", c, err)
	}
	if _, err := Verify(pub, tok, now.Add(5*time.Minute)); !errors.Is(err, ErrExpired) {
		t.Fatalf("want expired, got %v", err)
	}
	otherPub, _, _ := GenerateKey()
	if _, err := Verify(otherPub, tok, now); !errors.Is(err, ErrSignature) {
		t.Fatalf("want signature error, got %v", err)
	}
	// changing the subject invalidates the signature
	parts := strings.Split(tok, ".")
	parts[1] = base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"ops-agent","aud":"mcp-guard","iat":1,"exp":9999999999}`))
	if _, err := Verify(pub, strings.Join(parts, "."), now); !errors.Is(err, ErrSignature) {
		t.Fatalf("want signature error, got %v", err)
	}
	for _, bad := range []string{"", "a.b", "jwt.x.y", "mgt1.x.!!"} {
		if _, err := Verify(pub, bad, now); !errors.Is(err, ErrMalformed) {
			t.Errorf("%q: want malformed, got %v", bad, err)
		}
	}
}

func TestIssueLimits(t *testing.T) {
	_, priv, _ := GenerateKey()
	if _, err := Issue(priv, "a", 2*time.Hour, time.Now()); err == nil {
		t.Fatal("ttl over max must fail")
	}
	if _, err := Issue(priv, "", time.Minute, time.Now()); err == nil {
		t.Fatal("empty subject must fail")
	}
}

func TestKeyFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	pub, priv, _ := GenerateKey()
	if err := SaveKey(dir, pub, priv); err != nil {
		t.Fatal(err)
	}
	p2, err := LoadPrivate(dir + "/signing.key")
	if err != nil || !p2.Equal(priv) {
		t.Fatal("private key round trip failed")
	}
	u2, err := LoadPublic(dir + "/signing.pub")
	if err != nil || !u2.Equal(pub) {
		t.Fatal("public key round trip failed")
	}
	_ = os.WriteFile(dir+"/bad", []byte("zz\n"), 0o600)
	if _, err := LoadPublic(dir + "/bad"); err == nil {
		t.Fatal("invalid public key must fail")
	}
	if _, err := LoadPrivate(dir + "/bad"); err == nil {
		t.Fatal("invalid private key must fail")
	}
}
