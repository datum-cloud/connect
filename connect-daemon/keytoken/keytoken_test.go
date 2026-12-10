package keytoken

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// Galactic's interoperability vector
// (internal/edge/masque/authority/keytoken_test.go): the key of seed
// 0x00..0x1f signing these claims must produce vectorToken byte for byte.
const (
	vectorPublicKey = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"
	vectorPayload   = `{"key":"03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8",` +
		`"vpc":"tenant/vpc","aud":"gateway.example.com","iat":1798761600,` +
		`"exp":1798761900,"nonce":"AAECAwQFBgcICQoLDA0ODw"}`
	vectorToken = "dck1.eyJrZXkiOiIwM2ExMDdiZmYzY2UxMGJlMWQ3MGRkMThlNzRiYzA5OTY3ZTRkNjMwOWJhNTBkNWYxZGRjODY2NDEy" +
		"NTUzMWI4IiwidnBjIjoidGVuYW50L3ZwYyIsImF1ZCI6ImdhdGV3YXkuZXhhbXBsZS5jb20iLCJpYXQiOjE3OTg3NjE2MDAsImV4cCI6MTc5" +
		"ODc2MTkwMCwibm9uY2UiOiJBQUVDQXdRRkJnY0lDUW9MREEwT0R3In0.1TBwQ76HHWymcrDmHg3FeDXkHe369HGsFjrs4gC01zcuyOn4T2tz" +
		"b_ji6-fZ6NO-It4xHjVawODt9E8pk8L3DQ"
	vectorIssued = 1_798_761_600
)

func sequence(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}

func vectorKey() ed25519.PrivateKey { return ed25519.NewKeyFromSeed(sequence(32)) }

func parts(t *testing.T, token string) (payload, signature []byte) {
	t.Helper()
	rest, ok := strings.CutPrefix(token, Prefix)
	if !ok {
		t.Fatalf("token %q has no %q prefix", token, Prefix)
	}
	p, s, ok := strings.Cut(rest, ".")
	if !ok {
		t.Fatalf("token %q has no signature part", token)
	}
	payload, err := base64.RawURLEncoding.DecodeString(p)
	if err != nil {
		t.Fatal(err)
	}
	signature, err = base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return payload, signature
}

func TestMatchesTheGatewayVectorByteForByte(t *testing.T) {
	key := vectorKey()
	if got := hex.EncodeToString(key.Public().(ed25519.PublicKey)); got != vectorPublicKey {
		t.Fatalf("public key = %s, want %s", got, vectorPublicKey)
	}
	token, err := SignAt(key, "tenant/vpc", "gateway.example.com", time.Unix(vectorIssued, 0), MaxLifetime, sequence(16))
	if err != nil {
		t.Fatal(err)
	}
	if token != vectorToken {
		t.Errorf("token = %s\nwant    %s", token, vectorToken)
	}
	if payload, _ := parts(t, token); string(payload) != vectorPayload {
		t.Errorf("payload = %s\nwant      %s", payload, vectorPayload)
	}
}

func TestSignVerifiesAndCarriesTheContractMembers(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	before := time.Now().Unix()
	token, err := Sign(key, "ns/vpc", "Gateway.Example.com:8443")
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(token, "=+/") {
		t.Errorf("token %q is not unpadded base64url", token)
	}
	payload, signature := parts(t, token)
	if !ed25519.Verify(pub, []byte(token[:strings.LastIndex(token, ".")]), signature) {
		t.Error("signature does not cover the prefixed payload")
	}

	var got map[string]any
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 6 {
		t.Errorf("payload has %d members, want 6: %s", len(got), payload)
	}
	if got["key"] != hex.EncodeToString(pub) || got["vpc"] != "ns/vpc" || got["aud"] != "gateway.example.com" {
		t.Errorf("unexpected claims: %s", payload)
	}
	iat, exp := int64(got["iat"].(float64)), int64(got["exp"].(float64))
	if iat < before || iat > before+5 {
		t.Errorf("iat = %d, want about %d", iat, before)
	}
	if exp-iat != int64(Lifetime/time.Second) {
		t.Errorf("lifetime = %d s, want %d", exp-iat, int64(Lifetime/time.Second))
	}
	nonce, err := base64.RawURLEncoding.DecodeString(got["nonce"].(string))
	if err != nil || len(nonce) != 16 {
		t.Errorf("nonce = %q (%v), want 16 bytes", got["nonce"], err)
	}

	again, err := Sign(key, "ns/vpc", "Gateway.Example.com:8443")
	if err != nil {
		t.Fatal(err)
	}
	if again == token {
		t.Error("two tokens are identical; each needs a fresh nonce")
	}
}

func TestPayloadIsNotHTMLEscaped(t *testing.T) {
	token, err := SignAt(vectorKey(), `a"b\c/<&>é`, "gateway.example.com", time.Unix(vectorIssued, 0), Lifetime, sequence(16))
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := parts(t, token)
	if want := `"vpc":"a\"b\\c/<&>é"`; !strings.Contains(string(payload), want) {
		t.Errorf("payload %s does not contain %s", payload, want)
	}
}

func TestAudience(t *testing.T) {
	for authority, want := range map[string]string{
		"gateway.example.com":      "gateway.example.com",
		"Gateway.Example.COM:8443": "gateway.example.com",
		"192.0.2.10:443":           "192.0.2.10",
	} {
		if got, err := Audience(authority); err != nil || got != want {
			t.Errorf("Audience(%q) = %q, %v; want %q", authority, got, err, want)
		}
	}
	for _, authority := range []string{
		"", ":443", "[2001:db8::1]", "[2001:db8::1]:443", "user@gateway.example.com",
		"gateway.example.com/path", "gateway.example.com?q=1", "gateway.example.com#f",
		strings.Repeat("a", 513),
	} {
		if got, err := Audience(authority); !errors.Is(err, ErrInvalidAudience) {
			t.Errorf("Audience(%q) = %q, %v; want ErrInvalidAudience", authority, got, err)
		}
	}
}

func TestSignAtRefusesBadInput(t *testing.T) {
	key, issued, nonce := vectorKey(), time.Unix(vectorIssued, 0), sequence(16)
	for name, test := range map[string]struct {
		key      ed25519.PrivateKey
		vpc      string
		issued   time.Time
		lifetime time.Duration
		nonce    []byte
		want     error
	}{
		"short key":         {key[:31], "ns/vpc", issued, Lifetime, nonce, ErrInvalidKey},
		"empty vpc":         {key, "", issued, Lifetime, nonce, ErrInvalidVPC},
		"long vpc":          {key, strings.Repeat("v", 513), issued, Lifetime, nonce, ErrInvalidVPC},
		"short nonce":       {key, "ns/vpc", issued, Lifetime, sequence(15), ErrInvalidNonce},
		"long nonce":        {key, "ns/vpc", issued, Lifetime, sequence(65), ErrInvalidNonce},
		"zero lifetime":     {key, "ns/vpc", issued, 0, nonce, ErrInvalidLifetime},
		"sub-second":        {key, "ns/vpc", issued, 500 * time.Millisecond, nonce, ErrInvalidLifetime},
		"too long lifetime": {key, "ns/vpc", issued, MaxLifetime + time.Second, nonce, ErrInvalidLifetime},
		"epoch":             {key, "ns/vpc", time.Unix(0, 0), Lifetime, nonce, ErrInvalidLifetime},
	} {
		if _, err := SignAt(test.key, test.vpc, "gateway.example.com", test.issued, test.lifetime, test.nonce); !errors.Is(err, test.want) {
			t.Errorf("%s: err = %v, want %v", name, err, test.want)
		}
	}
}
