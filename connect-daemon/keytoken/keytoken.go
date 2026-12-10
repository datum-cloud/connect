// Package keytoken signs Connector device-key tokens for managed gateways.
//
// A managed gateway authenticates a device by the Connector key it already
// publishes as spec.publicKey. The daemon signs one short-lived token per
// CONNECT-IP request, and the gateway checks the signature against the key
// in its authorization record. The token only opens the session and is never
// renewed.
//
// Wire form, shared with the Galactic gateway:
//
//	dck1.<P>.<S>
//
// P is base64url without padding of a UTF-8 JSON object, and S is the same
// encoding of the Ed25519 signature over the ASCII bytes of "dck1.<P>". The
// object has exactly the members key, vpc, aud, iat, exp and nonce.
package keytoken

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	// Prefix starts every key token.
	Prefix = "dck1."
	// Lifetime is how long a token the daemon signs stays valid. The gateway
	// accepts at most MaxLifetime and allows 60 seconds of clock error on
	// either side.
	Lifetime = 120 * time.Second
	// MaxLifetime is the longest lifetime the gateway accepts.
	MaxLifetime = 300 * time.Second

	nonceBytes    = 16
	maxNonceBytes = 64
	maxFieldBytes = 512
	maxTokenBytes = 2048
)

// Errors Sign and SignAt return.
var (
	ErrInvalidKey      = errors.New("keytoken: the Connector key is not an Ed25519 private key")
	ErrInvalidAudience = errors.New("keytoken: gateway authority has no hostname a key token can name")
	ErrInvalidVPC      = errors.New("keytoken: VPC selector is empty or too long for a key token")
	ErrInvalidLifetime = errors.New("keytoken: issue time or lifetime is out of range")
	ErrInvalidNonce    = errors.New("keytoken: nonce must be 16 to 64 bytes")
	ErrTooLong         = errors.New("keytoken: token is too long")
)

// claims is the token payload. The member order is the order the gateway's
// test vector uses; the signature covers the encoded payload exactly as sent.
type claims struct {
	Key   string `json:"key"`
	VPC   string `json:"vpc"`
	Aud   string `json:"aud"`
	Iat   int64  `json:"iat"`
	Exp   int64  `json:"exp"`
	Nonce string `json:"nonce"`
}

// Audience returns the aud claim for a gateway authority: its hostname,
// lowercase, without a port. IPv6 literals are refused because the gateway
// refuses them.
func Audience(authority string) (string, error) {
	u, err := url.Parse("https://" + authority)
	if err != nil {
		return "", ErrInvalidAudience
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || len(host) > maxFieldBytes ||
		strings.ContainsAny(host, ":/[]") || strings.ContainsAny(u.Host, "[]") ||
		u.User != nil || (u.Path != "" && u.Path != "/") ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", ErrInvalidAudience
	}
	return host, nil
}

// Sign returns a fresh token for one CONNECT-IP request to authority that
// carries vpc as its Galactic-VPC header. Call it once per connection
// attempt.
func Sign(key ed25519.PrivateKey, vpc, authority string) (string, error) {
	nonce := make([]byte, nonceBytes)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("keytoken: read nonce: %w", err)
	}
	return SignAt(key, vpc, authority, time.Now(), Lifetime, nonce)
}

// SignAt signs a token with an explicit issue time, lifetime and nonce.
func SignAt(key ed25519.PrivateKey, vpc, authority string, issued time.Time, lifetime time.Duration, nonce []byte) (string, error) {
	if len(key) != ed25519.PrivateKeySize {
		return "", ErrInvalidKey
	}
	audience, err := Audience(authority)
	if err != nil {
		return "", err
	}
	if vpc == "" || len(vpc) > maxFieldBytes {
		return "", ErrInvalidVPC
	}
	if len(nonce) < nonceBytes || len(nonce) > maxNonceBytes {
		return "", ErrInvalidNonce
	}
	iat := issued.Unix()
	seconds := int64(lifetime / time.Second)
	if iat <= 0 || seconds <= 0 || lifetime > MaxLifetime {
		return "", ErrInvalidLifetime
	}

	var payload bytes.Buffer
	enc := json.NewEncoder(&payload)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(claims{
		Key:   hex.EncodeToString(key.Public().(ed25519.PublicKey)),
		VPC:   vpc,
		Aud:   audience,
		Iat:   iat,
		Exp:   iat + seconds,
		Nonce: base64.RawURLEncoding.EncodeToString(nonce),
	}); err != nil {
		return "", fmt.Errorf("keytoken: encode claims: %w", err)
	}
	// Encode appends a newline the wire form does not have.
	body := bytes.TrimSuffix(payload.Bytes(), []byte("\n"))

	signed := Prefix + base64.RawURLEncoding.EncodeToString(body)
	token := signed + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(signed)))
	if len(token) > maxTokenBytes {
		return "", ErrTooLong
	}
	return token, nil
}
