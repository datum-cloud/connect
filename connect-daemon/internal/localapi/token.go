package localapi

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// SetupTokenPath is where the plugin looks for the setup token under the
// daemon's state directory.
func SetupTokenPath(stateDir string) string {
	return filepath.Join(stateDir, "daemon_auth", "setup.token")
}

// LoadOrCreateSetupToken returns the setup token kept under stateDir, minting
// one on first use. The token file has mode 0600 and its directory 0700, as
// the Rust daemon keeps them. An existing token is kept, so a plugin that
// already read it keeps working across restarts.
func LoadOrCreateSetupToken(stateDir string) (string, error) {
	path := SetupTokenPath(stateDir)
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return "", fmt.Errorf("localapi: create the token directory: %w", err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		return "", fmt.Errorf("localapi: protect the token directory: %w", err)
	}
	info, err := os.Lstat(path)
	switch {
	case err == nil:
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("localapi: setup token %s is not a regular file", path)
		}
		if err := os.Chmod(path, 0o600); err != nil {
			return "", fmt.Errorf("localapi: protect the setup token: %w", err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("localapi: read the setup token: %w", err)
		}
		token := strings.TrimSpace(string(raw))
		if _, err := parseToken(token); err == nil {
			return token, nil
		}
		// An unreadable token is replaced, as the Rust daemon replaces one
		// that no longer matches its state.
	case !errors.Is(err, fs.ErrNotExist):
		return "", fmt.Errorf("localapi: inspect the setup token: %w", err)
	}

	token := randomString(9) + "." + randomString(32)
	temporary, err := os.CreateTemp(directory, ".setup.token.*.tmp")
	if err != nil {
		return "", fmt.Errorf("localapi: create the setup token: %w", err)
	}
	defer os.Remove(temporary.Name())
	// CreateTemp makes the file 0600 before anything is written to it.
	if _, err := temporary.WriteString(token + "\n"); err != nil {
		temporary.Close()
		return "", fmt.Errorf("localapi: write the setup token: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return "", fmt.Errorf("localapi: write the setup token: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return "", fmt.Errorf("localapi: write the setup token: %w", err)
	}
	if err := os.Rename(temporary.Name(), path); err != nil {
		return "", fmt.Errorf("localapi: install the setup token: %w", err)
	}
	return token, nil
}

func randomString(bytes int) string {
	raw := make([]byte, bytes)
	_, _ = rand.Read(raw)
	return base64.RawURLEncoding.EncodeToString(raw)
}

// setupToken is a token of the Rust daemon's form, ID.SECRET.
type setupToken struct {
	id     [sha256.Size]byte
	secret [sha256.Size]byte
}

func parseToken(token string) (setupToken, error) {
	id, secret, ok := strings.Cut(token, ".")
	if !ok || id == "" || secret == "" || strings.ContainsAny(token, " \t\r\n") {
		return setupToken{}, errors.New("localapi: the setup token must have the form ID.SECRET")
	}
	return setupToken{id: sha256.Sum256([]byte(id)), secret: sha256.Sum256([]byte(secret))}, nil
}

// authenticate checks the request's bearer token. The messages are those
// the Rust daemon gave. Both halves are compared in constant time.
func (t setupToken) authenticate(r *http.Request) error {
	raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return NewError(http.StatusUnauthorized, "", "bearer token required")
	}
	id, secret, ok := strings.Cut(raw, ".")
	if !ok {
		return NewError(http.StatusUnauthorized, "", "invalid bearer token")
	}
	gotID, gotSecret := sha256.Sum256([]byte(id)), sha256.Sum256([]byte(secret))
	if subtle.ConstantTimeCompare(gotID[:], t.id[:]) != 1 {
		return NewError(http.StatusUnauthorized, "", "invalid bearer token")
	}
	if subtle.ConstantTimeCompare(gotSecret[:], t.secret[:]) != 1 {
		return NewError(http.StatusUnauthorized, "", "invalid, revoked, or expired bearer token")
	}
	return nil
}
