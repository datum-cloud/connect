package binding

import (
	"cmp"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// A credentials file lets a machine with no browser and no interactive user
// read the Datum API. It is the JSON file the Rust daemon's
// --credentials-file takes (connect-lib/lib/src/successor/credentials.rs),
// in one of two forms:
//
//	{"type": "connector", "project_id": ..., "api_endpoint": ...,
//	 "token_uri": ..., "client_id": ..., "refresh_token": ...}
//
//	{"type": "datum_service_account", "project_id": ..., "api_endpoint": ...,
//	 "token_uri": ..., "client_id": ..., "private_key_id": ...,
//	 "private_key": "-----BEGIN PRIVATE KEY-----...", "scope": ...}
//
// A connector credential is exchanged with the OAuth refresh_token grant. A
// service account signs a one-minute RS256 assertion and exchanges it with
// the JWT bearer grant (RFC 7523). Unknown fields are ignored and kept.

const (
	// credentialsMaxSize bounds a credentials file, as the Rust daemon does.
	credentialsMaxSize = 1 << 20
	// tokenResponseMax bounds the token endpoint's answer.
	tokenResponseMax = 1 << 20
	// tokenRefreshMargin is how long before its expiry a token is replaced.
	tokenRefreshMargin = 30 * time.Second
	// tokenMaxLifetime is the longest expires_in accepted.
	tokenMaxLifetime = 365 * 24 * time.Hour
	// defaultServiceAccountScope is the scope a service account asks for
	// when its file names none.
	defaultServiceAccountScope = "openid profile email"
	jwtBearerGrant             = "urn:ietf:params:oauth:grant-type:jwt-bearer"
)

// ErrCredentialsFile reports a credentials file that cannot be used: it is
// missing, not a private regular file of this user, or not a valid
// credential. Its message names the rule, never the file's contents.
var ErrCredentialsFile = errors.New("binding: the credentials file cannot be used")

// ErrCredentialsRefused reports that the token endpoint refused the
// credentials file. An *ExchangeError matches it.
var ErrCredentialsRefused = errors.New("binding: the token endpoint refused the credentials file")

// ExchangeError is a token endpoint's refusal. It holds the status only:
// the body of a refusal can echo the credential.
type ExchangeError struct{ Status int }

func (e *ExchangeError) Error() string {
	return fmt.Sprintf("binding: the token endpoint refused the credentials file (HTTP %d)", e.Status)
}

// Is makes an ExchangeError match ErrCredentialsRefused.
func (e *ExchangeError) Is(target error) bool { return target == ErrCredentialsRefused }

// fileError is an ErrCredentialsFile with the rule that failed.
type fileError struct{ reason string }

func (e *fileError) Error() string        { return "binding: credentials file: " + e.reason }
func (e *fileError) Is(target error) bool { return target == ErrCredentialsFile }

func invalidFile(format string, args ...any) error {
	return &fileError{reason: fmt.Sprintf(format, args...)}
}

// Credentials is a parsed credentials file. The secret fields are
// unexported, so neither %v nor encoding/json prints them.
type Credentials struct {
	Type         string
	ProjectID    string
	APIEndpoint  string
	TokenURI     string
	ClientID     string
	Scope        string
	PrivateKeyID string

	privateKey   *rsa.PrivateKey
	refreshToken string
	// raw is the file's object, kept to write a rotated refresh token back
	// without losing the fields this daemon does not read.
	raw map[string]json.RawMessage
}

// String names the credential without any secret.
func (c *Credentials) String() string {
	return fmt.Sprintf("%s credential for project %s", c.Type, c.ProjectID)
}

// GoString keeps %#v from printing the secret fields.
func (c *Credentials) GoString() string { return c.String() }

// fileStamp identifies one version of the credentials file: a change to its
// contents, its mode, its owner or a replacement of the file changes it.
type fileStamp struct {
	dev, ino uint64
	size     int64
	mtime    int64
	mode     os.FileMode
	uid      uint32
}

// LoadCredentialsFile reads and checks a credentials file. path must be
// absolute. The file must be a regular file, not a symbolic link, of at
// most 1 MiB, owned by the user the daemon runs as, and readable and
// writable by that user alone (mode 0600 or narrower), as the Rust daemon
// requires.
func LoadCredentialsFile(path string) (*Credentials, error) {
	creds, _, err := loadCredentials(path)
	return creds, err
}

func loadCredentials(path string) (*Credentials, fileStamp, error) {
	if !filepath.IsAbs(path) {
		return nil, fileStamp{}, invalidFile("the path must be absolute")
	}
	data, stamp, err := readOwnerOnly(path)
	if err != nil {
		return nil, fileStamp{}, err
	}
	creds, err := parseCredentials(data)
	return creds, stamp, err
}

// parseCredentials decodes and validates a credential. No error quotes the
// input.
func parseCredentials(data []byte) (*Credentials, error) {
	var raw map[string]json.RawMessage
	if json.Unmarshal(data, &raw) != nil || raw == nil {
		return nil, invalidFile("it is not a JSON object")
	}
	field := func(name string) (string, error) {
		value, ok := raw[name]
		if !ok || string(value) == "null" {
			return "", nil
		}
		var s string
		if json.Unmarshal(value, &s) != nil {
			return "", invalidFile("%s must be a string", name)
		}
		return s, nil
	}
	c := &Credentials{raw: raw}
	var privateKey string
	for _, f := range []struct {
		name string
		dst  *string
	}{
		{"type", &c.Type}, {"project_id", &c.ProjectID}, {"api_endpoint", &c.APIEndpoint},
		{"token_uri", &c.TokenURI}, {"client_id", &c.ClientID}, {"scope", &c.Scope},
		{"private_key_id", &c.PrivateKeyID}, {"private_key", &privateKey}, {"refresh_token", &c.refreshToken},
	} {
		value, err := field(f.name)
		if err != nil {
			return nil, err
		}
		*f.dst = value
	}
	if err := validProject(c.ProjectID); err != nil {
		return nil, invalidFile("project_id is missing or invalid")
	}
	if checkEndpoint(c.APIEndpoint) != nil {
		return nil, invalidFile("api_endpoint must be an https URL (http only on loopback) without credentials, query or fragment")
	}
	if c.Type == "datumctl_session" {
		return nil, invalidFile("it is a datumctl session descriptor, not a renewable credential; run `datumctl connect up` without --credentials-file to use a datumctl login")
	}
	if checkEndpoint(c.TokenURI) != nil {
		return nil, invalidFile("token_uri must be an https URL (http only on loopback) without credentials, query or fragment")
	}
	if c.ClientID == "" {
		return nil, invalidFile("client_id is required")
	}
	switch c.Type {
	case "connector":
		if c.refreshToken == "" {
			return nil, invalidFile("a connector credential needs a refresh_token")
		}
	case "datum_service_account":
		if c.PrivateKeyID == "" || privateKey == "" {
			return nil, invalidFile("a datum_service_account credential needs private_key_id and private_key")
		}
		key, err := parseRSAKey(privateKey)
		if err != nil {
			return nil, err
		}
		c.privateKey = key
	default:
		return nil, invalidFile("expected a renewable connector or datum_service_account credential")
	}
	return c, nil
}

func parseRSAKey(text string) (*rsa.PrivateKey, error) {
	invalid := invalidFile("private_key is not an RSA private key in PEM")
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		return nil, invalid
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, invalid
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, invalid
	}
	return key, nil
}

// checkEndpoint is the URL rule of the Rust daemon's validate_url and of
// newClient: https, or http on loopback, without user information, query or
// fragment.
func checkEndpoint(value string) error {
	u, err := url.Parse(value)
	if err != nil || u.Host == "" {
		return errors.New("not an absolute URL")
	}
	host := u.Hostname()
	loopback := host == "localhost"
	if ip := net.ParseIP(host); ip != nil {
		loopback = ip.IsLoopback()
	}
	if (u.Scheme != "https" && (u.Scheme != "http" || !loopback)) ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return errors.New("not an https URL")
	}
	return nil
}

// FileTokenConfig configures a FileTokenSource. Path and Project are
// required.
type FileTokenConfig struct {
	// Path is the credentials file, an absolute path.
	Path string
	// Project is the project the credential must be for.
	Project string
	// APIEndpoint, when set, is the Datum API the daemon reads with the
	// tokens. A file that names another one is refused, since the tokens
	// would go to an API the daemon was not set up for.
	APIEndpoint string
	// HTTPClient replaces the client that calls the token endpoint.
	HTTPClient *http.Client
	// Logger receives the source's logs. Nil means slog.Default.
	Logger *slog.Logger
	// Now replaces time.Now.
	Now func() time.Time
}

// FileTokenSource exchanges a credentials file for Datum API tokens and is
// a TokenSource.
//
// It keeps the token in memory and exchanges the file again 30 seconds
// before the token expires, or at once when the API refuses it. Before each
// use it checks whether the file changed, by its inode, size, mode, owner
// and modification time, and reads it again when it did, so an operator
// rotates the credential by replacing the file. After a failed exchange the
// file is read again on the next attempt. Each read applies every check of
// LoadCredentialsFile.
//
// When the token endpoint rotates a connector's refresh token, the new one
// is written back to the same file, through a 0600 temporary file renamed
// over it, as the Rust daemon writes its copy. The secret is never written
// anywhere else, never logged and never in an error.
type FileTokenSource struct {
	path        string
	project     string
	apiEndpoint string
	http        *http.Client
	log         *slog.Logger
	now         func() time.Time

	mu      sync.Mutex
	creds   *Credentials // nil until read, and after a failed exchange
	stamp   fileStamp    // of the file creds was read from
	token   string
	expires time.Time
	lastErr error
}

// NewFileTokenSource returns a source for the file. It only checks the
// configuration: the file is read on first use, so a daemon that starts
// before the file is in place recovers once it is.
func NewFileTokenSource(cfg FileTokenConfig) (*FileTokenSource, error) {
	if !filepath.IsAbs(cfg.Path) {
		return nil, invalidFile("the path must be absolute")
	}
	if err := validProject(cfg.Project); err != nil {
		return nil, err
	}
	s := &FileTokenSource{
		path: cfg.Path, project: cfg.Project, apiEndpoint: cfg.APIEndpoint,
		http: cfg.HTTPClient, log: cfg.Logger, now: cfg.Now,
	}
	if s.http == nil {
		s.http = &http.Client{
			Timeout: requestTimeout,
			// A redirect could carry the credential to another host. It is
			// returned as the response, and so as a refusal.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.now == nil {
		s.now = time.Now
	}
	return s, nil
}

// Path is the credentials file the source reads.
func (s *FileTokenSource) Path() string { return s.path }

// Err is the error of the source's last attempt to get a token, or nil when
// it succeeded. It also reports a rotated refresh token that could not be
// saved to the file. It never holds a secret.
func (s *FileTokenSource) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastErr
}

// Invalidate drops the cached token, so the next Token exchanges again.
func (s *FileTokenSource) Invalidate() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.token, s.expires = "", time.Time{}
}

// Token returns the cached token while it is valid for 30 more seconds and
// the file is unchanged, and otherwise exchanges the file for a new one.
func (s *FileTokenSource) Token(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	changed := s.changed()
	if !changed && s.token != "" && s.expires.After(now.Add(tokenRefreshMargin)) {
		return s.token, nil
	}
	if changed {
		s.creds = nil
	}
	token, err := s.exchange(ctx, now)
	if err != nil {
		// Read the file again next time: the operator may have fixed it.
		s.creds, s.token, s.expires = nil, "", time.Time{}
		s.lastErr = err
		s.log.Warn("could not exchange the credentials file for a Datum API token", "credentials_file", s.path, "err", err)
		return "", err
	}
	return token, nil
}

// changed reports whether the file is no longer the one the credential was
// read from. s.mu is held.
func (s *FileTokenSource) changed() bool {
	if s.creds == nil {
		return true
	}
	stamp, err := statStamp(s.path)
	return err != nil || stamp != s.stamp
}

// exchange gets a new token. s.mu is held.
func (s *FileTokenSource) exchange(ctx context.Context, now time.Time) (string, error) {
	if s.creds == nil {
		creds, stamp, err := loadCredentials(s.path)
		if err != nil {
			return "", err
		}
		if creds.ProjectID != s.project {
			return "", invalidFile("it is for project %s, not %s", creds.ProjectID, s.project)
		}
		if s.apiEndpoint != "" && strings.TrimRight(creds.APIEndpoint, "/") != strings.TrimRight(s.apiEndpoint, "/") {
			return "", invalidFile("its api_endpoint changed since `datumctl connect up`; run up again with the file to use the new endpoint")
		}
		s.creds, s.stamp = creds, stamp
	}
	creds := s.creds
	form := url.Values{"client_id": {creds.ClientID}}
	if creds.Type == "connector" {
		form.Set("grant_type", "refresh_token")
		form.Set("refresh_token", creds.refreshToken)
	} else {
		assertion, err := signAssertion(creds, now)
		if err != nil {
			return "", err
		}
		form.Set("grant_type", jwtBearerGrant)
		form.Set("assertion", assertion)
		form.Set("scope", cmp.Or(creds.Scope, defaultServiceAccountScope))
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, creds.TokenURI, strings.NewReader(form.Encode()))
	if err != nil {
		return "", errors.New("binding: could not build the token request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := s.http.Do(req)
	if err != nil {
		// A url.Error names the token URI, which holds no secret; the form
		// is never part of it.
		return "", fmt.Errorf("binding: could not reach the token endpoint: %w", err)
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, tokenResponseMax+1))
	resp.Body.Close()
	s.log.Debug("credential exchange completed", "status", resp.StatusCode)
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return "", &ExchangeError{Status: resp.StatusCode}
	}
	if readErr != nil || len(body) > tokenResponseMax {
		return "", errors.New("binding: could not read the token endpoint's answer")
	}
	var answer struct {
		AccessToken  string  `json:"access_token"`
		TokenType    string  `json:"token_type"`
		ExpiresIn    float64 `json:"expires_in"`
		RefreshToken string  `json:"refresh_token"`
	}
	if json.Unmarshal(body, &answer) != nil {
		return "", errors.New("binding: the token endpoint's answer is not valid JSON")
	}
	if strings.TrimSpace(answer.AccessToken) == "" || !strings.EqualFold(answer.TokenType, "bearer") ||
		answer.ExpiresIn < 1 || answer.ExpiresIn > tokenMaxLifetime.Seconds() {
		return "", errors.New("binding: the token endpoint's answer needs a bearer access_token and an expires_in of at most a year")
	}
	lifetime := time.Duration(answer.ExpiresIn * float64(time.Second))
	s.token, s.expires, s.lastErr = answer.AccessToken, now.Add(lifetime), nil
	if answer.RefreshToken != "" && answer.RefreshToken != creds.refreshToken && creds.Type == "connector" {
		creds.refreshToken = answer.RefreshToken
		if err := s.saveRefreshToken(creds); err != nil {
			// The new refresh token lives on in memory, and the file stays
			// as it was: a restart would use the old one.
			s.lastErr = err
			s.log.Error("could not save the rotated refresh token to the credentials file", "credentials_file", s.path, "err", err)
		} else {
			s.log.Info("saved the rotated refresh token to the credentials file", "credentials_file", s.path)
		}
	}
	return s.token, nil
}

// saveRefreshToken writes the credential back to its file with the new
// refresh token, keeping every other field. s.mu is held.
func (s *FileTokenSource) saveRefreshToken(creds *Credentials) error {
	value, err := json.Marshal(creds.refreshToken)
	if err != nil {
		return errors.New("binding: could not encode the rotated refresh token")
	}
	creds.raw["refresh_token"] = value
	data, err := json.MarshalIndent(creds.raw, "", "  ")
	if err != nil {
		return errors.New("binding: could not encode the credentials file")
	}
	if err := writeOwnerOnly(s.path, append(data, '\n')); err != nil {
		return err
	}
	stamp, err := statStamp(s.path)
	if err != nil {
		return fmt.Errorf("binding: inspect the rewritten credentials file: %w", err)
	}
	s.stamp = stamp
	return nil
}

// writeOwnerOnly replaces path with data through a 0600 file beside it, so
// a reader sees the old file or the new, never a part.
func writeOwnerOnly(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("binding: create a file beside the credentials file: %w", err)
	}
	defer os.Remove(tmp.Name())
	// CreateTemp makes the file 0600; the chmod keeps it so under any umask.
	err = tmp.Chmod(0o600)
	if err == nil {
		_, err = tmp.Write(data)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("binding: write the credentials file: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("binding: replace the credentials file: %w", err)
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync() // best effort: not every platform can sync a directory
		d.Close()
	}
	return nil
}

// signAssertion signs the service account's one-minute RS256 assertion, the
// claims of the Rust daemon: iss and sub the client ID, aud the token
// endpoint's origin.
func signAssertion(c *Credentials, now time.Time) (string, error) {
	u, err := url.Parse(c.TokenURI)
	if err != nil {
		return "", invalidFile("token_uri is not a URL")
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", errors.New("binding: could not make an assertion ID")
	}
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": c.PrivateKeyID})
	iat := now.Unix()
	claims, _ := json.Marshal(map[string]any{
		"iss": c.ClientID, "sub": c.ClientID, "aud": u.Scheme + "://" + u.Host,
		"iat": iat, "exp": iat + 60, "jti": hex.EncodeToString(nonce),
	})
	enc := base64.RawURLEncoding
	signing := enc.EncodeToString(header) + "." + enc.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signing))
	signature, err := rsa.SignPKCS1v15(rand.Reader, c.privateKey, crypto.SHA256, digest[:])
	if err != nil {
		return "", errors.New("binding: could not sign the service-account assertion")
	}
	return signing + "." + enc.EncodeToString(signature), nil
}
