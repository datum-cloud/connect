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
	"io/fs"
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

// ExchangeError is a token endpoint's answer other than 2xx. It holds the
// status and, for a 400, the OAuth error code when the body names one of
// RFC 6749 section 5.2, or otherOAuthError for any other. Nothing else of
// the body is kept: it can echo the credential.
type ExchangeError struct {
	Status int
	Code   string
}

func (e *ExchangeError) Error() string {
	if !e.Refused() {
		return fmt.Sprintf("binding: the token endpoint failed (HTTP %d); the daemon tries again", e.Status)
	}
	if e.Code != "" {
		return fmt.Sprintf("binding: the token endpoint refused the credentials file (HTTP %d, %s)", e.Status, e.Code)
	}
	return fmt.Sprintf("binding: the token endpoint refused the credentials file (HTTP %d)", e.Status)
}

// InvalidGrant reports the one answer that says a refresh token is dead:
// HTTP 400 with the OAuth error invalid_grant. Any other refusal can come
// from a proxy or a wrong endpoint, and says nothing about the token.
func (e *ExchangeError) InvalidGrant() bool {
	return e.Status == http.StatusBadRequest && e.Code == "invalid_grant"
}

// invalidGrant reports whether err is an InvalidGrant answer.
func invalidGrant(err error) bool {
	var exchange *ExchangeError
	return errors.As(err, &exchange) && exchange.InvalidGrant()
}

// errorBodyMax bounds how much of a refusal's body is read for its error
// code.
const errorBodyMax = 4 << 10

// oauthErrorCodes are the error codes RFC 6749 section 5.2 defines for the
// token endpoint. The JWT bearer grant (RFC 7523 section 3.1) answers with
// the same codes, and the daemon uses no grant that defines others.
var oauthErrorCodes = map[string]bool{
	"invalid_request":        true,
	"invalid_client":         true,
	"invalid_grant":          true,
	"unauthorized_client":    true,
	"unsupported_grant_type": true,
	"invalid_scope":          true,
}

// otherOAuthError stands for an error code the token endpoint answered that
// is not one of oauthErrorCodes. The code itself is never kept: an endpoint
// could echo the credential there.
const otherOAuthError = "nonstandard_error"

// oauthErrorCode returns the error member of an OAuth error body when it is
// one of oauthErrorCodes, otherOAuthError for any other string, and "" when
// the body has none, so no other part of the body is ever kept.
func oauthErrorCode(body []byte) string {
	var answer struct {
		Error any `json:"error"`
	}
	if json.Unmarshal(body, &answer) != nil || answer.Error == nil {
		return ""
	}
	if code, ok := answer.Error.(string); ok && oauthErrorCodes[code] {
		return code
	}
	return otherOAuthError
}

// Refused reports whether the endpoint refused the credential, rather than
// failed for a while: any answer but a 5xx, 408 or 429. A redirect is a
// refusal, since it is never followed.
func (e *ExchangeError) Refused() bool {
	return e.Status < 500 && e.Status != http.StatusRequestTimeout && e.Status != http.StatusTooManyRequests
}

// Is makes a refusal match ErrCredentialsRefused.
func (e *ExchangeError) Is(target error) bool { return target == ErrCredentialsRefused && e.Refused() }

// fileError is an ErrCredentialsFile with the rule that failed.
type fileError struct{ reason string }

func (e *fileError) Error() string        { return "binding: credentials file: " + e.reason }
func (e *fileError) Is(target error) bool { return target == ErrCredentialsFile }

func invalidFile(format string, args ...any) error {
	return &fileError{reason: fmt.Sprintf(format, args...)}
}

// Credentials is a parsed credentials file. The secret fields are
// unexported, so encoding/json does not print them, and String and
// GoString, on the value so that both a Credentials and a pointer to one
// have them, keep fmt from printing them.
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
}

// String names the credential without any secret.
func (c Credentials) String() string {
	return fmt.Sprintf("%s credential for project %s", c.Type, c.ProjectID)
}

// GoString keeps %#v from printing the secret fields.
func (c Credentials) GoString() string { return c.String() }

// identity is a digest of everything the credential is: two files with the
// same identity hold the same credential, however they are formatted.
func (c *Credentials) identity() [32]byte {
	var key []byte
	if c.privateKey != nil {
		key = x509.MarshalPKCS1PrivateKey(c.privateKey)
	}
	data, _ := json.Marshal([]any{
		c.Type, c.ProjectID, c.APIEndpoint, c.TokenURI, c.ClientID, c.Scope,
		c.PrivateKeyID, key, c.refreshToken,
	})
	return sha256.Sum256(data)
}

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
// most 1 MiB, owned by the user the daemon runs as, with no permission for
// group or others (mode 0600 or narrower), as the Rust daemon requires.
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
	c := &Credentials{}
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

// FileTokenConfig configures a FileTokenSource. Path, TokenCopyDir and
// Project are required.
type FileTokenConfig struct {
	// Path is the credentials file, an absolute path. The source only reads
	// it.
	Path string
	// TokenCopyDir is the directory of the daemon's own copies of rotated
	// refresh tokens, an absolute path in the daemon's state directory. Each
	// credential has its own copy there, named by its binding. The
	// directory is created 0700 when missing.
	TokenCopyDir string
	// Project is the project the credential must be for.
	Project string
	// APIEndpoint, when set, is the Datum API the daemon reads with the
	// tokens. A file that names another one is refused, since the tokens
	// would go to an API the daemon was not set up for.
	APIEndpoint string
	// TokenURI is the token endpoint fixed when the user ran up. A file
	// that names another one is refused before anything is sent to it,
	// since the refresh token or the signed assertion would go there. When
	// it is empty, as for a project set up before the endpoint was fixed,
	// the source fixes the token endpoint of the first file it reads, and
	// refuses another one after that.
	TokenURI string
	// PinTokenURI, when set, is called once the source has fixed the token
	// endpoint because TokenURI was empty, so the daemon can save it. It is
	// called at the end of the Token call that read the file, without the
	// source's lock held, so it may call into the daemon. The source holds
	// to the endpoint from the moment it read it, saved or not. When it
	// returns an error the endpoint is not saved, and a later Token call
	// tries again: an endpoint held in memory alone is lost at a restart,
	// and the next file read would fix whatever endpoint it names.
	PinTokenURI func(tokenURI string) error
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
// It keeps the token in memory and exchanges the credential again 30
// seconds before the token expires, or at once when the API refuses it.
// When an exchange fails, a token that has not expired yet is used until
// it does.
//
// Before each use it checks whether the file changed, by its inode, size,
// mode, owner and modification time, and reads it again when it did. Only a
// file that holds another credential replaces the one in memory, so an
// operator rotates the credential by replacing the file, and a file that
// was only touched changes nothing. Each read applies every check of
// LoadCredentialsFile. The credential in memory is also dropped, and the
// file read again on the next attempt, when the token endpoint refuses it,
// unless it holds a rotated token that is not saved yet; a transport error,
// a 5xx, 408 or 429 answer keeps it.
//
// The source never writes the credentials file. When the token endpoint
// rotates a connector's refresh token, the new one is saved to the daemon's
// own copy in TokenCopyDir, through a 0600 temporary file renamed over it.
// The copy records a SHA-256 binding of the file's credential: its refresh
// token, client ID and token endpoint, and its name holds the first 16 hex
// digits of that binding, so each credential has its own copy. A source
// reads and writes only the copy of the credential its file holds, and
// never removes another credential's: RemoveOtherCopies does, once the
// daemon has committed to this source. Only an invalid_grant answer to the
// copy's token makes the source remove the copy and try the file's own
// token, once, since the operator may have issued the same file again.
// Any other refusal keeps the copy, and so does a copy that cannot be read,
// which the source reads again later without using the file's own token
// meanwhile (see loadCopy). A rotated token that cannot be saved is
// kept in memory, reported by Err, and saved on a later use. The secret is
// never logged and never in an error.
type FileTokenSource struct {
	path        string
	copyDir     string
	project     string
	apiEndpoint string
	pin         func(string) error
	http        *http.Client
	log         *slog.Logger
	now         func() time.Time

	mu sync.Mutex
	// tokenURI is the fixed token endpoint, "" until the first file is read
	// when none was given. pinned is set when the source fixed it and pin
	// has not saved it yet, and pinRetryAt is when pin is next tried.
	tokenURI   string
	pinned     bool
	pinRetryAt time.Time
	// creds is nil until the file is read, and after the token endpoint
	// refused it. Its refresh token can be a rotated one, newer than the
	// file's.
	creds *Credentials
	// stamp is the version of the file creds was read from, and fileID the
	// identity of the credential that version holds. fileRefresh is the
	// file's own refresh token, and binding the copy binding of its
	// credential.
	stamp       fileStamp
	fileID      [32]byte
	fileRefresh string
	binding     [32]byte
	// copyPath is the copy of the credential with that binding, "" until the
	// file is read.
	copyPath string
	// refusedCopy is the digest of the last rotated refresh token the token
	// endpoint refused, so a copy that could not be removed is not used
	// again.
	refusedCopy [32]byte
	token       string
	// expires is when token expires, and retryAt when a failed exchange is
	// tried again while token is still valid.
	expires time.Time
	retryAt time.Time
	lastErr error
	// refused is the token endpoint's refusal of the credential the file
	// holds, returned until retryAt without asking again. It is nil while
	// a token is still valid.
	refused error
	// deadDelay is the spacing after the last invalid_grant that left
	// nothing to fall back to, doubled by each one up to
	// deadCredentialMaxDelay. It is reset by a successful exchange, a file
	// that holds another credential, and Retry.
	deadDelay time.Duration
	// unsaved is set while creds holds a rotated refresh token the copy does
	// not; saveErr is why, and nextSave when the save is tried again.
	unsaved  bool
	saveErr  error
	nextSave time.Time
	// copyErr is the *CopyReadError of the last attempt to read the copy,
	// returned until copyRetryAt without reading it again. creds is nil
	// meanwhile.
	copyErr     error
	copyRetryAt time.Time
}

const (
	// exchangeRetryDelay spaces the exchanges tried while a token is still
	// valid after one failed.
	exchangeRetryDelay = 5 * time.Second
	// saveRetryDelay spaces the attempts to save a rotated refresh token.
	saveRetryDelay = time.Minute
	// deadCredentialMaxDelay caps the spacing of exchanges after
	// invalid_grant left nothing to fall back to. The credential will not
	// work again until the operator replaces the file or runs up, which
	// the source notices at once, so the wait only bounds how late it
	// notices a fix made at the identity provider instead. Five minutes
	// keeps that short while cutting a dead credential's requests from 720
	// an hour to 12.
	deadCredentialMaxDelay = 5 * time.Minute
)

// NewFileTokenSource returns a source for the file. It only checks the
// configuration: the file is read on first use, so a daemon that starts
// before the file is in place recovers once it is.
func NewFileTokenSource(cfg FileTokenConfig) (*FileTokenSource, error) {
	if !filepath.IsAbs(cfg.Path) {
		return nil, invalidFile("the path must be absolute")
	}
	if !filepath.IsAbs(cfg.TokenCopyDir) {
		return nil, errors.New("binding: the rotated token copies' directory must be absolute")
	}
	if err := validProject(cfg.Project); err != nil {
		return nil, err
	}
	s := &FileTokenSource{
		path: cfg.Path, copyDir: cfg.TokenCopyDir, project: cfg.Project, apiEndpoint: cfg.APIEndpoint,
		pin: cfg.PinTokenURI, http: cfg.HTTPClient, log: cfg.Logger, now: cfg.Now,
		tokenURI: cfg.TokenURI,
	}
	if s.tokenURI != "" && checkEndpoint(s.tokenURI) != nil {
		return nil, errors.New("binding: the fixed token endpoint must be an https URL (http only on loopback) without credentials, query or fragment")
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
// it succeeded. It also reports a rotated refresh token that is not saved
// to the copy yet. It never holds a secret.
func (s *FileTokenSource) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.saveErr == nil:
		return s.lastErr
	case s.lastErr == nil:
		return s.saveErr
	}
	return fmt.Errorf("%w; %w", s.lastErr, s.saveErr)
}

// Invalidate drops the cached token, so the next Token exchanges again.
func (s *FileTokenSource) Invalidate() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.token, s.expires, s.retryAt, s.refused = "", time.Time{}, time.Time{}, nil
}

// Retry lets the next Token ask the token endpoint again at once after a
// refusal, as when a person runs up again, and starts the spacing of a
// credential refused with invalid_grant over at 5 seconds. A token that is
// still valid is kept.
func (s *FileTokenSource) Retry() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refused != nil {
		s.refused, s.retryAt = nil, time.Time{}
	}
	s.copyRetryAt, s.deadDelay = time.Time{}, 0
}

// Token returns the cached token while it is valid for 30 more seconds and
// the file holds the same credential, and otherwise exchanges the
// credential for a new one.
func (s *FileTokenSource) Token(ctx context.Context) (string, error) {
	token, err := s.lockedToken(ctx)
	s.mu.Lock()
	pinned := ""
	if s.pinned && s.pin != nil && !s.now().Before(s.pinRetryAt) {
		// One caller at a time: the next try is a delay away whether this
		// one saves it or not.
		pinned, s.pinRetryAt = s.tokenURI, s.now().Add(saveRetryDelay)
	}
	s.mu.Unlock()
	if pinned != "" && s.pin(pinned) == nil {
		s.mu.Lock()
		if s.tokenURI == pinned {
			s.pinned = false
		}
		s.mu.Unlock()
	}
	return token, err
}

// TokenURI is the token endpoint the source holds to, or "" while it has
// none: it was given none and has not read the file yet.
func (s *FileTokenSource) TokenURI() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tokenURI
}

// lockedToken is Token under s.mu.
func (s *FileTokenSource) lockedToken(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if err := s.reload(now); err != nil {
		s.lastErr = err
		var copyErr *CopyReadError
		if errors.As(err, &copyErr) {
			// The cached token is of the same credential: a new one drops it.
			if s.token != "" && s.expires.After(now) {
				return s.token, nil
			}
			return "", err
		}
		s.log.Warn("could not read the credentials file", "credentials_file", s.path, "err", err)
		return "", err
	}
	if s.unsaved && !now.Before(s.nextSave) {
		s.save(now)
	}
	valid := s.token != "" && s.expires.After(now)
	if valid && (s.expires.After(now.Add(tokenRefreshMargin)) || now.Before(s.retryAt)) {
		return s.token, nil
	}
	if s.refused != nil && now.Before(s.retryAt) {
		// The endpoint refused this credential a moment ago, and the file
		// still holds it: asking again at once would get the same answer.
		return "", s.refused
	}
	token, err := s.exchange(ctx, now)
	if rotated := s.creds.refreshToken; rotated != s.fileRefresh && invalidGrant(err) {
		// The endpoint says the rotated token is dead. The operator may have
		// issued the same file again: try the file's own token, once. Any
		// other refusal keeps the rotated token, which may still be the only
		// one the endpoint takes.
		s.log.Warn("the token endpoint no longer takes the rotated refresh token; trying the credentials file's own", "credentials_file", s.path, "err", err)
		s.refusedCopy = sha256.Sum256([]byte(rotated))
		s.unsaved, s.saveErr = false, nil
		s.creds.refreshToken = s.fileRefresh
		// loadCopy removes the copy while it holds the refused token, and
		// returns a newer one another source of the same credential saved.
		// A copy that cannot be read may hold that newer one: the file's
		// token is not sent, and the copy is read again later.
		newer, copyErr := s.loadCopy(s.creds)
		switch {
		case copyErr != nil:
			s.creds = nil
			s.copyErr, s.copyRetryAt = copyErr, now.Add(exchangeRetryDelay)
			token, err = "", copyErr
		default:
			if newer != "" {
				s.creds.refreshToken = newer
			}
			token, err = s.exchange(ctx, now)
		}
	}
	if err == nil {
		s.refused, s.deadDelay = nil, 0
		return token, nil
	}
	s.lastErr = err
	s.log.Warn("could not exchange the credentials file for a Datum API token", "credentials_file", s.path, "err", err)
	delay := exchangeRetryDelay
	if invalidGrant(err) {
		// invalid_grant here leaves nothing to fall back to: the file's own
		// token, or the copy's after the file's, was refused as dead. It
		// will not come back by itself, so each such refusal waits twice
		// as long as the last.
		s.deadDelay = min(max(2*s.deadDelay, exchangeRetryDelay), deadCredentialMaxDelay)
		delay = s.deadDelay
	}
	if errors.Is(err, ErrCredentialsRefused) {
		// Read the file again next time: the operator may have fixed it. A
		// rotated token that is not saved yet stays in memory instead, as the
		// file and the copy do not have it.
		if !s.unsaved {
			s.creds = nil
		}
		s.retryAt = now.Add(delay)
		if !valid {
			s.refused = err
		}
	}
	if valid {
		// The token works until it expires; try the exchange again soon.
		s.retryAt = now.Add(delay)
		return s.token, nil
	}
	s.token, s.expires = "", time.Time{}
	return "", err
}

// reload reads the file when no credential is in memory or the file's stamp
// changed, and keeps the credential in memory, with any rotated refresh
// token, while the file holds the same one. A credential read anew takes
// the copy's rotated token when the copy is bound to it; when the copy
// cannot be read, no credential is taken and the copy's *CopyReadError is
// returned until it can, at most every exchangeRetryDelay. s.mu is held.
func (s *FileTokenSource) reload(now time.Time) error {
	if s.creds != nil {
		if stamp, err := statStamp(s.path); err == nil && stamp == s.stamp {
			return nil
		}
	}
	if s.copyErr != nil && now.Before(s.copyRetryAt) {
		return s.copyErr
	}
	creds, stamp, err := loadCredentials(s.path)
	if err != nil {
		return err
	}
	if creds.ProjectID != s.project {
		return invalidFile("it is for project %s, not %s", creds.ProjectID, s.project)
	}
	if s.apiEndpoint != "" && strings.TrimRight(creds.APIEndpoint, "/") != strings.TrimRight(s.apiEndpoint, "/") {
		return invalidFile("its api_endpoint changed since `datumctl connect up`; run up again with the file to use the new endpoint")
	}
	switch {
	case s.tokenURI == "":
		// Set up before the token endpoint was fixed: fix this file's.
		s.tokenURI, s.pinned = creds.TokenURI, true
		s.log.Info("fixed the token endpoint of the credentials file", "credentials_file", s.path, "token_uri", creds.TokenURI)
	case creds.TokenURI != s.tokenURI:
		return invalidFile("its token_uri is %s, not the %s it had at `datumctl connect up`; nothing was sent to the new endpoint; run up again with the file to use it",
			creds.TokenURI, s.tokenURI)
	}
	id := creds.identity()
	if s.creds != nil && id == s.fileID {
		// Touched, given another mode and back, or rewritten with the same
		// credential: keep its refresh token, which can be a rotated one,
		// and take the rest of the file as it is now.
		creds.refreshToken = s.creds.refreshToken
		s.creds, s.stamp = creds, stamp
		return nil
	}
	if s.unsaved {
		s.log.Warn("the credentials file holds another credential now; dropped the rotated refresh token that was not saved", "credentials_file", s.path)
	}
	if id != s.fileID {
		// The cached token and the last refusal are the old credential's.
		s.token, s.expires, s.retryAt, s.refused, s.deadDelay = "", time.Time{}, time.Time{}, nil, 0
	}
	s.creds, s.fileID = nil, id
	s.unsaved, s.saveErr = false, nil
	s.fileRefresh, s.binding = creds.refreshToken, copyBinding(creds)
	s.copyPath = filepath.Join(s.copyDir, copyName(s.binding))
	rotated, err := s.loadCopy(creds)
	if err != nil {
		s.copyErr, s.copyRetryAt = err, now.Add(exchangeRetryDelay)
		return err
	}
	if rotated != "" {
		creds.refreshToken = rotated
	}
	s.creds, s.stamp, s.copyErr = creds, stamp, nil
	return nil
}

// exchange gets a new token with the credential in memory. s.mu is held.
func (s *FileTokenSource) exchange(ctx context.Context, now time.Time) (string, error) {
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
	s.log.Debug("credential exchange completed", "status", resp.StatusCode)
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		refusal := &ExchangeError{Status: resp.StatusCode}
		if resp.StatusCode == http.StatusBadRequest {
			data, _ := io.ReadAll(io.LimitReader(resp.Body, errorBodyMax))
			refusal.Code = oauthErrorCode(data)
		}
		resp.Body.Close()
		return "", refusal
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, tokenResponseMax+1))
	resp.Body.Close()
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
	s.token, s.expires, s.retryAt, s.lastErr = answer.AccessToken, now.Add(lifetime), time.Time{}, nil
	if answer.RefreshToken != "" && answer.RefreshToken != creds.refreshToken && creds.Type == "connector" {
		creds.refreshToken = answer.RefreshToken
		s.unsaved = true
	}
	if s.unsaved {
		s.save(now)
	}
	return s.token, nil
}

// UnsavedTokenError reports a rotated refresh token that is only in memory:
// a restart before it is saved would use the credentials file's older one,
// which the token endpoint may no longer take.
type UnsavedTokenError struct{ Err error }

func (e *UnsavedTokenError) Error() string {
	return fmt.Sprintf("binding: the rotated refresh token is not saved yet, and a restart would use the credentials file's older one: %v", e.Err)
}

func (e *UnsavedTokenError) Unwrap() error { return e.Err }

// tokenCopyVersion is the format version of the rotated token copy.
const tokenCopyVersion = 1

// tokenCopy is the daemon's copy of a rotated refresh token. Binding is
// copyBinding of the credential the token was rotated from, in hex, so the
// copy holds no secret of the operator's file in clear.
type tokenCopy struct {
	Version      int    `json:"version"`
	Binding      string `json:"binding"`
	RefreshToken string `json:"refresh_token"`
}

// copyBinding is the SHA-256 that ties a copy to the credential the file
// holds: its refresh token, client ID and token endpoint.
func copyBinding(c *Credentials) [32]byte {
	data, _ := json.Marshal([]string{"datum-connect rotated refresh token v1", c.ClientID, c.TokenURI, c.refreshToken})
	return sha256.Sum256(data)
}

// Names in the copy directory: a credential's copy, and the temporary files
// writeOwnerOnly makes beside it.
const (
	copyPrefix = "rotated-token"
	copySuffix = ".json"
	tempPrefix = "." + copyPrefix
	tempSuffix = ".tmp"
)

// copyName is the file name of the copy of the credential with binding.
func copyName(binding [32]byte) string {
	return copyPrefix + "." + hex.EncodeToString(binding[:8]) + copySuffix
}

// errNoCopy is readTokenCopy's answer when there is no copy.
var errNoCopy = errors.New("binding: no rotated refresh token copy")

// badCopyError is a file at the copy's path that the daemon did not write
// as a copy, so its contents cannot be trusted.
type badCopyError struct{ reason string }

func (e *badCopyError) Error() string {
	return "binding: the rotated refresh token copy cannot be trusted: " + e.reason
}

// CopyReadError reports a rotated refresh token copy the daemon could not
// read, for a reason that says nothing about what it holds: its mode denies
// the daemon's user, or opening or reading it failed. The copy is kept and
// the credentials file's own refresh token is not used, since the copy may
// hold the only refresh token the token endpoint still takes. The daemon
// tries again a few seconds later.
type CopyReadError struct{ Err error }

func (e *CopyReadError) Error() string {
	return fmt.Sprintf("binding: the rotated refresh token copy cannot be read, so it is kept and read again shortly (fix its permissions with chmod 600 if this persists): %v", e.Err)
}

func (e *CopyReadError) Unwrap() error { return e.Err }

// loadCopy returns the rotated refresh token of the copy of creds, the
// credential just read from the file, or "" when there is no copy to use.
// Only that credential's copy is read.
//
// The copy is removed only when it is proven useless: it is not a copy the
// daemon wrote (see readTokenCopy), it is not JSON of the copy's shape, or
// it holds the token the endpoint answered invalid_grant for. A copy of a
// version this daemon does not know, or bound to another credential, is
// left as it is and not used. A copy that cannot be read is kept, and its
// *CopyReadError returned: the caller must not fall back to the file's own
// token, which the endpoint may have retired. s.mu is held.
func (s *FileTokenSource) loadCopy(creds *Credentials) (string, error) {
	if creds.Type != "connector" {
		return "", nil
	}
	data, err := readTokenCopy(s.copyPath)
	var bad *badCopyError
	switch {
	case errors.Is(err, errNoCopy):
		return "", nil
	case errors.As(err, &bad):
		s.log.Warn("removed a rotated refresh token copy that cannot be trusted", "token_copy", s.copyPath, "err", err)
		s.removeCopy()
		return "", nil
	case err != nil:
		s.log.Warn("kept a rotated refresh token copy that cannot be read", "token_copy", s.copyPath, "err", err)
		return "", err
	}
	var saved tokenCopy
	if json.Unmarshal(data, &saved) != nil {
		s.log.Warn("removed a rotated refresh token copy that is not valid", "token_copy", s.copyPath)
		s.removeCopy()
		return "", nil
	}
	binding := s.binding
	switch {
	case saved.Version != tokenCopyVersion:
		s.log.Warn("ignored a rotated refresh token copy of an unknown version", "token_copy", s.copyPath, "version", saved.Version)
		return "", nil
	case saved.RefreshToken == "" || saved.Binding != hex.EncodeToString(binding[:]):
		s.log.Warn("ignored a rotated refresh token copy that is not bound to the credentials file", "credentials_file", s.path, "token_copy", s.copyPath)
		return "", nil
	case sha256.Sum256([]byte(saved.RefreshToken)) == s.refusedCopy:
		s.removeCopy()
		return "", nil
	}
	return saved.RefreshToken, nil
}

// removeCopy removes the credential's copy. A symbolic link there is
// removed, not its target. s.mu is held.
func (s *FileTokenSource) removeCopy() {
	if err := os.Remove(s.copyPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		s.log.Warn("could not remove the rotated refresh token copy", "token_copy", s.copyPath, "err", err)
	}
}

// RemoveOtherCopies removes every rotated refresh token copy in the copy
// directory but the one of the credential the source holds, and every
// temporary file a save left behind. The daemon calls it once it has
// committed to this source and stopped the one it replaced, so no other
// source writes there. Before the source has read its file, it removes
// nothing.
func (s *FileTokenSource) RemoveOtherCopies() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.copyPath == "" {
		return nil
	}
	return removeCopies(s.copyDir, filepath.Base(s.copyPath))
}

// RemoveTokenCopies removes every rotated refresh token copy in dir, and
// every temporary file a save left behind, as when a project stops reading
// the API with a credentials file. A missing directory is no error.
func RemoveTokenCopies(dir string) error {
	return removeCopies(dir, "")
}

// removeCopies removes the copies in dir but keep, and the temporary
// files. A symbolic link is removed, not its target.
func removeCopies(dir, keep string) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("binding: list the rotated refresh token copies: %w", err)
	}
	var errs []error
	for _, entry := range entries {
		name := entry.Name()
		copyFile := strings.HasPrefix(name, copyPrefix) && strings.HasSuffix(name, copySuffix) && name != keep
		tempFile := strings.HasPrefix(name, tempPrefix) && strings.HasSuffix(name, tempSuffix)
		if entry.IsDir() || !copyFile && !tempFile {
			continue
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("binding: remove the rotated refresh token copies: %w", err)
	}
	return nil
}

// save writes the rotated refresh token to the copy, and keeps it unsaved
// with the reason when it cannot. s.mu is held.
func (s *FileTokenSource) save(now time.Time) {
	binding := s.binding
	data, err := json.Marshal(tokenCopy{
		Version: tokenCopyVersion, Binding: hex.EncodeToString(binding[:]), RefreshToken: s.creds.refreshToken,
	})
	if err == nil {
		err = writeOwnerOnly(s.copyPath, append(data, '\n'))
	}
	if err != nil {
		s.saveErr = &UnsavedTokenError{Err: err}
		s.nextSave = now.Add(saveRetryDelay)
		s.log.Error("could not save the rotated refresh token", "token_copy", s.copyPath, "err", err)
		return
	}
	s.unsaved, s.saveErr = false, nil
	s.log.Info("saved the rotated refresh token", "token_copy", s.copyPath)
}

// writeOwnerOnly replaces path with data through a 0600 file beside it, so
// a reader sees the old file or the new, never a part. The directory is
// created 0700 when missing, and must be a directory of this user, not a
// symbolic link. A symbolic link at path is replaced, never followed.
func writeOwnerOnly(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("binding: create the directory of the rotated token copy: %w", err)
	}
	if err := checkPrivateDir(dir); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("binding: create the rotated token copy: %w", err)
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
		return fmt.Errorf("binding: write the rotated token copy: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("binding: replace the rotated token copy: %w", err)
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
