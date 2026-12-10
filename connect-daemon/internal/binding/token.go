package binding

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	// helperTimeout bounds one run of the credentials helper.
	helperTimeout = 10 * time.Second
	// helperMaxOutput bounds what is read from the helper.
	helperMaxOutput = 64 << 10
	// helperMaxCache is the longest a helper token is served from memory,
	// however far away its expiry is. A short cache keeps a revoked or
	// replaced login session from outliving its replacement for long.
	helperMaxCache = 30 * time.Second
	// helperMaxLifetime is the longest lifetime a helper token may claim.
	helperMaxLifetime = 365 * 24 * time.Hour
	// execCredentialAPI is the output format asked of the helper.
	execCredentialAPI = "client.authentication.k8s.io/v1"
)

// HelperTokenSource gets tokens from a datumctl login session. It runs
//
//	HELPER auth get-token --session SESSION --output client.authentication.k8s.io/v1
//
// and reads the ExecCredential the helper prints. A token is kept in memory
// until it expires, and for 30 seconds at most.
//
// The helper must be a regular executable that this user or root owns and
// that no one else may write, and the source refuses to run as root: a
// system daemon has no user login session to borrow. Its errors never hold
// the helper's output.
type HelperTokenSource struct {
	helper  string
	session string

	mu      sync.Mutex
	token   string
	expires time.Time
}

// NewHelperTokenSource returns a source that runs the datumctl binary at
// helper, an absolute path, for the named login session. It fails when the
// helper does not pass the checks.
func NewHelperTokenSource(helper, session string) (*HelperTokenSource, error) {
	if !filepath.IsAbs(helper) {
		return nil, errors.New("binding: the datumctl helper must have an absolute path")
	}
	resolved, err := filepath.EvalSymlinks(helper)
	if err != nil {
		return nil, errors.New("binding: the datumctl helper executable is unavailable")
	}
	if strings.TrimSpace(session) == "" || len(session) > 1024 || strings.ContainsFunc(session, unicode.IsControl) {
		return nil, errors.New("binding: a datumctl session name is required and must not contain control characters")
	}
	if err := validateHelper(resolved); err != nil {
		return nil, err
	}
	return &HelperTokenSource{helper: resolved, session: session}, nil
}

// Token returns the cached token, or runs the helper for a new one.
func (s *HelperTokenSource) Token(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.token != "" && s.expires.After(now) {
		return s.token, nil
	}
	token, expiry, err := s.run(ctx, now)
	if err != nil {
		return "", err
	}
	s.token = token
	s.expires = expiry
	if limit := now.Add(helperMaxCache); s.expires.After(limit) {
		s.expires = limit
	}
	return token, nil
}

// Invalidate drops the cached token.
func (s *HelperTokenSource) Invalidate() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.token, s.expires = "", time.Time{}
}

// run executes the helper once. The helper is checked again before every run
// because the file can change after the source was made.
func (s *HelperTokenSource) run(ctx context.Context, now time.Time) (string, time.Time, error) {
	if err := validateHelper(s.helper); err != nil {
		return "", time.Time{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, helperTimeout)
	defer cancel()
	// Stdin and stderr stay closed to the helper. Its stderr could carry
	// details that must not reach the daemon's log.
	cmd := exec.CommandContext(ctx, s.helper, "auth", "get-token", "--session", s.session, "--output", execCredentialAPI)
	cmd.WaitDelay = time.Second
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", time.Time{}, errors.New("binding: could not read the datumctl credential response")
	}
	if err := cmd.Start(); err != nil {
		return "", time.Time{}, errors.New("binding: could not start datumctl to refresh the saved login session")
	}
	output, readErr := io.ReadAll(io.LimitReader(stdout, helperMaxOutput+1))
	if readErr != nil || len(output) > helperMaxOutput {
		cancel()
	}
	waitErr := cmd.Wait()
	switch {
	case ctx.Err() != nil && len(output) <= helperMaxOutput:
		return "", time.Time{}, errors.New("binding: the datumctl login-session refresh timed out or was cancelled")
	case len(output) > helperMaxOutput:
		return "", time.Time{}, errors.New("binding: the datumctl credential response exceeds 64 KiB")
	case readErr != nil:
		return "", time.Time{}, errors.New("binding: could not read the datumctl credential response")
	case waitErr != nil:
		return "", time.Time{}, errors.New("binding: the saved datumctl login session is unavailable; run `datumctl login` and try again")
	}
	return parseExecCredential(output, now)
}

// parseExecCredential reads the helper's ExecCredential. No error quotes the
// input.
func parseExecCredential(data []byte, now time.Time) (string, time.Time, error) {
	var credential struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Status     struct {
			Token               string `json:"token"`
			ExpirationTimestamp string `json:"expirationTimestamp"`
		} `json:"status"`
	}
	invalid := errors.New("binding: datumctl returned an invalid credential response")
	if err := json.Unmarshal(data, &credential); err != nil {
		return "", time.Time{}, invalid
	}
	token := credential.Status.Token
	if credential.Kind != "ExecCredential" || credential.APIVersion != execCredentialAPI ||
		strings.TrimSpace(token) == "" || strings.ContainsFunc(token, unicode.IsControl) {
		return "", time.Time{}, invalid
	}
	expiry, err := time.Parse(time.RFC3339, credential.Status.ExpirationTimestamp)
	if err != nil {
		return "", time.Time{}, errors.New("binding: the datumctl credential expiry is invalid")
	}
	if !expiry.After(now) || expiry.After(now.Add(helperMaxLifetime)) {
		return "", time.Time{}, errors.New("binding: the datumctl credential is expired or has an invalid expiry; run `datumctl login` and try again")
	}
	return token, expiry, nil
}
