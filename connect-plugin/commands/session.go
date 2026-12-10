package commands

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"go.datum.net/datumctl/plugin"
)

// datumctlSession contains host metadata, not an access or refresh token. The
// daemon pins this session and asks the host helper for access tokens as needed.
type datumctlSession struct {
	HelperPath  string `json:"helper_path"`
	Session     string `json:"session"`
	APIEndpoint string `json:"api_endpoint"`
}

func hostSession() (*datumctlSession, error) {
	ctx := plugin.Context()
	if strings.TrimSpace(ctx.Session) == "" || strings.TrimSpace(ctx.CredentialsHelper) == "" || strings.TrimSpace(ctx.APIHost) == "" {
		return nil, fmt.Errorf("no named datumctl session is available")
	}
	if !filepath.IsAbs(ctx.CredentialsHelper) {
		return nil, fmt.Errorf("datumctl helper must be an absolute path")
	}
	helper, err := filepath.Abs(ctx.CredentialsHelper)
	if err != nil {
		return nil, fmt.Errorf("resolve datumctl helper: %w", err)
	}
	helper, err = filepath.EvalSymlinks(helper)
	if err != nil {
		return nil, fmt.Errorf("resolve datumctl helper: %w", err)
	}
	info, err := os.Stat(helper)
	if err != nil {
		return nil, fmt.Errorf("inspect datumctl helper: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("datumctl helper must be a regular file")
	}
	endpoint := strings.TrimSpace(ctx.APIHost)
	if !strings.Contains(endpoint, "://") {
		endpoint = "https://" + endpoint
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("datumctl API host must be an origin without credentials, path, query, or fragment")
	}
	ip := net.ParseIP(u.Hostname())
	loopback := strings.EqualFold(u.Hostname(), "localhost") || (ip != nil && ip.IsLoopback())
	if u.Scheme != "https" && !(u.Scheme == "http" && loopback) {
		return nil, fmt.Errorf("datumctl API host must use HTTPS (HTTP is allowed only on loopback for local testing)")
	}
	return &datumctlSession{HelperPath: helper, Session: ctx.Session, APIEndpoint: strings.TrimRight(endpoint, "/")}, nil
}

func addUpAuthentication(body map[string]any, auth, credentialsFile string) error {
	switch auth {
	case "auto", "oidc", "stored":
	default:
		return fmt.Errorf("--auth must be auto, oidc, or stored")
	}
	if credentialsFile != "" && auth != "auto" {
		return fmt.Errorf("--auth %s cannot be combined with --credentials-file; omit --auth to import a credential file", auth)
	}
	body["auth"] = auth
	if credentialsFile != "" || auth == "stored" {
		return nil
	}
	session, err := hostSession()
	if err != nil {
		if auth == "oidc" {
			return fmt.Errorf("cannot use your datumctl session: %w. Run `datumctl login`, then `datumctl connect up --auth oidc` through datumctl", err)
		}
		// Ordinary up must resume saved credentials even if this invocation has
		// no usable host context. The daemon reports missing first-time auth.
		return nil
	}
	body["datumctl_session"] = session
	return nil
}
