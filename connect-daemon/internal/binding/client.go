package binding

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"time"
)

// TokenSource supplies the bearer token for the Datum API.
//
// Token returns a token that is expected to be valid now. Invalidate tells
// the source that the API refused the last token with 401, so the next Token
// call must fetch a new one instead of serving a cached copy.
//
// A source's errors are logged and wrapped, so they must never contain the
// token or any other secret.
type TokenSource interface {
	Token(ctx context.Context) (string, error)
	Invalidate()
}

// ErrRefused reports that the Datum API refused the daemon's credential: it
// answered 401 twice, the second time to a freshly fetched token, or it
// answered 403. An APIError with either status matches it.
var ErrRefused = errors.New("binding: the Datum API refused the credential")

// APIError is a response from the Datum API that is not a success. It holds
// the status and the resource path, and never any part of the response body:
// an API server can echo request values there.
type APIError struct {
	// Status is the HTTP status code.
	Status int
	// Resource is the request path below the project control plane.
	Resource string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("binding: the Datum API answered HTTP %d for %s", e.Status, e.Resource)
}

// Is makes a 401 or 403 match ErrRefused.
func (e *APIError) Is(target error) bool {
	return target == ErrRefused && (e.Status == http.StatusUnauthorized || e.Status == http.StatusForbidden)
}

const (
	// connectAPI is the group and version of the Connect resources.
	connectAPI = "connect.datumapis.com/v1alpha1"
	// maxResponseBytes bounds one API response.
	maxResponseBytes = 4 << 20
	// requestTimeout bounds one API request, including reading its body.
	requestTimeout = 30 * time.Second
)

// client reads Connect resources from one project's control plane.
type client struct {
	http   *http.Client
	tokens TokenSource
	// base is the project control plane URL without a trailing slash.
	base string
}

// newClient validates the API URL and the project and builds the project
// control plane URL: apiURL, then
// /apis/resourcemanager.miloapis.com/v1alpha1/projects/PROJECT/control-plane.
func newClient(apiURL, project string, tokens TokenSource, httpClient *http.Client) (*client, error) {
	u, err := url.Parse(apiURL)
	if err != nil || u.Host == "" {
		// The parse error can quote the URL, which may hold credentials.
		return nil, errors.New("binding: the API URL is not a valid absolute URL")
	}
	host := u.Hostname()
	loopback := host == "localhost"
	if ip := net.ParseIP(host); ip != nil {
		loopback = ip.IsLoopback()
	}
	if (u.Scheme != "https" && (u.Scheme != "http" || !loopback)) ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("binding: the API URL must use https (http only on loopback) and hold no credentials, query or fragment")
	}
	if err := validProject(project); err != nil {
		return nil, err
	}
	if tokens == nil {
		return nil, errors.New("binding: a token source is required")
	}
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: requestTimeout,
			// The bearer token is for the API host only. A redirect is
			// returned as the response, and so reported as an APIError.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	base := strings.TrimRight(u.String(), "/") +
		"/apis/resourcemanager.miloapis.com/v1alpha1/projects/" + url.PathEscape(project) + "/control-plane"
	return &client{http: httpClient, tokens: tokens, base: base}, nil
}

// resource returns the path of a Connect resource in the project's default
// namespace. An empty name is the collection.
func resource(plural, name string) string {
	path := "/apis/" + connectAPI + "/namespaces/default/" + plural
	if name != "" {
		path += "/" + url.PathEscape(name)
	}
	return path
}

// get reads one resource into out. It reports false when the API answers 404.
//
// A 401 invalidates the token and the request is sent once more with a new
// one. The token appears only in the Authorization header: no error and no
// log line carries it.
func (c *client) get(ctx context.Context, path string, out any) (bool, error) {
	status, body, err := c.send(ctx, http.MethodGet, path, nil)
	switch {
	case err != nil:
		return false, err
	case status == http.StatusNotFound:
		return false, nil
	case status < 200 || status > 299:
		return false, &APIError{Status: status, Resource: path}
	}
	if err := json.Unmarshal(body, out); err != nil {
		// A decode error can quote the body, so it is not wrapped.
		return false, fmt.Errorf("binding: the response for %s is not the expected JSON", path)
	}
	return true, nil
}

// send makes one request to the project control plane and returns the
// response's status and body, whatever the status. body, when not nil, is
// sent as JSON.
//
// A 401 invalidates the token and the request is sent once more with a new
// one; a second 401 is returned like any other status. The error is set only
// when no complete response arrived.
func (c *client) send(ctx context.Context, method, path string, body []byte) (int, []byte, error) {
	return c.sendAs(ctx, method, path, "application/json", body)
}

// mergePatchType is the content type of a JSON merge patch.
const mergePatchType = "application/merge-patch+json"

// sendAs is send with the body's content type named.
func (c *client) sendAs(ctx context.Context, method, path, contentType string, body []byte) (int, []byte, error) {
	for attempt := range 2 {
		token, err := c.tokens.Token(ctx)
		if err != nil {
			return 0, nil, fmt.Errorf("binding: get a Datum API token: %w", err)
		}
		var payload io.Reader
		if body != nil {
			payload = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, c.base+path, payload)
		if err != nil {
			return 0, nil, fmt.Errorf("binding: build the request for %s: %w", path, err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/json")
		if body != nil {
			req.Header.Set("Content-Type", contentType)
		}
		req.Header.Set("User-Agent", "Datum Connect Daemon ("+runtime.GOOS+"; "+runtime.GOARCH+")")
		resp, err := c.http.Do(req)
		if err != nil {
			return 0, nil, fmt.Errorf("binding: request %s: %w", path, err)
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
		resp.Body.Close()
		switch {
		case resp.StatusCode == http.StatusUnauthorized && attempt == 0:
			c.tokens.Invalidate()
			continue
		case resp.StatusCode < 200 || resp.StatusCode > 299:
			// The body of a refusal is read only for a quota or validation
			// detail; a truncated one just has none.
			return resp.StatusCode, data, nil
		case err != nil:
			return 0, nil, fmt.Errorf("binding: read the response for %s: %w", path, err)
		case len(data) > maxResponseBytes:
			return 0, nil, fmt.Errorf("binding: the response for %s exceeds 4 MiB", path)
		}
		return resp.StatusCode, data, nil
	}
	panic("unreachable: the second attempt always returns")
}

// validProject refuses a project ID that could change the request path.
func validProject(project string) error {
	if project == "" || project == "." || project == ".." || len(project) > 253 ||
		strings.ContainsAny(project, `/\:`) ||
		strings.ContainsFunc(project, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return errors.New("binding: the project ID is empty or holds a path separator, colon or control character")
	}
	return nil
}

// validName reports whether name is a Kubernetes resource name: at most 253
// bytes of dot-separated labels, each of lowercase letters, digits and
// hyphens that starts and ends with a letter or digit.
func validName(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if !validLabel(label) {
			return false
		}
	}
	return true
}

func validLabel(label string) bool {
	if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := range len(label) {
		c := label[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}
