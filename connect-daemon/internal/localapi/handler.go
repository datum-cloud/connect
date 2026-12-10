package localapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strings"
)

// maxBody bounds a request body. The largest legitimate request, an up with a
// datumctl session, is a few hundred bytes.
const maxBody = 64 << 10

// Options configures a handler.
type Options struct {
	// Token is the setup token, as LoadOrCreateSetupToken returns it.
	Token string
	// Logger receives one line per request. Nil means slog.Default.
	Logger *slog.Logger
}

// NewHandler returns the API over backend.
func NewHandler(backend Backend, options Options) (http.Handler, error) {
	if backend == nil {
		return nil, errors.New("localapi: a backend is required")
	}
	token, err := parseToken(options.Token)
	if err != nil {
		return nil, err
	}
	log := options.Logger
	if log == nil {
		log = slog.Default()
	}
	return &handler{backend: backend, token: token, log: log, mutation: make(chan struct{}, 1)}, nil
}

type handler struct {
	backend Backend
	token   setupToken
	log     *slog.Logger
	// mutation holds one slot: the Rust daemon runs up, down, join and leave
	// under one lock, and the Backend is promised the same.
	mutation chan struct{}
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (h *handler) ServeHTTP(response http.ResponseWriter, r *http.Request) {
	id := requestID()
	response.Header().Set("X-Request-Id", id)
	w := &statusWriter{ResponseWriter: response, status: http.StatusOK}
	h.route(w, r)
	h.log.Info("api_request_complete", "request_id", id, "method", r.Method, "path", r.URL.Path, "status", w.status)
}

// requestID is a request ID of the form the Rust daemon used: 12 hex digits.
func requestID() string {
	var raw [6]byte
	_, _ = rand.Read(raw[:])
	return hex.EncodeToString(raw[:])
}

func (h *handler) route(w http.ResponseWriter, r *http.Request) {
	path := r.URL.EscapedPath()
	if !strings.HasPrefix(path, "/v1/") {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	segments := strings.Split(strings.TrimPrefix(path, "/v1/"), "/")
	method := r.Method
	if method == http.MethodHead {
		method = http.MethodGet
	}
	allow := func(methods ...string) bool {
		for _, allowed := range methods {
			if method == allowed {
				return true
			}
		}
		w.Header().Set("Allow", strings.Join(methods, ","))
		w.WriteHeader(http.StatusMethodNotAllowed)
		return false
	}
	switch {
	case path == "/v1/health":
		if allow(http.MethodGet) {
			writeJSON(w, http.StatusOK, struct {
				Status string `json:"status"`
			}{"ok"})
		}
	case path == "/v1/status":
		if allow(http.MethodGet) {
			h.status(w, r)
		}
	case path == "/v1/up":
		if allow(http.MethodPost) {
			h.up(w, r)
		}
	case path == "/v1/down":
		if allow(http.MethodPost) {
			h.down(w, r)
		}
	case path == "/v1/networks":
		if allow(http.MethodPost) {
			h.join(w, r)
		}
	case len(segments) == 2 && segments[0] == "networks" && segments[1] == "prepare" && method != http.MethodDelete:
		if allow(http.MethodPost, http.MethodDelete) {
			h.unsupported(w, r, "Direct peer attachments are not supported by this daemon. Join a managed VPC network without --peer.")
		}
	case len(segments) == 2 && segments[0] == "networks" && segments[1] != "":
		if allow(http.MethodDelete) {
			h.leave(w, r, segments[1])
		}
	case len(segments) == 3 && segments[0] == "networks" && segments[1] != "" && segments[2] == "setup":
		if allow(http.MethodPost) {
			h.setup(w, r, segments[1])
		}
	default:
		if methods, feature := outOfScope(segments); methods != nil {
			if allow(methods...) {
				h.unsupported(w, r, feature+" is not supported by this daemon. It joins managed VPC networks only.")
			}
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}
}

// outOfScope recognizes the Rust daemon's routes this daemon does not serve.
func outOfScope(segments []string) (methods []string, feature string) {
	if segments[len(segments)-1] == "" {
		return nil, ""
	}
	switch segments[0] {
	case "services":
		switch {
		case len(segments) == 1:
			return []string{http.MethodPost}, "Sharing a service"
		case len(segments) == 2:
			return []string{http.MethodDelete}, "Sharing a service"
		case len(segments) == 3 && (segments[2] == "pause" || segments[2] == "resume"):
			return []string{http.MethodPost}, "Sharing a service"
		}
	case "dials":
		switch len(segments) {
		case 1:
			return []string{http.MethodPost}, "Dialing a Connector"
		case 2:
			return []string{http.MethodDelete}, "Dialing a Connector"
		}
	case "ping":
		if len(segments) == 1 {
			return []string{http.MethodPost}, "Pinging a Connector"
		}
	case "tokens":
		switch len(segments) {
		case 1:
			return []string{http.MethodGet, http.MethodPost}, "Minting daemon tokens"
		case 2:
			return []string{http.MethodDelete}, "Minting daemon tokens"
		}
	case "audit":
		if len(segments) == 1 {
			return []string{http.MethodGet}, "The audit log"
		}
	}
	return nil, ""
}

func (h *handler) unsupported(w http.ResponseWriter, r *http.Request, message string) {
	if err := h.token.authenticate(r); err != nil {
		writeError(w, err)
		return
	}
	writeError(w, NewError(http.StatusNotImplemented, CodeNotSupported, message))
}

// project reads and checks the project query parameter, then the bearer
// token, in the Rust daemon's order.
func (h *handler) project(w http.ResponseWriter, r *http.Request) (string, bool) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || !query.Has("project") {
		writeError(w, NewError(http.StatusBadRequest, "", "Failed to deserialize query string: missing field `project`"))
		return "", false
	}
	project := query.Get("project")
	if err := validateProject(project); err != nil {
		writeError(w, NewError(http.StatusBadRequest, "", "invalid project: "+err.Error()))
		return "", false
	}
	if err := h.token.authenticate(r); err != nil {
		writeError(w, err)
		return "", false
	}
	return project, true
}

// lock takes the mutation slot, or gives up when the caller does.
func (h *handler) lock(ctx context.Context) (unlock func(), err error) {
	select {
	case h.mutation <- struct{}{}:
		return func() { <-h.mutation }, nil
	case <-ctx.Done():
		return nil, NewError(http.StatusServiceUnavailable, "", "The request was cancelled while another change was in progress")
	}
}

func (h *handler) status(w http.ResponseWriter, r *http.Request) {
	project, ok := h.project(w, r)
	if !ok {
		return
	}
	status, err := h.backend.Status(r.Context(), project)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, statusBody(project, status))
}

func (h *handler) down(w http.ResponseWriter, r *http.Request) {
	project, ok := h.project(w, r)
	if !ok {
		return
	}
	unlock, err := h.lock(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	defer unlock()
	status, err := h.backend.Down(r.Context(), project)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, statusBody(project, status))
}

func (h *handler) up(w http.ResponseWriter, r *http.Request) {
	if err := h.token.authenticate(r); err != nil {
		writeError(w, err)
		return
	}
	body, err := decodeObject(w, r)
	if err != nil {
		writeError(w, err)
		return
	}
	request, err := upRequest(body)
	if err != nil {
		writeError(w, err)
		return
	}
	unlock, err := h.lock(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	defer unlock()
	status, err := h.backend.Up(r.Context(), request)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, statusBody(request.Project, status))
}

// upRequest decodes an up request and applies the checks the Rust daemon's
// handler made before it touched any state.
func upRequest(body object) (UpRequest, error) {
	var request UpRequest
	var err error
	if request.Project, err = body.required("project"); err != nil {
		return request, err
	}
	var hasName bool
	if request.Name, hasName, err = body.optional("name"); err != nil {
		return request, err
	}
	var hasHint bool
	if request.NameHint, hasHint, err = body.optional("name_hint"); err != nil {
		return request, err
	}
	var hasCredentials bool
	if request.CredentialsFile, hasCredentials, err = body.optional("credentials_file"); err != nil {
		return request, err
	}
	auth, hasAuth, err := body.optional("auth")
	if err != nil {
		return request, err
	}
	switch {
	case !hasAuth:
		auth = "auto"
	case auth != "auto" && auth != "oidc" && auth != "stored":
		return request, unprocessable("auth: unknown variant, expected one of `auto`, `oidc`, `stored`")
	}
	request.Auth = auth
	if raw, ok := body["datumctl_session"]; ok && !isNull(raw) {
		session, err := parseObject(raw, "datumctl_session")
		if err != nil {
			return request, err
		}
		for key := range session {
			if key != "helper_path" && key != "session" && key != "api_endpoint" {
				return request, unprocessable("datumctl_session: unknown field `" + key + "`")
			}
		}
		request.Session = &DatumctlSession{}
		if request.Session.HelperPath, err = session.required("helper_path"); err != nil {
			return request, err
		}
		if request.Session.Session, err = session.required("session"); err != nil {
			return request, err
		}
		if request.Session.APIEndpoint, err = session.required("api_endpoint"); err != nil {
			return request, err
		}
	}
	if err := validateProject(request.Project); err != nil {
		return request, NewError(http.StatusBadRequest, "", "invalid project: "+err.Error())
	}
	name, named := request.Name, hasName
	if !named {
		name, named = request.NameHint, hasHint
	}
	if named && !validDeviceName(name) {
		return request, NewError(http.StatusBadRequest, "", "Device name must contain 1–63 lowercase letters, digits, or hyphens and start and end with a letter or digit")
	}
	if hasCredentials && request.Auth != "auto" {
		return request, NewError(http.StatusBadRequest, "", "--credentials-file cannot be combined with --auth oidc or stored")
	}
	return request, nil
}

func (h *handler) join(w http.ResponseWriter, r *http.Request) {
	project, ok := h.project(w, r)
	if !ok {
		return
	}
	body, err := decodeObject(w, r)
	if err != nil {
		writeError(w, err)
		return
	}
	network, err := body.required("network")
	if err != nil {
		writeError(w, err)
		return
	}
	interactive := false
	if raw, ok := body["interactive"]; ok {
		if json.Unmarshal(raw, &interactive) != nil || isNull(raw) {
			writeError(w, unprocessable("interactive: invalid type, expected a boolean"))
			return
		}
	}
	gateway, _, err := body.optional("gateway")
	if err != nil {
		writeError(w, err)
		return
	}
	location, _, err := body.optional("gateway_location")
	if err != nil {
		writeError(w, err)
		return
	}
	if !validNetwork(network) {
		writeError(w, NewError(http.StatusBadRequest, "", "Invalid network name"))
		return
	}
	if gateway != "" && !validNetwork(gateway) {
		writeError(w, NewError(http.StatusBadRequest, CodeGatewayNotFound, "Invalid gateway name"))
		return
	}
	if location != "" && !validNetwork(location) {
		writeError(w, NewError(http.StatusBadRequest, CodeGatewayLocationNotFound, "Invalid gateway location name"))
		return
	}
	unlock, err := h.lock(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	defer unlock()
	result, err := h.backend.Join(r.Context(), project, network, JoinOptions{Interactive: interactive, Gateway: gateway, GatewayLocation: location})
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, networkBody(result))
}

// network decodes a path segment and checks it is a network name.
func network(w http.ResponseWriter, segment string) (string, bool) {
	name, err := url.PathUnescape(segment)
	if err != nil || !validNetwork(name) {
		writeError(w, NewError(http.StatusBadRequest, "", "Invalid network name"))
		return "", false
	}
	return name, true
}

func (h *handler) leave(w http.ResponseWriter, r *http.Request, segment string) {
	project, ok := h.project(w, r)
	if !ok {
		return
	}
	name, ok := network(w, segment)
	if !ok {
		return
	}
	var options LeaveOptions
	switch r.URL.Query().Get("remove_binding") {
	case "", "false":
	case "true":
		options.RemoveBinding = true
	default:
		writeError(w, NewError(http.StatusBadRequest, "", "remove_binding must be true or false"))
		return
	}
	unlock, err := h.lock(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	defer unlock()
	result, err := h.backend.Leave(r.Context(), project, name, options)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, wireLeave{
		ControlPlaneBindingNotRemovedReason: result.BindingNotRemoved,
		ControlPlaneBindingRemoved:          result.BindingRemoved,
		ControlPlaneBindingKept:             result.BindingKept,
		Left:                                true,
		Network:                             name,
		PersistentIntentCleared:             result.IntentCleared,
	})
}

func (h *handler) setup(w http.ResponseWriter, r *http.Request, segment string) {
	project, ok := h.project(w, r)
	if !ok {
		return
	}
	name, ok := network(w, segment)
	if !ok {
		return
	}
	gateway := r.URL.Query().Get("gateway")
	if gateway != "" && !validNetwork(gateway) {
		writeError(w, NewError(http.StatusBadRequest, CodeGatewayNotFound, "Invalid gateway name"))
		return
	}
	plan, err := h.backend.Setup(r.Context(), project, name, gateway)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, planBody(plan))
}

// object is a decoded JSON object. Field names match exactly, as serde's do;
// encoding/json would also accept them in another case.
type object map[string]json.RawMessage

func isNull(raw json.RawMessage) bool { return string(bytes.TrimSpace(raw)) == "null" }

func unprocessable(detail string) *Error {
	return NewError(http.StatusUnprocessableEntity, "", "Failed to deserialize the JSON body into the target type: "+detail)
}

func parseObject(raw json.RawMessage, field string) (object, error) {
	var value object
	if err := json.Unmarshal(raw, &value); err != nil || value == nil {
		return nil, unprocessable(field + ": invalid type, expected an object")
	}
	return value, nil
}

func (o object) required(field string) (string, error) {
	value, ok, err := o.optional(field)
	if err != nil {
		return "", err
	}
	if !ok {
		if _, present := o[field]; present {
			return "", unprocessable(field + ": invalid type, expected a string")
		}
		return "", unprocessable("missing field `" + field + "`")
	}
	return value, nil
}

// optional reads an Option<String>: absent and null both mean none.
func (o object) optional(field string) (value string, ok bool, err error) {
	raw, present := o[field]
	if !present || isNull(raw) {
		return "", false, nil
	}
	if json.Unmarshal(raw, &value) != nil {
		return "", false, unprocessable(field + ": invalid type, expected a string")
	}
	return value, true, nil
}

// decodeObject reads a JSON request body the way axum's Json extractor does:
// 415 without a JSON content type, 413 over the limit, 400 for text that is
// not JSON and 422 for JSON of the wrong shape.
func decodeObject(w http.ResponseWriter, r *http.Request) (object, error) {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || (mediaType != "application/json" && !(strings.HasPrefix(mediaType, "application/") && strings.HasSuffix(mediaType, "+json"))) {
		return nil, NewError(http.StatusUnsupportedMediaType, "", "Expected request with `Content-Type: application/json`")
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return nil, NewError(http.StatusRequestEntityTooLarge, "", "Failed to buffer the request body: length limit exceeded")
		}
		return nil, NewError(http.StatusBadRequest, "", "Failed to buffer the request body")
	}
	if !json.Valid(data) {
		return nil, NewError(http.StatusBadRequest, "", "Failed to parse the request body as JSON")
	}
	return parseObject(data, "body")
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	// serde_json escapes neither HTML characters nor adds a newline.
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		writeError(w, NewError(http.StatusInternalServerError, "", "cannot encode the response: "+err.Error()))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(bytes.TrimSuffix(buffer.Bytes(), []byte("\n")))
}

func writeError(w http.ResponseWriter, err error) {
	var api *Error
	if !errors.As(err, &api) {
		api = NewError(http.StatusInternalServerError, "", err.Error())
	}
	status := api.Status
	if status < 400 || status > 599 {
		status = http.StatusInternalServerError
	}
	writeJSON(w, status, wireError{Code: optional(api.Code), Error: api.Message, Details: api.Details})
}
