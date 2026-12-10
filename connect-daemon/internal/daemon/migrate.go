package daemon

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// A device upgraded from the Rust daemon keeps its state directory. The Rust
// daemon's state file, DIR/daemon/state.json, says which projects the user
// left connected and which managed networks were joined. ImportRustState
// carries that intent into this daemon's own state file, so the upgraded
// daemon attaches the same networks again once the helper approves them.
//
// A project the Rust daemon read the API for with a credentials file keeps
// it: the import refers to the Rust daemon's copy of the file,
// DIR/daemon/projects/PROJECT/credentials.json, which holds the latest
// rotated refresh token, and copies no secret. From then on this daemon
// only reads that file. A refresh token the token endpoint rotates goes to
// this daemon's own copy beside it, so the Rust daemon's file stays as that
// daemon left it, with a refresh token the endpoint may no longer take.
//
// The import itself only reads what the Rust daemon left. It never writes
// or removes state.json, a credentials file, a Connector key or a token, so
// the Rust daemon can be started again on the same directory and finds what
// it left. A marker file records the state.json it imported; while state.json
// stays the same the import does nothing. When it changes, the Rust daemon
// ran after the last import and its intent is newer, so it is imported
// again.

// rustImportMarker is the marker file in DIR/daemon.
const rustImportMarker = "rust-import.json"

// rustStateLimit bounds the Rust state file. Its audit log is capped at 500
// entries, so a real file is far smaller.
const rustStateLimit = 8 << 20

// rustState is the part of the Rust daemon's DaemonState
// (connect-lib/daemon/src/model.rs) the import reads. Unknown fields are
// ignored here and left as they are on disk.
type rustState struct {
	Version  int                    `json:"version"`
	Projects map[string]rustProject `json:"projects"`
	Tokens   []json.RawMessage      `json:"tokens"`
}

// rustProject is the Rust ProjectState.
type rustProject struct {
	DesiredUp       bool                          `json:"desired_up"`
	ManagedNetworks map[string]rustManagedNetwork `json:"managed_networks"`
	Connector       *struct {
		Name string `json:"name"`
		UID  string `json:"uid"`
	} `json:"connector"`
	// Features of the Rust daemon this daemon does not have.
	Services     map[string]json.RawMessage `json:"services"`
	Dials        map[string]json.RawMessage `json:"dials"`
	PeerNetworks map[string]json.RawMessage `json:"peer_networks"`
}

// rustManagedNetwork is the Rust ManagedNetworkState.
type rustManagedNetwork struct {
	Network         string `json:"network"`
	DesiredAttached bool   `json:"desired_attached"`
}

// rustCredentials is the part of the Rust daemon's
// DIR/daemon/projects/PROJECT/credentials.json the import reads: a datumctl
// session descriptor, which names the login and holds no secret, or the
// type, API endpoint and token endpoint of a renewable credential. The
// import reads no secret field.
type rustCredentials struct {
	Type        string `json:"type"`
	ProjectID   string `json:"project_id"`
	APIEndpoint string `json:"api_endpoint"`
	TokenURI    string `json:"token_uri"`
	HelperPath  string `json:"helper_path"`
	Session     string `json:"session"`
}

// rustImport is the marker file.
type rustImport struct {
	// StateSHA256 is the SHA-256 of the state.json last imported.
	StateSHA256 string `json:"state_sha256"`
	// ImportedAt is when, in RFC 3339.
	ImportedAt string `json:"imported_at"`
}

// RustImport reports what ImportRustState did.
type RustImport struct {
	// Imported is whether this daemon's state was written from the Rust
	// state.
	Imported bool
	// Projects are the projects imported, sorted.
	Projects []string
	// Notices are what was not carried over, and why.
	Notices []string
}

// RustImportError is the error of an import that failed. Reason is a short
// account of what failed, for the daemon's status: it holds no file
// contents, no path and nothing secret. It is empty when the state was
// carried over and only the record of the import failed. Err is the full error, for the log.
type RustImportError struct {
	Reason string
	Err    error
}

func (e *RustImportError) Error() string { return e.Err.Error() }
func (e *RustImportError) Unwrap() error { return e.Err }

func importFailed(reason string, err error) error {
	return &RustImportError{Reason: reason, Err: err}
}

// RustImportFailure returns the reason to show in status for an error of
// ImportRustState. It is empty for an error that left nothing unimported.
func RustImportFailure(err error) string {
	var failed *RustImportError
	if errors.As(err, &failed) {
		return failed.Reason
	}
	return "the import failed; see the daemon log"
}

// ImportRustState imports the Rust daemon's saved intent into this daemon's
// state in stateDir, as described above. It takes the state directory's lock
// for the time it runs, so it must be called before New. A missing
// state.json is not an error. An error is a *RustImportError. log may be
// nil.
func ImportRustState(stateDir string, log *slog.Logger) (RustImport, error) {
	if log == nil {
		log = slog.Default()
	}
	st, err := openStore(stateDir)
	if err != nil {
		return RustImport{}, importFailed("the state directory cannot be opened", err)
	}
	defer st.close()
	report, err := st.importRust(time.Now())
	for _, notice := range report.Notices {
		log.Warn("not carried over from the Rust daemon", "notice", notice)
	}
	if report.Imported {
		log.Info("imported the Rust daemon's state", "projects", report.Projects,
			"rust_state", filepath.Join(st.dir, "state.json"), "state_file", st.statePath())
	}
	return report, err
}

func (s *store) markerPath() string { return filepath.Join(s.dir, rustImportMarker) }

// importRust does the import with the lock held.
func (s *store) importRust(now time.Time) (RustImport, error) {
	var report RustImport
	data, err := readFileLimited(filepath.Join(s.dir, "state.json"), rustStateLimit)
	if errors.Is(err, fs.ErrNotExist) {
		return report, nil
	}
	if err != nil {
		return report, importFailed("the Rust daemon's state.json cannot be read",
			fmt.Errorf("daemon: read the Rust daemon's state: %w", err))
	}
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])

	marker, markerErr := s.loadMarker()
	if markerErr == nil && marker.StateSHA256 == digest {
		return report, nil // imported already, and the Rust daemon has not run since
	}
	_, statErr := os.Lstat(s.statePath())
	haveOwn := statErr == nil
	if statErr != nil && !errors.Is(statErr, fs.ErrNotExist) {
		return report, importFailed("this daemon's state file cannot be inspected",
			fmt.Errorf("daemon: inspect the state file: %w", statErr))
	}
	if haveOwn && errors.Is(markerErr, fs.ErrNotExist) {
		// This daemon ran here before any import: its own state wins. Record
		// the Rust state as seen, so only a later Rust run imports again.
		report.Notices = append(report.Notices,
			"this daemon already has its own state file, so the Rust daemon's state.json was not imported")
		return report, s.saveMarker(digest, now)
	}
	if markerErr != nil && !errors.Is(markerErr, fs.ErrNotExist) {
		return report, importFailed("the record of the last import cannot be read", markerErr)
	}

	var rust rustState
	if err := json.Unmarshal(data, &rust); err != nil {
		return report, importFailed("the Rust daemon's state.json is not valid JSON of the expected shape",
			fmt.Errorf("daemon: parse the Rust daemon's state.json: %w", err))
	}
	if rust.Version != 1 {
		err := fmt.Errorf("daemon: the Rust daemon's state.json has unsupported version %d", rust.Version)
		return report, importFailed("the Rust daemon's state.json has a version this daemon does not support", err)
	}
	state, err := s.load()
	if err != nil {
		return report, importFailed("this daemon's state file cannot be read", err)
	}
	ids := make([]string, 0, len(rust.Projects))
	for id := range rust.Projects {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		if !validComponent(id) {
			report.Notices = append(report.Notices, fmt.Sprintf("project %q: the ID is not usable as a directory name", id))
			continue
		}
		next, notices := s.importProject(id, rust.Projects[id], state.Projects[id])
		report.Notices = append(report.Notices, notices...)
		state.Projects[id] = next
		report.Projects = append(report.Projects, id)
	}
	if len(rust.Tokens) > 0 {
		report.Notices = append(report.Notices, fmt.Sprintf(
			"%d local API tokens the Rust daemon issued are not accepted by this daemon; it accepts the setup token only", len(rust.Tokens)))
	}
	if err := s.save(state); err != nil {
		return report, importFailed("this daemon's state file cannot be written", err)
	}
	report.Imported = true
	return report, s.saveMarker(digest, now)
}

// importProject builds one project's intent from the Rust project, over the
// intent this daemon already holds for it, if any.
func (s *store) importProject(id string, rust rustProject, existing *projectState) (*projectState, []string) {
	var notices []string
	next := &projectState{Networks: []string{}}
	if existing != nil {
		next = existing.clone()
	}
	next.DesiredUp = rust.DesiredUp
	if rust.Connector != nil && rust.Connector.Name != "" {
		// The Rust daemon enrolled the device: keep its Connector, so up
		// re-reads it and never creates one.
		next.Connector, next.ConnectorUID = rust.Connector.Name, rust.Connector.UID
	}
	session, creds, notice := s.rustAuthentication(id)
	switch {
	case session != nil:
		next.Session, next.Credentials = session, nil
	case creds != nil:
		next.Session, next.Credentials = nil, creds
	case notice != "" && rust.DesiredUp:
		notices = append(notices, notice)
	}

	names := make([]string, 0, len(rust.ManagedNetworks))
	for key := range rust.ManagedNetworks {
		names = append(names, key)
	}
	slices.Sort(names)
	networks := []string{}
	for _, key := range names {
		network := rust.ManagedNetworks[key]
		if !network.DesiredAttached {
			continue
		}
		if !validNetworkName(key) || (network.Network != "" && network.Network != key) {
			notices = append(notices, fmt.Sprintf("project %s: managed network %q has an invalid name", id, key))
			continue
		}
		networks = append(networks, key)
	}
	next.Networks = networks

	var dropped []string
	if n := len(rust.Services); n > 0 {
		dropped = append(dropped, fmt.Sprintf("%d shared services", n))
	}
	if n := len(rust.Dials); n > 0 {
		dropped = append(dropped, fmt.Sprintf("%d dials", n))
	}
	if n := len(rust.PeerNetworks); n > 0 {
		dropped = append(dropped, fmt.Sprintf("%d peer networks", n))
	}
	if len(dropped) > 0 {
		notices = append(notices, fmt.Sprintf("project %s: %s are not supported by this daemon and were ignored; the Rust state keeps them",
			id, strings.Join(dropped, ", ")))
	}
	if next.DesiredUp && !next.configured() {
		notices = append(notices, fmt.Sprintf("project %s: no datumctl login session or credentials file is saved for it; run `datumctl connect up` to connect it", id))
	}
	return next, notices
}

// rustAuthentication returns how the Rust daemon read the API for the
// project: a datumctl login session, or a reference to its copy of a
// credentials file. Otherwise it returns why not. The file is only read.
func (s *store) rustAuthentication(id string) (*sessionState, *credentialsState, string) {
	path := filepath.Join(s.dir, "projects", id, "credentials.json")
	data, err := readFileLimited(path, 1<<20)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, ""
	}
	if err != nil {
		return nil, nil, fmt.Sprintf("project %s: the saved credentials cannot be read", id)
	}
	var creds rustCredentials
	if json.Unmarshal(data, &creds) != nil {
		return nil, nil, fmt.Sprintf("project %s: the saved credentials cannot be parsed", id)
	}
	switch creds.Type {
	case "datumctl_session":
		if creds.ProjectID != id || !filepath.IsAbs(creds.HelperPath) || strings.TrimSpace(creds.Session) == "" || creds.APIEndpoint == "" {
			return nil, nil, fmt.Sprintf("project %s: the saved datumctl session is incomplete", id)
		}
		return &sessionState{HelperPath: creds.HelperPath, Session: creds.Session, APIEndpoint: creds.APIEndpoint}, nil, ""
	case "connector", "datum_service_account":
		// The file is checked in full when the daemon first reads it, and
		// a failure is in the project's status.
		if creds.ProjectID != id || creds.APIEndpoint == "" {
			return nil, nil, fmt.Sprintf("project %s: the saved credentials are for another project or name no API endpoint", id)
		}
		// The Rust daemon's copy was written at its up, so its token
		// endpoint is the one the user set up.
		return nil, &credentialsState{Path: path, APIEndpoint: creds.APIEndpoint, TokenURI: creds.TokenURI}, ""
	}
	return nil, nil, fmt.Sprintf("project %s: saved credentials of type %q are not supported by this daemon", id, creds.Type)
}

func (s *store) loadMarker() (rustImport, error) {
	var marker rustImport
	data, err := readFileLimited(s.markerPath(), 4096)
	if err != nil {
		return marker, err
	}
	if err := json.Unmarshal(data, &marker); err != nil {
		return marker, fmt.Errorf("daemon: parse %s: %w", s.markerPath(), err)
	}
	return marker, nil
}

func (s *store) saveMarker(digest string, now time.Time) error {
	data, err := json.MarshalIndent(rustImport{StateSHA256: digest, ImportedAt: now.UTC().Format(time.RFC3339)}, "", "  ")
	if err != nil {
		return err
	}
	if err := writePrivate(s.markerPath(), append(data, '\n')); err != nil {
		// The state is saved or was this daemon's own already, so nothing
		// is missing for status to report. The next start reads the Rust
		// state again and tries the record again.
		return importFailed("", fmt.Errorf("daemon: record the Rust state import: %w", err))
	}
	return nil
}

// validNetworkName is the network name check of the local API: a lowercase
// DNS subdomain, the Rust daemon's TunnelId.
func validNetworkName(value string) bool {
	if value == "" || len(value) > 253 {
		return false
	}
	alnum := func(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' }
	for label := range strings.SplitSeq(value, ".") {
		if label == "" || len(label) > 63 || !alnum(label[0]) || !alnum(label[len(label)-1]) {
			return false
		}
		for i := 0; i < len(label); i++ {
			if !alnum(label[i]) && label[i] != '-' {
				return false
			}
		}
	}
	return true
}
