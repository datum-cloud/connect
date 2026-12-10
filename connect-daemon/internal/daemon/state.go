package daemon

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
)

// stateVersion is the format version of the daemon's state file.
const stateVersion = 1

// DefaultStateDir is the per-user state directory the `datumctl connect`
// plugin gives the daemon: DATUM_CONNECT_DIR when it is set, and otherwise
// datumctl/connect/daemon under the user's state directory. It is the Rust
// daemon's --repo, so the Connector keys and the setup token are found where
// that daemon left them.
func DefaultStateDir() (string, error) {
	if dir := os.Getenv("DATUM_CONNECT_DIR"); dir != "" {
		return dir, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("daemon: find the state directory: %w", err)
	}
	var base string
	switch runtime.GOOS {
	case "windows":
		if base = os.Getenv("LOCALAPPDATA"); base == "" {
			base = filepath.Join(home, "AppData", "Local")
		}
	case "darwin":
		base = filepath.Join(home, "Library", "Application Support")
	default:
		if base = os.Getenv("XDG_STATE_HOME"); base == "" {
			base = filepath.Join(home, ".local", "state")
		}
	}
	return filepath.Join(base, "datumctl", "connect", "daemon"), nil
}

// fileState is the state file: what the user asked for, so a restart can
// bring it back. It holds no key and no token.
type fileState struct {
	Version  int                      `json:"version"`
	Projects map[string]*projectState `json:"projects"`
}

// projectState is one project's saved intent.
type projectState struct {
	// DesiredUp is whether the user asked for the project to be connected.
	DesiredUp bool `json:"desired_up"`
	// Connector is the Connector's resource name. It is saved only once the
	// control plane had the Connector with this device's key, so a saved name
	// means the device is enrolled.
	Connector string `json:"connector,omitempty"`
	// ConnectorUID is the Connector's UID as `up` last read it. A state from
	// an earlier build, or imported without one, has a name and no UID; the
	// next `up` reads it from the Connector of that name with this device's
	// key, and never creates the Connector.
	ConnectorUID string `json:"connector_uid,omitempty"`
	// Session names the datumctl login the daemon reads the API with. It
	// is a reference: datumctl keeps the tokens.
	Session *sessionState `json:"session,omitempty"`
	// Credentials names the credentials file the daemon reads the API with
	// instead of a login session. It is a reference: the secret stays in
	// the file the user supplied. At most one of Session and Credentials is
	// set.
	Credentials *credentialsState `json:"credentials,omitempty"`
	// Networks are the joined networks, sorted.
	Networks []string `json:"networks"`
	// Gateways maps a network to the ConnectGateway its binding last named.
	// It outlives a leave, so that joining again creates the binding
	// through the same gateway without asking.
	Gateways map[string]string `json:"gateways,omitempty"`
}

// sessionState is a datumctl login session reference.
type sessionState struct {
	HelperPath  string `json:"helper_path"`
	Session     string `json:"session"`
	APIEndpoint string `json:"api_endpoint"`
}

// credentialsState is a credentials file reference: the file's absolute
// path, and the Datum API and token endpoint its credential was for when
// the user ran up. The daemon refuses the file once it names another API
// or token endpoint, until the user runs up with it again.
type credentialsState struct {
	Path        string `json:"path"`
	APIEndpoint string `json:"api_endpoint"`
	// TokenURI is empty in a state saved before the token endpoint was
	// fixed, or imported from a Rust state that names none. The daemon then
	// fixes the token endpoint of the first file it reads, and saves it.
	TokenURI string `json:"token_uri,omitempty"`
}

// configured reports whether the project has a way to read the API.
func (p *projectState) configured() bool { return p.Session != nil || p.Credentials != nil }

func (p *projectState) clone() *projectState {
	c := *p
	c.Networks = slices.Clone(p.Networks)
	c.Gateways = maps.Clone(p.Gateways)
	if p.Session != nil {
		session := *p.Session
		c.Session = &session
	}
	if p.Credentials != nil {
		credentials := *p.Credentials
		c.Credentials = &credentials
	}
	return &c
}

// store is the daemon's directory on disk. Everything in it is private to
// the user: directories 0700 and files 0600, as the Rust daemon keeps them.
//
//	DIR/daemon/.lock                           held while the daemon runs
//	DIR/daemon/connectd.json                   this daemon's state file
//	DIR/daemon/projects/PROJECT/connector.key  the Connector's device key
//	DIR/daemon/projects/PROJECT/rotated-token.BINDING.json
//	                                           a credential's rotated refresh token, one per credential
//	DIR/daemon/state.json                      the Rust daemon's state, read only
//	DIR/daemon/rust-import.json                which state.json was imported; see migrate.go
type store struct {
	dir  string // DIR/daemon
	lock *os.File
}

// openStore creates the directories, takes the lock and returns the store.
func openStore(stateDir string) (*store, error) {
	if stateDir == "" || !filepath.IsAbs(stateDir) {
		return nil, errors.New("daemon: the state directory must be an absolute path")
	}
	dir := filepath.Join(stateDir, "daemon")
	for _, d := range []string{stateDir, dir} {
		if err := privateDir(d); err != nil {
			return nil, err
		}
	}
	lock, err := lockFile(filepath.Join(dir, ".lock"))
	if err != nil {
		return nil, err
	}
	return &store{dir: dir, lock: lock}, nil
}

func (s *store) close() { s.lock.Close() }

func (s *store) statePath() string { return filepath.Join(s.dir, "connectd.json") }

// tokenCopyDir is the directory of the project's rotated refresh tokens,
// one copy per credential, when it reads the API with a credentials file.
// The daemon never writes the file itself. The project ID was checked to be
// one path component.
func (s *store) tokenCopyDir(project string) string {
	return filepath.Join(s.dir, "projects", project)
}

// privateDir creates a directory, with its parents, checks that it is the
// daemon user's and that only that user may write it, and makes it 0700.
func privateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("daemon: create %s: %w", dir, err)
	}
	if err := checkStateDir(dir); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("daemon: protect %s: %w", dir, err)
	}
	return nil
}

// load reads the state file. A missing file is an empty state.
func (s *store) load() (*fileState, error) {
	state := &fileState{Version: stateVersion, Projects: map[string]*projectState{}}
	path := s.statePath()
	data, err := readPrivate(path, 1<<20)
	if errors.Is(err, fs.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return nil, fmt.Errorf("daemon: read the state file: %w", err)
	}
	if err := json.Unmarshal(data, state); err != nil {
		return nil, fmt.Errorf("daemon: parse %s: %w", path, err)
	}
	if state.Version != stateVersion {
		return nil, fmt.Errorf("daemon: %s has unsupported state version %d", path, state.Version)
	}
	if state.Projects == nil {
		state.Projects = map[string]*projectState{}
	}
	for project, p := range state.Projects {
		if p == nil || !validComponent(project) {
			delete(state.Projects, project)
			continue
		}
		slices.Sort(p.Networks)
		p.Networks = slices.Compact(p.Networks)
	}
	return state, nil
}

// save replaces the state file in one step.
func (s *store) save(state *fileState) error {
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("daemon: encode the state file: %w", err)
	}
	if err := writePrivate(s.statePath(), append(data, '\n')); err != nil {
		return fmt.Errorf("daemon: write the state file: %w", err)
	}
	return nil
}

// readPrivate reads a regular file of at most limit bytes and makes it 0600
// first, as the Rust daemon does for every private file it opens.
func readPrivate(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("%s is not a regular file of at most %d bytes", path, limit)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}

// writePrivate writes data to a new 0600 file beside path and renames it
// over path, so a reader sees the old contents or the new, never a part.
func writePrivate(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := privateDir(dir); err != nil {
		return err
	}
	// CreateTemp makes the file 0600 before anything is written to it.
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync() // best effort: not every platform can sync a directory
		d.Close()
	}
	return nil
}

// validComponent reports whether name is safe as one path component.
func validComponent(name string) bool {
	return name != "" && name != "." && name != ".." && filepath.Base(name) == name &&
		!filepath.IsAbs(name) && filepath.VolumeName(name) == "" && len(name) <= 253
}

// connectorKey returns the project's Connector device key, creating one when
// the project has none.
//
// The key lives where the Rust daemon keeps it and in its format, the 32
// byte Ed25519 seed with nothing around it, so a device that the Rust daemon
// enrolled keeps its identity. Errors never include the file's contents.
func (s *store) connectorKey(project string) (ed25519.PrivateKey, error) {
	if !validComponent(project) {
		return nil, errors.New("daemon: the project ID is not usable as a directory name")
	}
	path := filepath.Join(s.dir, "projects", project, "connector.key")
	seed, err := readPrivate(path, ed25519.SeedSize)
	switch {
	case err == nil:
		if len(seed) != ed25519.SeedSize {
			return nil, errors.New("daemon: the project's Connector key has an invalid length")
		}
		return ed25519.NewKeyFromSeed(seed), nil
	case !errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("daemon: read the project's Connector key: %w", err)
	}
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, fmt.Errorf("daemon: generate a Connector key: %w", err)
	}
	if err := writePrivate(path, key.Seed()); err != nil {
		return nil, fmt.Errorf("daemon: save the project's Connector key: %w", err)
	}
	return key, nil
}

// rustConnectorName returns the Connector name the Rust daemon enrolled the
// project under, or "" when it left none. The Rust state file is only read.
func (s *store) rustConnectorName(project string) string {
	data, err := readFileLimited(filepath.Join(s.dir, "state.json"), 8<<20)
	if err != nil {
		return ""
	}
	var state struct {
		Projects map[string]struct {
			Connector *struct {
				Name string `json:"name"`
			} `json:"connector"`
		} `json:"projects"`
	}
	if json.Unmarshal(data, &state) != nil {
		return ""
	}
	if connector := state.Projects[project].Connector; connector != nil {
		return connector.Name
	}
	return ""
}

// readFileLimited reads a regular file of at most limit bytes and changes
// nothing about it.
func readFileLimited(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("%s is not a regular file of at most %d bytes", path, limit)
	}
	return os.ReadFile(path)
}
