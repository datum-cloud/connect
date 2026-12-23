// Package daemon is the core of connectd: the unprivileged process that
// holds the Connector key, reads the project's bindings and keeps each
// joined network attached through a managed gateway. It implements the
// local API's Backend.
//
// The daemon changes nothing on the host itself. For every network it opens
// a session with the root network helper, which creates the TUN interface
// and applies the address, routes and private DNS an administrator
// approved, and it runs a connect-go client on the interface the helper
// passes back.
//
// It writes to the control plane what the Rust daemon writes for a managed
// gateway: `up` creates the device's Connector, `join` its
// ConnectNetworkBinding, and `leave` deletes that binding only when asked to;
// a plain leave keeps it for the next join. It never creates
// a gateway or assigns an address.
package daemon

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"go.datum.net/connect-go"

	"go.datum.net/connect-daemon/internal/binding"
	"go.datum.net/connect-daemon/internal/helper"
	"go.datum.net/connect-daemon/internal/localapi"
	"go.datum.net/connect-daemon/internal/tunnel"
)

// Resolver reads one Connector's bindings from one project. A
// *binding.Resolver is one.
type Resolver interface {
	// Resolve reads the binding for a network into a Plan.
	Resolve(ctx context.Context, network string) (binding.Plan, error)
	// Watch reports the binding's Plan, then each change and withdrawal,
	// until ctx ends.
	Watch(ctx context.Context, network string, handle func(binding.Event)) error
	// Refresh asks a running Watch to read again now.
	Refresh()
	// Site reads the project's advertisements: the networks this
	// Connector advertises and the routes to other Connectors' networks
	// whose range lies inside vpc. A *binding.Resolver's error wraps
	// binding.ErrRefused when the API refuses the credential.
	Site(ctx context.Context, vpc []netip.Prefix) (*binding.Site, error)
}

// Helper is the root network helper as the daemon uses it.
type Helper interface {
	// Inspect returns the approvals the helper holds.
	Inspect(ctx context.Context) (helper.Status, error)
	// Open starts a session for the network with that interface. want is
	// the network's approval, for the administrator's policy to grant when
	// no exact approval covers it, or nil.
	Open(ctx context.Context, iface string, want *helper.Approval) (Session, error)
}

// Session is one open network at the helper: the TUN device and the means
// to configure its interface. A *helper.Session is one.
type Session interface {
	// Device is the TUN device to run the tunnel on.
	Device() connect.Device
	// Apply gives the interface a network's address, routes and MTU, and
	// sets up the approved private DNS.
	Apply(connect.Network) error
	// Clear removes what Apply set.
	Clear(connect.Network) error
	// Warning says what the last successful Apply left undone.
	Warning() string
	// Done is closed when the helper's connection ends.
	Done() <-chan struct{}
	// OpenSite opens the session's site router interface for the given
	// networks of this site and of other sites, inside the helper's
	// approval, and returns its device. Close closes the device.
	OpenSite(local, remote []netip.Prefix) (connect.Device, error)
	// Close ends the session. The helper then removes the interface.
	Close() error
}

// defaultJoinRefusedWait is how long, in all, a join waits while the gateway
// only refuses with a delay to wait.
const defaultJoinRefusedWait = 2 * time.Minute

// ControlPlane creates and removes the device's objects in one project. A
// *binding.Writer is one.
type ControlPlane interface {
	// EnsureConnector creates the Connector when it does not exist and
	// waits until it is Ready.
	EnsureConnector(ctx context.Context) (binding.ConnectorIdentity, error)
	// RefreshConnector waits until the existing Connector is Ready and
	// does not create it.
	RefreshConnector(ctx context.Context) (binding.ConnectorIdentity, error)
	// EnsureBinding creates the network's binding when it does not exist,
	// through the chosen gateway, and waits until it is Ready.
	EnsureBinding(ctx context.Context, network string, choice binding.GatewayChoice) (binding.Joined, error)
	// RemoveBinding deletes the network's binding and reports whether there
	// was one.
	RemoveBinding(ctx context.Context, network string) (bool, error)
	// Relocate re-chooses the Location the network's binding is served
	// from when it has no preference, or when the tunnel is down and the
	// Location is one this host cannot reach. served is the Location the
	// device attached to, or "".
	Relocate(ctx context.Context, network, served string, tunnelDown bool) (binding.Relocation, error)
	// Recovered says the network's tunnel came up: what Relocate counted
	// against its preference during the outage is forgotten.
	Recovered(network string)
	// WatchPlacements calls changed each time a Location of the gateway
	// becomes Ready, until ctx ends.
	WatchPlacements(ctx context.Context, gateway string, changed func()) error
}

// ResolverConfig is what a Resolver and a ControlPlane are built from at
// `up`.
type ResolverConfig struct {
	// Project is the project ID.
	Project string
	// Connector is the Connector's resource name.
	Connector string
	// PublicKey is the Connector's public key, the one its device key
	// tokens are signed for.
	PublicKey ed25519.PublicKey
	// HelperPath, Session and APIEndpoint are the datumctl login session
	// the plugin sent: the datumctl binary, the session's name and the
	// Datum API's URL.
	HelperPath  string
	Session     string
	APIEndpoint string
	// Tokens, when set, is the token source to read the API with instead
	// of the datumctl session: a credentials file's. The resolver and the
	// control plane share it, so a rotated refresh token is used once.
	Tokens binding.TokenSource
	// Logger receives the resolver's logs.
	Logger *slog.Logger
}

// Backoff bounds the wait between attempts to attach a network.
type Backoff struct {
	Initial time.Duration
	Max     time.Duration
}

// Options configures a Daemon. StateDir is required.
type Options struct {
	// StateDir is the daemon's private state directory; see DefaultStateDir.
	StateDir string
	// HelperSocket is the root helper's socket. Empty means the helper's
	// default socket for this user.
	HelperSocket string
	// Helper replaces the client of the helper at HelperSocket.
	Helper Helper
	// DefaultCredentialsFile is the credentials file `up` uses for a
	// project that has no way to read the API yet and names none, as the
	// Rust daemon's --credentials-file. Empty means none.
	DefaultCredentialsFile string
	// NewResolver replaces the resolver that reads the Datum API with a
	// datumctl login session.
	NewResolver func(ResolverConfig) (Resolver, error)
	// NewControlPlane replaces the writer that creates and deletes the
	// device's objects with a datumctl login session.
	NewControlPlane func(ResolverConfig) (ControlPlane, error)
	// RunTunnel replaces tunnel.Run.
	RunTunnel func(context.Context, tunnel.Config) error
	// UID is the user the helper's approvals are for. Zero means this
	// process's user.
	UID uint32
	// Backoff bounds the wait between attempts. Zero values mean 1 second
	// and 1 minute.
	Backoff Backoff
	// JoinWait is how long a join waits for the network to attach before
	// it answers with the attachment still connecting. Zero means 30
	// seconds.
	JoinWait time.Duration
	// JoinRefusedWait is the most a join waits, from its start, while the
	// gateway only refuses with a delay to wait, as it does while it
	// releases the device's previous admission. Zero means 2 minutes.
	JoinRefusedWait time.Duration
	// Logger receives the daemon's logs. Nil means slog.Default.
	Logger *slog.Logger
	// RustImportFailure is why importing the Rust daemon's state failed at
	// this start (see RustImportFailure), or empty. Every project's status
	// reports it until an up succeeds.
	RustImportFailure string

	// ForwardNetworks are the IPv4 networks behind this machine the
	// project network may reach through it, when the project advertises
	// them for this Connector. Empty makes the machine no site router.
	// SiteNetworks are the networks behind other Connectors this machine's
	// hosts in ForwardNetworks may reach. Both are the operator's, and the
	// helper's approval must cover them. They are the Rust daemon's
	// with_forward_networks and with_site_networks.
	ForwardNetworks []netip.Prefix
	SiteNetworks    []netip.Prefix
	// SiteInterval is how often a site router re-reads the project's
	// advertisements. Zero means 30 seconds.
	SiteInterval time.Duration
}

// Daemon is the daemon core. It is a localapi.Backend.
type Daemon struct {
	log          *slog.Logger
	store        *store
	helper       Helper
	helperSocket string
	newResolver  func(ResolverConfig) (Resolver, error)
	newControl   func(ResolverConfig) (ControlPlane, error)
	runTunnel    func(context.Context, tunnel.Config) error
	uid          uint32
	backoff      Backoff
	joinWait     time.Duration
	// joinRefusedWait is Options.JoinRefusedWait.
	joinRefusedWait time.Duration
	// attachmentStarted, when set, is called as a join starts an attachment.
	// Tests count attempts with it.
	attachmentStarted func()
	helperTimeout     time.Duration
	// defaultCredentials is Options.DefaultCredentialsFile.
	defaultCredentials string

	forwardNetworks []netip.Prefix
	siteNetworks    []netip.Prefix
	siteInterval    time.Duration

	// mutation serializes Up, Down, Join, Leave, Start and Close.
	mutation sync.Mutex

	// mu guards everything below. It is never held across a call to the
	// API, the helper or an attachment's stop.
	mu       sync.Mutex
	state    *fileState
	projects map[string]*project
	// claims maps a gateway authority to the attachment that holds this
	// device's session there.
	claims map[string]string
	// rustImportFailure is Options.RustImportFailure until an up succeeds.
	rustImportFailure string
	// ctx is the parent of every attachment. It is nil until Start.
	ctx    context.Context
	cancel context.CancelFunc
}

// project is one project's live state. Its saved intent is in Daemon.state.
type project struct {
	key      ed25519.PrivateKey
	resolver Resolver // nil while the project is down
	control  ControlPlane
	// tokens is the credentials file source the project reads the API
	// with, or nil when it uses a datumctl session.
	tokens *binding.FileTokenSource
	// attachments are the running attachments by network.
	attachments map[string]*attachment
	lastError   string
	lastStage   string
	// tokenURIUnsaved is why the token endpoint tokens fixed could not be
	// saved, while it is still unsaved; tokens tries again. Empty when
	// there is nothing to save.
	tokenURIUnsaved string
	// selectedBy is why the last join of each network in this run of the
	// daemon attached through its gateway. It is not saved: after a
	// restart the status leaves it out until the next join.
	selectedBy map[string]binding.GatewaySource
}

var _ localapi.Backend = (*Daemon)(nil)

// New opens the state directory, takes its lock and loads the saved intent.
// It starts nothing; Start does.
func New(options Options) (*Daemon, error) {
	st, err := openStore(options.StateDir)
	if err != nil {
		return nil, err
	}
	state, err := st.load()
	if err != nil {
		st.close()
		return nil, err
	}
	d := &Daemon{
		log:             options.Logger,
		store:           st,
		helper:          options.Helper,
		helperSocket:    options.HelperSocket,
		newResolver:     options.NewResolver,
		newControl:      options.NewControlPlane,
		runTunnel:       options.RunTunnel,
		uid:             options.UID,
		backoff:         options.Backoff,
		joinWait:        options.JoinWait,
		joinRefusedWait: options.JoinRefusedWait,
		helperTimeout:   30 * time.Second,
		state:           state,

		defaultCredentials: options.DefaultCredentialsFile,

		forwardNetworks: slices.Clone(options.ForwardNetworks),
		siteNetworks:    slices.Clone(options.SiteNetworks),
		siteInterval:    options.SiteInterval,
		projects:        map[string]*project{},
		claims:          map[string]string{},

		rustImportFailure: options.RustImportFailure,
	}
	if d.log == nil {
		d.log = slog.Default()
	}
	if d.uid == 0 {
		d.uid = uint32(os.Getuid())
	}
	if d.helperSocket == "" {
		d.helperSocket = helper.SocketPath(d.uid)
	}
	if d.helper == nil {
		d.helper = helperClient{&helper.Client{Socket: d.helperSocket}}
	}
	if d.newResolver == nil {
		d.newResolver = datumctlResolver
	}
	if d.newControl == nil {
		d.newControl = datumctlControlPlane
	}
	if d.runTunnel == nil {
		d.runTunnel = tunnel.Run
	}
	if d.backoff.Initial <= 0 {
		d.backoff.Initial = time.Second
	}
	if d.backoff.Max < d.backoff.Initial {
		d.backoff.Max = max(time.Minute, d.backoff.Initial)
	}
	if d.joinWait <= 0 {
		d.joinWait = 30 * time.Second
	}
	if d.joinRefusedWait <= 0 {
		d.joinRefusedWait = defaultJoinRefusedWait
	}
	if d.siteInterval <= 0 {
		d.siteInterval = siteInterval
	}
	// A project that was enrolled has a key. Load it so the status can name
	// the Connector while the project is down.
	for id, saved := range state.Projects {
		if saved.Connector == "" {
			continue
		}
		key, err := st.connectorKey(id)
		if err != nil {
			d.log.Error("could not load the project's Connector key", "project", id, "err", err)
			continue
		}
		d.project(id).key = key
	}
	return d, nil
}

// helperClient adapts *helper.Client to Helper.
type helperClient struct{ client *helper.Client }

func (h helperClient) Inspect(ctx context.Context) (helper.Status, error) {
	return h.client.Inspect(ctx)
}

func (h helperClient) Open(ctx context.Context, iface string, want *helper.Approval) (Session, error) {
	session, err := h.client.OpenNetwork(ctx, iface, want)
	if err != nil {
		return nil, err
	}
	return helperSession{session}, nil
}

// helperSession adapts *helper.Session to Session.
type helperSession struct{ *helper.Session }

func (s helperSession) OpenSite(local, remote []netip.Prefix) (connect.Device, error) {
	return s.Session.OpenSite(local, remote)
}

// datumctlResolver builds the resolver that reads the Datum API with tokens
// from a datumctl login session. It makes no request.
func datumctlResolver(cfg ResolverConfig) (Resolver, error) {
	tokens, err := tokenSource(cfg)
	if err != nil {
		return nil, err
	}
	return binding.New(binding.Config{
		APIURL:    cfg.APIEndpoint,
		Project:   cfg.Project,
		Connector: cfg.Connector,
		Tokens:    tokens,
		Logger:    cfg.Logger,
	})
}

// datumctlControlPlane builds the writer that creates and deletes the
// device's objects with tokens from a datumctl login session. It makes no
// request.
func datumctlControlPlane(cfg ResolverConfig) (ControlPlane, error) {
	tokens, err := tokenSource(cfg)
	if err != nil {
		return nil, err
	}
	return binding.NewWriter(binding.WriterConfig{
		APIURL:    cfg.APIEndpoint,
		Project:   cfg.Project,
		Connector: cfg.Connector,
		PublicKey: cfg.PublicKey,
		Tokens:    tokens,
		Logger:    cfg.Logger,
	})
}

// tokenSource is cfg.Tokens, or else a source for the datumctl session.
func tokenSource(cfg ResolverConfig) (binding.TokenSource, error) {
	if cfg.Tokens != nil {
		return cfg.Tokens, nil
	}
	return binding.NewHelperTokenSource(cfg.HelperPath, cfg.Session)
}

// projectConfig is the ResolverConfig of a project that reads the API with
// either a datumctl session or a credentials file, and the file's token
// source when it is one. It reads nothing.
func (d *Daemon) projectConfig(id, connector string, key ed25519.PrivateKey, session *sessionState, creds *credentialsState) (ResolverConfig, *binding.FileTokenSource, error) {
	cfg := ResolverConfig{
		Project: id, Connector: connector, PublicKey: key.Public().(ed25519.PublicKey),
		Logger: d.log.With("project", id),
	}
	if creds != nil {
		ref := *creds
		tokens, err := binding.NewFileTokenSource(binding.FileTokenConfig{
			Path: creds.Path, TokenCopyDir: d.store.tokenCopyDir(id), Project: id,
			APIEndpoint: creds.APIEndpoint, TokenURI: creds.TokenURI,
			PinTokenURI: func(tokenURI string) error { return d.pinTokenURI(id, ref, tokenURI) },
			Logger:      cfg.Logger,
		})
		if err != nil {
			return ResolverConfig{}, nil, err
		}
		cfg.APIEndpoint, cfg.Tokens = creds.APIEndpoint, tokens
		return cfg, tokens, nil
	}
	cfg.HelperPath, cfg.Session, cfg.APIEndpoint = session.HelperPath, session.Session, session.APIEndpoint
	return cfg, nil, nil
}

// pinTokenURI saves the token endpoint a credentials file source fixed for
// a project whose saved file reference has none, as one saved before the
// endpoint was fixed. It changes nothing when the project reads the API
// another way now, or its reference already names a token endpoint: only
// up replaces one. Its error is a save that failed, which the source tries
// again; until one works the project's status carries a notice. d.mu is
// not held.
func (d *Daemon) pinTokenURI(id string, creds credentialsState, tokenURI string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	unsaved := func(reason string) {
		if p := d.projects[id]; p != nil {
			p.tokenURIUnsaved = reason
		}
	}
	saved := d.saved(id)
	if saved == nil || saved.Credentials == nil || saved.Credentials.TokenURI != "" ||
		saved.Credentials.Path != creds.Path || saved.Credentials.APIEndpoint != creds.APIEndpoint {
		unsaved("")
		return nil
	}
	saved.Credentials.TokenURI = tokenURI
	if err := d.commit(id, saved); err != nil {
		d.log.Warn("could not save the token endpoint of the credentials file; trying again", "project", id, "err", err)
		unsaved(err.Error())
		return err
	}
	unsaved("")
	d.log.Info("saved the token endpoint of the credentials file", "project", id)
	return nil
}

// clients builds a project's Resolver and ControlPlane.
func (d *Daemon) clients(cfg ResolverConfig) (Resolver, ControlPlane, error) {
	resolver, err := d.newResolver(cfg)
	if err != nil {
		return nil, nil, err
	}
	control, err := d.newControl(cfg)
	if err != nil {
		return nil, nil, err
	}
	return resolver, control, nil
}

// Start brings back what was up when the daemon last stopped: every project
// the user left connected, and every network joined in it. A project that
// cannot be resumed reports why in its status and does not stop the others.
// Attachments run until ctx ends or Close is called.
func (d *Daemon) Start(ctx context.Context) {
	d.mutation.Lock()
	defer d.mutation.Unlock()
	d.mu.Lock()
	d.ctx, d.cancel = context.WithCancel(ctx)
	var resume []string
	for id, saved := range d.state.Projects {
		if saved.DesiredUp {
			resume = append(resume, id)
		}
	}
	d.mu.Unlock()
	slices.Sort(resume)
	for _, id := range resume {
		if err := d.resume(id); err != nil {
			d.log.Error("could not resume the project", "project", id, "err", err)
			d.mu.Lock()
			p := d.project(id)
			p.lastError, p.lastStage = err.Error(), "resume"
			d.mu.Unlock()
		}
	}
}

// Close stops every attachment, waits until the host holds nothing of them,
// and releases the state directory.
func (d *Daemon) Close() {
	d.mutation.Lock()
	defer d.mutation.Unlock()
	d.mu.Lock()
	if d.cancel != nil {
		d.cancel()
	}
	var all []*attachment
	for _, p := range d.projects {
		for _, a := range p.attachments {
			all = append(all, a)
		}
		p.attachments = map[string]*attachment{}
		p.resolver = nil
	}
	d.mu.Unlock()
	stopAll(all)
	d.store.close()
}

func stopAll(attachments []*attachment) {
	var wg sync.WaitGroup
	for _, a := range attachments {
		wg.Go(a.stop)
	}
	wg.Wait()
}

// project returns the live state of a project, creating it. d.mu is held.
func (d *Daemon) project(id string) *project {
	p := d.projects[id]
	if p == nil {
		p = &project{attachments: map[string]*attachment{}}
		d.projects[id] = p
	}
	return p
}

// saved returns a copy of a project's saved intent, or nil. d.mu is held.
func (d *Daemon) saved(id string) *projectState {
	if saved := d.state.Projects[id]; saved != nil {
		return saved.clone()
	}
	return nil
}

// commit writes a project's saved intent to disk and, once that worked,
// makes it the daemon's. d.mu is held.
func (d *Daemon) commit(id string, next *projectState) error {
	state := &fileState{Version: stateVersion, Projects: map[string]*projectState{}}
	for other, saved := range d.state.Projects {
		state.Projects[other] = saved
	}
	if next.Networks == nil {
		next.Networks = []string{}
	}
	state.Projects[id] = next
	if err := d.store.save(state); err != nil {
		return err
	}
	d.state = state
	return nil
}

// claim records that an attachment holds this device's session to a
// gateway. It reports the holder and false when another attachment does.
func (d *Daemon) claim(authority, id string) (string, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if holder, taken := d.claims[authority]; taken && holder != id {
		return holder, false
	}
	d.claims[authority] = id
	return id, true
}

func (d *Daemon) release(authority, id string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.claims[authority] == id {
		delete(d.claims, authority)
	}
}

// resume connects a project from its saved intent and starts its joined
// networks. The mutation lock is held.
func (d *Daemon) resume(id string) error {
	d.mu.Lock()
	saved := d.saved(id)
	d.mu.Unlock()
	if saved == nil || !saved.configured() || saved.Connector == "" {
		return errors.New("no login session or credentials file is saved for the project; run `datumctl connect up`")
	}
	key, err := d.store.connectorKey(id)
	if err != nil {
		return err
	}
	// The Rust daemon re-reads the Connector here. This one does not: a
	// restart without the network still reattaches, and each attachment's
	// watch withdraws a network whose binding the control plane removed.
	// A credentials file is read on first use, so one that is not in place
	// yet is read again on every attempt and its error is in the status.
	cfg, tokens, err := d.projectConfig(id, saved.Connector, key, saved.Session, saved.Credentials)
	if err != nil {
		return err
	}
	resolver, control, err := d.clients(cfg)
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	p := d.project(id)
	p.key, p.resolver, p.control, p.tokens = key, resolver, control, tokens
	p.lastError, p.lastStage, p.tokenURIUnsaved = "", "", ""
	for _, network := range saved.Networks {
		if p.attachments[network] == nil {
			p.attachments[network] = d.startAttachment(id, network, p, nil)
		}
	}
	return nil
}

// startAttachment starts the goroutine tree of one network. d.mu is held
// and the project is connected.
func (d *Daemon) startAttachment(id, network string, p *project, initial *binding.Plan) *attachment {
	parent := d.ctx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	iface := InterfaceName(id, network)
	a := &attachment{
		d:        d,
		project:  id,
		network:  network,
		iface:    iface,
		key:      p.key,
		resolver: p.resolver,
		control:  p.control,
		relocate: make(chan struct{}, 1),
		log:      d.log.With("project", id, "network", network, "interface", iface),
		cancel:   cancel,
		done:     make(chan struct{}),
		first:    make(chan struct{}),
		retry:    make(chan struct{}, 1),
	}
	a.st.plan = initial
	if d.attachmentStarted != nil {
		d.attachmentStarted()
	}
	go a.run(ctx, initial)
	return a
}

// stopProject stops every attachment of a project and waits for them. The
// mutation lock is held and d.mu is not.
func (d *Daemon) stopProject(id string) {
	d.mu.Lock()
	p := d.project(id)
	var running []*attachment
	for _, a := range p.attachments {
		running = append(running, a)
	}
	p.attachments = map[string]*attachment{}
	d.mu.Unlock()
	stopAll(running)
}

// Up connects the device to a project: it records the project, the
// Connector's name and the datumctl login session to read the API with, and
// starts the project's joined networks.
//
// It mirrors the Rust daemon's up handler where a managed gateway is
// concerned. "oidc" binds the caller's session, "stored" reuses the saved
// one, and "auto" reuses the saved one or else binds the caller's. Importing
// a credentials file is not supported.
//
// A device that is not enrolled yet is enrolled: the Connector is created
// with this device's public key unless it exists with that key already, and
// Up waits until it is Ready. An enrolled device's Connector is only read,
// so a Connector an administrator deleted stays deleted. A Connector of the
// name with another key is a conflict, and nothing is adopted.
func (d *Daemon) Up(ctx context.Context, request localapi.UpRequest) (localapi.ProjectStatus, error) {
	d.mutation.Lock()
	defer d.mutation.Unlock()
	id := request.Project
	if !validComponent(id) {
		return localapi.ProjectStatus{}, localapi.NewError(http.StatusBadRequest, "", "invalid project")
	}
	d.mu.Lock()
	saved := d.saved(id)
	d.mu.Unlock()
	if saved == nil {
		saved = &projectState{}
	}

	session, creds, err := d.upAuthentication(id, request, saved)
	if err != nil {
		return localapi.ProjectStatus{}, err
	}

	key, err := d.store.connectorKey(id)
	if err != nil {
		return localapi.ProjectStatus{}, d.projectError(id, "enrollment", err)
	}
	// A device is enrolled once this daemon or the Rust daemon has saved its
	// Connector's name. It keeps that name: the Rust daemon refuses to rename
	// an enrolled Connector. A saved name without a UID, as an earlier build
	// or an import without one leaves it, is enrolled too: the Connector is
	// only re-read, so one an administrator deleted is not created again, and
	// its UID is taken only from a Connector that holds this device's public
	// key (RefreshConnector refuses any other).
	rustName := d.store.rustConnectorName(id)
	enrolled := saved.Connector != ""
	switch {
	case enrolled:
	case rustName != "" && (saved.Connector == "" || saved.Connector == rustName):
		// Unset, or imported from the Rust state (ImportRustState).
		enrolled = true
		saved.Connector = rustName
	}
	if enrolled && request.Name != "" && request.Name != saved.Connector {
		return localapi.ProjectStatus{}, localapi.NewError(http.StatusConflict, "",
			fmt.Sprintf("This device is already enrolled as %s. Renaming an enrolled Connector is not supported; omit --name to reconnect.", saved.Connector))
	}
	// The name the user gives wins. Otherwise the device keeps the name it
	// has. A device that never had one takes the plugin's hint, a name made
	// from the hostname, and else the name its key derives.
	connector := request.Name
	if connector == "" {
		connector = saved.Connector
	}
	if connector == "" {
		connector = request.NameHint
	}
	if connector == "" {
		connector = binding.ConnectorName(key.Public().(ed25519.PublicKey))
	}
	cfg, tokens, err := d.projectConfig(id, connector, key, session, creds)
	if err != nil {
		d.projectError(id, "credentials", err)
		return localapi.ProjectStatus{}, localapi.NewError(http.StatusBadRequest, "", err.Error())
	}
	if creds != nil && saved.Credentials != nil && *saved.Credentials == *creds {
		// The same file again: keep the running source, so one source
		// exchanges the file and its status is the one reported.
		d.mu.Lock()
		if p := d.projects[id]; p != nil && p.tokens != nil {
			cfg.Tokens, tokens = p.tokens, p.tokens
		}
		d.mu.Unlock()
	}
	resolver, control, err := d.clients(cfg)
	if err != nil {
		d.projectError(id, "enrollment", err)
		return localapi.ProjectStatus{}, localapi.NewError(http.StatusBadRequest, "", err.Error())
	}
	if tokens != nil {
		// The first exchange, before anything is created: a file the token
		// endpoint refuses fails here with its own message.
		tokens.Retry()
		if _, err := tokens.Token(ctx); err != nil {
			d.projectError(id, "credentials", err)
			return localapi.ProjectStatus{}, credentialsError(err)
		}
	}

	var identity binding.ConnectorIdentity
	if enrolled {
		identity, err = control.RefreshConnector(ctx)
	} else {
		identity, err = control.EnsureConnector(ctx)
	}
	if err != nil {
		d.projectError(id, "enrollment", err)
		return localapi.ProjectStatus{}, upError(id, connector, enrolled, err)
	}
	if identity.Name != connector {
		err := localapi.NewError(http.StatusConflict, "", "persisted Connector identity no longer matches the control plane")
		return localapi.ProjectStatus{}, d.projectError(id, "enrollment", err)
	}

	if creds != nil && creds.TokenURI == "" && tokens != nil {
		// A file reference saved before the token endpoint was fixed: the
		// source fixed the one of the file it just exchanged, so save that.
		creds.TokenURI = tokens.TokenURI()
	}
	d.mu.Lock()
	p := d.project(id)
	unchanged := p.resolver != nil && saved.Connector == connector && sameAuthentication(saved, session, creds)
	next := saved.clone()
	next.DesiredUp, next.Connector, next.ConnectorUID, next.Session, next.Credentials = true, connector, identity.UID, session, creds
	err = d.commit(id, next)
	d.mu.Unlock()
	if err != nil {
		return localapi.ProjectStatus{}, d.projectError(id, "enrollment", err)
	}
	if !unchanged {
		// A new identity or login: nothing running may keep the old one.
		d.stopProject(id)
	}
	// Only now, with the new authentication saved and the old source
	// stopped, are the other credentials' rotated tokens of no use: an up
	// that failed before this point leaves them, so the saved credential
	// still has its copy after a restart.
	switch {
	case creds == nil && saved.Credentials != nil:
		// The project reads the API with a login session now.
		if err := binding.RemoveTokenCopies(d.store.tokenCopyDir(id)); err != nil {
			d.log.Warn("could not remove the rotated refresh token copies", "project", id, "err", err)
		}
	case tokens != nil:
		if err := tokens.RemoveOtherCopies(); err != nil {
			d.log.Warn("could not remove the rotated refresh tokens of other credentials", "project", id, "err", err)
		}
	}
	d.mu.Lock()
	p.key = key
	if !unchanged {
		p.resolver, p.control, p.tokens = resolver, control, tokens
		p.tokenURIUnsaved = ""
	}
	p.lastError, p.lastStage = "", ""
	// An up is how the user takes the device over after a failed import:
	// it saves this daemon's own state, which from then on wins over Rust
	// state that was never imported.
	if d.rustImportFailure != "" {
		d.log.Info("an up succeeded; status no longer reports the failed import of the Rust daemon's state")
		d.rustImportFailure = ""
	}
	for _, network := range next.Networks {
		if p.attachments[network] == nil {
			p.attachments[network] = d.startAttachment(id, network, p, nil)
		}
	}
	d.mu.Unlock()
	d.log.Info("project up", "project", id, "connector", connector, "networks", len(next.Networks))
	return d.Status(ctx, id)
}

// upAuthentication picks how the project reads the API, by the Rust up
// handler's rules:
//
//   - A credentials file the request names is used, with auth "auto" only.
//   - Otherwise the daemon's default credentials file is used, when the
//     project has no saved login or file yet and auth is "auto".
//   - "oidc" binds the caller's datumctl session, replacing a saved file.
//   - "stored" reuses what is saved; "auto" reuses it, or else binds the
//     caller's session.
//
// A file is checked here, so a file the daemon cannot use is refused before
// anything is saved. Only its path, API endpoint and token endpoint are
// kept.
func (d *Daemon) upAuthentication(id string, request localapi.UpRequest, saved *projectState) (*sessionState, *credentialsState, error) {
	source := request.CredentialsFile
	if source == "" && request.Auth == "auto" && !saved.configured() {
		source = d.defaultCredentials
	}
	if source != "" {
		if request.Auth != "auto" {
			return nil, nil, localapi.NewError(http.StatusBadRequest, "", "--credentials-file cannot be combined with --auth oidc or stored")
		}
		creds, err := binding.LoadCredentialsFile(source)
		if err != nil {
			d.projectError(id, "credentials", err)
			return nil, nil, localapi.NewError(http.StatusBadRequest, "", strings.TrimPrefix(err.Error(), "binding: "))
		}
		if creds.ProjectID != id {
			err := localapi.NewError(http.StatusBadRequest, "",
				fmt.Sprintf("The credentials file is for project %s, not %s.", creds.ProjectID, id))
			return nil, nil, d.projectError(id, "credentials", err)
		}
		return nil, &credentialsState{Path: source, APIEndpoint: creds.APIEndpoint, TokenURI: creds.TokenURI}, nil
	}
	offered := request.Session
	switch {
	case request.Auth == "oidc" && offered == nil:
		return nil, nil, localapi.NewError(http.StatusBadRequest, localapi.CodeCredentialsRequired,
			"Run `datumctl login`, then `datumctl connect up` through datumctl to select a login session.")
	case request.Auth == "oidc", request.Auth != "stored" && !saved.configured() && offered != nil:
		return &sessionState{HelperPath: offered.HelperPath, Session: offered.Session, APIEndpoint: offered.APIEndpoint}, nil, nil
	case saved.configured():
		return saved.Session, saved.Credentials, nil
	}
	return nil, nil, localapi.NewError(http.StatusBadRequest, localapi.CodeCredentialsRequired,
		"No authentication is configured. Run `datumctl login`, then `datumctl connect up`. For unattended use, pass --credentials-file PATH.")
}

// sameAuthentication reports whether the project already reads the API
// with that session or file.
func sameAuthentication(saved *projectState, session *sessionState, creds *credentialsState) bool {
	switch {
	case session != nil:
		return saved.Session != nil && *saved.Session == *session
	case creds != nil:
		return saved.Credentials != nil && *saved.Credentials == *creds
	}
	return false
}

// projectError records a project's failure for its status and returns it.
func (d *Daemon) projectError(id, stage string, err error) error {
	d.mu.Lock()
	p := d.project(id)
	p.lastError, p.lastStage = err.Error(), stage
	d.mu.Unlock()
	return err
}

// Down disconnects a project: every attachment is stopped and its network
// removed from the host. The joined networks stay saved, as the Rust daemon
// keeps them, so the next Up attaches them again.
func (d *Daemon) Down(ctx context.Context, id string) (localapi.ProjectStatus, error) {
	d.mutation.Lock()
	defer d.mutation.Unlock()
	d.mu.Lock()
	saved := d.saved(id)
	var err error
	if saved != nil && saved.DesiredUp {
		saved.DesiredUp = false
		err = d.commit(id, saved)
	}
	d.mu.Unlock()
	if err != nil {
		return localapi.ProjectStatus{}, d.projectError(id, "down", err)
	}
	if saved != nil {
		d.stopProject(id)
		d.mu.Lock()
		d.project(id).resolver = nil
		d.mu.Unlock()
		d.log.Info("project down", "project", id)
	}
	return d.Status(ctx, id)
}

// connection is what a request needs from a connected project.
type connection struct {
	resolver  Resolver
	control   ControlPlane
	connector string
}

// connected returns what a request needs from a connected project, or the
// API error that says why the project is not usable.
func (d *Daemon) connected(id string) (connection, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	saved := d.state.Projects[id]
	if saved == nil {
		return connection{}, localapi.ProjectNotConfigured()
	}
	p := d.project(id)
	if p.resolver == nil || p.control == nil {
		return connection{}, localapi.ProjectDown()
	}
	return connection{resolver: p.resolver, control: p.control, connector: saved.Connector}, nil
}

// ensureBinding creates the network's binding when it does not exist and
// waits until it is Ready, as the Rust daemon does before it reads a
// managed network's plan.
//
// A new binding attaches through gateway when it is set: the user chose it
// for this join, and a gateway that cannot serve the network is an error.
// Otherwise it attaches through the gateway saved for the network, when
// that still serves it, or the project's only managed gateway for it. The
// gateway the binding names is then saved, so a later join after a leave,
// a restart or an upgrade uses it without asking again.
//
// measure is whether the call asks for the nearest location of the gateway,
// which may change the binding. Only a join does: the setup plan changes
// nothing.
func (d *Daemon) ensureBinding(ctx context.Context, id, network, gateway string, create, measure bool, c connection) error {
	choice := binding.GatewayChoice{Name: gateway, Explicit: gateway != "", Create: create, NoMeasure: !measure}
	if gateway == "" {
		d.mu.Lock()
		if saved := d.state.Projects[id]; saved != nil {
			choice.Name = saved.Gateways[network]
		}
		d.mu.Unlock()
	}
	joined, err := c.control.EnsureBinding(ctx, network, choice)
	if err != nil {
		return controlError(id, network, c.connector, err)
	}
	if joined.Created {
		d.log.Info("created the network's binding", "project", id, "network", network, "binding", joined.Binding, "gateway", joined.Gateway,
			"preferred_location", joined.PreferredLocation, "selected_by", string(joined.GatewaySource))
	} else {
		d.log.Info("the network's binding is ready", "project", id, "network", network, "binding", joined.Binding, "gateway", joined.Gateway,
			"preferred_location", joined.PreferredLocation, "selected_by", string(joined.GatewaySource))
	}
	d.rememberGateway(id, network, joined.Gateway)
	if joined.GatewaySource != "" {
		d.mu.Lock()
		p := d.project(id)
		if p.selectedBy == nil {
			p.selectedBy = map[string]binding.GatewaySource{}
		}
		p.selectedBy[network] = joined.GatewaySource
		d.mu.Unlock()
	}
	return nil
}

// selectedBy returns why the network's last join in this run picked its
// gateway, or "" when no join did.
func (d *Daemon) selectedBy(id, network string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if p := d.projects[id]; p != nil {
		return string(p.selectedBy[network])
	}
	return ""
}

// rememberGateway saves the gateway the network's binding names, so that a
// binding created for the network again uses it. A failure to save is
// logged: the binding exists, and the next join saves it again.
func (d *Daemon) rememberGateway(id, network, gateway string) {
	if gateway == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	saved := d.saved(id)
	if saved == nil || saved.Gateways[network] == gateway {
		return
	}
	if saved.Gateways == nil {
		saved.Gateways = map[string]string{}
	}
	saved.Gateways[network] = gateway
	if err := d.commit(id, saved); err != nil {
		d.log.Warn("could not save the network's gateway", "project", id, "network", network, "gateway", gateway, "err", err)
	}
}

// Setup reports what joining the network installs and what approval the
// root helper needs for it: the interface name, the assigned prefix, the
// routes, the MTU and the private DNS. The plan's HelperApproval is that
// approval as the document `connect-network-helper approve` reads, and its
// ApprovalAction says whether the helper already holds it.
//
// Like the Rust daemon's setup, it first makes sure the network's binding
// exists and is Ready, because the plan is read from the binding's status.
// It changes nothing on the host.
func (d *Daemon) Setup(ctx context.Context, id, network, gateway string) (localapi.SetupPlan, error) {
	c, err := d.connected(id)
	if err != nil {
		return localapi.SetupPlan{}, err
	}
	if err := d.ensureBinding(ctx, id, network, gateway, false, false, c); err != nil {
		return localapi.SetupPlan{}, err
	}
	plan, err := c.resolver.Resolve(ctx, network)
	if err != nil {
		return localapi.SetupPlan{}, resolveError(id, network, c.connector, err)
	}
	status, inspectErr := d.helper.Inspect(ctx)
	return setupPlan(InterfaceName(id, network), plan, d.forwardNetworks, d.siteNetworks, d.uid, d.helperSocket, status, inspectErr)
}

// Join attaches the device to a network. It first creates the network's
// binding through the project's managed gateway, unless it exists, and waits
// until the control plane makes it Ready. When the helper holds no approval
// that covers the network, Join then returns localapi.SetupRequired and
// changes nothing on the host. The binding stays, as the Rust daemon leaves
// it, so the join after the approval finds it.
//
// Otherwise it saves the intent to stay attached, starts the attachment and
// waits for it to come up. An attachment that fails its first attempt is
// taken back, intent included, and Join returns why. One that is still
// connecting after Options.JoinWait is left running and reported as it is.
// The answer says why the gateway was picked when this run of the daemon
// joined the network (see selectedBy).
func (d *Daemon) Join(ctx context.Context, id, network string, options localapi.JoinOptions) (localapi.Network, error) {
	n, err := d.join(ctx, id, network, options)
	if err == nil {
		n.GatewaySelectedBy = d.selectedBy(id, network)
	}
	return n, err
}

func (d *Daemon) join(ctx context.Context, id, network string, options localapi.JoinOptions) (localapi.Network, error) {
	interactive := options.Interactive
	d.mutation.Lock()
	defer d.mutation.Unlock()
	c, err := d.connected(id)
	if err != nil {
		return localapi.Network{}, err
	}
	d.mu.Lock()
	running := d.project(id).attachments[network]
	d.mu.Unlock()
	if running != nil {
		// A gateway named on the join of an attached network must be the
		// one its binding names: the binding is read, and a different
		// gateway is the same 409 a join after a plain leave answers.
		if options.Gateway != "" {
			if err := d.ensureBinding(ctx, id, network, options.Gateway, options.CreateGateway, true, c); err != nil {
				return localapi.Network{}, err
			}
		}
		before := running.snapshot().attempts
		moving, err := d.helperReady(ctx, running, interactive)
		if err != nil {
			return localapi.Network{}, err
		}
		if moving {
			d.awaitMove(ctx, running)
		}
		if err := d.awaitRejoin(ctx, network, running, before); err != nil {
			return localapi.Network{}, err
		}
		return running.status(), nil
	}

	if err := d.ensureBinding(ctx, id, network, options.Gateway, options.CreateGateway, true, c); err != nil {
		return localapi.Network{}, err
	}
	plan, err := c.resolver.Resolve(ctx, network)
	if err != nil {
		return localapi.Network{}, resolveError(id, network, c.connector, err)
	}
	iface := InterfaceName(id, network)
	want, err := approvalFor(iface, plan, d.forwardNetworks, d.siteNetworks)
	if err != nil {
		return localapi.Network{}, localapi.NewError(http.StatusBadRequest, "",
			fmt.Sprintf("Network %s cannot be approved for the network helper: %v", network, err))
	}
	status, err := d.helper.Inspect(ctx)
	if err != nil {
		d.log.Warn("the network helper cannot be inspected", "err", err)
		return localapi.Network{}, localapi.SetupRequired()
	}
	// A caller that can walk an administrator through an approval is told
	// when the approved DNS or site routing is not the plan's. A script
	// joins anyway, and the host then gets whatever DNS the approval holds,
	// or none, and the attachment reports why site routing is off.
	if !joinApproved(status, want, interactive) {
		return localapi.Network{}, localapi.SetupRequired()
	}

	d.mu.Lock()
	had := slices.Contains(d.saved(id).Networks, network)
	d.mu.Unlock()
	a, err := d.beginJoin(id, network, plan, had)
	if err != nil {
		return localapi.Network{}, err
	}

	// One timer bounds the first attempt and the one retry together.
	wait := time.NewTimer(d.joinWait)
	defer wait.Stop()
	deadline := time.Now().Add(d.joinWait)
	retried := false
	waitC := wait.C
	// refusedC fires at the end of the longer wait, which starts when the
	// first wait ends while the gateway only refuses with a delay to wait.
	var refusedC <-chan time.Time
	for {
		// Ask for the state's changes before reading it, so none is missed.
		changed := a.changes()
		if s := a.snapshot(); s.phase == phaseDown && s.refusal == refusalDefinitive {
			d.takeBack(id, network, a, had)
			return localapi.Network{}, localapi.NewError(http.StatusBadGateway, "",
				fmt.Sprintf("Could not attach to network %s: the gateway refused it: %s", network, s.err))
		} else if refusedC != nil && s.unreachable != "" {
			// The gateway cannot be reached from this host: no waiting
			// helps, and the answer says so.
			return d.joinUnfinished(id, network, a, had)
		}
		select {
		case <-a.first:
		case <-changed:
			continue
		case <-waitC:
			s := a.snapshot()
			if s.phase != phaseDown || s.refusal != refusalRetryable {
				return d.joinUnfinished(id, network, a, had)
			}
			// Waiting is what the gateway asked for: go on, up to a known
			// deadline, and wake on the attachment's changes.
			d.log.Info("the gateway is still releasing a previous admission of this device; the join keeps waiting",
				"network", network, "retry_after", s.refusedFor, "err", s.err)
			refused := time.NewTimer(max(d.joinRefusedWait-d.joinWait, 0))
			defer refused.Stop()
			refusedC = refused.C
			waitC = nil
			continue
		case <-refusedC:
			return d.joinRefused(id, network, a, had)
		case <-ctx.Done():
			return d.joinUnfinished(id, network, a, had)
		}
		first := a.firstState
		if first.phase == phaseAttached {
			return a.status(), nil
		}
		// The first attempt failed. Take the join back so that a failed
		// join leaves nothing behind, as the Rust daemon does.
		d.takeBack(id, network, a, had)
		if first.phase.blocked() {
			return localapi.Network{}, localapi.SetupRequired()
		}
		failure := localapi.NewError(http.StatusBadGateway, "",
			fmt.Sprintf("Could not attach to network %s: %s", network, first.err))
		if retried || !errors.Is(first.cause, tunnel.ErrRouteNotAllowed) && !errors.Is(first.cause, helper.ErrRefused) {
			return localapi.Network{}, failure
		}

		// The gateway or the helper refused the plan. The control plane may
		// have changed the binding since it was read, for example by adding
		// the private DNS resolver after the approval was made. Read it
		// once more, fresh: when the plan changed, that is the reason for
		// the refusal and the join can follow it. When it did not, the
		// refusal is the gateway's and stays an error.
		// The read and the helper check spend what is left of the join's
		// time, so a refused join never takes much longer than the wait.
		retried = true
		retryCtx, cancel := context.WithDeadline(ctx, deadline)
		defer cancel()
		next, err := c.resolver.Resolve(retryCtx, network)
		if err != nil {
			d.log.Warn("the binding could not be read again after a refusal", "network", network, "err", err)
			return localapi.Network{}, failure
		}
		if !planChanged(plan, next) {
			return localapi.Network{}, failure
		}
		d.log.Info("the binding's plan changed during the join; trying again", "network", network)
		want, err := approvalFor(iface, next, d.forwardNetworks, d.siteNetworks)
		if err != nil {
			return localapi.Network{}, localapi.NewError(http.StatusBadRequest, "",
				fmt.Sprintf("Network %s cannot be approved for the network helper: %v", network, err))
		}
		status, err := d.helper.Inspect(retryCtx)
		if err != nil {
			d.log.Warn("the network helper cannot be inspected after a refused first attempt",
				"network", network, "err", err, "refusal", first.err)
			return localapi.Network{}, localapi.SetupRequired()
		}
		if !joinApproved(status, want, interactive) {
			// The approval does not cover the new plan: the caller runs
			// setup again, shows the widened approval and joins again.
			return localapi.Network{}, localapi.SetupRequired()
		}
		plan = next
		if a, err = d.beginJoin(id, network, plan, had); err != nil {
			return localapi.Network{}, err
		}
	}
}

// planChanged reports whether the control plane changed what a join needs
// to be approved: the policy revision, the routes, the address or the
// private DNS.
func planChanged(old, next binding.Plan) bool {
	return !old.SameAttachment(next) || !reflect.DeepEqual(old.DNS, next.DNS)
}

// beginJoin records the intent to attach to a network, unless it is
// recorded already, and starts its attachment with plan.
func (d *Daemon) beginJoin(id, network string, plan binding.Plan, had bool) (*attachment, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !had {
		saved := d.saved(id)
		saved.Networks = append(saved.Networks, network)
		slices.Sort(saved.Networks)
		if err := d.commit(id, saved); err != nil {
			return nil, err
		}
	}
	p := d.project(id)
	a := d.startAttachment(id, network, p, &plan)
	p.attachments[network] = a
	return a, nil
}

// takeBack stops the attachment of a join whose first attempt failed and
// forgets the intent the join recorded.
func (d *Daemon) takeBack(id, network string, a *attachment, had bool) {
	d.mu.Lock()
	p := d.project(id)
	if p.attachments[network] == a {
		delete(p.attachments, network)
	}
	if !had {
		saved := d.saved(id)
		saved.Networks = slices.DeleteFunc(saved.Networks, func(n string) bool { return n == network })
		if err := d.commit(id, saved); err != nil {
			d.log.Error("could not clear the intent of a failed join", "network", network, "err", err)
		}
	}
	d.mu.Unlock()
	a.stop()
}

// joinUnfinished answers a join whose wait ended before the first attempt
// had an outcome. While the session is still being set up that is success:
// the attachment goes on in the background. When the tunnel has been trying
// and is down, the gateway could not be attached to in the time, and a join
// that says so is better than one that exits 0 on a network that carries
// nothing: the join is taken back like one whose first attempt failed. The
// error says when the gateway cannot be reached from this host.
func (d *Daemon) joinUnfinished(id, network string, a *attachment, had bool) (localapi.Network, error) {
	s := a.snapshot()
	if s.phase != phaseDown {
		return a.status(), nil
	}
	d.takeBack(id, network, a, had)
	if s.unreachable != "" {
		return localapi.Network{}, localapi.NewError(http.StatusBadGateway, "", fmt.Sprintf(
			"Could not attach to network %s: %s. The gateway is not reachable from this host; check this host's network and DNS, then run the join again",
			network, s.unreachable))
	}
	return localapi.Network{}, localapi.NewError(http.StatusBadGateway, "",
		fmt.Sprintf("Could not attach to network %s: %s", network, s.err))
}

// joinRefused answers a join whose longer wait ended with the gateway still
// refusing with a delay to wait. It names the reason.
func (d *Daemon) joinRefused(id, network string, a *attachment, had bool) (localapi.Network, error) {
	s := a.snapshot()
	if s.phase != phaseDown {
		return d.joinUnfinished(id, network, a, had)
	}
	if s.refusal != refusalRetryable {
		// The refusals gave way to another failure and no attempt since
		// attached: the longer wait ends with that one.
		return d.joinUnfinished(id, network, a, had)
	}
	d.takeBack(id, network, a, had)
	return localapi.Network{}, localapi.NewError(http.StatusBadGateway, "", fmt.Sprintf(
		"Could not attach to network %s: the gateway is still releasing a previous admission of this device and kept refusing it for %s (%s). Run the join again in a minute",
		network, d.joinRefusedWait.Round(time.Second), s.err))
}

// helperReady is the check a join of a network that is already joined
// makes. An attachment that waits for the helper, because the helper is
// not installed, not running, too old or holds no approval that covers the
// plan, or whose binding moved to a network the helper holds no approval
// for, answers localapi.SetupRequired as a first join does, so the plugin
// walks the administrator through the setup. Once the helper is ready the
// attachment is told to try again at once. moving reports that the
// attachment will now make a move that waited for the approval.
func (d *Daemon) helperReady(ctx context.Context, a *attachment, interactive bool) (moving bool, err error) {
	s := a.snapshot()
	if s.pending != nil {
		// The binding moved and the attachment waits for an approval of
		// the new network: the setup is for that one.
		s.plan = s.pending
	} else if !s.phase.blocked() {
		// An attached session may wait for an approval of private DNS, which
		// no binding event announces.
		a.wake()
		return false, nil
	}
	status, err := d.helper.Inspect(ctx)
	if err != nil {
		d.log.Warn("the network helper cannot be inspected", "err", err)
		return false, localapi.SetupRequired()
	}
	approved := false
	if s.plan != nil {
		want, err := approvalFor(a.iface, *s.plan, d.forwardNetworks, d.siteNetworks)
		if err == nil && !joinApproved(status, want, interactive) {
			return false, localapi.SetupRequired()
		}
		approved = err == nil
	}
	a.wake()
	// Only an approval the attachment can see makes a waiting move happen.
	return s.pending != nil && approved, nil
}

// awaitRejoin waits, up to Options.JoinWait, for the attempt a join of an
// attached network woke to have an outcome, so that a network the helper or
// the gateway refuses is not reported as reconnecting with its routes in
// place. before is the attachment's failed attempts when the join began. A
// failure after it is the join's error. Unlike a first join, the
// attachment and its saved intent stay: the network was joined earlier, and
// the attachment goes on trying. An attempt that is still going at the end
// of the wait is reported as it is.
func (d *Daemon) awaitRejoin(ctx context.Context, network string, a *attachment, before uint64) error {
	wait := time.NewTimer(d.joinWait)
	defer wait.Stop()
	for {
		changed := a.changes()
		s := a.snapshot()
		switch {
		case s.phase == phaseAttached || s.phase == phaseWithdrawn:
			return nil
		case s.attempts > before && s.phase.blocked():
			return localapi.SetupRequired()
		case s.attempts > before && s.phase == phaseDown:
			return localapi.NewError(http.StatusBadGateway, "",
				fmt.Sprintf("Could not attach to network %s: %s", network, s.err))
		}
		select {
		case <-changed:
		case <-wait.C:
			return nil
		case <-ctx.Done():
			return nil
		}
	}
}

// awaitMove waits, up to Options.JoinWait, for an attachment whose move
// waited for an approval to make it, so a join after the approval reports
// the new location rather than the old one.
func (d *Daemon) awaitMove(ctx context.Context, a *attachment) {
	if a.snapshot().pending == nil {
		return
	}
	wait := time.NewTimer(d.joinWait)
	defer wait.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-wait.C:
			return
		case <-tick.C:
			if s := a.snapshot(); s.pending == nil && s.phase != phaseAttaching {
				return
			}
		}
	}
}

// Leave detaches the device from a network: the intent is forgotten first,
// so a restart cannot attach again, and then the attachment is stopped and
// its interface, routes and DNS are removed. The network's
// ConnectNetworkBinding stays in the control plane, so a later join reuses
// it without creating anything; the Rust daemon deletes it on every leave.
// The result's BindingKept says so when a binding is known to remain: the
// attachment had read one the control plane had not withdrawn or, when
// there was no attachment or it had read none yet, the connected project's
// control plane still has one.
//
// With options.RemoveBinding, and while the project is connected, the
// binding is then deleted, preconditioned on the UID and resourceVersion it
// was read with. That order is the Rust daemon's: a failed delete never
// leaves traffic flowing. A delete that fails, or cannot be tried while the
// project is down, leaves the local leave standing; the result's
// BindingNotRemoved says why the binding stayed.
func (d *Daemon) Leave(ctx context.Context, id, network string, options localapi.LeaveOptions) (localapi.LeaveResult, error) {
	d.mutation.Lock()
	defer d.mutation.Unlock()
	d.mu.Lock()
	saved := d.saved(id)
	had := saved != nil && slices.Contains(saved.Networks, network)
	var err error
	if had {
		saved.Networks = slices.DeleteFunc(saved.Networks, func(n string) bool { return n == network })
		err = d.commit(id, saved)
	}
	var a *attachment
	var control ControlPlane
	var resolver Resolver
	connector := ""
	if err == nil {
		if p := d.projects[id]; p != nil {
			a = p.attachments[network]
			delete(p.attachments, network)
			if p.resolver != nil {
				control, resolver = p.control, p.resolver
			}
		}
		if saved != nil {
			connector = saved.Connector
		}
	}
	d.mu.Unlock()
	if err != nil {
		return localapi.LeaveResult{}, err
	}
	result := localapi.LeaveResult{IntentCleared: had}
	read := false
	if a != nil {
		// The binding the attachment last read, unless the control plane
		// withdrew it, is what a plain leave keeps.
		snap := a.snapshot()
		read = snap.plan != nil
		result.BindingKept = !options.RemoveBinding && read && snap.phase != phaseWithdrawn
		a.stop()
	}
	if !options.RemoveBinding && !read && resolver != nil {
		// No attachment read the binding: the project was not attached to
		// the network, or had not got that far. Ask the control plane.
		result.BindingKept = d.bindingRemains(ctx, resolver, id, network)
	}
	if options.RemoveBinding {
		if control == nil {
			// The local leave stands; only the delete waits for a
			// connected project, and the caller is told so.
			result.BindingNotRemoved = bindingNotRemovedDown
			d.log.Warn("leave kept the binding: the project is not connected", "project", id, "network", network)
		} else if result.BindingRemoved, err = control.RemoveBinding(ctx, network); err != nil {
			// The local leave stands here too: the caller is told the
			// device left, the binding stayed and why, not only why.
			result.BindingRemoved = false
			result.BindingNotRemoved = leaveReason(controlError(id, network, connector, err))
			d.log.Warn("leave kept the binding: the delete failed", "project", id, "network", network, "err", err)
		}
	}
	return result, nil
}

// bindingRemains reports whether the control plane has this device's
// binding for network Ready, so it still grants the Connector its address
// and gateway access. An attachment counts a binding that is not Ready as
// withdrawn, and so does this. A read that fails proves nothing, so it
// reports false.
func (d *Daemon) bindingRemains(ctx context.Context, resolver Resolver, id, network string) bool {
	ctx, cancel := context.WithTimeout(ctx, bindingReadTimeout)
	defer cancel()
	if _, err := resolver.Resolve(ctx, network); err != nil {
		d.log.Debug("leave found no Ready binding", "project", id, "network", network, "err", err)
		return false
	}
	return true
}

// bindingReadTimeout bounds the read of a binding during a leave, which
// has already left by then.
const bindingReadTimeout = 10 * time.Second

// leaveReason is the message of err, a controlError, as a leave reports
// why it kept the binding.
func leaveReason(err error) string {
	var api *localapi.Error
	if errors.As(err, &api) {
		return api.Message
	}
	return err.Error()
}

// bindingNotRemovedDown is why a leave asked to remove the binding kept it
// while the project is not connected.
const bindingNotRemovedDown = "the project is not connected, so its control plane could not be reached; " +
	"run `datumctl connect up`, then leave again with --remove-binding"

// Status reports a project: whether it is connected, how it authenticates,
// its Connector, and each joined network's state.
func (d *Daemon) Status(_ context.Context, id string) (localapi.ProjectStatus, error) {
	d.mu.Lock()
	saved := d.saved(id)
	importFailure := d.rustImportFailure
	if saved == nil {
		d.mu.Unlock()
		return localapi.ProjectStatus{RustImportFailure: importFailure}, nil
	}
	p := d.project(id)
	status := localapi.ProjectStatus{
		DesiredUp:            saved.DesiredUp,
		Running:              p.resolver != nil,
		Enrolled:             saved.Connector != "",
		CredentialConfigured: saved.configured(),
		LastError:            p.lastError,
		LastErrorStage:       p.lastStage,
		RustImportFailure:    importFailure,
	}
	switch {
	case saved.Session != nil:
		status.Authentication = &localapi.Authentication{Kind: "oidc", Session: saved.Session.Session}
	case saved.Credentials != nil:
		status.Authentication = &localapi.Authentication{Kind: "credential_file"}
	}
	// A credentials file that fails after up, because the token endpoint
	// refuses it or the file was broken, says so while nothing else failed.
	if p.tokens != nil && p.resolver != nil && status.LastError == "" {
		if err := p.tokens.Err(); err != nil {
			status.LastError, status.LastErrorStage = err.Error(), "credentials"
		}
	}
	if p.tokenURIUnsaved != "" {
		status.Notices = append(status.Notices, fmt.Sprintf(
			"The token endpoint of the credentials file was not saved: %s. The daemon tries again every minute while the project is up. Until it is saved, a daemon restart accepts whatever token endpoint the file names then.",
			strings.TrimSuffix(p.tokenURIUnsaved, ".")))
	}
	if saved.Connector != "" && p.key != nil {
		status.Connector = &localapi.Connector{
			Name:      saved.Connector,
			UID:       saved.ConnectorUID,
			PublicKey: hex.EncodeToString(p.key.Public().(ed25519.PublicKey)),
		}
	}
	attachments := make(map[string]*attachment, len(p.attachments))
	for network, a := range p.attachments {
		attachments[network] = a
	}
	d.mu.Unlock()

	for _, network := range saved.Networks {
		if a := attachments[network]; a != nil {
			n := a.status()
			n.GatewaySelectedBy = d.selectedBy(id, network)
			status.Networks = append(status.Networks, n)
			continue
		}
		status.Networks = append(status.Networks, localapi.Network{
			Network:         network,
			Project:         id,
			InterfaceName:   InterfaceName(id, network),
			DesiredAttached: true,
			State:           localapi.StateInactive,
		})
	}
	return status, nil
}
