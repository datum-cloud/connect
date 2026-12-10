package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/netconfig"
	"go.datum.net/connect-go/tun"

	"go.datum.net/connect-daemon/internal/hostdns"
	"go.datum.net/connect-daemon/internal/site"
)

// On macOS the kernel names a utun interface itself, utun followed by a
// unit number, so an approved name such as dcf94d11d731 cannot be the
// interface's name. The backend picks a utun unit for each session when
// the session's filter goes in, before the interface exists, and uses the
// approved name everywhere the server sees one. Units come from a range
// far above the ones the kernel hands out by default, so a unit an old
// filter still names is unlikely to be another program's interface.
const (
	utunUnitBase = 1000
	utunUnitSpan = 4096
)

// errSiteUnsupported refuses site routing, which needs Linux.
var errSiteUnsupported = fmt.Errorf("helper: site routing (LAN forwarding and site-to-site) is supported on Linux only: %w", errors.ErrUnsupported)

// NewKernelBackend returns the backend that changes the host: it creates
// utun interfaces, configures them through netconfig, and filters each
// with a pf anchor (see pf_darwin.go). It keeps the pf enable token in
// stateDir, a root-owned directory. It needs root.
func NewKernelBackend(stateDir string) (Backend, error) {
	if stateDir == "" {
		return nil, errors.New("helper: the kernel backend needs a state directory")
	}
	return newDarwinBackend(stateDir, darwinDeps{
		pf:         execPfctl{},
		exists:     interfaceExists,
		create:     tun.Create,
		apply:      netconfig.ApplyWithPolicy,
		clear:      netconfig.Clear,
		bootTime:   bootTime,
		pollEvery:  2 * time.Second,
		closeGrace: 3 * time.Second,
	}), nil
}

// darwinDeps are the host calls of the backend. Tests replace them.
type darwinDeps struct {
	pf         pfctl
	exists     func(utun string) bool
	create     func(utun string, mtu int) (connect.Device, error)
	apply      func(utun string, nw connect.Network, policy netconfig.RoutePolicy) error
	clear      func(utun string, nw connect.Network) error
	bootTime   func() (int64, error)
	pollEvery  time.Duration // how often a lingering interface is looked for
	closeGrace time.Duration // how long Close waits for the interface to go
}

type darwinBackend struct {
	stateDir  string
	namespace string
	deps      darwinDeps

	mu sync.Mutex
	// swept is set once the filters a previous helper left are dealt with.
	swept bool
	// assigned maps an approved interface name to its session's utun,
	// from the session's first filter until the filter is removed.
	assigned map[string]string
	// applied is the network last applied to each approved name.
	applied map[string]connect.Network
	// lingering are utun interfaces whose session ended while another
	// process still held them open. Their anchors drop everything until
	// they are gone.
	lingering map[string]bool
	watching  bool
	// token is the pf enable reference the backend holds, or "".
	token string
}

func newDarwinBackend(stateDir string, deps darwinDeps) *darwinBackend {
	return &darwinBackend{
		stateDir:  stateDir,
		namespace: stateNamespace(stateDir),
		deps:      deps,
		assigned:  map[string]string{},
		applied:   map[string]connect.Network{},
		lingering: map[string]bool{},
	}
}

func interfaceExists(name string) bool {
	_, err := net.InterfaceByName(name)
	return err == nil
}

func bootTime() (int64, error) {
	tv, err := unix.SysctlTimeval("kern.boottime")
	if err != nil {
		return 0, err
	}
	return tv.Sec, nil
}

func (b *darwinBackend) anchor(utun string) string { return pfAnchor(b.namespace, utun) }

// Nftables takes the nftables text the server generated for an attachment
// filter and loads the pf anchor with the same policy. It never parses the
// rules: it recognizes the text by generating each ruleset the server can
// ask for, from the interface name and the network last applied to it,
// and refuses any other text. So the policy it loads comes from the
// network, which netconfig and the approval have checked, and from the
// same functions that write the Linux filter.
func (b *darwinBackend) Nftables(ruleset string) error {
	first, _, _ := strings.Cut(ruleset, "\n")
	name, ok := strings.CutPrefix(first, "table inet "+filterTable(""))
	if !ok {
		return errors.New("helper: unrecognized packet filter")
	}
	if strings.HasPrefix(name, "ds") {
		// A site interface's filter. Removing it is a no-op, since none
		// was ever loaded; loading one is refused.
		if ruleset == site.RulesetRemoval(name) {
			return nil
		}
		return errSiteUnsupported
	}
	if !interfaceName.MatchString(name) {
		return fmt.Errorf("helper: packet filter for unexpected interface %q", clip(name))
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	switch ruleset {
	case attachmentRemoval(name):
		return b.removeFilter(name)
	case attachmentRuleset(name, nil):
		return b.installFilter(name, nil)
	}
	if nw, ok := b.applied[name]; ok {
		admit := admissionFor(nw)
		if ruleset == attachmentRuleset(name, &admit) {
			return b.installFilter(name, &admit)
		}
	}
	return fmt.Errorf("helper: the packet filter for %s does not match the network applied to it", name)
}

// installFilter loads the anchor of the name's utun, picking a utun when
// the name has none. b.mu is held.
func (b *darwinBackend) installFilter(name string, admit *admission) error {
	if err := b.sweep(); err != nil {
		return err
	}
	utun, ok := b.assigned[name]
	if !ok {
		if admit != nil {
			return fmt.Errorf("helper: %s has no interface to admit a network on", name)
		}
		var err error
		if utun, err = b.pickUtun(name); err != nil {
			return err
		}
		b.assigned[name] = utun
	}
	err := b.enable()
	if err == nil {
		err = pfLoad(b.deps.pf, b.anchor(utun), pfRules(utun, admit))
	}
	if err != nil && !ok {
		// The name had no filter before. Leave none.
		delete(b.assigned, name)
		if ferr := pfFlush(b.deps.pf, b.anchor(utun)); ferr != nil {
			err = errors.Join(err, ferr)
		}
		b.releaseIfIdle()
	}
	return err
}

// removeFilter removes the anchor of the name's utun. b.mu is held.
func (b *darwinBackend) removeFilter(name string) error {
	utun, ok := b.assigned[name]
	if !ok {
		return nil
	}
	if err := pfFlush(b.deps.pf, b.anchor(utun)); err != nil {
		return err
	}
	delete(b.assigned, name)
	delete(b.applied, name)
	b.releaseIfIdle()
	return nil
}

// pickUtun picks a utun unit for the name: the first unit, from one the
// name hashes to, that no interface and no other filter of this backend
// uses. b.mu is held.
func (b *darwinBackend) pickUtun(name string) (string, error) {
	h := fnv.New32a()
	h.Write([]byte(b.namespace + "/" + name))
	start := int(h.Sum32() % utunUnitSpan)
	used := map[string]bool{}
	for _, u := range b.assigned {
		used[u] = true
	}
	for i := range utunUnitSpan {
		utun := fmt.Sprintf("utun%d", utunUnitBase+(start+i)%utunUnitSpan)
		if !used[utun] && !b.lingering[utun] && !b.deps.exists(utun) {
			return utun, nil
		}
	}
	return "", errors.New("helper: no free utun unit")
}

// enable makes sure pf is on, holding a reference of the backend's own,
// and evaluates the helper's anchors. b.mu is held.
func (b *darwinBackend) enable() error {
	if b.token == "" {
		token, err := pfEnable(b.deps.pf)
		if err != nil {
			return err
		}
		b.token = token
		// The pid pf lists with the token tells it apart from another
		// program's token of the same value after a crash (see sweep).
		// Without it the token is still saved, and a successor leaves it.
		holders, _ := pfTokenHolders(b.deps.pf)
		if err := b.saveToken(token, holders[token]); err != nil {
			pfRelease(b.deps.pf, token)
			b.token = ""
			return err
		}
	}
	return pfCheck(b.deps.pf)
}

// releaseIfIdle gives back the pf reference once the backend holds no
// anchor. b.mu is held.
func (b *darwinBackend) releaseIfIdle() {
	if b.token == "" || len(b.assigned) != 0 || len(b.lingering) != 0 {
		return
	}
	if err := pfRelease(b.deps.pf, b.token); err != nil {
		// The token is kept on disk, and the next helper to start gives it
		// back.
		return
	}
	b.token = ""
	b.deleteToken()
}

// tokenRecord is the pf reference a helper holds, with the boot it was
// taken in and the pid pf lists for it. A token is a hash of where the
// kernel keeps the reference, so once given back the same value can be
// handed to another program, in the same boot or a later one. A
// successor gives the token back only when pf lists it in the same boot
// with the same pid.
type tokenRecord struct {
	Token string `json:"token"`
	Boot  int64  `json:"boot"`
	PID   string `json:"pid,omitempty"`
}

const tokenFile = "pf-token.json"

func (b *darwinBackend) saveToken(token, pid string) error {
	boot, err := b.deps.bootTime()
	if err != nil {
		return fmt.Errorf("helper: boot time: %w", err)
	}
	data, err := json.Marshal(tokenRecord{Token: token, Boot: boot, PID: pid})
	if err != nil {
		return err
	}
	path := filepath.Join(b.stateDir, tokenFile)
	tmp := path + ".tmp"
	os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("helper: save pf token: %w", err)
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
		return fmt.Errorf("helper: save pf token: %w", err)
	}
	return nil
}

func (b *darwinBackend) deleteToken() {
	os.Remove(filepath.Join(b.stateDir, tokenFile))
}

// sweep deals, once, with what a helper that died left: it gives back the
// pf reference it held, empties the anchors of interfaces that are gone,
// and makes the anchors of interfaces still open drop everything until
// they go. Anchors that are already empty are left as they are. b.mu is
// held.
func (b *darwinBackend) sweep() error {
	if b.swept {
		return nil
	}
	if data, err := os.ReadFile(filepath.Join(b.stateDir, tokenFile)); err == nil {
		var old tokenRecord
		boot, berr := b.deps.bootTime()
		if json.Unmarshal(data, &old) == nil && berr == nil && old.Boot == boot && old.PID != "" && old.Token != b.token {
			// Only while pf lists the token with the pid it had: a token
			// the predecessor gave back before it died may now be another
			// program's.
			// A listing that fails says nothing about the token, so the
			// record is kept and the next call tries again.
			holders, err := pfTokenHolders(b.deps.pf)
			if err != nil {
				return fmt.Errorf("helper: list pf references: %w", err)
			}
			if holders[old.Token] == old.PID {
				pfRelease(b.deps.pf, old.Token)
			}
		}
		if b.token == "" {
			b.deleteToken()
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("helper: read pf token: %w", err)
	}

	anchors, err := pfAnchors(b.deps.pf)
	if err != nil {
		return err
	}
	var errs []error
	for _, anchor := range anchors {
		utun, ok := pfAnchorUtun(b.namespace, anchor)
		if !ok || b.lingering[utun] {
			continue
		}
		// pf keeps listing an anchor after it is emptied (see pfFlush).
		// An empty one is a removed filter: its utun, if one of that name
		// exists now, is not a session's, so it is left alone.
		empty, err := pfAnchorEmpty(b.deps.pf, anchor)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if empty {
			continue
		}
		if !b.deps.exists(utun) {
			errs = append(errs, pfFlush(b.deps.pf, anchor))
			continue
		}
		if err := b.enable(); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := pfLoad(b.deps.pf, anchor, pfDropRules(utun)); err != nil {
			errs = append(errs, err)
			continue
		}
		b.linger(utun)
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("helper: remove the packet filters a previous helper left: %w", err)
	}
	b.swept = true
	b.releaseIfIdle()
	return nil
}

// linger keeps utun's anchor, which drops everything, until the interface
// is gone. b.mu is held.
func (b *darwinBackend) linger(utun string) {
	b.lingering[utun] = true
	if !b.watching {
		b.watching = true
		go b.watch()
	}
}

// watch empties the anchors of lingering interfaces once they are gone.
func (b *darwinBackend) watch() {
	for {
		time.Sleep(b.deps.pollEvery)
		b.mu.Lock()
		for utun := range b.lingering {
			if b.deps.exists(utun) {
				continue
			}
			if err := pfFlush(b.deps.pf, b.anchor(utun)); err == nil {
				delete(b.lingering, utun)
			}
		}
		b.releaseIfIdle()
		if len(b.lingering) == 0 {
			b.watching = false
			b.mu.Unlock()
			return
		}
		b.mu.Unlock()
	}
}

func (b *darwinBackend) utun(name string) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	utun, ok := b.assigned[name]
	if !ok {
		return "", fmt.Errorf("helper: %s has no packet filter, so it has no interface", name)
	}
	return utun, nil
}

func (b *darwinBackend) Create(name string, mtu int) (Interface, error) {
	utun, err := b.utun(name)
	if err != nil {
		return nil, err
	}
	// The anchor names this utun and is already loaded. An interface of
	// that name now is another program's.
	if b.deps.exists(utun) {
		return nil, fmt.Errorf("helper: %s is in use by another program; open the network again", utun)
	}
	dev, err := b.deps.create(utun, mtu)
	if err != nil {
		return nil, fmt.Errorf("helper: create %s for %s: %w", utun, name, err)
	}
	if got, err := dev.Name(); err != nil || got != utun {
		dev.Close()
		return nil, fmt.Errorf("helper: the kernel named the interface %q, not %q: %v", got, utun, err)
	}
	return &darwinInterface{b: b, dev: dev, name: name, utun: utun}, nil
}

// Remove has nothing to delete by name: a utun interface goes when the last
// descriptor for it closes, and its anchor names the utun, not the approved
// name. It deals with what a previous helper left, once.
func (b *darwinBackend) Remove(name string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sweep()
}

// Leftovers names nothing: a utun interface goes with its last descriptor,
// and the anchors of this helper's namespace are what it leaves. It deals
// with those, once, as Remove does.
func (b *darwinBackend) Leftovers() ([]string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return nil, b.sweep()
}

func (b *darwinBackend) Apply(name string, nw connect.Network, policy netconfig.RoutePolicy) error {
	utun, err := b.utun(name)
	if err != nil {
		return err
	}
	err = b.deps.apply(utun, nw, policy)
	b.mu.Lock()
	if err == nil {
		b.applied[name] = nw
	} else {
		delete(b.applied, name)
	}
	b.mu.Unlock()
	return err
}

func (b *darwinBackend) Clear(name string, nw connect.Network) error {
	b.mu.Lock()
	utun, ok := b.assigned[name]
	b.mu.Unlock()
	if !ok {
		return nil
	}
	if err := b.deps.clear(utun, nw); err != nil {
		return err
	}
	b.mu.Lock()
	delete(b.applied, name)
	b.mu.Unlock()
	return nil
}

// ApplyDNS returns hostdns's error for a host it cannot configure, which
// matches hostdns.ErrUnsupported and says what to set up by hand.
func (*darwinBackend) ApplyDNS(ctx context.Context, name string, dns DNS) error {
	return hostdns.Apply(ctx, hostdns.Config{Interface: name, Resolver: dns.Resolver, Domains: dns.Domains})
}

func (*darwinBackend) ClearDNS(ctx context.Context, name string) error {
	return hostdns.Clear(ctx, name)
}

func (*darwinBackend) ConfigureSite(string, []netip.Prefix, []netip.Prefix) error {
	return errSiteUnsupported
}

func (*darwinBackend) RouteInterfaces([]netip.Prefix) ([]string, error) {
	return nil, errSiteUnsupported
}

func (*darwinBackend) ReadSysctl(string) (string, error) { return "", errSiteUnsupported }

func (*darwinBackend) WriteSysctl(string, string) error { return errSiteUnsupported }

// The only record on macOS is the policy's interface record (see
// policyRecordName), which the server writes before it opens a session the
// administrator's policy grants. The others are the site router's, which
// macOS never has: saving one is refused and none is ever found.

func (b *darwinBackend) SaveRecord(name string, data []byte) error {
	if name != policyRecordName {
		return errSiteUnsupported
	}
	return saveRecord(b.stateDir, name, data)
}

func (b *darwinBackend) LoadRecord(name string) ([]byte, error) {
	if name != policyRecordName {
		return nil, &os.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return loadRecord(b.stateDir, name)
}

func (b *darwinBackend) DeleteRecord(name string) error {
	if name != policyRecordName {
		return nil
	}
	return deleteRecord(b.stateDir, name)
}

type darwinInterface struct {
	b    *darwinBackend
	dev  connect.Device
	name string
	utun string
}

// Name is the approved name, which the server and the daemon know the
// interface by. The kernel's name is the utun's.
func (i *darwinInterface) Name() string   { return i.name }
func (i *darwinInterface) File() *os.File { return i.dev.File() }

// Close closes the helper's descriptor and waits for the interface to go,
// which it does when the daemon closes its own. A utun interface cannot be
// deleted while another process holds it open. If it is still there after
// the grace period, its anchor drops everything until it goes, the
// session's approved name is free for a new utun, and Close returns an
// error so the server keeps the filter.
func (i *darwinInterface) Close() error {
	closeErr := i.dev.Close()
	deadline := time.Now().Add(i.b.deps.closeGrace)
	for i.b.deps.exists(i.utun) {
		if time.Now().After(deadline) {
			return errors.Join(closeErr, i.b.keepDropping(i.name, i.utun))
		}
		time.Sleep(50 * time.Millisecond)
	}
	return closeErr
}

// keepDropping hands the name's utun over to the watcher, with an anchor
// that drops everything.
func (b *darwinBackend) keepDropping(name, utun string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.assigned[name] == utun {
		delete(b.assigned, name)
		delete(b.applied, name)
	}
	loadErr := pfLoad(b.deps.pf, b.anchor(utun), pfDropRules(utun))
	b.linger(utun)
	return errors.Join(
		fmt.Errorf("helper: %s (%s) is still open in another process; its packet filter drops everything until it closes", name, utun),
		loadErr)
}
