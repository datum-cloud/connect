package helper

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strings"

	"go.datum.net/connect-daemon/internal/site"
)

// siteSession is a session's open site router interface. It is guarded by
// Server.mu through the session that holds it.
type siteSession struct {
	setup site.Setup
	// iface is nil until the link exists.
	iface Interface
	// forwarding records the forwarding settings the helper turned on, on
	// interfaces it does not own, so it can put them back.
	forwarding forwardingRecord
}

// forwardingRecord is what the helper keeps on disk while a site interface
// is open: each forwarding setting it changed and the value it had before.
// A helper that starts after a crash reads it to put the values back.
type forwardingRecord struct {
	Interface string          `json:"interface"`
	Changed   []changedSysctl `json:"changed"`
}

type changedSysctl struct {
	Path     string `json:"path"`
	Previous string `json:"previous"`
}

// forwardingRecordName is the record of the site interface named name.
func forwardingRecordName(name string) string { return "forwarding-" + name + ".json" }

// routeInterface accepts the names of interfaces the helper may set
// forwarding on: what the kernel allows, less anything that would change
// the meaning of the setting's path. lo, all and default are refused too,
// since all and default are not interfaces and lo routes no LAN.
var routeInterface = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$`)

// forwardingPath returns the path below /proc/sys/net of an interface's
// IPv4 forwarding setting, or an error for a name the helper refuses.
func forwardingPath(name string) (string, error) {
	if !routeInterface.MatchString(name) || name == "lo" || name == "all" || name == "default" {
		return "", fmt.Errorf("refusing to set forwarding on interface %q", clip(name))
	}
	return "ipv4/conf/" + name + "/forwarding", nil
}

// allForwarding is the setting that turns on IPv4 forwarding everywhere.
const allForwarding = "ipv4/conf/all/forwarding"

// sysctlPath turns a key of site.Setup.Sysctls, such as
// net.ipv4.conf.ds0123456789.forwarding, into its path below /proc/sys/net.
// Interface names never contain dots here: the site interface's is ds and
// ten hex digits.
func sysctlPath(key string) (string, error) {
	rest, ok := strings.CutPrefix(key, "net.")
	if !ok || strings.ContainsAny(rest, "/") || strings.Contains(rest, "..") {
		return "", fmt.Errorf("unexpected setting %q", key)
	}
	return strings.ReplaceAll(rest, ".", "/"), nil
}

// openSite creates the session's site interface, inside the approval's Site
// as it stands on disk now. Every rule, route and setting comes from the
// helper's own site.Setup of the interface it checked: the request only
// narrows which of the approved networks it carries.
//
// The order holds the filter in place for the link's whole life: the
// ruleset goes in before the link exists, since it matches the link by
// name, and comes out only after the link is gone.
func (s *Server) openSite(sess *session, req SiteRequest) (*siteSession, *Error) {
	name := sess.approval.Interface
	cfg, err := s.approvals()
	if err != nil {
		s.log().Error("read approvals", "err", err)
		return nil, errorf(CodeNotApproved, "the approvals cannot be read; an administrator must repair them")
	}
	// Site routing turns the host into a router, so only an exact approval
	// of this network grants it, never the policy.
	if sess.byPolicy {
		return nil, errorf(CodeNotApproved, "site routing for %s needs an administrator's approval of the network itself; the policy never grants it", name)
	}
	if !s.current(cfg, sess) {
		return nil, errorf(CodeNotApproved, "the approval for %s changed; open the network again", name)
	}
	approved := sess.approval.Site
	if approved == nil {
		return nil, errorf(CodeNotApproved, "no administrator approved site routing for %s", name)
	}
	s.mu.Lock()
	busy := sess.site != nil
	s.mu.Unlock()
	if busy {
		return nil, errorf(CodeBusy, "the session already has its site interface %s", approved.Interface)
	}

	iface := site.Interface{
		Name:    approved.Interface,
		Address: site.InterfaceAddress,
		Peer:    site.InterfacePeer,
		MTU:     approved.MTU,
		Routes:  slices.Clone(req.Remote),
		Local:   slices.Clone(req.Local),
	}
	// The attachment MTU the site interface's MTU was derived from.
	attachmentMTU := approved.MTU + (MinMTU - site.InterfaceMTU(MinMTU))
	if err := iface.Validate(name, attachmentMTU); err != nil {
		return nil, errorf(CodeRefused, "%s: %v", name, err)
	}
	if err := approved.covers(iface); err != nil {
		return nil, errorf(CodeRefused, "%s: site: %v", name, err)
	}

	setup := iface.Setup()
	opened := &siteSession{setup: setup, forwarding: forwardingRecord{Interface: setup.Link.Name}}
	if err := s.createSite(opened); err != nil {
		s.log().Error("open site interface", "interface", setup.Link.Name, "err", err)
		s.closeSite(opened)
		return nil, errorf(CodeFailed, "open site interface %s: %v", setup.Link.Name, err)
	}
	s.mu.Lock()
	sess.site = opened
	s.mu.Unlock()
	return opened, nil
}

// createSite creates the kernel state of opened.setup, recording each part
// in opened as it goes so closeSite removes exactly what exists.
func (s *Server) createSite(opened *siteSession) error {
	setup := opened.setup
	// As for an attachment: the name must be free, or held by a leftover
	// of this helper, before a filter that matches it goes in.
	if err := s.Backend.Remove(setup.Link.Name); err != nil {
		return fmt.Errorf("claim the interface name: %w", err)
	}
	if err := s.Backend.Nftables(setup.Ruleset); err != nil {
		return fmt.Errorf("install the packet filter: %w", err)
	}
	iface, err := s.Backend.Create(setup.Link.Name, setup.Link.MTU)
	if err == nil && iface.Name() != setup.Link.Name {
		iface.Close()
		err = fmt.Errorf("the kernel named the interface %q", iface.Name())
	}
	if err != nil {
		return fmt.Errorf("create the interface: %w", err)
	}
	opened.iface = iface
	if err := s.Backend.ConfigureSite(setup.Link.Name, setup.Addresses, setup.Routes); err != nil {
		return fmt.Errorf("configure the interface: %w", err)
	}
	for _, setting := range setup.Sysctls {
		path, err := sysctlPath(setting.Key)
		if err == nil {
			err = s.Backend.WriteSysctl(path, setting.Value)
		}
		// The kernel gives an interface no IPv6 settings while its MTU is
		// below 1280, the least IPv6 allows, and the site interface's is.
		// IPv6 is then already off there, which is what the setting asks.
		if errors.Is(err, fs.ErrNotExist) && strings.HasSuffix(setting.Key, ".disable_ipv6") {
			err = nil
		}
		if err != nil {
			return fmt.Errorf("set %s: %w", setting.Key, err)
		}
	}
	return s.enableForwarding(opened)
}

// enableForwarding turns on IPv4 forwarding on each interface the main
// table routes one of this site's networks through, as site.Setup's
// ForwardingFor asks. Each setting it changes is written to disk before it
// is changed, so a helper that crashes can still put it back.
func (s *Server) enableForwarding(opened *siteSession) error {
	names, err := s.Backend.RouteInterfaces(opened.setup.ForwardingFor)
	if err != nil {
		return fmt.Errorf("find the interfaces of the local networks: %w", err)
	}
	if len(names) == 0 {
		return fmt.Errorf("no interface routes the local networks %v", opened.setup.ForwardingFor)
	}
	var paths []string
	for _, name := range names {
		if name == opened.setup.Link.Name {
			continue
		}
		path, err := forwardingPath(name)
		if err != nil {
			return err
		}
		if !slices.Contains(paths, path) {
			paths = append(paths, path)
		}
	}
	slices.Sort(paths)
	for _, path := range paths {
		value, err := s.Backend.ReadSysctl(path)
		if err != nil {
			return fmt.Errorf("read %s: %w", path, err)
		}
		if value == "1" {
			continue
		}
		if value != "0" {
			return fmt.Errorf("%s holds %q, not 0 or 1", path, clip(value))
		}
		opened.forwarding.Changed = append(opened.forwarding.Changed, changedSysctl{Path: path, Previous: value})
		data, err := json.Marshal(opened.forwarding)
		if err == nil {
			err = s.Backend.SaveRecord(forwardingRecordName(opened.setup.Link.Name), data)
		}
		if err != nil {
			opened.forwarding.Changed = opened.forwarding.Changed[:len(opened.forwarding.Changed)-1]
			return fmt.Errorf("record %s before changing it: %w", path, err)
		}
		if err := s.Backend.WriteSysctl(path, "1"); err != nil {
			return fmt.Errorf("turn on forwarding at %s: %w", path, err)
		}
		s.log().Info("forwarding turned on", "setting", path, "previous", value)
	}
	return nil
}

// closeSite removes a site interface's kernel state: the link with its
// address and routes, then the forwarding it turned on, then its record,
// then the packet filter. The filter stays when the link could not be
// deleted.
func (s *Server) closeSite(opened *siteSession) {
	name := opened.setup.Link.Name
	if opened.iface != nil {
		if err := opened.iface.Close(); err != nil {
			s.log().Error("delete site interface; its packet filter stays", "interface", name, "err", err)
			s.restoreForwarding(opened.forwarding, len(opened.forwarding.Changed) > 0)
			return
		}
	}
	s.restoreForwarding(opened.forwarding, len(opened.forwarding.Changed) > 0)
	if err := s.Backend.Nftables(opened.setup.RulesetRemoval); err != nil {
		s.log().Warn("remove site packet filter", "interface", name, "err", err)
	}
	s.log().Info("site interface closed", "interface", name)
}

// restoreForwarding puts back the forwarding settings in record and then
// deletes the record from disk, when stored says there is one. A setting is left alone when it is no longer 1, since
// someone else changed it since, or when forwarding is on for every
// interface, since writing 0 to one then would undo the administrator's
// choice. The record stays when a setting could not be restored, for the
// next start to try.
func (s *Server) restoreForwarding(record forwardingRecord, stored bool) {
	failed := false
	if len(record.Changed) > 0 {
		all, err := s.Backend.ReadSysctl(allForwarding)
		if err != nil {
			s.log().Warn("read forwarding", "setting", allForwarding, "err", err)
		}
		for _, changed := range record.Changed {
			if all == "1" {
				break
			}
			value, err := s.Backend.ReadSysctl(changed.Path)
			if errors.Is(err, fs.ErrNotExist) {
				continue // the interface is gone
			}
			if err != nil {
				s.log().Warn("read forwarding", "setting", changed.Path, "err", err)
				failed = true
				continue
			}
			if value != "1" {
				continue
			}
			if err := s.Backend.WriteSysctl(changed.Path, changed.Previous); err != nil {
				s.log().Error("restore forwarding", "setting", changed.Path, "err", err)
				failed = true
				continue
			}
			s.log().Info("forwarding restored", "setting", changed.Path, "value", changed.Previous)
		}
	}
	if failed || !stored {
		return
	}
	if err := s.Backend.DeleteRecord(forwardingRecordName(record.Interface)); err != nil {
		s.log().Warn("delete forwarding record", "interface", record.Interface, "err", err)
	}
}

// removeLeftoverSite removes what a helper that died left of the site
// interface named name: the forwarding it turned on, the link and then the
// packet filter. When another user's helper holds an interface of that
// name, only the packet filter goes; the forwarding and its record stay.
func (s *Server) removeLeftoverSite(name string) {
	var record forwardingRecord
	stored := false
	data, err := s.Backend.LoadRecord(forwardingRecordName(name))
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		s.log().Error("read forwarding record; restore the settings by hand", "interface", name, "err", err)
	default:
		if record, err = parseForwardingRecord(data, name); err != nil {
			s.log().Error("forwarding record refused; restore the settings by hand", "interface", name, "err", err)
		} else {
			stored = true
		}
	}
	switch err := s.Backend.Remove(name); {
	case errors.Is(err, ErrInterfaceInUse):
		// Another user's helper holds a live site interface of this name,
		// which may route through the same LAN interfaces the record lists.
		// Turning their forwarding off would cut that site off, so the
		// settings and the record stay, for a later start to restore once
		// the name is free.
		s.log().Info("a site interface of this name is in use by another user; leaving it and the forwarding it may need", "interface", name)
	case err != nil:
		s.log().Warn("remove leftover site interface", "interface", name, "err", err)
		s.restoreForwarding(record, stored)
		return
	default:
		s.restoreForwarding(record, stored)
	}
	// The filter removed here is this helper's own: the backend keeps each
	// helper's tables apart.
	if err := s.Backend.Nftables(site.RulesetRemoval(name)); err != nil {
		s.log().Warn("remove leftover site packet filter", "interface", name, "err", err)
	}
}

// parseForwardingRecord reads a record and accepts it only when it names
// the interface and holds nothing but forwarding settings of interfaces the
// helper would have changed, each with 0 to put back.
func parseForwardingRecord(data []byte, name string) (forwardingRecord, error) {
	var record forwardingRecord
	if err := decodeStrict(data, &record); err != nil {
		return forwardingRecord{}, err
	}
	if record.Interface != name {
		return forwardingRecord{}, fmt.Errorf("the record is for %q", clip(record.Interface))
	}
	for _, changed := range record.Changed {
		iface, ok := strings.CutPrefix(changed.Path, "ipv4/conf/")
		iface, ok2 := strings.CutSuffix(iface, "/forwarding")
		want, err := forwardingPath(iface)
		if !ok || !ok2 || err != nil || want != changed.Path {
			return forwardingRecord{}, fmt.Errorf("unexpected setting %q", clip(changed.Path))
		}
		if changed.Previous != "0" {
			return forwardingRecord{}, fmt.Errorf("unexpected value %q for %s", clip(changed.Previous), changed.Path)
		}
	}
	return record, nil
}
