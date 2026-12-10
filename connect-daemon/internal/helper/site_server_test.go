//go:build linux || darwin

package helper

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"go.datum.net/connect-daemon/internal/site"
)

const (
	siteName   = "ds0123456789"
	siteRecord = "forwarding-ds0123456789.json"
	lanSysctl  = "ipv4/conf/eth0/forwarding"
)

var (
	siteLocal  = prefixes("192.168.1.0/24")
	siteRemote = prefixes("10.0.5.0/24", "10.0.6.0/24")
)

// startSiteHarness serves the site approval on a host whose LAN is eth0,
// with forwarding off.
func startSiteHarness(t *testing.T, setup func(*harness)) *harness {
	t.Helper()
	return startHarnessWith(t, func(h *harness) {
		h.backend.routes[netip.MustParsePrefix("192.168.1.0/24")] = []string{"eth0"}
		h.backend.routes[netip.MustParsePrefix("192.168.1.0/25")] = []string{"eth0"}
		h.backend.sysctls[lanSysctl] = "0"
		h.backend.sysctls[allForwarding] = "0"
		if setup != nil {
			setup(h)
		}
	}, siteApproval())
}

// wantSiteOpen is what opening the approved site interface asks the
// backend for, in order.
func wantSiteOpen() []string {
	return []string{
		"nft admit " + siteName,
		"create " + siteName + " 1380",
		"configure " + siteName + " [192.0.0.2/32] [10.0.5.0/24 10.0.6.0/24 192.0.0.1/32]",
		"sysctl ipv4/conf/" + siteName + "/forwarding=1",
		"sysctl ipv6/conf/" + siteName + "/disable_ipv6=1",
		"routes [192.168.1.0/24]",
		`save ` + siteRecord + ` {"interface":"ds0123456789","changed":[{"path":"ipv4/conf/eth0/forwarding","previous":"0"}]}`,
		"sysctl " + lanSysctl + "=1",
	}
}

// wantSiteClose is what closing it asks for, with the attachment's own
// teardown around it.
func wantSiteClose() []string {
	return []string{
		"nft drop dc0123456789",
		"clear dc0123456789 fd20:db8:4c::6:0:1",
		"delete " + siteName,
		"sysctl " + lanSysctl + "=0",
		"unsave " + siteRecord,
		"nft remove " + siteName,
		"delete dc0123456789",
		"nft remove dc0123456789",
	}
}

func TestSiteLifecycle(t *testing.T) {
	h := startSiteHarness(t, nil)
	s := h.open("dc0123456789")
	if err := s.Apply(testNetwork()); err != nil {
		t.Fatal(err)
	}
	dev, err := s.OpenSite(siteLocal, siteRemote)
	if err != nil {
		t.Fatalf("OpenSite: %v", err)
	}
	if got := since(h.backend.calls(), "nft admit "+siteName); !slices.Equal(got, wantSiteOpen()) {
		t.Errorf("open calls:\n got %q\nwant %q", got, wantSiteOpen())
	}
	// The ruleset is the site package's, derived by the helper.
	approved := siteApproval().Site.iface()
	if got := h.backend.loaded(); !slices.Contains(got, approved.Setup().Ruleset) {
		t.Errorf("the site ruleset was not loaded: %q", got)
	}
	if h.backend.sysctl(lanSysctl) != "1" {
		t.Error("forwarding is off on the LAN interface")
	}

	// The device is the site interface.
	packet := []byte("an IPv4 packet")
	if _, err := dev.Write([][]byte{packet}, 0); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(packet))
	h.backend.iface(siteName).r.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(h.backend.iface(siteName).r, got); err != nil || string(got) != string(packet) {
		t.Fatalf("site interface read %q, %v", got, err)
	}
	status, err := h.client.Inspect(context.Background())
	if err != nil || len(status.Active) != 1 || status.Active[0].Site != siteName {
		t.Errorf("status %+v, %v", status.Active, err)
	}

	// One site interface per session.
	if _, err := s.OpenSite(siteLocal, siteRemote); !errors.Is(err, ErrBusy) {
		t.Errorf("second OpenSite = %v, want ErrBusy", err)
	}

	s.Close()
	h.backend.wait(t, "delete dc0123456789")
	h.backend.wait(t, "nft remove dc0123456789")
	if got := since(h.backend.calls(), "sysctl "+lanSysctl+"=1")[1:]; !slices.Equal(got, wantSiteClose()) {
		t.Errorf("close calls:\n got %q\nwant %q", got, wantSiteClose())
	}
	if h.backend.sysctl(lanSysctl) != "0" {
		t.Error("forwarding was not put back")
	}
	if _, ok := h.backend.record_(siteRecord); ok {
		t.Error("the forwarding record outlived the site interface")
	}
}

func TestSiteNarrowerThanTheApproval(t *testing.T) {
	h := startSiteHarness(t, nil)
	s := h.open("dc0123456789")
	if _, err := s.OpenSite(prefixes("192.168.1.0/25"), nil); err != nil {
		t.Fatalf("OpenSite: %v", err)
	}
	narrow := siteApproval().Site.iface()
	narrow.Local = prefixes("192.168.1.0/25")
	narrow.Routes = nil
	if got := h.backend.loaded(); !slices.Contains(got, narrow.Setup().Ruleset) {
		t.Errorf("the ruleset is not the narrower interface's: %q", got)
	}
	if !slices.Contains(h.backend.calls(), "configure "+siteName+" [192.0.0.2/32] [192.0.0.1/32]") {
		t.Errorf("routes beyond the request: %q", h.backend.calls())
	}
}

func TestSiteOnDisconnect(t *testing.T) {
	h := startSiteHarness(t, nil)
	s := h.open("dc0123456789")
	if err := s.Apply(testNetwork()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.OpenSite(siteLocal, siteRemote); err != nil {
		t.Fatal(err)
	}
	s.conn.Close()
	h.backend.wait(t, "delete dc0123456789")
	h.backend.wait(t, "nft remove dc0123456789")
	if got := since(h.backend.calls(), "sysctl "+lanSysctl+"=1")[1:]; !slices.Equal(got, wantSiteClose()) {
		t.Errorf("close calls:\n got %q\nwant %q", got, wantSiteClose())
	}
}

func TestSiteForwardingRestoreLeavesOthersChangesAlone(t *testing.T) {
	tests := []struct {
		name   string
		change func(*fakeBackend)
		want   string
	}{
		{"someone turned it off", func(b *fakeBackend) { b.sysctls[lanSysctl] = "0" }, "0"},
		{"forwarding turned on everywhere", func(b *fakeBackend) { b.sysctls[allForwarding] = "1" }, "1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := startSiteHarness(t, nil)
			s := h.open("dc0123456789")
			if _, err := s.OpenSite(siteLocal, siteRemote); err != nil {
				t.Fatal(err)
			}
			h.backend.mu.Lock()
			tt.change(h.backend)
			h.backend.mu.Unlock()
			s.Close()
			h.backend.wait(t, "delete dc0123456789")
			if got := h.backend.sysctl(lanSysctl); got != tt.want {
				t.Errorf("forwarding %q, want %q", got, tt.want)
			}
			if slices.Contains(h.backend.calls(), "sysctl "+lanSysctl+"=0") {
				t.Error("the helper wrote over a setting someone else owns")
			}
		})
	}
}

func TestSiteAlreadyForwardingIsNotRecorded(t *testing.T) {
	h := startSiteHarness(t, func(h *harness) { h.backend.sysctls[lanSysctl] = "1" })
	s := h.open("dc0123456789")
	if _, err := s.OpenSite(siteLocal, siteRemote); err != nil {
		t.Fatal(err)
	}
	s.Close()
	h.backend.wait(t, "nft remove "+siteName)
	for _, call := range h.backend.calls() {
		if strings.HasPrefix(call, "save ") || strings.HasPrefix(call, "sysctl "+lanSysctl) {
			t.Errorf("unexpected %q", call)
		}
	}
	if h.backend.sysctl(lanSysctl) != "1" {
		t.Error("forwarding the administrator turned on was turned off")
	}
}

func TestSiteLeftoversRemovedAtStartup(t *testing.T) {
	record := `{"interface":"ds0123456789","changed":[{"path":"ipv4/conf/eth0/forwarding","previous":"0"}]}`
	h := startSiteHarness(t, func(h *harness) {
		h.backend.records[siteRecord] = []byte(record)
		h.backend.sysctls[lanSysctl] = "1"
	})
	h.backend.wait(t, "nft remove dc0123456789")
	want := []string{
		"remove " + siteName,
		"sysctl " + lanSysctl + "=0",
		"unsave " + siteRecord,
		"nft remove " + siteName,
		"remove dc0123456789",
		"nft remove dc0123456789",
	}
	if got := h.backend.calls(); !slices.Equal(got, want) {
		t.Errorf("startup calls:\n got %q\nwant %q", got, want)
	}
	if got := h.backend.loaded(); !slices.Equal(got, []string{site.RulesetRemoval(siteName), attachmentRemoval("dc0123456789")}) {
		t.Errorf("rulesets %q", got)
	}
}

// TestSiteLeftoverInUseKeepsForwarding: when the leftover site interface's
// name belongs to another user's helper, its forwarding may serve their
// live site, so the helper leaves the setting on and keeps the record for
// a later start. It still removes its own packet filter.
func TestSiteLeftoverInUseKeepsForwarding(t *testing.T) {
	record := `{"interface":"ds0123456789","changed":[{"path":"ipv4/conf/eth0/forwarding","previous":"0"}]}`
	h := startSiteHarness(t, func(h *harness) {
		h.backend.records[siteRecord] = []byte(record)
		h.backend.sysctls[lanSysctl] = "1"
		h.backend.failOn["remove "+siteName] = fmt.Errorf("%s was not created by this helper: %w", siteName, ErrInterfaceInUse)
	})
	h.backend.wait(t, "nft remove dc0123456789")
	want := []string{
		"remove " + siteName,
		"nft remove " + siteName,
		"remove dc0123456789",
		"nft remove dc0123456789",
	}
	if got := h.backend.calls(); !slices.Equal(got, want) {
		t.Errorf("startup calls:\n got %q\nwant %q", got, want)
	}
	h.backend.mu.Lock()
	value := h.backend.sysctls[lanSysctl]
	h.backend.mu.Unlock()
	if value != "1" {
		t.Errorf("%s = %q; another user's site needs it on", lanSysctl, value)
	}
	if data, ok := h.backend.record_(siteRecord); !ok || string(data) != record {
		t.Errorf("forwarding record = %q, %v; it must stay for a later start", data, ok)
	}
}

func TestSiteHostileRecordIsNotFollowed(t *testing.T) {
	for name, record := range map[string]string{
		"path escape":     `{"interface":"ds0123456789","changed":[{"path":"ipv4/conf/../../kernel/forwarding","previous":"0"}]}`,
		"other setting":   `{"interface":"ds0123456789","changed":[{"path":"ipv4/conf/eth0/rp_filter","previous":"0"}]}`,
		"all interfaces":  `{"interface":"ds0123456789","changed":[{"path":"ipv4/conf/all/forwarding","previous":"0"}]}`,
		"odd value":       `{"interface":"ds0123456789","changed":[{"path":"ipv4/conf/eth0/forwarding","previous":"0\n1"}]}`,
		"other interface": `{"interface":"ds9999999999","changed":[]}`,
		"unknown field":   `{"interface":"ds0123456789","changed":[],"run":"x"}`,
		"garbage":         `not json`,
	} {
		t.Run(name, func(t *testing.T) {
			h := startSiteHarness(t, func(h *harness) {
				h.backend.records[siteRecord] = []byte(record)
				h.backend.sysctls[lanSysctl] = "1"
			})
			h.backend.wait(t, "nft remove dc0123456789")
			for _, call := range h.backend.calls() {
				if strings.HasPrefix(call, "sysctl ") || strings.HasPrefix(call, "unsave ") {
					t.Errorf("followed a refused record: %q", call)
				}
			}
			if _, ok := h.backend.record_(siteRecord); !ok {
				t.Error("a refused record was deleted; it is the only trace of what to restore")
			}
		})
	}
}

func TestSiteRefusals(t *testing.T) {
	tests := []struct {
		name          string
		approval      func(*Approval)
		local, remote []netip.Prefix
		want          error
	}{
		{"no site approval", func(a *Approval) { a.Site = nil }, siteLocal, siteRemote, ErrNotApproved},
		{"local outside", nil, prefixes("192.168.2.0/24"), nil, ErrRefused},
		{"local wider", nil, prefixes("192.168.0.0/16"), nil, ErrRefused},
		{"remote outside", nil, siteLocal, prefixes("10.0.7.0/24"), ErrRefused},
		{"remote as local", nil, prefixes("10.0.5.0/24"), nil, ErrRefused},
		{"no local", nil, nil, siteRemote, ErrRefused},
		{"default route", nil, prefixes("0.0.0.0/0"), nil, ErrRefused},
		{"tunnel address", nil, prefixes("192.0.0.1/32"), nil, ErrRefused},
		{"IPv6", nil, prefixes("fd00::/64"), nil, ErrRefused},
		{"unmasked", nil, prefixes("192.168.1.1/24"), nil, ErrRefused},
		{"overlapping", nil, prefixes("192.168.1.0/24", "192.168.1.0/25"), nil, ErrRefused},
		{"duplicate remote", nil, siteLocal, prefixes("10.0.5.0/24", "10.0.5.0/24"), ErrRefused},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := siteApproval()
			if tt.approval != nil {
				tt.approval(&a)
			}
			h := startHarness(t, a)
			s := h.open("dc0123456789")
			if _, err := s.OpenSite(tt.local, tt.remote); !errors.Is(err, tt.want) {
				t.Fatalf("OpenSite = %v, want %v", err, tt.want)
			}
			for _, call := range since(h.backend.calls(), "nft drop dc0123456789") {
				if strings.Contains(call, siteName) {
					t.Errorf("a refused request reached the backend: %q", call)
				}
			}
			// A refusal leaves the attachment alone.
			if err := s.Apply(testNetwork()); err != nil {
				t.Errorf("Apply after the refusal: %v", err)
			}
		})
	}
}

func TestSiteApprovalChanged(t *testing.T) {
	h := startSiteHarness(t, nil)
	s := h.open("dc0123456789")
	changed := siteApproval()
	changed.Site.RemoteNetworks = nil
	h.setConfig(testConfig(changed))
	if _, err := s.OpenSite(siteLocal, nil); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("OpenSite = %v, want ErrNotApproved", err)
	}
}

func TestSiteNeedsASession(t *testing.T) {
	h := startSiteHarness(t, nil)
	conn := h.raw()
	resp := roundTrip(t, conn, Request{Version: Version, Op: OpOpenSite, Site: &SiteRequest{Local: siteLocal}})
	if resp.Error == nil || resp.Error.Code != CodeInvalid {
		t.Errorf("open_site with no session: %+v", resp)
	}
}

func TestSiteFailureUndoesEverything(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*fakeBackend)
		// want are the calls after the failing one.
		want []string
	}{
		{"name held by another user", func(b *fakeBackend) {
			b.failOn["remove "+siteName] = fmt.Errorf("helper: %s: %w", siteName, ErrInterfaceInUse)
		}, []string{"remove " + siteName, "nft remove " + siteName}},
		{"filter", func(b *fakeBackend) { b.nftErr["nft admit "+siteName] = errors.New("no nf_tables") },
			[]string{"nft remove " + siteName}},
		{"create", func(b *fakeBackend) { b.failOn["create "+siteName+" 1380"] = errors.New("exists") },
			[]string{"nft remove " + siteName}},
		{"configure", func(b *fakeBackend) {
			b.failOn["configure "+siteName+" [192.0.0.2/32] [10.0.5.0/24 10.0.6.0/24 192.0.0.1/32]"] = errors.New("route exists")
		}, []string{"delete " + siteName, "nft remove " + siteName}},
		{"no route to the LAN", func(b *fakeBackend) { delete(b.routes, netip.MustParsePrefix("192.168.1.0/24")) },
			[]string{"delete " + siteName, "nft remove " + siteName}},
		{"hostile route interface", func(b *fakeBackend) { b.routes[netip.MustParsePrefix("192.168.1.0/24")] = []string{"../../kernel"} },
			[]string{"delete " + siteName, "nft remove " + siteName}},
		{"route through all", func(b *fakeBackend) { b.routes[netip.MustParsePrefix("192.168.1.0/24")] = []string{"all"} },
			[]string{"delete " + siteName, "nft remove " + siteName}},
		{"record not saved", func(b *fakeBackend) {
			b.failOn[`save `+siteRecord+` {"interface":"ds0123456789","changed":[{"path":"ipv4/conf/eth0/forwarding","previous":"0"}]}`] = errors.New("disk full")
		}, []string{"delete " + siteName, "nft remove " + siteName}},
		{"forwarding not set", func(b *fakeBackend) { b.failOn["sysctl "+lanSysctl+"=1"] = errors.New("read-only") },
			[]string{"delete " + siteName, "unsave " + siteRecord, "nft remove " + siteName}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := startSiteHarness(t, func(h *harness) { tt.setup(h.backend) })
			s := h.open("dc0123456789")
			if _, err := s.OpenSite(siteLocal, siteRemote); !errors.Is(err, ErrFailed) {
				t.Fatalf("OpenSite = %v, want ErrFailed", err)
			}
			calls := h.backend.calls()
			if got := calls[len(calls)-len(tt.want):]; !slices.Equal(got, tt.want) {
				t.Errorf("calls end %q, want %q (all: %q)", got, tt.want, calls)
			}
			if h.backend.sysctl(lanSysctl) != "0" {
				t.Error("forwarding left on")
			}
			// The attachment carries on, and a second try can succeed.
			if err := s.Apply(testNetwork()); err != nil {
				t.Errorf("Apply after the failure: %v", err)
			}
		})
	}
}

func TestOpenSiteUnsupportedOffLinux(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("site routing is supported here")
	}
	h := startSiteHarness(t, nil)
	h.client.anyOS = false
	s := h.open("dc0123456789")
	if _, err := s.OpenSite(siteLocal, siteRemote); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("OpenSite = %v, want errors.ErrUnsupported", err)
	}
}
