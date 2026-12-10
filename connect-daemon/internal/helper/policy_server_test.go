//go:build linux || darwin

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func (h *harness) openNetwork(want Approval) *Session {
	h.t.Helper()
	s, err := h.client.OpenNetwork(context.Background(), want.Interface, &want)
	if err != nil {
		h.t.Fatalf("OpenNetwork(%s): %v", want.Interface, err)
	}
	h.t.Cleanup(func() { s.Close() })
	return s
}

func startPolicyHarness(t *testing.T, networks ...Approval) *harness {
	t.Helper()
	return startHarnessWith(t, func(h *harness) { h.cfg = policyConfig(networks...) }, networks...)
}

func policyRecord_(t *testing.T, h *harness) []string {
	t.Helper()
	data, ok := h.backend.record_(policyRecordName)
	if !ok {
		return nil
	}
	var r policyRecord
	if err := json.Unmarshal(data, &r); err != nil {
		t.Fatal(err)
	}
	return r.Interfaces
}

// TestPolicySession walks one network the policy grants: no approval names
// it, the session runs under exactly the network the daemon asked for, and
// its interface is recorded while it exists.
func TestPolicySession(t *testing.T) {
	h := startPolicyHarness(t)
	want := policyWant()
	s := h.openNetwork(want)
	if s.MTU() != want.MTU {
		t.Errorf("session MTU %d, want %d", s.MTU(), want.MTU)
	}
	if got := policyRecord_(t, h); !slices.Equal(got, []string{want.Interface}) {
		t.Errorf("record = %q", got)
	}

	if err := s.Apply(testNetwork()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	// The kernel gets the request's bounds, not the policy's ranges.
	if p := h.backend.applied()[0]; !slices.Equal(p.AllowedAddressPrefixes, want.AddressPrefixes) || !slices.Equal(p.AllowedPrefixes, want.Routes) {
		t.Errorf("backend policy %+v", p)
	}
	h.backend.wait(t, "dns dc0123456789 fd53::53 net.internal.example")

	status, err := h.client.Inspect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if p := testPolicy(); !status.Policy.equal(&p) || len(status.Networks) != 0 {
		t.Errorf("status policy %+v networks %+v", status.Policy, status.Networks)
	}
	if len(status.Active) != 1 || !status.Active[0].Policy {
		t.Errorf("status active %+v", status.Active)
	}

	// Inside the policy but outside what the daemon asked for: refused.
	wider := testNetwork()
	wider.Routes = prefixes("fd20:db8::/32")
	if err := s.Apply(wider); !errors.Is(err, ErrRefused) {
		t.Fatalf("Apply of a route the request did not name = %v, want ErrRefused", err)
	}

	// Site routing is never granted by the policy.
	if _, err := s.OpenSite(prefixes("192.168.1.0/24"), nil); !errors.Is(err, ErrNotApproved) || !strings.Contains(err.Error(), "never grants") {
		t.Fatalf("OpenSite = %v, want ErrNotApproved", err)
	}

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// The fake logs the delete before it deletes, so wait for the record
	// itself to go.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, ok := h.backend.record_(policyRecordName); !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the record outlived the session")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestPolicyRefusals(t *testing.T) {
	h := startPolicyHarness(t)
	ctx := context.Background()

	if s, err := h.client.Open(ctx, "dc0123456789"); !errors.Is(err, ErrNotApproved) {
		if err == nil {
			s.Close()
		}
		t.Fatalf("Open without the network = %v, want ErrNotApproved", err)
	}
	outside := policyWant()
	outside.Routes = prefixes("fd00::/12")
	if s, err := h.client.OpenNetwork(ctx, outside.Interface, &outside); !errors.Is(err, ErrNotApproved) {
		if err == nil {
			s.Close()
		}
		t.Fatalf("OpenNetwork outside the policy = %v, want ErrNotApproved", err)
	}
	misnamed := policyWant()
	misnamed.Interface = "dcanything"
	if s, err := h.client.OpenNetwork(ctx, misnamed.Interface, &misnamed); !errors.Is(err, ErrNotApproved) {
		if err == nil {
			s.Close()
		}
		t.Fatalf("OpenNetwork of a name the daemon never derives = %v, want ErrNotApproved", err)
	}
	// The request must name the interface it opens.
	conn := h.raw()
	want := policyWant()
	if resp := roundTrip(t, conn, Request{Version: Version, Op: OpOpen, Interface: "dc9876543210", Approval: &want}); resp.Error == nil || resp.Error.Code != CodeInvalid {
		t.Fatalf("open with a mismatched approval: %+v", resp)
	}
	for _, call := range h.backend.calls() {
		if strings.HasPrefix(call, "create") {
			t.Errorf("a refused network created an interface: %q", call)
		}
	}
}

func TestPolicyLimitsNetworksAtOnce(t *testing.T) {
	h := startHarnessWith(t, func(h *harness) {
		h.cfg = policyConfig()
		h.cfg.Policy.MaxActive = 1
	})
	first := policyWant()
	h.openNetwork(first)
	second := policyWant()
	second.Interface = "dc9876543210"
	if s, err := h.client.OpenNetwork(context.Background(), second.Interface, &second); !errors.Is(err, ErrBusy) {
		if err == nil {
			s.Close()
		}
		t.Fatalf("second network = %v, want ErrBusy", err)
	}
}

func TestPolicyChangeStopsApply(t *testing.T) {
	h := startPolicyHarness(t)
	s := h.openNetwork(policyWant())
	if err := s.Apply(testNetwork()); err != nil {
		t.Fatal(err)
	}

	narrowed := policyConfig()
	narrowed.Policy.RouteRanges = prefixes("fd53::/16")
	h.setConfig(narrowed)
	if err := s.Apply(testNetwork()); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("Apply after the policy narrowed = %v, want ErrNotApproved", err)
	}

	h.setConfig(testConfig())
	if err := s.Apply(testNetwork()); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("Apply after the policy was revoked = %v, want ErrNotApproved", err)
	}

	// A policy in a file written for someone else grants nothing.
	other := policyConfig()
	other.AllowedUID = testUID + 1
	h.setConfig(other)
	if err := s.Apply(testNetwork()); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("Apply under another user's policy = %v, want ErrNotApproved", err)
	}
	want := policyWant()
	want.Interface = "dc9876543210"
	if s2, err := h.client.OpenNetwork(context.Background(), want.Interface, &want); !errors.Is(err, ErrNotApproved) {
		if err == nil {
			s2.Close()
		}
		t.Fatalf("OpenNetwork under another user's policy = %v, want ErrNotApproved", err)
	}
}

func TestPolicyWithheldDNSIsAWarning(t *testing.T) {
	h := startPolicyHarness(t)
	want := policyWant()
	want.DNS.Domains = []string{"other.example"}
	s := h.openNetwork(want)
	if err := s.Apply(testNetwork()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s.Warning(), "outside the administrator's policy") {
		t.Errorf("Warning = %q", s.Warning())
	}
	for _, call := range h.backend.calls() {
		if strings.HasPrefix(call, "dns ") {
			t.Errorf("withheld DNS reached the backend: %q", call)
		}
	}
}

// An exact approval keeps working beside a policy and is the one that
// grants site routing.
func TestExactApprovalBesideAPolicy(t *testing.T) {
	exact := testApproval()
	h := startPolicyHarness(t, exact)
	want := policyWant()
	s := h.openNetwork(want)
	if err := s.Apply(testNetwork()); err != nil {
		t.Fatal(err)
	}
	status, err := h.client.Inspect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(status.Active) != 1 || status.Active[0].Policy {
		t.Errorf("an exact approval's session reported as the policy's: %+v", status.Active)
	}
	if got := policyRecord_(t, h); len(got) != 0 {
		t.Errorf("an exact approval's interface was recorded: %q", got)
	}
}

// A helper that starts after a crash removes the interfaces the policy's
// sessions left, and only names the policy could have granted.
func TestPolicyLeftoversAreRemovedAtStart(t *testing.T) {
	h := startHarnessWith(t, func(h *harness) {
		h.cfg = policyConfig()
		h.backend.records[policyRecordName] = []byte(`{"interfaces":["dc0123456789","eth0","dcabcdef0123"]}`)
	})
	h.backend.wait(t, "unsave "+policyRecordName)
	calls := h.backend.calls()
	for _, want := range []string{"remove dc0123456789", "nft remove dc0123456789", "remove dcabcdef0123", "nft remove dcabcdef0123"} {
		if !slices.Contains(calls, want) {
			t.Errorf("startup did not %q: %q", want, calls)
		}
	}
	if slices.Contains(calls, "remove eth0") {
		t.Errorf("startup followed a hostile record: %q", calls)
	}
}

// A record that cannot be read names nothing. The helper then removes the
// interfaces the backend marked as its own, keeps the record, and serves;
// one that cannot find them refuses to serve.
func TestUnreadablePolicyRecordSweepsMarkedInterfaces(t *testing.T) {
	h := startHarnessWith(t, func(h *harness) {
		h.cfg = policyConfig()
		h.backend.records[policyRecordName] = []byte(`{"interfaces":`)
		h.backend.marked = []string{"dc0123456789", "eth0"}
	})
	h.backend.wait(t, "nft remove dc0123456789")
	if _, err := h.client.Inspect(context.Background()); err != nil {
		t.Fatalf("the helper does not serve: %v", err)
	}
	calls := h.backend.calls()
	if !slices.Contains(calls, "remove dc0123456789") || slices.Contains(calls, "remove eth0") {
		t.Errorf("startup calls %q", calls)
	}
	if slices.Contains(calls, "unsave "+policyRecordName) {
		t.Errorf("the unreadable record was deleted: %q", calls)
	}
	if data, ok := h.backend.record_(policyRecordName); !ok || string(data) != `{"interfaces":` {
		t.Errorf("record = %q, %v", data, ok)
	}

	failed := startHarnessWith(t, func(h *harness) {
		h.cfg = policyConfig()
		h.backend.records[policyRecordName] = []byte(`{"interfaces":`)
		h.backend.markedErr = errors.New("netlink: no")
	})
	select {
	case err := <-failed.served:
		if err == nil || !strings.Contains(err.Error(), "refusing to serve") {
			t.Errorf("Serve = %v", err)
		}
		failed.served <- err
	case <-time.After(5 * time.Second):
		t.Fatal("the helper serves without knowing its leftovers")
	}

	// A readable record and a sweep that fails: the recorded interfaces
	// are removed and the helper serves.
	readable := startHarnessWith(t, func(h *harness) {
		h.cfg = policyConfig()
		h.backend.records[policyRecordName] = []byte(`{"interfaces":["dc0123456789"]}`)
		h.backend.markedErr = errors.New("netlink: no")
	})
	readable.backend.wait(t, "unsave "+policyRecordName)
	if _, err := readable.client.Inspect(context.Background()); err != nil {
		t.Fatalf("the helper does not serve: %v", err)
	}
}

// A policy session whose record cannot be written does not open: a crash
// would strand its interface.
func TestPolicySessionNeedsItsRecord(t *testing.T) {
	h := startPolicyHarness(t)
	want := policyWant()
	h.backend.mu.Lock()
	h.backend.failOn[`save `+policyRecordName+` {"interfaces":["dc0123456789"]}`] = errors.New("disk full")
	h.backend.mu.Unlock()
	if s, err := h.client.OpenNetwork(context.Background(), want.Interface, &want); !errors.Is(err, ErrFailed) {
		if err == nil {
			s.Close()
		}
		t.Fatalf("OpenNetwork = %v, want ErrFailed", err)
	}
	for _, call := range h.backend.calls() {
		if strings.HasPrefix(call, "create") {
			t.Errorf("an unrecorded interface was created: %q", call)
		}
	}
}

// A policy is only as strong as the file that holds it: one anybody but
// root could have written grants nothing.
func TestPolicyFileMustBeRootsAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "networks.json")
	me := uint32(os.Getuid())
	if err := save(path, policyConfig(), noTrust); err != nil {
		t.Fatal(err)
	}
	got, err := load(path, me, noTrust)
	if p := testPolicy(); err != nil || !got.Policy.equal(&p) {
		t.Fatalf("load = %+v, %v", got.Policy, err)
	}
	for _, mode := range []os.FileMode{0o640, 0o620, 0o604, 0o602} {
		os.Chmod(path, mode)
		if _, err := load(path, me, noTrust); !errors.Is(err, os.ErrPermission) {
			t.Errorf("mode %o: load = %v, want permission error", mode, err)
		}
	}
	os.Chmod(path, 0o600)
	if _, err := load(path, me+1, noTrust); !errors.Is(err, os.ErrPermission) {
		t.Errorf("file of another owner: load = %v, want permission error", err)
	}
	if os.Getuid() != 0 {
		// The real path checks: the test's directory is not root's.
		if _, err := Load(path); !errors.Is(err, os.ErrPermission) {
			t.Errorf("Load = %v, want permission error", err)
		}
	}
}
