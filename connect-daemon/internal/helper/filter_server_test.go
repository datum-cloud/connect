//go:build linux || darwin

package helper

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
)

// since returns the calls after the first one equal to from.
func since(calls []string, from string) []string {
	if i := slices.Index(calls, from); i >= 0 {
		return calls[i:]
	}
	return nil
}

func (b *fakeBackend) setNftErr(entry string, err error) {
	b.mu.Lock()
	b.nftErr[entry] = err
	b.mu.Unlock()
}

func (b *fakeBackend) loaded() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.rulesets)
}

func TestFilterFollowsTheSession(t *testing.T) {
	const name = "dc0123456789"
	h := startHarness(t, testApproval())
	s := h.open(name)
	first := testNetwork()
	if err := s.Apply(first); err != nil {
		t.Fatal(err)
	}
	// Re-applying with fewer routes replaces the admitted sources in one
	// transaction, with no drop-all in between.
	second := testNetwork()
	second.Routes = prefixes("fd20:db8:4c::/48")
	if err := s.Apply(second); err != nil {
		t.Fatal(err)
	}
	if err := s.Clear(second); err != nil {
		t.Fatal(err)
	}
	s.Close()
	h.backend.wait(t, "delete "+name)
	h.backend.wait(t, "nft remove "+name)

	want := []string{
		"nft drop " + name,
		"create " + name + " 1280",
		"apply " + name + " fd20:db8:4c::6:0:1",
		"nft admit " + name,
		"apply " + name + " fd20:db8:4c::6:0:1",
		"nft admit " + name,
		"nft drop " + name,
		"clear " + name + " fd20:db8:4c::6:0:1",
		"delete " + name,
		"nft remove " + name,
	}
	if got := since(h.backend.calls(), "nft drop "+name); !slices.Equal(got, want) {
		t.Errorf("calls:\n got %q\nwant %q", got, want)
	}
	a1, a2 := admissionFor(first), admissionFor(second)
	wantText := []string{
		attachmentRemoval(name), // the startup sweep
		attachmentRuleset(name, nil),
		attachmentRuleset(name, &a1),
		attachmentRuleset(name, &a2),
		attachmentRuleset(name, nil),
		attachmentRemoval(name),
	}
	if got := h.backend.loaded(); !slices.Equal(got, wantText) {
		t.Errorf("rulesets:\n%q\nwant\n%q", got, wantText)
	}
}

func TestFilterOnDisconnect(t *testing.T) {
	const name = "dc0123456789"
	h := startHarness(t, testApproval())
	s := h.open(name)
	if err := s.Apply(testNetwork()); err != nil {
		t.Fatal(err)
	}
	s.conn.Close() // the daemon dies
	h.backend.wait(t, "delete "+name)
	h.backend.wait(t, "nft remove "+name)
	want := []string{
		"nft admit " + name,
		"nft drop " + name,
		"clear " + name + " fd20:db8:4c::6:0:1",
		"delete " + name,
		"nft remove " + name,
	}
	if got := since(h.backend.calls(), "nft admit "+name); !slices.Equal(got, want) {
		t.Errorf("calls:\n got %q\nwant %q", got, want)
	}
}

func TestFilterLeftoversRemovedAtStartup(t *testing.T) {
	other := testApproval()
	other.Interface = "dcabcdefabcd"
	other.AddressPrefixes = prefixes("fd20:db8:4d::6:0:0/96")
	other.Routes = prefixes("fd20:db8:4d::/48")
	h := startHarnessWith(t, func(h *harness) {
		// A leftover that cannot be removed keeps its filter.
		h.backend.failOn["remove dcabcdefabcd"] = errors.New("not a TUN interface")
	}, testApproval(), other)
	h.backend.wait(t, "remove dcabcdefabcd")
	if _, err := h.client.Inspect(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := []string{"remove dc0123456789", "nft remove dc0123456789", "remove dcabcdefabcd"}
	if got := h.backend.calls(); !slices.Equal(got, want) {
		t.Errorf("startup calls %q, want %q", got, want)
	}
}

// Another user of the machine can hold the same interface name for the
// same network. The helper must not load a filter that matches it, create
// over it, or remove anything of it.
func TestOpenLeavesAnotherUsersInterfaceAlone(t *testing.T) {
	const name = "dc0123456789"
	inUse := fmt.Errorf("helper: %s: %w", name, ErrInterfaceInUse)
	h := startHarnessWith(t, func(h *harness) {
		h.backend.failOn["remove "+name] = inUse
	}, testApproval())
	if _, err := h.client.Open(context.Background(), name); !errors.Is(err, ErrBusy) {
		t.Fatalf("Open = %v, want ErrBusy", err)
	}
	// The startup sweep removes only this helper's own filter, and the
	// refused open asks the backend whose the name is and nothing else.
	want := []string{"remove " + name, "nft remove " + name, "remove " + name}
	if got := h.backend.calls(); !slices.Equal(got, want) {
		t.Errorf("calls %q, want %q", got, want)
	}
	// The name is free once the other user's interface is gone.
	h.backend.mu.Lock()
	delete(h.backend.failOn, "remove "+name)
	h.backend.mu.Unlock()
	h.open(name)
}

func TestFilterFailsClosed(t *testing.T) {
	const name = "dc0123456789"
	t.Run("no filter, no interface", func(t *testing.T) {
		h := startHarnessWith(t, func(h *harness) {
			h.backend.nftErr["nft drop "+name] = errors.New("helper: nft is not installed")
		}, testApproval())
		if _, err := h.client.Open(context.Background(), name); !errors.Is(err, ErrFailed) {
			t.Fatalf("Open = %v, want ErrFailed", err)
		}
		if slices.Contains(h.backend.calls(), "create "+name+" 1280") {
			t.Error("the interface was created without its filter")
		}
		// The name is free again once the failure is fixed.
		h.backend.setNftErr("nft drop "+name, nil)
		h.open(name)
	})
	t.Run("interface not created", func(t *testing.T) {
		h := startHarnessWith(t, func(h *harness) {
			h.backend.failOn["create "+name+" 1280"] = errors.New("no /dev/net/tun")
		}, testApproval())
		if _, err := h.client.Open(context.Background(), name); !errors.Is(err, ErrFailed) {
			t.Fatalf("Open = %v, want ErrFailed", err)
		}
		want := []string{"nft drop " + name, "create " + name + " 1280", "nft remove " + name}
		if got := since(h.backend.calls(), "nft drop "+name); !slices.Equal(got, want) {
			t.Errorf("calls %q, want %q", got, want)
		}
	})
	t.Run("first apply", func(t *testing.T) {
		h := startHarness(t, testApproval())
		s := h.open(name)
		h.backend.setNftErr("nft admit "+name, errors.New("Error: Could not process rule"))
		if err := s.Apply(testNetwork()); !errors.Is(err, ErrFailed) {
			t.Fatalf("Apply = %v, want ErrFailed", err)
		}
		// The drop-all filter is still the one loaded: the failed
		// transaction changed nothing.
		got := since(h.backend.calls(), "apply "+name+" fd20:db8:4c::6:0:1")
		if want := []string{"apply " + name + " fd20:db8:4c::6:0:1", "nft admit " + name}; !slices.Equal(got, want) {
			t.Errorf("calls %q, want %q", got, want)
		}
	})
	t.Run("re-apply", func(t *testing.T) {
		h := startHarness(t, testApproval())
		s := h.open(name)
		if err := s.Apply(testNetwork()); err != nil {
			t.Fatal(err)
		}
		h.backend.setNftErr("nft admit "+name, errors.New("Error: Could not process rule"))
		if err := s.Apply(testNetwork()); !errors.Is(err, ErrFailed) {
			t.Fatalf("Apply = %v, want ErrFailed", err)
		}
		calls := h.backend.calls()
		if calls[len(calls)-1] != "nft drop "+name {
			t.Errorf("after a failed re-apply the filter was not reset: %q", calls)
		}
	})
	t.Run("backend apply", func(t *testing.T) {
		h := startHarness(t, testApproval())
		s := h.open(name)
		if err := s.Apply(testNetwork()); err != nil {
			t.Fatal(err)
		}
		h.backend.mu.Lock()
		h.backend.applyErr = errors.New("netlink said no")
		h.backend.mu.Unlock()
		if err := s.Apply(testNetwork()); !errors.Is(err, ErrFailed) {
			t.Fatalf("Apply = %v, want ErrFailed", err)
		}
		calls := h.backend.calls()
		if calls[len(calls)-1] != "nft drop "+name {
			t.Errorf("after a failed apply the filter was not reset: %q", calls)
		}
	})
	t.Run("interface not deleted", func(t *testing.T) {
		h := startHarnessWith(t, func(h *harness) {
			h.backend.failOn["delete "+name] = errors.New("busy")
		}, testApproval())
		s := h.open(name)
		s.Close()
		h.backend.wait(t, "delete "+name)
		if _, err := h.client.Inspect(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got := h.backend.calls(); got[len(got)-1] != "delete "+name {
			t.Errorf("the filter of an interface that still exists was removed: %q", got)
		}
	})
}
