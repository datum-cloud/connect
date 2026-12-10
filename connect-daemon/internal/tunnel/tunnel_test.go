package tunnel

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"testing"

	"go.datum.net/connect-go"
)

type fakeHost struct {
	calls    []string
	applyErr error
	clearErr error
}

func (h *fakeHost) Apply(nw connect.Network) error {
	h.calls = append(h.calls, "apply "+nw.Address.String())
	return h.applyErr
}

func (h *fakeHost) Clear(nw connect.Network) error {
	h.calls = append(h.calls, "clear "+nw.Address.String())
	return h.clearErr
}

func network(addr string) connect.Network {
	a := netip.MustParseAddr(addr)
	return connect.Network{Address: a, Prefix: netip.PrefixFrom(a, 96).Masked(), MTU: 1280}
}

// run feeds supervise the given steps in order and returns its result. A
// connect.Event step is an event; an error step, or nil, ends the run.
func run(t *testing.T, h *fakeHost, steps ...any) (err error, stopped bool) {
	t.Helper()
	done := make(chan error, 1)
	events := make(chan connect.Event)
	stop := func() {
		stopped = true
		done <- context.Canceled
	}
	result := make(chan error, 1)
	go func() {
		result <- supervise(stop, done, events, h, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	for _, step := range steps {
		switch s := step.(type) {
		case connect.Event:
			select {
			case events <- s:
			case err := <-result:
				return err, stopped
			}
		case error:
			done <- s
		case nil:
			done <- nil
		}
	}
	return <-result, stopped
}

func up(addr string) connect.Event {
	return connect.Event{State: connect.StateUp, Network: network(addr)}
}

func down() connect.Event {
	return connect.Event{State: connect.StateDown, Err: errors.New("lost")}
}

func TestSuperviseAppliesAndClears(t *testing.T) {
	revoked := errors.Join(connect.ErrRevoked)
	for name, test := range map[string]struct {
		steps []any
		host  fakeHost
		calls string
		want  error
		stop  bool
	}{
		"ctx ends while up": {
			steps: []any{up("fd00::1"), context.Canceled},
			calls: "apply fd00::1, clear fd00::1",
		},
		"reconnect with a new address": {
			steps: []any{up("fd00::1"), down(), up("fd00::2"), context.Canceled},
			calls: "apply fd00::1, clear fd00::1, apply fd00::2, clear fd00::2",
		},
		"fallback is applied like up": {
			steps: []any{connect.Event{State: connect.StateFallback, Network: network("fd00::1")}, context.Canceled},
			calls: "apply fd00::1, clear fd00::1",
		},
		"down twice clears once": {
			steps: []any{up("fd00::1"), down(), down(), context.Canceled},
			calls: "apply fd00::1, clear fd00::1",
		},
		"never up clears nothing": {
			steps: []any{connect.Event{State: connect.StateConnecting}, down(), context.Canceled},
		},
		"gateway refusal is returned": {
			steps: []any{up("fd00::1"), revoked},
			calls: "apply fd00::1, clear fd00::1",
			want:  connect.ErrRevoked,
		},
		"failed apply stops the run and clears what it left": {
			steps: []any{up("fd00::1")},
			host:  fakeHost{applyErr: errors.New("route refused")},
			calls: "apply fd00::1, clear fd00::1",
			want:  errors.New("tunnel: apply network: route refused"),
			stop:  true,
		},
		"failed clear on down stops the run without a second clear": {
			steps: []any{up("fd00::1"), down()},
			host:  fakeHost{clearErr: errors.New("busy")},
			calls: "apply fd00::1, clear fd00::1",
			want:  errors.New("tunnel: clear network: busy"),
			stop:  true,
		},
		"failed clear on exit is reported": {
			steps: []any{up("fd00::1"), context.Canceled},
			host:  fakeHost{clearErr: errors.New("busy")},
			calls: "apply fd00::1, clear fd00::1",
			want:  errors.New("tunnel: clear network: busy"),
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := test.host
			err, stopped := run(t, &h, test.steps...)
			if got := strings.Join(h.calls, ", "); got != test.calls {
				t.Errorf("host calls = %q, want %q", got, test.calls)
			}
			switch {
			case test.want == nil && err != nil:
				t.Errorf("err = %v, want nil", err)
			case test.want != nil && (err == nil || (!errors.Is(err, test.want) && err.Error() != test.want.Error())):
				t.Errorf("err = %v, want %v", err, test.want)
			}
			if stopped != test.stop {
				t.Errorf("stopped the run = %v, want %v", stopped, test.stop)
			}
		})
	}
}

func TestRunRefusesIncompleteConfig(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	allowed := []netip.Prefix{netip.MustParsePrefix("fd00::/96")}
	for name, cfg := range map[string]Config{
		"no key":       {Authority: "gw.example.com", VPC: "ns/vpc", AllowedAddresses: allowed},
		"no allowance": {Authority: "gw.example.com", VPC: "ns/vpc", Key: key},
		"no authority": {VPC: "ns/vpc", Key: key, AllowedAddresses: allowed},
		"no vpc":       {Authority: "gw.example.com", Key: key, AllowedAddresses: allowed},
	} {
		if err := Run(context.Background(), cfg); err == nil {
			t.Errorf("%s: Run returned nil", name)
		}
	}
}

func TestKeySourceSignsAFreshTokenEachTime(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	src := keySource{key: key, vpc: "ns/vpc", authority: "gw.example.com"}
	first, err := src.Credential(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	second, err := src.Credential(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Error("the source returned the same token twice; the client would treat a refusal as final")
	}
	if !strings.HasPrefix(string(first.(connect.BearerToken)), "dck1.") {
		t.Errorf("token %q is not a key token", first)
	}
}

func TestSuperviseNotifies(t *testing.T) {
	done := make(chan error, 1)
	events := make(chan connect.Event)
	var updates []string
	notify := func(u Update) {
		if u.Attached {
			updates = append(updates, "attached "+u.Network.Address.String()+" "+u.Transport)
			return
		}
		updates = append(updates, "down "+u.Err.Error())
	}
	result := make(chan error, 1)
	go func() {
		result <- supervise(func() {}, done, events, &fakeHost{}, notify, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	attached := up("fd00::1")
	attached.Path.Transport = "h2"
	events <- connect.Event{State: connect.StateConnecting}
	events <- attached
	events <- down()
	events <- up("fd00::2")
	done <- context.Canceled
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(updates, ", "), "attached fd00::1 h2, down lost, attached fd00::2 "; got != want {
		t.Errorf("updates = %q, want %q", got, want)
	}
}

func TestCheckedHostRefusesARouteOutsideTheAllowance(t *testing.T) {
	allowed := []netip.Prefix{netip.MustParsePrefix("fd20:db8:4c::/48"), netip.MustParsePrefix("fd53::53/128")}
	for name, test := range map[string]struct {
		routes []string
		ok     bool
	}{
		"no routes":             {nil, true},
		"the allowed routes":    {[]string{"fd20:db8:4c::/48", "fd53::53/128"}, true},
		"inside an allowance":   {[]string{"fd20:db8:4c:1::/64"}, true},
		"outside":               {[]string{"fd20:db8:4c::/48", "fd99::/64"}, false},
		"wider than allowed":    {[]string{"fd20::/32"}, false},
		"a default route":       {[]string{"::/0"}, false},
		"one bad among several": {[]string{"fd53::53/128", "2001:db8::/32"}, false},
	} {
		h := &fakeHost{}
		nw := network("fd20:db8:4c::6:0:1")
		for _, route := range test.routes {
			nw.Routes = append(nw.Routes, netip.MustParsePrefix(route))
		}
		err := checked{Host: h, routes: allowed}.Apply(nw)
		if test.ok != (err == nil) || (!test.ok && !errors.Is(err, ErrRouteNotAllowed)) {
			t.Errorf("%s: err = %v", name, err)
		}
		// A refused network never reaches the host, not even in part.
		if applied := len(h.calls) == 1; applied != test.ok {
			t.Errorf("%s: host calls %q", name, h.calls)
		}
	}
}

func TestRunNeedsADeviceAndAHost(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	cfg := Config{Authority: "gw.example.com", VPC: "ns/vpc", Key: key, AllowedAddresses: []netip.Prefix{netip.MustParsePrefix("fd00::/96")}}
	if err := Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "a device and a host are required") {
		t.Errorf("Run without a device: %v", err)
	}
}
