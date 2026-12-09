package hostdns

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

const (
	stubConf = "# managed by systemd-resolved\nnameserver 127.0.0.53\noptions edns0 trust-ad\nsearch lan\n"
	bin      = "/usr/bin/resolvectl"
)

// fakeSystem records every command and answers from fixed state.
type fakeSystem struct {
	resolvConf    string
	resolvConfErr error
	binaries      map[string]bool
	ifaces        map[string]bool
	ifaceErr      error
	// fail maps a resolvectl verb to the error its command returns.
	fail  map[string]error
	out   string
	calls [][]string
	ctxs  []context.Context
}

func resolvedHost() *fakeSystem {
	return &fakeSystem{
		resolvConf: stubConf,
		binaries:   map[string]bool{bin: true},
		ifaces:     map[string]bool{"datum0": true},
	}
}

func (f *fakeSystem) ReadFile(path string) ([]byte, error) {
	if path != "/etc/resolv.conf" {
		return nil, fmt.Errorf("unexpected read of %s", path)
	}
	return []byte(f.resolvConf), f.resolvConfErr
}

func (f *fakeSystem) Executable(path string) bool { return f.binaries[path] }

func (f *fakeSystem) InterfaceExists(name string) (bool, error) {
	return f.ifaces[name], f.ifaceErr
}

func (f *fakeSystem) Run(ctx context.Context, argv []string) ([]byte, error) {
	f.calls = append(f.calls, argv)
	f.ctxs = append(f.ctxs, ctx)
	return []byte(f.out), f.fail[argv[1]]
}

func goodConfig() Config {
	return Config{
		Interface: "datum0",
		Resolver:  netip.MustParseAddr("fd53::53"),
		Domains:   []string{"datum.internal"},
	}
}

func TestValidate(t *testing.T) {
	label63 := strings.Repeat("a", 63)
	// Four 63-byte labels joined by dots are 255 bytes, over the limit.
	tooLong := strings.Join([]string{label63, label63, label63, label63}, ".")
	// 253 bytes exactly: three 63-byte labels and one of 61.
	maxLen := strings.Join([]string{label63, label63, label63, strings.Repeat("a", 61)}, ".")
	many := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("d%d.example", i)
		}
		return out
	}

	tests := []struct {
		name   string
		mutate func(*Config)
		ok     bool
	}{
		{"staging values", func(*Config) {}, true},
		{"several domains", func(c *Config) { c.Domains = []string{"datum.internal", "a-1.b2.example"} }, true},
		{"digit labels", func(c *Config) { c.Domains = []string{"10.in-addr.arpa"} }, true},
		{"domain at max length", func(c *Config) { c.Domains = []string{maxLen} }, true},
		{"max domain count", func(c *Config) { c.Domains = many(MaxDomains) }, true},
		{"interface with punctuation", func(c *Config) { c.Interface = "dc-0_1.2" }, true},
		{"interface at max length", func(c *Config) { c.Interface = "a23456789012345" }, true},
		{"global unicast resolver", func(c *Config) { c.Resolver = netip.MustParseAddr("2001:db8::53") }, true},

		{"no domains", func(c *Config) { c.Domains = nil }, false},
		{"too many domains", func(c *Config) { c.Domains = many(MaxDomains + 1) }, false},
		{"duplicate domain", func(c *Config) { c.Domains = []string{"a.example", "a.example"} }, false},
		{"empty domain", func(c *Config) { c.Domains = []string{""} }, false},
		{"root domain", func(c *Config) { c.Domains = []string{"."} }, false},
		{"routing-only root", func(c *Config) { c.Domains = []string{"~."} }, false},
		{"tilde prefix", func(c *Config) { c.Domains = []string{"~datum.internal"} }, false},
		{"single label", func(c *Config) { c.Domains = []string{"internal"} }, false},
		{"top-level domain", func(c *Config) { c.Domains = []string{"com"} }, false},
		{"trailing dot", func(c *Config) { c.Domains = []string{"datum.internal."} }, false},
		{"leading dot", func(c *Config) { c.Domains = []string{".datum.internal"} }, false},
		{"double dot", func(c *Config) { c.Domains = []string{"datum..internal"} }, false},
		{"wildcard", func(c *Config) { c.Domains = []string{"*.datum.internal"} }, false},
		{"bare wildcard", func(c *Config) { c.Domains = []string{"*"} }, false},
		{"uppercase", func(c *Config) { c.Domains = []string{"Datum.internal"} }, false},
		{"option injection", func(c *Config) { c.Domains = []string{"--help"} }, false},
		{"option injection with dot", func(c *Config) { c.Domains = []string{"-i.example.com"} }, false},
		{"label starting with hyphen", func(c *Config) { c.Domains = []string{"a.-b.example"} }, false},
		{"label ending with hyphen", func(c *Config) { c.Domains = []string{"a-.example"} }, false},
		{"space", func(c *Config) { c.Domains = []string{"datum.internal evil.example"} }, false},
		{"tab", func(c *Config) { c.Domains = []string{"datum.internal\tx"} }, false},
		{"newline", func(c *Config) { c.Domains = []string{"datum.internal\n"} }, false},
		{"NUL", func(c *Config) { c.Domains = []string{"datum.internal\x00"} }, false},
		{"semicolon", func(c *Config) { c.Domains = []string{"datum.internal;reboot"} }, false},
		{"command substitution", func(c *Config) { c.Domains = []string{"$(id).example"} }, false},
		{"backtick", func(c *Config) { c.Domains = []string{"`id`.example"} }, false},
		{"pipe", func(c *Config) { c.Domains = []string{"a.example|sh"} }, false},
		{"slash", func(c *Config) { c.Domains = []string{"../etc.passwd"} }, false},
		{"underscore", func(c *Config) { c.Domains = []string{"_dmarc.example"} }, false},
		{"non-ASCII", func(c *Config) { c.Domains = []string{"dätum.internal"} }, false},
		{"label too long", func(c *Config) { c.Domains = []string{strings.Repeat("a", 64) + ".example"} }, false},
		{"domain too long", func(c *Config) { c.Domains = []string{tooLong} }, false},
		{"bad domain after a good one", func(c *Config) { c.Domains = []string{"datum.internal", "."} }, false},

		{"empty interface", func(c *Config) { c.Interface = "" }, false},
		{"interface too long", func(c *Config) { c.Interface = "a234567890123456" }, false},
		{"interface option injection", func(c *Config) { c.Interface = "--no-pager" }, false},
		{"interface read as index", func(c *Config) { c.Interface = "1" }, false},
		{"interface starting with digit", func(c *Config) { c.Interface = "0datum" }, false},
		{"interface wildcard", func(c *Config) { c.Interface = "*" }, false},
		{"interface with space", func(c *Config) { c.Interface = "datum 0" }, false},
		{"interface with slash", func(c *Config) { c.Interface = "a/../b" }, false},
		{"interface with shell", func(c *Config) { c.Interface = "a;id" }, false},
		{"interface with newline", func(c *Config) { c.Interface = "datum0\n" }, false},
		{"interface with zone separator", func(c *Config) { c.Interface = "a%b" }, false},
		{"interface dot", func(c *Config) { c.Interface = "." }, false},
		{"interface non-ASCII", func(c *Config) { c.Interface = "dätum0" }, false},

		{"zero resolver", func(c *Config) { c.Resolver = netip.Addr{} }, false},
		{"IPv4 resolver", func(c *Config) { c.Resolver = netip.MustParseAddr("10.0.0.53") }, false},
		{"IPv4-mapped resolver", func(c *Config) { c.Resolver = netip.MustParseAddr("::ffff:10.0.0.53") }, false},
		{"unspecified resolver", func(c *Config) { c.Resolver = netip.IPv6Unspecified() }, false},
		{"loopback resolver", func(c *Config) { c.Resolver = netip.IPv6Loopback() }, false},
		{"multicast resolver", func(c *Config) { c.Resolver = netip.MustParseAddr("ff02::fb") }, false},
		{"link-local resolver", func(c *Config) { c.Resolver = netip.MustParseAddr("fe80::53") }, false},
		{"zoned resolver", func(c *Config) { c.Resolver = netip.MustParseAddr("fd53::53").WithZone("eth0") }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := goodConfig()
			tt.mutate(&cfg)
			err := cfg.Validate()
			if tt.ok {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("Validate() = %v, want ErrInvalidConfig", err)
			}
			// An invalid config must never reach a command.
			sys := resolvedHost()
			sys.ifaces[cfg.Interface] = true
			if err := (manager{sys}).apply(context.Background(), cfg); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("apply() = %v, want ErrInvalidConfig", err)
			}
			if len(sys.calls) != 0 {
				t.Fatalf("apply ran %v for an invalid config", sys.calls)
			}
		})
	}
}

func TestApplyCalls(t *testing.T) {
	sys := resolvedHost()
	cfg := goodConfig()
	cfg.Domains = []string{"datum.internal", "corp.example"}
	if err := (manager{sys}).apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	want := [][]string{
		{bin, "dns", "datum0", "fd53::53"},
		{bin, "domain", "datum0", "~datum.internal", "~corp.example"},
		{bin, "default-route", "datum0", "false"},
	}
	if !reflect.DeepEqual(sys.calls, want) {
		t.Fatalf("calls:\n got %v\nwant %v", sys.calls, want)
	}
}

func TestApplyIsIdempotent(t *testing.T) {
	sys := resolvedHost()
	m := manager{sys}
	if err := m.apply(context.Background(), goodConfig()); err != nil {
		t.Fatal(err)
	}
	first := sys.calls
	sys.calls = nil
	if err := m.apply(context.Background(), goodConfig()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(sys.calls, first) {
		t.Fatalf("second apply ran %v, first ran %v", sys.calls, first)
	}
}

func TestApplyUsesFallbackBinaryPath(t *testing.T) {
	sys := resolvedHost()
	sys.binaries = map[string]bool{"/bin/resolvectl": true}
	if err := (manager{sys}).apply(context.Background(), goodConfig()); err != nil {
		t.Fatal(err)
	}
	if got := sys.calls[0][0]; got != "/bin/resolvectl" {
		t.Fatalf("ran %q, want /bin/resolvectl", got)
	}
}

func TestApplyMissingInterface(t *testing.T) {
	sys := resolvedHost()
	sys.ifaces = nil
	err := (manager{sys}).apply(context.Background(), goodConfig())
	if err == nil || !strings.Contains(err.Error(), `"datum0" does not exist`) {
		t.Fatalf("apply() = %v, want a missing interface error", err)
	}
	if errors.Is(err, ErrUnsupported) || errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("apply() = %v, must not match a sentinel", err)
	}
	if len(sys.calls) != 0 {
		t.Fatalf("ran %v without an interface", sys.calls)
	}
}

func TestApplyInterfaceLookupError(t *testing.T) {
	sys := resolvedHost()
	sys.ifaceErr = fs.ErrPermission
	if err := (manager{sys}).apply(context.Background(), goodConfig()); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("apply() = %v, want it to wrap the lookup error", err)
	}
}

func TestApplyCommandFailure(t *testing.T) {
	boom := errors.New("exit status 1")
	revert := []string{bin, "revert", "datum0"}
	tests := []struct {
		verb string
		want [][]string
	}{
		// Nothing was set yet, so there is nothing to revert.
		{"dns", [][]string{{bin, "dns", "datum0", "fd53::53"}}},
		{"domain", [][]string{
			{bin, "dns", "datum0", "fd53::53"},
			{bin, "domain", "datum0", "~datum.internal"},
			revert,
		}},
		{"default-route", [][]string{
			{bin, "dns", "datum0", "fd53::53"},
			{bin, "domain", "datum0", "~datum.internal"},
			{bin, "default-route", "datum0", "false"},
			revert,
		}},
	}
	for _, tt := range tests {
		t.Run(tt.verb, func(t *testing.T) {
			sys := resolvedHost()
			sys.fail = map[string]error{tt.verb: boom}
			sys.out = "  Failed to set: Access denied\n"
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			err := (manager{sys}).apply(ctx, goodConfig())
			if !errors.Is(err, boom) {
				t.Fatalf("apply() = %v, want it to wrap the command error", err)
			}
			for _, part := range []string{"hostdns: " + bin + " " + tt.verb + " datum0", "Failed to set: Access denied"} {
				if !strings.Contains(err.Error(), part) {
					t.Errorf("error %q lacks %q", err, part)
				}
			}
			if !reflect.DeepEqual(sys.calls, tt.want) {
				t.Fatalf("calls:\n got %v\nwant %v", sys.calls, tt.want)
			}
			if last := len(sys.calls) - 1; reflect.DeepEqual(sys.calls[last], revert) && sys.ctxs[last].Err() != nil {
				t.Fatal("the revert ran with a cancelled context")
			}
		})
	}
}

func TestRunErrorOutputIsBounded(t *testing.T) {
	sys := resolvedHost()
	sys.fail = map[string]error{"dns": errors.New("exit status 1")}
	sys.out = strings.Repeat("x", 5000)
	err := (manager{sys}).apply(context.Background(), goodConfig())
	if err == nil || len(err.Error()) > 700 {
		t.Fatalf("error of %d bytes, want a bounded one", len(fmt.Sprint(err)))
	}
}

func TestDetect(t *testing.T) {
	tests := []struct {
		name     string
		conf     string
		confErr  error
		binaries map[string]bool
		want     string // resolvectl path, "" for unsupported
		reason   string
	}{
		{name: "stub", conf: stubConf, want: bin},
		{name: "stub and proxy stub", conf: "nameserver 127.0.0.53\nnameserver 127.0.0.54\n", want: bin},
		{name: "comments and spacing", conf: "; note\n  nameserver\t127.0.0.53 # stub\n#nameserver 8.8.8.8\n", want: bin},
		{name: "binary in /bin only", conf: stubConf, binaries: map[string]bool{"/bin/resolvectl": true}, want: "/bin/resolvectl"},
		{name: "upstream servers", conf: "nameserver 192.0.2.1\n", reason: "nameserver 192.0.2.1"},
		{name: "stub plus upstream", conf: "nameserver 127.0.0.53\nnameserver 8.8.8.8\n", reason: "nameserver 8.8.8.8"},
		{name: "local dnsmasq", conf: "nameserver 127.0.0.1\nsearch .\n", reason: "nameserver 127.0.0.1"},
		{name: "no nameserver", conf: "search lan\n", reason: "lists no nameserver"},
		{name: "empty", conf: "", reason: "lists no nameserver"},
		{name: "unreadable", confErr: fs.ErrNotExist, reason: "cannot read /etc/resolv.conf"},
		{name: "no resolvectl", conf: stubConf, binaries: map[string]bool{}, reason: "resolvectl is not installed"},
		{name: "resolvectl elsewhere", conf: stubConf, binaries: map[string]bool{"/usr/local/bin/resolvectl": true}, reason: "resolvectl is not installed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sys := resolvedHost()
			sys.resolvConf, sys.resolvConfErr = tt.conf, tt.confErr
			if tt.binaries != nil {
				sys.binaries = tt.binaries
			}
			got, reason := manager{sys}.detect()
			if got != tt.want {
				t.Fatalf("detect() = %q (%s), want %q", got, reason, tt.want)
			}
			if !strings.Contains(reason, tt.reason) || (tt.want != "" && reason != "") {
				t.Fatalf("reason %q, want it to contain %q", reason, tt.reason)
			}

			err := manager{sys}.apply(context.Background(), goodConfig())
			if tt.want != "" {
				if err != nil {
					t.Fatalf("apply() = %v", err)
				}
				return
			}
			if !errors.Is(err, ErrUnsupported) {
				t.Fatalf("apply() = %v, want ErrUnsupported", err)
			}
			var unsupported *UnsupportedError
			if !errors.As(err, &unsupported) {
				t.Fatalf("apply() = %T, want *UnsupportedError", err)
			}
			for _, part := range []string{tt.reason, "datum.internal", "[fd53::53]:53", "by hand"} {
				if !strings.Contains(err.Error(), part) {
					t.Errorf("error %q lacks %q", err, part)
				}
			}
			if len(sys.calls) != 0 {
				t.Fatalf("ran %v on an unsupported host", sys.calls)
			}
		})
	}
}

func TestClearCalls(t *testing.T) {
	sys := resolvedHost()
	m := manager{sys}
	for range 2 {
		if err := m.clear(context.Background(), "datum0"); err != nil {
			t.Fatal(err)
		}
	}
	want := [][]string{{bin, "revert", "datum0"}, {bin, "revert", "datum0"}}
	if !reflect.DeepEqual(sys.calls, want) {
		t.Fatalf("calls:\n got %v\nwant %v", sys.calls, want)
	}
}

func TestClearDoesNotDependOnResolvConf(t *testing.T) {
	// The file may change between Apply and Clear. Clear must still revert.
	sys := resolvedHost()
	sys.resolvConf = "nameserver 192.0.2.1\n"
	if err := (manager{sys}).clear(context.Background(), "datum0"); err != nil {
		t.Fatal(err)
	}
	if len(sys.calls) != 1 {
		t.Fatalf("calls = %v, want one revert", sys.calls)
	}
}

func TestClearWithNothingToClear(t *testing.T) {
	t.Run("interface gone", func(t *testing.T) {
		sys := resolvedHost()
		sys.ifaces = nil
		if err := (manager{sys}).clear(context.Background(), "datum0"); err != nil {
			t.Fatal(err)
		}
		if len(sys.calls) != 0 {
			t.Fatalf("ran %v for a missing interface", sys.calls)
		}
	})
	t.Run("no resolvectl", func(t *testing.T) {
		sys := resolvedHost()
		sys.binaries = nil
		if err := (manager{sys}).clear(context.Background(), "datum0"); err != nil {
			t.Fatal(err)
		}
		if len(sys.calls) != 0 {
			t.Fatalf("ran %v without resolvectl", sys.calls)
		}
	})
}

func TestClearErrors(t *testing.T) {
	t.Run("invalid interface", func(t *testing.T) {
		for _, name := range []string{"", "--help", "1", "a b", "a;id", "a234567890123456"} {
			sys := resolvedHost()
			sys.ifaces[name] = true
			if err := (manager{sys}).clear(context.Background(), name); !errors.Is(err, ErrInvalidConfig) {
				t.Errorf("clear(%q) = %v, want ErrInvalidConfig", name, err)
			}
			if len(sys.calls) != 0 {
				t.Errorf("clear(%q) ran %v", name, sys.calls)
			}
		}
	})
	t.Run("lookup fails", func(t *testing.T) {
		sys := resolvedHost()
		sys.ifaceErr = fs.ErrPermission
		if err := (manager{sys}).clear(context.Background(), "datum0"); !errors.Is(err, fs.ErrPermission) {
			t.Fatalf("clear() = %v, want it to wrap the lookup error", err)
		}
	})
	t.Run("revert fails", func(t *testing.T) {
		boom := errors.New("exit status 1")
		sys := resolvedHost()
		sys.fail = map[string]error{"revert": boom}
		err := (manager{sys}).clear(context.Background(), "datum0")
		if !errors.Is(err, boom) || !strings.Contains(err.Error(), bin+" revert datum0") {
			t.Fatalf("clear() = %v, want it to wrap the command error and name the command", err)
		}
	})
}

func TestUnsupportedErrorWithoutConfig(t *testing.T) {
	err := error(&UnsupportedError{Reason: "no backend"})
	if !errors.Is(err, ErrUnsupported) {
		t.Fatal("UnsupportedError does not match ErrUnsupported")
	}
	if strings.Contains(err.Error(), "by hand") {
		t.Fatalf("error %q gives a hint without settings", err)
	}
}

// TestExported runs the exported entry points far enough to prove they
// validate before touching the host. It never reaches a command.
func TestExported(t *testing.T) {
	cfg := goodConfig()
	cfg.Domains = []string{"."}
	if err := Apply(context.Background(), cfg); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("Apply() = %v, want ErrInvalidConfig", err)
	}
	if err := Clear(context.Background(), "--help"); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("Clear() = %v, want ErrInvalidConfig", err)
	}
}
