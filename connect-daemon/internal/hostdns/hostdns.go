// Package hostdns points the host's resolver at a project network's private
// DNS resolver for the network's own domains, and nowhere else.
//
// It configures split DNS on one tunnel interface: queries under the given
// domains go to the given resolver over that interface, and every other
// query keeps using the host's normal DNS. The only backend is
// systemd-resolved, driven through resolvectl. The package never edits
// /etc/resolv.conf. On a host it cannot configure it returns an error that
// matches ErrUnsupported and says what to set up by hand.
//
// Apply and Clear change system state and need root, so the root helper
// calls them. Everything they pass to resolvectl is validated first.
package hostdns

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

const (
	// MaxDomains is the most domains one Config may carry.
	MaxDomains = 16
	// MaxDomainLength is the longest domain accepted, in bytes.
	MaxDomainLength = 253

	maxLabelLength     = 63
	maxInterfaceLength = 15 // IFNAMSIZ less the terminating NUL

	resolvConfPath = "/etc/resolv.conf"
)

// resolvectlPaths are the only places resolvectl is looked for. The caller
// runs as root, so PATH is not searched.
var resolvectlPaths = []string{"/usr/bin/resolvectl", "/bin/resolvectl"}

// stubResolvers are the loopback addresses systemd-resolved listens on.
var stubResolvers = map[string]bool{"127.0.0.53": true, "127.0.0.54": true}

// ErrInvalidConfig is matched by every validation error.
var ErrInvalidConfig = errors.New("hostdns: invalid config")

// ErrUnsupported is matched by the error Apply returns when the host has no
// resolver this package can configure. The concrete error is an
// *UnsupportedError.
var ErrUnsupported = errors.New("hostdns: host DNS setup is not supported on this machine")

// UnsupportedError says why the host could not be configured. Its message
// names the settings to configure by hand.
type UnsupportedError struct {
	// Reason is what the package found, for example that /etc/resolv.conf
	// does not point at systemd-resolved.
	Reason string
	// Resolver and Domains are the settings Apply was asked for. They are
	// empty when the failure is not tied to a Config.
	Resolver netip.Addr
	Domains  []string
}

func (e *UnsupportedError) Error() string {
	msg := ErrUnsupported.Error() + ": " + e.Reason
	if e.Resolver.IsValid() && len(e.Domains) > 0 {
		msg += fmt.Sprintf("; to use private DNS, configure the host's resolver by hand to send queries for %s to [%s]:53",
			strings.Join(e.Domains, ", "), e.Resolver)
	}
	return msg
}

// Is reports that the error matches ErrUnsupported.
func (e *UnsupportedError) Is(target error) bool { return target == ErrUnsupported }

// Config is the split-DNS setup for one tunnel interface.
type Config struct {
	// Interface is the tunnel interface the resolver is reached through.
	Interface string
	// Resolver is the private DNS resolver. It must be a unicast IPv6
	// address without a zone.
	Resolver netip.Addr
	// Domains are the DNS suffixes to send to Resolver, such as
	// "datum.internal". Each is lowercase, has at least two labels, and has
	// no trailing dot or wildcard. Names under a domain match it too.
	Domains []string
}

// Validate reports whether the Config is safe to apply. Its error matches
// ErrInvalidConfig.
func (c Config) Validate() error {
	if err := validateInterface(c.Interface); err != nil {
		return err
	}
	r := c.Resolver
	switch {
	case !r.IsValid():
		return invalid("resolver address is required")
	case !r.Is6() || r.Is4In6():
		return invalid("resolver %s is not an IPv6 address", r)
	case r.Zone() != "":
		return invalid("resolver %s must not have a zone", r)
	case !r.IsGlobalUnicast():
		return invalid("resolver %s is not a unicast address that can be routed", r)
	}
	if len(c.Domains) == 0 {
		return invalid("at least one domain is required")
	}
	if len(c.Domains) > MaxDomains {
		return invalid("%d domains given, at most %d are allowed", len(c.Domains), MaxDomains)
	}
	seen := make(map[string]bool, len(c.Domains))
	for _, d := range c.Domains {
		if err := validateDomain(d); err != nil {
			return err
		}
		if seen[d] {
			return invalid("domain %q is listed twice", d)
		}
		seen[d] = true
	}
	return nil
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidConfig, fmt.Sprintf(format, args...))
}

// validateInterface accepts the names the daemon gives its own interfaces:
// a letter followed by letters, digits, '_', '-' or '.'. Starting with a
// letter keeps a name from being read as an option or as an interface index
// by resolvectl.
func validateInterface(name string) error {
	if name == "" {
		return invalid("interface name is required")
	}
	if len(name) > maxInterfaceLength {
		return invalid("interface name %q is longer than %d bytes", name, maxInterfaceLength)
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		letter := b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
		if letter || i > 0 && (b >= '0' && b <= '9' || b == '_' || b == '-' || b == '.') {
			continue
		}
		return invalid("interface name %q has a character that is not allowed at byte %d", name, i)
	}
	return nil
}

// validateDomain accepts a lowercase DNS name of at least two labels. The
// root domain and single labels are refused so a tunnel can never capture
// all DNS or a whole top-level domain.
func validateDomain(d string) error {
	if d == "" {
		return invalid("empty domain")
	}
	if len(d) > MaxDomainLength {
		return invalid("domain of %d bytes is longer than %d", len(d), MaxDomainLength)
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return invalid("domain %q must have at least two labels", d)
	}
	for _, label := range labels {
		if label == "" {
			return invalid("domain %q has an empty label or is the root domain", d)
		}
		if len(label) > maxLabelLength {
			return invalid("domain %q has a label longer than %d bytes", d, maxLabelLength)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return invalid("domain %q has a label that starts or ends with a hyphen", d)
		}
		for i := 0; i < len(label); i++ {
			b := label[i]
			if b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-' {
				continue
			}
			return invalid("domain %q has a character that is not a lowercase letter, digit or hyphen", d)
		}
	}
	return nil
}

// system is the part of the host the package touches. The Linux build backs
// it with the real machine and tests back it with a fake.
type system interface {
	// ReadFile returns the contents of a file.
	ReadFile(path string) ([]byte, error)
	// Executable reports whether path is a regular file that can be run.
	Executable(path string) bool
	// InterfaceExists reports whether a network interface has that name.
	InterfaceExists(name string) (bool, error)
	// Run executes argv with no shell and returns its combined output.
	Run(ctx context.Context, argv []string) ([]byte, error)
}

// manager applies and clears split DNS through a system.
type manager struct {
	sys system
}

// resolvectl returns the path of the resolvectl binary, or "" if there is
// none.
func (m manager) resolvectl() string {
	for _, p := range resolvectlPaths {
		if m.sys.Executable(p) {
			return p
		}
	}
	return ""
}

// detect returns the resolvectl path when systemd-resolved is the host's
// active resolver, and otherwise the reason it is not.
//
// systemd-resolved is active when every nameserver in /etc/resolv.conf is
// its loopback stub. In any other mode programs query the listed servers
// directly, so per-link domains set in systemd-resolved would not take
// effect for them.
func (m manager) detect() (bin, reason string) {
	data, err := m.sys.ReadFile(resolvConfPath)
	if err != nil {
		return "", fmt.Sprintf("cannot read %s (%v)", resolvConfPath, err)
	}
	servers := nameservers(string(data))
	if len(servers) == 0 {
		return "", resolvConfPath + " lists no nameserver, so systemd-resolved is not the active resolver"
	}
	for _, s := range servers {
		if !stubResolvers[s] {
			return "", fmt.Sprintf("%s lists nameserver %s, so systemd-resolved is not the only resolver in use", resolvConfPath, s)
		}
	}
	bin = m.resolvectl()
	if bin == "" {
		return "", "resolvectl is not installed at " + strings.Join(resolvectlPaths, " or ")
	}
	return bin, ""
}

// nameservers returns the nameserver addresses in a resolv.conf.
func nameservers(conf string) []string {
	var out []string
	for line := range strings.SplitSeq(conf, "\n") {
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "nameserver" {
			out = append(out, fields[1])
		}
	}
	return out
}

func (m manager) apply(ctx context.Context, cfg Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	bin, reason := m.detect()
	if bin == "" {
		return &UnsupportedError{Reason: reason, Resolver: cfg.Resolver, Domains: append([]string(nil), cfg.Domains...)}
	}
	exists, err := m.sys.InterfaceExists(cfg.Interface)
	if err != nil {
		return fmt.Errorf("hostdns: look up interface %q: %w", cfg.Interface, err)
	}
	if !exists {
		return fmt.Errorf("hostdns: interface %q does not exist", cfg.Interface)
	}

	// A leading "~" makes a domain routing-only: it selects this link for
	// matching queries without becoming a search suffix.
	domain := []string{bin, "domain", cfg.Interface}
	for _, d := range cfg.Domains {
		domain = append(domain, "~"+d)
	}
	steps := [][]string{
		{bin, "dns", cfg.Interface, cfg.Resolver.String()},
		domain,
		// Keep the link out of the set used for names no domain claims.
		{bin, "default-route", cfg.Interface, "false"},
	}
	for i, argv := range steps {
		if err := m.run(ctx, argv); err != nil {
			if i > 0 {
				// Do not leave the link half configured. The revert must
				// run even when ctx is what failed the step.
				_ = m.run(context.WithoutCancel(ctx), []string{bin, "revert", cfg.Interface})
			}
			return err
		}
	}
	return nil
}

func (m manager) clear(ctx context.Context, iface string) error {
	if err := validateInterface(iface); err != nil {
		return err
	}
	bin := m.resolvectl()
	if bin == "" {
		// Apply cannot have configured anything without resolvectl.
		return nil
	}
	exists, err := m.sys.InterfaceExists(iface)
	if err != nil {
		return fmt.Errorf("hostdns: look up interface %q: %w", iface, err)
	}
	if !exists {
		// systemd-resolved drops a link's settings when the link goes away.
		return nil
	}
	return m.run(ctx, []string{bin, "revert", iface})
}

func (m manager) run(ctx context.Context, argv []string) error {
	out, err := m.sys.Run(ctx, argv)
	if err == nil {
		return nil
	}
	text := strings.TrimSpace(string(out))
	if len(text) > 512 {
		text = text[:512]
	}
	if text == "" {
		return fmt.Errorf("hostdns: %s: %w", strings.Join(argv, " "), err)
	}
	return fmt.Errorf("hostdns: %s: %w: %s", strings.Join(argv, " "), err, text)
}
