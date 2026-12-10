package daemonservice

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"go.datum.net/datumctl-plugins/connect/internal/daemoninstall"
	"go.datum.net/datumctl-plugins/connect/internal/state"
)

// This file sets up the Go daemon's root helper, connect-network-helper.
// The Go daemon's setup plan carries "helper_approval", the document the
// helper's own "approve" command reads; the Rust daemon's plan has no such
// field and keeps using EnsureNetworking.
//
// The user side (EnsureGoNetworking) checks the helper executable and runs
// one sudo command: this plugin's hidden "daemon helper approve". That root
// side (installGoHelper) copies the executable to a root-owned path, pipes
// the document to "connect-network-helper approve", checks the result with
// "connect-network-helper check", stops a Rust helper service left for the
// same user, and starts the helper: on Linux the systemd instance
// datum-connect-network-helper@<uid> running a copy named by its SHA-256
// (helper_go_systemd.go), on macOS the launchd job
// net.datum.connect.network-helper.<uid> running the copy in
// /Library/PrivilegedHelperTools/datum-connect (helper_go_darwin.go). Other
// platforms refuse (helper_go_other.go).

// GoHelperDocument is the approval document of the Go helper, as
// `connect-network-helper approve` reads it. The plugin decodes it strictly
// to show the administrator what they approve; the helper validates it
// again, as root, before anything is written.
type GoHelperDocument struct {
	Version    int                 `json:"version"`
	AllowedUID uint32              `json:"allowed_uid"`
	Networks   []GoNetworkApproval `json:"networks"`
	Policy     *GoHelperPolicy     `json:"policy,omitempty"`
}

// GoNetworkApproval is one network approved exactly.
type GoNetworkApproval struct {
	InterfaceName   string          `json:"interface_name"`
	AddressPrefixes []string        `json:"address_prefixes"`
	Routes          []string        `json:"routes"`
	MTU             int             `json:"mtu"`
	DNS             *GoApprovalDNS  `json:"dns,omitempty"`
	Site            *GoApprovalSite `json:"site,omitempty"`
}

// GoApprovalDNS is a network's approved split DNS.
type GoApprovalDNS struct {
	Resolver string   `json:"resolver"`
	Domains  []string `json:"domains"`
}

// GoApprovalSite is a network's approved site routing.
type GoApprovalSite struct {
	InterfaceName  string   `json:"interface_name"`
	LocalNetworks  []string `json:"local_networks"`
	RemoteNetworks []string `json:"remote_networks"`
	MTU            int      `json:"mtu"`
}

// GoHelperPolicy is the one-time policy that lets later networks inside it
// attach without an administrator.
type GoHelperPolicy struct {
	AddressRanges  []string `json:"address_ranges"`
	MinAddressBits int      `json:"minimum_address_prefix"`
	RouteRanges    []string `json:"route_ranges"`
	MinRouteBits   int      `json:"minimum_route_prefix"`
	MaxRoutes      int      `json:"maximum_routes_per_attachment"`
	MinMTU         int      `json:"minimum_mtu"`
	MaxMTU         int      `json:"maximum_mtu"`
	MaxActive      int      `json:"maximum_active_attachments"`
	DNSDomains     []string `json:"dns_domains,omitempty"`
}

// maxGoHelperDocument is the helper's own limit on an approval file.
const maxGoHelperDocument = 64 << 10

// ParseGoHelperDocument decodes a plan's helper_approval and checks what
// the plugin can before elevating: one user, the one this process runs as
// when uid is that user, at most one network, and policy ranges inside the
// unique local range. The helper checks everything again as root.
func ParseGoHelperDocument(data []byte, uid uint32) (GoHelperDocument, error) {
	var doc GoHelperDocument
	if len(data) == 0 || len(data) > maxGoHelperDocument {
		return doc, errors.New("daemon returned no usable network helper approval; nothing was elevated")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&doc); err != nil {
		return doc, fmt.Errorf("daemon returned a network helper approval this plugin cannot read; upgrade the plugin. Nothing was elevated: %w", err)
	}
	if decoder.Decode(new(any)) != io.EOF {
		return doc, errors.New("daemon returned trailing data after the network helper approval; nothing was elevated")
	}
	switch {
	case doc.Version != 1:
		return doc, fmt.Errorf("daemon returned network helper approval version %d; upgrade the plugin. Nothing was elevated", doc.Version)
	case doc.AllowedUID == 0 || doc.AllowedUID == ^uint32(0) || doc.AllowedUID != uid:
		return doc, errors.New("daemon returned a network helper approval for another user; nothing was elevated")
	case len(doc.Networks) > 1:
		return doc, errors.New("daemon returned an approval for more than the network being joined; nothing was elevated")
	case len(doc.Networks) == 0 && doc.Policy == nil:
		return doc, errors.New("daemon returned an empty network helper approval; nothing was elevated")
	}
	if p := doc.Policy; p != nil {
		ula := netip.MustParsePrefix("fc00::/7")
		for _, value := range append(append([]string{}, p.AddressRanges...), p.RouteRanges...) {
			prefix, err := netip.ParsePrefix(value)
			if err != nil || !prefix.Addr().Is6() || prefix.Addr().Is4In6() || prefix != prefix.Masked() || prefix.Bits() < ula.Bits() || !ula.Contains(prefix.Addr()) {
				return doc, errors.New("daemon returned a networking policy outside the IPv6 unique local range; nothing was elevated")
			}
		}
	}
	return doc, nil
}

// commandRunner runs a program and returns its combined output. Tests
// replace it to stand in for sudo, systemctl and the helper.
type commandRunner func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error)

func runCommand(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	child := exec.CommandContext(ctx, name, args...)
	var output bytes.Buffer
	if stdin != nil {
		child.Stdin = bytes.NewReader(stdin)
	}
	child.Stdout, child.Stderr = &output, &output
	child.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin"}
	err := child.Run()
	return output.Bytes(), err
}

// runPrivileged runs the sudo command of EnsureGoNetworking, and
// goHelperVersion the helper's version check. Tests replace them.
var (
	runPrivileged   commandRunner = runCommand
	goHelperVersion commandRunner = runCommand
)

var goHelperVersionLine = regexp.MustCompile(`^connect-network-helper protocol ([0-9]+) approvals ([0-9]+)\n?$`)

// GoHelperProtocol is the helper wire protocol this plugin's flow is built
// for. A helper of another protocol would refuse the daemon.
const GoHelperProtocol = 4

// EnsureGoNetworking installs the Go network helper and approves document
// with one administrator prompt. It runs only after the user agreed to what
// the document shows, as the daemon's own user. executable is the helper to
// install; empty downloads the one released with this plugin.
func EnsureGoNetworking(cmd *cobra.Command, version, executable string, uid uint32, document []byte, upgrade, replaceApproval bool) error {
	if err := goHelperPlatform(); err != nil {
		return err
	}
	if os.Geteuid() <= 0 || uid != uint32(os.Geteuid()) {
		return errors.New("networking approval must run locally as the daemon's ordinary user")
	}
	if err := refuseContainer(); err != nil {
		return err
	}
	if _, err := ParseGoHelperDocument(document, uid); err != nil {
		return err
	}
	if executable == "" {
		var err error
		executable, err = (daemoninstall.Installer{Root: filepath.Join(state.Dir(), "runtime"), GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, Progress: cmd.ErrOrStderr()}).AcquireHelper(cmd.Context(), version)
		if err != nil {
			return err
		}
	}
	executable, err := filepath.Abs(executable)
	if err != nil {
		return err
	}
	if err := checkGoHelper(cmd.Context(), executable); err != nil {
		return err
	}
	hash, err := executableHash(executable)
	if err != nil {
		return err
	}
	plugin, err := os.Executable()
	if err != nil {
		return err
	}
	args := goHelperApproveArgs(plugin, uid, executable, hash, upgrade, replaceApproval)
	// sudo reads the administrator password from /dev/tty; standard input
	// carries the document.
	output, err := runPrivileged(cmd.Context(), document, args[0], args[1:]...)
	if err != nil {
		if message := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(output)), "Error:")); message != "" {
			return fmt.Errorf("networking approval failed: %s", message)
		}
		return fmt.Errorf("networking approval failed; your user daemon and login are unchanged: %w", err)
	}
	if len(output) > 0 {
		_, _ = cmd.ErrOrStderr().Write(output)
	}
	return nil
}

// goHelperApproveArgs is the sudo command line of the root side.
func goHelperApproveArgs(plugin string, uid uint32, executable, hash string, upgrade, replaceApproval bool) []string {
	args := []string{"/usr/bin/sudo", "--", plugin, "daemon", "helper", "approve", "--uid", strconv.FormatUint(uint64(uid), 10), "--executable", executable, "--sha256", hash}
	if upgrade {
		args = append(args, "--upgrade")
	}
	if replaceApproval {
		args = append(args, "--replace-approval")
	}
	return args
}

// checkGoHelper runs the helper as the user, which needs no privilege, to
// make sure it is the Go helper of the protocol this flow expects before
// anyone is asked for a password.
func checkGoHelper(ctx context.Context, executable string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	output, err := goHelperVersion(ctx, nil, executable, "version")
	match := goHelperVersionLine.FindSubmatch(output)
	if err != nil || match == nil {
		return fmt.Errorf("%s is not the Go network helper; rerun the join with --helper-executable /absolute/path/to/connect-network-helper", executable)
	}
	if protocol, _ := strconv.Atoi(string(match[1])); protocol != GoHelperProtocol {
		return fmt.Errorf("%s speaks network helper protocol %d, and this plugin sets up protocol %d; use the helper released with this plugin", executable, protocol, GoHelperProtocol)
	}
	return nil
}

// The plugin's own executable and the check that root may run it, which
// tests replace.
var (
	pluginExecutable = func() (string, error) {
		path, err := os.Executable()
		if err != nil {
			return "", err
		}
		return filepath.EvalSymlinks(path)
	}
	trustedPluginPath = validatePrivilegedExecutable
	hashCheckCommand  = func() string {
		if runtime.GOOS == "darwin" {
			return "/usr/bin/shasum -a 256 -c -"
		}
		return "sha256sum -c -"
	}
)

// GoHelperManualCommand is what a script prints instead of prompting: the
// exact command an administrator runs to approve document, with the
// document as a here-document. It returns "" when it cannot name an exact
// command.
//
// The command is for someone other than the user, so it never has them run
// a program the user can change as root unchecked:
//
//   - When the installed helper is current and no executable is given, it
//     runs the installed helper's own "approve". Root owns that helper.
//   - Otherwise, given the helper executable, it runs this plugin's root
//     side, which installs the helper after checking its SHA-256. When root
//     owns the plugin and every directory above it, the plugin runs where it
//     is. When not, the command copies the plugin into a directory only
//     root can write, checks the copy's SHA-256 against the one printed,
//     and runs the copy, so the user cannot swap the plugin between the
//     check and the run.
func GoHelperManualCommand(uid uint32, document []byte, executable string, replaceApproval, current bool) string {
	if goHelperPlatform() != nil {
		return ""
	}
	heredoc := " <<'EOF'\n" + strings.TrimSpace(string(document)) + "\nEOF"
	if installed := installedGoHelper(uid); current && installed != "" && executable == "" {
		line := []string{"sudo", installed, "approve", "-uid", strconv.FormatUint(uint64(uid), 10)}
		if replaceApproval {
			line = append(line, "-replace")
		}
		return shellLine(line) + heredoc
	}
	if executable == "" {
		return ""
	}
	executable, err := filepath.Abs(executable)
	if err != nil {
		return ""
	}
	hash, err := executableHash(executable)
	if err != nil {
		return ""
	}
	plugin, err := pluginExecutable()
	if err != nil {
		return ""
	}
	if trustedPluginPath(plugin) == nil {
		line := goHelperApproveArgs(plugin, uid, executable, hash, false, replaceApproval)
		line[0] = "sudo"
		return shellLine(line) + heredoc
	}
	pluginHash, err := executableHash(plugin)
	if err != nil {
		return ""
	}
	// The copy's path is a shell variable, so it is spliced in unquoted.
	line := goHelperApproveArgs("", uid, executable, hash, false, replaceApproval)
	line[0] = "sudo"
	quoted := shellLine(line[:2]) + ` "$dir/datumctl-connect" ` + shellLine(line[3:])
	// The header never repeats the plugin's path: its owner chooses that
	// path, and a line break in it would end the comment and put the rest
	// on a line of its own for root to run.
	return "# The plugin is not in a directory only root can change, so this copies it\n" +
		"# where only root can write, checks the copy is the plugin with SHA-256\n" +
		"# " + pluginHash + ", and runs the copy as root. Compare that SHA-256\n" +
		"# with a build of the plugin you trust first. It runs in a subshell, which\n" +
		"# exits non-zero when any step fails, after removing the copy.\n" +
		"(\n" +
		"dir=$(sudo mktemp -d) || exit\n" +
		"sudo cp -- " + shellQuote(plugin) + ` "$dir/datumctl-connect" &&` + "\n" +
		"{ echo " + shellQuote(pluginHash+"  ") + `"$dir/datumctl-connect" | sudo ` + hashCheckCommand() + " ||\n" +
		"  { echo " + shellQuote(pluginChangedMessage) + " >&2; false; }; } &&\n" +
		quoted + heredoc + "\n" +
		"status=$?\n" +
		`sudo rm -rf -- "$dir"` + "\n" +
		"exit $status\n" +
		")"
}

// pluginChangedMessage is what the printed command says when the plugin
// no longer matches the SHA-256 it printed.
const pluginChangedMessage = "The plugin changed after this command was printed, so nothing ran as root. Run the join again to print a new command."

// shellLine quotes each word of line for a POSIX shell.
func shellLine(line []string) string {
	quoted := make([]string, len(line))
	for i, word := range line {
		quoted[i] = shellQuote(word)
	}
	return strings.Join(quoted, " ")
}

func shellQuote(word string) string {
	if word != "" && strings.Trim(word, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./=@%+:,") == "" {
		return word
	}
	return "'" + strings.ReplaceAll(word, "'", `'\''`) + "'"
}

// helperApproveCommand is the hidden root side of EnsureGoNetworking.
func helperApproveCommand() *cobra.Command {
	var uid uint32
	var executable, digest string
	var upgrade, replaceApproval bool
	cmd := &cobra.Command{Use: "approve", Hidden: true, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if err := goHelperPlatform(); err != nil {
			return err
		}
		if err := requireSystemPrivileges(); err != nil {
			return err
		}
		if uid == 0 || uid == ^uint32(0) {
			return errors.New("a non-root --uid is required")
		}
		if !filepath.IsAbs(executable) || len(digest) != 64 {
			return errors.New("absolute helper executable and SHA-256 required")
		}
		if _, err := hex.DecodeString(digest); err != nil {
			return err
		}
		document, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), maxGoHelperDocument+1))
		if err != nil {
			return err
		}
		if _, err := ParseGoHelperDocument(document, uid); err != nil {
			return err
		}
		return installGoHelper(cmd.Context(), cmd.ErrOrStderr(), goHelperRequest{
			UID: uid, Source: executable, Digest: digest, Document: document, Upgrade: upgrade, Replace: replaceApproval,
		})
	}}
	cmd.Flags().Uint32Var(&uid, "uid", 0, "Approved user ID")
	cmd.Flags().StringVar(&executable, "executable", "", "Verified network helper to install")
	cmd.Flags().StringVar(&digest, "sha256", "", "Expected executable digest")
	cmd.Flags().BoolVar(&upgrade, "upgrade", false, "Approve restarting the helper on a new executable; active IP attachments disconnect")
	cmd.Flags().BoolVar(&replaceApproval, "replace-approval", false, "Replace a changed administrator approval or policy")
	return cmd
}

// madeDirs records the directories a setup run created, so a run that
// fails can remove them again.
type madeDirs []string

// add records path. A nil madeDirs records nothing.
func (m *madeDirs) add(path string) {
	if m != nil {
		*m = append(*m, path)
	}
}

// mkdir creates path with mode unless it exists, and records it when it
// did not.
func (m *madeDirs) mkdir(path string, mode os.FileMode) error {
	err := os.Mkdir(path, mode)
	if err == nil {
		m.add(path)
		return nil
	}
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	return err
}

// lock takes the installer lock in dir, recording dir when the lock
// created it.
func (m *madeDirs) lock(dir string) (func(), error) {
	_, err := os.Lstat(dir)
	missing := errors.Is(err, os.ErrNotExist)
	unlock, err := daemoninstall.Lock(dir)
	if err == nil && missing {
		m.add(dir)
	}
	return unlock, err
}

// removeEmpty removes, newest first, each recorded directory that is still
// empty. A directory that holds anything stays: rmdir refuses it, and so
// does every directory above it.
func (m madeDirs) removeEmpty() {
	for i := len(m) - 1; i >= 0; i-- {
		_ = syscall.Rmdir(m[i])
	}
}

// goHelperRequest is what the root side installs and approves: the helper
// executable the user verified, its digest, and the approval document.
type goHelperRequest struct {
	UID              uint32
	Source, Digest   string
	Document         []byte
	Upgrade, Replace bool
}

// errGoHelperUnsupported is the answer on a platform without a Go helper
// setup yet.
func errGoHelperUnsupported(platform string) error {
	return fmt.Errorf("setting up the network helper of this daemon is not supported on %s yet; nothing was changed", platform)
}
