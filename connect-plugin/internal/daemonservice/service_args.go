package daemonservice

import (
	"bytes"
	"debug/buildinfo"
	"encoding/xml"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// daemonKind is which daemon an executable is. Releases ship both under the
// name datum-connectd: the Go daemon on macOS and Linux, and the Rust daemon
// on Windows. Their flags differ, so the service arguments depend on it.
type daemonKind int

const (
	rustDaemon daemonKind = iota
	goDaemon
)

func (k daemonKind) String() string {
	if k == goDaemon {
		return "Go"
	}
	return "Rust"
}

// goDaemonPackage is the main package of the Go daemon.
const goDaemonPackage = "go.datum.net/connect-daemon/cmd/connectd"

// executableKind tells the daemons apart without running the executable:
// a Go executable carries its main package's path in its build information,
// and the Rust daemon has none.
func executableKind(path string) daemonKind {
	info, err := buildinfo.ReadFile(path)
	if err == nil && info.Path == goDaemonPackage {
		return goDaemon
	}
	return rustDaemon
}

// errGoCredentialsFile is the refusal of a headless service for the Go
// daemon, which reads the Datum API only with a datumctl login session.
var errGoCredentialsFile = errors.New("this Connect daemon reads the Datum API with your datumctl login session; " +
	"it does not support --credentials-file service credentials. " +
	"Install the service for your user without --credentials-file, then run `datumctl connect up`")

// errUpgradeCredentialsFile refuses to move a service that authenticates
// with a credentials file to the Go daemon.
var errUpgradeCredentialsFile = errors.New("the service authenticates with --credentials-file, which this release's daemon does not support. " +
	"To move to it, run `datumctl connect daemon uninstall`, then `datumctl connect install` and `datumctl connect up` with your datumctl login. " +
	"To keep the current daemon, keep the plugin release you have")

// validateGoDaemonInstall refuses the service modes the Go daemon cannot
// run in, before anything is written. A service in one of them would exit
// on every start.
func validateGoDaemonInstall(o installOptions) error {
	switch {
	case o.credentialsFile != "":
		return errGoCredentialsFile
	case o.system:
		return errors.New("this Connect daemon runs as your user and refuses to run as root; omit --system. " +
			"Only the network helper runs as root, and `datumctl connect join` sets it up")
	case o.localIPConfig != "":
		return errors.New("this Connect daemon does not support --local-ip-config; " +
			"join managed networks with `datumctl connect join` instead")
	}
	return nil
}

// daemonFlag is one flag a daemon's service may carry, and how the other
// daemon takes it.
type daemonFlag struct {
	value bool // takes a value
	// rename is the flag's name for the other daemon; "" keeps it.
	rename string
	// drop means the other daemon has no such feature: the flag is
	// removed with a notice.
	drop bool
	// refuse means the service cannot run without it on the other daemon.
	refuse error
}

// toGo is how each flag of a Rust daemon service carries over to the Go
// daemon, and toRust the reverse. A flag in neither table is left alone
// only when the target daemon has it.
var (
	toGo = map[string]daemonFlag{
		"repo":             {value: true},
		"state-dir":        {value: true},
		"port":             {value: true},
		"log-file":         {value: true},
		"forward-networks": {value: true},
		"site-networks":    {value: true},
		"helper-socket":    {value: true},
		"debug":            {},
		"credentials-file": {value: true, refuse: errUpgradeCredentialsFile},
		"local-ip-config":  {value: true, drop: true},
		"relay-urls":       {value: true, drop: true},
		"masque-config":    {value: true, drop: true},
		"offline":          {drop: true},
		"windows-service":  {drop: true},
	}
	toRust = map[string]daemonFlag{
		"repo":             {value: true},
		"state-dir":        {value: true, rename: "repo"},
		"port":             {value: true},
		"log-file":         {value: true},
		"forward-networks": {value: true},
		"site-networks":    {value: true},
		"credentials-file": {value: true},
		"local-ip-config":  {value: true},
		"relay-urls":       {value: true},
		"masque-config":    {value: true},
		"offline":          {},
		"windows-service":  {},
		"helper-socket":    {value: true, drop: true},
		"debug":            {drop: true},
	}
)

// serviceArgumentsFor returns the daemon arguments of an installed service
// for the target daemon, with notices of what was dropped. It refuses a
// service the target cannot run, and an argument it does not know.
func serviceArgumentsFor(target daemonKind, args []string) ([]string, []string, error) {
	flags := toRust
	if target == goDaemon {
		flags = toGo
	}
	var out, notices []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "serve" && i == 0 {
			// The Go daemon's default command, written out.
			if target == goDaemon {
				out = append(out, arg)
			} else {
				notices = append(notices, "removed the Go daemon's serve command")
			}
			continue
		}
		if !strings.HasPrefix(arg, "-") {
			return nil, nil, fmt.Errorf("the service passes an unexpected argument %q", arg)
		}
		name, value, inline := strings.Cut(strings.TrimLeft(arg, "-"), "=")
		flag, known := flags[name]
		if !known {
			return nil, nil, fmt.Errorf("the service passes %s, which the %s daemon does not take", "--"+name, target)
		}
		tokens := []string{arg}
		if flag.value && !inline {
			if i+1 >= len(args) {
				return nil, nil, fmt.Errorf("the service passes --%s without a value", name)
			}
			i++
			value = args[i]
			tokens = append(tokens, value)
		}
		switch {
		case flag.refuse != nil:
			return nil, nil, flag.refuse
		case flag.drop:
			notices = append(notices, fmt.Sprintf("removed --%s, which the %s daemon does not support", name, target))
		case flag.rename != "":
			out = append(out, "--"+flag.rename, value)
		default:
			out = append(out, tokens...)
		}
	}
	return out, notices, nil
}

// rewriteServiceArguments rewrites the daemon arguments of a service
// definition for the target daemon. Everything else in the definition is
// kept. The definition comes back unchanged when no argument changes.
func rewriteServiceArguments(goos string, content []byte, target daemonKind) ([]byte, []string, error) {
	var program []string
	var err error
	switch goos {
	case "darwin":
		program, err = launchdProgram(content)
	case "linux":
		program, err = systemdProgram(content)
	default:
		return nil, nil, fmt.Errorf("unsupported service platform %s", goos)
	}
	if err != nil {
		return nil, nil, err
	}
	args, notices, err := serviceArgumentsFor(target, program[1:])
	if err != nil {
		return nil, nil, err
	}
	if slices.Equal(args, program[1:]) {
		return content, notices, nil
	}
	program = append(program[:1:1], args...)
	if goos == "darwin" {
		content, err = setLaunchdProgram(content, program)
	} else {
		content, err = setSystemdProgram(content, program)
	}
	return content, notices, err
}

var (
	launchdArgumentsArray = regexp.MustCompile(`(?s)(<key>ProgramArguments</key>\s*<array>)(.*?)(\s*</array>)`)
	launchdString         = regexp.MustCompile(`(?s)\s*<string>(.*?)</string>`)
)

// launchdProgram returns a launchd property list's ProgramArguments.
func launchdProgram(content []byte) ([]string, error) {
	match := launchdArgumentsArray.FindSubmatch(content)
	if match == nil {
		return nil, errors.New("the service does not have a standard ProgramArguments entry")
	}
	inner := match[2]
	var program []string
	for len(bytes.TrimSpace(inner)) > 0 {
		loc := launchdString.FindSubmatchIndex(inner)
		if loc == nil || loc[0] != 0 {
			return nil, errors.New("the service's ProgramArguments holds something other than strings")
		}
		var value string
		element := append(append([]byte("<string>"), inner[loc[2]:loc[3]]...), "</string>"...)
		if err := xml.Unmarshal(element, &value); err != nil {
			return nil, fmt.Errorf("decode the service arguments: %w", err)
		}
		program = append(program, value)
		inner = inner[loc[1]:]
	}
	if len(program) == 0 {
		return nil, errors.New("the service's ProgramArguments is empty")
	}
	return program, nil
}

// setLaunchdProgram replaces a launchd property list's ProgramArguments,
// in the layout kardianos/service writes.
func setLaunchdProgram(content []byte, program []string) ([]byte, error) {
	var inner bytes.Buffer
	for _, value := range program {
		inner.WriteString("\n\t\t<string>")
		if err := xml.EscapeText(&inner, []byte(value)); err != nil {
			return nil, err
		}
		inner.WriteString("</string>")
	}
	loc := launchdArgumentsArray.FindSubmatchIndex(content)
	if loc == nil {
		return nil, errors.New("the service does not have a standard ProgramArguments entry")
	}
	updated := slices.Concat(content[:loc[4]], inner.Bytes(), content[loc[5]:])
	return updated, nil
}

// systemdExecStart finds the one ExecStart line of a unit.
func systemdExecStart(content []byte) (start, end int, err error) {
	count, offset := 0, 0
	for _, line := range strings.SplitAfter(string(content), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "ExecStart=") {
			count++
			start, end = offset, offset+len(line)
		}
		offset += len(line)
	}
	if count != 1 {
		return 0, 0, errors.New("the service does not have one ExecStart line")
	}
	return start, end, nil
}

// systemdProgram returns a systemd unit's ExecStart command, as
// kardianos/service writes it: the executable with spaces as \x20, then
// each argument double-quoted with \" for a quote.
func systemdProgram(content []byte) ([]string, error) {
	start, end, err := systemdExecStart(content)
	if err != nil {
		return nil, err
	}
	line := strings.TrimSpace(string(content[start:end]))
	command := strings.TrimPrefix(line, "ExecStart=")
	var program []string
	for i := 0; i < len(command); {
		switch c := command[i]; {
		case c == ' ' || c == '\t':
			i++
		case c == '"':
			var b strings.Builder
			i++
			closed := false
			for i < len(command) {
				if command[i] == '\\' && i+1 < len(command) && command[i+1] == '"' {
					b.WriteByte('"')
					i += 2
					continue
				}
				if command[i] == '"' {
					closed = true
					i++
					break
				}
				b.WriteByte(command[i])
				i++
			}
			if !closed {
				return nil, errors.New("the service's ExecStart has an unterminated quote")
			}
			program = append(program, b.String())
		default:
			j := strings.IndexAny(command[i:], " \t")
			if j < 0 {
				j = len(command) - i
			}
			token := command[i : i+j]
			if len(program) == 0 {
				token = strings.ReplaceAll(token, `\x20`, " ")
			}
			program = append(program, token)
			i += j
		}
	}
	if len(program) == 0 {
		return nil, errors.New("the service's ExecStart is empty")
	}
	return program, nil
}

// setSystemdProgram replaces a systemd unit's ExecStart command.
func setSystemdProgram(content []byte, program []string) ([]byte, error) {
	start, end, err := systemdExecStart(content)
	if err != nil {
		return nil, err
	}
	line := string(content[start:end])
	indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
	newline := line[len(strings.TrimRight(line, "\r\n")):]
	var b strings.Builder
	b.WriteString(indent + "ExecStart=" + strings.ReplaceAll(program[0], " ", `\x20`))
	for _, arg := range program[1:] {
		b.WriteString(` "` + strings.ReplaceAll(arg, `"`, `\"`) + `"`)
	}
	b.WriteString(newline)
	return slices.Concat(content[:start], []byte(b.String()), content[end:]), nil
}
