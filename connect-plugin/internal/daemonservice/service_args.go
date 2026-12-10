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

// goDaemonPackage is the main package of the Connect daemon.
const goDaemonPackage = "go.datum.net/connect-daemon/cmd/connectd"

// isGoDaemon reports whether path is the Connect daemon this plugin
// installs, without running it: a Go executable carries its main package's
// path in its build information. The daemon an earlier release shipped
// under the same name, datum-connectd, has none.
func isGoDaemon(path string) bool {
	info, err := buildinfo.ReadFile(path)
	return err == nil && info.Path == goDaemonPackage
}

// daemonFlag is one flag an installed service may pass the daemon, and
// whether the daemon still takes it.
type daemonFlag struct {
	value bool // takes a value
	// drop means the daemon has no such feature: the flag is removed with
	// a notice.
	drop bool
}

// daemonFlags is every flag a service of this daemon, or of the daemon an
// earlier release installed under the same service, may pass. An upgrade
// keeps what the daemon takes and drops the features it does not have. A
// flag not in the table is refused, which leaves the service unchanged.
var daemonFlags = map[string]daemonFlag{
	"repo":             {value: true},
	"state-dir":        {value: true},
	"port":             {value: true},
	"log-file":         {value: true},
	"forward-networks": {value: true},
	"site-networks":    {value: true},
	"helper-socket":    {value: true},
	"debug":            {},
	"credentials-file": {value: true},
	"local-ip-config":  {value: true, drop: true},
	"relay-urls":       {value: true, drop: true},
	"masque-config":    {value: true, drop: true},
	"offline":          {drop: true},
	"windows-service":  {drop: true},
}

// serviceArguments returns the daemon arguments of an installed service as
// the daemon takes them, with notices of what was dropped. It refuses an
// argument it does not know.
func serviceArguments(args []string) ([]string, []string, error) {
	var out, notices []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "serve" && i == 0 {
			// The daemon's default command, written out.
			out = append(out, arg)
			continue
		}
		if !strings.HasPrefix(arg, "-") {
			return nil, nil, fmt.Errorf("the service passes an unexpected argument %q", arg)
		}
		name, _, inline := strings.Cut(strings.TrimLeft(arg, "-"), "=")
		flag, known := daemonFlags[name]
		if !known {
			return nil, nil, fmt.Errorf("the service passes %s, which the daemon does not take", "--"+name)
		}
		tokens := []string{arg}
		if flag.value && !inline {
			if i+1 >= len(args) {
				return nil, nil, fmt.Errorf("the service passes --%s without a value", name)
			}
			i++
			tokens = append(tokens, args[i])
		}
		if flag.drop {
			notices = append(notices, fmt.Sprintf("removed --%s, which the daemon does not support", name))
			continue
		}
		out = append(out, tokens...)
	}
	return out, notices, nil
}

// rewriteServiceArguments rewrites the daemon arguments of a service
// definition as the daemon takes them. Everything else in the definition is
// kept. The definition comes back unchanged when no argument changes.
func rewriteServiceArguments(goos string, content []byte) ([]byte, []string, error) {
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
	args, notices, err := serviceArguments(program[1:])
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
