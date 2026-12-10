package daemonservice

import "strings"

// The daemon's systemd unit restarts a failed daemon after a short pause,
// and systemd's start limit stops it after unitStartBurst starts within
// unitStartInterval, so a daemon that cannot start does not loop.
const (
	unitRestartSec    = "2"
	unitStartInterval = "60"
	unitStartBurst    = "5"
)

// systemdUnit is the template kardianos renders the daemon's unit from. A
// user unit is wanted by default.target, which the user's service manager
// reaches at login; multi-user.target exists only in the system manager.
// The start limit sits in [Unit], where systemd reads it, right after the
// header, where correctSystemdUnit puts it.
func systemdUnit(system bool) string {
	return `[Unit]
StartLimitIntervalSec=` + unitStartInterval + `
StartLimitBurst=` + unitStartBurst + `
Description={{.Description}}
ConditionFileIsExecutable={{.Path|cmdEscape}}
{{range $i, $dep := .Dependencies}}
{{$dep}} {{end}}

[Service]
ExecStart={{.Path|cmdEscape}}{{range .Arguments}} {{.|cmd}}{{end}}
Restart=on-failure
RestartSec=` + unitRestartSec + `
EnvironmentFile=-/etc/sysconfig/{{.Name}}

[Install]
WantedBy=` + wantedBy(system) + `
`
}

func wantedBy(system bool) string {
	if system {
		return "multi-user.target"
	}
	return "default.target"
}

// correctSystemdUnit rewrites a unit an earlier install wrote to the form
// systemdUnit writes: kardianos's own template waited 120 seconds between
// restarts, put the start limit in [Service], where systemd ignores it,
// and made a user unit wanted by multi-user.target, so it never started
// at login. Everything else, ExecStart included, is kept. A unit in the
// corrected form comes back unchanged.
func correctSystemdUnit(content []byte, system bool) []byte {
	var out strings.Builder
	for line := range strings.SplitAfterSeq(string(content), "\n") {
		trimmed := strings.TrimSpace(line)
		key, _, _ := strings.Cut(trimmed, "=")
		switch {
		case key == "StartLimitInterval" || key == "StartLimitIntervalSec" || key == "StartLimitBurst":
			continue
		case key == "RestartSec":
			line = "RestartSec=" + unitRestartSec + "\n"
		case key == "WantedBy" && strings.TrimSpace(strings.TrimPrefix(trimmed, "WantedBy=")) == wantedBy(!system):
			line = "WantedBy=" + wantedBy(system) + "\n"
		}
		out.WriteString(line)
		if trimmed == "[Unit]" {
			out.WriteString("StartLimitIntervalSec=" + unitStartInterval + "\nStartLimitBurst=" + unitStartBurst + "\n")
		}
	}
	return []byte(out.String())
}
