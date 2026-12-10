package daemonservice

import (
	"strings"
	"testing"
	"text/template"
)

// kardianosUnit is a user unit as kardianos's own template wrote it.
const kardianosUnit = `[Unit]
Description=Local Datum Connect networking daemon
ConditionFileIsExecutable=/home/u/.local/bin/datum-connectd
 
After=network-online.target 
Wants=network-online.target 

[Service]
StartLimitInterval=5
StartLimitBurst=10
ExecStart=/home/u/.local/bin/datum-connectd "--repo" "/home/u/.local/share/datum-connect"


Restart=on-failure

RestartSec=120
EnvironmentFile=-/etc/sysconfig/datum-connect-daemon

[Install]
WantedBy=multi-user.target
`

func renderUnit(t *testing.T, system bool) string {
	t.Helper()
	identity := func(s string) string { return s }
	tmpl := template.Must(template.New("").Funcs(template.FuncMap{"cmd": identity, "cmdEscape": identity}).Parse(systemdUnit(system)))
	var out strings.Builder
	err := tmpl.Execute(&out, map[string]any{
		"Description": "Local Datum Connect networking daemon", "Path": "/usr/bin/datum-connectd", "Name": serviceName,
		"Arguments": []string{"--repo", "/x"}, "Dependencies": []string{"After=network-online.target"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func TestSystemdUnit(t *testing.T) {
	user, system := renderUnit(t, false), renderUnit(t, true)
	for _, want := range []string{"WantedBy=default.target\n", "RestartSec=2\n", "Restart=on-failure\n", "[Unit]\nStartLimitIntervalSec=60\nStartLimitBurst=5\n"} {
		if !strings.Contains(user, want) {
			t.Errorf("user unit lacks %q:\n%s", want, user)
		}
	}
	if !strings.Contains(system, "WantedBy=multi-user.target\n") || strings.Contains(system, "default.target") {
		t.Errorf("system unit:\n%s", system)
	}
	// What the daemon installs needs no correction.
	for _, unit := range []struct {
		text   string
		system bool
	}{{user, false}, {system, true}} {
		if got := string(correctSystemdUnit([]byte(unit.text), unit.system)); got != unit.text {
			t.Errorf("an installed unit was corrected:\n%s\nto\n%s", unit.text, got)
		}
	}
}

func TestCorrectSystemdUnit(t *testing.T) {
	got := string(correctSystemdUnit([]byte(kardianosUnit), false))
	for _, want := range []string{"[Unit]\nStartLimitIntervalSec=60\nStartLimitBurst=5\nDescription=", "RestartSec=2\n", "WantedBy=default.target\n",
		`ExecStart=/home/u/.local/bin/datum-connectd "--repo" "/home/u/.local/share/datum-connect"` + "\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("corrected unit lacks %q:\n%s", want, got)
		}
	}
	for _, gone := range []string{"StartLimitInterval=5", "StartLimitBurst=10", "RestartSec=120", "multi-user.target"} {
		if strings.Contains(got, gone) {
			t.Errorf("corrected unit keeps %q:\n%s", gone, got)
		}
	}
	if again := string(correctSystemdUnit([]byte(got), false)); again != got {
		t.Errorf("correcting twice changed the unit:\n%s", again)
	}
	// A system unit keeps multi-user.target.
	if system := string(correctSystemdUnit([]byte(kardianosUnit), true)); !strings.Contains(system, "WantedBy=multi-user.target\n") {
		t.Errorf("system unit:\n%s", system)
	}
	if installSection([]byte(kardianosUnit)) == installSection([]byte(got)) {
		t.Error("the correction did not change [Install], so the unit is not enabled again")
	}
}
