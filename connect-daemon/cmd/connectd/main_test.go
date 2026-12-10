package main

import "testing"

func TestRunPicksTheMode(t *testing.T) {
	for name, test := range map[string]struct {
		args []string
		code int
	}{
		"unknown command":           {[]string{"daemonize"}, exitConfig},
		"tunnel without a key":      {[]string{"tunnel"}, exitConfig},
		"tunnel with a bad flag":    {[]string{"tunnel", "-shell"}, exitConfig},
		"serve with a bad flag":     {[]string{"serve", "-shell"}, exitConfig},
		"flags alone mean serve":    {[]string{"-port", "0"}, exitConfig},
		"serve with a stray word":   {[]string{"serve", "extra"}, exitConfig},
		"serve with a port too big": {[]string{"serve", "--port", "70000"}, exitConfig},
		"forward to a public range": {[]string{"serve", "-forward-networks", "0.0.0.0/0"}, exitConfig},
		"forward to garbage":        {[]string{"serve", "-forward-networks", "192.168.1.0/24;rm"}, exitConfig},
		"forward to IPv6":           {[]string{"serve", "-forward-networks", "fd00::/64"}, exitConfig},
		"sites without forwarding":  {[]string{"serve", "-site-networks", "10.0.5.0/24"}, exitConfig},
		"relative credentials file": {[]string{"serve", "--credentials-file", "credentials.json"}, exitConfig},
	} {
		if got := run(test.args); got != test.code {
			t.Errorf("%s: exit %d, want %d", name, got, test.code)
		}
	}
}

// The plugin reads the release from --version, and refuses an executable
// whose output does not start with the daemon's name.
func TestVersion(t *testing.T) {
	if got := versionLine(); got != "datum-connectd "+version {
		t.Errorf("versionLine = %q", got)
	}
	for _, arg := range []string{"--version", "-version", "version"} {
		if code := run([]string{arg}); code != 0 {
			t.Errorf("%s: exit %d", arg, code)
		}
	}
}
