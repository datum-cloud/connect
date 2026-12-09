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
	} {
		if got := run(test.args); got != test.code {
			t.Errorf("%s: exit %d, want %d", name, got, test.code)
		}
	}
}
