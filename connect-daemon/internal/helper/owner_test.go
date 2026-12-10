package helper

import "testing"

func TestStateNamespace(t *testing.T) {
	for dir, want := range map[string]string{
		"/var/lib/datum-connect-network-501": "u501",
		"/var/db/datum-connect-network-0":    "u0",
		// Any other directory: "s" and the first 8 hex digits of the
		// SHA-256 of the path.
		"/var/lib/connect-helper":             "s82a41659",
		"/var/lib/datum-connect-network-x501": "s0d6dcee2",
	} {
		if got := stateNamespace(dir); got != want {
			t.Errorf("stateNamespace(%q) = %q, want %q", dir, got, want)
		}
	}
}
