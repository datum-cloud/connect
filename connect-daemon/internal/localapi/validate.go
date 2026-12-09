package localapi

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// validateProject applies the rules of ProjectId in
// connect-lib/lib/src/identifiers.rs, with the same messages. A project ID is
// used as one path component of the daemon's state.
func validateProject(value string) error {
	switch {
	case value == "":
		return errors.New("project ID must not be empty")
	case value == ".":
		return errors.New("project ID must not be '.'")
	case value == "..":
		return errors.New("project ID must not be '..'")
	case strings.HasPrefix(value, "/"):
		return errors.New("project ID must not be absolute")
	case strings.ContainsAny(value, `/\`):
		return errors.New(`project ID must not contain '/' or '\'`)
	case strings.Contains(value, ":"):
		return errors.New("project ID must not contain ':'")
	case strings.HasSuffix(value, ".") || strings.HasSuffix(value, " "):
		return errors.New("project ID must not end in a dot or space")
	}
	stem, _, _ := strings.Cut(value, ".")
	switch upper := strings.ToUpper(stem); {
	case upper == "CON", upper == "PRN", upper == "AUX", upper == "NUL",
		len(upper) == 4 && (strings.HasPrefix(upper, "COM") || strings.HasPrefix(upper, "LPT")) && upper[3] >= '1' && upper[3] <= '9':
		return fmt.Errorf("project ID must not use reserved Windows device name '%s'", stem)
	}
	if index := strings.IndexByte(value, 0); index >= 0 {
		return fmt.Errorf("project ID must not contain NUL (at byte %d)", index)
	}
	for index, character := range value {
		if unicode.IsControl(character) {
			return fmt.Errorf("project ID must not contain control characters (at byte %d)", index)
		}
	}
	return nil
}

func lowerAlphanumeric(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}

// validNetwork applies the rules of TunnelId in identifiers.rs: a lowercase
// DNS subdomain.
func validNetwork(value string) bool {
	if value == "" || len(value) > 253 {
		return false
	}
	for label := range strings.SplitSeq(value, ".") {
		if label == "" || len(label) > 63 || !lowerAlphanumeric(label[0]) || !lowerAlphanumeric(label[len(label)-1]) {
			return false
		}
		for i := 0; i < len(label); i++ {
			if !lowerAlphanumeric(label[i]) && label[i] != '-' {
				return false
			}
		}
	}
	return true
}

// validDeviceName is the Connector name check of the Rust up handler.
func validDeviceName(value string) bool {
	if value == "" || len(value) > 63 || strings.HasPrefix(value, "-") || strings.HasSuffix(value, "-") {
		return false
	}
	for i := 0; i < len(value); i++ {
		if !lowerAlphanumeric(value[i]) && value[i] != '-' {
			return false
		}
	}
	return true
}
