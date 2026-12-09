//go:build !unix

package binding

import "errors"

// validateHelper refuses every helper: the ownership checks need Unix.
func validateHelper(string) error {
	return errors.New("binding: datumctl login sessions need a Unix daemon")
}
