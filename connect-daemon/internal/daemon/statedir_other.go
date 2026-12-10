//go:build !unix

package daemon

// checkStateDir checks nothing: owners and modes are Unix rules.
func checkStateDir(string) error { return nil }
