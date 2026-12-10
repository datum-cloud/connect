//go:build !linux && !darwin

package helper

// Load is not implemented on this platform.
func Load(path string) (Config, error) { return Config{}, unsupportedOS("reading approvals") }

// Save is not implemented on this platform.
func Save(path string, cfg Config) error { return unsupportedOS("writing approvals") }

// EnsureStateDir is not implemented on this platform.
func EnsureStateDir(dir string) error { return unsupportedOS("creating the state directory") }
