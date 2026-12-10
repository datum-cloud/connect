//go:build !darwin

package helper

// CheckPlatform reports whether the helper on this platform can serve
// every approval in cfg.
func CheckPlatform(cfg Config) error { return nil }
