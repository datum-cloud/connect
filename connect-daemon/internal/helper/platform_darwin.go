package helper

import "fmt"

// CheckPlatform reports whether the helper on this platform can serve
// every approval in cfg. On macOS it refuses an approval with a site: LAN
// forwarding and site-to-site routing need Linux.
func CheckPlatform(cfg Config) error {
	for _, a := range cfg.Networks {
		if a.Site != nil {
			return fmt.Errorf("helper: %s: site routing (LAN forwarding and site-to-site) is supported on Linux only; approve the network without its site", a.Interface)
		}
	}
	return nil
}
