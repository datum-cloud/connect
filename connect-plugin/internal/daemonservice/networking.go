package daemonservice

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"runtime"
)

// Toolbox, Podman, and Docker leave these markers. Inside them, root writes the
// helper unit to the container's /etc while systemctl reaches the host's
// systemd, so the helper can never start where the host daemon expects it.
var containerMarkers = []string{"/run/.toolboxenv", "/run/.containerenv", "/.dockerenv"}

func refuseContainer() error {
	if runtime.GOOS != "linux" {
		return nil
	}
	for _, marker := range containerMarkers {
		if _, err := os.Lstat(marker); err == nil {
			return fmt.Errorf("the networking helper must be installed from the host, not inside a container (found %s). Rerun this join from a host terminal; nothing was changed", marker)
		}
	}
	return nil
}

func executableHash(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > 256<<20 {
		return "", fmt.Errorf("invalid helper executable")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, io.LimitReader(f, (256<<20)+1)); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
