//go:build darwin || linux

package daemonservice

import (
	"fmt"
	"os"
)

func requireSystemPrivileges() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("managing the networking helper requires administrator privileges; rerun this command with sudo")
	}
	return nil
}
