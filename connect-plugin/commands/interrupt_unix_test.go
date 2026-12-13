//go:build !windows

package commands

import "syscall"

const canInterruptSelf = true

// interruptSelf sends this process the SIGINT a terminal sends on Ctrl-C.
func interruptSelf() {
	_ = syscall.Kill(syscall.Getpid(), syscall.SIGINT)
}
