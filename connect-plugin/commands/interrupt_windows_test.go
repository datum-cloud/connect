//go:build windows

package commands

// Windows has no way for a process to send itself the interrupt a console
// sends on Ctrl-C, so the cases that need one are skipped there.
const canInterruptSelf = false

func interruptSelf() {}
