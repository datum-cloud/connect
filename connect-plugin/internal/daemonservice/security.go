package daemonservice

import "os"

// secureServiceState creates the daemon's state directory, private to the
// user the service runs as.
func secureServiceState(path string) error { return os.MkdirAll(path, 0700) }

// securePrivateFile makes path readable and writable by its owner alone.
func securePrivateFile(path string) error { return os.Chmod(path, 0600) }
