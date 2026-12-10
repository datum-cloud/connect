package helper

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"regexp"
)

var userStateDir = regexp.MustCompile(`^datum-connect-network-([0-9]{1,10})$`)

// stateNamespace names what the helper that keeps its state in stateDir
// leaves on the host, so that helpers of different users never take each
// other's: "u" and the user ID for a user's default directory, else "s" and
// a hash of the directory. On macOS it is part of every pf anchor's name,
// and on Linux of every interface's alias.
func stateNamespace(stateDir string) string {
	if m := userStateDir.FindStringSubmatch(filepath.Base(stateDir)); m != nil {
		return "u" + m[1]
	}
	sum := sha256.Sum256([]byte(stateDir))
	return "s" + hex.EncodeToString(sum[:4])
}
