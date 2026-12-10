//go:build linux || darwin

package helper

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// TestTrustedEntry checks the decision trustedPath makes for each
// component of a path. A test that does not run as root cannot build a
// path that root owns, so the ownership rule is checked here, on the mode
// and owner lstat reports.
func TestTrustedEntry(t *testing.T) {
	const dir, file, link = unix.S_IFDIR, unix.S_IFREG, unix.S_IFLNK
	tests := []struct {
		name      string
		mode, uid uint32
		mustBeDir bool
		want      bool
	}{
		{"root directory", dir | 0o755, 0, true, true},
		{"root file", file | 0o600, 0, false, true},
		{"root file group-readable", file | 0o644, 0, false, true},
		{"directory of another user", dir | 0o755, 1000, true, false},
		{"file of another user", file | 0o600, 1000, false, false},
		{"group-writable directory", dir | 0o775, 0, true, false},
		{"world-writable directory", dir | 0o757, 0, true, false},
		{"sticky world-writable directory", dir | unix.S_ISVTX | 0o777, 0, true, false},
		{"symlink", link | 0o755, 0, false, false},
		{"file where a directory must be", file | 0o755, 0, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := trustedEntry(tt.mode, tt.uid, tt.mustBeDir); got != tt.want {
				t.Errorf("trustedEntry(%o, %d, %v) = %v, want %v", tt.mode, tt.uid, tt.mustBeDir, got, tt.want)
			}
		})
	}
}

// TestLoadRecordRefusesAnotherOwner: a record that is private and regular
// but owned by anyone but root is refused, and the same file loads for its
// owner, so ownership is the only reason.
func TestLoadRecordRefusesAnotherOwner(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("running as root: the test needs a file root does not own")
	}
	dir := t.TempDir()
	const name = "forwarding-ds0123456789.json"
	want := []byte(`{"interface":"ds0123456789","changed":[]}`)
	if err := os.WriteFile(filepath.Join(dir, name), want, 0o600); err != nil {
		t.Fatal(err)
	}
	if data, err := loadRecord(dir, name); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("loadRecord of a file root does not own = %q, %v; want a permission error", data, err)
	}
	data, err := loadRecordOwnedBy(dir, name, uint32(os.Getuid()))
	if err != nil || string(data) != string(want) {
		t.Fatalf("loadRecordOwnedBy its owner = %q, %v", data, err)
	}
	if err := os.Chmod(filepath.Join(dir, name), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRecordOwnedBy(dir, name, uint32(os.Getuid())); !errors.Is(err, os.ErrPermission) {
		t.Errorf("a record others can read loaded: %v", err)
	}
}
