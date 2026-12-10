//go:build unix

package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestOpenStoreRefusesAStateDirectoryOthersControl checks that the daemon
// uses no state directory that another user owns or that group or others
// may write, and changes nothing in one it refuses.
func TestOpenStoreRefusesAStateDirectoryOthersControl(t *testing.T) {
	for _, dirs := range [][]string{{""}, {"daemon"}} {
		which := filepath.Join(append([]string{"state"}, dirs...)...)
		t.Run("writable "+which, func(t *testing.T) {
			state := filepath.Join(t.TempDir(), "state")
			open := filepath.Join(state, dirs[0])
			if err := os.MkdirAll(open, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(open, 0o777); err != nil {
				t.Fatal(err)
			}
			s, err := openStore(state)
			if err == nil {
				s.close()
				t.Fatal("opened a directory others may write")
			}
			if !strings.Contains(err.Error(), "group or others may write") || !strings.Contains(err.Error(), open) {
				t.Errorf("err %v", err)
			}
			if info, err := os.Stat(open); err != nil || info.Mode().Perm() != 0o777 {
				t.Errorf("a refused directory was changed: %v, %v", info.Mode(), err)
			}
		})
	}

	t.Run("another user's", func(t *testing.T) {
		state := filepath.Join(t.TempDir(), "state")
		if err := os.Mkdir(state, 0o700); err != nil {
			t.Fatal(err)
		}
		previous := stateUID
		t.Cleanup(func() { stateUID = previous })
		stateUID = func() int { return os.Geteuid() + 1 }
		s, err := openStore(state)
		if err == nil {
			s.close()
			t.Fatal("opened another user's directory")
		}
		if !strings.Contains(err.Error(), "not by the user the daemon runs as") {
			t.Errorf("err %v", err)
		}
	})

	t.Run("its own", func(t *testing.T) {
		state := filepath.Join(t.TempDir(), "state")
		if err := os.Mkdir(state, 0o755); err != nil {
			t.Fatal(err)
		}
		s, err := openStore(state)
		if err != nil {
			t.Fatal(err)
		}
		s.close()
		if info, err := os.Stat(state); err != nil || info.Mode().Perm() != 0o700 {
			t.Errorf("state directory %v, %v; want 0700", info.Mode(), err)
		}
	})
}
