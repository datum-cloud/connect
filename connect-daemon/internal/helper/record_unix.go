//go:build linux || darwin

package helper

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"golang.org/x/sys/unix"
)

// recordName accepts the names of the helper's records.
var recordName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}\.json$`)

func recordPath(stateDir, name string) (string, error) {
	if !recordName.MatchString(name) {
		return "", fmt.Errorf("helper: refusing record name %q", name)
	}
	return filepath.Join(stateDir, name), nil
}

// saveRecord writes a record of the helper's root-owned state directory
// in one step. See Backend.SaveRecord.
func saveRecord(stateDir, name string, data []byte) error {
	path, err := recordPath(stateDir, name)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("helper: create record: %w", err)
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
		return fmt.Errorf("helper: write record %s: %w", name, err)
	}
	return nil
}

// loadRecord reads a record that root owns and nobody else can read.
func loadRecord(stateDir, name string) ([]byte, error) { return loadRecordOwnedBy(stateDir, name, 0) }

// loadRecordOwnedBy is loadRecord with the owner as an argument, so a test
// can read a record it owns.
func loadRecordOwnedBy(stateDir, name string, owner uint32) ([]byte, error) {
	path, err := recordPath(stateDir, name)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("helper: open record: %w", &os.PathError{Op: "open", Path: path, Err: err})
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, fmt.Errorf("helper: stat record: %w", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != owner || st.Mode&0o077 != 0 || st.Size > MaxConfigSize {
		return nil, fmt.Errorf("helper: record %s must be a private regular file of user %d: %w", path, owner, os.ErrPermission)
	}
	data := make([]byte, st.Size)
	if _, err := f.ReadAt(data, 0); err != nil {
		return nil, fmt.Errorf("helper: read record: %w", err)
	}
	return data, nil
}

// deleteRecord removes a record and succeeds when there is none.
func deleteRecord(stateDir, name string) error {
	path, err := recordPath(stateDir, name)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("helper: delete record: %w", err)
	}
	return nil
}
