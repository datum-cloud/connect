//go:build linux || darwin

package helper

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

// Load reads and validates an approval file. The file must be a regular
// file that root owns and nobody else can read or write, at a path whose
// every directory root owns and nobody else can write. A file that fails
// any of this is refused, because someone other than root may have written
// it.
func Load(path string) (Config, error) { return load(path, 0, trustedPath) }

// load is Load with the owner and the path check as arguments, so a test
// can read a file it owns.
func load(path string, owner uint32, trust func(path string, directory bool) error) (Config, error) {
	if err := trust(path, false); err != nil {
		return Config{}, err
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return Config{}, fmt.Errorf("helper: open approval file: %w", &os.PathError{Op: "open", Path: path, Err: err})
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	// Check the open file, not the path, so the checks and the read see the
	// same file.
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return Config{}, fmt.Errorf("helper: stat approval file: %w", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != owner || st.Mode&0o077 != 0 || st.Size > MaxConfigSize {
		return Config{}, fmt.Errorf("helper: approval file %s must be a private regular file of at most %d bytes that root owns: %w", path, MaxConfigSize, os.ErrPermission)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxConfigSize+1))
	if err != nil {
		return Config{}, fmt.Errorf("helper: read approval file: %w", err)
	}
	if len(data) > MaxConfigSize {
		return Config{}, fmt.Errorf("helper: approval file %s exceeds %d bytes", path, MaxConfigSize)
	}
	cfg, err := ParseConfig(data)
	if err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// Save validates cfg and writes it as the approval file, replacing any
// earlier file in one step. Only root can write a file Load accepts.
func Save(path string, cfg Config) error { return save(path, cfg, trustedPath) }

func save(path string, cfg Config, trust func(path string, directory bool) error) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if cfg.Networks == nil {
		cfg.Networks = []Approval{}
	}
	if err := trust(filepath.Dir(path), true); err != nil {
		return err
	}
	data, err := marshalConfig(cfg)
	if err != nil {
		return err
	}
	if len(data) > MaxConfigSize {
		return fmt.Errorf("helper: approvals exceed %d bytes", MaxConfigSize)
	}
	tmp := path + ".tmp"
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("helper: remove stale approval file: %w", err)
	}
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("helper: create approval file: %w", err)
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(0o600)
	}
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
		return fmt.Errorf("helper: write approval file: %w", err)
	}
	return nil
}

// EnsureStateDir creates the state directory if it is missing and checks
// that it is one the helper will trust.
func EnsureStateDir(dir string) error {
	if err := os.Mkdir(dir, 0o711); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("helper: create state directory: %w", err)
	}
	if err := trustedPath(dir, true); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o711); err != nil {
		return fmt.Errorf("helper: state directory mode: %w", err)
	}
	return nil
}

// trustedPath refuses a path that anyone but root could have redirected: it
// must be absolute and free of "..", and it and each of its ancestors must
// be owned by root, not a symlink, and not writable by group or others. The
// ancestors, and the path itself when directory is set, must be
// directories.
func trustedPath(path string, directory bool) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || slices.Contains(strings.Split(path, "/"), "..") {
		return fmt.Errorf("helper: path %q must be absolute and clean", path)
	}
	for p, first := path, true; ; p, first = filepath.Dir(p), false {
		var st unix.Stat_t
		if err := unix.Lstat(p, &st); err != nil {
			return fmt.Errorf("helper: %w", &os.PathError{Op: "lstat", Path: p, Err: err})
		}
		if !trustedEntry(uint32(st.Mode), st.Uid, !first || directory) {
			return fmt.Errorf("helper: %s must be owned by root, not a symlink, and not writable by group or others: %w", p, os.ErrPermission)
		}
		if p == "/" {
			return nil
		}
	}
}

// trustedEntry reports whether one component of a path, as lstat describes
// it by its mode and owner, is one only root could have put there: owned by
// root, not a symlink, not writable by group or others, and a directory
// when mustBeDir is set. trustedPath applies it to each component; it is a
// function of its own so a test that does not run as root can check it.
func trustedEntry(mode, uid uint32, mustBeDir bool) bool {
	kind := mode & unix.S_IFMT
	return kind != unix.S_IFLNK && uid == 0 && mode&0o022 == 0 && (!mustBeDir || kind == unix.S_IFDIR)
}
