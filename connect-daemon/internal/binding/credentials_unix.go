//go:build unix

package binding

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"syscall"
)

// readOwnerOnly opens the credentials file without following a symbolic
// link and checks the opened file, not the path, so the file cannot be
// swapped between the check and the read. O_NONBLOCK keeps the open of a
// FIFO from waiting for a writer; the check then refuses it. It must be a
// regular file of at most 1 MiB, owned by this process's user, with no
// permission for group or others.
func readOwnerOnly(path string) ([]byte, fileStamp, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return nil, fileStamp{}, invalidFile("%s does not exist", path)
		case errors.Is(err, syscall.ELOOP):
			return nil, fileStamp{}, invalidFile("%s is a symbolic link; name the file itself", path)
		case errors.Is(err, fs.ErrPermission):
			return nil, fileStamp{}, invalidFile("%s cannot be read by the daemon's user", path)
		}
		return nil, fileStamp{}, invalidFile("%s cannot be opened", path)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fileStamp{}, invalidFile("%s cannot be inspected", path)
	}
	stamp, err := checkOwnerOnly(path, info)
	if err != nil {
		return nil, fileStamp{}, err
	}
	data, err := io.ReadAll(io.LimitReader(f, credentialsMaxSize+1))
	if err != nil {
		return nil, fileStamp{}, invalidFile("%s cannot be read", path)
	}
	if len(data) > credentialsMaxSize {
		return nil, fileStamp{}, invalidFile("%s must be at most 1 MiB", path)
	}
	return data, stamp, nil
}

// checkOwnerOnly applies the file rules to the file's metadata.
func checkOwnerOnly(path string, info os.FileInfo) (fileStamp, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() {
		return fileStamp{}, invalidFile("%s must be a regular file", path)
	}
	if info.Size() > credentialsMaxSize {
		return fileStamp{}, invalidFile("%s must be at most 1 MiB", path)
	}
	if int(st.Uid) != os.Geteuid() {
		return fileStamp{}, invalidFile("%s must be owned by the user the daemon runs as (uid %d)", path, os.Geteuid())
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fileStamp{}, invalidFile("%s must be owner-only (chmod 600)", path)
	}
	return stampOf(info, st), nil
}

// statStamp returns the stamp of the file at path, without following a
// symbolic link.
func statStamp(path string) (fileStamp, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return fileStamp{}, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fileStamp{}, errors.New("binding: no file metadata")
	}
	return stampOf(info, st), nil
}

func stampOf(info os.FileInfo, st *syscall.Stat_t) fileStamp {
	return fileStamp{
		dev:   uint64(st.Dev),
		ino:   uint64(st.Ino),
		size:  info.Size(),
		mtime: info.ModTime().UnixNano(),
		mode:  info.Mode(),
		uid:   st.Uid,
	}
}

// checkPrivateDir makes dir, the directory of the rotated token copy, 0700
// after checking that it is a directory owned by this process's user and
// not a symbolic link.
func checkPrivateDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("binding: inspect the directory of the rotated token copy: %w", err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("binding: %s must be a directory owned by the daemon's user, not a symbolic link", dir)
	}
	if info.Mode().Perm() != 0o700 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("binding: protect the directory of the rotated token copy: %w", err)
		}
	}
	return nil
}
