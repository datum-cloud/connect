//go:build unix

package binding

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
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

// processUID is the user the daemon runs as. Tests replace it to see a file
// of this user as another user's, which they cannot make without root.
var processUID = os.Geteuid

// readTokenCopy reads the daemon's copy of a rotated refresh token. Unlike
// the credentials file, the copy may hold the only refresh token the token
// endpoint still takes, so its errors are sorted by what they prove:
//
//   - errNoCopy: nothing is at path, or a component of it is not a
//     directory, so there cannot be a copy.
//   - *badCopyError: what is at path is not a copy the daemon wrote and
//     cannot be trusted: a symbolic link, not a regular file, another
//     user's file, a file group or others may write, or one larger than
//     any copy. The caller removes it.
//   - *CopyReadError: the copy could not be opened, inspected or read, as
//     when its mode denies this user or the process is out of file
//     descriptors. Nothing is proven about its contents, so the caller keeps
//     it and tries again later.
//
// A copy group or others may only read was still written by this user, so
// it is used; its mode is first narrowed to 0600 through the open file, so
// a link swapped in meanwhile is never changed.
func readTokenCopy(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		switch {
		case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
			return nil, errNoCopy
		case errors.Is(err, syscall.ELOOP):
			return nil, &badCopyError{"it is a symbolic link"}
		}
		return nil, &CopyReadError{Err: err}
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, &CopyReadError{Err: err}
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	switch {
	case !ok:
		return nil, &CopyReadError{Err: errors.New("no file metadata")}
	case !info.Mode().IsRegular():
		return nil, &badCopyError{"it is not a regular file"}
	case int(st.Uid) != processUID():
		return nil, &badCopyError{"it is owned by another user"}
	case info.Mode().Perm()&0o022 != 0:
		return nil, &badCopyError{"group or others may write it"}
	case info.Size() > credentialsMaxSize:
		return nil, &badCopyError{"it is larger than 1 MiB"}
	}
	if info.Mode().Perm()&0o077 != 0 {
		// Best effort: on a read-only file system the token is still the
		// one to use.
		_ = f.Chmod(0o600)
	}
	data, err := io.ReadAll(io.LimitReader(f, credentialsMaxSize+1))
	if err != nil {
		return nil, &CopyReadError{Err: err}
	}
	if len(data) > credentialsMaxSize {
		return nil, &badCopyError{"it is larger than 1 MiB"}
	}
	return data, nil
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
	if int(st.Uid) != processUID() {
		return fileStamp{}, invalidFile("%s must be owned by the user the daemon runs as (uid %d)", path, processUID())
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
// not a symbolic link. It opens dir without following a link and checks
// and changes the opened directory, never the path again, so a link or
// another directory swapped in between is never changed.
func checkPrivateDir(dir string) error {
	d, err := openPrivateDir(dir)
	if err != nil {
		return err
	}
	return d.Close()
}

// openPrivateDir is checkPrivateDir, returning the opened directory for
// the caller to work in through its descriptor.
func openPrivateDir(dir string) (*os.File, error) {
	refuse := fmt.Errorf("binding: %s must be a directory owned by the daemon's user, not a symbolic link", dir)
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return nil, refuse
		}
		return nil, fmt.Errorf("binding: open the directory of the rotated token copy: %w", err)
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("binding: inspect the directory of the rotated token copy: %w", err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || int(st.Uid) != processUID() {
		f.Close()
		return nil, refuse
	}
	if info.Mode().Perm() != 0o700 {
		if err := f.Chmod(0o700); err != nil {
			f.Close()
			return nil, fmt.Errorf("binding: protect the directory of the rotated token copy: %w", err)
		}
	}
	return f, nil
}

// dirOpened is called between the check of the copy's directory and the
// first file made in it. Tests replace it to swap the directory there.
var dirOpened = func() {}

// writeOwnerOnly replaces path with data through a 0600 file beside it, so
// a reader sees the old file or the new, never a part. The directory is
// created 0700 when missing, and must be a directory of this user, not a
// symbolic link.
//
// Everything after that check goes through the directory's descriptor,
// never its path again, so a directory or link swapped in for it after the
// check is never written to. The temporary file is created exclusively and
// without following a link, and is made 0600 through its own descriptor
// whatever the umask. It then replaces path by rename, so a symbolic link
// at path is replaced, never followed.
func writeOwnerOnly(path string, data []byte) error {
	dir, name := filepath.Dir(path), filepath.Base(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("binding: create the directory of the rotated token copy: %w", err)
	}
	d, err := openPrivateDir(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	dirOpened()
	dfd := int(d.Fd())
	tmp, f, err := createTempAt(dfd, name)
	if err != nil {
		return fmt.Errorf("binding: create the rotated token copy: %w", err)
	}
	renamed := false
	defer func() {
		if !renamed {
			_ = unix.Unlinkat(dfd, tmp, 0)
		}
	}()
	err = f.Chmod(0o600)
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("binding: write the rotated token copy: %w", err)
	}
	if err := unix.Renameat(dfd, tmp, dfd, name); err != nil {
		return fmt.Errorf("binding: replace the rotated token copy: %w", err)
	}
	renamed = true
	_ = d.Sync() // best effort: not every platform can sync a directory
	return nil
}

// createTempAt creates a new file named "."+name+".RANDOM.tmp" in the
// directory dfd, exclusively, without following a link, and 0600.
func createTempAt(dfd int, name string) (string, *os.File, error) {
	for range 16 {
		suffix := make([]byte, 8)
		if _, err := rand.Read(suffix); err != nil {
			return "", nil, err
		}
		tmp := "." + name + "." + hex.EncodeToString(suffix) + tempSuffix
		fd, err := unix.Openat(dfd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if errors.Is(err, unix.EEXIST) {
			continue
		}
		if err != nil {
			return "", nil, err
		}
		return tmp, os.NewFile(uintptr(fd), tmp), nil
	}
	return "", nil, errors.New("binding: no free temporary file name")
}
