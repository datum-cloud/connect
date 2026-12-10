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
	refuse := fmt.Errorf("binding: %s must be a directory owned by the daemon's user, not a symbolic link", dir)
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return refuse
		}
		return fmt.Errorf("binding: open the directory of the rotated token copy: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("binding: inspect the directory of the rotated token copy: %w", err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || int(st.Uid) != processUID() {
		return refuse
	}
	if info.Mode().Perm() != 0o700 {
		if err := f.Chmod(0o700); err != nil {
			return fmt.Errorf("binding: protect the directory of the rotated token copy: %w", err)
		}
	}
	return nil
}
