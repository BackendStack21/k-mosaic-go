//go:build unix

package fsutil

import (
	"fmt"
	"os"
	"syscall"
)

// OpenRegularNoBlock opens path for reading without blocking on FIFOs/devices.
// When noFollow is true, symlinks are rejected via os.Lstat and O_NOFOLLOW.
// Always verifies f.Stat().Mode().IsRegular() and os.SameFile against pre-open stat.
func OpenRegularNoBlock(path string, noFollow bool) (*os.File, os.FileInfo, error) {
	var pre os.FileInfo
	var err error
	if noFollow {
		pre, err = os.Lstat(path)
	} else {
		pre, err = os.Stat(path)
	}
	if err != nil {
		return nil, nil, err
	}
	if pre.IsDir() {
		return nil, nil, fmt.Errorf("%q is a directory", path)
	}
	if !pre.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%q is not a regular file", path)
	}

	flags := os.O_RDONLY | syscall.O_NONBLOCK
	if noFollow {
		flags |= syscall.O_NOFOLLOW
	}
	f, err := os.OpenFile(path, flags, 0)
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if !st.Mode().IsRegular() {
		f.Close()
		return nil, nil, fmt.Errorf("%q is not a regular file", path)
	}
	if !os.SameFile(pre, st) {
		f.Close()
		return nil, nil, fmt.Errorf("%q changed during open", path)
	}
	return f, st, nil
}

// restrictSecretFileACL is a no-op on Unix because OpenFile with mode 0600
// enforces owner-only permissions atomically at file creation time.
func restrictSecretFileACL(string) error { return nil }

const closeBeforeRename = false

// openRegularRWNoFollow opens path for in-place read-write without following
// symlinks or blocking on FIFOs/devices, verifying regular file identity
// against pre-open os.Lstat.
func openRegularRWNoFollow(path string) (*os.File, os.FileInfo, error) {
	pre, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if pre.IsDir() {
		return nil, nil, fmt.Errorf("%q is a directory", path)
	}
	if !pre.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%q is not a regular file", path)
	}

	f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if !st.Mode().IsRegular() {
		f.Close()
		return nil, nil, fmt.Errorf("%q is not a regular file", path)
	}
	if !os.SameFile(pre, st) {
		f.Close()
		return nil, nil, fmt.Errorf("%q changed during open", path)
	}
	return f, st, nil
}

func fileLinkCount(st os.FileInfo, _ *os.File) (uint64, bool) {
	if st == nil {
		return 0, false
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && sys != nil {
		return uint64(sys.Nlink), true
	}
	return 0, false
}

// FileLinkCount returns the hardlink count of path without following symlinks.
func FileLinkCount(path string) (uint64, bool) {
	st, err := os.Lstat(path)
	if err != nil {
		return 0, false
	}
	return fileLinkCount(st, nil)
}

// SyncDir flushes parent directory metadata (renames, links, unlinks) to disk
// on a best-effort basis, ignoring filesystems that do not support directory fsync.
func SyncDir(dir string) {
	if dir == "" {
		return
	}
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}
