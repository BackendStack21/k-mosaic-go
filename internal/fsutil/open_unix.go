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
