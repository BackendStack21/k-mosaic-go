//go:build !unix && !windows

package fsutil

import (
	"fmt"
	"os"
)

// OpenRegularNoBlock opens path for reading on non-Unix, non-Windows platforms
// and verifies the opened handle refers to a regular file matching pre-open stat.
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
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if !st.Mode().IsRegular() || !os.SameFile(pre, st) {
		f.Close()
		return nil, nil, fmt.Errorf("%q is not a regular file", path)
	}
	return f, st, nil
}

func restrictSecretFileACL(string) error { return nil }

const closeBeforeRename = true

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
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if !st.Mode().IsRegular() || !os.SameFile(pre, st) {
		f.Close()
		return nil, nil, fmt.Errorf("%q is not a regular file", path)
	}
	return f, st, nil
}

func fileLinkCount(os.FileInfo, *os.File) (uint64, bool) { return 0, false }

// FileLinkCount returns (0, false) on platforms without link-count inspection.
func FileLinkCount(string) (uint64, bool) { return 0, false }

// SyncDir is a no-op on non-Unix platforms.
func SyncDir(string) {}
