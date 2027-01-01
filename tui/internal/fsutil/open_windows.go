//go:build windows

package fsutil

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

var (
	modAdvapi32 = syscall.NewLazyDLL("advapi32.dll")
	modKernel32 = syscall.NewLazyDLL("kernel32.dll")

	procConvertSDDL  = modAdvapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procGetDacl      = modAdvapi32.NewProc("GetSecurityDescriptorDacl")
	procSetNamedSec  = modAdvapi32.NewProc("SetNamedSecurityInfoW")
	procLocalFreeMem = modKernel32.NewProc("LocalFree")
)

const (
	sddlRevision1          = 1
	seFileObject           = 1
	daclSecurityInfo       = 0x00000004
	protectedDaclInfo      = 0x80000000
	ownerFullProtectedSDDL = "D:P(A;;FA;;;OW)"
)

// OpenRegularNoBlock opens path for reading on Windows and verifies the opened
// handle refers to a regular file matching pre-open stat.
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

// restrictSecretFileACL applies a protected owner-only DACL ("D:P(A;;FA;;;OW)")
// to secret key and decrypted plaintext files on Windows using pure Go stdlib
// syscall calls (zero external dependencies) before secret bytes are written (A-7).
func restrictSecretFileACL(path string) error {
	sddlPtr, err := syscall.UTF16PtrFromString(ownerFullProtectedSDDL)
	if err != nil {
		return err
	}
	var sd uintptr
	r1, _, callErr := procConvertSDDL.Call(
		uintptr(unsafe.Pointer(sddlPtr)),
		sddlRevision1,
		uintptr(unsafe.Pointer(&sd)),
		0,
	)
	if r1 == 0 {
		return fmt.Errorf("ConvertStringSecurityDescriptorToSecurityDescriptorW: %w", callErr)
	}
	defer procLocalFreeMem.Call(sd)

	var daclPresent int32
	var dacl uintptr
	var daclDefaulted int32
	r1, _, callErr = procGetDacl.Call(
		sd,
		uintptr(unsafe.Pointer(&daclPresent)),
		uintptr(unsafe.Pointer(&dacl)),
		uintptr(unsafe.Pointer(&daclDefaulted)),
	)
	if r1 == 0 || daclPresent == 0 {
		return fmt.Errorf("GetSecurityDescriptorDacl: %w", callErr)
	}

	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	ret, _, _ := procSetNamedSec.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		seFileObject,
		daclSecurityInfo|protectedDaclInfo,
		0,
		0,
		dacl,
		0,
	)
	if ret != 0 {
		return fmt.Errorf("SetNamedSecurityInfoW failed with Win32 error %d", ret)
	}
	return nil
}

const (
	closeBeforeRename = true
	fileTypeDisk      = 1
)

var procGetFileType = modKernel32.NewProc("GetFileType")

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
	ft, _, _ := procGetFileType.Call(f.Fd())
	if ft != fileTypeDisk {
		f.Close()
		return nil, nil, fmt.Errorf("%q is not a disk file", path)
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

func fileLinkCount(_ os.FileInfo, f *os.File) (uint64, bool) {
	if f == nil {
		return 0, false
	}
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info); err != nil {
		return 0, false
	}
	return uint64(info.NumberOfLinks), true
}

// FileLinkCount returns the hardlink count of path on Windows without following
// reparse points/symlinks.
func FileLinkCount(path string) (uint64, bool) {
	f, _, err := OpenRegularNoBlock(path, true)
	if err != nil {
		return 0, false
	}
	defer f.Close()
	return fileLinkCount(nil, f)
}

// SyncDir is a no-op on Windows where directory handles are not fsynced.
func SyncDir(string) {}
