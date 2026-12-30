// Package fsutil provides hardened, zero-dependency filesystem primitives
// shared identically by k-mosaic-cli and k-mosaic-tui:
//   - non-blocking, TOCTOU-checked regular-file opens (no FIFO/device hangs)
//   - envelope-gated 16/32 B Wire v5 header reader (never reads secret seeds)
//   - single-buffer bounded reads with secret-byte zeroization on error
//   - atomic 0600/umask-aware file writes refusing symlinks/special files
//   - symlink, hardlink, and case-insensitive path-collision detection
package fsutil

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unicode/utf8"
)

const (
	wireHeaderSize   = 16
	wireTypeEnvelope = 4
)

var (
	pendingTempsMu sync.Mutex
	pendingTemps   = make(map[string]bool) // tmpPath -> secret
)

func registerTemp(path string, secret bool) {
	pendingTempsMu.Lock()
	pendingTemps[path] = secret
	pendingTempsMu.Unlock()
}

func unregisterTemp(path string) {
	pendingTempsMu.Lock()
	delete(pendingTemps, path)
	pendingTempsMu.Unlock()
}

// CleanupPendingTempFiles truncates (when secret) and removes any in-flight
// .kmosaic-tmp-* files created by WriteFileAtomic. Safe to call from signal
// handlers or shutdown paths (A-4).
func CleanupPendingTempFiles() {
	pendingTempsMu.Lock()
	snapshot := make(map[string]bool, len(pendingTemps))
	for p, sec := range pendingTemps {
		snapshot[p] = sec
		delete(pendingTemps, p)
	}
	pendingTempsMu.Unlock()

	for p, sec := range snapshot {
		if sec {
			if f, err := os.OpenFile(p, os.O_WRONLY, 0); err == nil {
				_ = f.Truncate(0)
				_ = f.Close()
			}
		}
		_ = os.Remove(p)
	}
}

// SanitizeTerminal strips C0/C1 control bytes (including ESC/CSI/OSC sequences),
// Unicode BiDi overrides, and invalid UTF-8 sequences from strings before
// writing filenames or error messages to a terminal (A-6).
func SanitizeTerminal(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			b.WriteByte('?')
			i++
			continue
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) ||
			r == 0x061C || r == 0x200E || r == 0x200F ||
			(r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) {
			b.WriteByte('?')
		} else {
			b.WriteRune(r)
		}
		i += size
	}
	return b.String()
}

// WipeBytes overwrites b with zeros in a non-inlined loop so secret material
// is scrubbed on error paths without relying on external imports.
//
//go:noinline
func WipeBytes(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}

// ReadWireHeaderPrefix opens path without following symlinks or blocking on
// FIFOs and reads ONLY the first 16 bytes (Wire Format v5 header). Only when
// those 16 bytes identify a Wire v5 Envelope (magic "kMOS", version 0x05,
// objType == TypeEnvelope) does it read the embedded 16-byte KEM ciphertext
// header [16:32] from the same open file descriptor.
//
// Secret keys (TypeKEMSecretKey / TypeSignSecretKey) and all non-envelope
// files NEVER have bytes past offset 16 read into memory.
func ReadWireHeaderPrefix(path string) ([]byte, os.FileInfo, error) {
	f, st, err := OpenRegularNoBlock(path, true)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()

	var first [wireHeaderSize]byte
	n, err := io.ReadFull(f, first[:])
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, nil, err
	}
	if n == wireHeaderSize &&
		first[0] == 'k' && first[1] == 'M' && first[2] == 'O' && first[3] == 'S' &&
		first[4] == 0x05 && first[5] == wireTypeEnvelope {
		out := make([]byte, 2*wireHeaderSize)
		copy(out[:wireHeaderSize], first[:])
		n2, err2 := io.ReadFull(f, out[wireHeaderSize:])
		if err2 != nil && !errors.Is(err2, io.EOF) && !errors.Is(err2, io.ErrUnexpectedEOF) {
			return nil, nil, err2
		}
		return out[:wireHeaderSize+n2], st, nil
	}
	out := make([]byte, n)
	copy(out, first[:n])
	return out, st, nil
}

// readExactPrealloc reads a regular file of known size st.Size() (<= maxBytes)
// into a single pre-allocated buffer so intermediate growing slices never
// leave unwiped copies of secret plaintext or keys in GC-abandoned heap memory.
func readExactPrealloc(f *os.File, path string, expectedSize, maxBytes int64) ([]byte, error) {
	if expectedSize < 0 || expectedSize > maxBytes {
		return nil, fmt.Errorf("file %q exceeds maximum expected size (%d B)", path, maxBytes)
	}
	buf := make([]byte, expectedSize)
	if expectedSize > 0 {
		n, err := io.ReadFull(f, buf)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			WipeBytes(buf)
			return nil, err
		}
		buf = buf[:n]
	}
	// Probe 1 extra byte to catch concurrent file growth past expectedSize/maxBytes.
	var extra [1]byte
	if n, err := f.Read(extra[:]); n > 0 {
		if int64(len(buf))+1 > maxBytes {
			WipeBytes(buf)
			WipeBytes(extra[:])
			return nil, fmt.Errorf("file %q exceeds maximum expected size (%d B)", path, maxBytes)
		}
		// File grew slightly while still within maxBytes; read bounded remainder.
		rem, rerr := io.ReadAll(io.LimitReader(f, maxBytes-int64(len(buf))))
		if rerr != nil {
			WipeBytes(buf)
			WipeBytes(extra[:])
			WipeBytes(rem)
			return nil, rerr
		}
		out := make([]byte, 0, len(buf)+1+len(rem))
		out = append(out, buf...)
		out = append(out, extra[0])
		out = append(out, rem...)
		WipeBytes(buf)
		WipeBytes(extra[:])
		WipeBytes(rem)
		if int64(len(out)) > maxBytes {
			WipeBytes(out)
			return nil, fmt.Errorf("file %q exceeds maximum expected size (%d B)", path, maxBytes)
		}
		return out, nil
	} else if err != nil && !errors.Is(err, io.EOF) {
		WipeBytes(buf)
		return nil, err
	}
	return buf, nil
}

// ReadFileBounded opens a regular file without blocking on FIFOs/devices and
// reads at most maxBytes into a single pre-allocated buffer.
func ReadFileBounded(path string, maxBytes int64, noFollow bool) ([]byte, error) {
	f, st, err := OpenRegularNoBlock(path, noFollow)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readExactPrealloc(f, path, st.Size(), maxBytes)
}

// ReadSecretKeyFile opens a secret key file without blocking on FIFOs/devices,
// enforces exact upper bound maxSecretBytes with a single pre-allocated buffer,
// and reports whether POSIX file permissions are overly broad.
func ReadSecretKeyFile(path string, maxSecretBytes int64, noFollow bool) (data []byte, broadPerm bool, perm os.FileMode, err error) {
	f, st, err := OpenRegularNoBlock(path, noFollow)
	if err != nil {
		return nil, false, 0, err
	}
	defer f.Close()

	perm = st.Mode().Perm()
	if runtime.GOOS != "windows" && perm&0o077 != 0 {
		broadPerm = true
	}
	data, err = readExactPrealloc(f, path, st.Size(), maxSecretBytes)
	return data, broadPerm, perm, err
}

// SamePath reports whether a and b refer to the same file (via inode identity,
// symlink/parent canonicalization, and case folding on Windows/macOS).
func SamePath(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if stA, errA := os.Stat(a); errA == nil {
		if stB, errB := os.Stat(b); errB == nil && os.SameFile(stA, stB) {
			return true
		}
	}
	ca := canonicalizePath(a)
	cb := canonicalizePath(b)
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func canonicalizePath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved
	}
	dir := filepath.Dir(abs)
	base := filepath.Base(abs)
	if resolvedDir, err := filepath.EvalSymlinks(dir); err == nil {
		return filepath.Join(resolvedDir, base)
	}
	return abs
}

// EnsureNotExists returns an error if path already exists (including dangling
// symlinks).
func EnsureNotExists(path string) error {
	_, err := os.Lstat(path)
	if err == nil {
		return fmt.Errorf("refusing to overwrite existing file %q (enable force to overwrite)", path)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cannot stat %q: %w", path, err)
	}
	return nil
}

func isLinkUnsupported(err error) bool {
	return errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.ENOSYS)
}

// WriteFileAtomic writes data atomically in path's parent directory.
//   - secret == true creates the file with strict 0600 permissions before writing.
//   - secret == false creates the file with 0666 masked by the process umask.
//   - Rejects overwriting directories, symlinks, FIFOs, sockets, or devices even
//     when force == true.
//   - force == false links atomically via os.Link (falling back to O_CREAT|O_EXCL
//     on filesystems such as FAT32/exFAT/FUSE that disallow hardlinks).
//   - force == true atomically replaces via os.Rename.
func WriteFileAtomic(path string, data []byte, secret, force bool) error {
	if path == "" {
		return errors.New("output path is empty")
	}
	if lst, err := os.Lstat(path); err == nil {
		if !lst.Mode().IsRegular() {
			return fmt.Errorf("refusing to overwrite non-regular file or symlink %q", path)
		}
		if !force {
			return fmt.Errorf("refusing to overwrite existing file %q (enable force to overwrite)", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cannot stat %q: %w", path, err)
	}

	dir := filepath.Dir(path)
	mode := os.FileMode(0o666)
	if secret {
		mode = 0o600
	}

	var f *os.File
	var tmpPath string
	var rnd [12]byte
	for attempt := 0; attempt < 16; attempt++ {
		if _, err := rand.Read(rnd[:]); err != nil {
			return err
		}
		tmpPath = filepath.Join(dir, ".kmosaic-tmp-"+hex.EncodeToString(rnd[:]))
		var err error
		f, err = os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	if f == nil {
		return fmt.Errorf("failed to create temporary file in %q", dir)
	}
	registerTemp(tmpPath, secret)

	cleanup := func() {
		if secret {
			_ = f.Truncate(0)
		}
		_ = f.Close()
		_ = os.Remove(tmpPath)
		unregisterTemp(tmpPath)
	}

	if secret {
		if err := restrictSecretFileACL(tmpPath); err != nil {
			cleanup()
			return fmt.Errorf("failed to restrict secret file permissions on %q: %w", path, err)
		}
	}

	if _, err := f.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		unregisterTemp(tmpPath)
		return err
	}

	if force {
		if lst, err := os.Lstat(path); err == nil && !lst.Mode().IsRegular() {
			_ = os.Remove(tmpPath)
			unregisterTemp(tmpPath)
			return fmt.Errorf("refusing to overwrite non-regular file or symlink %q", path)
		}
		if err := os.Rename(tmpPath, path); err != nil {
			_ = os.Remove(tmpPath)
			unregisterTemp(tmpPath)
			return err
		}
		unregisterTemp(tmpPath)
		return nil
	}

	if err := os.Link(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		unregisterTemp(tmpPath)
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("refusing to overwrite existing file %q (enable force to overwrite)", path)
		}
		if isLinkUnsupported(err) {
			return writeFileExclDirect(path, data, mode, secret)
		}
		return err
	}
	if err := os.Remove(tmpPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		unregisterTemp(tmpPath)
		if secret {
			return fmt.Errorf("wrote %q but failed to remove temporary link %q: %w", path, tmpPath, err)
		}
	}
	unregisterTemp(tmpPath)
	return nil
}

func writeFileExclDirect(path string, data []byte, mode os.FileMode, secret bool) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("refusing to overwrite existing file %q (enable force to overwrite)", path)
		}
		return err
	}
	registerTemp(path, secret)
	if secret {
		if err := restrictSecretFileACL(path); err != nil {
			_ = f.Close()
			_ = os.Remove(path)
			unregisterTemp(path)
			return fmt.Errorf("failed to restrict secret file permissions on %q: %w", path, err)
		}
	}
	if _, err := f.Write(data); err != nil {
		if secret {
			_ = f.Truncate(0)
		}
		_ = f.Close()
		_ = os.Remove(path)
		unregisterTemp(path)
		return err
	}
	if err := f.Sync(); err != nil {
		if secret {
			_ = f.Truncate(0)
		}
		_ = f.Close()
		_ = os.Remove(path)
		unregisterTemp(path)
		return err
	}
	err = f.Close()
	unregisterTemp(path)
	return err
}
