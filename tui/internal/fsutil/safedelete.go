package fsutil

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	// MaxSafeDeletePasses bounds the configurable encrypt-overwrite pass count
	// to prevent accidental or adversarial disk-exhaustion loops.
	MaxSafeDeletePasses = 32

	safeDeleteChunkSize = 256 * 1024 // 256 KiB O(1) streaming buffer
	safeDeleteDomain    = "kmosaic-v3-safedel\x00"
)

// SafeDeleteOptions controls cryptographic encrypt-then-delete behavior.
type SafeDeleteOptions struct {
	// Passes is the number of ephemeral AES-256-CTR in-place encryption passes.
	// Zero defaults to 1. Must be <= MaxSafeDeletePasses.
	Passes int
	// ZeroPass, when true, performs an additional zero-fill pass after all
	// encrypted overwrite passes and before truncating/unlinking.
	ZeroPass bool
	// AllowHardlinks permits safe-deleting files with hardlink count > 1.
	// By default hardlinked files are refused because overwriting destroys data
	// referenced by sibling directory entries. When allowed, filename
	// obfuscation is skipped so sibling links remain unaffected.
	AllowHardlinks bool
	// Context optionally cancels an in-flight streaming overwrite cleanly.
	Context context.Context
	// OnProgress, when non-nil, receives (bytesProcessed, totalBytes) updates
	// after each streamed chunk.
	OnProgress func(done, total int64)
}

// SafeDeleteResult summarizes a completed SafeDelete operation.
type SafeDeleteResult struct {
	Bytes      int64
	Passes     int
	ZeroPass   bool
	Nlink      uint64
	Obfuscated bool
}

// PreflightSafeDelete validates that path is a regular, non-symlink, writable
// file eligible for SafeDelete without modifying any bytes. Used by seal -delete
// before encrypting so invalid targets fail fast.
func PreflightSafeDelete(path string, allowHardlinks bool) (size int64, nlink uint64, err error) {
	if path == "" {
		return 0, 0, errors.New("safe-delete path is empty")
	}
	f, st, err := openRegularRWNoFollow(path)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()

	nlink, ok := fileLinkCount(st, f)
	if ok && nlink > 1 && !allowHardlinks {
		return st.Size(), nlink, fmt.Errorf("refusing to safe-delete %q: file has %d hardlinks (pass -allow-hardlinks to override)", path, nlink)
	}
	return st.Size(), nlink, nil
}

// SafeDelete performs best-effort cryptographic erasure ("encrypt then delete"):
//  1. Opens path strictly without following symlinks or blocking on FIFOs/devices.
//  2. Refuses hardlinked files (nlink > 1) unless opts.AllowHardlinks is true.
//  3. For each pass, draws a fresh 64-byte CSPRNG seed, derives an ephemeral
//     (AES-256 key, 128-bit IV) via HMAC-SHA-512 XOR SHAKE256, immediately wipes
//     the seed, encrypts the file's existing bytes in place in fixed 256 KiB
//     chunks via AES-256-CTR, fsyncs, and wipes the ephemeral key material.
//  4. Optionally performs a final zero-fill pass + fsync when opts.ZeroPass is true.
//  5. Truncates to 0 bytes, fsyncs, obfuscates the filename with a random name
//     in the same directory (when nlink <= 1), unlinks, and fsyncs the parent dir.
//
// Threat-model caveat: userspace overwrites are best-effort. SSD/NVMe wear
// leveling, CoW filesystems (APFS/Btrfs/ZFS), snapshots, backups, and cloud sync
// may retain historical blocks; full-disk encryption remains the primary defense.
func SafeDelete(path string, opts SafeDeleteOptions) (SafeDeleteResult, error) {
	if path == "" {
		return SafeDeleteResult{}, errors.New("safe-delete path is empty")
	}
	passes := opts.Passes
	if passes == 0 {
		passes = 1
	}
	if passes < 1 || passes > MaxSafeDeletePasses {
		return SafeDeleteResult{}, fmt.Errorf("invalid safe-delete passes %d (must be 1..%d)", passes, MaxSafeDeletePasses)
	}
	ctx := opts.Context
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return SafeDeleteResult{}, err
		}
	}

	f, st, err := openRegularRWNoFollow(path)
	if err != nil {
		return SafeDeleteResult{}, err
	}
	closed := false
	defer func() {
		if !closed {
			_ = f.Close()
		}
	}()

	nlink, hasNlink := fileLinkCount(st, f)
	if hasNlink && nlink > 1 && !opts.AllowHardlinks {
		return SafeDeleteResult{}, fmt.Errorf("refusing to safe-delete %q: file has %d hardlinks (pass -allow-hardlinks to override)", path, nlink)
	}

	size := st.Size()
	totalPasses := int64(passes)
	if opts.ZeroPass {
		totalPasses++
	}
	totalWork := size * totalPasses
	var doneWork int64

	if size > 0 {
		chunkLen := int64(safeDeleteChunkSize)
		if size < chunkLen {
			chunkLen = size
		}
		buf := make([]byte, chunkLen)
		defer WipeBytes(buf)

		for pass := 1; pass <= passes; pass++ {
			if ctx != nil {
				if err := ctx.Err(); err != nil {
					return SafeDeleteResult{}, err
				}
			}
			var seed [64]byte
			if _, err := rand.Read(seed[:]); err != nil {
				WipeBytes(seed[:])
				return SafeDeleteResult{}, fmt.Errorf("safe-delete entropy failure: %w", err)
			}
			derived := deriveSafeDeleteKeyMaterial(seed[:], uint32(pass))
			WipeBytes(seed[:])

			block, err := aes.NewCipher(derived[:32])
			if err != nil {
				WipeBytes(derived[:])
				return SafeDeleteResult{}, err
			}
			ctr := cipher.NewCTR(block, derived[32:48])

			for off := int64(0); off < size; {
				if ctx != nil {
					if err := ctx.Err(); err != nil {
						WipeBytes(derived[:])
						return SafeDeleteResult{}, err
					}
				}
				n := int64(len(buf))
				if rem := size - off; rem < n {
					n = rem
				}
				chunk := buf[:n]
				if err := readAtBestEffort(f, chunk, off); err != nil {
					WipeBytes(derived[:])
					return SafeDeleteResult{}, fmt.Errorf("safe-delete read %q at %d: %w", path, off, err)
				}
				ctr.XORKeyStream(chunk, chunk)
				if err := writeAtAll(f, chunk, off); err != nil {
					WipeBytes(derived[:])
					return SafeDeleteResult{}, fmt.Errorf("safe-delete overwrite %q at %d: %w", path, off, err)
				}
				off += n
				doneWork += n
				if opts.OnProgress != nil {
					opts.OnProgress(doneWork, totalWork)
				}
			}

			if err := f.Sync(); err != nil {
				WipeBytes(derived[:])
				return SafeDeleteResult{}, fmt.Errorf("safe-delete fsync %q: %w", path, err)
			}
			WipeBytes(derived[:])
		}

		if opts.ZeroPass {
			WipeBytes(buf)
			for off := int64(0); off < size; {
				if ctx != nil {
					if err := ctx.Err(); err != nil {
						return SafeDeleteResult{}, err
					}
				}
				n := int64(len(buf))
				if rem := size - off; rem < n {
					n = rem
				}
				if err := writeAtAll(f, buf[:n], off); err != nil {
					return SafeDeleteResult{}, fmt.Errorf("safe-delete zero pass %q at %d: %w", path, off, err)
				}
				off += n
				doneWork += n
				if opts.OnProgress != nil {
					opts.OnProgress(doneWork, totalWork)
				}
			}
			if err := f.Sync(); err != nil {
				return SafeDeleteResult{}, fmt.Errorf("safe-delete zero fsync %q: %w", path, err)
			}
		}
	}

	if err := f.Truncate(0); err != nil {
		return SafeDeleteResult{}, fmt.Errorf("safe-delete truncate %q: %w", path, err)
	}
	_ = f.Sync()

	if closeBeforeRename {
		if err := f.Close(); err != nil {
			return SafeDeleteResult{}, fmt.Errorf("safe-delete close %q: %w", path, err)
		}
		closed = true
	}

	// Re-verify the directory entry still points to our same inode before
	// renaming or unlinking (prevents deleting a swapped file).
	cur, err := os.Lstat(path)
	if err != nil {
		return SafeDeleteResult{}, fmt.Errorf("safe-delete stat %q before unlink: %w", path, err)
	}
	if !os.SameFile(st, cur) {
		return SafeDeleteResult{}, fmt.Errorf("refusing to unlink %q: file changed during safe-delete", path)
	}

	target := path
	obfuscated := false
	dir := filepath.Dir(path)
	if !hasNlink || nlink <= 1 {
		if renamed, ok := tryObfuscateRename(path, dir); ok {
			target = renamed
			obfuscated = true
		}
	}

	if !closed {
		if err := f.Close(); err != nil {
			return SafeDeleteResult{}, fmt.Errorf("safe-delete close %q: %w", path, err)
		}
		closed = true
	}

	if err := os.Remove(target); err != nil {
		return SafeDeleteResult{}, fmt.Errorf("safe-delete unlink %q: %w", target, err)
	}
	SyncDir(dir)

	return SafeDeleteResult{
		Bytes:      size,
		Passes:     passes,
		ZeroPass:   opts.ZeroPass,
		Nlink:      nlink,
		Obfuscated: obfuscated,
	}, nil
}

// deriveSafeDeleteKeyMaterial computes DualPRF64(seed[:32], seed[32:64], domain||pass)
// using pure Go stdlib HMAC-SHA-512 XOR SHAKE256, returning 64 ephemeral bytes
// (key[0:32] || iv[32:48]).
func deriveSafeDeleteKeyMaterial(seed []byte, pass uint32) [64]byte {
	var passBE [4]byte
	binary.BigEndian.PutUint32(passBE[:], pass)

	mac := hmac.New(sha512.New, seed[:32])
	mac.Write([]byte(safeDeleteDomain))
	mac.Write(passBE[:])
	var h1 [64]byte
	mac.Sum(h1[:0])

	xof := sha3.NewSHAKE256()
	_, _ = xof.Write(seed[32:64])
	_, _ = xof.Write([]byte(safeDeleteDomain))
	_, _ = xof.Write(passBE[:])
	var h2 [64]byte
	_, _ = xof.Read(h2[:])

	var out [64]byte
	for i := range out {
		out[i] = h1[i] ^ h2[i]
	}
	WipeBytes(h1[:])
	WipeBytes(h2[:])
	return out
}

func readAtBestEffort(f *os.File, buf []byte, off int64) error {
	total := 0
	for total < len(buf) {
		n, err := f.ReadAt(buf[total:], off+int64(total))
		total += n
		if err != nil {
			if errors.Is(err, io.EOF) {
				clear(buf[total:])
				return nil
			}
			return err
		}
		if n == 0 {
			clear(buf[total:])
			return nil
		}
	}
	return nil
}

func writeAtAll(f *os.File, buf []byte, off int64) error {
	total := 0
	for total < len(buf) {
		n, err := f.WriteAt(buf[total:], off+int64(total))
		total += n
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func tryObfuscateRename(path, dir string) (string, bool) {
	var rnd [8]byte
	for attempt := 0; attempt < 16; attempt++ {
		if _, err := rand.Read(rnd[:]); err != nil {
			return "", false
		}
		candidate := filepath.Join(dir, ".kmosaic-del-"+hex.EncodeToString(rnd[:]))
		if _, err := os.Lstat(candidate); !errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err := os.Rename(path, candidate); err == nil {
			SyncDir(dir)
			return candidate, true
		}
		return "", false
	}
	return "", false
}

// VerifyFileMatchesBytes syncs path's parent directory, re-opens path without
// following symlinks, and confirms its exact on-disk size and streaming SHA-512
// digest match expected. Used by seal -delete before erasing source plaintext.
func VerifyFileMatchesBytes(path string, expected []byte) error {
	SyncDir(filepath.Dir(path))
	f, st, err := OpenRegularNoBlock(path, true)
	if err != nil {
		return fmt.Errorf("verify output %q: %w", path, err)
	}
	defer f.Close()

	if st.Size() != int64(len(expected)) {
		return fmt.Errorf("verify output %q: on-disk size %d != expected %d", path, st.Size(), len(expected))
	}
	h := sha512.New()
	n, err := io.Copy(h, io.LimitReader(f, int64(len(expected))+1))
	if err != nil {
		return fmt.Errorf("verify output %q: %w", path, err)
	}
	if n != int64(len(expected)) {
		return fmt.Errorf("verify output %q: read %d bytes != expected %d", path, n, len(expected))
	}
	want := sha512.Sum512(expected)
	var got [64]byte
	h.Sum(got[:0])
	if got != want {
		return fmt.Errorf("verify output %q: SHA-512 digest mismatch", path)
	}
	return nil
}
