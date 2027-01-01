package fsutil

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSafeDeleteEncryptsInPlaceAndRemoves(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret.dat")
	// 600 KiB spans multiple 256 KiB streaming chunks.
	orig := bytes.Repeat([]byte("TOP-SECRET-PLAINTEXT-BLOCK-0123456789!"), 16384)
	if err := os.WriteFile(path, orig, 0o600); err != nil {
		t.Fatal(err)
	}

	var sawEncryptedOnDisk bool
	var lastDone, lastTotal int64
	res, err := SafeDelete(path, SafeDeleteOptions{
		Passes:   2,
		ZeroPass: true,
		OnProgress: func(done, total int64) {
			lastDone, lastTotal = done, total
			// Right after pass 1 finishes (before zero pass & truncate), verify
			// the file's bytes on disk are cryptographically transformed in-place.
			if done == int64(len(orig)) && !sawEncryptedOnDisk {
				onDisk, rerr := os.ReadFile(path)
				if rerr != nil {
					t.Errorf("read mid-shred failed: %v", rerr)
					return
				}
				if len(onDisk) != len(orig) {
					t.Errorf("mid-shred len=%d want %d", len(onDisk), len(orig))
				}
				if bytes.Contains(onDisk, []byte("TOP-SECRET-PLAINTEXT")) {
					t.Errorf("plaintext marker still present on disk after encryption pass")
				}
				if bytes.Equal(onDisk, orig) {
					t.Errorf("disk bytes unchanged after encryption pass")
				}
				sawEncryptedOnDisk = true
			}
			// Right after the final zero pass completes (before truncate), verify all zeros.
			if done == total {
				onDisk, rerr := os.ReadFile(path)
				if rerr != nil {
					t.Errorf("read post-zero failed: %v", rerr)
					return
				}
				for i, b := range onDisk {
					if b != 0 {
						t.Errorf("non-zero byte 0x%02x at offset %d after zero pass", b, i)
						break
					}
				}
			}
		},
	})
	if err != nil {
		t.Fatalf("SafeDelete: %v", err)
	}
	if !sawEncryptedOnDisk {
		t.Fatal("expected OnProgress check after pass 1")
	}
	if lastDone != lastTotal || lastTotal != int64(len(orig))*3 {
		t.Fatalf("progress mismatch: done=%d total=%d want %d", lastDone, lastTotal, int64(len(orig))*3)
	}
	if res.Bytes != int64(len(orig)) || res.Passes != 2 || !res.ZeroPass || !res.Obfuscated {
		t.Fatalf("unexpected SafeDeleteResult: %+v", res)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("expected file removed, Lstat err=%v", err)
	}
	// Ensure no leftover obfuscated .kmosaic-del-* files remain.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected empty dir after SafeDelete, found %d entries", len(entries))
	}
}

func TestSafeDeleteEmptyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "empty-secret.txt")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := SafeDelete(path, SafeDeleteOptions{})
	if err != nil {
		t.Fatalf("SafeDelete empty: %v", err)
	}
	if res.Bytes != 0 || res.Passes != 1 || !res.Obfuscated {
		t.Fatalf("unexpected result for empty file: %+v", res)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("empty file not removed: %v", err)
	}
}

func TestSafeDeleteRefusesSymlinkDirHardlinkReadOnly(t *testing.T) {
	dir := t.TempDir()

	// 1. Directory refusal
	sub := filepath.Join(dir, "subdir")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := SafeDelete(sub, SafeDeleteOptions{}); err == nil {
		t.Fatal("expected error safe-deleting directory")
	}
	if _, err := os.Stat(sub); err != nil {
		t.Fatalf("directory should still exist: %v", err)
	}

	// 2. Symlink refusal (target must remain untouched)
	target := filepath.Join(dir, "real.txt")
	if err := os.WriteFile(target, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "sym.txt")
	if err := os.Symlink(target, link); err == nil {
		if _, err := SafeDelete(link, SafeDeleteOptions{}); err == nil {
			t.Fatal("expected error safe-deleting symlink")
		}
		got, err := os.ReadFile(target)
		if err != nil || string(got) != "keep me" {
			t.Fatalf("symlink target was modified or deleted: %q %v", got, err)
		}
		if _, err := os.Lstat(link); err != nil {
			t.Fatalf("symlink itself should remain untouched: %v", err)
		}
	}

	// 3. Hardlink refusal by default + AllowHardlinks override
	hl1 := filepath.Join(dir, "hl1.txt")
	hl2 := filepath.Join(dir, "hl2.txt")
	if err := os.WriteFile(hl1, []byte("shared inode secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(hl1, hl2); err == nil {
		if n, ok := FileLinkCount(hl1); !ok || n != 2 {
			t.Fatalf("FileLinkCount=%d,%v want 2,true", n, ok)
		}
		if _, err := SafeDelete(hl1, SafeDeleteOptions{}); err == nil || !strings.Contains(err.Error(), "hardlinks") {
			t.Fatalf("expected hardlink refusal error, got %v", err)
		}
		// Plaintext must remain completely intact on refusal.
		if got, _ := os.ReadFile(hl2); string(got) != "shared inode secret" {
			t.Fatalf("hardlink content modified on refusal: %q", got)
		}
		// Override with AllowHardlinks: overwrites/truncates inode and unlinks hl1.
		res, err := SafeDelete(hl1, SafeDeleteOptions{AllowHardlinks: true})
		if err != nil {
			t.Fatalf("SafeDelete with AllowHardlinks failed: %v", err)
		}
		if res.Nlink != 2 || res.Obfuscated {
			t.Fatalf("unexpected hardlink result: %+v", res)
		}
		if _, err := os.Lstat(hl1); !os.IsNotExist(err) {
			t.Fatalf("hl1 should be removed: %v", err)
		}
		if got, err := os.ReadFile(hl2); err != nil || len(got) != 0 {
			t.Fatalf("sibling hardlink expected empty after overwrite+truncate, got len=%d err=%v", len(got), err)
		}
	}

	// 4. Read-only file refusal (non-root Unix)
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		ro := filepath.Join(dir, "readonly.txt")
		if err := os.WriteFile(ro, []byte("immutable"), 0o400); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(ro, 0o600) })
		if _, err := SafeDelete(ro, SafeDeleteOptions{}); err == nil {
			t.Fatal("expected read-only file refusal")
		}
		if got, err := os.ReadFile(ro); err != nil || string(got) != "immutable" {
			t.Fatalf("read-only file modified: %q %v", got, err)
		}
	}
}

func TestSafeDeleteValidationAndCancellation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cancel.dat")
	if err := os.WriteFile(path, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := SafeDelete("", SafeDeleteOptions{}); err == nil {
		t.Fatal("expected error for empty path")
	}
	if _, err := SafeDelete(path, SafeDeleteOptions{Passes: -1}); err == nil {
		t.Fatal("expected error for negative passes")
	}
	if _, err := SafeDelete(path, SafeDeleteOptions{Passes: MaxSafeDeletePasses + 1}); err == nil {
		t.Fatal("expected error for excessive passes")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := SafeDelete(path, SafeDeleteOptions{Context: ctx}); err != context.Canceled {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "secret" {
		t.Fatalf("cancelled pre-start should preserve file: %q %v", got, err)
	}
}

func TestVerifyFileMatchesBytes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "env.kmos")
	want := []byte("envelope-bytes-test-vector-0123456789")
	if err := os.WriteFile(path, want, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := VerifyFileMatchesBytes(path, want); err != nil {
		t.Fatalf("VerifyFileMatchesBytes valid: %v", err)
	}
	bad := append([]byte(nil), want...)
	bad[len(bad)-1] ^= 0x01
	if err := VerifyFileMatchesBytes(path, bad); err == nil {
		t.Fatal("expected mismatch on 1-bit tamper")
	}
	if err := VerifyFileMatchesBytes(path, want[:len(want)-1]); err == nil {
		t.Fatal("expected mismatch on size difference")
	}
}
