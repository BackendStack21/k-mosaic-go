package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLISafeDeleteAndSealDelete(t *testing.T) {
	dir := t.TempDir()

	// 1. Standalone safe-delete requires -yes (exit 2) and preserves file.
	f1 := filepath.Join(dir, "secret1.txt")
	if err := os.WriteFile(f1, []byte("top-secret-1"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if code := run([]string{"safe-delete", f1}, &out, &errBuf); code != 2 {
		t.Fatalf("safe-delete without -yes: code=%d want 2 (stderr=%q)", code, errBuf.String())
	}
	if _, err := os.Stat(f1); err != nil {
		t.Fatalf("file must remain when -yes omitted: %v", err)
	}

	// 2. Standalone safe-delete -yes with multiple files, -passes 2, -zero.
	f2 := filepath.Join(dir, "secret2.txt")
	if err := os.WriteFile(f2, []byte("top-secret-2"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"safe-delete", "-yes", "-passes", "2", "-zero", f1, f2}, &out, &errBuf); code != 0 {
		t.Fatalf("safe-delete -yes failed: code=%d stderr=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "2 passes+zero") {
		t.Fatalf("unexpected stdout: %q", out.String())
	}
	for _, p := range []string{f1, f2} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("%s should be removed: %v", p, err)
		}
	}

	// 3. Terminal escape injection in filename is sanitized.
	escFile := filepath.Join(dir, "bad\x1b]0;pwn\x07.txt")
	if err := os.WriteFile(escFile, []byte("x"), 0o600); err == nil {
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"safe-delete", "-yes", escFile}, &out, &errBuf); code != 0 {
			t.Fatalf("safe-delete escFile failed: code=%d stderr=%q", code, errBuf.String())
		}
		if strings.ContainsRune(out.String(), '\x1b') || strings.ContainsRune(out.String(), '\x07') {
			t.Fatalf("raw terminal escape leaked to stdout: %q", out.String())
		}
	}

	// 4. Hardlink refusal by default + -allow-hardlinks override with warning.
	hl1 := filepath.Join(dir, "hl1.txt")
	hl2 := filepath.Join(dir, "hl2.txt")
	if err := os.WriteFile(hl1, []byte("linked"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(hl1, hl2); err == nil {
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"safe-delete", "-yes", hl1}, &out, &errBuf); code != 1 {
			t.Fatalf("hardlink safe-delete expected exit 1, got %d (%q)", code, errBuf.String())
		}
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"safe-delete", "-yes", "-allow-hardlinks", hl1}, &out, &errBuf); code != 0 {
			t.Fatalf("hardlink override failed: code=%d stderr=%q", code, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "warning:") || !strings.Contains(errBuf.String(), "hardlinks") {
			t.Fatalf("expected hardlink warning on stderr, got %q", errBuf.String())
		}
	}

	// 5. End-to-end seal -delete -> verify .kmos -> open recovers plaintext!
	pk := filepath.Join(dir, "bob.pk")
	sk := filepath.Join(dir, "bob.sk")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"keygen", "-type", "kem", "-suite", "KMOS3-KEM-L3-FAST", "-pk", pk, "-sk", sk}, &out, &errBuf); code != 0 {
		t.Fatalf("keygen failed: %d %q", code, errBuf.String())
	}

	plainPath := filepath.Join(dir, "payroll.txt")
	envPath := filepath.Join(dir, "payroll.kmos")
	decPath := filepath.Join(dir, "payroll.dec")
	wantPlain := []byte("confidential post-quantum payload 2027")
	if err := os.WriteFile(plainPath, wantPlain, 0o600); err != nil {
		t.Fatal(err)
	}

	// Guard: refuse -in == -pk with -delete.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"seal", "-pk", pk, "-in", pk, "-out", envPath, "-delete"}, &out, &errBuf); code != 2 {
		t.Fatalf("seal -delete with -in == -pk expected exit 2, got %d (%q)", code, errBuf.String())
	}

	// Guard: refuse hardlinked -in before even writing -out.
	hlPlain := filepath.Join(dir, "payroll-hl.txt")
	if err := os.Link(plainPath, hlPlain); err == nil {
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"seal", "-pk", pk, "-in", plainPath, "-out", envPath, "-delete"}, &out, &errBuf); code != 1 {
			t.Fatalf("seal -delete on hardlinked -in expected exit 1, got %d (%q)", code, errBuf.String())
		}
		if _, err := os.Lstat(envPath); !os.IsNotExist(err) {
			t.Fatalf("preflight should prevent writing %s when -in is ineligible", envPath)
		}
		_ = os.Remove(hlPlain)
	}

	// Valid seal -delete: encrypts, verifies on disk, safe-deletes plainPath.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"seal", "-pk", pk, "-in", plainPath, "-out", envPath, "-aad", "hr-2027", "-delete", "-passes", "2"}, &out, &errBuf); code != 0 {
		t.Fatalf("seal -delete failed: code=%d stderr=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "safe-deleted") || !strings.Contains(out.String(), "2 passes") {
		t.Fatalf("unexpected seal -delete stdout: %q", out.String())
	}
	if _, err := os.Lstat(plainPath); !os.IsNotExist(err) {
		t.Fatalf("plaintext should have been safe-deleted: %v", err)
	}

	// Open the verified envelope and confirm exact plaintext recovery.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"open", "-sk", sk, "-in", envPath, "-out", decPath, "-aad", "hr-2027"}, &out, &errBuf); code != 0 {
		t.Fatalf("open after seal -delete failed: code=%d stderr=%q", code, errBuf.String())
	}
	got, err := os.ReadFile(decPath)
	if err != nil || !bytes.Equal(got, wantPlain) {
		t.Fatalf("decrypted mismatch: got=%q want=%q err=%v", got, wantPlain, err)
	}
}
