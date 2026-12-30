package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCLIEndToEnd(t *testing.T) {
	dir := t.TempDir()
	var out, errBuf bytes.Buffer

	// suites + version
	if code := run([]string{"suites"}, &out, &errBuf); code != 0 {
		t.Fatalf("suites failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "KMOS3-KEM-L5-STD") || !strings.Contains(out.String(), "KMOS3-SIG-L3-SMALL") {
		t.Fatalf("suites output missing expected suites:\n%s", out.String())
	}

	// KEM keygen -> encaps/decaps -> seal/open -> inspect
	kemPK := filepath.Join(dir, "kem.pk")
	kemSK := filepath.Join(dir, "kem.sk")
	ctPath := filepath.Join(dir, "kem.ct")
	ss1Path := filepath.Join(dir, "ss1.bin")
	ss2Path := filepath.Join(dir, "ss2.bin")
	msgPath := filepath.Join(dir, "msg.txt")
	envPath := filepath.Join(dir, "msg.kmos")
	decPath := filepath.Join(dir, "dec.txt")

	origMsg := []byte("Post-quantum entangled payload via k-mosaic-cli v3")
	if err := os.WriteFile(msgPath, origMsg, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, args := range [][]string{
		{"keygen", "-type", "kem", "-suite", "KMOS3-KEM-L3-FAST", "-pk", kemPK, "-sk", kemSK},
		{"encaps", "-pk", kemPK, "-ct", ctPath, "-ss", ss1Path},
		{"decaps", "-sk", kemSK, "-ct", ctPath, "-ss", ss2Path},
		{"seal", "-pk", kemPK, "-in", msgPath, "-out", envPath, "-aad", "cli-test"},
		{"open", "-sk", kemSK, "-in", envPath, "-out", decPath, "-aad", "cli-test"},
		{"inspect", envPath},
	} {
		out.Reset()
		errBuf.Reset()
		if code := run(args, &out, &errBuf); code != 0 {
			t.Fatalf("cmd %v failed (%d): %s", args, code, errBuf.String())
		}
	}

	// Check secret key permissions == 0600 on POSIX platforms.
	st, err := os.Stat(kemSK)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("sk permissions = %o, want 0600", st.Mode().Perm())
	}

	// Check shared secrets match
	ss1, _ := os.ReadFile(ss1Path)
	ss2, _ := os.ReadFile(ss2Path)
	if !bytes.Equal(ss1, ss2) {
		t.Fatal("CLI encaps/decaps shared secret mismatch")
	}
	// Check decrypted plaintext matches
	dec, _ := os.ReadFile(decPath)
	if !bytes.Equal(dec, origMsg) {
		t.Fatal("CLI seal/open plaintext mismatch")
	}
	// Wrong AAD must fail
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"open", "-sk", kemSK, "-in", envPath, "-out", filepath.Join(dir, "bad.txt"), "-aad", "wrong"}, &out, &errBuf); code == 0 {
		t.Fatal("open succeeded with wrong AAD")
	}

	// Overwrite protection without -force
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"keygen", "-type", "kem", "-pk", kemPK, "-sk", kemSK}, &out, &errBuf); code == 0 {
		t.Fatal("keygen overwrote existing file without -force")
	}

	// SIG keygen -> sign -> verify -> tamper fail
	sigPK := filepath.Join(dir, "sig.pk")
	sigSK := filepath.Join(dir, "sig.sk")
	sigFile := filepath.Join(dir, "msg.sig")

	for _, args := range [][]string{
		{"keygen", "-type", "sig", "-suite", "KMOS3-SIG-L3-FIPS", "-pk", sigPK, "-sk", sigSK, "-finalized-only"},
		{"sign", "-sk", sigSK, "-in", msgPath, "-out", sigFile, "-ctx", "release-v3"},
		{"verify", "-pk", sigPK, "-in", msgPath, "-sig", sigFile, "-ctx", "release-v3"},
		{"inspect", sigFile},
	} {
		out.Reset()
		errBuf.Reset()
		if code := run(args, &out, &errBuf); code != 0 {
			t.Fatalf("cmd %v failed (%d): %s", args, code, errBuf.String())
		}
	}

	// Wrong context must fail verify
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"verify", "-pk", sigPK, "-in", msgPath, "-sig", sigFile, "-ctx", "wrong"}, &out, &errBuf); code == 0 {
		t.Fatal("verify succeeded with wrong context")
	}

	// Help flags on non-verify subcommands exit 0; verify -h MUST exit 2 (A-8)
	// so shell scripts never mistake help output for a valid signature.
	for _, cmd := range []string{"suites", "keygen", "encaps", "decaps", "seal", "open", "sign", "inspect"} {
		out.Reset()
		errBuf.Reset()
		if code := run([]string{cmd, "-h"}, &out, &errBuf); code != 0 {
			t.Fatalf("%s -h exited %d, want 0 (stderr=%s)", cmd, code, errBuf.String())
		}
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"verify", "-pk", sigPK, "-in", msgPath, "-sig", sigFile, "-h"}, &out, &errBuf); code != 2 {
		t.Fatalf("verify ... -h exited %d, want 2 (A-8)", code)
	}

	// Invalid -min-cat MUST exit 2 (usage error).
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"keygen", "-type", "kem", "-min-cat", "1", "-pk", filepath.Join(dir, "a"), "-sk", filepath.Join(dir, "b")}, &out, &errBuf); code != 2 {
		t.Fatalf("invalid -min-cat exited %d, want 2", code)
	}

	// Same path for -pk and -sk MUST exit 2.
	same := filepath.Join(dir, "same.key")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"keygen", "-type", "kem", "-pk", same, "-sk", same}, &out, &errBuf); code != 2 {
		t.Fatalf("same -pk/-sk exited %d, want 2", code)
	}

	// Dangling symlink MUST NOT be overwritten without -force.
	dangling := filepath.Join(dir, "dangling.pk")
	if err := os.Symlink(filepath.Join(dir, "nonexistent-target"), dangling); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"keygen", "-type", "kem", "-pk", dangling, "-sk", filepath.Join(dir, "s2.sk")}, &out, &errBuf); code == 0 {
		t.Fatal("keygen overwrote dangling symlink without -force")
	}

	// -finalized-only on KEM encaps MUST reject pre-FIPS HQC suite.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"encaps", "-pk", kemPK, "-ct", filepath.Join(dir, "c2.ct"), "-finalized-only"}, &out, &errBuf); code == 0 {
		t.Fatal("encaps with -finalized-only accepted pre-FIPS suite")
	}

	// inspect MUST reject unknown object type, cross-family spoofing, and truncated/trailing files.
	badType := filepath.Join(dir, "badtype.bin")
	_ = os.WriteFile(badType, []byte{'k', 'M', 'O', 'S', 0x05, 0xFF, 0x01, 0x02, 0, 0, 0, 0, 0, 0, 0, 0}, 0o600)
	if code := run([]string{"inspect", badType}, &out, &errBuf); code == 0 {
		t.Fatal("inspect accepted unknown object type 0xFF")
	}
	crossFam := filepath.Join(dir, "crossfam.bin")
	// TypeSignature (7) paired with KEM_L5_STD (0x0102)
	_ = os.WriteFile(crossFam, []byte{'k', 'M', 'O', 'S', 0x05, 0x07, 0x01, 0x02, 0, 0, 0, 0, 0, 0, 0, 0}, 0o600)
	if code := run([]string{"inspect", crossFam}, &out, &errBuf); code == 0 {
		t.Fatal("inspect accepted cross-family TypeSignature + KEM suite")
	}
	// Truncated public key (just 16 B header)
	truncPK := filepath.Join(dir, "trunc.pk")
	_ = os.WriteFile(truncPK, []byte{'k', 'M', 'O', 'S', 0x05, 0x01, 0x01, 0x01, 0, 0, 0, 0, 0, 0, 0, 0}, 0o600)
	if code := run([]string{"inspect", truncPK}, &out, &errBuf); code == 0 {
		t.Fatal("inspect accepted truncated KEM public key")
	}
	// Verify on directory MUST report stream error (not silent crypto failure).
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"verify", "-pk", sigPK, "-in", dir, "-sig", sigFile}, &out, &errBuf); code == 0 || !strings.Contains(errBuf.String(), "stream error") {
		t.Fatalf("verify on directory should report stream error, got code=%d stderr=%q", code, errBuf.String())
	}

	// Path-collision guards across encaps, seal, open, and sign MUST exit 2 even with -force.
	for _, badArgs := range [][]string{
		{"encaps", "-pk", kemPK, "-ct", kemPK, "-force"},
		{"encaps", "-pk", kemPK, "-ct", filepath.Join(dir, "c3.ct"), "-ss", kemPK, "-force"},
		{"seal", "-pk", kemPK, "-in", msgPath, "-out", kemPK, "-force"},
		{"open", "-sk", kemSK, "-in", envPath, "-out", kemSK, "-force"},
		{"sign", "-sk", sigSK, "-in", msgPath, "-out", msgPath, "-force"},
	} {
		out.Reset()
		errBuf.Reset()
		if code := run(badArgs, &out, &errBuf); code != 2 {
			t.Fatalf("colliding args %v exited %d, want 2 (stderr=%q)", badArgs, code, errBuf.String())
		}
	}

	// Directory inputs MUST be rejected cleanly by seal, open, decaps, and inspect.
	for _, badArgs := range [][]string{
		{"seal", "-pk", kemPK, "-in", dir, "-out", filepath.Join(dir, "dir.kmos")},
		{"open", "-sk", kemSK, "-in", dir, "-out", filepath.Join(dir, "dir.txt")},
		{"decaps", "-sk", dir, "-ct", ctPath},
		{"inspect", dir},
	} {
		out.Reset()
		errBuf.Reset()
		if code := run(badArgs, &out, &errBuf); code == 0 {
			t.Fatalf("directory input %v unexpectedly succeeded", badArgs)
		}
	}

	// Oversize secret key file MUST be rejected cleanly.
	oversizeSK := filepath.Join(dir, "oversize.sk")
	if err := os.WriteFile(oversizeSK, bytes.Repeat([]byte{0x41}, 1024), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"decaps", "-sk", oversizeSK, "-ct", ctPath}, &out, &errBuf); code == 0 {
		t.Fatal("decaps unexpectedly accepted oversize secret key file")
	}

	// Symlinked key and symlinked parent directory collisions MUST exit 2 even with -force.
	skLink := filepath.Join(dir, "active-kem.sk")
	if err := os.Symlink(kemSK, skLink); err != nil {
		t.Fatal(err)
	}
	dirLink := filepath.Join(dir, "dir-link")
	if err := os.Symlink(dir, dirLink); err != nil {
		t.Fatal(err)
	}
	for _, badArgs := range [][]string{
		{"open", "-sk", skLink, "-in", envPath, "-out", kemSK, "-force"},
		{"keygen", "-type", "kem", "-pk", filepath.Join(dir, "new.key"), "-sk", filepath.Join(dirLink, "new.key"), "-force"},
	} {
		out.Reset()
		errBuf.Reset()
		if code := run(badArgs, &out, &errBuf); code != 2 {
			t.Fatalf("symlink colliding args %v exited %d, want 2 (stderr=%q)", badArgs, code, errBuf.String())
		}
	}

	// version command prints cliVersion.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"version"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), cliVersion) {
		t.Fatalf("version failed: code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}
}

func TestCLISecurityRegressions(t *testing.T) {
	dir := t.TempDir()
	var out, errBuf bytes.Buffer

	// A-5: keygen -force with a bad -pk path (existing directory) MUST NOT overwrite or delete an existing -sk.
	origSK := filepath.Join(dir, "existing.sk")
	origPK := filepath.Join(dir, "existing.pk")
	if code := run([]string{"keygen", "-type", "kem", "-suite", "KMOS3-KEM-L3-FAST", "-pk", origPK, "-sk", origSK}, &out, &errBuf); code != 0 {
		t.Fatalf("initial keygen failed: %s", errBuf.String())
	}
	origSKBytes, err := os.ReadFile(origSK)
	if err != nil {
		t.Fatal(err)
	}
	badPKDir := filepath.Join(dir, "pk-is-a-dir")
	if err := os.Mkdir(badPKDir, 0o700); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"keygen", "-type", "kem", "-suite", "KMOS3-KEM-L3-FAST", "-pk", badPKDir, "-sk", origSK, "-force"}, &out, &errBuf); code == 0 {
		t.Fatal("keygen -force succeeded when -pk is a directory")
	}
	afterSKBytes, err := os.ReadFile(origSK)
	if err != nil {
		t.Fatalf("A-5 regression: existing secret key was deleted: %v", err)
	}
	if !bytes.Equal(origSKBytes, afterSKBytes) {
		t.Fatal("A-5 regression: existing secret key was overwritten despite failed -pk write")
	}

	// A-6: Terminal escape sequences in paths/errors MUST be stripped (no raw ESC 0x1b).
	evilPath := filepath.Join(dir, "evil\x1b]52;c;ZGF0YQ==\x07.bin")
	out.Reset()
	errBuf.Reset()
	_ = run([]string{"inspect", evilPath}, &out, &errBuf)
	if strings.Contains(errBuf.String(), "\x1b") || strings.Contains(errBuf.String(), "\x07") {
		t.Fatalf("A-6 regression: raw terminal escape leaked to stderr: %q", errBuf.String())
	}

	// A-3: open MUST reject non-envelope header before reading large files.
	nonEnv := filepath.Join(dir, "not-an-envelope.bin")
	if err := os.WriteFile(nonEnv, bytes.Repeat([]byte("X"), 4096), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"open", "-sk", origSK, "-in", nonEnv, "-out", filepath.Join(dir, "dec.bin"), "-max-size", "1024"}, &out, &errBuf); code == 0 {
		t.Fatal("A-3 regression: open accepted non-envelope / oversized file")
	}
	if !strings.Contains(errBuf.String(), "invalid envelope header") {
		t.Fatalf("A-3: expected pre-read header rejection, got %q", errBuf.String())
	}

	// Info: -aad-file and -ctx-file round-trip cleanly without exposing values in argv.
	aadFile := filepath.Join(dir, "aad.bin")
	if err := os.WriteFile(aadFile, []byte("secret-aad-from-file"), 0o600); err != nil {
		t.Fatal(err)
	}
	ptFile := filepath.Join(dir, "pt.txt")
	if err := os.WriteFile(ptFile, []byte("confidential"), 0o600); err != nil {
		t.Fatal(err)
	}
	envFile := filepath.Join(dir, "env.kmos")
	decFile := filepath.Join(dir, "dec.txt")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"seal", "-pk", origPK, "-in", ptFile, "-out", envFile, "-aad-file", aadFile}, &out, &errBuf); code != 0 {
		t.Fatalf("seal -aad-file failed: %s", errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"open", "-sk", origSK, "-in", envFile, "-out", decFile, "-aad-file", aadFile}, &out, &errBuf); code != 0 {
		t.Fatalf("open -aad-file failed: %s", errBuf.String())
	}
	gotPT, err := os.ReadFile(decFile)
	if err != nil || string(gotPT) != "confidential" {
		t.Fatalf("aad-file roundtrip mismatch: %q err=%v", gotPT, err)
	}
}
