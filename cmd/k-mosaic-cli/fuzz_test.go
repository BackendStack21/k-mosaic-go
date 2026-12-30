package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/BackendStack21/k-mosaic-go/v3/suite"
	"github.com/BackendStack21/k-mosaic-go/v3/wire"
)

// FuzzCLIContract exercises all k-mosaic-cli subcommands, flag parsers,
// path-collision guards, overwrite protection, permission invariants, and
// file parsers against arbitrary fuzzed arguments and file payloads.
func FuzzCLIContract(f *testing.F) {
	f.Add(uint8(0), "KMOS3-KEM-L3-FAST", "aad-1", "ctx-1", []byte("hello world"), false, false, 3)
	f.Add(uint8(1), "KMOS3-SIG-L3-FIPS", "", string(bytes.Repeat([]byte("c"), 256)), []byte("kMOS\x05\x04\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00"), true, true, 5)
	f.Add(uint8(2), "unknown-suite", "aad", "ctx", []byte{}, false, false, 1)
	f.Add(uint8(3), "", "", "", []byte("kMOS\x05\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00short"), false, false, 3)
	f.Add(uint8(4), "KMOS3-KEM-L5-STD", "a", "b", []byte{0xff, 0x00, 0x01}, true, false, 0)

	// Pre-generate real L3 fixtures once so fuzz iterations stay fast while
	// exercising real crypto paths in encaps/decaps/seal/open/sign/verify/inspect.
	fixDir := f.TempDir()
	kemPK := filepath.Join(fixDir, "kem.pk")
	kemSK := filepath.Join(fixDir, "kem.sk")
	sigPK := filepath.Join(fixDir, "sig.pk")
	sigSK := filepath.Join(fixDir, "sig.sk")
	var out, errBuf bytes.Buffer
	if code := run([]string{"keygen", "-type", "kem", "-suite", "KMOS3-KEM-L3-FAST", "-pk", kemPK, "-sk", kemSK}, &out, &errBuf); code != 0 {
		f.Fatalf("setup kem keygen failed (%d): %s", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"keygen", "-type", "sig", "-suite", "KMOS3-SIG-L3-FIPS", "-pk", sigPK, "-sk", sigSK}, &out, &errBuf); code != 0 {
		f.Fatalf("setup sig keygen failed (%d): %s", code, errBuf.String())
	}

	assertExitCode := func(t *testing.T, cmd string, code int) {
		t.Helper()
		if code != 0 && code != 1 && code != 2 {
			t.Fatalf("%s returned invalid exit code %d (want 0, 1, or 2)", cmd, code)
		}
	}

	assertNoTempLeftovers := func(t *testing.T, dir string) {
		t.Helper()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".kmosaic-tmp-") {
				t.Fatalf("leftover temporary file %q in %s", e.Name(), dir)
			}
		}
	}

	f.Fuzz(func(t *testing.T, op uint8, suiteArg, aad, ctx string, payload []byte, force, finalizedOnly bool, minCat int) {
		workDir := t.TempDir()
		fuzzFile := filepath.Join(workDir, "fuzz.bin")
		if err := os.WriteFile(fuzzFile, payload, 0o600); err != nil {
			t.Fatal(err)
		}

		var stdout, stderr bytes.Buffer
		polFlags := func() []string {
			flags := []string{"-min-cat", itoa(minCat)}
			if finalizedOnly {
				flags = append(flags, "-finalized-only")
			}
			if force {
				flags = append(flags, "-force")
			}
			return flags
		}

		switch op % 9 {
		case 0:
			// Fuzz inspect on arbitrary file payload.
			code := run([]string{"inspect", fuzzFile}, &stdout, &stderr)
			assertExitCode(t, "inspect", code)
			if code == 0 {
				// If inspect succeeded, header + exact size MUST strictly match Wire v5 & registry.
				if len(payload) < wire.HeaderSize {
					t.Fatalf("inspect accepted file < 16 B (len=%d)", len(payload))
				}
				objType := payload[5]
				_, id, _, err := wire.ParseHeader(payload, objType)
				if err != nil {
					t.Fatalf("inspect accepted invalid Wire v5 header: %v", err)
				}
				switch objType {
				case wire.TypeKEMPublicKey:
					info, err := suite.LookupKEM(id)
					if err != nil || len(payload) != info.PKSize() {
						t.Fatalf("inspect accepted bad KEM PK len=%d err=%v", len(payload), err)
					}
				case wire.TypeKEMSecretKey:
					info, err := suite.LookupKEM(id)
					if err != nil || len(payload) != info.SKSize() {
						t.Fatalf("inspect accepted bad KEM SK len=%d err=%v", len(payload), err)
					}
				case wire.TypeKEMCiphertext:
					info, err := suite.LookupKEM(id)
					if err != nil || len(payload) != info.CTSize() {
						t.Fatalf("inspect accepted bad KEM CT len=%d err=%v", len(payload), err)
					}
				case wire.TypeEnvelope:
					info, err := suite.LookupKEM(id)
					if err != nil || len(payload) < info.MinEnvelopeSize() {
						t.Fatalf("inspect accepted bad Envelope len=%d err=%v", len(payload), err)
					}
				case wire.TypeSignPublicKey:
					info, err := suite.LookupSIG(id)
					if err != nil || len(payload) != info.PKSize() {
						t.Fatalf("inspect accepted bad SIG PK len=%d err=%v", len(payload), err)
					}
				case wire.TypeSignSecretKey:
					info, err := suite.LookupSIG(id)
					if err != nil || len(payload) != info.SKSize() {
						t.Fatalf("inspect accepted bad SIG SK len=%d err=%v", len(payload), err)
					}
				case wire.TypeSignature:
					info, err := suite.LookupSIG(id)
					if err != nil || len(payload) != info.SigSize() {
						t.Fatalf("inspect accepted bad Signature len=%d err=%v", len(payload), err)
					}
				default:
					t.Fatalf("inspect accepted unknown objType %d", objType)
				}
			}

		case 1:
			// Fuzz open with arbitrary envelope file and AAD.
			outPath := filepath.Join(workDir, "out.bin")
			args := append([]string{"open", "-sk", kemSK, "-in", fuzzFile, "-out", outPath, "-aad", aad}, polFlags()...)
			code := run(args, &stdout, &stderr)
			assertExitCode(t, "open", code)
			if minCat != 3 && minCat != 5 && code != 2 {
				t.Fatalf("open with invalid -min-cat %d returned %d, want 2", minCat, code)
			}
			// Arbitrary fuzzed bytes must never produce an output file on failure.
			if code != 0 {
				if _, err := os.Lstat(outPath); err == nil {
					t.Fatal("open created output file despite failing")
				}
			}
			assertNoTempLeftovers(t, workDir)

		case 2:
			// Fuzz decaps with arbitrary ciphertext file.
			ssOut := filepath.Join(workDir, "ss.bin")
			args := append([]string{"decaps", "-sk", kemSK, "-ct", fuzzFile, "-ss", ssOut}, polFlags()...)
			code := run(args, &stdout, &stderr)
			assertExitCode(t, "decaps", code)
			if code == 0 {
				st, err := os.Stat(ssOut)
				if err != nil {
					t.Fatal(err)
				}
				if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
					t.Fatalf("decaps -ss mode = %04o, want 0600", st.Mode().Perm())
				}
				if st.Size() != suite.SharedKeySize {
					t.Fatalf("decaps -ss size = %d, want %d", st.Size(), suite.SharedKeySize)
				}
			}
			assertNoTempLeftovers(t, workDir)

		case 3:
			// Fuzz encaps with arbitrary public key file.
			ctOut := filepath.Join(workDir, "out.ct")
			args := append([]string{"encaps", "-pk", fuzzFile, "-ct", ctOut}, polFlags()...)
			code := run(args, &stdout, &stderr)
			assertExitCode(t, "encaps", code)
			assertNoTempLeftovers(t, workDir)

		case 4:
			// Fuzz verify with arbitrary signature file and context.
			args := []string{"verify", "-pk", sigPK, "-in", fuzzFile, "-sig", fuzzFile, "-ctx", ctx, "-min-cat", itoa(minCat)}
			if finalizedOnly {
				args = append(args, "-finalized-only")
			}
			code := run(args, &stdout, &stderr)
			assertExitCode(t, "verify", code)
			if len(ctx) > suite.MaxContextLen && code != 2 {
				t.Fatalf("verify with ctx len=%d returned %d, want 2", len(ctx), code)
			}
			if code == 0 {
				t.Fatal("verify unexpectedly accepted arbitrary fuzzed bytes as valid signature")
			}

		case 5:
			// Fuzz seal -> open round-trip with arbitrary plaintext and AAD (skipping huge payloads).
			if len(payload) > 4096 {
				payload = payload[:4096]
				_ = os.WriteFile(fuzzFile, payload, 0o600)
			}
			envOut := filepath.Join(workDir, "env.kmos")
			decOut := filepath.Join(workDir, "dec.bin")
			sArgs := []string{"seal", "-pk", kemPK, "-in", fuzzFile, "-out", envOut, "-aad", aad}
			if code := run(sArgs, &stdout, &stderr); code != 0 {
				t.Fatalf("seal failed (%d): %s", code, stderr.String())
			}
			stdout.Reset()
			stderr.Reset()
			oArgs := []string{"open", "-sk", kemSK, "-in", envOut, "-out", decOut, "-aad", aad}
			if code := run(oArgs, &stdout, &stderr); code != 0 {
				t.Fatalf("open failed (%d): %s", code, stderr.String())
			}
			got, err := os.ReadFile(decOut)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatal("seal/open round-trip plaintext mismatch")
			}
			st, err := os.Stat(decOut)
			if err != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o600) {
				t.Fatalf("open output permissions = %v (err=%v), want 0600", st.Mode().Perm(), err)
			}
			assertNoTempLeftovers(t, workDir)

		case 6:
			// Fuzz keygen argument validation (invalid suite names, categories, colliding paths).
			pkOut := filepath.Join(workDir, "k.pk")
			skOut := filepath.Join(workDir, "k.sk")
			args := []string{"keygen", "-type", "kem", "-suite", suiteArg, "-pk", pkOut, "-sk", skOut, "-min-cat", itoa(minCat)}
			if finalizedOnly {
				args = append(args, "-finalized-only")
			}
			// Only allow fast L3 or invalid suites here so fuzzer stays fast.
			if suiteArg == "KMOS3-KEM-L5-NOSTRUCT" || suiteArg == "KMOS3-KEM-L5-STD" {
				suiteArg = "KMOS3-KEM-L3-FAST"
				args[4] = suiteArg
			}
			code := run(args, &stdout, &stderr)
			assertExitCode(t, "keygen", code)
			if code != 0 {
				// Failed keygen must never leave partial key files behind.
				if _, err := os.Lstat(pkOut); err == nil {
					t.Fatal("failed keygen left pk file behind")
				}
				if _, err := os.Lstat(skOut); err == nil {
					t.Fatal("failed keygen left sk file behind")
				}
			}
			assertNoTempLeftovers(t, workDir)

		case 7:
			// Fuzz arbitrary top-level command dispatch and flag parsing.
			code := run([]string{suiteArg, "-flag", aad, ctx}, &stdout, &stderr)
			assertExitCode(t, "dispatch", code)

		case 8:
			// Fuzz path collision guards: -pk/-sk/-in/-out collisions MUST fail without clobbering existing files.
			existing := filepath.Join(workDir, "existing.bin")
			sentinel := []byte("DO-NOT-CLOBBER")
			if err := os.WriteFile(existing, sentinel, 0o600); err != nil {
				t.Fatal(err)
			}
			// Without -force, existing target MUST NOT be modified.
			_ = run([]string{"seal", "-pk", kemPK, "-in", fuzzFile, "-out", existing, "-aad", aad}, &stdout, &stderr)
			after, err := os.ReadFile(existing)
			if err != nil || !bytes.Equal(after, sentinel) {
				t.Fatal("seal clobbered existing file without -force")
			}
			// Colliding -sk/-out, -pk/-ct, -pk/-out, and -in/-out MUST fail with exit 2 even with -force.
			for _, badArgs := range [][]string{
				{"open", "-sk", kemSK, "-in", fuzzFile, "-out", kemSK, "-force"},
				{"encaps", "-pk", kemPK, "-ct", kemPK, "-force"},
				{"seal", "-pk", kemPK, "-in", fuzzFile, "-out", kemPK, "-force"},
				{"sign", "-sk", sigSK, "-in", fuzzFile, "-out", fuzzFile, "-force"},
			} {
				stdout.Reset()
				stderr.Reset()
				if code := run(badArgs, &stdout, &stderr); code != 2 {
					t.Fatalf("colliding args %v returned %d, want 2", badArgs, code)
				}
			}
			assertNoTempLeftovers(t, workDir)
		}
	})
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	var u uint64
	if neg {
		u = uint64(-int64(n))
	} else {
		u = uint64(n)
	}
	var buf [24]byte
	i := len(buf)
	for u > 0 {
		i--
		buf[i] = byte('0' + u%10)
		u /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
