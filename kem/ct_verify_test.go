package kem_test

import (
	"bytes"
	"math/rand/v2"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/BackendStack21/k-mosaic-go/v3/internal/timingtest"
	"github.com/BackendStack21/k-mosaic-go/v3/kem"
	"github.com/BackendStack21/k-mosaic-go/v3/suite"
)

type asmLine struct {
	pc   uint64
	text string
}

var (
	pcLineRe   = regexp.MustCompile(`^\s*(?:\S+:\d+\s+)?0x([0-9a-fA-F]+)\s+[0-9a-fA-F]+\s+(.*)$`)
	jmpTgtRe   = regexp.MustCompile(`\b0x([0-9a-fA-F]+)\b`)
	divRe      = regexp.MustCompile(`\b(I?DIV[LQWB]?)\b`)
	varShiftRe = regexp.MustCompile(`\b((SH[LR]|SA[LR]|RO[LR]|RC[LR]|SHLD|SHRD)[LQWB]?\s+C[XL],|(SH[LR]X|SARX)[LQW]?\b)`)
	condJmpRe  = regexp.MustCompile(`\bJ(E|NE|Z|NZ|L|LE|G|GE|A|AE|B|BE|S|NS|O|NO|P|NP|PE|PO|RCXZ|ECXZ|CXZ)\b`)
)

func TestParseFuncDisasm(t *testing.T) {
	sample := `TEXT github.com/example/pkg.foo(SB) /path/foo.go
  foo.go:10		0x501000		493b6610		CMPQ 0x10(R14), SP
  foo.go:10		0x501004		7610			JBE 0x501016
  foo.go:11		0x501006		48d3e0			SHLQ CX, AX
  foo.go:12		0x501009		48f7f1			DIVQ CX
  foo.go:13		0x50100c		c3			RET
  foo.go:10		0x501016		e8e5010000		CALL runtime.morestack_noctxt.abi0(SB)
`
	lines := parseFuncDisasm(sample)
	if len(lines) != 6 {
		t.Fatalf("parseFuncDisasm returned %d lines, want 6", len(lines))
	}
	if lines[1].text != "JBE 0x501016" {
		t.Fatalf("lines[1].text = %q, want %q", lines[1].text, "JBE 0x501016")
	}
	if !varShiftRe.MatchString(lines[2].text) {
		t.Fatalf("varShiftRe failed to match Plan 9 CX shift %q", lines[2].text)
	}
	if !divRe.MatchString(lines[3].text) {
		t.Fatalf("divRe failed to match %q", lines[3].text)
	}
	pcIndex := make(map[uint64]int, len(lines))
	for i, ln := range lines {
		pcIndex[ln.pc] = i
	}
	if !isRuntimeTarget(lines, pcIndex, 0x501016, []string{"runtime.morestack"}) {
		t.Fatal("isRuntimeTarget failed to recognize runtime.morestack prologue jump")
	}
}

func parseFuncDisasm(dis string) []asmLine {
	var out []asmLine
	for _, raw := range strings.Split(dis, "\n") {
		m := pcLineRe.FindStringSubmatch(raw)
		if m == nil {
			continue
		}
		pc, err := strconv.ParseUint(m[1], 16, 64)
		if err != nil {
			continue
		}
		out = append(out, asmLine{pc: pc, text: strings.TrimSpace(m[2])})
	}
	return out
}

// isRuntimeTarget checks whether jumping to targetPC lands on an instruction
// sequence (within maxSteps instructions, no intervening control-flow exit)
// that calls a runtime function containing one of the allowed substrings.
func isRuntimeTarget(lines []asmLine, pcIndex map[uint64]int, targetPC uint64, allowedCalls []string) bool {
	idx, ok := pcIndex[targetPC]
	if !ok {
		return false
	}
	for step := 0; step < 8 && idx+step < len(lines); step++ {
		txt := lines[idx+step].text
		if strings.Contains(txt, "CALL ") {
			for _, sub := range allowedCalls {
				if strings.Contains(txt, sub) {
					return true
				}
			}
			return false
		}
		if strings.HasPrefix(txt, "RET") || strings.HasPrefix(txt, "JMP ") {
			return false
		}
	}
	return false
}

// TestObjdumpConstantTimeKernels compiles BOTH the production-optimized binary
// and the non-inlined (-gcflags=all=-l) helper binary for kem and sign on amd64
// and inspects emitted machine code with `go tool objdump` to verify:
//   - Zero hardware DIV/IDIV instructions in secret-handling kernels.
//   - Zero variable-count shifts (CX/CL shifts, RCL/RCR, SHLD/SHRD, BMI2 SHLX/SHRX/SARX).
//   - Exact PC-verified bounds on non-prologue conditional jumps (whitelisting
//     ONLY stack-split JBE targeting runtime.morestack* and bounds-check JAE/JA
//     targeting runtime.panicIndex*/panicSlice*/panicBounds*).
func TestObjdumpConstantTimeKernels(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skipf("objdump x86_64 instruction audit skipped on %s", runtime.GOARCH)
	}
	if testing.Short() {
		t.Skip("objdump test skipped in -short mode")
	}

	dir := t.TempDir()
	kemProd := filepath.Join(dir, "kem.prod.test")
	signProd := filepath.Join(dir, "sign.prod.test")
	kemNoInline := filepath.Join(dir, "kem.noinline.test")
	signNoInline := filepath.Join(dir, "sign.noinline.test")
	ctNoInline := filepath.Join(dir, "ct.noinline.test")

	builds := []struct {
		out  string
		args []string
	}{
		{kemProd, []string{"test", "-c", "-o", kemProd, "."}},
		{signProd, []string{"test", "-c", "-o", signProd, "../sign"}},
		{kemNoInline, []string{"test", "-c", "-gcflags=all=-l", "-o", kemNoInline, "."}},
		{signNoInline, []string{"test", "-c", "-gcflags=all=-l", "-o", signNoInline, "../sign"}},
		{ctNoInline, []string{"test", "-c", "-gcflags=all=-l", "-o", ctNoInline, "../internal/ct"}},
	}
	for _, b := range builds {
		if out, err := exec.Command("go", b.args...).CombinedOutput(); err != nil {
			t.Fatalf("compile %s: %v\n%s", filepath.Base(b.out), err, out)
		}
	}

	type check struct {
		label       string
		bin         string
		symRegex    string
		forbidDiv   bool
		forbidShift bool
		// maxCondJmp >= 0 enforces an exact upper bound on non-prologue,
		// non-bounds-panic conditional jumps (0 = strictly branchless).
		// maxCondJmp < 0 skips conditional-jump counting (for multi-loop outer functions
		// whose inner helpers are strictly bounded individually).
		maxCondJmp int
	}

	checks := []check{
		// --- Production-optimized (inlined) binaries ---
		// Note: small helpers (sampleN, ctVerifyUint16, polyCheckNorm, montReduce, etc.)
		// are inlined into these top-level production functions, so auditing both the
		// production callers AND the standalone -l leaf helpers verifies both codegen paths.
		{"prod", kemProd, `internal/frodokem\.KeyGenFromSeed$`, true, true, -1},
		{"prod", kemProd, `internal/frodokem\.EncapsDerand$`, true, true, -1},
		{"prod", kemProd, `internal/frodokem\.Decaps$`, true, true, -1},
		{"prod", kemProd, `internal/frodokem\.keyDecode$`, true, true, 8},
		{"prod", kemProd, `internal/hqc\.Decaps$`, true, true, -1},
		{"prod", kemProd, `internal/hqc\.vectMul$`, true, true, -1},
		{"prod", kemProd, `internal/hqc\.vectSetRandomFixedWeight$`, true, true, -1},
		{"prod", kemProd, `internal/hqc\.singleBitMask64$`, true, true, 0},
		{"prod", kemProd, `internal/hqc\.bmul32$`, true, true, 0},
		{"prod", kemProd, `internal/hqc\.clmul64$`, true, true, 0},
		{"prod", kemProd, `internal/hqc\.karatsuba$`, true, true, -1},
		{"prod", kemProd, `internal/hqc\.rmDecode$`, true, true, -1},
		{"prod", kemProd, `internal/hqc\.rmFindPeaks$`, true, true, 4},
		{"prod", kemProd, `internal/hqc\.rsDecode$`, true, true, -1},
		{"prod", kemProd, `internal/hqc\.rsComputeSyndromes$`, true, true, -1},
		{"prod", kemProd, `internal/hqc\.rsComputeELP$`, true, true, -1},
		{"prod", kemProd, `internal/hqc\.rsComputeZPoly$`, true, true, -1},
		{"prod", kemProd, `internal/hqc\.rsComputeErrorValues$`, true, true, -1},
		{"prod", kemProd, `internal/hqc\.additiveFFT$`, true, true, -1},
		{"prod", kemProd, `internal/hqc\.fftRetrieveErrorPoly$`, true, true, -1},
		{"prod", kemProd, `internal/hqc\.gfInverse$`, true, true, -1},
		{"prod", signProd, `internal/mldsa\.KeyGen$`, true, true, -1},
		{"prod", signProd, `internal/mldsa\.SignInternalMu$`, true, true, -1},
		{"prod", signProd, `internal/mldsa\.sampleEta$`, true, true, -1},
		{"prod", signProd, `internal/mldsa\.sampleEtaProcessChunk$`, true, true, 8},
		{"prod", signProd, `internal/mldsa\.polyMakeHint$`, true, true, 4},
		{"prod", signProd, `internal/mldsa\.ntt$`, true, true, -1},
		{"prod", signProd, `internal/mldsa\.invNTTToMont$`, true, true, -1},

		// --- Non-inlined (-gcflags=all=-l) leaf helpers ---
		{"noinline", ctNoInline, `internal/ct\.SelectBytes$`, true, true, 4},
		{"noinline", ctNoInline, `internal/ct\.IsZeroByte$`, true, true, 0},
		{"noinline", ctNoInline, `internal/ct\.IsZeroUint32$`, true, true, 0},
		{"noinline", ctNoInline, `internal/ct\.IsZeroUint64$`, true, true, 0},
		{"noinline", ctNoInline, `internal/ct\.Mask64FromBit$`, true, true, 0},
		{"noinline", kemNoInline, `internal/frodokem\.sampleN$`, true, true, 6},
		{"noinline", kemNoInline, `internal/frodokem\.ctVerifyUint16$`, true, true, 4},
		{"noinline", kemNoInline, `internal/hqc\.gfMul$`, true, true, 4},
		{"noinline", kemNoInline, `internal/hqc\.bmul32$`, true, true, 0},
		{"noinline", kemNoInline, `internal/hqc\.clmul64$`, true, true, 0},
		{"noinline", kemNoInline, `internal/hqc\.singleBitMask64$`, true, true, 0},
		{"noinline", kemNoInline, `internal/hqc\.reduceFixedWeight$`, true, true, 0},
		{"noinline", kemNoInline, `internal/hqc\.condSub32$`, true, true, 0},
		{"noinline", kemNoInline, `internal/hqc\.compareU32$`, true, true, 0},
		{"noinline", kemNoInline, `internal/hqc\.rmFindPeaks$`, true, true, 4},
		{"noinline", signNoInline, `internal/mldsa\.montReduce$`, true, true, 0},
		{"noinline", signNoInline, `internal/mldsa\.reduce32$`, true, true, 0},
		{"noinline", signNoInline, `internal/mldsa\.caddq$`, true, true, 0},
		{"noinline", signNoInline, `internal/mldsa\.freeze$`, true, true, 0},
		{"noinline", signNoInline, `internal/mldsa\.power2Round$`, true, true, 0},
		{"noinline", signNoInline, `internal/mldsa\.decompose$`, true, true, 0},
		{"noinline", signNoInline, `internal/mldsa\.useHint$`, true, true, 0},
		{"noinline", signNoInline, `internal/mldsa\.sampleEtaWriteOblivious$`, true, true, 4},
		{"noinline", signNoInline, `internal/mldsa\.polyCheckNorm$`, true, true, 4},
		{"noinline", signNoInline, `internal/mldsa\.polyVecCheckNorm$`, true, true, 4},
	}

	morestackCalls := []string{"runtime.morestack"}
	boundsPanicCalls := []string{"runtime.panicIndex", "runtime.panicSlice", "runtime.panicBounds"}

	for _, c := range checks {
		out, err := exec.Command("go", "tool", "objdump", "-s", c.symRegex, c.bin).CombinedOutput()
		if err != nil {
			t.Fatalf("[%s] objdump %s: %v\n%s", c.label, c.symRegex, err, out)
		}
		dis := string(out)
		if !strings.Contains(dis, "TEXT ") {
			t.Fatalf("[%s] symbol %s not found in objdump output", c.label, c.symRegex)
		}
		lines := parseFuncDisasm(dis)
		if len(lines) == 0 {
			t.Fatalf("[%s] symbol %s parsed 0 disassembly instructions", c.label, c.symRegex)
		}
		pcIndex := make(map[uint64]int, len(lines))
		for i, ln := range lines {
			pcIndex[ln.pc] = i
		}

		var nonPrologueCondJmps []string
		for i, ln := range lines {
			if c.forbidDiv && divRe.MatchString(ln.text) {
				t.Errorf("[%s] %s contains hardware DIV/IDIV: %s", c.label, c.symRegex, ln.text)
			}
			if c.forbidShift && varShiftRe.MatchString(ln.text) {
				t.Errorf("[%s] %s contains variable-count shift: %s", c.label, c.symRegex, ln.text)
			}
			if c.maxCondJmp >= 0 && condJmpRe.MatchString(ln.text) {
				// Verify exact jump target PC before whitelisting stack-split or bounds-panic jumps.
				var tgt uint64
				hasTgt := false
				if m := jmpTgtRe.FindStringSubmatch(ln.text); m != nil {
					if v, err := strconv.ParseUint(m[1], 16, 64); err == nil {
						tgt = v
						hasTgt = true
					}
				}
				// Whitelist Go stack-split prologue ONLY when preceded by CMPQ SP, 0x10(R14)
				// and jumping to runtime.morestack*.
				if strings.HasPrefix(ln.text, "JBE ") && i > 0 &&
					strings.Contains(lines[i-1].text, "0x10(R14)") &&
					hasTgt && isRuntimeTarget(lines, pcIndex, tgt, morestackCalls) {
					continue
				}
				// Whitelist Go bounds-check panic jump ONLY when target calls runtime.panicIndex/Slice/Bounds.
				if (strings.HasPrefix(ln.text, "JAE ") || strings.HasPrefix(ln.text, "JA ")) &&
					hasTgt && isRuntimeTarget(lines, pcIndex, tgt, boundsPanicCalls) {
					continue
				}
				nonPrologueCondJmps = append(nonPrologueCondJmps, ln.text)
			}
		}
		if c.maxCondJmp >= 0 && len(nonPrologueCondJmps) > c.maxCondJmp {
			t.Errorf("[%s] %s has %d non-prologue conditional jumps (max %d): %v",
				c.label, c.symRegex, len(nonPrologueCondJmps), c.maxCondJmp, nonPrologueCondJmps)
		}
	}
}

// runBalancedDudect runs a balanced, Fisher-Yates shuffled interleaved timing
// measurement with OS thread pinning and paused GC bursts (zero per-iteration syscalls).
func runBalancedDudect(t *testing.T, n int, seed uint64, runA, runB func()) float64 {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// Warmup both classes evenly before pausing GC.
	for i := 0; i < 10; i++ {
		runA()
		runB()
	}

	schedule := make([]bool, 2*n)
	for i := 0; i < n; i++ {
		schedule[i] = true
	}
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	rng.Shuffle(len(schedule), func(i, j int) {
		schedule[i], schedule[j] = schedule[j], schedule[i]
	})

	a := make([]int64, 0, n)
	b := make([]int64, 0, n)

	prevGC := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(prevGC)
	runtime.GC()

	const gcPace = 64
	for idx, isA := range schedule {
		if idx > 0 && idx%gcPace == 0 {
			runtime.GC()
		}
		start := time.Now()
		if isA {
			runA()
			a = append(a, time.Since(start).Nanoseconds())
		} else {
			runB()
			b = append(b, time.Since(start).Nanoseconds())
		}
	}
	return timingtest.MaxAbsWelchT(a, b)
}

// TestDudectKEMTimingFlatness runs interleaved Dudect-style Welch's t-tests
// comparing valid vs mutated-canonical ciphertexts, single-leg invalidation,
// HQC all-zero vs uncorrectable random ciphertexts, and KMOS3-Envelope
// valid vs bad-GCM vs bad-CTX rejection. Enabled via `KMOSAIC_TIMING_TESTS=1 go test -p 1`.
func TestDudectKEMTimingFlatness(t *testing.T) {
	timingtest.Gate(t, raceEnabled)

	for _, tc := range []struct {
		id      suite.SuiteID
		samples int
	}{
		{suite.KEM_L3_FAST, 200},
		{suite.KEM_L5_STD, 150},
		{suite.KEM_L5_NOSTRUCT, 80},
	} {
		info, err := suite.LookupKEM(tc.id)
		if err != nil {
			t.Fatal(err)
		}
		t.Run(info.Name+"/Decaps", func(t *testing.T) {
			ek, dk, err := kem.GenerateKey(tc.id)
			if err != nil {
				t.Fatal(err)
			}
			defer dk.Close()
			validCT, _, err := kem.Encapsulate(ek)
			if err != nil {
				t.Fatal(err)
			}
			invalidCT := append([]byte(nil), validCT...)
			invalidCT[suite.HeaderSize] ^= 0x01
			invalidCT[suite.HeaderSize+info.Leg1CTSize] ^= 0x01

			maxT := runBalancedDudect(t, tc.samples, uint64(tc.id)+1,
				func() {
					if _, err := kem.Decapsulate(dk, validCT); err != nil {
						t.Fatal(err)
					}
				},
				func() {
					if _, err := kem.Decapsulate(dk, invalidCT); err != nil {
						t.Fatal(err)
					}
				},
			)
			t.Logf("%s Decaps Dudect max |t| = %.3f (threshold %.1f, n=%d/class)", info.Name, maxT, timingtest.DefaultTThreshold, tc.samples)
			if maxT >= timingtest.DefaultTThreshold {
				t.Fatalf("%s Decaps timing leak detected: max |t| = %.3f >= %.1f", info.Name, maxT, timingtest.DefaultTThreshold)
			}
		})
	}

	// Single-leg invalidation and HQC uncorrectable/all-zero ciphertext checks (L3-FAST).
	t.Run("KMOS3-KEM-L3-FAST/SingleLegAndHQCClasses", func(t *testing.T) {
		info, err := suite.LookupKEM(suite.KEM_L3_FAST)
		if err != nil {
			t.Fatal(err)
		}
		ek, dk, err := kem.GenerateKey(suite.KEM_L3_FAST)
		if err != nil {
			t.Fatal(err)
		}
		defer dk.Close()
		validCT, _, err := kem.Encapsulate(ek)
		if err != nil {
			t.Fatal(err)
		}

		// Class 1: Leg 1 invalid only vs Leg 2 invalid only.
		badLeg1 := append([]byte(nil), validCT...)
		badLeg1[suite.HeaderSize] ^= 0x80
		badLeg2 := append([]byte(nil), validCT...)
		badLeg2[suite.HeaderSize+info.Leg1CTSize] ^= 0x80

		maxT1 := runBalancedDudect(t, 200, 0x10101,
			func() {
				if _, err := kem.Decapsulate(dk, badLeg1); err != nil {
					t.Fatal(err)
				}
			},
			func() {
				if _, err := kem.Decapsulate(dk, badLeg2); err != nil {
					t.Fatal(err)
				}
			},
		)
		t.Logf("KEM-L3-FAST SingleLeg (badLeg1 vs badLeg2) Dudect max |t| = %.3f (n=200/class)", maxT1)
		if maxT1 >= timingtest.DefaultTThreshold {
			t.Fatalf("SingleLeg timing leak: max |t| = %.3f >= %.1f", maxT1, timingtest.DefaultTThreshold)
		}

		// Class 2: Canonical all-zero HQC CT vs canonical random uncorrectable HQC CT.
		zeroHQC := append([]byte(nil), validCT...)
		clear(zeroHQC[suite.HeaderSize+info.Leg1CTSize:])
		randHQC := append([]byte(nil), validCT...)
		rng := rand.New(rand.NewPCG(0xdeadbeef, 0xcafebabe))
		for i := suite.HeaderSize + info.Leg1CTSize; i < len(randHQC); i++ {
			randHQC[i] = byte(rng.Uint32())
		}
		// Clear HQC-192 u top padding bits (byte offset 4481 in HQC CT, LastByteMask=0x07).
		randHQC[suite.HeaderSize+info.Leg1CTSize+4481] &= 0x07

		maxT2 := runBalancedDudect(t, 200, 0x20202,
			func() {
				if _, err := kem.Decapsulate(dk, zeroHQC); err != nil {
					t.Fatal(err)
				}
			},
			func() {
				if _, err := kem.Decapsulate(dk, randHQC); err != nil {
					t.Fatal(err)
				}
			},
		)
		t.Logf("KEM-L3-FAST HQC (all-zero vs random-uncorrectable) Dudect max |t| = %.3f (n=200/class)", maxT2)
		if maxT2 >= timingtest.DefaultTThreshold {
			t.Fatalf("HQC all-zero vs random timing leak: max |t| = %.3f >= %.1f", maxT2, timingtest.DefaultTThreshold)
		}
	})

	// Envelope Open: valid vs bad CTX tag AND bad GCM tag vs bad CTX tag.
	t.Run("KMOS3-Envelope/Open", func(t *testing.T) {
		ek, dk, err := kem.GenerateKey(suite.KEM_L3_FAST)
		if err != nil {
			t.Fatal(err)
		}
		defer dk.Close()
		pt := bytes.Repeat([]byte{0x42}, 256)
		aad := []byte("dudect-envelope")
		validEnv, err := kem.Seal(ek, pt, aad)
		if err != nil {
			t.Fatal(err)
		}
		badCTX := append([]byte(nil), validEnv...)
		badCTX[len(badCTX)-1] ^= 0x01 // corrupt CTX tag only

		// For L3-FAST, CTX tag is 48 B at tail; GCM tag is the 16 B immediately before CTX tag.
		badGCM := append([]byte(nil), validEnv...)
		badGCM[len(badGCM)-48-1] ^= 0x01 // corrupt GCM tag only

		maxT1 := runBalancedDudect(t, 200, 0x30303,
			func() {
				got, err := kem.Open(dk, validEnv, aad)
				if err != nil || !bytes.Equal(got, pt) {
					t.Fatalf("valid Open failed: err=%v", err)
				}
			},
			func() {
				if _, err := kem.Open(dk, badCTX, aad); err == nil {
					t.Fatal("badCTX Open unexpectedly succeeded")
				}
			},
		)
		t.Logf("KMOS3-Envelope Open (valid vs badCTX) Dudect max |t| = %.3f (n=200/class)", maxT1)
		if maxT1 >= timingtest.DefaultTThreshold {
			t.Fatalf("Envelope valid vs badCTX timing leak: max |t| = %.3f >= %.1f", maxT1, timingtest.DefaultTThreshold)
		}

		maxT2 := runBalancedDudect(t, 200, 0x40404,
			func() {
				if _, err := kem.Open(dk, badGCM, aad); err == nil {
					t.Fatal("badGCM Open unexpectedly succeeded")
				}
			},
			func() {
				if _, err := kem.Open(dk, badCTX, aad); err == nil {
					t.Fatal("badCTX Open unexpectedly succeeded")
				}
			},
		)
		t.Logf("KMOS3-Envelope Open (badGCM vs badCTX) Dudect max |t| = %.3f (n=200/class)", maxT2)
		if maxT2 >= timingtest.DefaultTThreshold {
			t.Fatalf("Envelope badGCM vs badCTX timing leak: max |t| = %.3f >= %.1f", maxT2, timingtest.DefaultTThreshold)
		}
	})
}
