package app

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/BackendStack21/k-mosaic-go/tui/v3/internal/fsutil"
	"github.com/BackendStack21/k-mosaic-go/v3/sign"
	"github.com/BackendStack21/k-mosaic-go/v3/suite"
	"github.com/BackendStack21/k-mosaic-go/v3/wire"
	ktui "github.com/BackendStack21/kTerminalUI"
)

func renderScreen(a *App, w, h int) string {
	scr := ktui.NewScreen(w, h)
	a.Draw(scr.View())
	return scr.String()
}

func TestTUIHeadlessSnapshots(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "sample.txt"), []byte("hello post-quantum world"), 0o600)

	fixedNow := func() time.Time { return time.Date(2026, 12, 30, 14, 0, 0, 0, time.UTC) }
	a := New(Config{WorkDir: dir, Now: fixedNow})
	defer a.Close()

	sizes := [][2]int{{80, 24}, {60, 16}, {80, 16}, {100, 30}, {140, 42}, {40, 10}, {1, 1}, {0, 0}}
	for _, sz := range sizes {
		for tab := TabVault; tab <= TabSuites; tab++ {
			a.switchTab(tab)
			out := renderScreen(a, sz[0], sz[1])
			if sz[0] >= 60 && sz[1] >= 16 {
				if !strings.Contains(out, "kMOSAIC") {
					t.Fatalf("tab=%d size=%dx%d missing brand header:\n%s", tab, sz[0], sz[1], out)
				}
				if tab == TabKeygen && !strings.Contains(out, "Generate Keypair") {
					t.Fatalf("Keygen clipped submit button at %dx%d:\n%s", sz[0], sz[1], out)
				}
				if tab == TabSuites && sz[0] >= 100 {
					if !strings.Contains(out, "finalized") || !strings.Contains(out, "pre-fips-pinned") {
						t.Fatalf("Suites table missing human-readable status strings at %dx%d:\n%s", sz[0], sz[1], out)
					}
				}
				if strings.ContainsRune(out, '\x1b') {
					t.Fatalf("tab=%d size=%dx%d leaked raw ESC byte into Screen.String()", tab, sz[0], sz[1])
				}
			}
		}
	}

	// Verify toggling FinalizedOnly on TabSuites refreshes Vault Inspector on return.
	var sk [suite.SecretKeySize]byte
	hdr := wire.EncodeHeader(wire.TypeKEMSecretKey, suite.KEM_L5_STD)
	copy(sk[:wire.HeaderSize], hdr[:])
	skPath := filepath.Join(dir, "00-kem.sk")
	_ = os.WriteFile(skPath, sk[:], 0o600)
	a.switchTab(TabVault)
	a.Handle(ktui.Event{Kind: ktui.EventKey, Key: 'r'})
	a.requestHover(skPath)
	if !a.curProbe.PolicyOK {
		t.Fatal("expected pre-fips KEM SK allowed under default L3 policy")
	}
	a.switchTab(TabSuites)
	a.Handle(ktui.Event{Kind: ktui.EventKey, Key: 'f'}) // FinalizedOnly = true
	a.switchTab(TabVault)
	a.requestHover(skPath)
	if a.curProbe.PolicyOK {
		t.Fatal("Vault Inspector kept stale PolicyOK=true after FinalizedOnly was enabled on TabSuites")
	}
	outVault := renderScreen(a, 120, 32)
	if !strings.Contains(outVault, "pre-fips-pinned") {
		t.Fatalf("Vault Inspector missing human-readable Status string:\n%s", outVault)
	}

	// Modals render cleanly without panics.
	a.switchTab(TabVault)
	for _, m := range []modalKind{modalHelp, modalLog, modalFilePicker} {
		a.modal = m
		out := renderScreen(a, 100, 30)
		if !strings.Contains(out, "Esc") {
			t.Fatalf("modal=%d missing Esc hint:\n%s", m, out)
		}
	}
	a.modal = modalNone
}

func TestReadWireHeaderPrefixNeverReadsSecretSeed(t *testing.T) {
	dir := t.TempDir()
	skPath := filepath.Join(dir, "secret.sk")
	// Construct a valid 208 B KEM secret key header followed by recognizable canary seed bytes at [16:80].
	var sk [suite.SecretKeySize]byte
	hdr := wire.EncodeHeader(wire.TypeKEMSecretKey, suite.KEM_L5_STD)
	copy(sk[:wire.HeaderSize], hdr[:])
	canary := []byte("TOP-SECRET-SEED!")
	copy(sk[wire.HeaderSize:wire.HeaderSize+len(canary)], canary)
	if err := os.WriteFile(skPath, sk[:], 0o600); err != nil {
		t.Fatal(err)
	}

	prefix, _, err := fsutil.ReadWireHeaderPrefix(skPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(prefix) != wire.HeaderSize {
		t.Fatalf("ReadWireHeaderPrefix on SK returned %d bytes, want strictly %d (must not read master seed)", len(prefix), wire.HeaderSize)
	}
	if bytes.Contains(prefix, canary) {
		t.Fatal("ReadWireHeaderPrefix leaked secret master seed bytes!")
	}
}

func TestTUIEndToEndCryptoFlows(t *testing.T) {
	dir := t.TempDir()
	a := New(Config{WorkDir: dir})
	defer a.Close()

	// 1. Keygen KEM-L3-FAST
	kemPK := filepath.Join(dir, "vault.pk")
	kemSK := filepath.Join(dir, "vault.sk")
	res := RunOp(t.Context(), OpRequest{
		ID:       1,
		Kind:     OpKeygen,
		IsKEM:    true,
		SuiteID:  suite.KEM_L3_FAST,
		OutPath:  kemPK,
		OutPath2: kemSK,
		Policy:   suite.Policy{MinCategory: 3},
	}, nil, nil)
	if res.Err != "" {
		t.Fatalf("KEM keygen failed: %s", res.Err)
	}
	st, err := os.Stat(kemSK)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("KEM SK mode = %04o, want 0600", st.Mode().Perm())
	}

	// 2. Broad-permission SK probe + [p] chmod 0600 + reject chmod on non-SK files
	plain := filepath.Join(dir, "secret.txt")
	orig := []byte("kMOSAIC v3 TUI post-quantum envelope test payload")
	if err := os.WriteFile(plain, orig, 0o644); err != nil {
		t.Fatal(err)
	}
	if badChmod := RunOp(t.Context(), OpRequest{ID: 20, Kind: OpChmodSK, KeyPath: plain}, nil, nil); badChmod.Err == "" {
		t.Fatal("OpChmodSK unexpectedly chmodded a non-Wire-v5 plain file")
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(kemSK, 0o644); err != nil {
			t.Fatal(err)
		}
		p := ProbeFile(kemSK, suite.Policy{MinCategory: 3})
		if p.Kind != ProbeWireV5 || !p.BroadPerm || p.WireObj.ObjType != wire.TypeKEMSecretKey {
			t.Fatalf("unexpected broad-perm SK probe: %+v", p)
		}
		ch := RunOp(t.Context(), OpRequest{ID: 2, Kind: OpChmodSK, KeyPath: kemSK}, nil, nil)
		if ch.Err != "" {
			t.Fatalf("OpChmodSK failed: %s", ch.Err)
		}
		p2 := ProbeFile(kemSK, suite.Policy{MinCategory: 3})
		if p2.BroadPerm || p2.Perm != 0o600 {
			t.Fatalf("chmod 0600 did not harden SK: perm=%04o broad=%v", p2.Perm, p2.BroadPerm)
		}
	}

	// 3. Seal & Open Envelope + unique SK auto-pairing
	envPath := plain + ".kmos"
	decPath := filepath.Join(dir, "secret.dec")
	if r := RunOp(t.Context(), OpRequest{
		ID: 3, Kind: OpSeal, KeyPath: kemPK, InPath: plain, OutPath: envPath, AAD: "tui-aad", Policy: suite.Policy{MinCategory: 3},
	}, nil, nil); r.Err != "" {
		t.Fatalf("OpSeal failed: %s", r.Err)
	}

	// Verify Vault probe on envelope detects exact payload size and auto-pairs unique KEM SK.
	ep := ProbeFile(envPath, suite.Policy{MinCategory: 3})
	if ep.Kind != ProbeWireV5 || ep.WireObj.ObjType != wire.TypeEnvelope || ep.WireObj.PayloadBytes != int64(len(orig)) {
		t.Fatalf("unexpected envelope probe: %+v", ep)
	}
	a.jumpVaultToOpen(ep)
	if a.ActiveTab() != TabEnvelope || a.envMode != EnvOpen || a.envKey.Text != kemSK {
		t.Fatalf("Vault jump to Open failed to auto-pair SK: tab=%d mode=%d sk=%q", a.ActiveTab(), a.envMode, a.envKey.Text)
	}

	// Verify AAD and SSOut do NOT cross-contaminate across mode switches, and F2 switches modes cleanly.
	a.envAAD.Set("confidential-aad")
	a.envSSOut.Set(filepath.Join(dir, "isolated.ss"))
	a.envFocus = 1
	a.Handle(ktui.Event{Kind: ktui.EventKey, Key: ktui.KeyF2}) // Open -> Encaps
	if a.envMode != EnvEncaps {
		t.Fatalf("F2 did not switch EnvOpen -> EnvEncaps, got %d", a.envMode)
	}
	if a.envFocus == 1 {
		t.Fatal("setEnvMode left phantom focus on hidden envIn field in EnvEncaps")
	}
	if a.envAAD.Text != "confidential-aad" || !strings.HasSuffix(a.envSSOut.Text, "isolated.ss") {
		t.Fatal("AAD and SSOut cross-contaminated on mode switch")
	}

	// Wrong AAD must fail Open and NOT create output file.
	if r := RunOp(t.Context(), OpRequest{
		ID: 4, Kind: OpOpen, KeyPath: kemSK, InPath: envPath, OutPath: decPath, AAD: "wrong-aad", Policy: suite.Policy{MinCategory: 3},
	}, nil, nil); r.Err == "" {
		t.Fatal("OpOpen succeeded with wrong AAD")
	}
	if _, err := os.Lstat(decPath); err == nil {
		t.Fatal("failed OpOpen left output file behind")
	}

	// Correct AAD succeeds and writes mode 0600 plaintext.
	if r := RunOp(t.Context(), OpRequest{
		ID: 5, Kind: OpOpen, KeyPath: kemSK, InPath: envPath, OutPath: decPath, AAD: "tui-aad", Policy: suite.Policy{MinCategory: 3},
	}, nil, nil); r.Err != "" {
		t.Fatalf("OpOpen failed: %s", r.Err)
	}
	got, err := os.ReadFile(decPath)
	if err != nil || !bytes.Equal(got, orig) {
		t.Fatalf("opened plaintext mismatch: err=%v", err)
	}

	// 4. Encaps & Decaps (32 B shared secrets written strictly to 0600 files)
	ctPath := filepath.Join(dir, "k.ct")
	ss1Path := filepath.Join(dir, "ss1.bin")
	ss2Path := filepath.Join(dir, "ss2.bin")
	rEnc := RunOp(t.Context(), OpRequest{
		ID: 6, Kind: OpEncaps, KeyPath: kemPK, OutPath: ctPath, OutPath2: ss1Path, Policy: suite.Policy{MinCategory: 3},
	}, nil, nil)
	if rEnc.Err != "" {
		t.Fatalf("OpEncaps failed: %s", rEnc.Err)
	}
	rDec := RunOp(t.Context(), OpRequest{
		ID: 7, Kind: OpDecaps, KeyPath: kemSK, InPath: ctPath, OutPath: ss2Path, Policy: suite.Policy{MinCategory: 3},
	}, nil, nil)
	if rDec.Err != "" {
		t.Fatalf("OpDecaps failed: %s", rDec.Err)
	}
	ss1, _ := os.ReadFile(ss1Path)
	ss2, _ := os.ReadFile(ss2Path)
	if len(ss1) != suite.SharedKeySize || !bytes.Equal(ss1, ss2) {
		t.Fatal("Encaps/Decaps shared secret mismatch")
	}

	// 5. Finalized FIPS Signature Keygen -> SignStream -> VerifyStreamErr
	sigPK := filepath.Join(dir, "sig.pk")
	sigSK := filepath.Join(dir, "sig.sk")
	sigFile := plain + ".sig"
	fipsPol := suite.Policy{MinCategory: 3, FinalizedOnly: true}
	if r := RunOp(t.Context(), OpRequest{
		ID: 8, Kind: OpKeygen, IsKEM: false, SuiteID: suite.SIG_L3_FIPS, OutPath: sigPK, OutPath2: sigSK, Policy: fipsPol,
	}, nil, nil); r.Err != "" {
		t.Fatalf("SIG keygen failed: %s", r.Err)
	}
	if r := RunOp(t.Context(), OpRequest{
		ID: 9, Kind: OpSign, KeyPath: sigSK, InPath: plain, OutPath: sigFile, Context: "tui-release-v3", Policy: fipsPol,
	}, nil, nil); r.Err != "" {
		t.Fatalf("OpSign failed: %s", r.Err)
	}
	rVer := RunOp(t.Context(), OpRequest{
		ID: 10, Kind: OpVerify, KeyPath: sigPK, InPath: plain, OutPath: sigFile, Context: "tui-release-v3", Policy: fipsPol,
	}, nil, nil)
	if rVer.Err != "" || !rVer.Verified {
		t.Fatalf("OpVerify failed: %+v", rVer)
	}
	// Wrong context fails verification.
	if rBad := RunOp(t.Context(), OpRequest{
		ID: 11, Kind: OpVerify, KeyPath: sigPK, InPath: plain, OutPath: sigFile, Context: "wrong", Policy: fipsPol,
	}, nil, nil); rBad.Err == "" || rBad.Verified {
		t.Fatalf("OpVerify succeeded with wrong context: %+v", rBad)
	}

	// 6. Force uses F6/Alt+F (never Emacs Ctrl+F) and auto-resets on tab switch.
	a.switchTab(TabEnvelope)
	a.Handle(ktui.Event{Kind: ktui.EventKey, Key: ktui.Ctrl | 'f'})
	if a.ForceActive() {
		t.Fatal("Emacs Ctrl+F unexpectedly armed Force overwrite")
	}
	a.Handle(ktui.Event{Kind: ktui.EventKey, Key: ktui.KeyF6})
	if !a.ForceActive() {
		t.Fatal("F6 did not enable Force")
	}
	a.switchTab(TabVault)
	if a.ForceActive() {
		t.Fatal("Force did not auto-reset on tab switch")
	}
}

func TestTUIFSNonBlockingFIFOAndSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX FIFO test skipped on Windows")
	}
	dir := t.TempDir()
	fifoPath := filepath.Join(dir, "trap.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}

	done := make(chan FileProbe, 1)
	go func() {
		done <- ProbeFile(fifoPath, suite.Policy{MinCategory: 3})
	}()
	select {
	case p := <-done:
		if p.Kind != ProbeSpecial {
			t.Fatalf("FIFO probe kind = %d, want ProbeSpecial", p.Kind)
		}
	case <-time.After(250 * time.Millisecond):
		t.Fatal("ProbeFile blocked on named pipe (FIFO)!")
	}

	// Symlink and dangling symlink MUST NOT be followed by ProbeFile or overwritten by WriteFileAtomic even with force=true.
	target := filepath.Join(dir, "real.bin")
	_ = os.WriteFile(target, []byte("original"), 0o600)
	link := filepath.Join(dir, "link.bin")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if p := ProbeFile(link, suite.Policy{MinCategory: 3}); p.Kind != ProbeSymlink {
		t.Fatalf("symlink probe kind = %d, want ProbeSymlink", p.Kind)
	}
	if err := fsutil.WriteFileAtomic(link, []byte("evil"), false, true); err == nil {
		t.Fatal("WriteFileAtomic overwrote symlink with force=true")
	}
	if err := fsutil.WriteFileAtomic(fifoPath, []byte("evil"), false, true); err == nil {
		t.Fatal("WriteFileAtomic overwrote FIFO with force=true")
	}
	after, _ := os.ReadFile(target)
	if string(after) != "original" {
		t.Fatal("symlink target was clobbered!")
	}
}

func TestTUIEventLoopLatencyDuringSLHDSA(t *testing.T) {
	dir := t.TempDir()
	sigPK := filepath.Join(dir, "small.pk")
	sigSK := filepath.Join(dir, "small.sk")
	inFile := filepath.Join(dir, "payload.bin")
	sigOut := filepath.Join(dir, "payload.sig")
	// 4 MiB stream exercises mid-stream ctxReader progress and cancellation.
	_ = os.WriteFile(inFile, bytes.Repeat([]byte("A"), 4<<20), 0o600)

	// Generate KMOS3-SIG-L3-SMALL (heavy SLH-DSA-SHA2-192s) keypair first.
	if r := RunOp(t.Context(), OpRequest{
		ID: 1, Kind: OpKeygen, IsKEM: false, SuiteID: suite.SIG_L3_SMALL,
		OutPath: sigPK, OutPath2: sigSK, Policy: suite.Policy{MinCategory: 3, FinalizedOnly: true},
	}, nil, nil); r.Err != "" {
		t.Fatalf("keygen failed: %s", r.Err)
	}

	posts := make(chan any, 32)
	a := New(Config{
		WorkDir: dir,
		Post:    func(data any) { posts <- data },
	})
	defer a.Close()

	baseGoroutines := runtime.NumGoroutine()

	// Start heavy SLH-DSA-SHA2-192s Sign asynchronously via App.submitSign.
	a.switchTab(TabSign)
	a.sigKey.Set(sigSK)
	a.sigIn.Set(inFile)
	a.sigFile.Set(sigOut)
	a.submitSign()
	if !a.Busy() {
		t.Fatal("expected Busy() == true during async SLH-DSA Sign")
	}

	// Duplicate submit MUST be rejected while busy.
	prevOpID := a.activeOp.ID
	a.submitSign()
	if a.activeOp.ID != prevOpID {
		t.Fatal("duplicate submit replaced activeOp")
	}

	// Pump 40 synthetic UI ticks + Draw + Render cycles on 120x36 screen while SLH-DSA runs.
	scr := ktui.NewScreen(120, 36)
	var outBuf []byte
	latencies := make([]time.Duration, 0, 40)
	for i := 0; i < 40; i++ {
		t0 := time.Now()
		a.Handle(ktui.Event{Kind: ktui.EventTick})
		scr.Clear()
		a.Draw(scr.View())
		outBuf = scr.Render(outBuf[:0])
		latencies = append(latencies, time.Since(t0))
	}
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	p95 := latencies[(len(latencies)*95)/100]
	if p95 > 25*time.Millisecond {
		t.Fatalf("UI frame+render latency p95 = %v (too slow under SLH-DSA load)", p95)
	}

	// Press Esc to cancel; verify status switches to Cancelling... and wait for OpResult.
	a.Handle(ktui.Event{Kind: ktui.EventKey, Key: ktui.KeyEsc})
	if a.activeOp != nil && !a.activeOp.Cancelling {
		t.Fatal("Esc did not mark activeOp.Cancelling")
	}
	deadline := time.After(15 * time.Second)
	for a.Busy() {
		select {
		case msg := <-posts:
			a.Handle(ktui.Event{Kind: ktui.EventUser, Data: msg})
		case <-deadline:
			t.Fatal("timed out waiting for cancelled SLH-DSA worker")
		}
	}
	if _, err := os.Lstat(sigOut); err == nil {
		t.Fatal("cancelled SLH-DSA Sign still wrote output signature file")
	}

	// Verify goroutines settle back near baseline.
	time.Sleep(30 * time.Millisecond)
	if got := runtime.NumGoroutine(); got > baseGoroutines+4 {
		t.Fatalf("goroutine leak: got %d, baseline %d", got, baseGoroutines)
	}
}

func TestTUISecurityRegressions_NoAutoVerifyKeyAndFingerprint(t *testing.T) {
	dir := t.TempDir()
	// Attacker drops a signed release + attacker's own .pk into the same folder.
	vk, sk, err := sign.GenerateKey(suite.SIG_L3_FIPS)
	if err != nil {
		t.Fatal(err)
	}
	defer sk.Close()
	msgPath := filepath.Join(dir, "release.bin")
	if err := os.WriteFile(msgPath, []byte("malicious payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	sigBytes, err := sign.Sign(sk, []byte("malicious payload"), nil)
	if err != nil {
		t.Fatal(err)
	}
	sigPath := msgPath + ".sig"
	if err := os.WriteFile(sigPath, sigBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	pkPath := filepath.Join(dir, "attacker.pk")
	if err := os.WriteFile(pkPath, vk.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	// A-1 defense 1: FindUniqueMatchingKey MUST NEVER auto-return public keys.
	if got := FindUniqueMatchingKey(dir, wire.TypeSignPublicKey, suite.SIG_L3_FIPS); got != "" {
		t.Fatalf("A-1 regression: FindUniqueMatchingKey returned untrusted verify PK %q", got)
	}
	if got := FindUniqueMatchingKey(dir, wire.TypeKEMPublicKey, suite.KEM_L5_STD); got != "" {
		t.Fatalf("A-1 regression: FindUniqueMatchingKey returned untrusted KEM PK %q", got)
	}

	// A-1 defense 2: jumpVaultToVerify on release.bin.sig MUST leave sigKey empty.
	a := New(Config{WorkDir: dir, TuiVersion: "3.0.0-test"})
	defer a.Close()
	p := ProbeFile(sigPath, a.policy)
	a.jumpVaultToVerify(p)
	if a.sigKey.Text != "" {
		t.Fatalf("A-1 regression: jumpVaultToVerify auto-populated sigKey=%q", a.sigKey.Text)
	}

	// A-1 defense 3: explicit RunOp(OpVerify) MUST display key basename + sha256 fingerprint.
	res := RunOp(context.Background(), OpRequest{
		Kind:    OpVerify,
		KeyPath: pkPath,
		InPath:  msgPath,
		OutPath: sigPath,
		Policy:  suite.Policy{},
	}, nil, nil)
	if res.Err != "" || !res.Verified {
		t.Fatalf("explicit verify failed: err=%q verified=%v", res.Err, res.Verified)
	}
	if !strings.Contains(res.Summary, "key=attacker.pk") || !strings.Contains(res.Summary, "[sha256:") {
		t.Fatalf("A-1 regression: Verify banner missing key identity/fingerprint: %q", res.Summary)
	}
}
