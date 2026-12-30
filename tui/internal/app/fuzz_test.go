package app

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/BackendStack21/k-mosaic-go/tui/v3/internal/fsutil"
	"github.com/BackendStack21/k-mosaic-go/v3/suite"
	"github.com/BackendStack21/k-mosaic-go/v3/wire"
	ktui "github.com/BackendStack21/kTerminalUI"
)

func assertCleanAppStrings(t *testing.T, a *App) {
	t.Helper()
	for _, s := range []string{a.statusBanner, a.curProbe.ErrMsg, a.curProbe.PolicyNote, a.modalProbe.ErrMsg} {
		if !utf8.ValidString(s) {
			t.Fatalf("app string contains invalid UTF-8: %x", s)
		}
		for _, r := range s {
			if isUnsafeDisplayRune(r) {
				t.Fatalf("app state string leaked unsafe rune U+%04X: %q", r, s)
			}
		}
	}
}

// FuzzTUISanitizeDisplay verifies SanitizeDisplay never panics, always outputs
// valid UTF-8 <= maxRunes, and strips every control, ESC, BiDi, and invisible rune.
func FuzzTUISanitizeDisplay(f *testing.F) {
	f.Add("normal-file.kmos", 64)
	f.Add("\x1b[31mred\x1b]52;c;AAAA\x07\u202eevil.pk\u200b\x00\xff\xfe", 128)
	f.Add(strings.Repeat("🚀漢字\u2066", 200), 32)
	f.Add("", 0)

	f.Fuzz(func(t *testing.T, raw string, maxRunes int) {
		if maxRunes < -5 {
			maxRunes = -5
		}
		if maxRunes > 512 {
			maxRunes = 512
		}
		out := SanitizeDisplay(raw, maxRunes)
		if !utf8.ValidString(out) {
			t.Fatalf("SanitizeDisplay produced invalid UTF-8: %x", out)
		}
		if maxRunes <= 0 {
			if out != "" {
				t.Fatalf("expected empty output for maxRunes=%d, got %q", maxRunes, out)
			}
			return
		}
		if utf8.RuneCountInString(out) > maxRunes {
			t.Fatalf("rune count %d > maxRunes %d", utf8.RuneCountInString(out), maxRunes)
		}
		for _, r := range out {
			if isUnsafeDisplayRune(r) {
				t.Fatalf("unsafe display rune U+%04X survived SanitizeDisplay", r)
			}
		}

		scr := ktui.NewScreen(60, 4)
		scr.View().PrintFit(0, 0, stText, out)
		_ = scr.Render(nil)
	})
}

// FuzzTUIFSInspector fuzzes ProbeFile and FindUniqueMatchingKey against
// arbitrary file bytes, symlinks, dangling symlinks, real POSIX FIFOs, and
// secret-key seed non-read invariants.
func FuzzTUIFSInspector(f *testing.F) {
	f.Add([]byte("kMOS\x05\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00"), uint8(0), uint8(3), false)
	f.Add([]byte("kMOS\x05\x02\x01\x02\x00\x00\x00\x00\x00\x00\x00\x00SECRETSEEDBYTES!"), uint8(0), uint8(5), false)
	f.Add([]byte("kMOS\x05\x04\x01\x02\x00\x00\x00\x00\x00\x00\x00\x00kMOS\x05\x03\x01\x02\x00\x00\x00\x00\x00\x00\x00\x00"), uint8(0), uint8(5), true)
	f.Add([]byte("plain text file"), uint8(1), uint8(3), false)
	f.Add([]byte{0xff, 0x00, 0x01}, uint8(4), uint8(3), false)

	dir := f.TempDir()
	fifoPath := filepath.Join(dir, "fuzz.fifo")
	hasFIFO := false
	if runtime.GOOS != "windows" {
		if err := syscall.Mkfifo(fifoPath, 0o600); err == nil {
			hasFIFO = true
		}
	}

	f.Fuzz(func(t *testing.T, payload []byte, modeSel uint8, minCat uint8, finalized bool) {
		pol := suite.Policy{MinCategory: 3, FinalizedOnly: finalized}
		if minCat%2 == 1 {
			pol.MinCategory = 5
		}
		if len(payload) > 65536 {
			payload = payload[:65536]
		}

		sub := t.TempDir()
		var target string
		switch modeSel % 5 {
		case 0:
			target = filepath.Join(sub, "obj.bin")
			if err := os.WriteFile(target, payload, 0o600); err != nil {
				t.Fatal(err)
			}
		case 1:
			realFile := filepath.Join(sub, "real.bin")
			_ = os.WriteFile(realFile, payload, 0o600)
			target = filepath.Join(sub, "sym.bin")
			_ = os.Symlink(realFile, target)
		case 2:
			if hasFIFO {
				target = fifoPath
			} else {
				target = sub
			}
		case 3:
			target = sub
		case 4:
			// Dangling symlink MUST be classified as ProbeSymlink without erroring.
			target = filepath.Join(sub, "dangling.bin")
			_ = os.Symlink(filepath.Join(sub, "does-not-exist"), target)
		}

		t0 := time.Now()
		p := ProbeFile(target, pol)
		if time.Since(t0) > 200*time.Millisecond {
			t.Fatalf("ProbeFile took too long (%v) on mode=%d", time.Since(t0), modeSel%5)
		}
		if (modeSel%5 == 1 || modeSel%5 == 4) && p.Kind != ProbeSymlink {
			t.Fatalf("symlink classified as %d, want ProbeSymlink", p.Kind)
		}
		if modeSel%5 == 2 && hasFIFO && p.Kind != ProbeSpecial {
			t.Fatalf("FIFO classified as %d, want ProbeSpecial", p.Kind)
		}
		// Secret keys must never have bytes past offset 16 read by ReadWireHeaderPrefix.
		if modeSel%5 == 0 && len(payload) >= wire.HeaderSize &&
			payload[0] == 'k' && payload[1] == 'M' && payload[2] == 'O' && payload[3] == 'S' &&
			(payload[5] == wire.TypeKEMSecretKey || payload[5] == wire.TypeSignSecretKey) {
			hdr, _, err := fsutil.ReadWireHeaderPrefix(target)
			if err == nil && len(hdr) > wire.HeaderSize {
				t.Fatalf("ReadWireHeaderPrefix read %d bytes on secret key (> %d)", len(hdr), wire.HeaderSize)
			}
		}
		for _, r := range p.ErrMsg + p.PolicyNote {
			if isUnsafeDisplayRune(r) {
				t.Fatalf("probe metadata leaked unsafe rune U+%04X", r)
			}
		}
		_ = FindUniqueMatchingKey(sub, wire.TypeKEMSecretKey, suite.KEM_L5_STD)
	})
}

// FuzzTUIInputValidation verifies rune-vs-byte FIPS context limits (<= 255 B),
// BiDi/control/invalid-UTF-8 rejection, and path collision detection across ops.
func FuzzTUIInputValidation(f *testing.F) {
	f.Add("release-v3", "aad", "/tmp/a.pk", "/tmp/a.sk")
	f.Add(strings.Repeat("é", 200), strings.Repeat("x", 5000), "/tmp/out\u200b.sk", "/tmp/\u202eevil.pk")
	f.Add(strings.Repeat("a", 255), "bad\x1b[31m", "/tmp/same", "/tmp/same")

	f.Fuzz(func(t *testing.T, ctxStr, aadStr, p1, p2 string) {
		var ctxIn ktui.Input
		ctxIn.Limit = suite.MaxContextLen
		ctxIn.Check = validateContextInput
		ctxIn.Set(ctxStr)
		if (len(ctxIn.Text) > suite.MaxContextLen || hasUnsafeUTF8OrRune(ctxIn.Text)) && ctxIn.Err == nil {
			t.Fatalf("ctxIn failed to reject invalid/oversize context (bytes=%d)", len(ctxIn.Text))
		}

		if err := ValidateOpRequest(OpRequest{
			Kind:    OpSign,
			KeyPath: "/tmp/sk",
			InPath:  "/tmp/in",
			OutPath: "/tmp/out",
			Context: ctxStr,
			Force:   true,
		}); (len(ctxStr) > suite.MaxContextLen || hasUnsafeUTF8OrRune(ctxStr)) && err == nil {
			t.Fatalf("ValidateOpRequest accepted invalid context (bytes=%d)", len(ctxStr))
		}

		var aadIn ktui.Input
		aadIn.Limit = MaxAADBytes
		aadIn.Check = validateAADInput
		aadIn.Set(aadStr)
		if (len(aadIn.Text) > MaxAADBytes || hasUnsafeUTF8OrRune(aadIn.Text)) && aadIn.Err == nil {
			t.Fatalf("aadIn accepted invalid/oversize AAD (%d bytes)", len(aadIn.Text))
		}

		if p1 != "" && hasUnsafeUTF8OrRune(p1) {
			if err := validatePathInput(p1); err == nil {
				t.Fatalf("validatePathInput accepted unsafe path %q", p1)
			}
		}

		// Colliding paths must always fail ValidateOpRequest across Seal, Open, Sign, Encaps, Decaps.
		if p1 != "" && !hasUnsafeUTF8OrRune(p1) && len(p1) <= MaxPathBytes {
			for _, req := range []OpRequest{
				{Kind: OpSeal, KeyPath: p1, InPath: "/tmp/other", OutPath: p1, Force: true},
				{Kind: OpSeal, KeyPath: "/tmp/pk", InPath: p1, OutPath: p1, Force: true},
				{Kind: OpOpen, KeyPath: "/tmp/sk", InPath: p1, OutPath: p1, Force: true},
				{Kind: OpSign, KeyPath: "/tmp/sk", InPath: p1, OutPath: p1, Force: true},
				{Kind: OpEncaps, KeyPath: p1, OutPath: "/tmp/ct", OutPath2: p1, Force: true},
				{Kind: OpDecaps, KeyPath: p1, InPath: "/tmp/ct", OutPath: p1, Force: true},
			} {
				if err := ValidateOpRequest(req); err == nil {
					t.Fatalf("ValidateOpRequest accepted colliding paths for kind=%v path=%q", req.Kind, p1)
				}
			}
		}
	})
}

// FuzzTUIStateMachine feeds arbitrary event sequences (keys, paste bombs,
// mouse clicks, resizes, Ctrl+O modal, Vault quick-actions, Suites toggles,
// and matching/stale EventUser messages) into App.Handle + App.Draw.
func FuzzTUIStateMachine(f *testing.F) {
	f.Add([]byte{1, 2, 3, 4, 5, 6, 7, 8, 16, 17, 18, 19}, "hello\x1b[31m\u202eworld", uint8(100), uint8(30))
	f.Add([]byte{0, 10, 11, 12, 13, 14, 15, 20, 21, 22}, strings.Repeat("Z", 5000), uint8(80), uint8(24))
	f.Add([]byte{20, 21, 22, 23, 8, 9, 6, 1}, "\x00\xff\n\r\t", uint8(20), uint8(10))

	dir := f.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "doc.txt"), []byte("hello"), 0o600)

	f.Fuzz(func(t *testing.T, ops []byte, paste string, wb, hb uint8) {
		a := New(Config{WorkDir: dir})
		defer a.Close()

		w := max(1, int(wb))
		h := max(1, int(hb))
		scr := ktui.NewScreen(w, h)
		if len(paste) > 8192 {
			paste = paste[:8192]
		}
		if len(ops) > 64 {
			ops = ops[:64]
		}

		for i, op := range ops {
			var ev ktui.Event
			switch op % 24 {
			case 0:
				ev = ktui.Event{Kind: ktui.EventKey, Key: ktui.Key('1' + (i % 5))}
			case 1:
				prevTab := a.tab
				ev = ktui.Event{Kind: ktui.EventKey, Key: ktui.Alt | ktui.Key('1'+((int(prevTab)+1)%5))}
			case 2:
				ev = ktui.Event{Kind: ktui.EventKey, Key: ktui.KeyTab}
			case 3:
				ev = ktui.Event{Kind: ktui.EventKey, Key: ktui.Shift | ktui.KeyTab}
			case 4:
				ev = ktui.Event{Kind: ktui.EventKey, Key: ktui.KeyDown}
			case 5:
				ev = ktui.Event{Kind: ktui.EventKey, Key: ktui.KeyUp}
			case 6:
				ev = ktui.Event{Kind: ktui.EventKey, Key: ktui.KeyF6}
			case 7:
				ev = ktui.Event{Kind: ktui.EventKey, Key: ktui.KeyF2}
			case 8:
				ev = ktui.Event{Kind: ktui.EventPaste, Text: paste}
			case 9:
				ev = ktui.Event{Kind: ktui.EventKey, Key: ktui.KeyEnter}
			case 10:
				ev = ktui.Event{Kind: ktui.EventKey, Key: ktui.KeyEsc}
			case 11:
				ev = ktui.Event{Kind: ktui.EventKey, Key: '?'}
			case 12:
				ev = ktui.Event{Kind: ktui.EventKey, Key: 'L'}
			case 13:
				ev = ktui.Event{Kind: ktui.EventTick}
			case 14:
				ev = ktui.Event{Kind: ktui.EventUser, Data: OpResult{ID: a.opSeq, Kind: OpSeal, Err: paste}}
			case 15:
				ev = ktui.Event{Kind: ktui.EventUser, Data: inspectResultMsg{Gen: a.inspectGen, Path: a.lastHover, Probe: FileProbe{Path: a.lastHover, Kind: ProbeError, ErrMsg: SanitizeDisplay(paste, 120)}}}
			case 16:
				ev = ktui.Event{Kind: ktui.EventKey, Key: ktui.Ctrl | 'o'}
			case 17:
				ev = ktui.Event{Kind: ktui.EventMouse, Key: ktui.MouseLeft, X: int(op) % max(1, w), Y: i % max(1, h)}
			case 18:
				nw := max(1, int(op)%160)
				nh := max(1, (int(op)*7)%50)
				scr.Resize(nw, nh)
				ev = ktui.Event{Kind: ktui.EventResize, X: nw, Y: nh}
			case 19:
				ev = ktui.Event{Kind: ktui.EventKey, Key: 's'}
			case 20:
				ev = ktui.Event{Kind: ktui.EventKey, Key: 'c'}
			case 21:
				ev = ktui.Event{Kind: ktui.EventKey, Key: 'f'}
			case 22:
				ev = ktui.Event{Kind: ktui.EventKey, Key: ' '}
			case 23:
				ev = ktui.Event{Kind: ktui.EventKey, Key: 'r'}
			}
			a.Handle(ev)
			scr.Clear()
			a.Draw(scr.View())
		}

		if utf8.RuneCountInString(a.sigCtx.Text) > suite.MaxContextLen {
			t.Fatalf("sigCtx exceeded rune limit: %d", utf8.RuneCountInString(a.sigCtx.Text))
		}
		if utf8.RuneCountInString(a.envAAD.Text) > MaxAADBytes {
			t.Fatalf("envAAD exceeded rune limit: %d", utf8.RuneCountInString(a.envAAD.Text))
		}
		assertCleanAppStrings(t, a)

		// Switching tabs must always reset Force.
		a.switchTab(Tab((int(a.tab) + 1) % 5))
		if a.ForceActive() {
			t.Fatal("Force remained active after tab switch")
		}
	})
}

// FuzzTUIHeadlessRender fuzzes terminal geometry (0..220 x 0..80), tabs, modals,
// and hostile status/error strings through App.Draw and Screen.Render.
func FuzzTUIHeadlessRender(f *testing.F) {
	f.Add(80, 24, uint8(0), uint8(0), "ok")
	f.Add(0, 0, uint8(2), uint8(1), "\x1b[2J\u202eboom")
	f.Add(1, 1, uint8(4), uint8(2), strings.Repeat("A", 500))
	f.Add(160, 48, uint8(3), uint8(3), "status")

	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, w, h int, tabIdx, modalIdx uint8, msg string) {
		if w < 0 {
			w = 0
		}
		if w > 220 {
			w = 220
		}
		if h < 0 {
			h = 0
		}
		if h > 80 {
			h = 80
		}

		a := New(Config{WorkDir: dir})
		defer a.Close()
		a.switchTab(Tab(tabIdx % 5))
		a.modal = modalKind(modalIdx % 4)
		a.addLog("ERR", msg)

		scr := ktui.NewScreen(w, h)
		a.Draw(scr.View())
		_ = scr.Render(nil)
		assertCleanAppStrings(t, a)
	})
}

func BenchmarkTUIDraw_80x24(b *testing.B) {
	benchmarkTUIDraw(b, 80, 24)
}

func BenchmarkTUIDraw_140x42(b *testing.B) {
	benchmarkTUIDraw(b, 140, 42)
}

func benchmarkTUIDraw(b *testing.B, w, h int) {
	dir := b.TempDir()
	// Populate realistic directory with 40 files + Wire v5 SK + 20 log lines.
	for i := 0; i < 40; i++ {
		_ = os.WriteFile(filepath.Join(dir, fmt.Sprintf("artifact-%02d.bin", i)), []byte("payload"), 0o600)
	}
	var sk [suite.SecretKeySize]byte
	hdr := wire.EncodeHeader(wire.TypeKEMSecretKey, suite.KEM_L5_STD)
	copy(sk[:wire.HeaderSize], hdr[:])
	skPath := filepath.Join(dir, "vault-l5.sk")
	_ = os.WriteFile(skPath, sk[:], 0o600)

	fixedNow := func() time.Time { return time.Date(2026, 12, 30, 14, 0, 0, 0, time.UTC) }
	a := New(Config{WorkDir: dir, Now: fixedNow})
	defer a.Close()
	a.requestHover(skPath)
	for i := 0; i < 20; i++ {
		a.addLog("OK", fmt.Sprintf("Completed post-quantum op #%d (KMOS3-KEM-L5-STD)", i))
	}

	scr := ktui.NewScreen(w, h)
	var buf []byte
	a.Draw(scr.View())
	buf = scr.Render(buf[:0])

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		a.tab = Tab(i % 5)
		scr.Clear()
		a.Draw(scr.View())
		buf = scr.Render(buf[:0])
	}
}

func BenchmarkTUIFilesHover_CacheHit(b *testing.B) {
	dir := b.TempDir()
	p1 := filepath.Join(dir, "a.sk")
	p2 := filepath.Join(dir, "b.txt")
	var sk [suite.SecretKeySize]byte
	hdr := wire.EncodeHeader(wire.TypeKEMSecretKey, suite.KEM_L5_STD)
	copy(sk[:wire.HeaderSize], hdr[:])
	_ = os.WriteFile(p1, sk[:], 0o600)
	_ = os.WriteFile(p2, []byte("beta"), 0o600)

	fixedNow := func() time.Time { return time.Date(2026, 12, 30, 14, 0, 0, 0, time.UTC) }
	a := New(Config{WorkDir: dir, Now: fixedNow})
	defer a.Close()

	a.requestHover(p1)
	a.requestHover(p2)

	scr := ktui.NewScreen(120, 36)
	a.Draw(scr.View())

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if i%2 == 0 {
			a.requestHover(p1)
		} else {
			a.requestHover(p2)
		}
		scr.Clear()
		a.Draw(scr.View())
	}
}
