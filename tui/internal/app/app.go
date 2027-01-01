package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BackendStack21/k-mosaic-go/tui/v3/internal/fsutil"
	"github.com/BackendStack21/k-mosaic-go/v3/suite"
	"github.com/BackendStack21/k-mosaic-go/v3/wire"
	ktui "github.com/BackendStack21/kTerminalUI"
)

// Tab identifies one of the 5 top-level workspaces.
type Tab uint8

const (
	TabVault Tab = iota
	TabKeygen
	TabEnvelope
	TabSign
	TabSuites
)

var (
	tabLabels    = [5]string{" 1:Vault ", " 2:Keygen ", " 3:Envelope ", " 4:Sign ", " 5:Suites "}
	filterLabels = [3]string{"All", "Crypto", "Keys"}
)

// EnvMode selects the active sub-operation in TabEnvelope.
type EnvMode uint8

const (
	EnvSeal EnvMode = iota
	EnvOpen
	EnvEncaps
	EnvDecaps
)

var (
	envModeNames = [4]string{"Seal", "Open", "Encaps", "Decaps"}
	envModePills = [4]string{" Seal ", " Open ", " Encaps ", " Decaps "}
)

// SigMode selects the active sub-operation in TabSign.
type SigMode uint8

const (
	SigSign SigMode = iota
	SigVerify
)

var (
	sigModeNames = [2]string{"Sign", "Verify"}
	sigModePills = [2]string{" Sign ", " Verify "}
)

type modalKind uint8

const (
	modalNone modalKind = iota
	modalFilePicker
	modalHelp
	modalLog
	modalSafeDelete
)

type suiteRow struct {
	IsKEM     bool
	ID        suite.SuiteID
	IDHex     string
	Name      string
	Cat       int
	CatStr    string
	Status    suite.Status
	StatusStr string
	Legs      string
	PK        string
	CTSig     string
	SK        string
	Slug      string
}

type activeOpState struct {
	ID         uint64
	Kind       OpKind
	Label      string
	Started    time.Time
	Cancel     context.CancelFunc
	Cancelling bool
	BytesDone  atomic.Int64
	BytesTotal atomic.Int64
}

type logEntry struct {
	Stamp string
	Level string // "OK", "WARN", "ERR", "INFO"
	Text  string
}

// Config configures a new headless or interactive App instance.
type Config struct {
	WorkDir    string
	Policy     suite.Policy
	Post       func(any)    // Term.Post in live mode; optional in headless tests
	Suspend    func() error // Term.Suspend in live mode; optional in headless tests
	Debounce   time.Duration
	Now        func() time.Time
	TuiVersion string
}

// App owns all immediate-mode UI state for k-mosaic-tui. It never holds secret
// key material, shared secrets, or decrypted plaintexts across frames.
type App struct {
	cfg     Config
	workDir string
	policy  suite.Policy
	tab     Tab
	modal   modalKind

	// Static pre-formatted suite metadata (built once at init; zero Draw allocs).
	suites []suiteRow

	// Tab 1: Vault
	fp           ktui.FilePicker
	lastFPDir    string
	extFilter    int // 0=All, 1=Crypto, 2=Keys
	lastHover    string
	inspectGen   uint64
	pairGen      uint64
	curProbe     FileProbe
	cache        *probeCache
	inspector    *hoverInspector
	logView      ktui.Viewport
	modalLogView ktui.Viewport
	logs         []logEntry
	logText      string
	logLines     []string
	statusBanner string
	statusStyle  ktui.Style

	// Tab 2: Keygen
	kgTable     ktui.Table
	kgDir       ktui.Input
	kgName      ktui.Input
	kgNameDirty bool
	kgForce     bool
	kgFocus     int // 0=table, 1=dir, 2=name, 3=force, 4=run

	// Tab 3: Envelope (Seal / Open / Encaps / Decaps)
	// Distinct envAAD and envSSOut prevent AAD <-> secret-path cross-contamination.
	envMode       EnvMode
	envKey        ktui.Input
	envIn         ktui.Input
	envOut        ktui.Input
	envOutDirty   bool
	envAAD        ktui.Input // AAD for Seal/Open
	envSSOut      ktui.Input // Shared secret output path for Encaps (mode 0600)
	envForce      bool
	envSafeDelete bool // Seal mode only: safe-delete plaintext after durable verification
	envFocus      int  // 0=key, 1=in, 2=out, 3=aad|ssout, 4=force, 5=safe-delete(seal), 6=run

	// Tab 4: Sign (Sign / Verify)
	sigMode     SigMode
	sigKey      ktui.Input
	sigIn       ktui.Input
	sigFile     ktui.Input // output sig (Sign) or input sig (Verify)
	sigOutDirty bool
	sigCtx      ktui.Input
	sigForce    bool
	sigFocus    int // 0=key, 1=in, 2=sig, 3=ctx, 4=force, 5=run

	// Tab 5: Suites & Policy
	suiteTable ktui.Table

	// Reusable FilePicker modal (Ctrl+O)
	modalFP       ktui.FilePicker
	modalTarget   *ktui.Input
	modalOnPick   func(string)
	modalTitle    string
	modalLastPath string
	modalGen      uint64
	modalProbe    FileProbe

	// High-friction Safe Delete confirmation modal (Tab 1: Vault)
	safeDelProbe    FileProbe
	safeDelConfirm  ktui.Input
	safeDelExpected string

	// Async single-flight crypto operation state
	opSeq    uint64
	activeOp *activeOpState
	workerWG sync.WaitGroup
	progress ktui.Progress
	watch    ktui.Stopwatch

	// Paste-spoof guard: suppresses Enter execution immediately after EventPaste.
	pasteGuard bool

	// Last rendered hit-test geometry (kept strictly separate per workspace).
	tabViews     [5]ktui.View
	envModeViews [4]ktui.View
	sigModeViews [2]ktui.View

	// Key bindings (single source of truth for Handle and Help).
	help       ktui.Help
	bQuit      ktui.Binding
	bHelp      ktui.Binding
	bLog       ktui.Binding
	bBrowse    ktui.Binding
	bForce     ktui.Binding
	bSealDel   ktui.Binding
	bRun       ktui.Binding
	bMode      ktui.Binding
	bReload    ktui.Binding
	bHidden    ktui.Binding
	bFilter    ktui.Binding
	bSeal      ktui.Binding
	bOpen      ktui.Binding
	bEncaps    ktui.Binding
	bDecaps    ktui.Binding
	bSign      ktui.Binding
	bVerify    ktui.Binding
	bChmod     ktui.Binding
	bSafeDel   ktui.Binding
	bCancel    ktui.Binding
	bPolicyCat ktui.Binding
	bPolicyFin ktui.Binding
	bPolicyDen ktui.Binding

	// Precomputed static help groups (zero per-frame slice allocs).
	helpVaultLeft  []ktui.Binding
	helpVaultRight []ktui.Binding
	helpSuiteLeft  []ktui.Binding
	helpSuiteRight []ktui.Binding
	helpFormLeft   []ktui.Binding
	helpFormRight  []ktui.Binding
}

// New creates a ready-to-draw kMOSAIC v3 TUI App. Call Close() on exit to stop
// the background hover inspector and cancel any in-flight operation cleanly.
func New(cfg Config) *App {
	if cfg.WorkDir == "" {
		if wd, err := os.Getwd(); err == nil {
			cfg.WorkDir = wd
		} else {
			cfg.WorkDir = "."
		}
	}
	if cfg.Policy.MinCategory != 3 && cfg.Policy.MinCategory != 5 {
		cfg.Policy.MinCategory = 3
	}
	if cfg.Policy.Deny == nil {
		cfg.Policy.Deny = make(map[suite.SuiteID]bool)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.TuiVersion == "" {
		cfg.TuiVersion = "3.1.0"
	}
	if cfg.Debounce == 0 {
		cfg.Debounce = 25 * time.Millisecond
	}

	a := &App{
		cfg:       cfg,
		workDir:   cfg.WorkDir,
		lastFPDir: cfg.WorkDir,
		policy:    clonePolicy(cfg.Policy),
		tab:       TabVault,
		cache:     newProbeCache(128),
		fp: ktui.FilePicker{
			Dir:  cfg.WorkDir,
			List: ktui.List{Sel: stSel},
		},
		modalFP: ktui.FilePicker{
			Dir:  cfg.WorkDir,
			List: ktui.List{Sel: stSel},
		},
		progress: ktui.Progress{
			From:   colCyan,
			To:     colGreen,
			Track:  ktui.Style{Bg: colSurface},
			Smooth: true,
		},
		help: ktui.Help{
			Key:  stCyanBold,
			Text: stMuted,
		},
		bQuit:      ktui.Bind("quit", 'q', ktui.Ctrl|'c'),
		bHelp:      ktui.Bind("help", '?', ktui.KeyF1),
		bLog:       ktui.Bind("log", 'L'),
		bBrowse:    ktui.Bind("browse", ktui.Ctrl|'o'),
		bForce:     ktui.Bind("force", ktui.KeyF6, ktui.Alt|'f'),
		bSealDel:   ktui.Bind("seal-del", ktui.Alt|'d'),
		bRun:       ktui.Bind("run", ktui.KeyF5, ktui.Ctrl|ktui.KeyEnter),
		bMode:      ktui.Bind("mode", ktui.KeyF2, ktui.Alt|'m'),
		bReload:    ktui.Bind("reload", 'r'),
		bHidden:    ktui.Bind("hidden", '.'),
		bFilter:    ktui.Bind("filter", 'f'),
		bSeal:      ktui.Bind("seal", 's'),
		bOpen:      ktui.Bind("open", 'o'),
		bEncaps:    ktui.Bind("encaps", 'e'),
		bDecaps:    ktui.Bind("decaps", 'd'),
		bSign:      ktui.Bind("sign", 'g'),
		bVerify:    ktui.Bind("verify", 'v'),
		bChmod:     ktui.Bind("chmod 0600", 'p'),
		bSafeDel:   ktui.Bind("safe-del", 'x', ktui.KeyDelete),
		bCancel:    ktui.Bind("cancel", ktui.KeyEsc),
		bPolicyCat: ktui.Bind("L3/L5", 'c'),
		bPolicyFin: ktui.Bind("finalized", 'f'),
		bPolicyDen: ktui.Bind("deny", ' '),
	}

	a.helpVaultLeft = []ktui.Binding{a.bSeal, a.bOpen, a.bSign, a.bVerify, a.bSafeDel, a.bReload, a.bFilter}
	a.helpVaultRight = []ktui.Binding{a.bLog, a.bHelp, a.bQuit}
	a.helpSuiteLeft = []ktui.Binding{a.bPolicyCat, a.bPolicyFin, a.bPolicyDen}
	a.helpSuiteRight = []ktui.Binding{a.bHelp, a.bQuit}
	a.helpFormLeft = []ktui.Binding{a.bBrowse, a.bForce, a.bMode, a.bRun}
	a.helpFormRight = []ktui.Binding{a.bLog, a.bHelp, a.bQuit}

	a.initSuites()
	a.initInputs()
	a.initLogViewports()

	if cfg.Post != nil {
		a.inspector = newHoverInspector(cfg.Post, cfg.Debounce)
	}

	// Preload initial directory listing & schedule initial hover probe outside Draw().
	a.fp.Reload()
	if p := a.fp.Path(); p != "" {
		a.requestHover(p)
	}

	a.addLog("INFO", fmt.Sprintf("kMOSAIC v%s TUI ready (Wire Format v5 · %s)", cfg.TuiVersion, SanitizeDisplay(cfg.WorkDir, 80)))
	return a
}

// Close cancels any in-flight crypto worker, waits for it to finish wiping
// secrets and removing any temporary files, and shuts down the background
// hover inspector cleanly.
func (a *App) Close() {
	if a.activeOp != nil && a.activeOp.Cancel != nil {
		a.activeOp.Cancel()
	}
	a.workerWG.Wait()
	fsutil.CleanupPendingTempFiles()
	if a.inspector != nil {
		a.inspector.Close()
		a.inspector = nil
	}
}

func (a *App) initSuites() {
	kems := suite.AllKEMSuites()
	sigs := suite.AllSIGSuites()
	a.suites = make([]suiteRow, 0, len(kems)+len(sigs))
	for _, k := range kems {
		a.suites = append(a.suites, suiteRow{
			IsKEM:     true,
			ID:        k.ID,
			IDHex:     fmt.Sprintf("0x%04x", uint16(k.ID)),
			Name:      k.Name,
			Cat:       k.Category,
			CatStr:    fmt.Sprintf("L%d", k.Category),
			Status:    k.Status,
			StatusStr: k.Status.String(),
			Legs:      k.Leg1Name + " + " + k.Leg2Name,
			PK:        FormatBytes(int64(k.PKSize())),
			CTSig:     FormatBytes(int64(k.CTSize())),
			SK:        fmt.Sprintf("%d B", k.SKSize()),
			Slug:      strings.ToLower(k.Name),
		})
	}
	for _, s := range sigs {
		a.suites = append(a.suites, suiteRow{
			IsKEM:     false,
			ID:        s.ID,
			IDHex:     fmt.Sprintf("0x%04x", uint16(s.ID)),
			Name:      s.Name,
			Cat:       s.Category,
			CatStr:    fmt.Sprintf("L%d", s.Category),
			Status:    s.Status,
			StatusStr: s.Status.String(),
			Legs:      s.Leg1Name + " -> " + s.Leg2Name,
			PK:        FormatBytes(int64(s.PKSize())),
			CTSig:     FormatBytes(int64(s.SigSize())),
			SK:        fmt.Sprintf("%d B", s.SKSize()),
			Slug:      strings.ToLower(s.Name),
		})
	}

	cols := []ktui.Column{
		{Title: "Suite", Width: 23},
		{Title: "ID", Width: 7},
		{Title: "Cat", Width: 4},
		{Title: "PK", Width: 9, Right: true},
		{Title: "CT/Sig", Width: 9, Right: true},
		{Title: "Status", Width: 15},
		{Title: "Policy"},
	}
	a.kgTable = ktui.Table{
		Cols: cols,
		Head: stIndigoBold,
		List: ktui.List{Cursor: 1, Sel: stSel}, // Default to KMOS3-KEM-L5-STD
	}
	a.suiteTable = ktui.Table{
		Cols: []ktui.Column{
			{Title: "Suite", Width: 23},
			{Title: "ID", Width: 7},
			{Title: "Cat", Width: 4},
			{Title: "PK", Width: 9, Right: true},
			{Title: "CT/Sig", Width: 9, Right: true},
			{Title: "Status", Width: 15},
			{Title: "Policy", Width: 10},
			{Title: "Orthogonal Legs"},
		},
		Head: stIndigoBold,
		List: ktui.List{Cursor: 1, Sel: stSel},
	}
}

func validatePathInput(s string) error {
	if s == "" {
		return nil
	}
	if len(s) > MaxPathBytes {
		return fmt.Errorf("path > %d B", MaxPathBytes)
	}
	if hasUnsafeUTF8OrRune(s) {
		return errors.New("invalid UTF-8, control, or invisible Unicode in path")
	}
	return nil
}

func validateAADInput(s string) error {
	if len(s) > MaxAADBytes {
		return fmt.Errorf("AAD %d > %d B", len(s), MaxAADBytes)
	}
	if hasUnsafeUTF8OrRune(s) {
		return errors.New("invalid UTF-8, control, or invisible Unicode in AAD")
	}
	return nil
}

func validateContextInput(s string) error {
	if len(s) > suite.MaxContextLen {
		return fmt.Errorf("ctx %d > %d B FIPS limit", len(s), suite.MaxContextLen)
	}
	if hasUnsafeUTF8OrRune(s) {
		return errors.New("invalid UTF-8, control, or invisible Unicode in context")
	}
	return nil
}

func (a *App) initInputs() {
	a.kgDir = ktui.Input{Hint: "output directory", Limit: MaxPathBytes, Check: validatePathInput, Style: stField}
	a.kgDir.Set(a.workDir)
	a.kgName = ktui.Input{Hint: "key basename (e.g. vault-l5)", Limit: 128, Check: func(s string) error {
		if err := validatePathInput(s); err != nil {
			return err
		}
		if strings.ContainsAny(s, "/\\") || s == "." || s == ".." {
			return errors.New("basename must not contain path separators")
		}
		return nil
	}, Style: stField}
	a.kgName.Set(a.suites[a.kgTable.Cursor].Slug)

	a.envKey = ktui.Input{Hint: "KEM public or secret key (.pk/.sk) — Ctrl+O to browse", Limit: MaxPathBytes, Check: validatePathInput, Style: stField}
	a.envIn = ktui.Input{Hint: "input file or ciphertext — Ctrl+O to browse", Limit: MaxPathBytes, Check: validatePathInput, Style: stField}
	a.envOut = ktui.Input{Hint: "output file path", Limit: MaxPathBytes, Check: validatePathInput, Style: stField}
	a.envAAD = ktui.Input{Hint: "optional AAD string (authenticated, <= 4096 B)", Limit: MaxAADBytes, Check: validateAADInput, Style: stField}
	a.envSSOut = ktui.Input{Hint: "output shared secret path (.ss, mode 0600)", Limit: MaxPathBytes, Check: validatePathInput, Style: stField}

	a.sigKey = ktui.Input{Hint: "signature key (.sk for Sign, .pk for Verify) — Ctrl+O", Limit: MaxPathBytes, Check: validatePathInput, Style: stField}
	a.sigIn = ktui.Input{Hint: "input file to stream-hash — Ctrl+O to browse", Limit: MaxPathBytes, Check: validatePathInput, Style: stField}
	a.sigFile = ktui.Input{Hint: "signature file (.sig)", Limit: MaxPathBytes, Check: validatePathInput, Style: stField}
	a.sigCtx = ktui.Input{Hint: "optional FIPS context (<= 255 bytes)", Limit: suite.MaxContextLen, Check: validateContextInput, Style: stField}
}

func (a *App) initLogViewports() {
	lineStyle := func(line int) ktui.Style {
		if line < 0 || line >= len(a.logs) {
			return stMuted
		}
		switch a.logs[line].Level {
		case "OK":
			return stGreen
		case "WARN":
			return stAmber
		case "ERR":
			return stRed
		default:
			return stMuted
		}
	}
	a.logView = ktui.Viewport{Follow: true, Wrap: true, Style: lineStyle}
	a.modalLogView = ktui.Viewport{Follow: true, Wrap: true, Style: lineStyle}
}

func (a *App) addLog(level, msg string) {
	stamp := a.cfg.Now().Format("15:04:05")
	clean := SanitizeDisplay(msg, 240)
	if len(a.logs) >= 200 {
		a.logs = a.logs[1:]
		a.logLines = a.logLines[1:]
	}
	a.logs = append(a.logs, logEntry{Stamp: stamp, Level: level, Text: clean})
	a.logLines = append(a.logLines, fmt.Sprintf("%s [%s] %s", stamp, level, clean))
	a.logText = strings.Join(a.logLines, "\n")
	a.statusBanner = clean
	switch level {
	case "OK":
		a.statusStyle = stGreenBold
	case "WARN":
		a.statusStyle = stAmberBold
	case "ERR":
		a.statusStyle = stRedBold
	default:
		a.statusStyle = stCyan
	}
}

func (a *App) resetForceFlags() {
	a.kgForce = false
	a.envForce = false
	a.envSafeDelete = false
	a.sigForce = false
}

func (a *App) clearHitViews() {
	a.tabViews = [5]ktui.View{}
	a.envModeViews = [4]ktui.View{}
	a.sigModeViews = [2]ktui.View{}
}

func (a *App) switchTab(t Tab) {
	if t > TabSuites {
		return
	}
	if a.tab != t {
		a.resetForceFlags()
		a.envModeViews = [4]ktui.View{}
		a.sigModeViews = [2]ktui.View{}
		a.tab = t
		if t == TabVault && a.lastHover == "" {
			if p := a.fp.Path(); p != "" {
				a.requestHover(p)
			}
		}
	}
}

func (a *App) isTypingInput() bool {
	if a.modal != modalNone {
		return false
	}
	switch a.tab {
	case TabKeygen:
		return a.kgFocus == 1 || a.kgFocus == 2
	case TabEnvelope:
		switch a.envFocus {
		case 0, 2:
			return true
		case 1:
			return a.envMode != EnvEncaps
		case 3:
			return a.envMode != EnvDecaps
		}
	case TabSign:
		return a.sigFocus >= 0 && a.sigFocus <= 3
	}
	return false
}

// requestHover schedules an asynchronous debounced probe (or serves a fresh
// cached result immediately) without blocking Handle or Draw.
func (a *App) requestHover(path string) {
	if path == a.lastHover {
		return
	}
	a.lastHover = path
	a.inspectGen++
	if path == "" {
		a.curProbe = FileProbe{Kind: ProbeNone}
		return
	}
	now := a.cfg.Now()
	if cached, ok := a.cache.Get(path, now); ok {
		a.curProbe = cached
		return
	}
	if a.inspector != nil {
		a.curProbe = FileProbe{Path: path, Kind: ProbeNone}
		a.inspector.Request(a.inspectGen, path, false, a.policy)
	} else {
		p := ProbeFile(path, a.policy)
		a.cache.Put(p, now)
		a.curProbe = p
	}
}

func (a *App) requestModalHover(path string) {
	if path == a.modalLastPath {
		return
	}
	a.modalLastPath = path
	a.modalGen++
	if path == "" {
		a.modalProbe = FileProbe{Kind: ProbeNone}
		return
	}
	now := a.cfg.Now()
	if cached, ok := a.cache.Get(path, now); ok {
		a.modalProbe = cached
		return
	}
	if a.inspector != nil {
		a.modalProbe = FileProbe{Path: path, Kind: ProbeNone}
		a.inspector.Request(a.modalGen, path, true, a.policy)
	} else {
		p := ProbeFile(path, a.policy)
		a.cache.Put(p, now)
		a.modalProbe = p
	}
}

func (a *App) requestAutoPair(tab Tab, envMode EnvMode, sigMode SigMode, dir string, wantObjType uint8, wantSuite suite.SuiteID) {
	a.pairGen++
	req := pairRequest{
		gen:         a.pairGen,
		tab:         tab,
		envMode:     envMode,
		sigMode:     sigMode,
		dir:         dir,
		wantObjType: wantObjType,
		wantSuite:   wantSuite,
	}
	if a.inspector != nil {
		a.inspector.RequestPair(req)
	} else {
		found := FindUniqueMatchingKey(dir, wantObjType, wantSuite)
		a.applyPairResult(pairResultMsg{
			Gen:     req.gen,
			Tab:     tab,
			EnvMode: envMode,
			SigMode: sigMode,
			KeyPath: found,
		})
	}
}

func (a *App) applyPairResult(msg pairResultMsg) {
	if msg.Gen != a.pairGen || msg.KeyPath == "" || a.tab != msg.Tab {
		return
	}
	// Only auto-pair local KEM secret keys for Open/Decaps; NEVER auto-fill
	// verification or recipient public keys from untrusted directories (A-1).
	if msg.Tab == TabEnvelope && (msg.EnvMode == EnvOpen || msg.EnvMode == EnvDecaps) {
		if a.envMode == msg.EnvMode && a.envKey.Text == "" {
			a.envKey.Set(msg.KeyPath)
			a.envFocus = 6
		}
	}
}

func (a *App) startOp(req OpRequest) {
	if a.activeOp != nil {
		a.addLog("WARN", "Another operation is already running — press Esc to cancel")
		return
	}
	// Pure in-memory syntax validation on UI thread (zero FS syscalls);
	// SamePath & EnsureNotExists run inside RunOp on the worker goroutine.
	if err := ValidateOpSyntax(req); err != nil {
		a.addLog("ERR", err.Error())
		return
	}
	a.opSeq++
	req.ID = a.opSeq
	req.Policy = clonePolicy(a.policy)

	ctx, cancel := context.WithCancel(context.Background())
	op := &activeOpState{
		ID:      req.ID,
		Kind:    req.Kind,
		Label:   req.Kind.String(),
		Started: a.cfg.Now(),
		Cancel:  cancel,
	}
	a.activeOp = op
	a.watch.Reset()
	a.watch.Start()
	a.addLog("INFO", fmt.Sprintf("Running %s...", req.Kind))

	if a.cfg.Post != nil {
		a.workerWG.Add(1)
		go func() {
			defer a.workerWG.Done()
			res := RunOp(ctx, req, &op.BytesDone, &op.BytesTotal)
			a.cfg.Post(res)
		}()
	} else {
		res := RunOp(ctx, req, &op.BytesDone, &op.BytesTotal)
		a.applyOpResult(res)
	}
}

func (a *App) applyOpResult(res OpResult) {
	if a.activeOp == nil || res.ID != a.activeOp.ID {
		return // Drop stale or mismatched completion messages.
	}
	if a.activeOp.Cancel != nil {
		a.activeOp.Cancel()
	}
	a.activeOp = nil
	a.watch.Stop()
	a.resetForceFlags()

	for _, w := range res.Warnings {
		a.addLog("WARN", w)
	}
	if res.Cancelled {
		a.addLog("WARN", fmt.Sprintf("%s cancelled (%s)", res.Kind, res.Elapsed.Truncate(time.Millisecond)))
		return
	}
	if res.Err != "" {
		a.addLog("ERR", fmt.Sprintf("%s failed: %s", res.Kind, res.Err))
		return
	}
	a.addLog("OK", fmt.Sprintf("%s (%s)", res.Summary, res.Elapsed.Truncate(time.Millisecond)))
	// Refresh Vault listing and invalidate probe cache so new files show immediately.
	a.cache.Clear()
	a.fp.Reload()
	a.lastHover = ""
	a.requestHover(a.fp.Path())
}

// Handle processes one terminal event. Returns false to exit the TUI cleanly.
func (a *App) Handle(ev ktui.Event) bool {
	if ev.Kind == ktui.EventQuit {
		return false
	}

	// Async background messages always get processed first.
	if ev.Kind == ktui.EventUser {
		switch msg := ev.Data.(type) {
		case OpResult:
			a.applyOpResult(msg)
		case inspectResultMsg:
			now := a.cfg.Now()
			if msg.IsModal {
				if msg.Gen == a.modalGen && msg.Path == a.modalLastPath {
					a.cache.Put(msg.Probe, now)
					a.modalProbe = msg.Probe
				}
			} else if msg.Gen == a.inspectGen && msg.Path == a.lastHover {
				a.cache.Put(msg.Probe, now)
				a.curProbe = msg.Probe
			}
		case pairResultMsg:
			a.applyPairResult(msg)
		}
		return true
	}

	if ev.Kind == ktui.EventTick {
		a.pasteGuard = false
		return true
	}

	if ev.Kind == ktui.EventPaste {
		a.pasteGuard = true
	} else if ev.Kind == ktui.EventKey && ev.Key != ktui.KeyEnter {
		a.pasteGuard = false
	}

	// Ctrl+C always exits cleanly; Ctrl+Z suspends only when idle.
	if ev.Key == ktui.Ctrl|'c' {
		return false
	}
	if ev.Key == ktui.Ctrl|'z' {
		if a.activeOp == nil && a.cfg.Suspend != nil {
			_ = a.cfg.Suspend()
		} else if a.activeOp != nil {
			a.addLog("WARN", "Cannot suspend while a crypto operation is running")
		}
		return true
	}

	// Active modal intercepts all input until dismissed with Esc.
	if a.modal != modalNone {
		return a.handleModal(ev)
	}

	// Esc cancels an in-flight async operation.
	if ev.Key == ktui.KeyEsc && a.activeOp != nil {
		if !a.activeOp.Cancelling {
			a.activeOp.Cancelling = true
			a.activeOp.Cancel()
			a.addLog("WARN", "Cancelling in-flight operation...")
		}
		return true
	}

	// Mouse clicks on top tab bar always switch tabs.
	if ev.Kind == ktui.EventMouse && ev.Key == ktui.MouseLeft {
		for i := range a.tabViews {
			if _, _, ok := a.tabViews[i].Hit(ev); ok {
				a.switchTab(Tab(i))
				return true
			}
		}
	}

	// Alt+1..Alt+5 switch tabs even while typing in an Input.
	if ev.Key >= ktui.Alt|'1' && ev.Key <= ktui.Alt|'5' {
		a.switchTab(Tab(ev.Key - (ktui.Alt | '1')))
		return true
	}

	// Help modal (? when not typing, or F1 anytime).
	if ev.Key == ktui.KeyF1 || (!a.isTypingInput() && ev.Key == '?') {
		a.modal = modalHelp
		return true
	}

	if !a.isTypingInput() {
		switch ev.Key {
		case 'q':
			return false
		case 'L':
			a.modal = modalLog
			return true
		case '1', '2', '3', '4', '5':
			a.switchTab(Tab(ev.Key - '1'))
			return true
		case '[':
			a.switchTab(Tab((int(a.tab) + 4) % 5))
			return true
		case ']':
			a.switchTab(Tab((int(a.tab) + 1) % 5))
			return true
		}
	}

	switch a.tab {
	case TabVault:
		a.handleVault(ev)
	case TabKeygen:
		a.handleKeygen(ev)
	case TabEnvelope:
		a.handleEnvelope(ev)
	case TabSign:
		a.handleSign(ev)
	case TabSuites:
		a.handleSuites(ev)
	}
	return true
}

func (a *App) handleModal(ev ktui.Event) bool {
	if ev.Key == ktui.KeyEsc {
		a.modal = modalNone
		return true
	}
	switch a.modal {
	case modalHelp:
		if ev.Key == '?' || ev.Key == 'q' || ev.Key == ktui.KeyF1 {
			a.modal = modalNone
		}
	case modalLog:
		if ev.Key == 'L' || ev.Key == 'q' {
			a.modal = modalNone
			return true
		}
		a.modalLogView.Handle(ktui.Vi(ev))
	case modalFilePicker:
		a.modalFP.Handle(ktui.Vi(ev))
		a.requestModalHover(a.modalFP.Path())
		if a.modalFP.Picked != "" {
			picked := a.modalFP.Picked
			a.modalFP.Picked = ""
			if a.modalTarget != nil {
				a.modalTarget.Set(picked)
			}
			if a.modalOnPick != nil {
				a.modalOnPick(picked)
			}
			a.modal = modalNone
		}
	case modalSafeDelete:
		if a.safeDelConfirm.Handle(ev) {
			a.safeDelConfirm.Err = nil
			return true
		}
		if ev.Key == ktui.KeyEnter && !a.pasteGuard {
			typed := strings.TrimSpace(a.safeDelConfirm.Text)
			if typed != a.safeDelExpected {
				a.safeDelConfirm.Err = fmt.Errorf("type %q to confirm irreversible deletion", a.safeDelExpected)
				return true
			}
			target := a.safeDelProbe.Path
			a.modal = modalNone
			a.safeDelConfirm.Set("")
			a.startOp(OpRequest{Kind: OpSafeDelete, InPath: target, Passes: 1})
		}
	}
	return true
}

func (a *App) openSafeDeleteModal(p FileProbe) {
	if p.Path == "" || (p.Kind != ProbePlain && p.Kind != ProbeWireV5 && p.Kind != ProbeWireInvalid) {
		return
	}
	if p.Nlink > 1 {
		a.addLog("WARN", fmt.Sprintf("Refusing safe-delete on %s: file has %d hardlinks (use k-mosaic-cli safe-delete -allow-hardlinks)",
			SanitizeDisplay(filepath.Base(p.Path), 48), p.Nlink))
		return
	}
	expected := "DELETE"
	if p.Kind == ProbeWireV5 && (p.WireObj.ObjType == wire.TypeKEMSecretKey || p.WireObj.ObjType == wire.TypeSignSecretKey) {
		expected = SanitizeDisplay(filepath.Base(p.Path), 64)
	}
	a.safeDelProbe = p
	a.safeDelExpected = expected
	a.safeDelConfirm = ktui.Input{
		Hint:  fmt.Sprintf("type %s and press Enter", expected),
		Limit: 128,
		Style: stFieldFocus,
	}
	a.safeDelConfirm.Set("")
	a.modal = modalSafeDelete
}

func (a *App) openFilePickerModal(title string, target *ktui.Input, dirsOnly bool, onPick func(string)) {
	startDir := a.fp.Dir
	if target != nil && target.Text != "" {
		cand := target.Text
		if !dirsOnly {
			cand = filepath.Dir(cand)
		}
		if st, err := os.Stat(cand); err == nil && st.IsDir() {
			startDir = cand
		}
	}
	if startDir == "" {
		startDir = a.workDir
	}
	a.modalTitle = title
	a.modalTarget = target
	a.modalOnPick = onPick
	a.modalFP = ktui.FilePicker{
		Dir:  startDir,
		Dirs: dirsOnly,
		List: ktui.List{Sel: stSel},
	}
	a.modalFP.Reload()
	a.modalLastPath = ""
	a.modalProbe = FileProbe{Kind: ProbeNone}
	a.requestModalHover(a.modalFP.Path())
	a.modal = modalFilePicker
}

func (a *App) handleVault(ev ktui.Event) {
	switch ev.Key {
	case 'r':
		a.cache.Clear()
		a.fp.Reload()
		a.lastFPDir = a.fp.Dir
		a.lastHover = ""
		a.requestHover(a.fp.Path())
		a.addLog("INFO", "Reloaded "+SanitizeDisplay(a.fp.Dir, 80))
		return
	case '.':
		a.cache.Clear()
		a.fp.Hidden = !a.fp.Hidden
		a.fp.Reload()
		a.lastHover = ""
		a.requestHover(a.fp.Path())
		return
	case 'f':
		a.cache.Clear()
		a.extFilter = (a.extFilter + 1) % 3
		switch a.extFilter {
		case 0:
			a.fp.Ext = nil
		case 1:
			a.fp.Ext = []string{".pk", ".sk", ".kmos", ".sig", ".ct", ".ss"}
		case 2:
			a.fp.Ext = []string{".pk", ".sk"}
		}
		a.fp.Reload()
		a.lastHover = ""
		a.requestHover(a.fp.Path())
		return
	case '~':
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			a.cache.Clear()
			a.fp.Dir = home
			a.fp.Reload()
			a.lastFPDir = a.fp.Dir
			a.lastHover = ""
			a.requestHover(a.fp.Path())
		}
		return
	case 'W':
		a.cache.Clear()
		a.fp.Dir = a.workDir
		a.fp.Reload()
		a.lastFPDir = a.fp.Dir
		a.lastHover = ""
		a.requestHover(a.fp.Path())
		return
	}

	// Context-sensitive quick actions based on currently hovered entry.
	p := a.curProbe
	if p.Path != "" {
		switch ev.Key {
		case 's':
			if p.Kind == ProbePlain || (p.Kind == ProbeWireV5 && p.WireObj.ObjType == wire.TypeKEMPublicKey) {
				a.jumpVaultToSeal(p)
				return
			}
		case 'o':
			if p.Kind == ProbeWireV5 && (p.WireObj.ObjType == wire.TypeEnvelope || p.WireObj.ObjType == wire.TypeKEMSecretKey) {
				a.jumpVaultToOpen(p)
				return
			}
		case 'e':
			if p.Kind == ProbeWireV5 && p.WireObj.ObjType == wire.TypeKEMPublicKey {
				a.jumpVaultToEncaps(p)
				return
			}
		case 'd':
			if p.Kind == ProbeWireV5 && (p.WireObj.ObjType == wire.TypeKEMCiphertext || p.WireObj.ObjType == wire.TypeKEMSecretKey) {
				a.jumpVaultToDecaps(p)
				return
			}
		case 'g':
			if p.Kind == ProbePlain || (p.Kind == ProbeWireV5 && p.WireObj.ObjType == wire.TypeSignSecretKey) {
				a.jumpVaultToSign(p)
				return
			}
		case 'v':
			if p.Kind == ProbePlain || (p.Kind == ProbeWireV5 && (p.WireObj.ObjType == wire.TypeSignPublicKey || p.WireObj.ObjType == wire.TypeSignature)) {
				a.jumpVaultToVerify(p)
				return
			}
		case 'p':
			if p.Kind == ProbeWireV5 && p.BroadPerm && (p.WireObj.ObjType == wire.TypeKEMSecretKey || p.WireObj.ObjType == wire.TypeSignSecretKey) {
				a.startOp(OpRequest{Kind: OpChmodSK, KeyPath: p.Path})
				return
			}
		case 'x', ktui.KeyDelete:
			if p.Kind == ProbePlain || p.Kind == ProbeWireV5 || p.Kind == ProbeWireInvalid {
				a.openSafeDeleteModal(p)
				return
			}
		}
	}

	a.fp.Handle(ktui.Vi(ev))
	if a.fp.Dir != a.lastFPDir {
		a.lastFPDir = a.fp.Dir
		a.cache.Clear()
		a.lastHover = ""
	}
	if a.fp.Picked != "" {
		picked := a.fp.Picked
		a.fp.Picked = ""
		if a.curProbe.Path == picked && a.curProbe.Kind != ProbeNone {
			a.triggerDefaultVaultAction(a.curProbe)
		} else {
			a.requestHover(picked)
		}
		return
	}
	a.requestHover(a.fp.Path())
}

func (a *App) triggerDefaultVaultAction(p FileProbe) {
	if p.Kind == ProbePlain {
		a.jumpVaultToSeal(p)
		return
	}
	if p.Kind != ProbeWireV5 {
		return
	}
	switch p.WireObj.ObjType {
	case wire.TypeEnvelope:
		a.jumpVaultToOpen(p)
	case wire.TypeKEMPublicKey:
		a.jumpVaultToSeal(p)
	case wire.TypeKEMSecretKey:
		a.jumpVaultToOpen(p)
	case wire.TypeKEMCiphertext:
		a.jumpVaultToDecaps(p)
	case wire.TypeSignPublicKey, wire.TypeSignature:
		a.jumpVaultToVerify(p)
	case wire.TypeSignSecretKey:
		a.jumpVaultToSign(p)
	}
}

func defaultOpenOutPath(inPath string) string {
	base := strings.TrimSuffix(inPath, ".kmos")
	if base != inPath {
		return base + ".dec"
	}
	return inPath + ".dec"
}

func (a *App) jumpVaultToSeal(p FileProbe) {
	a.switchTab(TabEnvelope)
	a.setEnvMode(EnvSeal)
	if p.Kind == ProbeWireV5 && p.WireObj.ObjType == wire.TypeKEMPublicKey {
		a.envKey.Set(p.Path)
		a.envFocus = 1
	} else {
		a.envIn.Set(p.Path)
		a.envOut.Set(p.Path + ".kmos")
		a.envOutDirty = false
		a.envFocus = 0
	}
}

func (a *App) jumpVaultToOpen(p FileProbe) {
	a.switchTab(TabEnvelope)
	a.setEnvMode(EnvOpen)
	if p.Kind == ProbeWireV5 && p.WireObj.ObjType == wire.TypeEnvelope {
		a.envIn.Set(p.Path)
		a.envOut.Set(defaultOpenOutPath(p.Path))
		a.envOutDirty = false
		a.envKey.Set("")
		a.envFocus = 0
		a.requestAutoPair(TabEnvelope, EnvOpen, 0, filepath.Dir(p.Path), wire.TypeKEMSecretKey, p.WireObj.SuiteID)
	} else {
		a.envKey.Set(p.Path)
		a.envFocus = 1
	}
}

func (a *App) jumpVaultToEncaps(p FileProbe) {
	a.switchTab(TabEnvelope)
	a.setEnvMode(EnvEncaps)
	a.envKey.Set(p.Path)
	stem := strings.TrimSuffix(p.Path, filepath.Ext(p.Path))
	a.envOut.Set(stem + ".ct")
	a.envSSOut.Set(stem + ".ss")
	a.envOutDirty = false
	a.envFocus = 6
}

func (a *App) jumpVaultToDecaps(p FileProbe) {
	a.switchTab(TabEnvelope)
	a.setEnvMode(EnvDecaps)
	if p.Kind == ProbeWireV5 && p.WireObj.ObjType == wire.TypeKEMCiphertext {
		a.envIn.Set(p.Path)
		stem := strings.TrimSuffix(p.Path, filepath.Ext(p.Path))
		a.envOut.Set(stem + ".decaps.ss")
		a.envOutDirty = false
		a.envKey.Set("")
		a.envFocus = 0
		a.requestAutoPair(TabEnvelope, EnvDecaps, 0, filepath.Dir(p.Path), wire.TypeKEMSecretKey, p.WireObj.SuiteID)
	} else {
		a.envKey.Set(p.Path)
		a.envFocus = 1
	}
}

func (a *App) jumpVaultToSign(p FileProbe) {
	a.switchTab(TabSign)
	a.setSigMode(SigSign)
	if p.Kind == ProbeWireV5 && p.WireObj.ObjType == wire.TypeSignSecretKey {
		a.sigKey.Set(p.Path)
		a.sigFocus = 1
	} else {
		a.sigIn.Set(p.Path)
		a.sigFile.Set(p.Path + ".sig")
		a.sigOutDirty = false
		a.sigFocus = 0
	}
}

func (a *App) jumpVaultToVerify(p FileProbe) {
	a.switchTab(TabSign)
	a.setSigMode(SigVerify)
	if p.Kind == ProbeWireV5 && p.WireObj.ObjType == wire.TypeSignature {
		a.sigFile.Set(p.Path)
		if stripped := strings.TrimSuffix(p.Path, ".sig"); stripped != p.Path {
			a.sigIn.Set(stripped)
		}
		// Never auto-pair a verification key from the signature's directory (A-1).
		a.sigKey.Set("")
		a.sigFocus = 0
		a.addLog("INFO", "Select a trusted Verify Key (Ctrl+O) before running Verify")
	} else if p.Kind == ProbeWireV5 && p.WireObj.ObjType == wire.TypeSignPublicKey {
		a.sigKey.Set(p.Path)
		a.sigFocus = 1
	} else {
		a.sigIn.Set(p.Path)
		a.sigFile.Set(p.Path + ".sig")
		a.sigKey.Set("")
		a.sigFocus = 0
	}
}

func (a *App) handleKeygen(ev ktui.Event) {
	if a.bForce.Is(ev) {
		a.kgForce = !a.kgForce
		return
	}
	if a.bBrowse.Is(ev) && a.kgFocus == 1 {
		a.openFilePickerModal("Select Output Directory (Space picks highlighted)", &a.kgDir, true, nil)
		return
	}
	if a.bRun.Is(ev) {
		a.submitKeygen()
		return
	}

	switch a.kgFocus {
	case 0:
		prev := a.kgTable.Cursor
		if a.kgTable.Handle(ktui.Vi(ev)) {
			if a.kgTable.Cursor != prev && !a.kgNameDirty && a.kgTable.Cursor >= 0 && a.kgTable.Cursor < len(a.suites) {
				a.kgName.Set(a.suites[a.kgTable.Cursor].Slug)
			}
			return
		}
	case 1:
		if a.kgDir.Handle(ev) {
			return
		}
	case 2:
		prev := a.kgName.Text
		if a.kgName.Handle(ev) {
			if a.kgName.Text != prev {
				a.kgNameDirty = true
			}
			return
		}
	case 3:
		if ev.Key == ' ' || (ev.Key == ktui.KeyEnter && !a.pasteGuard) {
			a.kgForce = !a.kgForce
			return
		}
	case 4:
		if ev.Key == ktui.KeyEnter && !a.pasteGuard {
			a.submitKeygen()
			return
		}
	}

	switch ev.Key {
	case ktui.KeyTab:
		a.kgFocus = (a.kgFocus + 1) % 5
	case ktui.Shift | ktui.KeyTab:
		a.kgFocus = (a.kgFocus + 4) % 5
	case ktui.KeyEnter:
		if !a.pasteGuard {
			a.kgFocus = (a.kgFocus + 1) % 5
		}
	}
}

func (a *App) submitKeygen() {
	idx := a.kgTable.Cursor
	if idx < 0 || idx >= len(a.suites) {
		a.addLog("ERR", "no suite selected")
		return
	}
	if a.kgDir.Err != nil || a.kgName.Err != nil {
		a.addLog("ERR", "fix invalid keygen fields before running")
		return
	}
	dir := strings.TrimSpace(a.kgDir.Text)
	name := strings.TrimSpace(a.kgName.Text)
	if dir == "" || name == "" {
		a.addLog("ERR", "output directory and key basename are required")
		return
	}
	sr := a.suites[idx]
	a.startOp(OpRequest{
		Kind:     OpKeygen,
		IsKEM:    sr.IsKEM,
		SuiteID:  sr.ID,
		OutPath:  filepath.Join(dir, name+".pk"),
		OutPath2: filepath.Join(dir, name+".sk"),
		Force:    a.kgForce,
	})
}

func (a *App) setEnvMode(m EnvMode) {
	a.envMode = m
	a.envForce = false
	a.envSafeDelete = false
	switch m {
	case EnvSeal:
		a.envKey.Hint = "KEM public key (.pk) — Ctrl+O to browse"
		a.envIn.Hint = "plaintext input file (<= 64 MiB in TUI) — Ctrl+O"
		a.envOut.Hint = "output envelope (.kmos)"
		a.envAAD.Hint = "optional AAD string (<= 4096 B)"
	case EnvOpen:
		a.envKey.Hint = "KEM secret key (.sk) — Ctrl+O to browse"
		a.envIn.Hint = "input KMOS3-Envelope (.kmos) — Ctrl+O"
		a.envOut.Hint = "output plaintext path (mode 0600)"
		a.envAAD.Hint = "optional AAD string (must match Seal)"
	case EnvEncaps:
		a.envKey.Hint = "KEM public key (.pk) — Ctrl+O to browse"
		a.envOut.Hint = "output KEM ciphertext (.ct)"
		a.envSSOut.Hint = "output shared secret path (.ss, mode 0600)"
	case EnvDecaps:
		a.envKey.Hint = "KEM secret key (.sk) — Ctrl+O to browse"
		a.envIn.Hint = "input KEM ciphertext (.ct) — Ctrl+O"
		a.envOut.Hint = "output shared secret path (.ss, mode 0600)"
	}
	// Clamp focus away from any field hidden by the new mode.
	if (a.envFocus == 1 && m == EnvEncaps) || (a.envFocus == 3 && m == EnvDecaps) || (a.envFocus == 5 && m != EnvSeal) {
		a.envFocus = a.nextEnvFocus(1)
	}
}

func (a *App) handleEnvelope(ev ktui.Event) {
	if ev.Kind == ktui.EventMouse && ev.Key == ktui.MouseLeft {
		for i := range a.envModeViews {
			if _, _, ok := a.envModeViews[i].Hit(ev); ok {
				a.setEnvMode(EnvMode(i))
				return
			}
		}
	}
	if a.bMode.Is(ev) {
		a.setEnvMode(EnvMode((int(a.envMode) + 1) % 4))
		return
	}
	if a.bForce.Is(ev) {
		a.envForce = !a.envForce
		return
	}
	if a.envMode == EnvSeal && a.bSealDel.Is(ev) {
		a.envSafeDelete = !a.envSafeDelete
		return
	}
	if a.bBrowse.Is(ev) {
		switch a.envFocus {
		case 0:
			a.openFilePickerModal("Select KEM Key (.pk / .sk)", &a.envKey, false, nil)
			return
		case 1:
			if a.envMode != EnvEncaps {
				a.openFilePickerModal("Select Input File", &a.envIn, false, func(picked string) {
					if !a.envOutDirty {
						switch a.envMode {
						case EnvSeal:
							a.envOut.Set(picked + ".kmos")
						case EnvOpen:
							a.envOut.Set(defaultOpenOutPath(picked))
						case EnvDecaps:
							a.envOut.Set(strings.TrimSuffix(picked, filepath.Ext(picked)) + ".decaps.ss")
						}
					}
				})
				return
			}
		}
	}
	if a.bRun.Is(ev) {
		a.submitEnvelope()
		return
	}

	switch a.envFocus {
	case 0:
		if a.envKey.Handle(ev) {
			return
		}
	case 1:
		if a.envMode != EnvEncaps && a.envIn.Handle(ev) {
			return
		}
	case 2:
		prev := a.envOut.Text
		if a.envOut.Handle(ev) {
			if a.envOut.Text != prev {
				a.envOutDirty = true
			}
			return
		}
	case 3:
		if a.envMode == EnvEncaps {
			if a.envSSOut.Handle(ev) {
				return
			}
		} else if a.envMode != EnvDecaps {
			if a.envAAD.Handle(ev) {
				return
			}
		}
	case 4:
		if ev.Key == ' ' || (ev.Key == ktui.KeyEnter && !a.pasteGuard) {
			a.envForce = !a.envForce
			return
		}
	case 5:
		if a.envMode == EnvSeal && (ev.Key == ' ' || (ev.Key == ktui.KeyEnter && !a.pasteGuard)) {
			a.envSafeDelete = !a.envSafeDelete
			return
		}
	case 6:
		if ev.Key == ktui.KeyEnter && !a.pasteGuard {
			a.submitEnvelope()
			return
		}
	}

	switch ev.Key {
	case ktui.KeyTab, ktui.KeyDown:
		a.envFocus = a.nextEnvFocus(1)
	case ktui.Shift | ktui.KeyTab, ktui.KeyUp:
		a.envFocus = a.nextEnvFocus(-1)
	case ktui.KeyEnter:
		if !a.pasteGuard {
			a.envFocus = a.nextEnvFocus(1)
		}
	}
}

func (a *App) nextEnvFocus(delta int) int {
	f := a.envFocus
	for i := 0; i < 7; i++ {
		f = (f + delta + 7) % 7
		if f == 1 && a.envMode == EnvEncaps {
			continue
		}
		if f == 3 && a.envMode == EnvDecaps {
			continue
		}
		if f == 5 && a.envMode != EnvSeal {
			continue
		}
		return f
	}
	return 0
}

func (a *App) submitEnvelope() {
	// Validate only fields active in the current mode so hidden fields can never deadlock submission.
	if a.envKey.Err != nil || a.envOut.Err != nil {
		a.addLog("ERR", "fix invalid fields before running")
		return
	}
	req := OpRequest{
		KeyPath: strings.TrimSpace(a.envKey.Text),
		OutPath: strings.TrimSpace(a.envOut.Text),
		Force:   a.envForce,
	}
	switch a.envMode {
	case EnvSeal:
		if a.envIn.Err != nil || a.envAAD.Err != nil {
			a.addLog("ERR", "fix invalid fields before running")
			return
		}
		req.Kind = OpSeal
		req.InPath = strings.TrimSpace(a.envIn.Text)
		req.AAD = a.envAAD.Text
		req.SafeDelete = a.envSafeDelete
		req.Passes = 1
	case EnvOpen:
		if a.envIn.Err != nil || a.envAAD.Err != nil {
			a.addLog("ERR", "fix invalid fields before running")
			return
		}
		req.Kind = OpOpen
		req.InPath = strings.TrimSpace(a.envIn.Text)
		req.AAD = a.envAAD.Text
	case EnvEncaps:
		if a.envSSOut.Err != nil {
			a.addLog("ERR", "fix invalid fields before running")
			return
		}
		req.Kind = OpEncaps
		req.OutPath2 = strings.TrimSpace(a.envSSOut.Text)
	case EnvDecaps:
		if a.envIn.Err != nil {
			a.addLog("ERR", "fix invalid fields before running")
			return
		}
		req.Kind = OpDecaps
		req.InPath = strings.TrimSpace(a.envIn.Text)
	}
	a.startOp(req)
}

func (a *App) setSigMode(m SigMode) {
	a.sigMode = m
	a.sigForce = false
	if m == SigSign {
		a.sigKey.Hint = "signature secret key (.sk) — Ctrl+O to browse"
		a.sigFile.Hint = "output signature path (.sig)"
	} else {
		a.sigKey.Hint = "signature verify key (.pk) — Ctrl+O to browse"
		a.sigFile.Hint = "input signature path (.sig) — Ctrl+O to browse"
		if a.sigFocus == 4 {
			a.sigFocus = 5
		}
	}
}

func (a *App) handleSign(ev ktui.Event) {
	if ev.Kind == ktui.EventMouse && ev.Key == ktui.MouseLeft {
		for i := range a.sigModeViews {
			if _, _, ok := a.sigModeViews[i].Hit(ev); ok {
				a.setSigMode(SigMode(i))
				return
			}
		}
	}
	if a.bMode.Is(ev) {
		a.setSigMode(SigMode((int(a.sigMode) + 1) % 2))
		return
	}
	if a.bForce.Is(ev) && a.sigMode == SigSign {
		a.sigForce = !a.sigForce
		return
	}
	if a.bBrowse.Is(ev) {
		switch a.sigFocus {
		case 0:
			a.openFilePickerModal("Select Signature Key (.sk / .pk)", &a.sigKey, false, nil)
			return
		case 1:
			a.openFilePickerModal("Select File to Stream-Hash", &a.sigIn, false, func(picked string) {
				if a.sigMode == SigSign && !a.sigOutDirty {
					a.sigFile.Set(picked + ".sig")
				}
			})
			return
		case 2:
			if a.sigMode == SigVerify {
				a.openFilePickerModal("Select Signature File (.sig)", &a.sigFile, false, nil)
				return
			}
		}
	}
	if a.bRun.Is(ev) {
		a.submitSign()
		return
	}

	switch a.sigFocus {
	case 0:
		if a.sigKey.Handle(ev) {
			return
		}
	case 1:
		if a.sigIn.Handle(ev) {
			return
		}
	case 2:
		prev := a.sigFile.Text
		if a.sigFile.Handle(ev) {
			if a.sigFile.Text != prev {
				a.sigOutDirty = true
			}
			return
		}
	case 3:
		if a.sigCtx.Handle(ev) {
			return
		}
	case 4:
		if a.sigMode == SigSign && (ev.Key == ' ' || (ev.Key == ktui.KeyEnter && !a.pasteGuard)) {
			a.sigForce = !a.sigForce
			return
		}
	case 5:
		if ev.Key == ktui.KeyEnter && !a.pasteGuard {
			a.submitSign()
			return
		}
	}

	switch ev.Key {
	case ktui.KeyTab, ktui.KeyDown:
		a.sigFocus = a.nextSigFocus(1)
	case ktui.Shift | ktui.KeyTab, ktui.KeyUp:
		a.sigFocus = a.nextSigFocus(-1)
	case ktui.KeyEnter:
		if !a.pasteGuard {
			a.sigFocus = a.nextSigFocus(1)
		}
	}
}

func (a *App) nextSigFocus(delta int) int {
	f := a.sigFocus
	for i := 0; i < 6; i++ {
		f = (f + delta + 6) % 6
		if f == 4 && a.sigMode == SigVerify {
			continue
		}
		return f
	}
	return 0
}

func (a *App) submitSign() {
	if a.sigKey.Err != nil || a.sigIn.Err != nil || a.sigFile.Err != nil || a.sigCtx.Err != nil {
		a.addLog("ERR", "fix invalid fields before running")
		return
	}
	kind := OpSign
	if a.sigMode == SigVerify {
		kind = OpVerify
	}
	a.startOp(OpRequest{
		Kind:    kind,
		KeyPath: strings.TrimSpace(a.sigKey.Text),
		InPath:  strings.TrimSpace(a.sigIn.Text),
		OutPath: strings.TrimSpace(a.sigFile.Text),
		Context: a.sigCtx.Text,
		Force:   a.sigForce,
	})
}

func (a *App) handleSuites(ev ktui.Event) {
	invalidatePolicyProbe := func() {
		a.cache.Clear()
		a.lastHover = ""
		a.inspectGen++
		a.curProbe = FileProbe{Kind: ProbeNone}
	}
	switch ev.Key {
	case 'c':
		if a.policy.MinCategory == 3 {
			a.policy.MinCategory = 5
		} else {
			a.policy.MinCategory = 3
		}
		invalidatePolicyProbe()
		a.addLog("INFO", fmt.Sprintf("Policy MinCategory -> NIST L%d", a.policy.MinCategory))
		return
	case 'f':
		a.policy.FinalizedOnly = !a.policy.FinalizedOnly
		invalidatePolicyProbe()
		a.addLog("INFO", fmt.Sprintf("Policy FinalizedOnly -> %v", a.policy.FinalizedOnly))
		return
	case ' ':
		idx := a.suiteTable.Cursor
		if idx >= 0 && idx < len(a.suites) {
			if a.policy.Deny == nil {
				a.policy.Deny = make(map[suite.SuiteID]bool)
			}
			id := a.suites[idx].ID
			if a.policy.Deny[id] {
				delete(a.policy.Deny, id)
				a.addLog("INFO", "Allowed "+a.suites[idx].Name)
			} else {
				a.policy.Deny[id] = true
				a.addLog("WARN", "Denied "+a.suites[idx].Name)
			}
			invalidatePolicyProbe()
		}
		return
	}
	a.suiteTable.Handle(ktui.Vi(ev))
}

func (a *App) suiteAllowed(sr suiteRow) bool {
	if sr.IsKEM {
		return a.policy.CheckKEM(sr.ID) == nil
	}
	return a.policy.CheckSIG(sr.ID) == nil
}

// Draw renders the entire screen in immediate mode without mutating probe state
// or launching filesystem probes during render.
func (a *App) Draw(v ktui.View) {
	if v.W <= 0 || v.H <= 0 {
		a.clearHitViews()
		return
	}
	if v.W < 60 || v.H < 16 {
		a.clearHitViews()
		box := v.Center(min(v.W, 44), min(v.H, 5)).Box(ktui.Rounded, stAmber, "kMOSAIC v3")
		box.PrintCenter(0, stBold, fmt.Sprintf("Terminal %dx%d too small", v.W, v.H))
		box.PrintCenter(1, stMuted, "Resize to >= 80x24")
		return
	}

	// Top chrome bar: Brand + 5 Tabs + Live Policy Pill
	a.drawHeader(v.CutTop(1))

	// Bottom chrome: Status/Async Bar + Single-line Help
	helpBar := v.CutBottom(1)
	statusBar := v.CutBottom(1)
	a.drawStatusBar(statusBar)
	a.drawHelpBar(helpBar)

	// Main workspace content
	switch a.tab {
	case TabVault:
		a.drawVault(v)
	case TabKeygen:
		a.drawKeygen(v)
	case TabEnvelope:
		a.drawEnvelope(v)
	case TabSign:
		a.drawSign(v)
	case TabSuites:
		a.drawSuites(v)
	}

	// Centered modal overlay (if active)
	if a.modal != modalNone {
		a.drawModal(v)
	}
}

func (a *App) drawHeader(bar ktui.View) {
	bar = bar.Paint(stHeaderBar)
	x := bar.Print(1, 0, stCyanBold, "kMOSAIC")
	x = bar.Print(x+1, 0, stIndigo, "v3")
	x += 2

	for i, label := range tabLabels {
		w := len(label)
		if x+w >= bar.W-18 {
			a.tabViews[i] = ktui.View{}
			continue
		}
		tv := bar.Sub(x, 0, w, 1)
		a.tabViews[i] = tv
		st := stTabIdle
		if Tab(i) == a.tab {
			st = stTabActive
		}
		tv.Print(0, 0, st, label)
		x += w + 1
	}

	polSt := stIndigoBold
	polLabel := " POLICY: L3 "
	if a.policy.MinCategory == 5 {
		polLabel = " POLICY: L5 "
	}
	if a.policy.FinalizedOnly {
		polSt = stGreenBold
		if a.policy.MinCategory == 5 {
			polLabel = " POLICY: L5 · FIPS "
		} else {
			polLabel = " POLICY: L3 · FIPS "
		}
	}
	if n := len(a.policy.Deny); n > 0 {
		polSt = stAmberBold
		polLabel = fmt.Sprintf(" POLICY: L%d · -%d ", a.policy.MinCategory, n)
	}
	bar.PrintRight(0, polSt, polLabel)
}

func (a *App) drawStatusBar(bar ktui.View) {
	bar = bar.Paint(ktui.Style{Fg: colText, Bg: colBgDark})
	if a.activeOp != nil {
		spin := ktui.SpinMiniDot.Frame(a.cfg.Now())
		elapsed := a.watch.Elapsed().Truncate(10 * time.Millisecond)
		var left string
		if a.activeOp.Cancelling {
			left = fmt.Sprintf(" %s Cancelling %s... (%s)", spin, a.activeOp.Label, elapsed)
		} else {
			left = fmt.Sprintf(" %s %s... (%s) [Esc cancel]", spin, a.activeOp.Label, elapsed)
		}
		x := bar.Print(0, 0, stAmberBold, left)
		tot := a.activeOp.BytesTotal.Load()
		if tot > 0 && bar.W-x > 16 {
			frac := float64(a.activeOp.BytesDone.Load()) / float64(tot)
			if frac > 1 {
				frac = 1
			}
			a.progress.Draw(bar.Sub(x+2, 0, bar.W-x-3, 1), frac)
		}
		return
	}
	if a.statusBanner != "" {
		bar.PrintFit(1, 0, a.statusStyle, a.statusBanner)
	}
}

func (a *App) drawHelpBar(bar ktui.View) {
	switch a.tab {
	case TabVault:
		a.help.Draw(bar, a.helpVaultLeft, a.helpVaultRight)
	case TabSuites:
		a.help.Draw(bar, a.helpSuiteLeft, a.helpSuiteRight)
	default:
		a.help.Draw(bar, a.helpFormLeft, a.helpFormRight)
	}
}

func (a *App) drawVault(v ktui.View) {
	filterLabel := filterLabels[a.extFilter]
	leftTitle := "Vault: " + SanitizeDisplay(a.fp.Dir, 38) + " [" + filterLabel + "]"

	var leftPane, rightPane ktui.View
	if v.W < 88 {
		leftPane = v.CutTop(v.H * 55 / 100)
		rightPane = v
	} else {
		leftPane = v.CutLeft(v.W * 54 / 100)
		rightPane = v
	}

	fpInner := leftPane.Box(ktui.Rounded, stBorderAct, leftTitle)
	a.fp.Draw(fpInner)

	// Skip drawing inline logView while modalLog is open so Viewport never double-wraps.
	if rightPane.H >= 20 && v.W >= 88 && a.modal != modalLog {
		logH := 7
		if rightPane.H >= 32 {
			logH = 10
		}
		logBox := rightPane.CutBottom(logH).Box(ktui.Rounded, stBorderIdle, "Activity Log")
		sb := logBox.CutRight(1)
		a.logView.Draw(logBox, a.logText)
		sb.Scrollbar(a.logView.Top, logBox.H, a.logView.Lines())
	}

	insp := rightPane.Box(ktui.Rounded, stBorderIdle, "Wire v5 Inspector")
	a.drawInspector(insp, a.curProbe, v.W >= 120)
}

func (a *App) drawInspector(v ktui.View, p FileProbe, showHex bool) {
	if v.H <= 0 || v.W <= 0 {
		return
	}
	y := 0
	if p.Path == "" {
		v.Print(1, y, stMuted, "Select a file to inspect its Wire v5 header.")
		return
	}

	base := SanitizeDisplay(filepath.Base(p.Path), 64)
	v.PrintFit(1, y, stBold, base)
	y++

	switch p.Kind {
	case ProbeNone:
		v.Print(1, y, stMuted, "Probing header...")
		return
	case ProbeDir:
		v.Print(1, y, stCyan, "Directory  (Enter/Right to open)")
		return
	case ProbeSymlink:
		v.Print(1, y, stAmberBold, "Symlink (not followed)")
		y++
		v.PrintFit(1, y, stMuted, p.ErrMsg)
		return
	case ProbeSpecial:
		v.Print(1, y, stRedBold, "Special File (blocked for safety)")
		y++
		v.PrintFit(1, y, stMuted, p.ErrMsg)
		return
	case ProbeError:
		v.Print(1, y, stRedBold, "Unreadable Entry")
		y++
		v.PrintFit(1, y, stRed, p.ErrMsg)
		return
	case ProbePlain:
		v.Print(1, y, stMuted, fmt.Sprintf("Plain File · %s · mode %04o", FormatBytes(p.Size), p.Perm))
		y += 2
		if p.Size <= MaxTUISealBytes {
			v.Print(1, y, stGreen, "✓ Eligible for TUI Seal (<= 64 MiB) & Streaming Sign")
		} else {
			v.Print(1, y, stAmber, "! > 64 MiB: use Streaming Sign or k-mosaic-cli seal")
		}
		y += 2
		v.PrintFit(1, y, stCyanBold, "Actions: [s] Seal   [g] Sign   [v] Verify   [x] Safe-Del")
		return
	case ProbeWireInvalid:
		v.Print(1, y, stRedBold, "INVALID Wire Format v5 Object")
		y++
		v.PrintFit(1, y, stRed, p.ErrMsg)
		if y+1 < v.H {
			v.PrintFit(1, v.H-1, stCyanBold, "Actions: [x] Safe-Del")
		}
		return
	case ProbeWireV5:
		obj := p.WireObj
		v.PrintFit(1, y, stGreenBold, fmt.Sprintf("✓ %s (Wire v5 · type=%d)", obj.TypeName, obj.ObjType))
		y++
		v.PrintFit(1, y, stIndigoBold, fmt.Sprintf("Suite:  %s (0x%04x) · NIST L%d", obj.SuiteName, uint16(obj.SuiteID), obj.Category))
		y++
		statusSt := stGreen
		if obj.Status == suite.StatusPreFIPS {
			statusSt = stAmber
		}
		v.PrintFit(1, y, statusSt, "Status: "+obj.Status.String())
		y++
		if p.LegsDesc != "" && y < v.H-2 {
			v.PrintFit(1, y, stText, "Legs:   "+p.LegsDesc)
			y++
		}
		sizeLine := fmt.Sprintf("Size:   %s (%d B) · mode %04o", FormatBytes(p.Size), p.Size, p.Perm)
		if obj.PayloadBytes >= 0 {
			sizeLine = fmt.Sprintf("Size:   %s (payload %s) · %04o", FormatBytes(p.Size), FormatBytes(obj.PayloadBytes), p.Perm)
		}
		if y < v.H-1 {
			v.PrintFit(1, y, stMuted, sizeLine)
			y++
		}
		if showHex && p.HeaderHex != "" && y < v.H-2 {
			v.PrintFit(1, y, stMuted, "Hdr16:  "+p.HeaderHex)
			y++
		}
		if y < v.H-1 {
			if p.PolicyOK {
				v.PrintFit(1, y, stGreen, "Policy: ✓ "+p.PolicyNote)
			} else {
				v.PrintFit(1, y, stRedBold, "Policy: ✗ "+p.PolicyNote)
			}
			y++
		}
		if p.BroadPerm && y < v.H-1 {
			v.PrintFit(1, y, stAmberBold, fmt.Sprintf("! Secret key mode %04o is too broad — press [p] for 0600", p.Perm))
			y++
		}
		if y < v.H {
			act := vaultActionHint(obj.ObjType, p.BroadPerm)
			v.PrintFit(1, v.H-1, stCyanBold, "Actions: "+act)
		}
	}
}

func vaultActionHint(objType uint8, broadPerm bool) string {
	var parts []string
	switch objType {
	case wire.TypeEnvelope:
		parts = append(parts, "[o/Enter] Open")
	case wire.TypeKEMPublicKey:
		parts = append(parts, "[s/Enter] Seal", "[e] Encaps")
	case wire.TypeKEMSecretKey:
		parts = append(parts, "[o/Enter] Open", "[d] Decaps")
	case wire.TypeKEMCiphertext:
		parts = append(parts, "[d/Enter] Decaps")
	case wire.TypeSignPublicKey:
		parts = append(parts, "[v/Enter] Verify")
	case wire.TypeSignSecretKey:
		parts = append(parts, "[g/Enter] Sign")
	case wire.TypeSignature:
		parts = append(parts, "[v/Enter] Verify")
	}
	if broadPerm {
		parts = append(parts, "[p] chmod 0600")
	}
	parts = append(parts, "[x] Safe-Del")
	return strings.Join(parts, "   ")
}

func (a *App) drawKeygen(v ktui.View) {
	// Guarantee bottom form keeps >= 8 inner rows (10 outer) when possible so
	// Force + Generate Keypair never clip even on compact 16..20-row screens.
	topH := min(10, max(4, v.H-10))
	if topH > v.H-8 {
		topH = max(3, v.H-8)
	}
	topBox := v.CutTop(topH).Box(ktui.Rounded, borderStyle(a.kgFocus == 0), "1. Select Orthogonal Suite (KEM / FIPS Signature)")
	a.kgTable.Draw(topBox, len(a.suites), func(cv ktui.View, row, col int) {
		sr := a.suites[row]
		switch col {
		case 0:
			cv.PrintFit(0, 0, stBold, sr.Name)
		case 1:
			cv.Print(0, 0, stIndigo, sr.IDHex)
		case 2:
			cv.Print(0, 0, stCyan, sr.CatStr)
		case 3:
			cv.PrintRight(0, stText, sr.PK)
		case 4:
			cv.PrintRight(0, stText, sr.CTSig)
		case 5:
			st := stGreen
			if sr.Status == suite.StatusPreFIPS {
				st = stAmber
			}
			cv.PrintFit(0, 0, st, sr.StatusStr)
		case 6:
			if a.suiteAllowed(sr) {
				cv.Print(0, 0, stGreenBold, "ALLOWED")
			} else {
				cv.Print(0, 0, stRedBold, "DENIED")
			}
		}
	})

	form := v.Box(ktui.Rounded, borderStyle(a.kgFocus > 0), "2. Output Files (Atomic 0600 Secret Key)")
	a.drawFieldRow(&form, "Output Dir", &a.kgDir, a.kgFocus == 1, "Ctrl+O")
	a.drawFieldRow(&form, "Basename", &a.kgName, a.kgFocus == 2, "")

	if form.H >= 4 {
		previewRow := form.CutTop(2)
		dir := SanitizeDisplay(strings.TrimSpace(a.kgDir.Text), 60)
		name := SanitizeDisplay(strings.TrimSpace(a.kgName.Text), 40)
		previewRow.PrintFit(1, 0, stMuted, "PK -> "+filepath.Join(dir, name+".pk")+"  |  SK (0600) -> "+filepath.Join(dir, name+".sk"))
	}

	a.drawToggleAndRun(&form, a.kgForce, a.kgFocus == 3, a.kgFocus == 4, "Generate Keypair")
}

func (a *App) drawEnvelope(v ktui.View) {
	modeBar := v.CutTop(1)
	x := modeBar.Print(1, 0, stMuted, "Mode (F2 / Alt+M): ")
	for i, label := range envModePills {
		w := len(label)
		mv := modeBar.Sub(x, 0, w, 1)
		a.envModeViews[i] = mv
		st := stTabIdle
		if EnvMode(i) == a.envMode {
			st = stTabActive
		}
		mv.Print(0, 0, st, label)
		x += w + 1
	}

	form := v.Box(ktui.Rounded, stBorderAct, "D-SKEM & KMOS3-Envelope — "+envModeNames[a.envMode])
	keyLabel := "Public Key"
	if a.envMode == EnvOpen || a.envMode == EnvDecaps {
		keyLabel = "Secret Key"
	}
	a.drawFieldRow(&form, keyLabel, &a.envKey, a.envFocus == 0, "Ctrl+O")

	if a.envMode != EnvEncaps {
		inLabel := "Plaintext"
		switch a.envMode {
		case EnvOpen:
			inLabel = "Envelope"
		case EnvDecaps:
			inLabel = "Ciphertext"
		}
		a.drawFieldRow(&form, inLabel, &a.envIn, a.envFocus == 1, "Ctrl+O")
	}

	outLabel := "Envelope"
	switch a.envMode {
	case EnvOpen:
		outLabel = "Plaintext"
	case EnvEncaps:
		outLabel = "Ciphertext"
	case EnvDecaps:
		outLabel = "Secret Out"
	}
	a.drawFieldRow(&form, outLabel, &a.envOut, a.envFocus == 2, "")

	if a.envMode == EnvEncaps {
		a.drawFieldRow(&form, "Secret Out", &a.envSSOut, a.envFocus == 3, "")
	} else if a.envMode != EnvDecaps {
		a.drawFieldRow(&form, "AAD (opt)", &a.envAAD, a.envFocus == 3, "")
	}

	if a.envMode == EnvSeal && form.H >= 3 {
		sdRow := form.CutTop(1)
		sdCheck := "[ ]"
		sdSt := stMuted
		if a.envSafeDelete {
			sdCheck = "[x]"
			sdSt = stRedBold
		}
		if a.envFocus == 5 {
			sdSt.Attr |= ktui.Underline
		}
		sdRow.PrintFit(1, 0, sdSt, sdCheck+" Safe-delete plaintext after verified Seal (Alt+D · irreversible)")
		if form.H >= 4 {
			form.CutTop(1)
		}
	} else if form.H >= 5 {
		note := form.CutTop(2)
		if a.envMode == EnvOpen {
			note.PrintFit(1, 0, stMuted, "AES-256-GCM + Chan-Rogaway Dual-Hash CTX (TUI cap: 64 MiB; use k-mosaic-cli for larger files)")
		} else {
			note.PrintFit(1, 0, stMuted, "Shared secret (32 B) is written atomically to mode 0600 file — never printed to terminal")
		}
	}

	a.drawToggleAndRun(&form, a.envForce, a.envFocus == 4, a.envFocus == 6, "Run "+envModeNames[a.envMode])
}

func (a *App) drawSign(v ktui.View) {
	modeBar := v.CutTop(1)
	x := modeBar.Print(1, 0, stMuted, "Mode (F2 / Alt+M): ")
	for i, label := range sigModePills {
		w := len(label)
		mv := modeBar.Sub(x, 0, w, 1)
		a.sigModeViews[i] = mv
		st := stTabIdle
		if SigMode(i) == a.sigMode {
			st = stTabActive
		}
		mv.Print(0, 0, st, label)
		x += w + 1
	}

	form := v.Box(ktui.Rounded, stBorderAct, "TE-SIG Streaming (100% Finalized FIPS 204 + 205) — "+sigModeNames[a.sigMode])
	keyLabel := "Sign Key"
	if a.sigMode == SigVerify {
		keyLabel = "Verify Key"
	}
	a.drawFieldRow(&form, keyLabel, &a.sigKey, a.sigFocus == 0, "Ctrl+O")
	a.drawFieldRow(&form, "Input File", &a.sigIn, a.sigFocus == 1, "Ctrl+O")

	sigBrowse := ""
	if a.sigMode == SigVerify {
		sigBrowse = "Ctrl+O"
	}
	a.drawFieldRow(&form, "Signature", &a.sigFile, a.sigFocus == 2, sigBrowse)
	ctxCounter := fmt.Sprintf("%d/%d B", len(a.sigCtx.Text), suite.MaxContextLen)
	a.drawFieldRow(&form, "Context", &a.sigCtx, a.sigFocus == 3, ctxCounter)

	if form.H >= 5 {
		note := form.CutTop(2)
		if a.sigMode == SigSign {
			note.PrintFit(1, 0, stMuted, "Single-pass streaming DualHash (SHA-512 || SHA3-512) + mandatory Verify-After-Sign fault gate")
		} else {
			note.PrintFit(1, 0, stMuted, "Single-pass streaming VerifyStreamErr (BUFF -> ML-DSA-SHAKE -> SLH-DSA-SHA2)")
		}
	}

	if a.sigMode == SigSign {
		a.drawToggleAndRun(&form, a.sigForce, a.sigFocus == 4, a.sigFocus == 5, "Sign Stream")
	} else {
		row := form.CutTop(2)
		btnSt := stBtnIdle
		if a.activeOp != nil {
			btnSt = stBtnBusy
		} else if a.sigFocus == 5 {
			btnSt = stBtnActive
		}
		row.Print(1, 0, btnSt, " [ Verify Stream (F5 / Enter) ] ")
	}
}

func (a *App) drawSuites(v ktui.View) {
	polBox := v.CutTop(4).Box(ktui.Rounded, stBorderAct, "Active Cryptographic Agility Policy (suite.Policy)")
	minCatTxt := "[c] MinCategory: NIST L3"
	if a.policy.MinCategory == 5 {
		minCatTxt = "[c] MinCategory: NIST L5"
	}
	polBox.Print(1, 0, stCyanBold, minCatTxt)
	finTxt := "[f] FinalizedOnly: OFF (allows pre-fips-pinned HQC)"
	finSt := stAmber
	if a.policy.FinalizedOnly {
		finTxt = "[f] FinalizedOnly: ON (100% finalized FIPS only)"
		finSt = stGreenBold
	}
	polBox.Print(30, 0, finSt, finTxt)
	polBox.Print(1, 1, stMuted, fmt.Sprintf("[Space] Toggle per-suite Deny on selected row  |  Denied suites: %d", len(a.policy.Deny)))

	tblBox := v.Box(ktui.Rounded, stBorderIdle, "Registered kMOSAIC v3 Cipher Suites")
	a.suiteTable.Draw(tblBox, len(a.suites), func(cv ktui.View, row, col int) {
		sr := a.suites[row]
		switch col {
		case 0:
			cv.PrintFit(0, 0, stBold, sr.Name)
		case 1:
			cv.Print(0, 0, stIndigo, sr.IDHex)
		case 2:
			cv.Print(0, 0, stCyan, sr.CatStr)
		case 3:
			cv.PrintRight(0, stText, sr.PK)
		case 4:
			cv.PrintRight(0, stText, sr.CTSig)
		case 5:
			st := stGreen
			if sr.Status == suite.StatusPreFIPS {
				st = stAmber
			}
			cv.PrintFit(0, 0, st, sr.StatusStr)
		case 6:
			if a.suiteAllowed(sr) {
				cv.Print(0, 0, stGreenBold, "ALLOWED")
			} else {
				cv.Print(0, 0, stRedBold, "DENIED")
			}
		case 7:
			cv.PrintFit(0, 0, stMuted, sr.Legs)
		}
	})
}

func (a *App) drawFieldRow(v *ktui.View, label string, in *ktui.Input, focus bool, badge string) {
	if v.H < 2 {
		return
	}
	row := v.CutTop(2)
	lblSt := stMuted
	if focus {
		lblSt = stCyanBold
	}
	row.CutLeft(13).Print(1, 0, lblSt, label)
	if badge != "" && row.W > 20 {
		row.CutRight(len(badge)+2).PrintRight(0, stMuted, badge+" ")
	}
	in.Style = stField
	if focus {
		in.Style = stFieldFocus
	}
	in.Draw(row.Sub(0, 0, max(1, row.W-1), 1), focus)
	if in.Err != nil {
		row.PrintFit(0, 1, stRed, "✗ "+SanitizeDisplay(in.Err.Error(), 80))
	}
}

func (a *App) drawToggleAndRun(v *ktui.View, force, focusForce, focusRun bool, runLabel string) {
	if v.H < 1 {
		return
	}
	row := v.CutTop(min(2, v.H))
	check := "[ ]"
	fSt := stMuted
	if force {
		check = "[x]"
		fSt = stAmberBold
	}
	if focusForce {
		fSt.Attr |= ktui.Underline
	}
	x := row.Print(1, 0, fSt, check+" Force overwrite (F6/Alt+F)")

	btnSt := stBtnIdle
	if a.activeOp != nil {
		btnSt = stBtnBusy
		runLabel = "Working..."
	} else if focusRun {
		btnSt = stBtnActive
	}
	if row.W-x >= len(runLabel)+15 {
		row.Print(x+4, 0, btnSt, " [ "+runLabel+" (F5) ] ")
	} else if v.H >= 1 {
		v.CutTop(1).Print(1, 0, btnSt, " [ "+runLabel+" (F5) ] ")
	}
}

func (a *App) drawModal(v ktui.View) {
	switch a.modal {
	case modalHelp:
		w := min(v.W-4, 74)
		h := min(v.H-4, 19)
		box := v.Center(w, h).Paint(ktui.Style{Fg: colText, Bg: colBgDark}).Box(ktui.Rounded, stBorderAct, "kMOSAIC v3 TUI Keybindings (Esc to close)")
		a.help.Full = true
		a.help.Draw(box,
			[]ktui.Binding{
				ktui.Bind("Switch tabs", '1', '2', '3', '4', '5'),
				ktui.Bind("Always switch", ktui.Alt|'1', ktui.Alt|'5'),
				a.bHelp, a.bLog, a.bQuit,
			},
			[]ktui.Binding{a.bSeal, a.bOpen, a.bEncaps, a.bDecaps, a.bSign, a.bVerify, a.bChmod, a.bSafeDel},
			[]ktui.Binding{a.bBrowse, a.bForce, a.bSealDel, a.bMode, a.bRun, a.bCancel},
		)
		a.help.Full = false
	case modalLog:
		w := min(v.W-4, 92)
		h := min(v.H-4, 22)
		box := v.Center(w, h).Paint(ktui.Style{Fg: colText, Bg: colBgDark}).Box(ktui.Rounded, stBorderAct, "Activity Log (j/k scroll · Esc to close)")
		sb := box.CutRight(1)
		a.modalLogView.Draw(box, a.logText)
		sb.Scrollbar(a.modalLogView.Top, box.H, a.modalLogView.Lines())
	case modalFilePicker:
		w := min(v.W-4, 80)
		h := min(v.H-4, 22)
		box := v.Center(w, h).Paint(ktui.Style{Fg: colText, Bg: colBgDark}).Box(ktui.Rounded, stBorderAct, a.modalTitle+" (Esc cancel)")
		foot := box.CutBottom(2)
		a.modalFP.Draw(box)
		if a.modalProbe.Kind == ProbeWireV5 {
			o := a.modalProbe.WireObj
			foot.PrintFit(1, 0, stGreen, fmt.Sprintf("✓ %s · %s (L%d) · %s", o.TypeName, o.SuiteName, o.Category, FormatBytes(o.FileSize)))
		} else if a.modalProbe.Path != "" {
			foot.PrintFit(1, 0, stMuted, SanitizeDisplay(a.modalProbe.Path, 72))
		}
		if a.modalFP.Dirs {
			foot.Print(1, 1, stCyan, "Enter: open dir  |  Space: pick highlighted dir  |  Backspace: parent")
		} else {
			foot.Print(1, 1, stCyan, "Enter: pick file / open dir  |  Backspace: parent  |  Esc: cancel")
		}
	case modalSafeDelete:
		w := min(v.W-4, 78)
		h := min(v.H-4, 15)
		box := v.Center(w, h).Paint(ktui.Style{Fg: colText, Bg: colBgDark}).Box(ktui.Rounded, stRedBold, "Safe Delete (Encrypt Then Delete) — Esc to cancel")
		p := a.safeDelProbe
		base := SanitizeDisplay(filepath.Base(p.Path), 56)
		y := 0
		box.PrintFit(1, y, stBold, fmt.Sprintf("Target: %s (%s)", base, FormatBytes(p.Size)))
		y++
		if p.Kind == ProbeWireV5 {
			obj := p.WireObj
			if obj.ObjType == wire.TypeKEMSecretKey || obj.ObjType == wire.TypeSignSecretKey {
				box.PrintFit(1, y, stRedBold, fmt.Sprintf("! SECRET KEY (%s) — irreversible loss of decryption/signing", obj.SuiteName))
			} else {
				box.PrintFit(1, y, stAmber, fmt.Sprintf("Wire v5: %s · %s (L%d)", obj.TypeName, obj.SuiteName, obj.Category))
			}
			y++
		}
		y++
		if y < box.H-4 {
			box.PrintFit(1, y, stText, "Encrypts in place (ephemeral AES-256-CTR), wipes key, renames & unlinks.")
			y++
		}
		if y < box.H-3 {
			box.PrintFit(1, y, stMuted, "Best-effort: SSD wear-leveling / CoW FS (APFS/ZFS/Btrfs) may retain blocks.")
			y += 2
		}
		if y < box.H-1 {
			box.PrintFit(1, y, stAmberBold, fmt.Sprintf("Type %q and press Enter to permanently erase:", a.safeDelExpected))
			y++
		}
		if y < box.H {
			a.safeDelConfirm.Style = stFieldFocus
			a.safeDelConfirm.Draw(box.Sub(1, y, max(1, box.W-2), 1), true)
			y++
		}
		if a.safeDelConfirm.Err != nil && y < box.H {
			box.PrintFit(1, y, stRedBold, "✗ "+SanitizeDisplay(a.safeDelConfirm.Err.Error(), 70))
		}
	}
}

func borderStyle(active bool) ktui.Style {
	if active {
		return stBorderAct
	}
	return stBorderIdle
}

// ActiveTab returns the currently focused workspace tab (for testing/telemetry).
func (a *App) ActiveTab() Tab { return a.tab }

// Policy returns a copy of the active suite.Policy.
func (a *App) Policy() suite.Policy { return clonePolicy(a.policy) }

// Busy reports whether an asynchronous crypto worker is currently running.
func (a *App) Busy() bool { return a.activeOp != nil }

// ForceActive reports whether any form currently has Force overwrite enabled.
func (a *App) ForceActive() bool { return a.kgForce || a.envForce || a.sigForce }

// SafeDeleteActive reports whether Envelope Seal currently has Safe-delete enabled.
func (a *App) SafeDeleteActive() bool { return a.envSafeDelete }

// StatusBanner returns the current sanitized status bar text.
func (a *App) StatusBanner() string { return a.statusBanner }
