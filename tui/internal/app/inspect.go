package app

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/BackendStack21/k-mosaic-go/tui/v3/internal/fsutil"
	"github.com/BackendStack21/k-mosaic-go/v3/combiner"
	"github.com/BackendStack21/k-mosaic-go/v3/suite"
	"github.com/BackendStack21/k-mosaic-go/v3/wire"
)

// ProbeKind classifies a hovered filesystem entry safely without ever blocking
// on special files or reading secret payloads.
type ProbeKind uint8

const (
	ProbeNone ProbeKind = iota
	ProbeDir
	ProbeSymlink
	ProbeSpecial
	ProbePlain
	ProbeWireV5
	ProbeWireInvalid
	ProbeError
)

// FileProbe holds non-secret metadata inspected from a filesystem entry.
type FileProbe struct {
	Path       string
	Kind       ProbeKind
	Size       int64
	Nlink      uint64
	Perm       os.FileMode
	Mode       os.FileMode
	ModTime    time.Time
	BroadPerm  bool
	WireObj    wire.ObjectInfo
	LegsDesc   string
	HeaderHex  string
	PolicyOK   bool
	PolicyNote string
	ErrMsg     string
}

// ProbeFile safely inspects path using os.Lstat and (for regular files only)
// fsutil.ReadWireHeaderPrefix, which reads ONLY the 16-byte Wire v5 header
// (and bytes [16:32] ONLY if bytes [0:16] identify a TypeEnvelope).
// Secret key master seeds [16:80] are NEVER read into memory.
func ProbeFile(path string, policy suite.Policy) FileProbe {
	res := FileProbe{Path: path, PolicyOK: true}
	if path == "" {
		res.Kind = ProbeNone
		return res
	}
	lst, err := os.Lstat(path)
	if err != nil {
		res.Kind = ProbeError
		res.ErrMsg = SanitizeDisplay(err.Error(), 180)
		return res
	}
	res.Size = lst.Size()
	res.Mode = lst.Mode()
	res.Perm = lst.Mode().Perm()
	res.ModTime = lst.ModTime()

	mode := lst.Mode()
	switch {
	case mode&os.ModeSymlink != 0:
		res.Kind = ProbeSymlink
		if target, err := os.Readlink(path); err == nil {
			res.ErrMsg = "symlink -> " + SanitizeDisplay(target, 120)
		}
		return res
	case mode.IsDir():
		res.Kind = ProbeDir
		return res
	case !mode.IsRegular():
		res.Kind = ProbeSpecial
		res.ErrMsg = fmt.Sprintf("special file (%s) — never opened", mode.String())
		return res
	}

	hdr, st, err := fsutil.ReadWireHeaderPrefix(path)
	if err != nil {
		res.Kind = ProbeError
		res.ErrMsg = SanitizeDisplay(err.Error(), 180)
		return res
	}
	res.Size = st.Size()
	res.Mode = st.Mode()
	res.Perm = st.Mode().Perm()
	res.ModTime = st.ModTime()
	if nlink, ok := fsutil.FileLinkCount(path); ok {
		res.Nlink = nlink
	}

	// Check Wire Format v5 magic ("kMOS").
	if len(hdr) < 4 || hdr[0] != 'k' || hdr[1] != 'M' || hdr[2] != 'O' || hdr[3] != 'S' {
		res.Kind = ProbePlain
		return res
	}

	obj, err := wire.InspectHeaderAndSize(hdr, st.Size(), combiner.MaxPlaintextSize)
	if err != nil {
		res.Kind = ProbeWireInvalid
		res.ErrMsg = SanitizeDisplay(err.Error(), 180)
		return res
	}

	res.Kind = ProbeWireV5
	res.WireObj = obj
	res.HeaderHex = FormatHexHeader(obj.RawHeader)

	if obj.ObjType == wire.TypeKEMSecretKey || obj.ObjType == wire.TypeSignSecretKey {
		if runtime.GOOS != "windows" && res.Perm&0o077 != 0 {
			res.BroadPerm = true
		}
	}

	if obj.IsKEM {
		if kInfo, err := suite.LookupKEM(obj.SuiteID); err == nil {
			res.LegsDesc = kInfo.Leg1Name + " + " + kInfo.Leg2Name
		}
		if err := policy.CheckKEM(obj.SuiteID); err != nil {
			res.PolicyOK = false
			res.PolicyNote = SanitizeDisplay(err.Error(), 140)
		} else {
			res.PolicyOK = true
			res.PolicyNote = "Allowed by active policy"
		}
	} else {
		if sInfo, err := suite.LookupSIG(obj.SuiteID); err == nil {
			res.LegsDesc = sInfo.Leg1Name + " -> " + sInfo.Leg2Name
		}
		if err := policy.CheckSIG(obj.SuiteID); err != nil {
			res.PolicyOK = false
			res.PolicyNote = SanitizeDisplay(err.Error(), 140)
		} else {
			res.PolicyOK = true
			res.PolicyNote = "Allowed by active policy"
		}
	}
	return res
}

func expectedKeyFileSize(wantObjType uint8, wantSuite suite.SuiteID) (int64, bool) {
	switch wantObjType {
	case wire.TypeKEMSecretKey, wire.TypeSignSecretKey:
		return int64(suite.SecretKeySize), true
	case wire.TypeKEMPublicKey:
		if k, err := suite.LookupKEM(wantSuite); err == nil {
			return int64(k.PKSize()), true
		}
	case wire.TypeSignPublicKey:
		if s, err := suite.LookupSIG(wantSuite); err == nil {
			return int64(s.PKSize()), true
		}
	}
	return 0, false
}

// FindUniqueMatchingKey scans regular files in dir whose exact byte size
// matches a local KEM secret key (208 B), reads ONLY the 16-byte Wire v5
// header via ReadWireHeaderPrefix, and returns the path if EXACTLY ONE local
// secret key matches wantObjType and wantSuite.
//
// Security (A-1): public keys (TypeSignPublicKey, TypeKEMPublicKey) are NEVER
// auto-paired from a file's directory, preventing an attacker who bundles an
// untrusted .pk alongside a forged artifact from bypassing trust-anchor
// selection.
func FindUniqueMatchingKey(dir string, wantObjType uint8, wantSuite suite.SuiteID) string {
	if wantObjType != wire.TypeKEMSecretKey {
		return ""
	}
	wantSize, ok := expectedKeyFileSize(wantObjType, wantSuite)
	if !ok {
		return ""
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	const maxSizeMatches = 256
	var match string
	opened := 0
	for _, e := range entries {
		if e.IsDir() || e.Type()&os.ModeSymlink != 0 || !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() != wantSize {
			continue
		}
		if opened >= maxSizeMatches {
			// Directory has too many exact-size candidates; refuse to guess.
			return ""
		}
		opened++
		p := filepath.Join(dir, e.Name())
		hdr, st, err := fsutil.ReadWireHeaderPrefix(p)
		if err != nil || len(hdr) < wire.HeaderSize {
			continue
		}
		if hdr[0] != 'k' || hdr[1] != 'M' || hdr[2] != 'O' || hdr[3] != 'S' || hdr[5] != wantObjType {
			continue
		}
		obj, err := wire.InspectHeaderAndSize(hdr, st.Size(), combiner.MaxPlaintextSize)
		if err != nil || obj.SuiteID != wantSuite {
			continue
		}
		if match != "" {
			// Ambiguous (>1 matching keys); do not guess.
			return ""
		}
		match = p
	}
	return match
}

type probeCacheEntry struct {
	probe  FileProbe
	stored time.Time
}

// probeCache is a bounded 128-entry ring cache with TTL freshness owned by the
// UI event loop.
type probeCache struct {
	max   int
	ttl   time.Duration
	order []string
	items map[string]probeCacheEntry
}

func newProbeCache(max int) *probeCache {
	if max <= 0 {
		max = 128
	}
	return &probeCache{
		max:   max,
		ttl:   5 * time.Second,
		order: make([]string, 0, max),
		items: make(map[string]probeCacheEntry, max),
	}
}

func (c *probeCache) Get(path string, now time.Time) (FileProbe, bool) {
	if e, ok := c.items[path]; ok {
		if c.ttl <= 0 || now.Sub(e.stored) <= c.ttl {
			return e.probe, true
		}
		delete(c.items, path)
		for i, p := range c.order {
			if p == path {
				c.order = append(c.order[:i], c.order[i+1:]...)
				break
			}
		}
	}
	return FileProbe{}, false
}

func (c *probeCache) Put(p FileProbe, now time.Time) {
	if _, exists := c.items[p.Path]; !exists {
		if len(c.order) >= c.max {
			evict := c.order[0]
			c.order = c.order[1:]
			delete(c.items, evict)
		}
		c.order = append(c.order, p.Path)
	}
	c.items[p.Path] = probeCacheEntry{probe: p, stored: now}
}

func (c *probeCache) Clear() {
	clear(c.items)
	c.order = c.order[:0]
}

// inspectResultMsg is posted back to the UI event loop when a debounced hover
// probe finishes (for either Vault or the FilePicker modal).
type inspectResultMsg struct {
	Gen     uint64
	Path    string
	IsModal bool
	Probe   FileProbe
}

// pairResultMsg is posted back to the UI event loop when an asynchronous
// unique-key scan finishes after a Vault quick-jump.
type pairResultMsg struct {
	Gen     uint64
	Tab     Tab
	EnvMode EnvMode
	SigMode SigMode
	KeyPath string
}

type pairRequest struct {
	gen         uint64
	tab         Tab
	envMode     EnvMode
	sigMode     SigMode
	dir         string
	wantObjType uint8
	wantSuite   suite.SuiteID
}

// hoverInspector runs a single persistent background goroutine with
// latest-path-wins coalescing and a short debounce so rapid cursor scrolling
// and modal browsing never spawn unbounded goroutines or run syscalls in
// Handle()/Draw().
type hoverInspector struct {
	post     func(any)
	debounce time.Duration

	mu      sync.Mutex
	hasReq  bool
	gen     uint64
	path    string
	isModal bool
	policy  suite.Policy
	hasPair bool
	pairReq pairRequest
	closed  bool

	wake chan struct{}
	done chan struct{}
}

func newHoverInspector(post func(any), debounce time.Duration) *hoverInspector {
	h := &hoverInspector{
		post:     post,
		debounce: debounce,
		wake:     make(chan struct{}, 1),
		done:     make(chan struct{}),
	}
	go h.loop()
	return h
}

func (h *hoverInspector) Request(gen uint64, path string, isModal bool, policy suite.Policy) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.gen = gen
	h.path = path
	h.isModal = isModal
	h.policy = clonePolicy(policy)
	h.hasReq = true
	h.mu.Unlock()

	select {
	case h.wake <- struct{}{}:
	default:
	}
}

func (h *hoverInspector) RequestPair(req pairRequest) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.pairReq = req
	h.hasPair = true
	h.mu.Unlock()

	select {
	case h.wake <- struct{}{}:
	default:
	}
}

func (h *hoverInspector) Close() {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	close(h.wake)
	h.mu.Unlock()
	<-h.done
}

func (h *hoverInspector) loop() {
	defer close(h.done)
	defer func() {
		if r := recover(); r != nil {
			if h.post != nil {
				h.post(inspectResultMsg{Probe: FileProbe{Kind: ProbeError, ErrMsg: "inspector panic recovered"}})
			}
		}
	}()

	for range h.wake {
		if h.debounce > 0 {
			time.Sleep(h.debounce)
		}
		for {
			h.mu.Lock()
			if h.closed {
				h.mu.Unlock()
				return
			}
			doPair := h.hasPair
			pr := h.pairReq
			h.hasPair = false
			doProbe := h.hasReq
			gen := h.gen
			path := h.path
			isModal := h.isModal
			pol := h.policy
			h.hasReq = false
			h.mu.Unlock()

			if !doPair && !doProbe {
				break
			}
			if doProbe {
				probe := ProbeFile(path, pol)
				if h.post != nil {
					h.post(inspectResultMsg{Gen: gen, Path: path, IsModal: isModal, Probe: probe})
				}
			}
			if doPair {
				found := FindUniqueMatchingKey(pr.dir, pr.wantObjType, pr.wantSuite)
				if h.post != nil {
					h.post(pairResultMsg{
						Gen:     pr.gen,
						Tab:     pr.tab,
						EnvMode: pr.envMode,
						SigMode: pr.sigMode,
						KeyPath: found,
					})
				}
			}
		}
	}
}

func clonePolicy(p suite.Policy) suite.Policy {
	out := suite.Policy{
		MinCategory:   p.MinCategory,
		FinalizedOnly: p.FinalizedOnly,
	}
	if len(p.Deny) > 0 {
		out.Deny = make(map[suite.SuiteID]bool, len(p.Deny))
		for k, v := range p.Deny {
			if v {
				out.Deny[k] = true
			}
		}
	}
	return out
}
