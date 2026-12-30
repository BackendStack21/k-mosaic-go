// Package slhdsa implements FIPS 205 SLH-DSA-SHA2 (Category 3 & 5:
// SLH-DSA-SHA2-192f, SLH-DSA-SHA2-256f, and SLH-DSA-SHA2-192s) in pure Go.
//
// Using the FIPS 205 §11.2.2 SHA-2 instantiation decouples the hash-based
// signature anchor completely from Keccak-f[1600] (eliminating the symmetric
// hash monoculture alongside ML-DSA's SHAKE) and leverages Go stdlib hardware
// SHA-256 / SHA-512 acceleration.
//
// Verified bit-for-bit against official NIST FIPS 205 ACVP vectors in acvp_test.go.
package slhdsa

import (
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"runtime"
	"sync"
	"sync/atomic"

	"github.com/BackendStack21/k-mosaic-go/v3/internal/ct"
)

const (
	adrsWOTSHash  = 0
	adrsWOTSPK    = 1
	adrsTree      = 2
	adrsFORSTree  = 3
	adrsFORSRoots = 4
	adrsWOTSPRF   = 5
	adrsFORSPRF   = 6

	maxN           = 32
	sha256BlockLen = 64
	sha512BlockLen = 128
)

// ParamSet holds a FIPS 205 SLH-DSA-SHA2 parameter set (Category 3 or 5).
type ParamSet struct {
	Name string
	N    int
	H    int
	D    int
	A    int
	K    int
	LgW  int
	M    int
}

var (
	// SHA2_192f is FIPS 205 SLH-DSA-SHA2-192f (NIST Category 3, fast).
	SHA2_192f = ParamSet{Name: "SLH-DSA-SHA2-192f", N: 24, H: 66, D: 22, A: 8, K: 33, LgW: 4, M: 42}
	// SHA2_256f is FIPS 205 SLH-DSA-SHA2-256f (NIST Category 5, fast).
	SHA2_256f = ParamSet{Name: "SLH-DSA-SHA2-256f", N: 32, H: 68, D: 17, A: 9, K: 35, LgW: 4, M: 49}
	// SHA2_192s is FIPS 205 SLH-DSA-SHA2-192s (NIST Category 3, small).
	SHA2_192s = ParamSet{Name: "SLH-DSA-SHA2-192s", N: 24, H: 63, D: 7, A: 14, K: 17, LgW: 4, M: 39}
)

type params struct {
	ParamSet
	hp         int
	w          int
	len1       int
	len2       int
	wlen       int
	leaves     int
	fleafs     int
	forsSigLen int
	xmssSigLen int
	sigLen     int
}

func compileParams(p ParamSet) (params, error) {
	if p != SHA2_192f && p != SHA2_256f && p != SHA2_192s {
		return params{}, errors.New("slhdsa: unsupported SHA-2 parameter set (requires SLH-DSA-SHA2-192f/256f/192s)")
	}
	ps := params{ParamSet: p, hp: p.H / p.D, w: 1 << p.LgW}
	ps.len1 = (8*p.N + p.LgW - 1) / p.LgW
	x := ps.len1 * (ps.w - 1)
	lg := 0
	for x > 1 {
		x >>= 1
		lg++
	}
	ps.len2 = lg/p.LgW + 1
	ps.wlen = ps.len1 + ps.len2
	ps.leaves = 1 << ps.hp
	ps.fleafs = 1 << p.A
	ps.forsSigLen = p.K * (p.A + 1) * p.N
	ps.xmssSigLen = (ps.wlen + ps.hp) * p.N
	ps.sigLen = p.N + ps.forsSigLen + p.D*ps.xmssSigLen
	return ps, nil
}

// SecretKey holds a FIPS 205 SLH-DSA secret key (4*n bytes: SK.seed || SK.prf || PK.seed || PK.root).
type SecretKey struct {
	params ParamSet
	Seed   []byte
	PRF    []byte
	PKSeed []byte
	PKRoot []byte
}

// Wipe zeroes all secret components of sk and invalidates it for future use.
func (sk *SecretKey) Wipe() {
	if sk == nil {
		return
	}
	ct.WipeBytes(sk.Seed)
	ct.WipeBytes(sk.PRF)
	ct.WipeBytes(sk.PKSeed)
	ct.WipeBytes(sk.PKRoot)
	sk.Seed = nil
	sk.PRF = nil
	sk.PKSeed = nil
	sk.PKRoot = nil
	sk.params = ParamSet{}
}

// ---------------------------------------------------------------------------
// Addresses (FIPS 205 §4.2 & §11.2 compressed ADRS^c)
// ---------------------------------------------------------------------------

type adrs [32]byte

func (a *adrs) setLayer(l uint32) { binary.BigEndian.PutUint32(a[0:4], l) }
func (a *adrs) setTree(t uint64) {
	binary.BigEndian.PutUint32(a[4:8], 0)
	binary.BigEndian.PutUint64(a[8:16], t)
}
func (a *adrs) setType(t uint32) {
	binary.BigEndian.PutUint32(a[16:20], t)
	clear(a[20:32])
}
func (a *adrs) setKeyPair(i uint32)    { binary.BigEndian.PutUint32(a[20:24], i) }
func (a *adrs) setChain(i uint32)      { binary.BigEndian.PutUint32(a[24:28], i) }
func (a *adrs) setTreeHeight(i uint32) { binary.BigEndian.PutUint32(a[24:28], i) }
func (a *adrs) setTreeIndex(i uint32)  { binary.BigEndian.PutUint32(a[28:32], i) }

// compress writes the 22-byte FIPS 205 §11.2 compressed address ADRS^c into dst.
func (a *adrs) compress(dst []byte) {
	dst[0] = a[3]
	copy(dst[1:9], a[8:16])
	dst[9] = a[19]
	copy(dst[10:22], a[20:32])
}

// ---------------------------------------------------------------------------
// Worker-local SHA-256 / SHA-512 state (FIPS 205 §11.2.2)
// ---------------------------------------------------------------------------

type worker struct {
	h256   hash.Hash
	h512   hash.Hash
	skSeed []byte
	pkPad2 [sha256BlockLen]byte // PK.seed || 0^{64-n}
	pkPad5 [sha512BlockLen]byte // PK.seed || 0^{128-n}
	// fbuf holds PK.seed || 0^{64-n} || ADRS^c[22] || X[n] for F and PRF.
	fbuf   [sha256BlockLen + 22 + maxN]byte
	adrsc  [22]byte
	sum256 [32]byte
	sum512 [64]byte
	node   [maxN]byte
	wots   []byte
	nodes  []byte
	roots  []byte
	dig    []byte
	digits []uint32
}

var workerPool = sync.Pool{
	New: func() any {
		return &worker{h256: sha256.New(), h512: sha512.New()}
	},
}

func growBytes(b []byte, n int) []byte {
	if cap(b) < n {
		return make([]byte, n)
	}
	return b[:n]
}

func getWorker(ps *params, pkSeed, skSeed []byte) *worker {
	w := workerPool.Get().(*worker)
	n := ps.N
	w.wots = growBytes(w.wots, ps.wlen*n)
	w.nodes = growBytes(w.nodes, max(ps.fleafs, ps.leaves)*n)
	w.roots = growBytes(w.roots, ps.K*n)
	w.dig = growBytes(w.dig, ps.M)
	if nd := max(ps.wlen, ps.K); cap(w.digits) < nd {
		w.digits = make([]uint32, nd)
	}
	clear(w.pkPad2[:])
	copy(w.pkPad2[:n], pkSeed)
	clear(w.pkPad5[:])
	copy(w.pkPad5[:n], pkSeed)
	copy(w.fbuf[:sha256BlockLen], w.pkPad2[:])
	w.skSeed = skSeed
	return w
}

// putWorker wipes ALL secret-dependent and scratch buffers (SC-13 / CRIT-02),
// including Go sha256/sha512 partial-block buffers (d.x) and full slice capacities,
// before returning w to workerPool.
func putWorker(w *worker) {
	w.skSeed = nil
	ct.WipeBytes(w.pkPad2[:])
	ct.WipeBytes(w.pkPad5[:])
	ct.WipeBytes(w.fbuf[:])
	ct.WipeBytes(w.adrsc[:])
	ct.WipeBytes(w.sum256[:])
	ct.WipeBytes(w.sum512[:])
	ct.WipeBytes(w.node[:])
	ct.WipeBytes(w.wots[:cap(w.wots)])
	ct.WipeBytes(w.nodes[:cap(w.nodes)])
	ct.WipeBytes(w.roots[:cap(w.roots)])
	ct.WipeBytes(w.dig[:cap(w.dig)])
	ct.WipeUint32(w.digits[:cap(w.digits)])
	ct.WipeHash(w.h256)
	ct.WipeHash(w.h512)
	workerPool.Put(w)
}

// fHash implements FIPS 205 §11.2.2 F(PK.seed, ADRS, M1):
// Trunc_n(SHA-256(PK.seed || 0^{64-n} || ADRS^c || M1)).
func (w *worker) fHash(out []byte, n int, a *adrs, m1 []byte) {
	buf := w.fbuf[:sha256BlockLen+22+n]
	a.compress(buf[sha256BlockLen : sha256BlockLen+22])
	copy(buf[sha256BlockLen+22:], m1)
	w.h256.Reset()
	_, _ = w.h256.Write(buf)
	w.h256.Sum(w.sum256[:0])
	copy(out, w.sum256[:n])
}

// prf implements FIPS 205 §11.2.2 PRF(PK.seed, SK.seed, ADRS):
// Trunc_n(SHA-256(PK.seed || 0^{64-n} || ADRS^c || SK.seed)).
func (w *worker) prf(out []byte, n int, a *adrs) {
	buf := w.fbuf[:sha256BlockLen+22+n]
	a.compress(buf[sha256BlockLen : sha256BlockLen+22])
	copy(buf[sha256BlockLen+22:], w.skSeed)
	w.h256.Reset()
	_, _ = w.h256.Write(buf)
	w.h256.Sum(w.sum256[:0])
	copy(out, w.sum256[:n])
}

// hOrT implements FIPS 205 §11.2.2 H and T_l for Cat 3 & 5 (n ∈ {24, 32}):
// Trunc_n(SHA-512(PK.seed || 0^{128-n} || ADRS^c || m1 || m2)).
func (w *worker) hOrT(out []byte, n int, a *adrs, m1, m2 []byte) {
	a.compress(w.adrsc[:])
	w.h512.Reset()
	_, _ = w.h512.Write(w.pkPad5[:])
	_, _ = w.h512.Write(w.adrsc[:])
	_, _ = w.h512.Write(m1)
	if m2 != nil {
		_, _ = w.h512.Write(m2)
	}
	w.h512.Sum(w.sum512[:0])
	copy(out, w.sum512[:n])
}

// chain applies F steps times in place (FIPS 205 Algorithm 5).
func (w *worker) chain(x []byte, n int, a *adrs, start, steps int, store []byte) {
	buf := w.fbuf[:sha256BlockLen+22+n]
	a.compress(buf[sha256BlockLen : sha256BlockLen+22])
	val := buf[sha256BlockLen+22:]
	copy(val, x)
	if store != nil {
		copy(store[:n], val)
	}
	for j := 0; j < steps; j++ {
		binary.BigEndian.PutUint32(buf[sha256BlockLen+18:sha256BlockLen+22], uint32(start+j))
		w.h256.Reset()
		_, _ = w.h256.Write(buf)
		w.h256.Sum(w.sum256[:0])
		copy(val, w.sum256[:n])
		if store != nil {
			copy(store[(j+1)*n:(j+2)*n], val)
		}
	}
	copy(x, val)
}

// prfMsg implements FIPS 205 §11.2.2 PRF_msg for Cat 3 & 5:
// Trunc_n(HMAC-SHA-512(SK.prf, opt_rand || pre || msg)) using wipeable stack pads.
func prfMsg(out, skPRF, optRand, pre, msg []byte) {
	var ipad [sha512BlockLen]byte
	var opad [sha512BlockLen]byte
	copy(ipad[:], skPRF)
	copy(opad[:], skPRF)
	for i := range ipad {
		ipad[i] ^= 0x36
		opad[i] ^= 0x5c
	}
	var inner [64]byte
	h := sha512.New()
	_, _ = h.Write(ipad[:])
	_, _ = h.Write(optRand)
	_, _ = h.Write(pre)
	_, _ = h.Write(msg)
	h.Sum(inner[:0])

	var outer [64]byte
	h.Reset()
	_, _ = h.Write(opad[:])
	_, _ = h.Write(inner[:])
	h.Sum(outer[:0])
	copy(out, outer[:len(out)])

	ct.WipeHash(h)
	ct.WipeBytes(ipad[:])
	ct.WipeBytes(opad[:])
	ct.WipeBytes(inner[:])
	ct.WipeBytes(outer[:])
}

// hMsg implements FIPS 205 §11.2.2 H_msg for Cat 3 & 5:
// MGF1-SHA-512(R || PK.seed || SHA-512(R || PK.seed || PK.root || pre || msg), m).
func hMsg(out, r, pkSeed, pkRoot, pre, msg []byte) {
	var inner [64]byte
	h := sha512.New()
	_, _ = h.Write(r)
	_, _ = h.Write(pkSeed)
	_, _ = h.Write(pkRoot)
	_, _ = h.Write(pre)
	_, _ = h.Write(msg)
	h.Sum(inner[:0])

	// MGF1-SHA-512: since m <= 49 < 64, a single counter=0 block suffices,
	// written generally for safety.
	var ctr [4]byte
	var blk [64]byte
	pos := 0
	for c := uint32(0); pos < len(out); c++ {
		binary.BigEndian.PutUint32(ctr[:], c)
		h.Reset()
		_, _ = h.Write(r)
		_, _ = h.Write(pkSeed)
		_, _ = h.Write(inner[:])
		_, _ = h.Write(ctr[:])
		h.Sum(blk[:0])
		pos += copy(out[pos:], blk[:])
	}
	ct.WipeHash(h)
	ct.WipeBytes(inner[:])
	ct.WipeBytes(blk[:])
}

// ---------------------------------------------------------------------------
// base_2b, WOTS+, XMSS, FORS (FIPS 205 §4.4, §5, §6, §8)
// ---------------------------------------------------------------------------

func base2bInto(out []uint32, x []byte, b int) {
	in := 0
	bits := 0
	var total uint64
	for i := range out {
		for bits < b {
			total = total<<8 | uint64(x[in])
			in++
			bits += 8
		}
		bits -= b
		out[i] = uint32(total>>uint(bits)) & ((1 << uint(b)) - 1)
	}
}

func (ps *params) wotsDigits(m []byte, out []uint32) {
	msg := out[:ps.len1]
	base2bInto(msg, m, ps.LgW)
	csum := 0
	for _, d := range msg {
		csum += ps.w - 1 - int(d)
	}
	csum <<= uint((8 - (ps.len2*ps.LgW)%8) % 8)
	csumBytes := (ps.len2*ps.LgW + 7) / 8
	var cb [8]byte
	for i := csumBytes - 1; i >= 0; i-- {
		cb[i] = byte(csum)
		csum >>= 8
	}
	base2bInto(out[ps.len1:ps.wlen], cb[:csumBytes], ps.LgW)
}

func (w *worker) wotsPKGen(ps *params, a *adrs, kp uint32, out, chains []byte) {
	n := ps.N
	sk, ch, pk := *a, *a, *a
	sk.setType(adrsWOTSPRF)
	sk.setKeyPair(kp)
	ch.setType(adrsWOTSHash)
	ch.setKeyPair(kp)
	pk.setType(adrsWOTSPK)
	pk.setKeyPair(kp)
	tmp := w.wots[:ps.wlen*n]
	stride := ps.w * n
	for i := 0; i < ps.wlen; i++ {
		x := tmp[i*n : (i+1)*n]
		sk.setChain(uint32(i))
		w.prf(x, n, &sk)
		ch.setChain(uint32(i))
		var st []byte
		if chains != nil {
			st = chains[i*stride : (i+1)*stride]
		}
		w.chain(x, n, &ch, 0, ps.w-1, st)
	}
	w.hOrT(out, n, &pk, tmp, nil)
}

func (ps *params) wotsSigFromChains(chains, m, sig []byte, digits []uint32) {
	n := ps.N
	ps.wotsDigits(m, digits)
	for i := 0; i < ps.wlen; i++ {
		off := (i*ps.w + int(digits[i])) * n
		copy(sig[i*n:(i+1)*n], chains[off:off+n])
	}
}

func (w *worker) wotsPKFromSig(ps *params, a *adrs, kp uint32, sig, m, out []byte) {
	n := ps.N
	digits := w.digits[:ps.wlen]
	ps.wotsDigits(m, digits)
	ch, pk := *a, *a
	ch.setType(adrsWOTSHash)
	ch.setKeyPair(kp)
	pk.setType(adrsWOTSPK)
	pk.setKeyPair(kp)
	tmp := w.wots[:ps.wlen*n]
	for i := 0; i < ps.wlen; i++ {
		x := tmp[i*n : (i+1)*n]
		copy(x, sig[i*n:(i+1)*n])
		ch.setChain(uint32(i))
		d := int(digits[i])
		w.chain(x, n, &ch, d, ps.w-1-d, nil)
	}
	w.hOrT(out, n, &pk, tmp, nil)
}

func (w *worker) xmssTree(ps *params, a *adrs, nodes []byte, idx uint32, auth, root []byte) {
	n := ps.N
	t := *a
	t.setType(adrsTree)
	cnt := ps.leaves
	for z := 0; z < ps.hp; z++ {
		if auth != nil {
			s := int((idx >> uint(z)) ^ 1)
			copy(auth[z*n:(z+1)*n], nodes[s*n:(s+1)*n])
		}
		t.setTreeHeight(uint32(z + 1))
		for i := 0; i < cnt/2; i++ {
			t.setTreeIndex(uint32(i))
			w.hOrT(nodes[i*n:(i+1)*n], n, &t, nodes[2*i*n:(2*i+1)*n], nodes[(2*i+1)*n:(2*i+2)*n])
		}
		cnt /= 2
	}
	copy(root, nodes[:n])
}

func (w *worker) xmssPKFromSig(ps *params, a *adrs, idx uint32, sig, m, out []byte) {
	n := ps.N
	w.wotsPKFromSig(ps, a, idx, sig[:ps.wlen*n], m, out)
	auth := sig[ps.wlen*n:]
	t := *a
	t.setType(adrsTree)
	ti := idx
	for k := 0; k < ps.hp; k++ {
		t.setTreeHeight(uint32(k + 1))
		ak := auth[k*n : (k+1)*n]
		ti >>= 1
		t.setTreeIndex(ti)
		if (idx>>uint(k))&1 == 0 {
			w.hOrT(out, n, &t, out, ak)
		} else {
			w.hOrT(out, n, &t, ak, out)
		}
	}
}

func (w *worker) forsTree(ps *params, a *adrs, kp uint32, t int, idx uint32, sig, root []byte) {
	n := ps.N
	sk, f := *a, *a
	sk.setType(adrsFORSPRF)
	sk.setKeyPair(kp)
	f.setType(adrsFORSTree)
	f.setKeyPair(kp)
	nodes := w.nodes[:ps.fleafs*n]
	base := uint32(t) << uint(ps.A)
	for i := 0; i < ps.fleafs; i++ {
		x := nodes[i*n : (i+1)*n]
		sk.setTreeIndex(base + uint32(i))
		w.prf(x, n, &sk)
		if uint32(i) == idx {
			copy(sig[:n], x)
		}
		f.setTreeIndex(base + uint32(i))
		w.fHash(x, n, &f, x)
	}
	cnt := ps.fleafs
	for z := 0; z < ps.A; z++ {
		s := int((idx >> uint(z)) ^ 1)
		copy(sig[(z+1)*n:(z+2)*n], nodes[s*n:(s+1)*n])
		f.setTreeHeight(uint32(z + 1))
		zbase := uint32(t) << uint(ps.A-z-1)
		for i := 0; i < cnt/2; i++ {
			f.setTreeIndex(zbase + uint32(i))
			w.hOrT(nodes[i*n:(i+1)*n], n, &f, nodes[2*i*n:(2*i+1)*n], nodes[(2*i+1)*n:(2*i+2)*n])
		}
		cnt /= 2
	}
	copy(root, nodes[:n])
}

func (w *worker) forsPKFromSig(ps *params, a *adrs, kp uint32, sig, md, out []byte) {
	n := ps.N
	indices := w.digits[:ps.K]
	base2bInto(indices, md, ps.A)
	f, pk := *a, *a
	f.setType(adrsFORSTree)
	f.setKeyPair(kp)
	pk.setType(adrsFORSRoots)
	pk.setKeyPair(kp)
	roots := w.roots[:ps.K*n]
	node := w.node[:n]
	blk := (ps.A + 1) * n
	for i := 0; i < ps.K; i++ {
		s := sig[i*blk : (i+1)*blk]
		ti := uint32(i)<<uint(ps.A) + indices[i]
		f.setTreeHeight(0)
		f.setTreeIndex(ti)
		w.fHash(node, n, &f, s[:n])
		for j := 0; j < ps.A; j++ {
			aj := s[(j+1)*n : (j+2)*n]
			f.setTreeHeight(uint32(j + 1))
			ti >>= 1
			f.setTreeIndex(ti)
			if (indices[i]>>uint(j))&1 == 0 {
				w.hOrT(node, n, &f, node, aj)
			} else {
				w.hOrT(node, n, &f, aj, node)
			}
		}
		copy(roots[i*n:(i+1)*n], node)
	}
	w.hOrT(out, n, &pk, roots, nil)
}

func (ps *params) splitDigest(digest []byte) (md []byte, idxTree uint64, idxLeaf uint32) {
	ka := (ps.K*ps.A + 7) / 8
	ht := (ps.H - ps.hp + 7) / 8
	hl := (ps.hp + 7) / 8
	md = digest[:ka]
	for _, b := range digest[ka : ka+ht] {
		idxTree = idxTree<<8 | uint64(b)
	}
	if bits := ps.H - ps.hp; bits < 64 {
		idxTree &= (uint64(1) << uint(bits)) - 1
	}
	for _, b := range digest[ka+ht : ka+ht+hl] {
		idxLeaf = idxLeaf<<8 | uint32(b)
	}
	idxLeaf &= (uint32(1) << uint(ps.hp)) - 1
	return md, idxTree, idxLeaf
}

var activeHelpers atomic.Int64

// run executes jobs in parallel with defer putWorker and defer recover() (SC-13),
// bounding total process-wide helper goroutines dynamically against
// max(0, runtime.GOMAXPROCS(0)-1) so concurrent Sign or LoadSignKey calls never
// trigger goroutine/memory fanout and always respect runtime GOMAXPROCS changes.
func (ps *params) run(nJobs, nw int, pkSeed, skSeed []byte, job func(w *worker, j int)) (retErr error) {
	nw = min(nw, nJobs)
	runSingle := func() (err error) {
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("slhdsa: worker panic: %v", r)
			}
		}()
		w := getWorker(ps, pkSeed, skSeed)
		defer putWorker(w)
		for j := 0; j < nJobs; j++ {
			job(w, j)
		}
		return nil
	}
	if nw <= 1 {
		return runSingle()
	}
	// Acquire up to nw-1 helper slots non-blockingly against the current
	// runtime.GOMAXPROCS(0)-1 budget so concurrent calls share CPU without
	// deadlock or unbounded pool expansion.
	limit := int64(max(0, runtime.GOMAXPROCS(0)-1))
	helpers := 0
	for helpers < nw-1 {
		cur := activeHelpers.Load()
		if cur >= limit {
			break
		}
		if activeHelpers.CompareAndSwap(cur, cur+1) {
			helpers++
		}
	}
	if helpers == 0 {
		return runSingle()
	}
	var next atomic.Int64
	var panicFlag atomic.Bool
	body := func() {
		defer func() {
			if recover() != nil {
				panicFlag.Store(true)
			}
		}()
		w := getWorker(ps, pkSeed, skSeed)
		defer putWorker(w)
		for {
			j := int(next.Add(1) - 1)
			if j >= nJobs {
				break
			}
			job(w, j)
		}
	}
	var wg sync.WaitGroup
	wg.Add(helpers)
	defer func() {
		wg.Wait()
		if retErr == nil && panicFlag.Load() {
			retErr = errors.New("slhdsa: worker panic")
		}
	}()
	for i := 0; i < helpers; i++ {
		go func() {
			defer func() {
				activeHelpers.Add(-1)
				wg.Done()
			}()
			body()
		}()
	}
	body()
	return nil
}

// ---------------------------------------------------------------------------
// FIPS 205 Internal & Pure External Interfaces
// ---------------------------------------------------------------------------

// KeyGenInternal implements FIPS 205 Algorithm 18 (slh_keygen_internal).
// seed must be exactly 3*n bytes: SK.seed[n] || SK.prf[n] || PK.seed[n].
func KeyGenInternal(p ParamSet, seed []byte) (pk []byte, sk *SecretKey, err error) {
	ps, err := compileParams(p)
	if err != nil {
		return nil, nil, err
	}
	n := ps.N
	if len(seed) != 3*n {
		return nil, nil, fmt.Errorf("slhdsa: seed must be %d bytes", 3*n)
	}
	skSeed := append([]byte(nil), seed[:n]...)
	skPRF := append([]byte(nil), seed[n:2*n]...)
	pkSeed := append([]byte(nil), seed[2*n:3*n]...)

	leaves := make([]byte, ps.leaves*n)
	defer ct.WipeBytes(leaves)
	var top adrs
	top.setLayer(uint32(ps.D - 1))

	if err := ps.run(ps.leaves, runtime.GOMAXPROCS(0), pkSeed, skSeed, func(w *worker, i int) {
		a := top
		w.wotsPKGen(&ps, &a, uint32(i), leaves[i*n:(i+1)*n], nil)
	}); err != nil {
		ct.WipeBytes(skSeed)
		ct.WipeBytes(skPRF)
		return nil, nil, err
	}

	pkRoot := make([]byte, n)
	w0 := getWorker(&ps, pkSeed, skSeed)
	defer putWorker(w0)
	w0.xmssTree(&ps, &top, leaves, 0, nil, pkRoot)

	pk = make([]byte, 2*n)
	copy(pk[:n], pkSeed)
	copy(pk[n:], pkRoot)
	sk = &SecretKey{
		params: p,
		Seed:   skSeed,
		PRF:    skPRF,
		PKSeed: append([]byte(nil), pkSeed...),
		PKRoot: append([]byte(nil), pkRoot...),
	}
	return pk, sk, nil
}

func purePrefix(ctx []byte) ([]byte, error) {
	if len(ctx) > 255 {
		return nil, errors.New("slhdsa: context exceeds 255 bytes")
	}
	pre := make([]byte, 2+len(ctx))
	pre[0] = 0x00
	pre[1] = byte(len(ctx))
	copy(pre[2:], ctx)
	return pre, nil
}

// SignInternal implements FIPS 205 Algorithm 19 (slh_sign_internal).
func SignInternal(p ParamSet, sk *SecretKey, msg, addrnd []byte) ([]byte, error) {
	ps, err := compileParams(p)
	if err != nil {
		return nil, err
	}
	return ps.signCore(sk, nil, msg, addrnd, runtime.GOMAXPROCS(0))
}

// SignPure implements FIPS 205 Algorithm 22 (slh_sign) with explicit ctx and addrnd.
func SignPure(p ParamSet, sk *SecretKey, msg, ctx, addrnd []byte) ([]byte, error) {
	ps, err := compileParams(p)
	if err != nil {
		return nil, err
	}
	pre, err := purePrefix(ctx)
	if err != nil {
		return nil, err
	}
	return ps.signCore(sk, pre, msg, addrnd, runtime.GOMAXPROCS(0))
}

func (ps *params) signCore(sk *SecretKey, pre, msg, optRand []byte, nw int) ([]byte, error) {
	n := ps.N
	if sk == nil || len(sk.Seed) != n || len(sk.PRF) != n || len(sk.PKSeed) != n || len(sk.PKRoot) != n {
		return nil, errors.New("slhdsa: malformed secret key")
	}
	if len(optRand) != n {
		return nil, fmt.Errorf("slhdsa: addrnd must be %d bytes", n)
	}
	sig := make([]byte, ps.sigLen)
	r := sig[:n]
	prfMsg(r, sk.PRF, optRand, pre, msg)

	var digestBuf [64]byte // max M = 49
	digest := digestBuf[:ps.M]
	defer ct.WipeBytes(digestBuf[:])
	hMsg(digest, r, sk.PKSeed, sk.PKRoot, pre, msg)
	md, idxTree, idxLeaf := ps.splitDigest(digest)

	D, L, K := ps.D, ps.leaves, ps.K
	trees := make([]uint64, D)
	leafs := make([]uint32, D)
	mask := uint64(L) - 1
	trees[0], leafs[0] = idxTree, idxLeaf
	for j := 1; j < D; j++ {
		leafs[j] = uint32(trees[j-1] & mask)
		trees[j] = trees[j-1] >> uint(ps.hp)
	}
	forsIdx := make([]uint32, K)
	base2bInto(forsIdx, md, ps.A)

	chainLen := ps.wlen * ps.w * n
	arena := make([]byte, D*L*n+D*chainLen+D*n+K*n)
	defer ct.WipeBytes(arena)
	leaves := arena[:D*L*n]
	chains := arena[D*L*n : D*L*n+D*chainLen]
	layerRoots := arena[D*L*n+D*chainLen : D*L*n+D*chainLen+D*n]
	forsRoots := arena[D*L*n+D*chainLen+D*n:]
	layerDone := make([]atomic.Int32, D)

	forsSig := sig[n : n+ps.forsSigLen]
	htSig := sig[n+ps.forsSigLen:]
	blk := (ps.A + 1) * n

	nLeafJobs := D * L
	forsFirst := 3*ps.fleafs > ps.wlen*ps.w+1
	if err := ps.run(nLeafJobs+K, nw, sk.PKSeed, sk.Seed, func(w *worker, job int) {
		if forsFirst {
			job = (job + nLeafJobs) % (nLeafJobs + K)
		}
		if job >= nLeafJobs {
			t := job - nLeafJobs
			var a adrs
			a.setTree(idxTree)
			w.forsTree(ps, &a, idxLeaf, t, forsIdx[t], forsSig[t*blk:(t+1)*blk], forsRoots[t*n:(t+1)*n])
			return
		}
		j, i := job/L, job%L
		var a adrs
		a.setLayer(uint32(j))
		a.setTree(trees[j])
		lv := leaves[j*L*n : (j+1)*L*n]
		var st []byte
		if uint32(i) == leafs[j] {
			st = chains[j*chainLen : (j+1)*chainLen]
		}
		w.wotsPKGen(ps, &a, uint32(i), lv[i*n:(i+1)*n], st)
		if int(layerDone[j].Add(1)) == L {
			xs := htSig[j*ps.xmssSigLen : (j+1)*ps.xmssSigLen]
			w.xmssTree(ps, &a, lv, leafs[j], xs[ps.wlen*n:], layerRoots[j*n:(j+1)*n])
		}
	}); err != nil {
		ct.WipeBytes(sig)
		return nil, err
	}

	if subtle.ConstantTimeCompare(layerRoots[(D-1)*n:], sk.PKRoot) != 1 {
		ct.WipeBytes(sig)
		return nil, errors.New("slhdsa: secret key inconsistent with its public root")
	}

	w0 := getWorker(ps, sk.PKSeed, nil)
	defer putWorker(w0)
	var a adrs
	a.setTree(idxTree)
	a.setType(adrsFORSRoots)
	a.setKeyPair(idxLeaf)
	m := w0.node[:n]
	w0.hOrT(m, n, &a, forsRoots, nil)
	for j := 0; j < D; j++ {
		if j > 0 {
			m = layerRoots[(j-1)*n : j*n]
		}
		ps.wotsSigFromChains(chains[j*chainLen:(j+1)*chainLen], m, htSig[j*ps.xmssSigLen:], w0.digits)
	}
	return sig, nil
}

// VerifyInternal implements FIPS 205 Algorithm 20 (slh_verify_internal).
func VerifyInternal(p ParamSet, pk, msg, sig []byte) bool {
	ps, err := compileParams(p)
	if err != nil {
		return false
	}
	return ps.verifyCore(pk, nil, msg, sig)
}

// VerifyPure implements FIPS 205 Algorithm 24 (slh_verify) with explicit ctx.
func VerifyPure(p ParamSet, pk, msg, ctx, sig []byte) bool {
	ps, err := compileParams(p)
	if err != nil {
		return false
	}
	pre, err := purePrefix(ctx)
	if err != nil {
		return false
	}
	return ps.verifyCore(pk, pre, msg, sig)
}

func (ps *params) verifyCore(pk, pre, msg, sig []byte) bool {
	n := ps.N
	if len(pk) != 2*n || len(sig) != ps.sigLen {
		return false
	}
	pkSeed := pk[:n]
	pkRoot := pk[n:]

	w := getWorker(ps, pkSeed, nil)
	defer putWorker(w)
	r := sig[:n]
	forsSig := sig[n : n+ps.forsSigLen]
	htSig := sig[n+ps.forsSigLen:]

	digest := w.dig[:ps.M]
	hMsg(digest, r, pkSeed, pkRoot, pre, msg)
	md, idxTree, idxLeaf := ps.splitDigest(digest)

	var a adrs
	a.setTree(idxTree)
	var node [maxN]byte
	m := node[:n]
	w.forsPKFromSig(ps, &a, idxLeaf, forsSig, md, m)
	mask := uint64(ps.leaves) - 1
	for j := 0; j < ps.D; j++ {
		if j > 0 {
			idxLeaf = uint32(idxTree & mask)
			idxTree >>= uint(ps.hp)
		}
		a.setLayer(uint32(j))
		a.setTree(idxTree)
		w.xmssPKFromSig(ps, &a, idxLeaf, htSig[j*ps.xmssSigLen:(j+1)*ps.xmssSigLen], m, m)
	}
	return subtle.ConstantTimeCompare(m, pkRoot) == 1
}

// ---------------------------------------------------------------------------
// combiner.SigPrimitive Adapter
// ---------------------------------------------------------------------------

// Primitive adapts a FIPS 205 SLH-DSA-SHA2 parameter set to combiner.SigPrimitive.
type Primitive struct {
	Set ParamSet
}

func (pr Primitive) KeyGen(seed []byte) ([]byte, any, error) {
	return KeyGenInternal(pr.Set, seed)
}

func (pr Primitive) ValidatePK(pk []byte) error {
	ps, err := compileParams(pr.Set)
	if err != nil {
		return err
	}
	if len(pk) != 2*ps.N {
		return errors.New("slhdsa: invalid public key length")
	}
	return nil
}

func (pr Primitive) ValidateSig(sig []byte) error {
	ps, err := compileParams(pr.Set)
	if err != nil {
		return err
	}
	if len(sig) != ps.sigLen {
		return errors.New("slhdsa: invalid signature length")
	}
	return nil
}

func (pr Primitive) Sign(sk any, msg, ctx, rnd []byte) ([]byte, error) {
	s, ok := sk.(*SecretKey)
	if !ok || s == nil || (s.params != (ParamSet{}) && s.params != pr.Set) {
		return nil, errors.New("slhdsa: invalid secret key handle")
	}
	return SignPure(pr.Set, s, msg, ctx, rnd)
}

func (pr Primitive) Verify(pk, msg, ctx, sig []byte) bool {
	return VerifyPure(pr.Set, pk, msg, ctx, sig)
}

func (pr Primitive) WipeSK(sk any) {
	if s, ok := sk.(*SecretKey); ok {
		s.Wipe()
	}
}
