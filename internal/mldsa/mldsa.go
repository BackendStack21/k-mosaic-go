// Package mldsa implements FIPS 204 ML-DSA (Category 3: ML-DSA-65 and
// Category 5: ML-DSA-87) in pure Go with zero external dependencies.
//
// Design properties:
//   - Zero hardware division/modulo on secret values (Montgomery reduction +
//     compile-time constant Decompose / Power2Round / SampleEta).
//   - Full-scan OR-folded infinity-norm checks across all polynomial vectors
//     during signing rejection sampling (zero early-exit index leakage).
//   - Strict canonical hint decoding in signature verification.
//   - Supports both FIPS 204 pure external ML-DSA.Sign/Verify (with context
//     domain separation 0x00 || len(ctx) || ctx || M) and internal/externalMu
//     interfaces verified bit-for-bit against official NIST FIPS 204 ACVP vectors.
package mldsa

import (
	"crypto/sha3"
	"crypto/subtle"
	"errors"
	"fmt"

	"github.com/BackendStack21/k-mosaic-go/v3/internal/ct"
)

const (
	// SeedSize is the FIPS 204 KeyGen_internal seed size in bytes (32).
	SeedSize = 32
	// RndSize is the FIPS 204 Sign_internal randomness size in bytes (32).
	RndSize = 32
	// MuSize is the FIPS 204 externalMu message representative size in bytes (64).
	MuSize = 64
	// MaxContextSize is the maximum FIPS 204 pure-mode context length (255).
	MaxContextSize = 255
)

// ParamSet holds a FIPS 204 ML-DSA parameter set (ML-DSA-65 or ML-DSA-87).
type ParamSet struct {
	Name        string
	K           int
	L           int
	Eta         int32
	Tau         int
	Beta        int32
	Omega       int
	CTildeBytes int
	PKBytes     int
	SKBytes     int
	SigBytes    int
}

var (
	// MLDSA65 is FIPS 204 ML-DSA-65 (NIST Category 3).
	MLDSA65 = ParamSet{
		Name:        "ML-DSA-65",
		K:           6,
		L:           5,
		Eta:         4,
		Tau:         49,
		Beta:        196,
		Omega:       55,
		CTildeBytes: 48,
		PKBytes:     1952,
		SKBytes:     4032,
		SigBytes:    3309,
	}

	// MLDSA87 is FIPS 204 ML-DSA-87 (NIST Category 5).
	MLDSA87 = ParamSet{
		Name:        "ML-DSA-87",
		K:           8,
		L:           7,
		Eta:         2,
		Tau:         60,
		Beta:        120,
		Omega:       75,
		CTildeBytes: 64,
		PKBytes:     2592,
		SKBytes:     4896,
		SigBytes:    4627,
	}
)

func (p ParamSet) polyEtaPackedBytes() int {
	if p.Eta == 2 {
		return polyEta2PackedBytes
	}
	return polyEta4PackedBytes
}

func (p ParamSet) valid() bool {
	return (p.K == 6 && p.L == 5 && p.Eta == 4) || (p.K == 8 && p.L == 7 && p.Eta == 2)
}

// SecretKey holds a parsed/expanded FIPS 204 ML-DSA secret key with cached
// NTT-domain representations for fast signing. Call Wipe when done.
type SecretKey struct {
	params ParamSet
	rho    [32]byte
	kSeed  [32]byte
	tr     [64]byte
	s1Hat  []poly
	s2Hat  []poly
	t0Hat  []poly
	aHat   []poly // K*L matrix stored row-major: row i, col j at i*L + j
	raw    []byte // FIPS 204 serialized SK bytes (optional; populated by KeyGen/Parse)
}

// Wipe overwrites all secret key material and cached NTT polynomials and
// invalidates sk against post-wipe use.
func (sk *SecretKey) Wipe() {
	if sk == nil {
		return
	}
	ct.WipeBytes(sk.rho[:])
	ct.WipeBytes(sk.kSeed[:])
	ct.WipeBytes(sk.tr[:])
	ct.WipeBytes(sk.raw)
	for i := range sk.s1Hat {
		ct.WipeInt32(sk.s1Hat[i][:])
	}
	for i := range sk.s2Hat {
		ct.WipeInt32(sk.s2Hat[i][:])
	}
	for i := range sk.t0Hat {
		ct.WipeInt32(sk.t0Hat[i][:])
	}
	for i := range sk.aHat {
		ct.WipeInt32(sk.aHat[i][:])
	}
	sk.s1Hat = nil
	sk.s2Hat = nil
	sk.t0Hat = nil
	sk.aHat = nil
	sk.raw = nil
	sk.params = ParamSet{}
}

// Bytes returns a fresh copy of the FIPS 204 serialized secret key.
func (sk *SecretKey) Bytes() []byte {
	if sk == nil || len(sk.raw) == 0 {
		return nil
	}
	return append([]byte(nil), sk.raw...)
}

// KeyGen executes FIPS 204 Algorithm 6 (ML-DSA.KeyGen_internal) from a 32-byte seed.
func KeyGen(p ParamSet, seed []byte) ([]byte, *SecretKey, error) {
	if !p.valid() {
		return nil, nil, errors.New("mldsa: unsupported parameter set")
	}
	if len(seed) != SeedSize {
		return nil, nil, fmt.Errorf("mldsa: invalid seed length %d (want %d)", len(seed), SeedSize)
	}

	// Step 1: (rho, rho', K) = H(xi || IntegerToBytes(k,1) || IntegerToBytes(l,1), 128)
	var domainSeed [SeedSize + 2]byte
	copy(domainSeed[:SeedSize], seed)
	domainSeed[SeedSize] = byte(p.K)
	domainSeed[SeedSize+1] = byte(p.L)

	var expanded [128]byte
	xof := sha3.NewSHAKE256()
	defer xof.Reset()
	_, _ = xof.Write(domainSeed[:])
	_, _ = xof.Read(expanded[:])
	ct.WipeBytes(domainSeed[:])

	sk := &SecretKey{
		params: p,
		s1Hat:  make([]poly, p.L),
		s2Hat:  make([]poly, p.K),
		t0Hat:  make([]poly, p.K),
		aHat:   make([]poly, p.K*p.L),
	}
	copy(sk.rho[:], expanded[:32])
	var rhoPrime [64]byte
	copy(rhoPrime[:], expanded[32:96])
	copy(sk.kSeed[:], expanded[96:128])
	ct.WipeBytes(expanded[:])

	// Step 3: ExpandA
	for i := 0; i < p.K; i++ {
		for j := 0; j < p.L; j++ {
			sampleUniform(&sk.aHat[i*p.L+j], &sk.rho, byte(j), byte(i))
		}
	}

	// Step 4: ExpandS
	s1 := make([]poly, p.L)
	s2 := make([]poly, p.K)
	for r := 0; r < p.L; r++ {
		sampleEta(&s1[r], &rhoPrime, uint16(r), p.Eta)
		sk.s1Hat[r] = s1[r]
		ntt(&sk.s1Hat[r])
	}
	for r := 0; r < p.K; r++ {
		sampleEta(&s2[r], &rhoPrime, uint16(p.L+r), p.Eta)
		sk.s2Hat[r] = s2[r]
		ntt(&sk.s2Hat[r])
	}
	ct.WipeBytes(rhoPrime[:])

	// Step 5: t = INTT(A_hat * NTT(s1)) + s2
	t1 := make([]poly, p.K)
	t0 := make([]poly, p.K)
	var acc poly
	for i := 0; i < p.K; i++ {
		polyPointwiseMont(&acc, &sk.aHat[i*p.L+0], &sk.s1Hat[0])
		for j := 1; j < p.L; j++ {
			polyPointwiseMontAdd(&acc, &sk.aHat[i*p.L+j], &sk.s1Hat[j])
		}
		polyReduce(&acc)
		invNTTToMont(&acc)
		polyAdd(&acc, &acc, &s2[i])
		polyFreeze(&acc)
		for idx := 0; idx < n; idx++ {
			t1[i][idx], t0[i][idx] = power2Round(acc[idx])
		}
		sk.t0Hat[i] = t0[i]
		ntt(&sk.t0Hat[i])
	}
	ct.WipeInt32(acc[:])

	// Step 8: pk = pkEncode(rho, t1)
	pk := make([]byte, p.PKBytes)
	copy(pk[:32], sk.rho[:])
	for i := 0; i < p.K; i++ {
		packT1(pk[32+i*polyT1PackedBytes:], &t1[i])
	}

	// Step 9: tr = H(pk, 64)
	xof.Reset()
	_, _ = xof.Write(pk)
	_, _ = xof.Read(sk.tr[:])

	// Step 10: sk = skEncode(rho, K, tr, s1, s2, t0)
	sk.raw = encodeSK(p, &sk.rho, &sk.kSeed, &sk.tr, s1, s2, t0)

	for i := range s1 {
		ct.WipeInt32(s1[i][:])
	}
	for i := range s2 {
		ct.WipeInt32(s2[i][:])
	}
	for i := range t0 {
		ct.WipeInt32(t0[i][:])
	}
	return pk, sk, nil
}

func encodeSK(p ParamSet, rho, kSeed *[32]byte, tr *[64]byte, s1, s2, t0 []poly) []byte {
	out := make([]byte, p.SKBytes)
	off := 0
	copy(out[off:], rho[:])
	off += 32
	copy(out[off:], kSeed[:])
	off += 32
	copy(out[off:], tr[:])
	off += 64
	etaLen := p.polyEtaPackedBytes()
	for i := 0; i < p.L; i++ {
		packEta(out[off:], &s1[i], p.Eta)
		off += etaLen
	}
	for i := 0; i < p.K; i++ {
		packEta(out[off:], &s2[i], p.Eta)
		off += etaLen
	}
	for i := 0; i < p.K; i++ {
		packT0(out[off:], &t0[i])
		off += polyT0PackedBytes
	}
	return out
}

// ParseSecretKey decodes a FIPS 204 serialized secret key and precomputes NTT tables.
func ParseSecretKey(p ParamSet, raw []byte) (*SecretKey, error) {
	if !p.valid() {
		return nil, errors.New("mldsa: unsupported parameter set")
	}
	if len(raw) != p.SKBytes {
		return nil, fmt.Errorf("mldsa: invalid secret key length %d (want %d)", len(raw), p.SKBytes)
	}
	sk := &SecretKey{
		params: p,
		s1Hat:  make([]poly, p.L),
		s2Hat:  make([]poly, p.K),
		t0Hat:  make([]poly, p.K),
		aHat:   make([]poly, p.K*p.L),
		raw:    append([]byte(nil), raw...),
	}
	off := 0
	copy(sk.rho[:], raw[off:off+32])
	off += 32
	copy(sk.kSeed[:], raw[off:off+32])
	off += 32
	copy(sk.tr[:], raw[off:off+64])
	off += 64

	etaLen := p.polyEtaPackedBytes()
	for i := 0; i < p.L; i++ {
		if err := unpackEta(&sk.s1Hat[i], raw[off:off+etaLen], p.Eta); err != nil {
			sk.Wipe()
			return nil, err
		}
		ntt(&sk.s1Hat[i])
		off += etaLen
	}
	for i := 0; i < p.K; i++ {
		if err := unpackEta(&sk.s2Hat[i], raw[off:off+etaLen], p.Eta); err != nil {
			sk.Wipe()
			return nil, err
		}
		ntt(&sk.s2Hat[i])
		off += etaLen
	}
	for i := 0; i < p.K; i++ {
		unpackT0(&sk.t0Hat[i], raw[off:off+polyT0PackedBytes])
		ntt(&sk.t0Hat[i])
		off += polyT0PackedBytes
	}
	for i := 0; i < p.K; i++ {
		for j := 0; j < p.L; j++ {
			sampleUniform(&sk.aHat[i*p.L+j], &sk.rho, byte(j), byte(i))
		}
	}
	return sk, nil
}

// ValidatePK checks that pk has the exact canonical length for p.
func ValidatePK(p ParamSet, pk []byte) error {
	if !p.valid() {
		return errors.New("mldsa: unsupported parameter set")
	}
	if len(pk) != p.PKBytes {
		return fmt.Errorf("mldsa: invalid public key length %d (want %d)", len(pk), p.PKBytes)
	}
	return nil
}

// ValidateSig checks exact length, infinity norm bound on z, and canonical hint
// encoding of sig without inspecting any secret material.
func ValidateSig(p ParamSet, sig []byte) error {
	if !p.valid() {
		return errors.New("mldsa: unsupported parameter set")
	}
	if len(sig) != p.SigBytes {
		return fmt.Errorf("mldsa: invalid signature length %d (want %d)", len(sig), p.SigBytes)
	}
	off := p.CTildeBytes
	var z poly
	for i := 0; i < p.L; i++ {
		unpackZ(&z, sig[off:off+polyZPackedBytes])
		if polyCheckNorm(&z, gamma1-p.Beta) != 0 {
			return errors.New("mldsa: signature z exceeds infinity norm bound")
		}
		off += polyZPackedBytes
	}
	h := make([]poly, p.K)
	if !unpackHints(h, sig[off:], p.Omega) {
		return errors.New("mldsa: non-canonical signature hint encoding")
	}
	return nil
}

// Sign executes FIPS 204 Algorithm 2 (pure ML-DSA.Sign) with context ctx (len <= 255)
// and 32-byte randomness rnd (pass 32 zero bytes for deterministic mode).
func Sign(sk *SecretKey, msg, ctx, rnd []byte) ([]byte, error) {
	if sk == nil || !sk.params.valid() {
		return nil, errors.New("mldsa: nil or invalid secret key")
	}
	if len(ctx) > MaxContextSize {
		return nil, fmt.Errorf("mldsa: context length %d exceeds %d", len(ctx), MaxContextSize)
	}
	if len(rnd) != RndSize {
		return nil, fmt.Errorf("mldsa: invalid rnd length %d (want %d)", len(rnd), RndSize)
	}
	// mu = H(tr || 0x00 || len(ctx) || ctx || msg, 64)
	var mu [MuSize]byte
	xof := sha3.NewSHAKE256()
	defer xof.Reset()
	_, _ = xof.Write(sk.tr[:])
	var hdr [2]byte
	hdr[0] = 0x00
	hdr[1] = byte(len(ctx))
	_, _ = xof.Write(hdr[:])
	_, _ = xof.Write(ctx)
	_, _ = xof.Write(msg)
	_, _ = xof.Read(mu[:])
	return SignInternalMu(sk, mu[:], rnd)
}

// SignInternal executes FIPS 204 Algorithm 7 (ML-DSA.Sign_internal) over raw M'.
func SignInternal(sk *SecretKey, mPrime, rnd []byte) ([]byte, error) {
	if sk == nil || !sk.params.valid() {
		return nil, errors.New("mldsa: nil or invalid secret key")
	}
	if len(rnd) != RndSize {
		return nil, fmt.Errorf("mldsa: invalid rnd length %d (want %d)", len(rnd), RndSize)
	}
	var mu [MuSize]byte
	xof := sha3.NewSHAKE256()
	defer xof.Reset()
	_, _ = xof.Write(sk.tr[:])
	_, _ = xof.Write(mPrime)
	_, _ = xof.Read(mu[:])
	return SignInternalMu(sk, mu[:], rnd)
}

// SignInternalMu executes FIPS 204 Algorithm 7 starting from a precomputed
// 64-byte externalMu representative.
func SignInternalMu(sk *SecretKey, mu, rnd []byte) ([]byte, error) {
	if sk == nil || !sk.params.valid() {
		return nil, errors.New("mldsa: nil or invalid secret key")
	}
	if len(mu) != MuSize {
		return nil, fmt.Errorf("mldsa: invalid mu length %d (want %d)", len(mu), MuSize)
	}
	if len(rnd) != RndSize {
		return nil, fmt.Errorf("mldsa: invalid rnd length %d (want %d)", len(rnd), RndSize)
	}
	p := sk.params

	// rho'' = H(K || rnd || mu, 64)
	var rhoPP [64]byte
	defer ct.WipeBytes(rhoPP[:])
	xof := sha3.NewSHAKE256()
	defer xof.Reset()
	_, _ = xof.Write(sk.kSeed[:])
	_, _ = xof.Write(rnd)
	_, _ = xof.Write(mu)
	_, _ = xof.Read(rhoPP[:])

	y := make([]poly, p.L)
	yHat := make([]poly, p.L)
	w := make([]poly, p.K)
	w1 := make([]poly, p.K)
	z := make([]poly, p.L)
	cs2 := make([]poly, p.K)
	r0Vec := make([]poly, p.K)
	wMinusCS2 := make([]poly, p.K)
	ct0 := make([]poly, p.K)
	wMinusCS2PlusCT0 := make([]poly, p.K)
	h := make([]poly, p.K)

	defer func() {
		for i := range y {
			ct.WipeInt32(y[i][:])
			ct.WipeInt32(yHat[i][:])
			ct.WipeInt32(z[i][:])
		}
		for i := range w {
			ct.WipeInt32(w[i][:])
			ct.WipeInt32(w1[i][:])
			ct.WipeInt32(cs2[i][:])
			ct.WipeInt32(r0Vec[i][:])
			ct.WipeInt32(wMinusCS2[i][:])
			ct.WipeInt32(ct0[i][:])
			ct.WipeInt32(wMinusCS2PlusCT0[i][:])
			ct.WipeInt32(h[i][:])
		}
	}()

	w1Packed := make([]byte, p.K*polyW1PackedBytes)
	cTilde := make([]byte, p.CTildeBytes)
	defer ct.WipeBytes(w1Packed)
	defer ct.WipeBytes(cTilde)
	var c, cHat poly
	defer func() {
		ct.WipeInt32(c[:])
		ct.WipeInt32(cHat[:])
	}()

	// Bound kappa strictly below 2^16 per FIPS 204 Algorithm 7 to prevent
	// uint16 nonce wraparound and infinite-loop DoS on corrupted keys.
	for kappa := 0; kappa+p.L <= 1<<16; kappa += p.L {
		expandMask(y, &rhoPP, uint16(kappa))
		for j := 0; j < p.L; j++ {
			yHat[j] = y[j]
			ntt(&yHat[j])
		}

		// w = INTT(A_hat * yHat)
		for i := 0; i < p.K; i++ {
			polyPointwiseMont(&w[i], &sk.aHat[i*p.L+0], &yHat[0])
			for j := 1; j < p.L; j++ {
				polyPointwiseMontAdd(&w[i], &sk.aHat[i*p.L+j], &yHat[j])
			}
			polyReduce(&w[i])
			invNTTToMont(&w[i])
			polyFreeze(&w[i])
			for idx := 0; idx < n; idx++ {
				w1[i][idx] = highBits(w[i][idx])
			}
			packW1(w1Packed[i*polyW1PackedBytes:], &w1[i])
		}

		// c_tilde = H(mu || w1Encode(w1), CTildeBytes)
		xof.Reset()
		_, _ = xof.Write(mu)
		_, _ = xof.Write(w1Packed)
		_, _ = xof.Read(cTilde)

		// c = SampleInBall(c_tilde)
		sampleInBall(&c, cTilde, p.Tau)
		cHat = c
		ntt(&cHat)

		// z = y + INTT(cHat * s1Hat)
		for j := 0; j < p.L; j++ {
			polyPointwiseMont(&z[j], &cHat, &sk.s1Hat[j])
			invNTTToMont(&z[j])
			polyAdd(&z[j], &z[j], &y[j])
			polyReduce(&z[j])
		}

		// cs2 = INTT(cHat * s2Hat); r0 = LowBits(w - cs2)
		for i := 0; i < p.K; i++ {
			polyPointwiseMont(&cs2[i], &cHat, &sk.s2Hat[i])
			invNTTToMont(&cs2[i])
			polySub(&wMinusCS2[i], &w[i], &cs2[i])
			polyFreeze(&wMinusCS2[i])
			for idx := 0; idx < n; idx++ {
				_, r0Vec[i][idx] = decompose(wMinusCS2[i][idx])
			}
		}

		// ct0 = INTT(cHat * t0Hat) and h = MakeHint(-ct0, w - cs2 + ct0)
		// Computed unconditionally before checking the merged rejection flag so
		// rejected iterations do not leak which norm/hint rejection stage aborted
		// (MED-02; note FIPS 204 sampleInBall still performs variable SHAKE pulls).
		hintCount := 0
		for i := 0; i < p.K; i++ {
			polyPointwiseMont(&ct0[i], &cHat, &sk.t0Hat[i])
			invNTTToMont(&ct0[i])
			polyReduce(&ct0[i])
			polyAdd(&wMinusCS2PlusCT0[i], &wMinusCS2[i], &ct0[i])
			polyFreeze(&wMinusCS2PlusCT0[i])
			hintCount += polyMakeHint(&h[i], &wMinusCS2[i], &wMinusCS2PlusCT0[i])
		}

		// Single merged full-scan constant-time rejection check across z, r0, ct0, and hints.
		rej := polyVecCheckNorm(z, gamma1-p.Beta) |
			polyVecCheckNorm(r0Vec, gamma2-p.Beta) |
			polyVecCheckNorm(ct0, gamma2) |
			(uint32(p.Omega-hintCount) >> 31)
		if rej != 0 {
			continue
		}

		// Encode signature: c_tilde || packZ(z) || packHints(h)
		sig := make([]byte, p.SigBytes)
		off := 0
		copy(sig[off:], cTilde)
		off += p.CTildeBytes
		for j := 0; j < p.L; j++ {
			packZ(sig[off:], &z[j])
			off += polyZPackedBytes
		}
		packHints(sig[off:], h, p.Omega)
		return sig, nil
	}
	return nil, errors.New("mldsa: signing rejection limit exceeded")
}

// Verify executes FIPS 204 Algorithm 3 (pure ML-DSA.Verify) with context ctx.
func Verify(p ParamSet, pk, msg, ctx, sig []byte) bool {
	if !p.valid() || len(pk) != p.PKBytes || len(sig) != p.SigBytes || len(ctx) > MaxContextSize {
		return false
	}
	var tr [64]byte
	xof := sha3.NewSHAKE256()
	_, _ = xof.Write(pk)
	_, _ = xof.Read(tr[:])

	var mu [MuSize]byte
	xof.Reset()
	_, _ = xof.Write(tr[:])
	var hdr [2]byte
	hdr[0] = 0x00
	hdr[1] = byte(len(ctx))
	_, _ = xof.Write(hdr[:])
	_, _ = xof.Write(ctx)
	_, _ = xof.Write(msg)
	_, _ = xof.Read(mu[:])
	return VerifyInternalMu(p, pk, mu[:], sig)
}

// VerifyInternal executes FIPS 204 Algorithm 8 (ML-DSA.Verify_internal) over raw M'.
func VerifyInternal(p ParamSet, pk, mPrime, sig []byte) bool {
	if !p.valid() || len(pk) != p.PKBytes || len(sig) != p.SigBytes {
		return false
	}
	var tr [64]byte
	xof := sha3.NewSHAKE256()
	_, _ = xof.Write(pk)
	_, _ = xof.Read(tr[:])

	var mu [MuSize]byte
	xof.Reset()
	_, _ = xof.Write(tr[:])
	_, _ = xof.Write(mPrime)
	_, _ = xof.Read(mu[:])
	return VerifyInternalMu(p, pk, mu[:], sig)
}

// VerifyInternalMu executes FIPS 204 Algorithm 8 starting from a precomputed 64-byte mu.
func VerifyInternalMu(p ParamSet, pk, mu, sig []byte) bool {
	if !p.valid() || len(pk) != p.PKBytes || len(sig) != p.SigBytes || len(mu) != MuSize {
		return false
	}

	// Decode pk -> (rho, t1)
	var rho [32]byte
	copy(rho[:], pk[:32])
	t1 := make([]poly, p.K)
	for i := 0; i < p.K; i++ {
		unpackT1(&t1[i], pk[32+i*polyT1PackedBytes:])
	}

	// Decode sig -> (cTilde, z, h) with strict canonical hint check and norm check
	cTilde := sig[:p.CTildeBytes]
	z := make([]poly, p.L)
	off := p.CTildeBytes
	for j := 0; j < p.L; j++ {
		unpackZ(&z[j], sig[off:off+polyZPackedBytes])
		off += polyZPackedBytes
	}
	if polyVecCheckNorm(z, gamma1-p.Beta) != 0 {
		return false
	}
	h := make([]poly, p.K)
	if !unpackHints(h, sig[off:], p.Omega) {
		return false
	}

	// Sample c and transform to NTT
	var cHat poly
	sampleInBall(&cHat, cTilde, p.Tau)
	ntt(&cHat)

	// Transform z to NTT
	for j := 0; j < p.L; j++ {
		ntt(&z[j])
	}

	// Compute w'_approx = INTT(A_hat * zHat - cHat * NTT(t1 * 2^d)) row by row
	w1Packed := make([]byte, p.K*polyW1PackedBytes)
	var aij, acc, ct1, w1Row poly
	for i := 0; i < p.K; i++ {
		sampleUniform(&aij, &rho, 0, byte(i))
		polyPointwiseMont(&acc, &aij, &z[0])
		for j := 1; j < p.L; j++ {
			sampleUniform(&aij, &rho, byte(j), byte(i))
			polyPointwiseMontAdd(&acc, &aij, &z[j])
		}
		polyShiftL(&t1[i])
		ntt(&t1[i])
		polyPointwiseMont(&ct1, &cHat, &t1[i])
		polySub(&acc, &acc, &ct1)
		polyReduce(&acc)
		invNTTToMont(&acc)
		polyFreeze(&acc)

		for idx := 0; idx < n; idx++ {
			w1Row[idx] = useHint(h[i][idx], acc[idx])
		}
		packW1(w1Packed[i*polyW1PackedBytes:], &w1Row)
	}

	// c_tilde' = H(mu || w1Encode(w1'), CTildeBytes)
	cTildePrime := make([]byte, p.CTildeBytes)
	xof := sha3.NewSHAKE256()
	_, _ = xof.Write(mu)
	_, _ = xof.Write(w1Packed)
	_, _ = xof.Read(cTildePrime)

	return subtle.ConstantTimeCompare(cTilde, cTildePrime) == 1
}

// Primitive adapts a FIPS 204 ML-DSA parameter set to combiner.SigPrimitive.
type Primitive struct {
	Params ParamSet
}

func (pr Primitive) KeyGen(seed []byte) ([]byte, any, error) {
	return KeyGen(pr.Params, seed)
}

func (pr Primitive) ValidatePK(pk []byte) error {
	return ValidatePK(pr.Params, pk)
}

func (pr Primitive) ValidateSig(sig []byte) error {
	return ValidateSig(pr.Params, sig)
}

func (pr Primitive) Sign(sk any, msg, ctx, rnd []byte) ([]byte, error) {
	k, ok := sk.(*SecretKey)
	if !ok || k == nil || k.params != pr.Params {
		return nil, errors.New("mldsa: invalid secret key handle")
	}
	return Sign(k, msg, ctx, rnd)
}

func (pr Primitive) Verify(pk, msg, ctx, sig []byte) bool {
	return Verify(pr.Params, pk, msg, ctx, sig)
}

func (pr Primitive) WipeSK(sk any) {
	if k, ok := sk.(*SecretKey); ok && k != nil {
		k.Wipe()
	}
}
