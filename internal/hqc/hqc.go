// Package hqc implements HQC-192 (NIST Category 3) and HQC-256 (NIST Category 5)
// pinned to the PQClean / Round-4 salted Fujisaki-Okamoto specification
// (hqc-submission_2023-04-30 / v2024-02-23, SEED_BYTES=40, SALT_SIZE_BYTES=16,
// SHARED_SECRET_BYTES=64), verified bit-for-bit against official PQClean
// nistkat-sha256 vectors in kat_test.go.
//
// Security properties:
//   - Zero hardware division/modulo on secrets (constant-time Barrett reduction
//     for fixed-weight sampling per ePrint 2021/1631 Algorithm 5).
//   - Thomas Pornin 4-bit-spaced 64x64 carryless multiplication in Karatsuba
//     ring multiply (zero DIV, zero variable shifts, zero secret table lookups;
//     assumes constant-time 64-bit integer MUL).
//   - 6-stage constant-time bit-barrel single-bit mask construction.
//   - Strict canonical public-key and ciphertext validation rejecting non-zero
//     unused trailing padding bits before decapsulation.
//   - Constant-time implicit rejection (salted HHK/FO transform) and secret wiping.
package hqc

import (
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/BackendStack21/k-mosaic-go/v3/internal/ct"
)

const (
	// SeedSize is the HQC seed length in bytes (40).
	SeedSize = 40
	// SaltSize is the HQC FO salt length in bytes (16).
	SaltSize = 16
	// SharedSecretSize is the HQC shared secret length in bytes (64).
	SharedSecretSize = 64

	domainPRNG         = 1
	domainSeedExpander = 2
	domainG            = 3
	domainK            = 4
)

// ParamSet holds an HQC parameter set (HQC-192 or HQC-256).
type ParamSet struct {
	Name             string
	N                int
	N1               int
	N2               int
	N1N2             int
	Omega            int
	OmegaE           int
	OmegaR           int
	K                int
	Delta            int
	G                int
	VecNSizeBytes    int
	VecN1N2SizeBytes int
	VecNSize64       int
	VecN1N2Size64    int
	RedMask          uint64
	LastByteMask     byte
	PKBytes          int
	SKBytes          int
	CTBytes          int
	RSPoly           []uint16
	mVal             []uint32 // precomputed floor(2^32 / (N - i)) for i = 0..OmegaR-1
}

var (
	// HQC192 is NIST Category 3 HQC-192 (pinned PQClean / v2024-02-23).
	HQC192 = &ParamSet{
		Name:             "HQC-192",
		N:                35851,
		N1:               56,
		N2:               640,
		N1N2:             35840,
		Omega:            100,
		OmegaE:           114,
		OmegaR:           114,
		K:                24,
		Delta:            16,
		G:                33,
		VecNSizeBytes:    4482,
		VecN1N2SizeBytes: 4480,
		VecNSize64:       561,
		VecN1N2Size64:    560,
		RedMask:          0x7ff,
		LastByteMask:     0x07, // 35851 % 8 = 3 valid bits
		PKBytes:          4522,
		SKBytes:          4586,
		CTBytes:          8978,
		RSPoly: []uint16{
			45, 216, 239, 24, 253, 104, 27, 40, 107, 50, 163, 210, 227, 134, 224, 158,
			119, 13, 158, 1, 238, 164, 82, 43, 15, 232, 246, 142, 50, 189, 29, 232, 1,
		},
	}

	// HQC256 is NIST Category 5 HQC-256 (pinned PQClean / v2024-02-23).
	HQC256 = &ParamSet{
		Name:             "HQC-256",
		N:                57637,
		N1:               90,
		N2:               640,
		N1N2:             57600,
		Omega:            131,
		OmegaE:           149,
		OmegaR:           149,
		K:                32,
		Delta:            29,
		G:                59,
		VecNSizeBytes:    7205,
		VecN1N2SizeBytes: 7200,
		VecNSize64:       901,
		VecN1N2Size64:    900,
		RedMask:          0x1fffffffff,
		LastByteMask:     0x1f, // 57637 % 8 = 5 valid bits
		PKBytes:          7245,
		SKBytes:          7317,
		CTBytes:          14421,
		RSPoly: []uint16{
			49, 167, 49, 39, 200, 121, 124, 91, 240, 63, 148, 71, 150, 123, 87, 101,
			32, 215, 159, 71, 201, 115, 97, 210, 186, 183, 141, 217, 123, 12, 31, 243,
			180, 219, 152, 239, 99, 141, 4, 246, 191, 144, 8, 232, 47, 27, 141, 178,
			130, 64, 124, 47, 39, 188, 216, 48, 199, 187, 1,
		},
	}
)

func init() {
	for _, p := range []*ParamSet{HQC192, HQC256} {
		p.mVal = make([]uint32, p.OmegaR)
		for i := 0; i < p.OmegaR; i++ {
			p.mVal[i] = uint32((uint64(1) << 32) / uint64(p.N-i))
		}
	}
}

func (p *ParamSet) valid() bool {
	return p == HQC192 || p == HQC256
}

// SecretKey holds a parsed/expanded HQC secret key with cached vectors x, y, h, s
// to accelerate Decaps without re-expanding SHAKE256 on every call. Call Wipe when done.
type SecretKey struct {
	params *ParamSet
	skSeed [SeedSize]byte
	sigma  []byte
	pk     []byte
	x      []uint64
	y      []uint64
	h      []uint64
	s      []uint64
	raw    []byte
}

// Wipe overwrites all secret material in sk and invalidates it against reuse.
func (sk *SecretKey) Wipe() {
	if sk == nil {
		return
	}
	ct.WipeBytes(sk.skSeed[:])
	ct.WipeBytes(sk.sigma)
	ct.WipeBytes(sk.pk)
	ct.WipeBytes(sk.raw)
	ct.WipeUint64(sk.x)
	ct.WipeUint64(sk.y)
	ct.WipeUint64(sk.h)
	ct.WipeUint64(sk.s)
	sk.sigma = nil
	sk.pk = nil
	sk.raw = nil
	sk.x = nil
	sk.y = nil
	sk.h = nil
	sk.s = nil
	sk.params = nil
}

// Bytes returns a fresh copy of the serialized PQClean HQC secret key.
func (sk *SecretKey) Bytes() []byte {
	if sk == nil || len(sk.raw) == 0 {
		return nil
	}
	return append([]byte(nil), sk.raw...)
}

// seedExpander implements PQClean's 8-byte-aligned SHAKE256 seed expander.
type seedExpander struct {
	xof *sha3.SHAKE
}

func newSeedExpander(seed []byte) *seedExpander {
	xof := sha3.NewSHAKE256()
	_, _ = xof.Write(seed)
	var dom [1]byte
	dom[0] = domainSeedExpander
	_, _ = xof.Write(dom[:])
	return &seedExpander{xof: xof}
}

func (se *seedExpander) squeeze(out []byte) {
	rem := len(out) & 7
	mainLen := len(out) - rem
	if mainLen > 0 {
		_, _ = se.xof.Read(out[:mainLen])
	}
	if rem != 0 {
		var tmp [8]byte
		_, _ = se.xof.Read(tmp[:])
		copy(out[mainLen:], tmp[:rem])
		ct.WipeBytes(tmp[:])
	}
}

func (se *seedExpander) reset() {
	if se != nil && se.xof != nil {
		se.xof.Reset()
	}
}

func shake256DS(out, in []byte, domain byte) {
	xof := sha3.NewSHAKE256()
	_, _ = xof.Write(in)
	var dom [1]byte
	dom[0] = domain
	_, _ = xof.Write(dom[:])
	_, _ = xof.Read(out)
	xof.Reset()
}

func load8Arr(out64 []uint64, in8 []byte) {
	clear(out64)
	full := len(in8) / 8
	if full > len(out64) {
		full = len(out64)
	}
	for i := 0; i < full; i++ {
		out64[i] = binary.LittleEndian.Uint64(in8[8*i:])
	}
	rem := len(in8) - 8*full
	if rem > 0 && full < len(out64) {
		var v uint64
		for i := rem - 1; i >= 0; i-- {
			v = (v << 8) | uint64(in8[8*full+i])
		}
		out64[full] = v
	}
}

func store8Arr(out8 []byte, in64 []uint64) {
	full := len(out8) / 8
	for i := 0; i < full; i++ {
		binary.LittleEndian.PutUint64(out8[8*i:], in64[i])
	}
	rem := len(out8) - 8*full
	if rem > 0 && full < len(in64) {
		v := in64[full]
		for i := 0; i < rem; i++ {
			out8[8*full+i] = byte(v)
			v >>= 8
		}
	}
}

// compareU32 returns 1 iff v1 == v2, else 0 (constant time).
func compareU32(v1, v2 uint32) uint32 {
	return 1 ^ (((v1 - v2) | (v2 - v1)) >> 31)
}

// singleBitMask64 returns uint64(1) << (pos & 63) using a 6-stage constant-time
// bit-barrel shifter with compile-time constant shift amounts.
func singleBitMask64(pos uint32) uint64 {
	x := uint64(1)
	m0 := uint64(0) - uint64((pos>>0)&1)
	x = (x & ^m0) | ((x << 1) & m0)
	m1 := uint64(0) - uint64((pos>>1)&1)
	x = (x & ^m1) | ((x << 2) & m1)
	m2 := uint64(0) - uint64((pos>>2)&1)
	x = (x & ^m2) | ((x << 4) & m2)
	m3 := uint64(0) - uint64((pos>>3)&1)
	x = (x & ^m3) | ((x << 8) & m3)
	m4 := uint64(0) - uint64((pos>>4)&1)
	x = (x & ^m4) | ((x << 16) & m4)
	m5 := uint64(0) - uint64((pos>>5)&1)
	x = (x & ^m5) | ((x << 32) & m5)
	return x
}

func condSub32(r, n uint32) uint32 {
	r -= n
	mask := uint32(0) - (r >> 31)
	return r + (n & mask)
}

func reduceFixedWeight(p *ParamSet, a uint32, i int) uint32 {
	q := uint32((uint64(a) * uint64(p.mVal[i])) >> 32)
	n := uint32(p.N - i)
	r := a - q*n
	return condSub32(r, n)
}

// vectSetRandomFixedWeight samples a binary vector of exact Hamming weight
// using constant-time Algorithm 5 (ePrint 2021/1631), matching PQClean bit-for-bit.
func vectSetRandomFixedWeight(p *ParamSet, se *seedExpander, v []uint64, weight int) {
	clear(v[:p.VecNSize64])
	var randBytes [4 * 149]byte // max OmegaR = 149
	var support [149]uint32
	var indexTab [149]uint32
	var bitTab [149]uint64

	se.squeeze(randBytes[:4*weight])
	for i := 0; i < weight; i++ {
		raw := binary.LittleEndian.Uint32(randBytes[4*i:])
		support[i] = uint32(i) + reduceFixedWeight(p, raw, i)
	}

	for i := weight - 1; i > 0; {
		i--
		var found uint32
		for j := i + 1; j < weight; j++ {
			found |= compareU32(support[j], support[i])
		}
		mask32 := uint32(0) - found
		support[i] = (mask32 & uint32(i)) ^ (^mask32 & support[i])
	}

	for i := 0; i < weight; i++ {
		indexTab[i] = support[i] >> 6
		bitTab[i] = singleBitMask64(support[i] & 0x3F)
	}

	nw := p.VecNSize64
	for i := 0; i < nw; i++ {
		var val uint64
		ui := uint32(i)
		for j := 0; j < weight; j++ {
			tmp := ui - indexTab[j]
			eq := 1 ^ ((tmp | (0 - tmp)) >> 31)
			mask64 := uint64(0) - uint64(eq)
			val |= bitTab[j] & mask64
		}
		v[i] = val
	}

	ct.WipeBytes(randBytes[:])
	ct.WipeUint32(support[:])
	ct.WipeUint32(indexTab[:])
	ct.WipeUint64(bitTab[:])
}

func vectSetRandom(p *ParamSet, se *seedExpander, v []uint64) {
	buf := make([]byte, p.VecNSizeBytes)
	se.squeeze(buf)
	load8Arr(v[:p.VecNSize64], buf)
	v[p.VecNSize64-1] &= p.RedMask
}

func vectAdd(out, a, b []uint64) {
	for i := range out {
		out[i] = a[i] ^ b[i]
	}
}

func vectResizeToN(p *ParamSet, dst, src []uint64) {
	clear(dst[:p.VecNSize64])
	copy(dst[:p.VecN1N2Size64], src[:p.VecN1N2Size64])
}

func vectResizeToN1N2(p *ParamSet, dst, src []uint64) {
	// Both HQC-192 (35840) and HQC-256 (57600) have N1N2 divisible by 64.
	copy(dst[:p.VecN1N2Size64], src[:p.VecN1N2Size64])
}

func codeEncode(p *ParamSet, em []uint64, m []byte) {
	var tmp [90]byte // max N1 = 90
	defer ct.WipeBytes(tmp[:])
	rsEncode(p, tmp[:p.N1], m)
	rmEncode(em[:p.VecN1N2Size64], tmp[:p.N1])
}

func codeDecode(p *ParamSet, m []byte, em []uint64) {
	var tmp [90]byte
	defer ct.WipeBytes(tmp[:])
	rmDecode(tmp[:p.N1], em[:p.VecN1N2Size64])
	rsDecode(p, m, tmp[:p.N1])
}

// KeyGen deterministically generates an HQC keypair from a 40-byte seed
// (for kMOSAIC v3 seed-based key derivation), binding the parameter set
// explicitly into the XOF domain separator (HIGH-02).
func KeyGen(p *ParamSet, seed []byte) ([]byte, *SecretKey, error) {
	if !p.valid() {
		return nil, nil, errors.New("hqc: unsupported parameter set")
	}
	if len(seed) != SeedSize {
		return nil, nil, fmt.Errorf("hqc: invalid seed length %d (want %d)", len(seed), SeedSize)
	}
	xof := sha3.NewSHAKE256()
	defer xof.Reset()
	_, _ = xof.Write(seed)
	_, _ = xof.Write([]byte("KMOS3-HQC-KG-v1\x00"))
	_, _ = xof.Write([]byte(p.Name))

	var skSeed [SeedSize]byte
	sigma := make([]byte, p.K)
	var pkSeed [SeedSize]byte
	_, _ = xof.Read(skSeed[:])
	_, _ = xof.Read(sigma)
	_, _ = xof.Read(pkSeed[:])
	defer ct.WipeBytes(skSeed[:])
	defer ct.WipeBytes(sigma)

	return keyGenFromParts(p, skSeed[:], sigma, pkSeed[:])
}

// keyGenFromRNG matches PQClean's crypto_kem_keypair RNG consumption order exactly.
func keyGenFromRNG(p *ParamSet, rng io.Reader) ([]byte, *SecretKey, error) {
	var skSeed [SeedSize]byte
	sigma := make([]byte, p.K)
	var pkSeed [SeedSize]byte
	if _, err := io.ReadFull(rng, skSeed[:]); err != nil {
		return nil, nil, err
	}
	if _, err := io.ReadFull(rng, sigma); err != nil {
		ct.WipeBytes(skSeed[:])
		return nil, nil, err
	}
	if _, err := io.ReadFull(rng, pkSeed[:]); err != nil {
		ct.WipeBytes(skSeed[:])
		ct.WipeBytes(sigma)
		return nil, nil, err
	}
	defer ct.WipeBytes(skSeed[:])
	defer ct.WipeBytes(sigma)
	return keyGenFromParts(p, skSeed[:], sigma, pkSeed[:])
}

func keyGenFromParts(p *ParamSet, skSeed, sigma, pkSeed []byte) ([]byte, *SecretKey, error) {
	sk := &SecretKey{
		params: p,
		sigma:  append([]byte(nil), sigma...),
		x:      make([]uint64, p.VecNSize64),
		y:      make([]uint64, p.VecNSize64),
		h:      make([]uint64, p.VecNSize64),
		s:      make([]uint64, p.VecNSize64),
	}
	copy(sk.skSeed[:], skSeed)

	skSE := newSeedExpander(skSeed)
	vectSetRandomFixedWeight(p, skSE, sk.x, p.Omega)
	vectSetRandomFixedWeight(p, skSE, sk.y, p.Omega)
	skSE.reset()

	pkSE := newSeedExpander(pkSeed)
	vectSetRandom(p, pkSE, sk.h)
	pkSE.reset()

	// s = x + y*h
	vectMul(p, sk.s, sk.y, sk.h)
	vectAdd(sk.s, sk.x, sk.s)

	pk := make([]byte, p.PKBytes)
	copy(pk[:SeedSize], pkSeed)
	store8Arr(pk[SeedSize:], sk.s)
	sk.pk = append([]byte(nil), pk...)

	rawSK := make([]byte, p.SKBytes)
	copy(rawSK[:SeedSize], skSeed)
	copy(rawSK[SeedSize:SeedSize+p.K], sigma)
	copy(rawSK[SeedSize+p.K:], pk)
	sk.raw = rawSK

	return pk, sk, nil
}

// ValidatePK verifies exact length and that all unused top padding bits of s are zero.
func ValidatePK(p *ParamSet, pk []byte) error {
	if !p.valid() {
		return errors.New("hqc: unsupported parameter set")
	}
	if len(pk) != p.PKBytes {
		return fmt.Errorf("hqc: invalid public key length %d (want %d)", len(pk), p.PKBytes)
	}
	if pk[p.PKBytes-1]&^p.LastByteMask != 0 {
		return errors.New("hqc: non-canonical public key padding bits")
	}
	return nil
}

// ValidateCT verifies exact length and that all unused top padding bits of u are zero.
func ValidateCT(p *ParamSet, ctBytes []byte) error {
	if !p.valid() {
		return errors.New("hqc: unsupported parameter set")
	}
	if len(ctBytes) != p.CTBytes {
		return fmt.Errorf("hqc: invalid ciphertext length %d (want %d)", len(ctBytes), p.CTBytes)
	}
	if ctBytes[p.VecNSizeBytes-1]&^p.LastByteMask != 0 {
		return errors.New("hqc: non-canonical ciphertext padding bits")
	}
	return nil
}

func pkeEncrypt(p *ParamSet, u, v []uint64, m, theta []byte, h, s []uint64) {
	se := newSeedExpander(theta[:SeedSize])
	r1 := make([]uint64, p.VecNSize64)
	r2 := make([]uint64, p.VecNSize64)
	e := make([]uint64, p.VecNSize64)
	tmp1 := make([]uint64, p.VecNSize64)
	tmp2 := make([]uint64, p.VecNSize64)
	defer func() {
		se.reset()
		ct.WipeUint64(r1)
		ct.WipeUint64(r2)
		ct.WipeUint64(e)
		ct.WipeUint64(tmp1)
		ct.WipeUint64(tmp2)
	}()

	vectSetRandomFixedWeight(p, se, r1, p.OmegaR)
	vectSetRandomFixedWeight(p, se, r2, p.OmegaR)
	vectSetRandomFixedWeight(p, se, e, p.OmegaE)

	// u = r1 + r2*h
	vectMul(p, u, r2, h)
	vectAdd(u, r1, u)

	// v = truncate_{N1N2}(m*G + r2*s + e)
	codeEncode(p, v, m)
	vectResizeToN(p, tmp1, v)
	vectMul(p, tmp2, r2, s)
	vectAdd(tmp2, e, tmp2)
	vectAdd(tmp2, tmp1, tmp2)
	vectResizeToN1N2(p, v, tmp2)
}

// Encaps encapsulates a 64-byte shared secret to pk using crypto/rand.
func Encaps(p *ParamSet, pk []byte) (ctBytes, ss []byte, err error) {
	return encapsFromRNG(p, pk, rand.Reader)
}

func encapsFromRNG(p *ParamSet, pk []byte, rng io.Reader) (ctBytes, ss []byte, err error) {
	if err := ValidatePK(p, pk); err != nil {
		return nil, nil, err
	}
	tmp := make([]byte, p.K+p.PKBytes+SaltSize)
	m := tmp[:p.K]
	salt := tmp[p.K+p.PKBytes:]
	defer ct.WipeBytes(tmp)

	if _, err := io.ReadFull(rng, m); err != nil {
		return nil, nil, fmt.Errorf("hqc: random read failed: %w", err)
	}
	if _, err := io.ReadFull(rng, salt); err != nil {
		return nil, nil, fmt.Errorf("hqc: random salt read failed: %w", err)
	}
	copy(tmp[p.K:p.K+p.PKBytes], pk)

	var theta [SharedSecretSize]byte
	defer ct.WipeBytes(theta[:])
	shake256DS(theta[:], tmp, domainG)

	h := make([]uint64, p.VecNSize64)
	s := make([]uint64, p.VecNSize64)
	pkSE := newSeedExpander(pk[:SeedSize])
	vectSetRandom(p, pkSE, h)
	pkSE.reset()
	load8Arr(s, pk[SeedSize:])

	u := make([]uint64, p.VecNSize64)
	v := make([]uint64, p.VecN1N2Size64)
	pkeEncrypt(p, u, v, m, theta[:], h, s)

	mc := make([]byte, p.K+p.VecNSizeBytes+p.VecN1N2SizeBytes)
	defer ct.WipeBytes(mc)
	copy(mc[:p.K], m)
	store8Arr(mc[p.K:p.K+p.VecNSizeBytes], u)
	store8Arr(mc[p.K+p.VecNSizeBytes:], v)

	ss = make([]byte, SharedSecretSize)
	shake256DS(ss, mc, domainK)

	ctBytes = make([]byte, p.CTBytes)
	copy(ctBytes[:p.VecNSizeBytes], mc[p.K:p.K+p.VecNSizeBytes])
	copy(ctBytes[p.VecNSizeBytes:p.VecNSizeBytes+p.VecN1N2SizeBytes], mc[p.K+p.VecNSizeBytes:])
	copy(ctBytes[p.VecNSizeBytes+p.VecN1N2SizeBytes:], salt)
	return ctBytes, ss, nil
}

// Decaps decapsulates ctBytes under sk in constant time with implicit rejection.
func Decaps(sk *SecretKey, ctBytes []byte) ([]byte, error) {
	if sk == nil || !sk.params.valid() {
		return nil, errors.New("hqc: nil or invalid secret key")
	}
	p := sk.params
	if err := ValidateCT(p, ctBytes); err != nil {
		return nil, err
	}

	u := make([]uint64, p.VecNSize64)
	v := make([]uint64, p.VecN1N2Size64)
	load8Arr(u, ctBytes[:p.VecNSizeBytes])
	load8Arr(v, ctBytes[p.VecNSizeBytes:p.VecNSizeBytes+p.VecN1N2SizeBytes])
	salt := ctBytes[p.VecNSizeBytes+p.VecN1N2SizeBytes:]

	// Decrypt: m' = Decode(v - u*y)
	tmp1 := make([]uint64, p.VecNSize64)
	tmp2 := make([]uint64, p.VecNSize64)
	tmp := make([]byte, p.K+p.PKBytes+SaltSize)
	m := tmp[:p.K]
	defer func() {
		ct.WipeUint64(tmp1)
		ct.WipeUint64(tmp2)
		ct.WipeBytes(tmp)
	}()

	vectResizeToN(p, tmp1, v)
	vectMul(p, tmp2, sk.y, u)
	vectAdd(tmp2, tmp1, tmp2)
	codeDecode(p, m, tmp2)

	// Re-encrypt m' with theta = G(m' || pk || salt)
	copy(tmp[p.K:p.K+p.PKBytes], sk.pk)
	copy(tmp[p.K+p.PKBytes:], salt)
	var theta [SharedSecretSize]byte
	defer ct.WipeBytes(theta[:])
	shake256DS(theta[:], tmp, domainG)

	u2 := make([]uint64, p.VecNSize64)
	v2 := make([]uint64, p.VecN1N2Size64)
	defer func() {
		ct.WipeUint64(u2)
		ct.WipeUint64(v2)
	}()
	pkeEncrypt(p, u2, v2, m, theta[:], sk.h, sk.s)

	// Constant-time equality check of serialized (u, v) against (u2, v2).
	uBytes := make([]byte, p.VecNSizeBytes)
	vBytes := make([]byte, p.VecN1N2SizeBytes)
	u2Bytes := make([]byte, p.VecNSizeBytes)
	v2Bytes := make([]byte, p.VecN1N2SizeBytes)
	defer func() {
		ct.WipeBytes(u2Bytes)
		ct.WipeBytes(v2Bytes)
	}()
	store8Arr(uBytes, u)
	store8Arr(vBytes, v)
	store8Arr(u2Bytes, u2)
	store8Arr(v2Bytes, v2)

	eqU := subtle.ConstantTimeCompare(uBytes, u2Bytes)
	eqV := subtle.ConstantTimeCompare(vBytes, v2Bytes)
	valid := eqU & eqV // 1 iff (u == u2 && v == v2), else 0

	mc := make([]byte, p.K+p.VecNSizeBytes+p.VecN1N2SizeBytes)
	defer ct.WipeBytes(mc)
	// Select m if valid == 1, else sigma (implicit rejection) in a single pass.
	ct.SelectBytes(valid, mc[:p.K], m, sk.sigma)
	copy(mc[p.K:p.K+p.VecNSizeBytes], uBytes)
	copy(mc[p.K+p.VecNSizeBytes:], vBytes)

	ss := make([]byte, SharedSecretSize)
	shake256DS(ss, mc, domainK)
	return ss, nil
}

// Primitive adapts an HQC parameter set to combiner.KEMPrimitive.
type Primitive struct {
	Params *ParamSet
}

func (pr Primitive) KeyGen(seed []byte) ([]byte, any, error) {
	return KeyGen(pr.Params, seed)
}

func (pr Primitive) ValidatePK(pk []byte) error {
	return ValidatePK(pr.Params, pk)
}

func (pr Primitive) ValidateCT(ctBytes []byte) error {
	return ValidateCT(pr.Params, ctBytes)
}

func (pr Primitive) Encaps(pk []byte) ([]byte, []byte, error) {
	return Encaps(pr.Params, pk)
}

func (pr Primitive) Decaps(sk any, ctBytes []byte) ([]byte, error) {
	k, ok := sk.(*SecretKey)
	if !ok || k == nil || k.params != pr.Params {
		return nil, errors.New("hqc: invalid secret key handle")
	}
	return Decaps(k, ctBytes)
}

func (pr Primitive) WipeSK(sk any) {
	if k, ok := sk.(*SecretKey); ok && k != nil {
		k.Wipe()
	}
}
