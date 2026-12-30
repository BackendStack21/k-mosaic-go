package mldsa

import (
	"crypto/sha3"
	"encoding/binary"

	"github.com/BackendStack21/k-mosaic-go/v3/internal/ct"
)

// power2Round decomposes r in [0, q-1] into (r1, r0) such that r ≡ r1*2^d + r0
// with r0 in (-(2^(d-1)), 2^(d-1)] (FIPS 204 Algorithm 35). Branchless.
func power2Round(r int32) (r1, r0 int32) {
	r1 = (r + (1 << (dBits - 1)) - 1) >> dBits
	r0 = r - (r1 << dBits)
	return r1, r0
}

// decompose splits r in [0, q-1] into (r1, r0) for gamma2 = (q-1)/32
// (FIPS 204 Algorithm 36). Exact across all 8,380,417 residues; branchless.
func decompose(r int32) (r1, r0 int32) {
	r1 = (r + 127) >> 7
	r1 = (r1*1025 + (1 << 21)) >> 22
	r1 &= 15
	r0 = r - r1*2*gamma2
	r0 -= (((q-1)/2 - r0) >> 31) & q
	return r1, r0
}

// highBits returns HighBits(r) for r in [0, q-1] (branchless).
func highBits(r int32) int32 {
	r1, _ := decompose(r)
	return r1
}

// useHint applies a 1-bit hint h in {0, 1} to r in [0, q-1] per FIPS 204
// Algorithm 40. Branchless.
func useHint(h, r int32) int32 {
	r1, r0 := decompose(r)
	// step = +1 if r0 > 0, -1 if r0 <= 0.
	// When r0 > 0, -r0 < 0 so (-r0)>>31 == -1, giving (2 & -1) - 1 == +1.
	// When r0 <= 0, -r0 >= 0 so (-r0)>>31 == 0, giving (2 & 0) - 1 == -1.
	step := (2 & ((-r0) >> 31)) - 1
	return (r1 + h*step) & 15
}

// polyAdd sets dst = a + b.
func polyAdd(dst, a, b *poly) {
	for i := 0; i < n; i++ {
		dst[i] = a[i] + b[i]
	}
}

// polySub sets dst = a - b.
func polySub(dst, a, b *poly) {
	for i := 0; i < n; i++ {
		dst[i] = a[i] - b[i]
	}
}

// polyReduce reduces every coefficient of p via reduce32.
func polyReduce(p *poly) {
	for i := 0; i < n; i++ {
		p[i] = reduce32(p[i])
	}
}

// polyFreeze reduces every coefficient of p to canonical [0, q-1].
func polyFreeze(p *poly) {
	for i := 0; i < n; i++ {
		p[i] = freeze(p[i])
	}
}

// polyShiftL shifts every coefficient left by dBits (13).
func polyShiftL(p *poly) {
	for i := 0; i < n; i++ {
		p[i] <<= dBits
	}
}

// polyCheckNorm returns 1 if ||p||_inf >= bound, else 0.
// Full-scan branchless OR-fold across all 256 coefficients to avoid leaking
// the failing coefficient index during rejection sampling.
// Precondition: coefficients are reduced via reduce32 (|p[i]| <= 6283008)
// and 0 < bound <= (q-1)/8.
func polyCheckNorm(p *poly, bound int32) uint32 {
	var fail uint32
	for i := 0; i < n; i++ {
		a := p[i]
		// Branchless |a| = a - ((a >> 31) & (2*a)).
		t := a >> 31
		absA := a - (t & (a << 1))
		// MSB of (bound - 1 - absA) is 1 iff absA >= bound.
		fail |= uint32(bound - 1 - absA)
	}
	return fail >> 31
}

// polyVecCheckNorm returns 1 if any polynomial in v has ||p||_inf >= bound.
// Always scans every polynomial in v without early exit.
func polyVecCheckNorm(v []poly, bound int32) uint32 {
	var fail uint32
	for i := range v {
		fail |= polyCheckNorm(&v[i], bound)
	}
	return fail
}

// polyMakeHint computes FIPS 204 Algorithm 39 MakeHint(-ct0, w - cs2 + ct0)
// given v = freeze(w - cs2) and r = freeze(w - cs2 + ct0), returning the
// number of 1-bits set in h. Branchless per coefficient.
func polyMakeHint(h, v, r *poly) int {
	count := 0
	for i := 0; i < n; i++ {
		v1 := highBits(v[i])
		r1 := highBits(r[i])
		// diff != 0 -> bit = 1, else 0.
		d := uint32(v1 ^ r1)
		bit := int32((d | -d) >> 31)
		h[i] = bit
		count += int(bit)
	}
	return count
}

// sampleUniform samples a uniform polynomial in T_q from SHAKE128(rho || s || r)
// per FIPS 204 Algorithm 30 (RejNTTPoly).
func sampleUniform(p *poly, rho *[32]byte, col, row byte) {
	xof := sha3.NewSHAKE128()
	var seed [34]byte
	copy(seed[:32], rho[:])
	seed[32] = col
	seed[33] = row
	_, _ = xof.Write(seed[:])

	var buf [168]byte // SHAKE128 rate
	ctr := 0
	for ctr < n {
		_, _ = xof.Read(buf[:])
		for off := 0; off < len(buf) && ctr < n; off += 3 {
			t := uint32(buf[off]) | (uint32(buf[off+1]) << 8) | ((uint32(buf[off+2]) & 0x7F) << 16)
			if t < q {
				p[ctr] = int32(t)
				ctr++
			}
		}
	}
}

// sampleEtaWriteOblivious conditionally writes val into p[ctr] when accept == 1
// without branching or secret-indexed memory writes, returning ctr + accept.
func sampleEtaWriteOblivious(p *poly, ctr int32, val int32, accept uint32) int32 {
	for k := int32(0); k < n; k++ {
		d := uint32(k ^ ctr)
		eq := ((d | -d) >> 31) ^ 1 // 1 iff k == ctr
		mask := -int32(eq & accept)
		p[k] = (p[k] & ^mask) | (val & mask)
	}
	return ctr + int32(accept)
}

func sampleEtaProcessChunk(p *poly, chunk []byte, ctr, eta int32) int32 {
	if eta == 2 {
		for _, b := range chunk {
			t0 := uint32(b & 0x0F)
			q0 := (t0 * 205) >> 10
			v0 := 2 - int32(t0-q0*5)
			acc0 := (uint32(t0-15) >> 31) & (uint32(ctr-n) >> 31)
			ctr = sampleEtaWriteOblivious(p, ctr, v0, acc0)

			t1 := uint32(b >> 4)
			q1 := (t1 * 205) >> 10
			v1 := 2 - int32(t1-q1*5)
			acc1 := (uint32(t1-15) >> 31) & (uint32(ctr-n) >> 31)
			ctr = sampleEtaWriteOblivious(p, ctr, v1, acc1)
		}
		return ctr
	}
	// eta == 4
	for _, b := range chunk {
		t0 := uint32(b & 0x0F)
		v0 := 4 - int32(t0)
		acc0 := (uint32(t0-9) >> 31) & (uint32(ctr-n) >> 31)
		ctr = sampleEtaWriteOblivious(p, ctr, v0, acc0)

		t1 := uint32(b >> 4)
		v1 := 4 - int32(t1)
		acc1 := (uint32(t1-9) >> 31) & (uint32(ctr-n) >> 31)
		ctr = sampleEtaWriteOblivious(p, ctr, v1, acc1)
	}
	return ctr
}

// sampleEta samples a secret polynomial with coefficients in [-eta, eta] from
// SHAKE256(rhoPrime || uint16LE(nonce)) per FIPS 204 Algorithm 31 (RejBoundedPoly).
//
// Security properties (HIGH-01 / CRIT-01):
//   - Squeezes a fixed conservative batch upfront (2 blocks = 544 nibbles for
//     eta=2; 4 blocks = 1088 nibbles for eta=4; fallback probability < 2^-128).
//   - Every nibble is tested branchlessly and written via cache-line-oblivious
//     masked scan so repeated LoadSignKey calls leak zero rejection patterns.
//   - Passes ctr strictly by value (no heap escape) and wipes all scratch buffers.
func sampleEta(p *poly, rhoPrime *[64]byte, nonce uint16, eta int32) {
	xof := sha3.NewSHAKE256()
	defer xof.Reset()

	var seed [66]byte
	defer ct.WipeBytes(seed[:])
	copy(seed[:64], rhoPrime[:])
	binary.LittleEndian.PutUint16(seed[64:], nonce)
	_, _ = xof.Write(seed[:])

	var buf [4 * 136]byte // up to 4 SHAKE256 blocks
	defer ct.WipeBytes(buf[:])

	initLen := 2 * 136
	if eta == 4 {
		initLen = 4 * 136
	}
	_, _ = xof.Read(buf[:initLen])

	ctr := sampleEtaProcessChunk(p, buf[:initLen], 0, eta)
	// Fallback (probability < 2^-128) guarantees FIPS 204 exactness even on extreme seeds.
	for ctr < n {
		_, _ = xof.Read(buf[:136])
		ctr = sampleEtaProcessChunk(p, buf[:136], ctr, eta)
	}
}

// sampleInBall samples a sparse polynomial c with exactly tau coefficients in {-1, +1}
// per FIPS 204 Algorithm 29.
//
// Array reads/writes use a constant-time linear scan over indices 0..i so
// rejected signing attempts do not perform secret-indexed cache accesses (C-1).
// Note: rejection sampling j <= i from SHAKE256(cTilde) still consumes variable
// SHAKE output per FIPS 204 Algorithm 29.
func sampleInBall(c *poly, cTilde []byte, tau int) {
	ct.WipeInt32(c[:])
	xof := sha3.NewSHAKE256()
	defer xof.Reset()
	_, _ = xof.Write(cTilde)

	var buf [136]byte
	defer ct.WipeBytes(buf[:])
	_, _ = xof.Read(buf[:])
	signs := binary.LittleEndian.Uint64(buf[:8])
	pos := 8

	for i := n - tau; i < n; i++ {
		var j int
		for {
			if pos >= len(buf) {
				_, _ = xof.Read(buf[:])
				pos = 0
			}
			j = int(buf[pos])
			pos++
			if j <= i {
				break
			}
		}
		signVal := 1 - 2*int32(signs&1)
		signs >>= 1

		// Constant-time read of c[j] without secret-indexed array access.
		var cj int32
		for k := 0; k <= i; k++ {
			diff := uint32(k ^ j)
			// mask = 0xffffffff iff k == j, else 0x00000000.
			isZero := ((diff | -diff) >> 31) ^ 1
			mask := -int32(isZero)
			cj |= c[k] & mask
		}
		c[i] = cj
		// Constant-time write c[j] = signVal (handles j == i identically).
		for k := 0; k <= i; k++ {
			diff := uint32(k ^ j)
			isZero := ((diff | -diff) >> 31) ^ 1
			mask := -int32(isZero)
			c[k] = (c[k] &^ mask) | (signVal & mask)
		}
	}
}

// expandMask samples y[r] for r = 0..l-1 per FIPS 204 Algorithm 34.
func expandMask(y []poly, rhoPrimePrime *[64]byte, kappa uint16) {
	var seed [66]byte
	defer ct.WipeBytes(seed[:])
	copy(seed[:64], rhoPrimePrime[:])
	var buf [polyZPackedBytes]byte
	defer ct.WipeBytes(buf[:])
	xof := sha3.NewSHAKE256()
	defer xof.Reset()
	for r := range y {
		binary.LittleEndian.PutUint16(seed[64:], kappa+uint16(r))
		xof.Reset()
		_, _ = xof.Write(seed[:])
		_, _ = xof.Read(buf[:])
		unpackZ(&y[r], buf[:])
	}
}
