package hqc

import "github.com/BackendStack21/k-mosaic-go/v3/internal/ct"

// Constant-time polynomial multiplication in GF(2)[X] / (X^N - 1) using
// Karatsuba recursion over Thomas Pornin's 4-bit-spaced constant-time bmul32.
//
// Security properties:
//   - Zero secret-dependent branches, zero secret-indexed memory accesses,
//     zero variable-count shifts on secrets, and zero hardware DIV instructions.
//   - Execution trace depends solely on the public parameter N.

// bmul32 computes the exact 64-bit carryless product of two 32-bit polynomials
// over GF(2) in strict constant time using Thomas Pornin's 4-bit-spaced
// technique (zero branches, zero table lookups, zero variable shifts).
// Each 4-bit lane sums at most 8 single-bit products (max value 8 <= 15),
// so arithmetic carries never cross into adjacent residue classes.
func bmul32(a, b uint32) uint64 {
	a0 := uint64(a & 0x11111111)
	a1 := uint64(a & 0x22222222)
	a2 := uint64(a & 0x44444444)
	a3 := uint64(a & 0x88888888)

	b0 := uint64(b & 0x11111111)
	b1 := uint64(b & 0x22222222)
	b2 := uint64(b & 0x44444444)
	b3 := uint64(b & 0x88888888)

	// Shift high bit-positions down so every term stays within 64 bits with room
	// for carries up to 8 (4 bits).
	z0 := ((a0 * b0) ^ (a1 * b3) ^ (a2 * b2) ^ (a3 * b1)) & 0x1111111111111111
	z1 := ((a0 * b1) ^ (a1 * b0) ^ (a2 * b3) ^ (a3 * b2)) & 0x2222222222222222
	z2 := ((a0 * b2) ^ (a1 * b1) ^ (a2 * b0) ^ (a3 * b3)) & 0x4444444444444444
	z3 := ((a0 * b3) ^ (a1 * b2) ^ (a2 * b1) ^ (a3 * b0)) & 0x8888888888888888
	return z0 | z1 | z2 | z3
}

// clmul64 computes the 128-bit carryless product (lo, hi) of a and b over GF(2)
// in strict constant time via 1-step Karatsuba over bmul32.
func clmul64(a, b uint64) (lo, hi uint64) {
	aLo, aHi := uint32(a), uint32(a>>32)
	bLo, bHi := uint32(b), uint32(b>>32)

	p0 := bmul32(aLo, bLo)
	p2 := bmul32(aHi, bHi)
	p1 := bmul32(aLo^aHi, bLo^bHi) ^ p0 ^ p2

	return p0 ^ (p1 << 32), p2 ^ (p1 >> 32)
}

func karatsubaAdd1(alh, blh, a, b []uint64, sizeL, sizeH int) {
	for i := 0; i < sizeH; i++ {
		alh[i] = a[i] ^ a[i+sizeL]
		blh[i] = b[i] ^ b[i+sizeL]
	}
	if sizeH < sizeL {
		alh[sizeH] = a[sizeH]
		blh[sizeH] = b[sizeH]
	}
}

func karatsubaAdd2(o, tmp1, tmp2 []uint64, sizeL, sizeH int) {
	for i := 0; i < 2*sizeL; i++ {
		tmp1[i] ^= o[i]
	}
	for i := 0; i < 2*sizeH; i++ {
		tmp1[i] ^= tmp2[i]
	}
	for i := 0; i < 2*sizeL; i++ {
		o[i+sizeL] ^= tmp1[i]
	}
}

func karatsuba(o, a, b []uint64, size int, stack []uint64) {
	if size == 1 {
		o[0], o[1] = clmul64(a[0], b[0])
		return
	}

	sizeH := size / 2
	sizeL := (size + 1) / 2

	alh := stack[:sizeL]
	blh := stack[sizeL : 2*sizeL]
	tmp1 := stack[2*sizeL : 4*sizeL]
	nextStack := stack[4*sizeL:]
	tmp2 := o[2*sizeL:]

	ah := a[sizeL:]
	bh := b[sizeL:]

	karatsuba(o, a, b, sizeL, nextStack)
	karatsuba(tmp2, ah, bh, sizeH, nextStack)
	karatsubaAdd1(alh, blh, a, b, sizeL, sizeH)
	karatsuba(tmp1, alh, blh, sizeL, nextStack)
	karatsubaAdd2(o, tmp1, tmp2, sizeL, sizeH)
}

// vectMul multiplies two N-bit polynomials in GF(2)[X] / (X^N - 1).
func vectMul(p *ParamSet, out, v1, v2 []uint64) {
	nw := p.VecNSize64
	// Stack requirement for Karatsuba is bounded by 8*nw uint64s.
	stack := make([]uint64, nw<<3)
	prod := make([]uint64, nw<<1)

	karatsuba(prod, v1[:nw], v2[:nw], nw, stack)

	// Reduce modulo X^N - 1 using compile-time constant shift counts for
	// pinned HQC-192 (N=35851, N&63=11) and HQC-256 (N=57637, N&63=37).
	switch p.N & 0x3F {
	case 11:
		for i := 0; i < nw; i++ {
			out[i] = prod[i] ^ (prod[i+nw-1] >> 11) ^ (prod[i+nw] << 53)
		}
	case 37:
		for i := 0; i < nw; i++ {
			out[i] = prod[i] ^ (prod[i+nw-1] >> 37) ^ (prod[i+nw] << 27)
		}
	default:
		panic("hqc: unsupported parameter shift")
	}
	out[nw-1] &= p.RedMask

	ct.WipeUint64(stack)
	ct.WipeUint64(prod)
}
