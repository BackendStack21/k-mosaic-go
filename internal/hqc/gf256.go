package hqc

// Constant-time GF(2^8) arithmetic modulo x^8 + x^4 + x^3 + x^2 + 1 (0x11D).
//
// Security properties:
//   - gfMul, gfSquare, and gfInverse are 100% branchless and lookup-free
//     (no secret-indexed exp/log tables, no integer multiply by 0xFF).
//   - gfExp and gfLog tables are indexed EXCLUSIVELY by public loop indices
//     and public FFT domain constants, never by secret values.

const gfPoly = 0x11D

var (
	gfExp [512]uint16
	gfLog [256]uint16
)

func init() {
	x := uint16(1)
	for i := 0; i < 255; i++ {
		gfExp[i] = x
		gfExp[i+255] = x
		gfLog[x] = uint16(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= gfPoly
		}
	}
	gfExp[510] = gfExp[0]
	gfExp[511] = gfExp[1]
}

// gfMul multiplies two elements of GF(2^8) in constant time without table lookups
// or integer multiplication.
func gfMul(a, b uint16) uint16 {
	var p uint16
	aa := a & 0xFF
	bb := b & 0xFF
	for i := 0; i < 8; i++ {
		mask := uint16(0) - (bb & 1)
		p ^= aa & mask
		hi := uint16(0) - ((aa >> 7) & 1)
		aa = ((aa << 1) ^ (gfPoly & hi)) & 0xFF
		bb >>= 1
	}
	return p
}

// gfSquare computes a^2 in GF(2^8) in constant time.
func gfSquare(a uint16) uint16 {
	return gfMul(a, a)
}

// gfInverse computes a^-1 in GF(2^8) via the fixed addition chain
// 1, 2, 3, 4, 7, 11, 15, 30, 60, 120, 127, 254 (returns 0 for a == 0).
func gfInverse(a uint16) uint16 {
	inv := gfSquare(a)       // a^2
	tmp1 := gfMul(inv, a)    // a^3
	inv = gfSquare(inv)      // a^4
	tmp2 := gfMul(inv, tmp1) // a^7
	tmp1 = gfMul(inv, tmp2)  // a^11
	inv = gfMul(tmp1, inv)   // a^15
	inv = gfSquare(inv)      // a^30
	inv = gfSquare(inv)      // a^60
	inv = gfSquare(inv)      // a^120
	inv = gfMul(inv, tmp2)   // a^127
	inv = gfSquare(inv)      // a^254
	return inv
}
