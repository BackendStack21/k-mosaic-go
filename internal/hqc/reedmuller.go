package hqc

import "github.com/BackendStack21/k-mosaic-go/v3/internal/ct"

// Constant-time duplicated Reed-Muller RM(1,7) codec with multiplicity 5
// (N2 = 640 bits per byte, shared by both HQC-192 and HQC-256).

const rmMultiplicity = 5 // N2 / 128 = 640 / 128

func bit0Mask32(x uint8) uint32 {
	return uint32(0) - uint32(x&1)
}

// rmEncodeByte encodes a single byte into one 128-bit RM(1,7) codeword (2 uint64s).
func rmEncodeByte(cword []uint64, msg uint8) {
	first := bit0Mask32(msg >> 7)
	first ^= bit0Mask32(msg>>0) & 0xaaaaaaaa
	first ^= bit0Mask32(msg>>1) & 0xcccccccc
	first ^= bit0Mask32(msg>>2) & 0xf0f0f0f0
	first ^= bit0Mask32(msg>>3) & 0xff00ff00
	first ^= bit0Mask32(msg>>4) & 0xffff0000
	cword[0] = uint64(first)
	first ^= bit0Mask32(msg >> 5)
	cword[0] |= uint64(first) << 32
	first ^= bit0Mask32(msg >> 6)
	cword[1] = uint64(first) << 32
	first ^= bit0Mask32(msg >> 5)
	cword[1] |= uint64(first)
}

// rmEncode encodes n1 bytes into n1 * 10 uint64 words (multiplicity = 5).
func rmEncode(cdw []uint64, msg []byte) {
	for i, b := range msg {
		base := 2 * i * rmMultiplicity
		rmEncodeByte(cdw[base:base+2], b)
		w0 := cdw[base]
		w1 := cdw[base+1]
		for copyIdx := 1; copyIdx < rmMultiplicity; copyIdx++ {
			cdw[base+2*copyIdx] = w0
			cdw[base+2*copyIdx+1] = w1
		}
	}
}

// rmExpandAndSum sums rmMultiplicity repeated 128-bit codewords bit-by-bit.
func rmExpandAndSum(dest *[128]uint16, src []uint64) {
	for part := 0; part < 2; part++ {
		w := src[part]
		for bit := 0; bit < 64; bit++ {
			dest[part*64+bit] = uint16(w & 1)
			w >>= 1
		}
	}
	for copyIdx := 1; copyIdx < rmMultiplicity; copyIdx++ {
		for part := 0; part < 2; part++ {
			w := src[2*copyIdx+part]
			for bit := 0; bit < 64; bit++ {
				dest[part*64+bit] += uint16(w & 1)
				w >>= 1
			}
		}
	}
}

// rmHadamard performs a 7-pass in-place-alternating Fast Hadamard Transform.
// After 7 passes (odd), the final output resides in dst.
func rmHadamard(src, dst *[128]uint16) {
	p1 := src
	p2 := dst
	for pass := 0; pass < 7; pass++ {
		for i := 0; i < 64; i++ {
			a := p1[2*i]
			b := p1[2*i+1]
			p2[i] = a + b
			p2[i+64] = a - b
		}
		p1, p2 = p2, p1
	}
}

// rmFindPeaks locates the maximum-magnitude Hadamard peak in constant time
// without secret-dependent branches.
func rmFindPeaks(transform *[128]uint16) uint8 {
	var peakAbs, peak, pos uint16
	for i := uint16(0); i < 128; i++ {
		t := transform[i]
		// Constant-time |int16(t)|
		negMask := uint16(0) - (t >> 15)
		absVal := t ^ (negMask & (t ^ (uint16(0) - t)))
		// mask = 0xFFFF iff absVal > peakAbs (strictly greater; ties keep smallest i)
		mask := uint16(0) - ((peakAbs - absVal) >> 15)
		peak ^= mask & (peak ^ t)
		pos ^= mask & (pos ^ i)
		peakAbs ^= mask & (peakAbs ^ absVal)
	}
	// Set bit 7 iff int16(peak) >= 0 (peak >> 15 == 0).
	pos |= 128 & ((peak >> 15) - 1)
	return uint8(pos)
}

// rmDecode decodes n1 * 10 uint64 words into n1 bytes in constant time.
func rmDecode(msg []byte, cdw []uint64) {
	var expanded [128]uint16
	var transform [128]uint16
	for i := range msg {
		rmExpandAndSum(&expanded, cdw[2*i*rmMultiplicity:])
		rmHadamard(&expanded, &transform)
		transform[0] -= 64 * rmMultiplicity
		msg[i] = rmFindPeaks(&transform)
	}
	ct.WipeUint16(expanded[:])
	ct.WipeUint16(transform[:])
}
