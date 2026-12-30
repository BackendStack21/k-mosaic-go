package mldsa

import "errors"

const (
	polyT1PackedBytes   = 320 // 256 * 10 / 8
	polyT0PackedBytes   = 416 // 256 * 13 / 8
	polyEta2PackedBytes = 96  // 256 * 3 / 8
	polyEta4PackedBytes = 128 // 256 * 4 / 8
	polyZPackedBytes    = 640 // 256 * 20 / 8 (Gamma1 = 1<<19 for ML-DSA-65 and ML-DSA-87)
	polyW1PackedBytes   = 128 // 256 * 4 / 8  (Gamma2 = (Q-1)/32 for ML-DSA-65 and ML-DSA-87)
)

// packT1 packs a polynomial with coefficients in [0, 2^10 - 1] into 320 bytes.
func packT1(dst []byte, p *poly) {
	for i := 0; i < n/4; i++ {
		a0 := uint32(p[4*i+0])
		a1 := uint32(p[4*i+1])
		a2 := uint32(p[4*i+2])
		a3 := uint32(p[4*i+3])
		dst[5*i+0] = byte(a0)
		dst[5*i+1] = byte((a0 >> 8) | (a1 << 2))
		dst[5*i+2] = byte((a1 >> 6) | (a2 << 4))
		dst[5*i+3] = byte((a2 >> 4) | (a3 << 6))
		dst[5*i+4] = byte(a3 >> 2)
	}
}

// unpackT1 unpacks 320 bytes into a polynomial with coefficients in [0, 2^10 - 1].
func unpackT1(p *poly, src []byte) {
	for i := 0; i < n/4; i++ {
		b0 := uint32(src[5*i+0])
		b1 := uint32(src[5*i+1])
		b2 := uint32(src[5*i+2])
		b3 := uint32(src[5*i+3])
		b4 := uint32(src[5*i+4])
		p[4*i+0] = int32((b0 | (b1 << 8)) & 0x3FF)
		p[4*i+1] = int32(((b1 >> 2) | (b2 << 6)) & 0x3FF)
		p[4*i+2] = int32(((b2 >> 4) | (b3 << 4)) & 0x3FF)
		p[4*i+3] = int32(((b3 >> 6) | (b4 << 2)) & 0x3FF)
	}
}

// packT0 packs a polynomial with coefficients in (-(1<<12), 1<<12] into 416 bytes.
func packT0(dst []byte, p *poly) {
	for i := 0; i < n/8; i++ {
		t0 := uint32((1 << (dBits - 1)) - p[8*i+0])
		t1 := uint32((1 << (dBits - 1)) - p[8*i+1])
		t2 := uint32((1 << (dBits - 1)) - p[8*i+2])
		t3 := uint32((1 << (dBits - 1)) - p[8*i+3])
		t4 := uint32((1 << (dBits - 1)) - p[8*i+4])
		t5 := uint32((1 << (dBits - 1)) - p[8*i+5])
		t6 := uint32((1 << (dBits - 1)) - p[8*i+6])
		t7 := uint32((1 << (dBits - 1)) - p[8*i+7])

		dst[13*i+0] = byte(t0)
		dst[13*i+1] = byte((t0 >> 8) | (t1 << 5))
		dst[13*i+2] = byte(t1 >> 3)
		dst[13*i+3] = byte((t1 >> 11) | (t2 << 2))
		dst[13*i+4] = byte((t2 >> 6) | (t3 << 7))
		dst[13*i+5] = byte(t3 >> 1)
		dst[13*i+6] = byte((t3 >> 9) | (t4 << 4))
		dst[13*i+7] = byte(t4 >> 4)
		dst[13*i+8] = byte((t4 >> 12) | (t5 << 1))
		dst[13*i+9] = byte((t5 >> 7) | (t6 << 6))
		dst[13*i+10] = byte(t6 >> 2)
		dst[13*i+11] = byte((t6 >> 10) | (t7 << 3))
		dst[13*i+12] = byte(t7 >> 5)
	}
}

// unpackT0 unpacks 416 bytes into a polynomial with coefficients in (-(1<<12), 1<<12].
func unpackT0(p *poly, src []byte) {
	for i := 0; i < n/8; i++ {
		b0 := uint32(src[13*i+0])
		b1 := uint32(src[13*i+1])
		b2 := uint32(src[13*i+2])
		b3 := uint32(src[13*i+3])
		b4 := uint32(src[13*i+4])
		b5 := uint32(src[13*i+5])
		b6 := uint32(src[13*i+6])
		b7 := uint32(src[13*i+7])
		b8 := uint32(src[13*i+8])
		b9 := uint32(src[13*i+9])
		b10 := uint32(src[13*i+10])
		b11 := uint32(src[13*i+11])
		b12 := uint32(src[13*i+12])

		t0 := (b0 | (b1 << 8)) & 0x1FFF
		t1 := ((b1 >> 5) | (b2 << 3) | (b3 << 11)) & 0x1FFF
		t2 := ((b3 >> 2) | (b4 << 6)) & 0x1FFF
		t3 := ((b4 >> 7) | (b5 << 1) | (b6 << 9)) & 0x1FFF
		t4 := ((b6 >> 4) | (b7 << 4) | (b8 << 12)) & 0x1FFF
		t5 := ((b8 >> 1) | (b9 << 7)) & 0x1FFF
		t6 := ((b9 >> 6) | (b10 << 2) | (b11 << 10)) & 0x1FFF
		t7 := ((b11 >> 3) | (b12 << 5)) & 0x1FFF

		p[8*i+0] = (1 << (dBits - 1)) - int32(t0)
		p[8*i+1] = (1 << (dBits - 1)) - int32(t1)
		p[8*i+2] = (1 << (dBits - 1)) - int32(t2)
		p[8*i+3] = (1 << (dBits - 1)) - int32(t3)
		p[8*i+4] = (1 << (dBits - 1)) - int32(t4)
		p[8*i+5] = (1 << (dBits - 1)) - int32(t5)
		p[8*i+6] = (1 << (dBits - 1)) - int32(t6)
		p[8*i+7] = (1 << (dBits - 1)) - int32(t7)
	}
}

// packEta packs a polynomial with coefficients in [-eta, eta] (eta in {2, 4}).
func packEta(dst []byte, p *poly, eta int32) {
	if eta == 2 {
		for i := 0; i < n/8; i++ {
			t0 := byte(2 - p[8*i+0])
			t1 := byte(2 - p[8*i+1])
			t2 := byte(2 - p[8*i+2])
			t3 := byte(2 - p[8*i+3])
			t4 := byte(2 - p[8*i+4])
			t5 := byte(2 - p[8*i+5])
			t6 := byte(2 - p[8*i+6])
			t7 := byte(2 - p[8*i+7])
			dst[3*i+0] = t0 | (t1 << 3) | (t2 << 6)
			dst[3*i+1] = (t2 >> 2) | (t3 << 1) | (t4 << 4) | (t5 << 7)
			dst[3*i+2] = (t5 >> 1) | (t6 << 2) | (t7 << 5)
		}
		return
	}
	// eta == 4
	for i := 0; i < n/2; i++ {
		t0 := byte(4 - p[2*i+0])
		t1 := byte(4 - p[2*i+1])
		dst[i] = t0 | (t1 << 4)
	}
}

// unpackEta unpacks a polynomial with coefficients in [-eta, eta] (eta in {2, 4})
// and verifies that every unpacked nibble/triad lies in [0, 2*eta].
func unpackEta(p *poly, src []byte, eta int32) error {
	var bad uint32
	if eta == 2 {
		for i := 0; i < n/8; i++ {
			b0 := uint32(src[3*i+0])
			b1 := uint32(src[3*i+1])
			b2 := uint32(src[3*i+2])
			var t [8]uint32
			t[0] = b0 & 7
			t[1] = (b0 >> 3) & 7
			t[2] = ((b0 >> 6) | (b1 << 2)) & 7
			t[3] = (b1 >> 1) & 7
			t[4] = (b1 >> 4) & 7
			t[5] = ((b1 >> 7) | (b2 << 1)) & 7
			t[6] = (b2 >> 2) & 7
			t[7] = (b2 >> 5) & 7
			for j := 0; j < 8; j++ {
				// bad if t[j] > 4, i.e., 4 - t[j] < 0 (MSB set).
				bad |= uint32(int32(4) - int32(t[j]))
				p[8*i+j] = 2 - int32(t[j])
			}
		}
	} else {
		for i := 0; i < n/2; i++ {
			t0 := uint32(src[i] & 0x0F)
			t1 := uint32(src[i] >> 4)
			bad |= uint32(int32(8) - int32(t0))
			bad |= uint32(int32(8) - int32(t1))
			p[2*i+0] = 4 - int32(t0)
			p[2*i+1] = 4 - int32(t1)
		}
	}
	if bad>>31 != 0 {
		return errors.New("mldsa: non-canonical secret key eta coefficient")
	}
	return nil
}

// packZ packs a polynomial with coefficients in [-(gamma1-1), gamma1] into 640 bytes
// (for Gamma1 = 1 << 19).
func packZ(dst []byte, p *poly) {
	for i := 0; i < n/2; i++ {
		t0 := uint32(gamma1 - p[2*i+0])
		t1 := uint32(gamma1 - p[2*i+1])
		dst[5*i+0] = byte(t0)
		dst[5*i+1] = byte(t0 >> 8)
		dst[5*i+2] = byte((t0 >> 16) | (t1 << 4))
		dst[5*i+3] = byte(t1 >> 4)
		dst[5*i+4] = byte(t1 >> 12)
	}
}

// unpackZ unpacks 640 bytes into a polynomial with coefficients in [-(gamma1-1), gamma1]
// (for Gamma1 = 1 << 19).
func unpackZ(p *poly, src []byte) {
	for i := 0; i < n/2; i++ {
		b0 := uint32(src[5*i+0])
		b1 := uint32(src[5*i+1])
		b2 := uint32(src[5*i+2])
		b3 := uint32(src[5*i+3])
		b4 := uint32(src[5*i+4])
		t0 := b0 | (b1 << 8) | ((b2 & 0x0F) << 16)
		t1 := (b2 >> 4) | (b3 << 4) | (b4 << 12)
		p[2*i+0] = gamma1 - int32(t0)
		p[2*i+1] = gamma1 - int32(t1)
	}
}

// packW1 packs a polynomial with coefficients in [0, 15] into 128 bytes
// (for Gamma2 = (Q-1)/32).
func packW1(dst []byte, p *poly) {
	for i := 0; i < n/2; i++ {
		dst[i] = byte(p[2*i+0]) | byte(p[2*i+1]<<4)
	}
}

// packHints encodes the hint vector h (k polynomials with {0, 1} coefficients)
// into omega + k bytes per FIPS 204 Algorithm 20 (HintBitPack).
func packHints(dst []byte, h []poly, omega int) {
	clear(dst[:omega+len(h)])
	idx := 0
	for i := range h {
		for j := 0; j < n; j++ {
			if h[i][j] != 0 {
				dst[idx] = byte(j)
				idx++
			}
		}
		dst[omega+i] = byte(idx)
	}
}

// unpackHints decodes omega + k bytes into the hint vector h per FIPS 204
// Algorithm 21 (HintBitUnpack), strictly rejecting any non-canonical encoding.
func unpackHints(h []poly, src []byte, omega int) bool {
	k := len(h)
	if len(src) != omega+k {
		return false
	}
	idx := 0
	for i := 0; i < k; i++ {
		clear(h[i][:])
		end := int(src[omega+i])
		if end < idx || end > omega {
			return false
		}
		first := idx
		for idx < end {
			pos := int(src[idx])
			if idx > first && pos <= int(src[idx-1]) {
				return false
			}
			h[i][pos] = 1
			idx++
		}
	}
	for j := idx; j < omega; j++ {
		if src[j] != 0 {
			return false
		}
	}
	return true
}
