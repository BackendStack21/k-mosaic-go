package hqc

import "github.com/BackendStack21/k-mosaic-go/v3/internal/ct"

// Constant-time Reed-Solomon RS(n1, k, delta) encoder/decoder and Gao-Mateer
// additive FFT over GF(2^8) matching PQClean HQC-192 and HQC-256 bit-for-bit.

const (
	rsParamM   = 8
	rsParamFFT = 5 // 2^5 = 32 >= max(delta)+1 = 30
)

// rsEncode systematically encodes msg (len K) into cdw (len N1).
func rsEncode(p *ParamSet, cdw, msg []byte) {
	n1 := p.N1
	k := p.K
	g := p.G
	parity := n1 - k // == g - 1

	clear(cdw[:n1])
	var tmp [64]uint16 // max G = 59
	defer ct.WipeUint16(tmp[:])
	for i := 0; i < k; i++ {
		gate := uint16(msg[k-1-i] ^ cdw[parity-1])
		for j := 0; j < g; j++ {
			tmp[j] = gfMul(gate, p.RSPoly[j])
		}
		for idx := parity - 1; idx > 0; idx-- {
			cdw[idx] = cdw[idx-1] ^ byte(tmp[idx])
		}
		cdw[0] = byte(tmp[0])
	}
	copy(cdw[parity:n1], msg[:k])
}

// rsComputeSyndromes computes 2*delta syndromes using precomputed alpha^((i+1)*j).
func rsComputeSyndromes(p *ParamSet, syndromes []uint16, cdw []byte) {
	twoDelta := 2 * p.Delta
	n1 := p.N1
	for i := 0; i < twoDelta; i++ {
		acc := uint16(0)
		for j := 1; j < n1; j++ {
			// ((i+1)*j) % 255 is a public index function of loop counters i, j.
			expIdx := ((i + 1) * j) % 255
			acc ^= gfMul(uint16(cdw[j]), gfExp[expIdx])
		}
		syndromes[i] = acc ^ uint16(cdw[0])
	}
}

// rsComputeELP runs constant-time simplified Berlekamp's algorithm to compute
// the error locator polynomial sigma and its degree.
func rsComputeELP(p *ParamSet, sigma []uint16, syndromes []uint16) uint16 {
	delta := p.Delta
	twoDelta := 2 * delta

	var degSigma, degSigmaP, degSigmaCopy uint16
	var sigmaCopy [32]uint16
	var xSigmaP [32]uint16
	defer ct.WipeUint16(sigmaCopy[:])
	defer ct.WipeUint16(xSigmaP[:])
	xSigmaP[1] = 1

	pp := uint16(0xFFFF) // -1
	dP := uint16(1)
	d := syndromes[0]

	clear(sigma[:1<<rsParamFFT])
	sigma[0] = 1

	for mu := uint16(0); mu < uint16(twoDelta); mu++ {
		copy(sigmaCopy[:delta], sigma[:delta])
		degSigmaCopy = degSigma

		dd := gfMul(d, gfInverse(dP))

		limit := int(mu) + 1
		if limit > delta {
			limit = delta
		}
		for i := 1; i <= limit; i++ {
			sigma[i] ^= gfMul(dd, xSigmaP[i])
		}

		degX := mu - pp
		degXSigmaP := degX + degSigmaP

		// mask1 = 0xFFFF iff d != 0
		mask1 := uint16(0) - ((uint16(0) - d) >> 15)
		// mask2 = 0xFFFF iff degXSigmaP > degSigma
		mask2 := uint16(0) - ((degSigma - degXSigmaP) >> 15)
		mask12 := mask1 & mask2

		degSigma ^= mask12 & (degXSigmaP ^ degSigma)

		if int(mu) == twoDelta-1 {
			break
		}

		pp ^= mask12 & (mu ^ pp)
		dP ^= mask12 & (d ^ dP)
		for i := delta; i > 0; i-- {
			xSigmaP[i] = (mask12 & sigmaCopy[i-1]) ^ (^mask12 & xSigmaP[i-1])
		}
		degSigmaP ^= mask12 & (degSigmaCopy ^ degSigmaP)

		d = syndromes[mu+1]
		for i := 1; i <= limit; i++ {
			d ^= gfMul(sigma[i], syndromes[int(mu)+1-i])
		}
	}

	return degSigma
}

func computeFFTBetas(betas *[rsParamM - 1]uint16) {
	b := uint16(1 << (rsParamM - 1))
	for i := 0; i < rsParamM-1; i++ {
		betas[i] = b
		b >>= 1
	}
}

func computeSubsetSums(subsetSums []uint16, set []uint16, setSize int) {
	subsetSums[0] = 0
	span := 1
	for i := 0; i < setSize; i++ {
		for j := 0; j < span; j++ {
			subsetSums[span+j] = set[i] ^ subsetSums[j]
		}
		span <<= 1
	}
}

func fftRadix(f0, f1, f []uint16, mf uint32) {
	switch mf {
	case 4:
		f0[4] = f[8] ^ f[12]
		f0[6] = f[12] ^ f[14]
		f0[7] = f[14] ^ f[15]
		f1[5] = f[11] ^ f[13]
		f1[6] = f[13] ^ f[14]
		f1[7] = f[15]
		f0[5] = f[10] ^ f[12] ^ f1[5]
		f1[4] = f[9] ^ f[13] ^ f0[5]

		f0[0] = f[0]
		f1[3] = f[7] ^ f[11] ^ f[15]
		f0[3] = f[6] ^ f[10] ^ f[14] ^ f1[3]
		f0[2] = f[4] ^ f0[4] ^ f0[3] ^ f1[3]
		f1[1] = f[3] ^ f[5] ^ f[9] ^ f[13] ^ f1[3]
		f1[2] = f[3] ^ f1[1] ^ f0[3]
		f0[1] = f[2] ^ f0[2] ^ f1[1]
		f1[0] = f[1] ^ f0[1]
	case 3:
		f0[0] = f[0]
		f0[2] = f[4] ^ f[6]
		f0[3] = f[6] ^ f[7]
		f1[1] = f[3] ^ f[5] ^ f[7]
		f1[2] = f[5] ^ f[6]
		f1[3] = f[7]
		f0[1] = f[2] ^ f0[2] ^ f1[1]
		f1[0] = f[1] ^ f0[1]
	case 2:
		f0[0] = f[0]
		f0[1] = f[2] ^ f[3]
		f1[0] = f[1] ^ f0[1]
		f1[1] = f[3]
	case 1:
		f0[0] = f[0]
		f1[0] = f[1]
	default:
		fftRadixBig(f0, f1, f, mf)
	}
}

func fftRadixBig(f0, f1, f []uint16, mf uint32) {
	var qBuf [2*(1<<(rsParamFFT-2)) + 1]uint16
	var rBuf [2*(1<<(rsParamFFT-2)) + 1]uint16
	var q0, q1, r0, r1 [1 << (rsParamFFT - 2)]uint16
	defer func() {
		ct.WipeUint16(qBuf[:])
		ct.WipeUint16(rBuf[:])
		ct.WipeUint16(q0[:])
		ct.WipeUint16(q1[:])
		ct.WipeUint16(r0[:])
		ct.WipeUint16(r1[:])
	}()

	nn := 1 << (mf - 2)
	copy(qBuf[:nn], f[3*nn:4*nn])
	copy(qBuf[nn:2*nn], f[3*nn:4*nn])
	copy(rBuf[:2*nn], f[:2*nn])

	for i := 0; i < nn; i++ {
		qBuf[i] ^= f[2*nn+i]
		rBuf[nn+i] ^= qBuf[i]
	}

	fftRadix(q0[:], q1[:], qBuf[:], mf-1)
	fftRadix(r0[:], r1[:], rBuf[:], mf-1)

	copy(f0[:nn], r0[:nn])
	copy(f0[nn:2*nn], q0[:nn])
	copy(f1[:nn], r1[:nn])
	copy(f1[nn:2*nn], q1[:nn])
}

func fftRec(w []uint16, f []uint16, fCoeffs int, m uint8, mf uint32, betas []uint16) {
	var f0, f1 [1 << (rsParamFFT - 2)]uint16
	var gammas, deltas [rsParamM - 2]uint16
	var gammaSums, u, v [1 << (rsParamM - 2)]uint16
	var tmp [rsParamM - (rsParamFFT - 1)]uint16
	defer func() {
		ct.WipeUint16(f0[:])
		ct.WipeUint16(f1[:])
		ct.WipeUint16(u[:])
		ct.WipeUint16(v[:])
		ct.WipeUint16(tmp[:])
	}()

	if mf == 1 {
		for i := 0; i < int(m); i++ {
			tmp[i] = gfMul(betas[i], f[1])
		}
		w[0] = f[0]
		x := 1
		for j := 0; j < int(m); j++ {
			for k := 0; k < x; k++ {
				w[x+k] = w[k] ^ tmp[j]
			}
			x <<= 1
		}
		return
	}

	if betas[m-1] != 1 {
		betaMPow := uint16(1)
		x := 1 << mf
		for i := 1; i < x; i++ {
			betaMPow = gfMul(betaMPow, betas[m-1])
			f[i] = gfMul(betaMPow, f[i])
		}
	}

	fftRadix(f0[:], f1[:], f, mf)

	invBeta := gfInverse(betas[m-1])
	for i := 0; i+1 < int(m); i++ {
		gammas[i] = gfMul(betas[i], invBeta)
		deltas[i] = gfSquare(gammas[i]) ^ gammas[i]
	}
	computeSubsetSums(gammaSums[:], gammas[:], int(m)-1)

	fftRec(u[:], f0[:], (fCoeffs+1)/2, m-1, mf-1, deltas[:])

	k := 1 << (m - 1)
	if fCoeffs <= 3 {
		w[0] = u[0]
		w[k] = u[0] ^ f1[0]
		for i := 1; i < k; i++ {
			w[i] = u[i] ^ gfMul(gammaSums[i], f1[0])
			w[k+i] = w[i] ^ f1[0]
		}
	} else {
		fftRec(v[:], f1[:], fCoeffs/2, m-1, mf-1, deltas[:])
		copy(w[k:2*k], v[:k])
		w[0] = u[0]
		w[k] ^= u[0]
		for i := 1; i < k; i++ {
			w[i] = u[i] ^ gfMul(gammaSums[i], v[i])
			w[k+i] ^= w[i]
		}
	}
}

func additiveFFT(w *[1 << rsParamM]uint16, f []uint16, fCoeffs int) {
	var betas [rsParamM - 1]uint16
	var betaSums [1 << (rsParamM - 1)]uint16
	var f0, f1 [1 << (rsParamFFT - 1)]uint16
	var deltas [rsParamM - 1]uint16
	var u, v [1 << (rsParamM - 1)]uint16
	defer func() {
		ct.WipeUint16(f0[:])
		ct.WipeUint16(f1[:])
		ct.WipeUint16(u[:])
		ct.WipeUint16(v[:])
	}()

	computeFFTBetas(&betas)
	computeSubsetSums(betaSums[:], betas[:], rsParamM-1)
	fftRadix(f0[:], f1[:], f, rsParamFFT)
	for i := 0; i < rsParamM-1; i++ {
		deltas[i] = gfSquare(betas[i]) ^ betas[i]
	}

	fftRec(u[:], f0[:], (fCoeffs+1)/2, rsParamM-1, rsParamFFT-1, deltas[:])
	fftRec(v[:], f1[:], fCoeffs/2, rsParamM-1, rsParamFFT-1, deltas[:])

	k := 1 << (rsParamM - 1)
	copy(w[k:2*k], v[:k])
	w[0] = u[0]
	w[k] ^= u[0]
	for i := 1; i < k; i++ {
		w[i] = u[i] ^ gfMul(betaSums[i], v[i])
		w[k+i] ^= w[i]
	}
}

func fftRetrieveErrorPoly(errPoly *[1 << rsParamM]uint8, w *[1 << rsParamM]uint16) {
	var gammas [rsParamM - 1]uint16
	var gammaSums [1 << (rsParamM - 1)]uint16

	computeFFTBetas(&gammas)
	computeSubsetSums(gammaSums[:], gammas[:], rsParamM-1)

	k := 1 << (rsParamM - 1)
	errPoly[0] ^= uint8(1 ^ ((uint16(0) - w[0]) >> 15))
	errPoly[0] ^= uint8(1 ^ ((uint16(0) - w[k]) >> 15))

	for i := 1; i < k; i++ {
		// gammaSums[i] and gammaSums[i]^1 are public constants (non-zero for i >= 1).
		idx1 := 255 - gfLog[gammaSums[i]]
		errPoly[idx1] ^= uint8(1 ^ ((uint16(0) - w[i]) >> 15))

		idx2 := 255 - gfLog[gammaSums[i]^1]
		errPoly[idx2] ^= uint8(1 ^ ((uint16(0) - w[k+i]) >> 15))
	}
}

func rsComputeZPoly(p *ParamSet, z, sigma []uint16, degree uint16, syndromes []uint16) {
	delta := p.Delta
	z[0] = 1
	for i := 1; i < delta+1; i++ {
		mask := uint16(0) - ((uint16(i) - degree - 1) >> 15)
		z[i] = mask & sigma[i]
	}
	z[1] ^= syndromes[0]
	for i := 2; i <= delta; i++ {
		mask := uint16(0) - ((uint16(i) - degree - 1) >> 15)
		z[i] ^= mask & syndromes[i-1]
		for j := 1; j < i; j++ {
			z[i] ^= mask & gfMul(sigma[j], syndromes[i-j-1])
		}
	}
}

func rsComputeErrorValues(p *ParamSet, errVals []uint16, z []uint16, errPoly *[1 << rsParamM]uint8) {
	delta := p.Delta
	n1 := p.N1

	var betaJ [32]uint16
	var eJ [32]uint16
	defer ct.WipeUint16(betaJ[:])
	defer ct.WipeUint16(eJ[:])

	deltaCounter := uint16(0)
	for i := 0; i < n1; i++ {
		found := uint16(0)
		// mask1 = 0xFFFF iff errPoly[i] != 0
		mask1 := uint16(int32(-int32(errPoly[i])) >> 31)
		for j := 0; j < delta; j++ {
			// mask2 = 0xFFFF iff j == deltaCounter (0 otherwise)
			diff := uint32(uint16(j) ^ deltaCounter)
			eq := ((diff | -diff) >> 31) ^ 1
			mask2 := uint16(0) - uint16(eq)
			betaJ[j] += mask1 & mask2 & gfExp[i]
			found += mask1 & mask2 & 1
		}
		deltaCounter += found
	}
	deltaReal := deltaCounter

	for i := 0; i < delta; i++ {
		tmp1 := uint16(1)
		tmp2 := uint16(1)
		inv := gfInverse(betaJ[i])
		invPow := uint16(1)

		for j := 1; j <= delta; j++ {
			invPow = gfMul(invPow, inv)
			tmp1 ^= gfMul(invPow, z[j])
		}
		for k := 1; k < delta; k++ {
			idx := i + k
			if idx >= delta {
				idx -= delta
			}
			tmp2 = gfMul(tmp2, 1^gfMul(inv, betaJ[idx]))
		}
		// mask1 = 0xFFFF iff i < deltaReal
		mask1 := uint16(int16(uint16(i)-deltaReal) >> 15)
		eJ[i] = mask1 & gfMul(tmp1, gfInverse(tmp2))
	}

	deltaCounter = 0
	for i := 0; i < n1; i++ {
		found := uint16(0)
		mask1 := uint16(int32(-int32(errPoly[i])) >> 31)
		for j := 0; j < delta; j++ {
			mask2 := ^uint16(int32(-int32(uint16(j)^deltaCounter)) >> 31)
			errVals[i] += mask1 & mask2 & eJ[j]
			found += mask1 & mask2 & 1
		}
		deltaCounter += found
	}
}

// rsDecode decodes cdw (len N1, modified in place) into msg (len K) in constant time.
func rsDecode(p *ParamSet, msg, cdw []byte) {
	var syndromes [64]uint16 // max 2*Delta = 58
	var sigma [1 << rsParamFFT]uint16
	var w [1 << rsParamM]uint16
	var errPoly [1 << rsParamM]uint8
	var z [96]uint16       // max N1 = 90
	var errVals [96]uint16 // max N1 = 90
	defer func() {
		ct.WipeUint16(syndromes[:])
		ct.WipeUint16(sigma[:])
		ct.WipeUint16(w[:])
		ct.WipeBytes(errPoly[:])
		ct.WipeUint16(z[:])
		ct.WipeUint16(errVals[:])
	}()

	rsComputeSyndromes(p, syndromes[:2*p.Delta], cdw)
	deg := rsComputeELP(p, sigma[:], syndromes[:2*p.Delta])
	additiveFFT(&w, sigma[:], p.Delta+1)
	fftRetrieveErrorPoly(&errPoly, &w)
	rsComputeZPoly(p, z[:], sigma[:], deg, syndromes[:2*p.Delta])
	rsComputeErrorValues(p, errVals[:], z[:], &errPoly)

	for i := 0; i < p.N1; i++ {
		cdw[i] ^= byte(errVals[i])
	}
	copy(msg[:p.K], cdw[p.G-1:p.G-1+p.K])
}
