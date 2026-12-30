// Package frodokem implements ISO/IEC 18033-2:2006/Amd 2:2026 FrodoKEM-1344-AES
// (NIST Category 5, salted Fujisaki–Okamoto transform, unstructured plain LWE)
// in pure Go with zero external dependencies.
//
// Design highlights:
//   - Public matrix A (1344 x 1344 over Z_{2^16}) is expanded on the fly via
//     Go stdlib crypto/aes (hardware AES-NI / ARMv8-AES) into a tiny row buffer
//     (~2.7 KB), eliminating the 3.61 MB heap amplification vector (SC-07).
//   - Noise sampling uses widened uint32 branchless CDT comparisons with zero
//     early-exit loops.
//   - All secret-dependent matrix products are dense (zero zero-skipping).
//   - Verified bit-for-bit against the official liboqs / ISO FrodoKEM-1344-AES
//     NIST KAT SHA-256 digest in frodokem_test.go.
package frodokem

import (
	"crypto/aes"
	"crypto/rand"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/BackendStack21/k-mosaic-go/v3/internal/ct"
)

const (
	N              = 1344
	NBar           = 8
	LogQ           = 16
	ExtractedBits  = 4
	StripeStep     = 8 // 8 uint16 values per 128-bit AES block
	BytesSeedA     = 16
	BytesMu        = 32
	BytesPKHash    = 32
	BytesSalt      = 64
	BytesSeedSE    = 64
	SharedKeySize  = 32
	KeyGenSeedSize = SharedKeySize + BytesSeedSE + BytesSeedA // 112 B: s[32] || seedSE[64] || z[16]
	EncapsSeedSize = BytesMu + BytesSalt                      // 96 B: mu[32] || salt[64]

	PublicKeySize  = BytesSeedA + N*NBar*2                                  // 21,520 B
	CiphertextSize = N*NBar*2 + NBar*NBar*2 + BytesSalt                     // 21,696 B
	SecretKeySize  = SharedKeySize + PublicKeySize + N*NBar*2 + BytesPKHash // 43,088 B
)

// ISO/IEC 18033-2:2006/Amd 2:2026 FrodoKEM-1344 CDF table (len = 7).
var cdfTable = [7]uint16{9142, 23462, 30338, 32361, 32725, 32765, 32767}

// SecretKey holds an expanded FrodoKEM-1344-AES secret key in memory.
type SecretKey struct {
	s      [SharedKeySize]byte
	pk     [PublicKeySize]byte
	sTrans [N * NBar]uint16 // S^T (NBar x N)
	pkh    [BytesPKHash]byte
	wiped  bool
}

// Wipe overwrites all secret key material held in sk and invalidates it.
func (sk *SecretKey) Wipe() {
	if sk == nil {
		return
	}
	sk.wiped = true
	ct.WipeBytes(sk.s[:])
	ct.WipeBytes(sk.pk[:])
	ct.WipeUint16(sk.sTrans[:])
	ct.WipeBytes(sk.pkh[:])
}

// Serialize encodes sk in the exact 43,088-byte ISO/IEC 18033-2 format
// (s || pk || S^T_LE || pkh) for KAT verification.
func (sk *SecretKey) Serialize() []byte {
	if sk == nil || sk.wiped {
		return nil
	}
	out := make([]byte, SecretKeySize)
	pos := 0
	pos += copy(out[pos:], sk.s[:])
	pos += copy(out[pos:], sk.pk[:])
	for _, v := range sk.sTrans {
		binary.LittleEndian.PutUint16(out[pos:pos+2], v)
		pos += 2
	}
	copy(out[pos:], sk.pkh[:])
	return out
}

// sampleN transforms n uniform uint16 values in-place into FrodoKEM-1344
// discrete Gaussian samples using branchless widened uint32 comparisons.
func sampleN(s []uint16) {
	for i := range s {
		raw := s[i]
		prnd := uint32(raw >> 1) // 15-bit unsigned
		sign := uint16(raw & 1)  // 0 or 1
		var sample uint16
		for j := 0; j < len(cdfTable)-1; j++ {
			// 1 if cdfTable[j] < prnd, else 0 (branchless via sign bit of uint32 subtraction).
			sample += uint16((uint32(cdfTable[j]) - prnd) >> 31)
		}
		s[i] = ((-sign) ^ sample) + sign
	}
}

func shake256(out []byte, parts ...[]byte) {
	x := sha3.NewSHAKE256()
	for _, p := range parts {
		_, _ = x.Write(p)
	}
	_, _ = x.Read(out)
	x.Reset()
}

// expandRowAES generates row i (1344 uint16 values) of public matrix A using
// AES-128-ECB on little-endian (i, j, 0..0) blocks (j = 0, 8, ..., 1336).
func expandRowAES(block interface{ Encrypt(dst, src []byte) }, i uint16, row *[N]uint16) {
	var inBlk, outBlk [16]byte
	binary.LittleEndian.PutUint16(inBlk[0:2], i)
	for j := 0; j < N; j += StripeStep {
		binary.LittleEndian.PutUint16(inBlk[2:4], uint16(j))
		block.Encrypt(outBlk[:], inBlk[:])
		row[j+0] = binary.LittleEndian.Uint16(outBlk[0:2])
		row[j+1] = binary.LittleEndian.Uint16(outBlk[2:4])
		row[j+2] = binary.LittleEndian.Uint16(outBlk[4:6])
		row[j+3] = binary.LittleEndian.Uint16(outBlk[6:8])
		row[j+4] = binary.LittleEndian.Uint16(outBlk[8:10])
		row[j+5] = binary.LittleEndian.Uint16(outBlk[10:12])
		row[j+6] = binary.LittleEndian.Uint16(outBlk[12:14])
		row[j+7] = binary.LittleEndian.Uint16(outBlk[14:16])
	}
}

// mulAddASPlusE computes out = A*S + E (N x NBar), streaming A one row at a time.
// sTrans is S^T (NBar x N), e is N x NBar. All loops are dense (zero zero-skipping).
func mulAddASPlusE(out, sTrans, e []uint16, seedA []byte) error {
	blk, err := aes.NewCipher(seedA)
	if err != nil {
		return err
	}
	copy(out, e)
	var aRow [N]uint16
	s0 := sTrans[0*N : 1*N]
	s1 := sTrans[1*N : 2*N]
	s2 := sTrans[2*N : 3*N]
	s3 := sTrans[3*N : 4*N]
	s4 := sTrans[4*N : 5*N]
	s5 := sTrans[5*N : 6*N]
	s6 := sTrans[6*N : 7*N]
	s7 := sTrans[7*N : 8*N]
	for i := 0; i < N; i++ {
		expandRowAES(blk, uint16(i), &aRow)
		var sum0, sum1, sum2, sum3, sum4, sum5, sum6, sum7 uint16
		for j := 0; j < N; j++ {
			a := aRow[j]
			sum0 += a * s0[j]
			sum1 += a * s1[j]
			sum2 += a * s2[j]
			sum3 += a * s3[j]
			sum4 += a * s4[j]
			sum5 += a * s5[j]
			sum6 += a * s6[j]
			sum7 += a * s7[j]
		}
		base := i * NBar
		out[base+0] += sum0
		out[base+1] += sum1
		out[base+2] += sum2
		out[base+3] += sum3
		out[base+4] += sum4
		out[base+5] += sum5
		out[base+6] += sum6
		out[base+7] += sum7
	}
	return nil
}

// mulAddSAPlusE computes out = Sp*A + Ep (NBar x N), streaming A one row at a time.
// Dense inner loop touches every coefficient with zero secret-dependent branching.
func mulAddSAPlusE(out, sp, ep []uint16, seedA []byte) error {
	blk, err := aes.NewCipher(seedA)
	if err != nil {
		return err
	}
	copy(out, ep)
	var aRow [N]uint16
	o0 := out[0*N : 1*N]
	o1 := out[1*N : 2*N]
	o2 := out[2*N : 3*N]
	o3 := out[3*N : 4*N]
	o4 := out[4*N : 5*N]
	o5 := out[5*N : 6*N]
	o6 := out[6*N : 7*N]
	o7 := out[7*N : 8*N]
	for j := 0; j < N; j++ {
		expandRowAES(blk, uint16(j), &aRow)
		s0 := sp[0*N+j]
		s1 := sp[1*N+j]
		s2 := sp[2*N+j]
		s3 := sp[3*N+j]
		s4 := sp[4*N+j]
		s5 := sp[5*N+j]
		s6 := sp[6*N+j]
		s7 := sp[7*N+j]
		for i := 0; i < N; i++ {
			a := aRow[i]
			o0[i] += s0 * a
			o1[i] += s1 * a
			o2[i] += s2 * a
			o3[i] += s3 * a
			o4[i] += s4 * a
			o5[i] += s5 * a
			o6[i] += s6 * a
			o7[i] += s7 * a
		}
	}
	return nil
}

// mulAddSBPlusE computes out = Sp*B + Epp (NBar x NBar).
func mulAddSBPlusE(out, b, sp, epp []uint16) {
	for k := 0; k < NBar; k++ {
		spRow := sp[k*N : (k+1)*N]
		for i := 0; i < NBar; i++ {
			sum := epp[k*NBar+i]
			for j := 0; j < N; j++ {
				sum += spRow[j] * b[j*NBar+i]
			}
			out[k*NBar+i] = sum
		}
	}
}

// mulBS computes out = Bp*S (NBar x NBar) where sTrans is S^T (NBar x N).
func mulBS(out, bp, sTrans []uint16) {
	for i := 0; i < NBar; i++ {
		bpRow := bp[i*N : (i+1)*N]
		for j := 0; j < NBar; j++ {
			sRow := sTrans[j*N : (j+1)*N]
			var sum uint16
			for k := 0; k < N; k++ {
				sum += bpRow[k] * sRow[k]
			}
			out[i*NBar+j] = sum
		}
	}
}

// pack16 packs uint16 values in big-endian byte order (exact ISO FrodoKEM-1344 frodo_pack for LogQ=16).
func pack16(dst []byte, src []uint16) {
	for i, v := range src {
		binary.BigEndian.PutUint16(dst[2*i:2*i+2], v)
	}
}

// unpack16 unpacks big-endian uint16 values (exact ISO FrodoKEM-1344 frodo_unpack for LogQ=16).
func unpack16(dst []uint16, src []byte) {
	for i := range dst {
		dst[i] = binary.BigEndian.Uint16(src[2*i : 2*i+2])
	}
}

func keyEncode(out []uint16, mu []byte) {
	const mask = uint64((1 << ExtractedBits) - 1)
	pos := 0
	for i := 0; i < (NBar*NBar)/8; i++ {
		base := i * ExtractedBits
		temp := uint64(mu[base]) |
			(uint64(mu[base+1]) << 8) |
			(uint64(mu[base+2]) << 16) |
			(uint64(mu[base+3]) << 24)
		for j := 0; j < 8; j++ {
			out[pos] = uint16((temp & mask) << (LogQ - ExtractedBits))
			temp >>= ExtractedBits
			pos++
		}
	}
}

func keyDecode(out []byte, in []uint16) {
	const maskEx = uint16((1 << ExtractedBits) - 1)
	const roundOff = uint16(1 << (LogQ - ExtractedBits - 1))
	idx := 0
	for i := 0; i < (NBar*NBar)/8; i++ {
		var tempLong uint64
		for j := 0; j < 8; j++ {
			t := (in[idx] + roundOff) >> (LogQ - ExtractedBits)
			tempLong = (tempLong >> ExtractedBits) | (uint64(t&maskEx) << (7 * ExtractedBits))
			idx++
		}
		base := i * ExtractedBits
		out[base] = byte(tempLong)
		out[base+1] = byte(tempLong >> 8)
		out[base+2] = byte(tempLong >> 16)
		out[base+3] = byte(tempLong >> 24)
	}
}

// ctVerifyUint16 returns 0 if a == b, else 1, in constant time.
func ctVerifyUint16(a, b []uint16) uint16 {
	var diff uint16
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return uint16((uint32(diff) | -uint32(diff)) >> 31)
}

// KeyGenFromSeed deterministically generates a FrodoKEM-1344-AES keypair from
// a 112-byte ISO seed: s[32] || seedSE[64] || z[16].
func KeyGenFromSeed(seed []byte) ([]byte, *SecretKey, error) {
	if len(seed) != KeyGenSeedSize {
		return nil, nil, fmt.Errorf("frodokem1344: seed must be %d bytes", KeyGenSeedSize)
	}
	sk := &SecretKey{}
	copy(sk.s[:], seed[:SharedKeySize])
	seedSE := seed[SharedKeySize : SharedKeySize+BytesSeedSE]
	z := seed[SharedKeySize+BytesSeedSE:]

	// seed_A = SHAKE256(z, 16)
	shake256(sk.pk[:BytesSeedA], z)

	// Sample S^T (NBar x N) and E (N x NBar) from SHAKE256(0x5F || seedSE).
	// Heap-allocated so goroutine stack frames stay small (< 4 KB, avoiding copystack).
	raw := make([]byte, 2*N*NBar*2)
	defer ct.WipeBytes(raw)
	dom := [1]byte{0x5F}
	shake256(raw, dom[:], seedSE)

	e := make([]uint16, N*NBar)
	defer ct.WipeUint16(e)
	for i := 0; i < N*NBar; i++ {
		sk.sTrans[i] = binary.LittleEndian.Uint16(raw[2*i : 2*i+2])
	}
	offE := N * NBar * 2
	for i := 0; i < N*NBar; i++ {
		e[i] = binary.LittleEndian.Uint16(raw[offE+2*i : offE+2*i+2])
	}
	sampleN(sk.sTrans[:])
	sampleN(e)

	b := make([]uint16, N*NBar)
	if err := mulAddASPlusE(b, sk.sTrans[:], e, sk.pk[:BytesSeedA]); err != nil {
		sk.Wipe()
		return nil, nil, err
	}
	pack16(sk.pk[BytesSeedA:], b)
	shake256(sk.pkh[:], sk.pk[:])

	pk := make([]byte, PublicKeySize)
	copy(pk, sk.pk[:])
	return pk, sk, nil
}

// EncapsDerand encapsulates deterministically using 96-byte randomness (mu[32] || salt[64]).
func EncapsDerand(pk, randomness []byte) (ctOut, ss []byte, err error) {
	if len(pk) != PublicKeySize {
		return nil, nil, errors.New("frodokem1344: invalid public key length")
	}
	if len(randomness) != EncapsSeedSize {
		return nil, nil, fmt.Errorf("frodokem1344: encaps seed must be %d bytes", EncapsSeedSize)
	}
	pkSeedA := pk[:BytesSeedA]
	pkB := pk[BytesSeedA:]
	mu := randomness[:BytesMu]
	salt := randomness[BytesMu:]

	var pkh [BytesPKHash]byte
	shake256(pkh[:], pk)

	var g2out [BytesSeedSE + SharedKeySize]byte
	defer ct.WipeBytes(g2out[:])
	shake256(g2out[:], pkh[:], mu, salt)
	seedSE := g2out[:BytesSeedSE]
	k := g2out[BytesSeedSE:]

	// Sample Sp, Ep, Epp from SHAKE256(0x96 || seedSE).
	raw := make([]byte, (2*N+NBar)*NBar*2)
	defer ct.WipeBytes(raw)
	dom := [1]byte{0x96}
	shake256(raw, dom[:], seedSE)

	sp := make([]uint16, N*NBar)
	ep := make([]uint16, N*NBar)
	var epp [NBar * NBar]uint16
	defer ct.WipeUint16(sp)
	defer ct.WipeUint16(ep)
	defer ct.WipeUint16(epp[:])

	for i := range sp {
		sp[i] = binary.LittleEndian.Uint16(raw[2*i : 2*i+2])
	}
	offEp := N * NBar * 2
	for i := range ep {
		ep[i] = binary.LittleEndian.Uint16(raw[offEp+2*i : offEp+2*i+2])
	}
	offEpp := 2 * N * NBar * 2
	for i := range epp {
		epp[i] = binary.LittleEndian.Uint16(raw[offEpp+2*i : offEpp+2*i+2])
	}
	sampleN(sp)
	sampleN(ep)
	sampleN(epp[:])

	bp := make([]uint16, N*NBar)
	if err := mulAddSAPlusE(bp, sp, ep, pkSeedA); err != nil {
		return nil, nil, err
	}

	b := make([]uint16, N*NBar)
	unpack16(b, pkB)
	var v [NBar * NBar]uint16
	defer ct.WipeUint16(v[:])
	mulAddSBPlusE(v[:], b, sp, epp[:])

	var c [NBar * NBar]uint16
	keyEncode(c[:], mu)
	for i := range c {
		c[i] += v[i]
	}

	ctOut = make([]byte, CiphertextSize)
	pack16(ctOut[:N*NBar*2], bp)
	pack16(ctOut[N*NBar*2:N*NBar*2+NBar*NBar*2], c[:])
	copy(ctOut[CiphertextSize-BytesSalt:], salt)

	ss = make([]byte, SharedKeySize)
	shake256(ss, ctOut, k)
	return ctOut, ss, nil
}

// Encaps generates fresh CSPRNG (mu || salt) and encapsulates under pk.
func Encaps(pk []byte) ([]byte, []byte, error) {
	var randomness [EncapsSeedSize]byte
	defer ct.WipeBytes(randomness[:])
	if _, err := io.ReadFull(rand.Reader, randomness[:]); err != nil {
		return nil, nil, err
	}
	return EncapsDerand(pk, randomness[:])
}

// Decaps decapsulates ctIn under sk in constant time with implicit rejection.
func Decaps(sk *SecretKey, ctIn []byte) ([]byte, error) {
	if sk == nil || sk.wiped {
		return nil, errors.New("frodokem1344: nil or wiped secret key")
	}
	if len(ctIn) != CiphertextSize {
		return nil, errors.New("frodokem1344: invalid ciphertext length")
	}
	ctC1 := ctIn[:N*NBar*2]
	ctC2 := ctIn[N*NBar*2 : N*NBar*2+NBar*NBar*2]
	salt := ctIn[CiphertextSize-BytesSalt:]

	bp := make([]uint16, N*NBar)
	var c [NBar * NBar]uint16
	unpack16(bp, ctC1)
	unpack16(c[:], ctC2)

	var w [NBar * NBar]uint16
	defer ct.WipeUint16(w[:])
	mulBS(w[:], bp, sk.sTrans[:])
	for i := range w {
		w[i] = c[i] - w[i]
	}

	var muPrime [BytesMu]byte
	defer ct.WipeBytes(muPrime[:])
	keyDecode(muPrime[:], w[:])

	var g2out [BytesSeedSE + SharedKeySize]byte
	defer ct.WipeBytes(g2out[:])
	shake256(g2out[:], sk.pkh[:], muPrime[:], salt)
	seedSEPrime := g2out[:BytesSeedSE]
	kPrime := g2out[BytesSeedSE:]

	// Re-encrypt Sp, Ep, Epp, BBp, CC.
	raw := make([]byte, (2*N+NBar)*NBar*2)
	defer ct.WipeBytes(raw)
	dom := [1]byte{0x96}
	shake256(raw, dom[:], seedSEPrime)

	sp := make([]uint16, N*NBar)
	ep := make([]uint16, N*NBar)
	var epp [NBar * NBar]uint16
	defer ct.WipeUint16(sp)
	defer ct.WipeUint16(ep)
	defer ct.WipeUint16(epp[:])

	for i := range sp {
		sp[i] = binary.LittleEndian.Uint16(raw[2*i : 2*i+2])
	}
	offEp := N * NBar * 2
	for i := range ep {
		ep[i] = binary.LittleEndian.Uint16(raw[offEp+2*i : offEp+2*i+2])
	}
	offEpp := 2 * N * NBar * 2
	for i := range epp {
		epp[i] = binary.LittleEndian.Uint16(raw[offEpp+2*i : offEpp+2*i+2])
	}
	sampleN(sp)
	sampleN(ep)
	sampleN(epp[:])

	bbp := make([]uint16, N*NBar)
	defer ct.WipeUint16(bbp)
	if err := mulAddSAPlusE(bbp, sp, ep, sk.pk[:BytesSeedA]); err != nil {
		return nil, err
	}

	b := make([]uint16, N*NBar)
	unpack16(b, sk.pk[BytesSeedA:])
	mulAddSBPlusE(w[:], b, sp, epp[:])

	var cc [NBar * NBar]uint16
	defer ct.WipeUint16(cc[:])
	keyEncode(cc[:], muPrime[:])
	for i := range cc {
		cc[i] += w[i]
	}

	// Constant-time equality check & implicit rejection selection.
	mismatch := ctVerifyUint16(bp, bbp) | ctVerifyUint16(c[:], cc[:])
	validBit := int(1 - mismatch) // 1 if equal, 0 if mismatch

	var finK [SharedKeySize]byte
	defer ct.WipeBytes(finK[:])
	ct.SelectBytes(validBit, finK[:], kPrime, sk.s[:])

	ss := make([]byte, SharedKeySize)
	shake256(ss, ctIn, finK[:])
	return ss, nil
}

// ---------------------------------------------------------------------------
// combiner.KEMPrimitive Adapter
// ---------------------------------------------------------------------------

// Primitive1344AES adapts ISO FrodoKEM-1344-AES to combiner.KEMPrimitive.
type Primitive1344AES struct{}

func (Primitive1344AES) KeyGen(seed []byte) ([]byte, any, error) {
	return KeyGenFromSeed(seed)
}

func (Primitive1344AES) ValidatePK(pk []byte) error {
	if len(pk) != PublicKeySize {
		return errors.New("frodokem1344: invalid public key length")
	}
	return nil
}

func (Primitive1344AES) ValidateCT(ctIn []byte) error {
	if len(ctIn) != CiphertextSize {
		return errors.New("frodokem1344: invalid ciphertext length")
	}
	// All 21,696-byte strings are syntactically canonical (LogQ=16, 0 padding bits).
	return nil
}

func (Primitive1344AES) Encaps(pk []byte) ([]byte, []byte, error) {
	return Encaps(pk)
}

func (Primitive1344AES) Decaps(sk any, ctIn []byte) ([]byte, error) {
	s, ok := sk.(*SecretKey)
	if !ok || s == nil {
		return nil, errors.New("frodokem1344: invalid secret key handle")
	}
	return Decaps(s, ctIn)
}

func (Primitive1344AES) WipeSK(sk any) {
	if s, ok := sk.(*SecretKey); ok {
		s.Wipe()
	}
}
