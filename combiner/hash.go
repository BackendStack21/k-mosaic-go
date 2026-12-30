// Package combiner implements the post-quantum entangled combiners of kMOSAIC v3:
//
//   - DualHash / DualPRF: SHA-512 (Merkle–Damgård) paired with SHA3-512 / SHAKE256
//     (Keccak sponge) so no single symmetric hash permutation is a single point of
//     failure in the combiner layer or signature suites.
//   - D-SKEM: Dual-Hash Split-Key Entangled KEM combiner (IND-CCA2 in the
//     standard-model Split-Key PRF model and QROM; strong key/ciphertext binding;
//     zero cross-stage side-channel amplification).
//   - TE-SIG: BUFF-complete chained entangled signatures with mandatory
//     verify-after-sign fault defense (EUF-CMA and BUFF resilient to compromise of
//     either leg; SUF-CMA survives compromise of inner Leg 1 while outer Leg 2
//     remains SUF-CMA).
//   - KMOS3-Envelope: Chan–Rogaway Dual-Hash CTX key-committing AEAD envelope.
package combiner

import (
	"crypto/sha3"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"io"
	"strings"

	"github.com/BackendStack21/k-mosaic-go/v3/internal/ct"
	"github.com/BackendStack21/k-mosaic-go/v3/suite"
)

const (
	shake256Rate   = 136
	sha512BlockLen = 128
)

// DualHash computes SHA-512(parts...) || SHA3-512(parts...) as a 128-byte digest.
// Callers MUST ensure parts are unambiguously framed (fixed-length fields or
// explicit length prefixes).
func DualHash(parts ...[]byte) [suite.DualHashSize]byte {
	var out [suite.DualHashSize]byte
	h2 := sha512.New()
	h3 := sha3.New512()
	defer func() {
		ct.WipeHash(h2)
		h3.Reset()
	}()
	for _, p := range parts {
		_, _ = h2.Write(p)
		_, _ = h3.Write(p)
	}
	h2.Sum(out[:0])
	h3.Sum(out[64:64])
	return out
}

// DualHashReader computes SHA-512(prefix... || r) || SHA3-512(prefix... || r)
// in a single streaming pass over r.
func DualHashReader(prefix [][]byte, r io.Reader) ([suite.DualHashSize]byte, error) {
	var out [suite.DualHashSize]byte
	h2 := sha512.New()
	h3 := sha3.New512()
	defer func() {
		ct.WipeHash(h2)
		h3.Reset()
	}()
	for _, p := range prefix {
		_, _ = h2.Write(p)
		_, _ = h3.Write(p)
	}
	if _, err := io.Copy(io.MultiWriter(h2, h3), r); err != nil {
		return out, err
	}
	h2.Sum(out[:0])
	h3.Sum(out[64:64])
	return out, nil
}

// hmacSHA512Stack computes RFC 2104 HMAC-SHA-512 for keys of length 1..64 bytes
// using wipeable stack pads (avoiding crypto/hmac's unwipeable heap ipad/opad).
func hmacSHA512Stack(secret []byte, domain string, lenByte byte, parts ...[]byte) [64]byte {
	var ipad [sha512BlockLen]byte
	var opad [sha512BlockLen]byte
	copy(ipad[:], secret)
	copy(opad[:], secret)
	for i := range ipad {
		ipad[i] ^= 0x36
		opad[i] ^= 0x5c
	}

	var innerSum [64]byte
	var lb = [1]byte{lenByte}
	h := sha512.New()
	_, _ = h.Write(ipad[:])
	_, _ = h.Write([]byte(domain))
	_, _ = h.Write(lb[:])
	for _, p := range parts {
		_, _ = h.Write(p)
	}
	h.Sum(innerSum[:0])

	var out [64]byte
	h.Reset()
	_, _ = h.Write(opad[:])
	_, _ = h.Write(innerSum[:])
	h.Sum(out[:0])

	ct.WipeHash(h)
	ct.WipeBytes(ipad[:])
	ct.WipeBytes(opad[:])
	ct.WipeBytes(innerSum[:])
	return out
}

// DualPRF64 computes a 64-byte Dual-Hash PRF output combining RFC 2104
// HMAC-SHA-512 and keyed SHAKE256:
//
//	HMAC-SHA-512(key=secret, msg=domain || uint8(|secret|) || parts...)
//	  XOR
//	SHAKE256(domain || uint8(|secret|) || secret || parts..., 64)
//
// Invariants enforced by panic (programming error):
//   - domain MUST end with a single NUL terminator (no interior NUL bytes).
//   - secret MUST be 1..64 bytes, and len(domain) + 1 + len(secret) <= 136 so
//     the entire secret always absorbs strictly inside Keccak-f[1600] Block 1.
//
// DualPRF64Checked validates domain/secret invariants and returns an error
// instead of panicking on invalid arguments.
func DualPRF64Checked(secret []byte, domain string, parts ...[]byte) ([64]byte, error) {
	var zero [64]byte
	if len(domain) == 0 || strings.IndexByte(domain, 0) != len(domain)-1 {
		return zero, errors.New("combiner: DualPRF64 domain must end with a single NUL terminator")
	}
	if len(secret) == 0 || len(secret) > 64 {
		return zero, errors.New("combiner: DualPRF64 secret length must be in [1, 64]")
	}
	if len(domain)+1+len(secret) > shake256Rate {
		return zero, errors.New("combiner: DualPRF64 secret overflows SHAKE256 Block 1")
	}

	var lenByte [1]byte
	lenByte[0] = byte(len(secret))

	// Leg A: Stack-pad HMAC-SHA-512 (Merkle–Damgård PRF).
	out2 := hmacSHA512Stack(secret, domain, lenByte[0], parts...)

	// Leg B: Keyed SHAKE256 (Keccak sponge PRF, secret strictly in Block 1).
	xof := sha3.NewSHAKE256()
	_, _ = xof.Write([]byte(domain))
	_, _ = xof.Write(lenByte[:])
	_, _ = xof.Write(secret)
	for _, p := range parts {
		_, _ = xof.Write(p)
	}
	var out3 [64]byte
	_, _ = xof.Read(out3[:])
	xof.Reset()

	var out [64]byte
	for i := range out {
		out[i] = out2[i] ^ out3[i]
	}
	ct.WipeBytes(out2[:])
	ct.WipeBytes(out3[:])
	return out, nil
}

func DualPRF64(secret []byte, domain string, parts ...[]byte) [64]byte {
	out, err := DualPRF64Checked(secret, domain, parts...)
	if err != nil {
		panic(err.Error())
	}
	return out
}

// DualPRFExpand derives an arbitrary-length (1..128 byte) secret output using
// counter-mode DualPRF64 blocks (uint16BE(outLen) || uint8(block) || parts...)
// so both hash families independently protect every output byte.
func DualPRFExpand(secret []byte, domain string, outLen int, parts ...[]byte) []byte {
	if outLen <= 0 || outLen > 128 {
		panic("combiner: DualPRFExpand outLen must be in [1, 128]")
	}
	out := make([]byte, outLen)
	var ctr [1]byte
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(outLen))

	written := 0
	for block := byte(1); written < outLen; block++ {
		ctr[0] = block
		args := make([][]byte, 0, len(parts)+2)
		args = append(args, lenBuf[:], ctr[:])
		args = append(args, parts...)
		chunk := DualPRF64(secret, domain, args...)
		n := copy(out[written:], chunk[:])
		ct.WipeBytes(chunk[:])
		written += n
	}
	return out
}

// DeriveComponentSeed derives an independent seed of length outLen for
// component leg (1, 2, or 0xFF for prfKey) from masterSeed using DualPRFExpand.
// Accepts masterSeed by pointer to avoid pass-by-value heap escape duplicates.
func DeriveComponentSeed(masterSeed *[suite.MasterSeedSize]byte, id suite.SuiteID, objKind byte, leg byte, outLen int) []byte {
	var ctx [4]byte
	binary.BigEndian.PutUint16(ctx[0:2], uint16(id))
	ctx[2] = objKind
	ctx[3] = leg
	return DualPRFExpand(masterSeed[:], "kmosaic-v3-seed\x00", outLen, ctx[:])
}

func appendUint64LE(dst []byte, v uint64) []byte {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	return append(dst, b[:]...)
}

func suiteIDBytes(id suite.SuiteID) [2]byte {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], uint16(id))
	return b
}
