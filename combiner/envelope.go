package combiner

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"fmt"
	"math"

	kmosaic "github.com/BackendStack21/k-mosaic-go/v3"
	"github.com/BackendStack21/k-mosaic-go/v3/internal/ct"
	"github.com/BackendStack21/k-mosaic-go/v3/suite"
	"github.com/BackendStack21/k-mosaic-go/v3/wire"
)

const (
	// MaxPlaintextSize is the AES-256-GCM maximum plaintext length (2^32 - 2 blocks).
	MaxPlaintextSize uint64 = (1<<32 - 2) * 16

	aeadKeySize = 32
	gcmNonceLen = 12
	aadOverhead = wire.HeaderSize + suite.DualHashSize*2 + 8
)

// EnvelopeSeal encrypts plaintext and authenticates callerAAD under ek using
// D-SKEM + Go stdlib AES-256-GCM + Chan–Rogaway Dual-Hash CTX key commitment.
//
// Wire layout:
//
//	envHeader[16] || ctWire[CTSize] || c_gcm[len(plaintext)] || T_gcm[16] || T*[48 or 64]
func EnvelopeSeal(ek *KEMEncapsKey, plaintext, callerAAD []byte) ([]byte, error) {
	if !ek.valid() {
		return nil, fmt.Errorf("%w: invalid encaps key", kmosaic.ErrInvalidKey)
	}
	if uint64(len(plaintext)) > MaxPlaintextSize {
		return nil, kmosaic.ErrMessageTooLarge
	}
	// Guard signed int capacity overflow on 32-bit platforms.
	envOverhead := uint64(ek.pair.Info.MinEnvelopeSize())
	if uint64(len(plaintext)) > uint64(math.MaxInt)-envOverhead {
		return nil, kmosaic.ErrMessageTooLarge
	}
	if uint64(len(callerAAD)) > uint64(math.MaxInt)-uint64(aadOverhead) {
		return nil, kmosaic.ErrMessageTooLarge
	}

	ctWire, k64, ctHash, err := DSKEMEncapsInternal(ek)
	if err != nil {
		return nil, err
	}
	defer ct.WipeBytes(k64[:])

	envHeader := wire.EncodeHeader(wire.TypeEnvelope, ek.pair.Info.ID)
	aeadKey, nonce := deriveEnvelopeKeys(&k64, &envHeader, &ek.pkHash, &ctHash)
	defer ct.WipeBytes(aeadKey[:])
	defer ct.WipeBytes(nonce[:])

	aad := buildEnvelopeAAD(&envHeader, &ek.pkHash, &ctHash, callerAAD)
	aadHash := DualHash(aad)

	block, err := aes.NewCipher(aeadKey[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	sealed := gcm.Seal(nil, nonce[:], plaintext, aad)
	gcmTag := sealed[len(sealed)-suite.GCMTagSize:]
	ctxTag := computeCTXTag(&aeadKey, &envHeader, &nonce, gcmTag, &aadHash, ek.pair.Info.CTXTagSize)

	totalLen := wire.HeaderSize + len(ctWire) + len(sealed) + len(ctxTag)
	out := make([]byte, 0, totalLen)
	out = append(out, envHeader[:]...)
	out = append(out, ctWire...)
	out = append(out, sealed...)
	out = append(out, ctxTag...)
	return out, nil
}

// EnvelopeOpen decrypts and verifies a KMOS3-Envelope under dk and callerAAD.
//
// Security invariants:
//   - Holds a single dk.mu.RLock() across decapsulation and AEAD decryption so
//     dk.Close() blocks until k64, aeadKey, and nonce are wiped (no TOCTOU).
//   - Enforces MaxPlaintextSize and wire framing BEFORE touching secret keys.
//   - ALWAYS executes BOTH AES-256-GCM.Open AND Dual-Hash CTX tag verification
//     unconditionally before checking the combined constant-time bitmask, wiping
//     expectedCTX and plaintext buffer on failure.
//     (Note: on generic non-AES-NI targets without stitched AES-GCM, Go stdlib's
//     gcm_generic verifies GHASH before CTR decryption; full constant-time
//     rejection relies on stitched AES-NI/ARMv8-AES hardware acceleration.)
func EnvelopeOpen(dk *KEMDecapsKey, envelope, callerAAD []byte) ([]byte, error) {
	if dk == nil {
		return nil, fmt.Errorf("%w: nil decaps key", kmosaic.ErrInvalidKey)
	}
	if uint64(len(callerAAD)) > uint64(math.MaxInt)-uint64(aadOverhead) {
		return nil, kmosaic.ErrMessageTooLarge
	}

	dk.mu.RLock()
	defer dk.mu.RUnlock()
	if dk.closed {
		return nil, kmosaic.ErrClosed
	}
	if !dk.pair.valid() || !dk.ek.valid() {
		return nil, fmt.Errorf("%w: uninitialized decaps key", kmosaic.ErrInvalidKey)
	}
	info := dk.pair.Info
	pkHash := dk.ek.pkHash

	envHeader, id, body, err := wire.ParseHeader(envelope, wire.TypeEnvelope)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", kmosaic.ErrInvalidCiphertext, err)
	}
	if id != info.ID {
		return nil, fmt.Errorf("%w: envelope suite 0x%04x does not match key suite 0x%04x", kmosaic.ErrInvalidSuite, uint16(id), uint16(info.ID))
	}
	ctWire, gcmSealed, ctxTagWire, err := wire.SplitEnvelope(body, info.CTSize(), suite.GCMTagSize, info.CTXTagSize)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", kmosaic.ErrInvalidCiphertext, err)
	}
	ptLen := len(gcmSealed) - suite.GCMTagSize
	if uint64(ptLen) > MaxPlaintextSize {
		return nil, kmosaic.ErrMessageTooLarge
	}

	k64, ctHash, err := dskemDecapsInternalLocked(dk, ctWire)
	if err != nil {
		return nil, err
	}
	defer ct.WipeBytes(k64[:])

	aeadKey, nonce := deriveEnvelopeKeys(&k64, &envHeader, &pkHash, &ctHash)
	defer ct.WipeBytes(aeadKey[:])
	defer ct.WipeBytes(nonce[:])

	aad := buildEnvelopeAAD(&envHeader, &pkHash, &ctHash, callerAAD)
	aadHash := DualHash(aad)

	block, err := aes.NewCipher(aeadKey[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	gcmTag := gcmSealed[ptLen:]
	plaintextBuf := make([]byte, 0, ptLen)
	pt, gcmErr := gcm.Open(plaintextBuf, nonce[:], gcmSealed, aad)
	gcmOK := 0
	if gcmErr == nil {
		gcmOK = 1
	}

	expectedCTX := computeCTXTag(&aeadKey, &envHeader, &nonce, gcmTag, &aadHash, info.CTXTagSize)
	defer ct.WipeBytes(expectedCTX)
	ctxOK := subtle.ConstantTimeCompare(expectedCTX, ctxTagWire)

	if (gcmOK & ctxOK) != 1 {
		// Single deterministic wipe over the entire preallocated backing buffer.
		ct.WipeBytes(plaintextBuf[:cap(plaintextBuf)])
		return nil, kmosaic.ErrAuthentication
	}
	return pt, nil
}

func deriveEnvelopeKeys(k64 *[suite.InternalKeyLen]byte, envHeader *[wire.HeaderSize]byte, pkHash, ctHash *[suite.DualHashSize]byte) (aeadKey [aeadKeySize]byte, nonce [gcmNonceLen]byte) {
	km := DualPRF64(k64[:], "kmosaic-v3-env-kdf\x00", envHeader[:], pkHash[:], ctHash[:])
	copy(aeadKey[:], km[:aeadKeySize])
	copy(nonce[:], km[aeadKeySize:aeadKeySize+gcmNonceLen])
	ct.WipeBytes(km[:])
	return aeadKey, nonce
}

func buildEnvelopeAAD(envHeader *[wire.HeaderSize]byte, pkHash, ctHash *[suite.DualHashSize]byte, callerAAD []byte) []byte {
	aad := make([]byte, 0, aadOverhead+len(callerAAD))
	aad = append(aad, envHeader[:]...)
	aad = append(aad, pkHash[:]...)
	aad = append(aad, ctHash[:]...)
	aad = appendUint64LE(aad, uint64(len(callerAAD)))
	aad = append(aad, callerAAD...)
	return aad
}

func computeCTXTag(
	aeadKey *[aeadKeySize]byte,
	envHeader *[wire.HeaderSize]byte,
	nonce *[gcmNonceLen]byte,
	gcmTag []byte,
	aadHash *[suite.DualHashSize]byte,
	tagLen int,
) []byte {
	full := DualPRF64(aeadKey[:], "kmosaic-v3-ctx\x00", envHeader[:], nonce[:], gcmTag, aadHash[:])
	out := make([]byte, tagLen)
	copy(out, full[:tagLen])
	ct.WipeBytes(full[:])
	return out
}
