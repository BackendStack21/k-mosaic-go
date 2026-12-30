package combiner

import (
	"crypto/rand"
	"fmt"
	"io"
	"sync"

	kmosaic "github.com/BackendStack21/k-mosaic-go/v3"
	"github.com/BackendStack21/k-mosaic-go/v3/internal/ct"
	"github.com/BackendStack21/k-mosaic-go/v3/suite"
	"github.com/BackendStack21/k-mosaic-go/v3/wire"
)

// KEMPrimitive is the minimal black-box interface every component KEM leg
// must implement.
//
// Security contract for all implementations:
//   - KeyGen(seed) is deterministic for exact seed length.
//   - ValidatePK(pk) checks exact length and canonical encoding (including zero
//     unused padding bits) without secret data.
//   - ValidateCT(ct) checks exact length and canonical encoding (including zero
//     unused padding bits) before Decaps is invoked.
//   - Decaps(sk, ct) MUST run in constant time with internal implicit rejection
//     for every canonical ciphertext and MUST NOT return an error for a valid
//     (sk, canonical ct) pair.
type KEMPrimitive interface {
	KeyGen(seed []byte) (pk []byte, sk any, err error)
	ValidatePK(pk []byte) error
	ValidateCT(ct []byte) error
	Encaps(pk []byte) (ct, ss []byte, err error)
	Decaps(sk any, ct []byte) (ss []byte, err error)
	WipeSK(sk any)
}

// KEMPair bundles a KEM suite's metadata with its two orthogonal primitives.
type KEMPair struct {
	Info suite.KEMSuiteInfo
	Leg1 KEMPrimitive
	Leg2 KEMPrimitive
}

func (p KEMPair) valid() bool {
	return p.Leg1 != nil && p.Leg2 != nil &&
		p.Info.Leg1PKSize > 0 && p.Info.Leg2PKSize > 0 &&
		p.Info.Leg1CTSize > 0 && p.Info.Leg2CTSize > 0 &&
		p.Info.Leg1Seed >= 1 && p.Info.Leg1Seed <= 128 &&
		p.Info.Leg2Seed >= 1 && p.Info.Leg2Seed <= 128 &&
		p.Info.Leg1SSSize >= 32 && p.Info.Leg1SSSize <= 64 &&
		p.Info.Leg2SSSize >= 32 && p.Info.Leg2SSSize <= 64 &&
		p.Info.CTXTagSize >= 1 && p.Info.CTXTagSize <= 64
}

// KEMEncapsKey is an opaque, immutable composite encapsulation (public) key.
type KEMEncapsKey struct {
	pair   KEMPair
	pk1    []byte
	pk2    []byte
	raw    []byte
	pkHash [suite.DualHashSize]byte
}

func (ek *KEMEncapsKey) valid() bool {
	return ek != nil && ek.pair.valid() && len(ek.pk1) == ek.pair.Info.Leg1PKSize && len(ek.pk2) == ek.pair.Info.Leg2PKSize
}

// SuiteID returns the suite identifier of the key (0 if nil).
func (ek *KEMEncapsKey) SuiteID() suite.SuiteID {
	if ek == nil {
		return 0
	}
	return ek.pair.Info.ID
}

// Info returns the suite metadata of the key.
func (ek *KEMEncapsKey) Info() suite.KEMSuiteInfo {
	if ek == nil {
		return suite.KEMSuiteInfo{}
	}
	return ek.pair.Info
}

// Bytes returns a fresh copy of the canonical Wire Format v5 public key.
func (ek *KEMEncapsKey) Bytes() []byte {
	if !ek.valid() {
		return nil
	}
	return append([]byte(nil), ek.raw...)
}

// Hash returns the 128-byte DualHash(pk) commitment.
func (ek *KEMEncapsKey) Hash() [suite.DualHashSize]byte {
	if ek == nil {
		return [suite.DualHashSize]byte{}
	}
	return ek.pkHash
}

// KEMDecapsKey is an opaque composite decapsulation (secret) key handle.
// Call Close() when finished to wipe expanded secret key material.
type KEMDecapsKey struct {
	mu         sync.RWMutex
	closed     bool
	pair       KEMPair
	masterSeed [suite.MasterSeedSize]byte
	sk1        any
	sk2        any
	ek         *KEMEncapsKey
	rawSK      []byte
}

// SuiteID returns the suite identifier of the key (0 if nil).
func (dk *KEMDecapsKey) SuiteID() suite.SuiteID {
	if dk == nil {
		return 0
	}
	return dk.pair.Info.ID
}

// Info returns the suite metadata of the key.
func (dk *KEMDecapsKey) Info() suite.KEMSuiteInfo {
	if dk == nil {
		return suite.KEMSuiteInfo{}
	}
	return dk.pair.Info
}

// EncapsKey returns the corresponding immutable public encapsulation key.
func (dk *KEMDecapsKey) EncapsKey() *KEMEncapsKey {
	if dk == nil {
		return nil
	}
	dk.mu.RLock()
	defer dk.mu.RUnlock()
	if dk.closed || !dk.ek.valid() {
		return nil
	}
	return dk.ek
}

// Bytes returns a fresh copy of the compact 208-byte Wire Format v5 secret key
// (16 B header || 64 B masterSeed || 128 B DualHash(pk)).
func (dk *KEMDecapsKey) Bytes() ([]byte, error) {
	if dk == nil {
		return nil, kmosaic.ErrInvalidKey
	}
	dk.mu.RLock()
	defer dk.mu.RUnlock()
	if dk.closed {
		return nil, kmosaic.ErrClosed
	}
	if len(dk.rawSK) != suite.SecretKeySize {
		return nil, kmosaic.ErrInvalidKey
	}
	return append([]byte(nil), dk.rawSK...), nil
}

// Close wipes secret key material held in memory and marks the handle unusable.
func (dk *KEMDecapsKey) Close() {
	if dk == nil {
		return
	}
	dk.mu.Lock()
	defer dk.mu.Unlock()
	if dk.closed {
		return
	}
	dk.closed = true
	ct.WipeBytes(dk.masterSeed[:])
	ct.WipeBytes(dk.rawSK)
	if dk.sk1 != nil && dk.pair.Leg1 != nil {
		dk.pair.Leg1.WipeSK(dk.sk1)
		dk.sk1 = nil
	}
	if dk.sk2 != nil && dk.pair.Leg2 != nil {
		dk.pair.Leg2.WipeSK(dk.sk2)
		dk.sk2 = nil
	}
}

// DSKEMGenerateKey generates a fresh composite KEM keypair using crypto/rand.
func DSKEMGenerateKey(pair KEMPair) (*KEMDecapsKey, error) {
	var seed [suite.MasterSeedSize]byte
	if _, err := io.ReadFull(rand.Reader, seed[:]); err != nil {
		return nil, fmt.Errorf("kmosaic: csprng failure: %w", err)
	}
	defer ct.WipeBytes(seed[:])
	return DSKEMNewDecapsKeyFromSeed(pair, seed[:])
}

// DSKEMNewDecapsKeyFromSeed deterministically expands a 64-byte master seed
// into a composite KEMDecapsKey handle.
func DSKEMNewDecapsKeyFromSeed(pair KEMPair, masterSeed []byte) (*KEMDecapsKey, error) {
	if !pair.valid() {
		return nil, fmt.Errorf("%w: invalid KEM pair", kmosaic.ErrUnsupportedSuite)
	}
	if len(masterSeed) != suite.MasterSeedSize {
		return nil, fmt.Errorf("%w: master seed must be %d bytes", kmosaic.ErrInvalidKey, suite.MasterSeedSize)
	}
	var seedArr [suite.MasterSeedSize]byte
	copy(seedArr[:], masterSeed)
	defer ct.WipeBytes(seedArr[:])

	seed1 := DeriveComponentSeed(&seedArr, pair.Info.ID, wire.TypeKEMSecretKey, 1, pair.Info.Leg1Seed)
	seed2 := DeriveComponentSeed(&seedArr, pair.Info.ID, wire.TypeKEMSecretKey, 2, pair.Info.Leg2Seed)
	defer ct.WipeBytes(seed1)
	defer ct.WipeBytes(seed2)

	pk1, sk1, err := pair.Leg1.KeyGen(seed1)
	if err != nil {
		return nil, fmt.Errorf("%w: leg 1 keygen: %v", kmosaic.ErrInvalidKey, err)
	}
	pk2, sk2, err := pair.Leg2.KeyGen(seed2)
	if err != nil {
		pair.Leg1.WipeSK(sk1)
		return nil, fmt.Errorf("%w: leg 2 keygen: %v", kmosaic.ErrInvalidKey, err)
	}
	if len(pk1) != pair.Info.Leg1PKSize || len(pk2) != pair.Info.Leg2PKSize {
		pair.Leg1.WipeSK(sk1)
		pair.Leg2.WipeSK(sk2)
		return nil, fmt.Errorf("%w: component public key length mismatch", kmosaic.ErrInvalidKey)
	}
	if err := pair.Leg1.ValidatePK(pk1); err != nil {
		pair.Leg1.WipeSK(sk1)
		pair.Leg2.WipeSK(sk2)
		return nil, fmt.Errorf("%w: leg 1 pk invalid: %v", kmosaic.ErrInvalidKey, err)
	}
	if err := pair.Leg2.ValidatePK(pk2); err != nil {
		pair.Leg1.WipeSK(sk1)
		pair.Leg2.WipeSK(sk2)
		return nil, fmt.Errorf("%w: leg 2 pk invalid: %v", kmosaic.ErrInvalidKey, err)
	}

	hdrPK := wire.EncodeHeader(wire.TypeKEMPublicKey, pair.Info.ID)
	rawPK := make([]byte, 0, pair.Info.PKSize())
	rawPK = append(rawPK, hdrPK[:]...)
	rawPK = append(rawPK, pk1...)
	rawPK = append(rawPK, pk2...)
	pkHash := DualHash(rawPK)

	ek := &KEMEncapsKey{
		pair:   pair,
		pk1:    append([]byte(nil), pk1...),
		pk2:    append([]byte(nil), pk2...),
		raw:    rawPK,
		pkHash: pkHash,
	}

	hdrSK := wire.EncodeHeader(wire.TypeKEMSecretKey, pair.Info.ID)
	rawSK := make([]byte, 0, suite.SecretKeySize)
	rawSK = append(rawSK, hdrSK[:]...)
	rawSK = append(rawSK, seedArr[:]...)
	rawSK = append(rawSK, pkHash[:]...)

	dk := &KEMDecapsKey{
		pair:  pair,
		sk1:   sk1,
		sk2:   sk2,
		ek:    ek,
		rawSK: rawSK,
	}
	copy(dk.masterSeed[:], seedArr[:])
	return dk, nil
}

// DSKEMParseEncapsKey parses and validates a Wire Format v5 KEM public key.
func DSKEMParseEncapsKey(data []byte, resolve func(suite.SuiteID) (KEMPair, error)) (*KEMEncapsKey, error) {
	if resolve == nil {
		return nil, fmt.Errorf("%w: nil suite resolver", kmosaic.ErrUnsupportedSuite)
	}
	_, id, body, err := wire.ParseHeader(data, wire.TypeKEMPublicKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", kmosaic.ErrInvalidKey, err)
	}
	pair, err := resolve(id)
	if err != nil {
		return nil, err
	}
	if !pair.valid() || pair.Info.ID != id {
		return nil, fmt.Errorf("%w: resolver returned mismatched KEM pair", kmosaic.ErrInvalidSuite)
	}
	pk1, pk2, err := wire.SplitFixed2(body, pair.Info.Leg1PKSize, pair.Info.Leg2PKSize)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", kmosaic.ErrInvalidKey, err)
	}
	if err := pair.Leg1.ValidatePK(pk1); err != nil {
		return nil, fmt.Errorf("%w: leg 1 pk: %v", kmosaic.ErrInvalidKey, err)
	}
	if err := pair.Leg2.ValidatePK(pk2); err != nil {
		return nil, fmt.Errorf("%w: leg 2 pk: %v", kmosaic.ErrInvalidKey, err)
	}
	raw := append([]byte(nil), data...)
	return &KEMEncapsKey{
		pair:   pair,
		pk1:    append([]byte(nil), pk1...),
		pk2:    append([]byte(nil), pk2...),
		raw:    raw,
		pkHash: DualHash(raw),
	}, nil
}

// DSKEMLoadDecapsKey parses a 208-byte Wire Format v5 KEM secret key, re-derives
// the public key from masterSeed, and requires ConstantTimeEqual(DualHash(pk), storedPKHash).
func DSKEMLoadDecapsKey(data []byte, resolve func(suite.SuiteID) (KEMPair, error)) (*KEMDecapsKey, error) {
	if resolve == nil {
		return nil, fmt.Errorf("%w: nil suite resolver", kmosaic.ErrUnsupportedSuite)
	}
	_, id, body, err := wire.ParseHeader(data, wire.TypeKEMSecretKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", kmosaic.ErrInvalidKey, err)
	}
	pair, err := resolve(id)
	if err != nil {
		return nil, err
	}
	if !pair.valid() || pair.Info.ID != id {
		return nil, fmt.Errorf("%w: resolver returned mismatched KEM pair", kmosaic.ErrInvalidSuite)
	}
	seed, storedHash, err := wire.SplitFixed2(body, suite.MasterSeedSize, suite.DualHashSize)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", kmosaic.ErrInvalidKey, err)
	}
	dk, err := DSKEMNewDecapsKeyFromSeed(pair, seed)
	if err != nil {
		return nil, err
	}
	if !ct.EqualBytes(dk.ek.pkHash[:], storedHash) {
		dk.Close()
		return nil, kmosaic.ErrKeyMismatch
	}
	return dk, nil
}

// DSKEMEncapsInternal encapsulates against ek and returns the wire ciphertext,
// the full 64-byte Dual-Hash Split-Key secret K64, and the 128-byte DualHash(ct).
func DSKEMEncapsInternal(ek *KEMEncapsKey) (ctWire []byte, k64 [suite.InternalKeyLen]byte, ctHash [suite.DualHashSize]byte, err error) {
	if !ek.valid() {
		return nil, k64, ctHash, fmt.Errorf("%w: invalid encaps key", kmosaic.ErrInvalidKey)
	}
	ct1, ss1, err := ek.pair.Leg1.Encaps(ek.pk1)
	if err != nil {
		return nil, k64, ctHash, fmt.Errorf("%w: leg 1 encaps: %v", kmosaic.ErrInvalidKey, err)
	}
	defer ct.WipeBytes(ss1)

	ct2, ss2, err := ek.pair.Leg2.Encaps(ek.pk2)
	if err != nil {
		return nil, k64, ctHash, fmt.Errorf("%w: leg 2 encaps: %v", kmosaic.ErrInvalidKey, err)
	}
	defer ct.WipeBytes(ss2)

	if len(ss1) != ek.pair.Info.Leg1SSSize || len(ss2) != ek.pair.Info.Leg2SSSize {
		return nil, k64, ctHash, fmt.Errorf("%w: component shared secret length mismatch", kmosaic.ErrInvalidKey)
	}
	if len(ct1) != ek.pair.Info.Leg1CTSize || len(ct2) != ek.pair.Info.Leg2CTSize {
		return nil, k64, ctHash, fmt.Errorf("%w: component ciphertext length mismatch", kmosaic.ErrInvalidCiphertext)
	}
	if err := ek.pair.Leg1.ValidateCT(ct1); err != nil {
		return nil, k64, ctHash, fmt.Errorf("%w: leg 1 produced non-canonical ct: %v", kmosaic.ErrInvalidCiphertext, err)
	}
	if err := ek.pair.Leg2.ValidateCT(ct2); err != nil {
		return nil, k64, ctHash, fmt.Errorf("%w: leg 2 produced non-canonical ct: %v", kmosaic.ErrInvalidCiphertext, err)
	}

	hdrCT := wire.EncodeHeader(wire.TypeKEMCiphertext, ek.pair.Info.ID)
	ctWire = make([]byte, 0, ek.pair.Info.CTSize())
	ctWire = append(ctWire, hdrCT[:]...)
	ctWire = append(ctWire, ct1...)
	ctWire = append(ctWire, ct2...)

	ctHash = DualHash(ctWire)
	k64 = combineKEMSecrets(&hdrCT, &ek.pkHash, &ctHash, ss1, ss2)
	return ctWire, k64, ctHash, nil
}

// DSKEMEncaps encapsulates against ek and returns the wire ciphertext and a
// domain-separated 32-byte shared secret K32 derived from K64 via DualPRF64
// under "kmosaic-v3-kem-k32\x00" (strictly separated from Envelope KDF).
func DSKEMEncaps(ek *KEMEncapsKey) (ctWire, sharedSecret []byte, err error) {
	ctWire, k64, ctHash, err := DSKEMEncapsInternal(ek)
	if err != nil {
		return nil, nil, err
	}
	defer ct.WipeBytes(k64[:])
	var hdrCT [wire.HeaderSize]byte
	copy(hdrCT[:], ctWire[:wire.HeaderSize])
	return ctWire, deriveKEMSharedKey(&k64, &hdrCT, &ek.pkHash, &ctHash), nil
}

// DSKEMDecapsInternal decapsulates ctWire under dk, returning K64 and ctHash.
func DSKEMDecapsInternal(dk *KEMDecapsKey, ctWire []byte) (k64 [suite.InternalKeyLen]byte, ctHash [suite.DualHashSize]byte, err error) {
	if dk == nil {
		return k64, ctHash, fmt.Errorf("%w: nil decaps key", kmosaic.ErrInvalidKey)
	}
	dk.mu.RLock()
	defer dk.mu.RUnlock()
	return dskemDecapsInternalLocked(dk, ctWire)
}

// dskemDecapsInternalLocked assumes dk.mu.RLock() is already held by caller.
func dskemDecapsInternalLocked(dk *KEMDecapsKey, ctWire []byte) (k64 [suite.InternalKeyLen]byte, ctHash [suite.DualHashSize]byte, err error) {
	if dk.closed {
		return k64, ctHash, kmosaic.ErrClosed
	}
	if !dk.pair.valid() || !dk.ek.valid() {
		return k64, ctHash, fmt.Errorf("%w: uninitialized decaps key", kmosaic.ErrInvalidKey)
	}

	hdrCT, id, body, err := wire.ParseHeader(ctWire, wire.TypeKEMCiphertext)
	if err != nil {
		return k64, ctHash, fmt.Errorf("%w: %v", kmosaic.ErrInvalidCiphertext, err)
	}
	if id != dk.pair.Info.ID {
		return k64, ctHash, fmt.Errorf("%w: ciphertext suite 0x%04x does not match key suite 0x%04x", kmosaic.ErrInvalidSuite, uint16(id), uint16(dk.pair.Info.ID))
	}
	ct1, ct2, err := wire.SplitFixed2(body, dk.pair.Info.Leg1CTSize, dk.pair.Info.Leg2CTSize)
	if err != nil {
		return k64, ctHash, fmt.Errorf("%w: %v", kmosaic.ErrInvalidCiphertext, err)
	}
	// Public canonicality validation BEFORE touching any secret key material.
	if err := dk.pair.Leg1.ValidateCT(ct1); err != nil {
		return k64, ctHash, fmt.Errorf("%w: leg 1 ct: %v", kmosaic.ErrInvalidCiphertext, err)
	}
	if err := dk.pair.Leg2.ValidateCT(ct2); err != nil {
		return k64, ctHash, fmt.Errorf("%w: leg 2 ct: %v", kmosaic.ErrInvalidCiphertext, err)
	}

	ss1, err := dk.pair.Leg1.Decaps(dk.sk1, ct1)
	if err != nil {
		return k64, ctHash, fmt.Errorf("%w: leg 1 decaps: %v", kmosaic.ErrInvalidCiphertext, err)
	}
	defer ct.WipeBytes(ss1)

	ss2, err := dk.pair.Leg2.Decaps(dk.sk2, ct2)
	if err != nil {
		return k64, ctHash, fmt.Errorf("%w: leg 2 decaps: %v", kmosaic.ErrInvalidCiphertext, err)
	}
	defer ct.WipeBytes(ss2)

	if len(ss1) != dk.pair.Info.Leg1SSSize || len(ss2) != dk.pair.Info.Leg2SSSize {
		return k64, ctHash, fmt.Errorf("%w: component shared secret length mismatch", kmosaic.ErrInvalidCiphertext)
	}

	ctHash = DualHash(ctWire)
	k64 = combineKEMSecrets(&hdrCT, &dk.ek.pkHash, &ctHash, ss1, ss2)
	return k64, ctHash, nil
}

// DSKEMDecaps decapsulates ctWire under dk and returns the domain-separated
// 32-byte shared secret K32.
func DSKEMDecaps(dk *KEMDecapsKey, ctWire []byte) ([]byte, error) {
	if dk == nil {
		return nil, fmt.Errorf("%w: nil decaps key", kmosaic.ErrInvalidKey)
	}
	dk.mu.RLock()
	k64, ctHash, err := dskemDecapsInternalLocked(dk, ctWire)
	var pkHash [suite.DualHashSize]byte
	if err == nil {
		pkHash = dk.ek.pkHash
	}
	dk.mu.RUnlock()
	if err != nil {
		return nil, err
	}
	defer ct.WipeBytes(k64[:])
	var hdrCT [wire.HeaderSize]byte
	copy(hdrCT[:], ctWire[:wire.HeaderSize])
	return deriveKEMSharedKey(&k64, &hdrCT, &pkHash, &ctHash), nil
}

// deriveKEMSharedKey derives the raw 32-byte KEM shared secret K32 from the
// 64-byte internal combiner root K64 with explicit domain separation from
// KMOS3-Envelope's "kmosaic-v3-env-kdf\x00" derivation (P-2).
func deriveKEMSharedKey(k64 *[suite.InternalKeyLen]byte, hdrCT *[wire.HeaderSize]byte, pkHash, ctHash *[suite.DualHashSize]byte) []byte {
	km := DualPRF64(k64[:], "kmosaic-v3-kem-k32\x00", hdrCT[:], pkHash[:], ctHash[:])
	defer ct.WipeBytes(km[:])
	ss := make([]byte, suite.SharedKeySize)
	copy(ss, km[:suite.SharedKeySize])
	return ss
}

// combineKEMSecrets implements the Dual-Hash Split-Key PRF combiner:
//
//	ctx = "kmosaic-v3-kem-ss\x00" || hdr_ct[16] || pkHash[128] || ctHash[128]
//	K_64 = DualPRF64(ss1, "kmosaic-v3-prf\x00", 0x01 || ctx)
//	     ^ DualPRF64(ss2, "kmosaic-v3-prf\x00", 0x02 || ctx)
func combineKEMSecrets(hdrCT *[wire.HeaderSize]byte, pkHash, ctHash *[suite.DualHashSize]byte, ss1, ss2 []byte) [suite.InternalKeyLen]byte {
	const ctxLabel = "kmosaic-v3-kem-ss\x00"
	var leg1 = [1]byte{0x01}
	var leg2 = [1]byte{0x02}

	k1 := DualPRF64(ss1, "kmosaic-v3-prf\x00", leg1[:], []byte(ctxLabel), hdrCT[:], pkHash[:], ctHash[:])
	k2 := DualPRF64(ss2, "kmosaic-v3-prf\x00", leg2[:], []byte(ctxLabel), hdrCT[:], pkHash[:], ctHash[:])

	var out [suite.InternalKeyLen]byte
	for i := range out {
		out[i] = k1[i] ^ k2[i]
	}
	ct.WipeBytes(k1[:])
	ct.WipeBytes(k2[:])
	return out
}
