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

// SigPrimitive is the black-box interface every component signature leg must implement.
type SigPrimitive interface {
	KeyGen(seed []byte) (pk []byte, sk any, err error)
	ValidatePK(pk []byte) error
	ValidateSig(sig []byte) error
	Sign(sk any, msg, ctx, rnd []byte) ([]byte, error)
	Verify(pk, msg, ctx, sig []byte) bool
	WipeSK(sk any)
}

// SigPair bundles a Signature suite's metadata with its two SUF-CMA primitives.
type SigPair struct {
	Info suite.SIGSuiteInfo
	Leg1 SigPrimitive // Inner (e.g., ML-DSA-65/87)
	Leg2 SigPrimitive // Outer (e.g., SLH-DSA-SHA2-192f/256f/192s)
}

func (p SigPair) valid() bool {
	return p.Leg1 != nil && p.Leg2 != nil &&
		p.Info.Leg1PKSize > 0 && p.Info.Leg2PKSize > 0 &&
		p.Info.Leg1SigSize > 0 && p.Info.Leg2SigSize > 0 &&
		p.Info.Leg1Seed >= 1 && p.Info.Leg1Seed <= 128 &&
		p.Info.Leg2Seed >= 1 && p.Info.Leg2Seed <= 128 &&
		p.Info.Leg1RndSize > 0 && p.Info.Leg1RndSize <= 64 &&
		p.Info.Leg2RndSize > 0 && p.Info.Leg2RndSize <= 64 &&
		p.Info.SaltSize >= 1 && p.Info.SaltSize <= 64
}

// SigVerifyKey is an opaque, immutable composite signature verification key.
type SigVerifyKey struct {
	pair   SigPair
	pk1    []byte
	pk2    []byte
	raw    []byte
	pkHash [suite.DualHashSize]byte
}

func (vk *SigVerifyKey) valid() bool {
	return vk != nil && vk.pair.valid() && len(vk.pk1) == vk.pair.Info.Leg1PKSize && len(vk.pk2) == vk.pair.Info.Leg2PKSize
}

// SuiteID returns the suite identifier of the key (0 if nil).
func (vk *SigVerifyKey) SuiteID() suite.SuiteID {
	if vk == nil {
		return 0
	}
	return vk.pair.Info.ID
}

// Info returns the suite metadata of the key.
func (vk *SigVerifyKey) Info() suite.SIGSuiteInfo {
	if vk == nil {
		return suite.SIGSuiteInfo{}
	}
	return vk.pair.Info
}

// Bytes returns a fresh copy of the canonical Wire Format v5 public key.
func (vk *SigVerifyKey) Bytes() []byte {
	if !vk.valid() {
		return nil
	}
	return append([]byte(nil), vk.raw...)
}

// Hash returns the 128-byte DualHash(pk) commitment.
func (vk *SigVerifyKey) Hash() [suite.DualHashSize]byte {
	if vk == nil {
		return [suite.DualHashSize]byte{}
	}
	return vk.pkHash
}

// SigSignKey is an opaque composite signing key handle.
// Call Close() when finished to wipe expanded secret key material.
type SigSignKey struct {
	mu         sync.RWMutex
	closed     bool
	pair       SigPair
	masterSeed [suite.MasterSeedSize]byte
	prfKey     [32]byte
	sk1        any
	sk2        any
	vk         *SigVerifyKey
	rawSK      []byte
}

// SuiteID returns the suite identifier of the key (0 if nil).
func (sk *SigSignKey) SuiteID() suite.SuiteID {
	if sk == nil {
		return 0
	}
	return sk.pair.Info.ID
}

// Info returns the suite metadata of the key.
func (sk *SigSignKey) Info() suite.SIGSuiteInfo {
	if sk == nil {
		return suite.SIGSuiteInfo{}
	}
	return sk.pair.Info
}

// VerifyKey returns the corresponding immutable verification key.
func (sk *SigSignKey) VerifyKey() *SigVerifyKey {
	if sk == nil {
		return nil
	}
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	if sk.closed || !sk.vk.valid() {
		return nil
	}
	return sk.vk
}

// Bytes returns a fresh copy of the compact 208-byte Wire Format v5 secret key.
func (sk *SigSignKey) Bytes() ([]byte, error) {
	if sk == nil {
		return nil, kmosaic.ErrInvalidKey
	}
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	if sk.closed {
		return nil, kmosaic.ErrClosed
	}
	if len(sk.rawSK) != suite.SecretKeySize {
		return nil, kmosaic.ErrInvalidKey
	}
	return append([]byte(nil), sk.rawSK...), nil
}

// Close wipes secret key material held in memory and marks the handle unusable.
func (sk *SigSignKey) Close() {
	if sk == nil {
		return
	}
	sk.mu.Lock()
	defer sk.mu.Unlock()
	if sk.closed {
		return
	}
	sk.closed = true
	ct.WipeBytes(sk.masterSeed[:])
	ct.WipeBytes(sk.prfKey[:])
	ct.WipeBytes(sk.rawSK)
	if sk.sk1 != nil && sk.pair.Leg1 != nil {
		sk.pair.Leg1.WipeSK(sk.sk1)
		sk.sk1 = nil
	}
	if sk.sk2 != nil && sk.pair.Leg2 != nil {
		sk.pair.Leg2.WipeSK(sk.sk2)
		sk.sk2 = nil
	}
}

// TESIGGenerateKey generates a fresh composite signing keypair using crypto/rand.
func TESIGGenerateKey(pair SigPair) (*SigSignKey, error) {
	var seed [suite.MasterSeedSize]byte
	if _, err := io.ReadFull(rand.Reader, seed[:]); err != nil {
		return nil, fmt.Errorf("kmosaic: csprng failure: %w", err)
	}
	defer ct.WipeBytes(seed[:])
	return TESIGNewSignKeyFromSeed(pair, seed[:])
}

// TESIGNewSignKeyFromSeed deterministically expands a 64-byte master seed into
// an opaque composite SigSignKey handle.
func TESIGNewSignKeyFromSeed(pair SigPair, masterSeed []byte) (*SigSignKey, error) {
	if !pair.valid() {
		return nil, fmt.Errorf("%w: invalid signature pair", kmosaic.ErrUnsupportedSuite)
	}
	if len(masterSeed) != suite.MasterSeedSize {
		return nil, fmt.Errorf("%w: master seed must be %d bytes", kmosaic.ErrInvalidKey, suite.MasterSeedSize)
	}
	var seedArr [suite.MasterSeedSize]byte
	copy(seedArr[:], masterSeed)
	defer ct.WipeBytes(seedArr[:])

	seed1 := DeriveComponentSeed(&seedArr, pair.Info.ID, wire.TypeSignSecretKey, 1, pair.Info.Leg1Seed)
	seed2 := DeriveComponentSeed(&seedArr, pair.Info.ID, wire.TypeSignSecretKey, 2, pair.Info.Leg2Seed)
	prfRaw := DeriveComponentSeed(&seedArr, pair.Info.ID, wire.TypeSignSecretKey, 0xFF, 32)
	defer ct.WipeBytes(seed1)
	defer ct.WipeBytes(seed2)
	defer ct.WipeBytes(prfRaw)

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

	hdrPK := wire.EncodeHeader(wire.TypeSignPublicKey, pair.Info.ID)
	rawPK := make([]byte, 0, pair.Info.PKSize())
	rawPK = append(rawPK, hdrPK[:]...)
	rawPK = append(rawPK, pk1...)
	rawPK = append(rawPK, pk2...)
	pkHash := DualHash(rawPK)

	vk := &SigVerifyKey{
		pair:   pair,
		pk1:    append([]byte(nil), pk1...),
		pk2:    append([]byte(nil), pk2...),
		raw:    rawPK,
		pkHash: pkHash,
	}

	hdrSK := wire.EncodeHeader(wire.TypeSignSecretKey, pair.Info.ID)
	rawSK := make([]byte, 0, suite.SecretKeySize)
	rawSK = append(rawSK, hdrSK[:]...)
	rawSK = append(rawSK, seedArr[:]...)
	rawSK = append(rawSK, pkHash[:]...)

	out := &SigSignKey{
		pair:  pair,
		sk1:   sk1,
		sk2:   sk2,
		vk:    vk,
		rawSK: rawSK,
	}
	copy(out.masterSeed[:], seedArr[:])
	copy(out.prfKey[:], prfRaw)
	return out, nil
}

// TESIGParseVerifyKey parses and validates a Wire Format v5 signature public key.
func TESIGParseVerifyKey(data []byte, resolve func(suite.SuiteID) (SigPair, error)) (*SigVerifyKey, error) {
	if resolve == nil {
		return nil, fmt.Errorf("%w: nil suite resolver", kmosaic.ErrUnsupportedSuite)
	}
	_, id, body, err := wire.ParseHeader(data, wire.TypeSignPublicKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", kmosaic.ErrInvalidKey, err)
	}
	pair, err := resolve(id)
	if err != nil {
		return nil, err
	}
	if !pair.valid() || pair.Info.ID != id {
		return nil, fmt.Errorf("%w: resolver returned mismatched signature pair", kmosaic.ErrInvalidSuite)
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
	return &SigVerifyKey{
		pair:   pair,
		pk1:    append([]byte(nil), pk1...),
		pk2:    append([]byte(nil), pk2...),
		raw:    raw,
		pkHash: DualHash(raw),
	}, nil
}

// TESIGLoadSignKey parses a 208-byte Wire Format v5 signing secret key, re-derives
// the public key from masterSeed, and requires ConstantTimeEqual(DualHash(pk), storedPKHash).
func TESIGLoadSignKey(data []byte, resolve func(suite.SuiteID) (SigPair, error)) (*SigSignKey, error) {
	if resolve == nil {
		return nil, fmt.Errorf("%w: nil suite resolver", kmosaic.ErrUnsupportedSuite)
	}
	_, id, body, err := wire.ParseHeader(data, wire.TypeSignSecretKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", kmosaic.ErrInvalidKey, err)
	}
	pair, err := resolve(id)
	if err != nil {
		return nil, err
	}
	if !pair.valid() || pair.Info.ID != id {
		return nil, fmt.Errorf("%w: resolver returned mismatched signature pair", kmosaic.ErrInvalidSuite)
	}
	seed, storedHash, err := wire.SplitFixed2(body, suite.MasterSeedSize, suite.DualHashSize)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", kmosaic.ErrInvalidKey, err)
	}
	sk, err := TESIGNewSignKeyFromSeed(pair, seed)
	if err != nil {
		return nil, err
	}
	if !ct.EqualBytes(sk.vk.pkHash[:], storedHash) {
		sk.Close()
		return nil, kmosaic.ErrKeyMismatch
	}
	return sk, nil
}

// TESIGSign signs an in-memory message under optional context (<= 255 bytes).
func TESIGSign(sk *SigSignKey, message, context []byte) ([]byte, error) {
	if sk == nil {
		return nil, fmt.Errorf("%w: nil sign key", kmosaic.ErrInvalidKey)
	}
	if len(context) > suite.MaxContextLen {
		return nil, kmosaic.ErrInvalidContext
	}
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	if sk.closed {
		return nil, kmosaic.ErrClosed
	}
	if !sk.pair.valid() || !sk.vk.valid() {
		return nil, fmt.Errorf("%w: uninitialized sign key", kmosaic.ErrInvalidKey)
	}

	var rnd [32]byte
	if _, err := io.ReadFull(rand.Reader, rnd[:]); err != nil {
		return nil, fmt.Errorf("kmosaic: csprng failure: %w", err)
	}
	defer ct.WipeBytes(rnd[:])

	var hedgeSecret [64]byte
	copy(hedgeSecret[:32], sk.prfKey[:])
	copy(hedgeSecret[32:], rnd[:])
	defer ct.WipeBytes(hedgeSecret[:])

	hdrSig := wire.EncodeHeader(wire.TypeSignature, sk.pair.Info.ID)
	ctxLen := [1]byte{byte(len(context))}
	msgDigest := DualHash(message)

	saltFull := DualPRF64(hedgeSecret[:], "kmosaic-v3-sig-salt\x00",
		hdrSig[:], sk.vk.pkHash[:], ctxLen[:], context, msgDigest[:])
	salt := append([]byte(nil), saltFull[:sk.pair.Info.SaltSize]...)
	ct.WipeBytes(saltFull[:])

	mu0 := DualHash([]byte("kmosaic-v3-sig-m0\x00"), hdrSig[:], sk.vk.pkHash[:], salt, ctxLen[:], context, message)
	return finishChainedSign(sk, &hdrSig, salt, &mu0, &hedgeSecret, message, context, false)
}

// TESIGSignStream signs a streaming message in a single pass over r while
// preserving Halevi–Krawczyk randomized hashing (salt precedes message in mu0).
// The read lock is released while streaming r so slow/stalled readers cannot
// starve concurrent Close() or Sign() callers.
func TESIGSignStream(sk *SigSignKey, r io.Reader, context []byte) ([]byte, error) {
	if sk == nil {
		return nil, fmt.Errorf("%w: nil sign key", kmosaic.ErrInvalidKey)
	}
	if r == nil {
		return nil, fmt.Errorf("kmosaic: nil reader")
	}
	if len(context) > suite.MaxContextLen {
		return nil, kmosaic.ErrInvalidContext
	}

	var rnd [32]byte
	if _, err := io.ReadFull(rand.Reader, rnd[:]); err != nil {
		return nil, fmt.Errorf("kmosaic: csprng failure: %w", err)
	}
	defer ct.WipeBytes(rnd[:])

	// Snapshot public metadata + derive salt under RLock, then release during I/O.
	var hedgeSecret [64]byte
	defer ct.WipeBytes(hedgeSecret[:])

	sk.mu.RLock()
	if sk.closed {
		sk.mu.RUnlock()
		return nil, kmosaic.ErrClosed
	}
	if !sk.pair.valid() || !sk.vk.valid() {
		sk.mu.RUnlock()
		return nil, fmt.Errorf("%w: uninitialized sign key", kmosaic.ErrInvalidKey)
	}
	copy(hedgeSecret[:32], sk.prfKey[:])
	copy(hedgeSecret[32:], rnd[:])
	hdrSig := wire.EncodeHeader(wire.TypeSignature, sk.pair.Info.ID)
	pkHash := sk.vk.pkHash
	saltSize := sk.pair.Info.SaltSize
	sk.mu.RUnlock()

	ctxLen := [1]byte{byte(len(context))}
	saltFull := DualPRF64(hedgeSecret[:], "kmosaic-v3-sig-salt-stream\x00",
		hdrSig[:], pkHash[:], ctxLen[:], context)
	salt := append([]byte(nil), saltFull[:saltSize]...)
	ct.WipeBytes(saltFull[:])

	prefix := [][]byte{
		[]byte("kmosaic-v3-sig-m0\x00"),
		hdrSig[:],
		pkHash[:],
		salt,
		ctxLen[:],
		context,
	}
	mu0, err := DualHashReader(prefix, r)
	if err != nil {
		ct.WipeBytes(salt)
		return nil, fmt.Errorf("kmosaic: stream read: %w", err)
	}

	// Re-acquire RLock and re-check closed before touching component secret keys.
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	if sk.closed {
		ct.WipeBytes(salt)
		return nil, kmosaic.ErrClosed
	}
	return finishChainedSign(sk, &hdrSig, salt, &mu0, &hedgeSecret, nil, context, true)
}

func finishChainedSign(
	sk *SigSignKey,
	hdrSig *[wire.HeaderSize]byte,
	salt []byte,
	mu0 *[suite.DualHashSize]byte,
	hedgeSecret *[64]byte,
	message, context []byte,
	streamMode bool,
) (sigOut []byte, retErr error) {
	defer func() {
		if retErr != nil {
			ct.WipeBytes(salt)
		}
	}()

	buffTag := computeBUFFTag(mu0)
	sid := suiteIDBytes(sk.pair.Info.ID)

	// Bind pkHash, salt, and mu0 into rnd1 so even under CSPRNG repetition across
	// distinct streamed messages, component randomness remains message-distinct.
	rnd1Full := DualPRF64(hedgeSecret[:], "kmosaic-v3-sig-rnd\x00", sid[:], []byte{0x01}, sk.vk.pkHash[:], salt, mu0[:])
	defer ct.WipeBytes(rnd1Full[:])

	ctx1 := componentSigContext(sk.pair.Info.ID, 1)
	ctx2 := componentSigContext(sk.pair.Info.ID, 2)

	// Stage 1: Inner SUF-CMA component (ML-DSA-65/87).
	sig1, err := sk.pair.Leg1.Sign(sk.sk1, mu0[:], ctx1, rnd1Full[:sk.pair.Info.Leg1RndSize])
	defer ct.WipeBytes(sig1)
	if err != nil {
		return nil, fmt.Errorf("%w: leg 1 sign: %v", kmosaic.ErrInvalidKey, err)
	}
	if len(sig1) != sk.pair.Info.Leg1SigSize {
		return nil, fmt.Errorf("%w: leg 1 signature length mismatch", kmosaic.ErrFaultDetected)
	}

	// Stage 2: Chained outer SUF-CMA component (SLH-DSA-SHA2-192f/256f/192s).
	sig1Hash := DualHash(sig1)
	mu1 := DualHash([]byte("kmosaic-v3-sig-chain\x00"), hdrSig[:], sk.vk.pkHash[:], mu0[:], sig1Hash[:])

	rnd2Full := DualPRF64(hedgeSecret[:], "kmosaic-v3-sig-rnd\x00", sid[:], []byte{0x02}, sk.vk.pkHash[:], salt, mu0[:], mu1[:])
	defer ct.WipeBytes(rnd2Full[:])

	sig2, err := sk.pair.Leg2.Sign(sk.sk2, mu1[:], ctx2, rnd2Full[:sk.pair.Info.Leg2RndSize])
	defer ct.WipeBytes(sig2)
	if err != nil {
		return nil, fmt.Errorf("%w: leg 2 sign: %v", kmosaic.ErrInvalidKey, err)
	}
	if len(sig2) != sk.pair.Info.Leg2SigSize {
		return nil, fmt.Errorf("%w: leg 2 signature length mismatch", kmosaic.ErrFaultDetected)
	}

	out := make([]byte, 0, sk.pair.Info.SigSize())
	out = append(out, hdrSig[:]...)
	out = append(out, salt...)
	out = append(out, buffTag[:]...)
	out = append(out, sig1...)
	out = append(out, sig2...)

	// Mandatory Verify-After-Sign fault defense (defeats 1-fault SLH-DSA Grafting
	// Trees and ML-DSA DFA key recovery).
	var ok bool
	if streamMode {
		parsedHdr, parsedID, body, hdrErr := wire.ParseHeader(out, wire.TypeSignature)
		if hdrErr == nil && parsedID == sk.vk.pair.Info.ID && parsedHdr == *hdrSig {
			saltInWire, buffInWire, s1InWire, s2InWire, splitErr := wire.SplitFixed4(
				body, sk.pair.Info.SaltSize, suite.BUFFTagSize,
				sk.pair.Info.Leg1SigSize, sk.pair.Info.Leg2SigSize)
			ok = splitErr == nil &&
				ct.EqualBytes(saltInWire, salt) &&
				sk.vk.pair.Leg1.ValidateSig(s1InWire) == nil &&
				sk.vk.pair.Leg2.ValidateSig(s2InWire) == nil &&
				verifyParsed(sk.vk, &parsedHdr, mu0, buffInWire, s1InWire, s2InWire)
		}
	} else {
		ok = TESIGVerify(sk.vk, message, context, out)
	}
	if !ok {
		ct.WipeBytes(out)
		ct.WipeBytes(sig1Hash[:])
		ct.WipeBytes(mu1[:])
		ct.WipeBytes(buffTag[:])
		return nil, kmosaic.ErrFaultDetected
	}
	return out, nil
}

// TESIGVerify verifies a Wire Format v5 composite signature on (message, context).
// Validates header, exact lengths, and component canonicality BEFORE hashing
// message, then verifies BUFF tag h, cheap Leg 1 (ML-DSA), and Leg 2 (SLH-DSA).
func TESIGVerify(vk *SigVerifyKey, message, context, sigWire []byte) bool {
	if !vk.valid() || len(context) > suite.MaxContextLen {
		return false
	}
	hdrSig, id, body, err := wire.ParseHeader(sigWire, wire.TypeSignature)
	if err != nil || id != vk.pair.Info.ID {
		return false
	}
	salt, buffWire, sig1, sig2, err := wire.SplitFixed4(body,
		vk.pair.Info.SaltSize, suite.BUFFTagSize,
		vk.pair.Info.Leg1SigSize, vk.pair.Info.Leg2SigSize)
	if err != nil {
		return false
	}
	if err := vk.pair.Leg1.ValidateSig(sig1); err != nil {
		return false
	}
	if err := vk.pair.Leg2.ValidateSig(sig2); err != nil {
		return false
	}
	ctxLen := [1]byte{byte(len(context))}
	mu0 := DualHash([]byte("kmosaic-v3-sig-m0\x00"), hdrSig[:], vk.pkHash[:], salt, ctxLen[:], context, message)
	return verifyParsed(vk, &hdrSig, &mu0, buffWire, sig1, sig2)
}

// TESIGVerifyStream verifies a Wire Format v5 composite signature on a single-pass
// stream r. Returns false on any I/O error, invalid context, or verification failure.
// Use TESIGVerifyStreamErr to distinguish I/O and context errors from cryptographic rejection.
func TESIGVerifyStream(vk *SigVerifyKey, r io.Reader, context, sigWire []byte) bool {
	ok, err := TESIGVerifyStreamErr(vk, r, context, sigWire)
	return err == nil && ok
}

// TESIGVerifyStreamErr verifies a Wire Format v5 composite signature on a single-pass
// stream r. Validates header, lengths, and component signature canonicality BEFORE
// reading from r to prevent DoS streaming on malformed signatures. Returns a non-nil
// error for invalid inputs (nil reader, >255 B context) or stream read errors, and
// (false, nil) for malformed or cryptographically invalid signatures.
func TESIGVerifyStreamErr(vk *SigVerifyKey, r io.Reader, context, sigWire []byte) (bool, error) {
	if !vk.valid() {
		return false, fmt.Errorf("%w: invalid verify key", kmosaic.ErrInvalidKey)
	}
	if r == nil {
		return false, fmt.Errorf("kmosaic: nil reader")
	}
	if len(context) > suite.MaxContextLen {
		return false, kmosaic.ErrInvalidContext
	}
	hdrSig, id, body, err := wire.ParseHeader(sigWire, wire.TypeSignature)
	if err != nil || id != vk.pair.Info.ID {
		return false, nil
	}
	salt, buffWire, sig1, sig2, err := wire.SplitFixed4(body,
		vk.pair.Info.SaltSize, suite.BUFFTagSize,
		vk.pair.Info.Leg1SigSize, vk.pair.Info.Leg2SigSize)
	if err != nil {
		return false, nil
	}
	if err := vk.pair.Leg1.ValidateSig(sig1); err != nil {
		return false, nil
	}
	if err := vk.pair.Leg2.ValidateSig(sig2); err != nil {
		return false, nil
	}
	ctxLen := [1]byte{byte(len(context))}
	prefix := [][]byte{
		[]byte("kmosaic-v3-sig-m0\x00"),
		hdrSig[:],
		vk.pkHash[:],
		salt,
		ctxLen[:],
		context,
	}
	mu0, err := DualHashReader(prefix, r)
	if err != nil {
		return false, err
	}
	return verifyParsed(vk, &hdrSig, &mu0, buffWire, sig1, sig2), nil
}

// verifyParsed verifies BUFF tag h, then cheap Leg 1 (ML-DSA) before expensive
// Leg 2 (SLH-DSA) so invalid signatures are rejected in ~0.1 ms without wasting
// SLH-DSA CPU or spawning unnecessary goroutines. Callers must already have
// validated sig1 and sig2 canonicality. Both calls recover panics.
func verifyParsed(vk *SigVerifyKey, hdrSig *[wire.HeaderSize]byte, mu0 *[suite.DualHashSize]byte, buffWire, sig1, sig2 []byte) bool {
	expectedBuff := computeBUFFTag(mu0)
	if !ct.EqualBytes(expectedBuff[:], buffWire) {
		return false
	}

	ctx1 := componentSigContext(vk.pair.Info.ID, 1)
	if !safeVerify(vk.pair.Leg1, vk.pk1, mu0[:], ctx1, sig1) {
		return false
	}

	sig1Hash := DualHash(sig1)
	mu1 := DualHash([]byte("kmosaic-v3-sig-chain\x00"), hdrSig[:], vk.pkHash[:], mu0[:], sig1Hash[:])
	ctx2 := componentSigContext(vk.pair.Info.ID, 2)
	return safeVerify(vk.pair.Leg2, vk.pk2, mu1[:], ctx2, sig2)
}

func safeVerify(leg SigPrimitive, pk, msg, ctx, sig []byte) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	return leg.Verify(pk, msg, ctx, sig)
}

// computeBUFFTag computes the full 128-byte Dual-Hash BUFF commitment:
// SHA-512("kmosaic-v3-sig-buff\x00" || mu0) || SHA3-512("kmosaic-v3-sig-buff\x00" || mu0).
// Full 64 B per hash preserves 256-bit classical / 170.7-bit quantum collision
// resistance even if one hash family fails.
func computeBUFFTag(mu0 *[suite.DualHashSize]byte) [suite.BUFFTagSize]byte {
	return DualHash([]byte("kmosaic-v3-sig-buff\x00"), mu0[:])
}

// componentSigContext returns the fixed 18-byte FIPS 204/205 context string:
// "kmosaic-v3-sig\x00" (15 B) || suiteID (2 B BE) || leg (1 B).
func componentSigContext(id suite.SuiteID, leg byte) []byte {
	const prefix = "kmosaic-v3-sig\x00"
	out := make([]byte, len(prefix)+3)
	copy(out, prefix)
	sid := suiteIDBytes(id)
	out[len(prefix)] = sid[0]
	out[len(prefix)+1] = sid[1]
	out[len(prefix)+2] = leg
	return out
}
