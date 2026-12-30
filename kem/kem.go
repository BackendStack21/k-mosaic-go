// Package kem provides the public post-quantum composite Key Encapsulation
// Mechanism (D-SKEM) and authenticated encryption envelope (KMOS3-Envelope)
// APIs for kMOSAIC v3.
//
// Each suite pairs two strictly orthogonal post-quantum KEM legs across
// distinct mathematical families (Module-LWE or plain LWE paired with
// quasi-cyclic codes) at a NIST Category 3 or 5 security floor:
//   - suite.KEM_L3_FAST     (0x0101): ML-KEM-768 + HQC-192
//   - suite.KEM_L5_STD      (0x0102): ML-KEM-1024 + HQC-256 (default)
//   - suite.KEM_L5_NOSTRUCT (0x0103): FrodoKEM-1344-AES + HQC-256
package kem

import (
	"fmt"

	kmosaic "github.com/BackendStack21/k-mosaic-go/v3"
	"github.com/BackendStack21/k-mosaic-go/v3/combiner"
	"github.com/BackendStack21/k-mosaic-go/v3/internal/frodokem"
	"github.com/BackendStack21/k-mosaic-go/v3/internal/hqc"
	"github.com/BackendStack21/k-mosaic-go/v3/internal/mlkemwrap"
	"github.com/BackendStack21/k-mosaic-go/v3/suite"
)

// DefaultSuite is the recommended kMOSAIC v3 KEM suite (Category 5: ML-KEM-1024 + HQC-256).
const DefaultSuite = suite.KEM_L5_STD

// EncapsKey is an opaque, immutable composite KEM encapsulation (public) key.
type EncapsKey = combiner.KEMEncapsKey

// DecapsKey is an opaque composite KEM decapsulation (secret) key handle.
// Call Close() when finished to wipe expanded secret material from memory.
type DecapsKey = combiner.KEMDecapsKey

func pairFor(id suite.SuiteID) (combiner.KEMPair, error) {
	info, err := suite.LookupKEM(id)
	if err != nil {
		return combiner.KEMPair{}, err
	}
	switch id {
	case suite.KEM_L3_FAST:
		return combiner.KEMPair{
			Info: info,
			Leg1: mlkemwrap.Variant768{},
			Leg2: hqc.Primitive{Params: hqc.HQC192},
		}, nil
	case suite.KEM_L5_STD:
		return combiner.KEMPair{
			Info: info,
			Leg1: mlkemwrap.Variant1024{},
			Leg2: hqc.Primitive{Params: hqc.HQC256},
		}, nil
	case suite.KEM_L5_NOSTRUCT:
		return combiner.KEMPair{
			Info: info,
			Leg1: frodokem.Primitive1344AES{},
			Leg2: hqc.Primitive{Params: hqc.HQC256},
		}, nil
	default:
		return combiner.KEMPair{}, fmt.Errorf("%w: unsupported KEM suite 0x%04x", kmosaic.ErrInvalidSuite, uint16(id))
	}
}

func resolverWithPolicy(policy suite.Policy) func(suite.SuiteID) (combiner.KEMPair, error) {
	return func(id suite.SuiteID) (combiner.KEMPair, error) {
		if err := policy.CheckKEM(id); err != nil {
			return combiner.KEMPair{}, err
		}
		return pairFor(id)
	}
}

// GenerateKey generates a fresh composite KEM keypair for suite id using crypto/rand.
func GenerateKey(id suite.SuiteID) (*EncapsKey, *DecapsKey, error) {
	return GenerateKeyWithPolicy(id, suite.Policy{})
}

// GenerateKeyWithPolicy generates a fresh composite KEM keypair after enforcing policy.
func GenerateKeyWithPolicy(id suite.SuiteID, policy suite.Policy) (*EncapsKey, *DecapsKey, error) {
	if err := policy.CheckKEM(id); err != nil {
		return nil, nil, err
	}
	pair, err := pairFor(id)
	if err != nil {
		return nil, nil, err
	}
	dk, err := combiner.DSKEMGenerateKey(pair)
	if err != nil {
		return nil, nil, err
	}
	return dk.EncapsKey(), dk, nil
}

// GenerateKeyFromSeed deterministically derives a composite KEM keypair from a
// 64-byte master seed after enforcing the default agility policy.
func GenerateKeyFromSeed(id suite.SuiteID, masterSeed []byte) (*EncapsKey, *DecapsKey, error) {
	return GenerateKeyFromSeedWithPolicy(id, masterSeed, suite.Policy{})
}

// GenerateKeyFromSeedWithPolicy deterministically derives a composite KEM keypair
// from a 64-byte master seed after enforcing policy.
func GenerateKeyFromSeedWithPolicy(id suite.SuiteID, masterSeed []byte, policy suite.Policy) (*EncapsKey, *DecapsKey, error) {
	if err := policy.CheckKEM(id); err != nil {
		return nil, nil, err
	}
	pair, err := pairFor(id)
	if err != nil {
		return nil, nil, err
	}
	dk, err := combiner.DSKEMNewDecapsKeyFromSeed(pair, masterSeed)
	if err != nil {
		return nil, nil, err
	}
	return dk.EncapsKey(), dk, nil
}

// ParseEncapsKey parses and validates a Wire Format v5 KEM public key.
func ParseEncapsKey(wirePK []byte) (*EncapsKey, error) {
	return ParseEncapsKeyWithPolicy(wirePK, suite.Policy{})
}

// ParseEncapsKeyWithPolicy parses and validates a Wire Format v5 KEM public key,
// enforcing policy before invoking any cryptographic parser.
func ParseEncapsKeyWithPolicy(wirePK []byte, policy suite.Policy) (*EncapsKey, error) {
	return combiner.DSKEMParseEncapsKey(wirePK, resolverWithPolicy(policy))
}

// LoadDecapsKey expands a 208-byte Wire Format v5 KEM secret key into memory
// and verifies its embedded 128-byte DualHash(pk) integrity commitment.
func LoadDecapsKey(wireSK []byte) (*DecapsKey, error) {
	return LoadDecapsKeyWithPolicy(wireSK, suite.Policy{})
}

// LoadDecapsKeyWithPolicy enforces policy before expanding a Wire Format v5 KEM secret key.
func LoadDecapsKeyWithPolicy(wireSK []byte, policy suite.Policy) (*DecapsKey, error) {
	return combiner.DSKEMLoadDecapsKey(wireSK, resolverWithPolicy(policy))
}

// Encapsulate produces a canonical composite ciphertext and 32-byte shared key
// under ek using the Dual-Hash Split-Key PRF combiner (D-SKEM) after enforcing
// the default agility policy.
func Encapsulate(ek *EncapsKey) (ct, sharedKey []byte, err error) {
	return EncapsulateWithPolicy(ek, suite.Policy{})
}

// EncapsulateWithPolicy enforces policy against ek's suite at operation time
// before encapsulating.
func EncapsulateWithPolicy(ek *EncapsKey, policy suite.Policy) (ct, sharedKey []byte, err error) {
	if ek == nil {
		return nil, nil, fmt.Errorf("%w: nil encaps key", kmosaic.ErrInvalidKey)
	}
	if err := policy.CheckKEM(ek.SuiteID()); err != nil {
		return nil, nil, err
	}
	return combiner.DSKEMEncaps(ek)
}

// Decapsulate recovers the 32-byte shared key for ct under dk in constant time
// with implicit rejection for canonical ciphertexts after enforcing the default
// agility policy.
func Decapsulate(dk *DecapsKey, ct []byte) (sharedKey []byte, err error) {
	return DecapsulateWithPolicy(dk, ct, suite.Policy{})
}

// DecapsulateWithPolicy enforces policy against dk's suite at operation time
// before decapsulating.
func DecapsulateWithPolicy(dk *DecapsKey, ct []byte, policy suite.Policy) (sharedKey []byte, err error) {
	if dk == nil {
		return nil, fmt.Errorf("%w: nil decaps key", kmosaic.ErrInvalidKey)
	}
	if err := policy.CheckKEM(dk.SuiteID()); err != nil {
		return nil, err
	}
	return combiner.DSKEMDecaps(dk, ct)
}

// Seal encrypts plaintext and authenticates aad under ek into a key-committing
// KMOS3-Envelope (D-SKEM + AES-256-GCM + Chan-Rogaway Dual-Hash CTX) after
// enforcing the default agility policy.
func Seal(ek *EncapsKey, plaintext, aad []byte) ([]byte, error) {
	return SealWithPolicy(ek, plaintext, aad, suite.Policy{})
}

// SealWithPolicy enforces policy against ek's suite at operation time before sealing.
func SealWithPolicy(ek *EncapsKey, plaintext, aad []byte, policy suite.Policy) ([]byte, error) {
	if ek == nil {
		return nil, fmt.Errorf("%w: nil encaps key", kmosaic.ErrInvalidKey)
	}
	if err := policy.CheckKEM(ek.SuiteID()); err != nil {
		return nil, err
	}
	return combiner.EnvelopeSeal(ek, plaintext, aad)
}

// Open decrypts and authenticates a KMOS3-Envelope under dk and aad after
// enforcing the default agility policy.
func Open(dk *DecapsKey, envelope, aad []byte) ([]byte, error) {
	return OpenWithPolicy(dk, envelope, aad, suite.Policy{})
}

// OpenWithPolicy enforces policy against dk's suite at operation time before opening.
func OpenWithPolicy(dk *DecapsKey, envelope, aad []byte, policy suite.Policy) ([]byte, error) {
	if dk == nil {
		return nil, fmt.Errorf("%w: nil decaps key", kmosaic.ErrInvalidKey)
	}
	if err := policy.CheckKEM(dk.SuiteID()); err != nil {
		return nil, err
	}
	return combiner.EnvelopeOpen(dk, envelope, aad)
}
