// Package sign provides the public post-quantum composite signature (TE-SIG)
// API for kMOSAIC v3.
//
// All three signature suites use 100% finalized NIST FIPS standards (FIPS 204
// ML-DSA + FIPS 205 SLH-DSA-SHA2) with genuinely distinct hash families (SHAKE
// vs. SHA-2), sequential cryptographic entanglement, full 128-byte Dual-Hash
// BUFF non-repudiation tags, and mandatory verify-after-sign fault protection:
//   - suite.SIG_L3_FIPS  (0x0201): ML-DSA-65 -> SLH-DSA-SHA2-192f
//   - suite.SIG_L5_FIPS  (0x0202): ML-DSA-87 -> SLH-DSA-SHA2-256f (default)
//   - suite.SIG_L3_SMALL (0x0203): ML-DSA-65 -> SLH-DSA-SHA2-192s
package sign

import (
	"fmt"
	"io"

	kmosaic "github.com/BackendStack21/k-mosaic-go/v3"
	"github.com/BackendStack21/k-mosaic-go/v3/combiner"
	"github.com/BackendStack21/k-mosaic-go/v3/internal/mldsa"
	"github.com/BackendStack21/k-mosaic-go/v3/internal/slhdsa"
	"github.com/BackendStack21/k-mosaic-go/v3/suite"
)

// DefaultSuite is the recommended kMOSAIC v3 Signature suite (Category 5 FIPS).
const DefaultSuite = suite.SIG_L5_FIPS

// VerifyKey is an opaque, immutable composite signature verification (public) key.
type VerifyKey = combiner.SigVerifyKey

// SignKey is an opaque composite signing (secret) key handle.
// Call Close() when finished to wipe expanded secret material from memory.
type SignKey = combiner.SigSignKey

func pairFor(id suite.SuiteID) (combiner.SigPair, error) {
	info, err := suite.LookupSIG(id)
	if err != nil {
		return combiner.SigPair{}, err
	}
	switch id {
	case suite.SIG_L3_FIPS:
		return combiner.SigPair{
			Info: info,
			Leg1: mldsa.Primitive{Params: mldsa.MLDSA65},
			Leg2: slhdsa.Primitive{Set: slhdsa.SHA2_192f},
		}, nil
	case suite.SIG_L5_FIPS:
		return combiner.SigPair{
			Info: info,
			Leg1: mldsa.Primitive{Params: mldsa.MLDSA87},
			Leg2: slhdsa.Primitive{Set: slhdsa.SHA2_256f},
		}, nil
	case suite.SIG_L3_SMALL:
		return combiner.SigPair{
			Info: info,
			Leg1: mldsa.Primitive{Params: mldsa.MLDSA65},
			Leg2: slhdsa.Primitive{Set: slhdsa.SHA2_192s},
		}, nil
	default:
		return combiner.SigPair{}, fmt.Errorf("%w: unsupported signature suite 0x%04x", kmosaic.ErrInvalidSuite, uint16(id))
	}
}

func resolverWithPolicy(policy suite.Policy) func(suite.SuiteID) (combiner.SigPair, error) {
	return func(id suite.SuiteID) (combiner.SigPair, error) {
		if err := policy.CheckSIG(id); err != nil {
			return combiner.SigPair{}, err
		}
		return pairFor(id)
	}
}

// GenerateKey generates a fresh composite signing keypair for suite id using crypto/rand.
func GenerateKey(id suite.SuiteID) (*VerifyKey, *SignKey, error) {
	return GenerateKeyWithPolicy(id, suite.Policy{})
}

// GenerateKeyWithPolicy generates a fresh composite signing keypair after enforcing policy.
func GenerateKeyWithPolicy(id suite.SuiteID, policy suite.Policy) (*VerifyKey, *SignKey, error) {
	if err := policy.CheckSIG(id); err != nil {
		return nil, nil, err
	}
	pair, err := pairFor(id)
	if err != nil {
		return nil, nil, err
	}
	sk, err := combiner.TESIGGenerateKey(pair)
	if err != nil {
		return nil, nil, err
	}
	return sk.VerifyKey(), sk, nil
}

// GenerateKeyFromSeed deterministically derives a composite signing keypair from
// a 64-byte master seed after enforcing the default agility policy.
func GenerateKeyFromSeed(id suite.SuiteID, masterSeed []byte) (*VerifyKey, *SignKey, error) {
	return GenerateKeyFromSeedWithPolicy(id, masterSeed, suite.Policy{})
}

// GenerateKeyFromSeedWithPolicy deterministically derives a composite signing
// keypair from a 64-byte master seed after enforcing policy.
func GenerateKeyFromSeedWithPolicy(id suite.SuiteID, masterSeed []byte, policy suite.Policy) (*VerifyKey, *SignKey, error) {
	if err := policy.CheckSIG(id); err != nil {
		return nil, nil, err
	}
	pair, err := pairFor(id)
	if err != nil {
		return nil, nil, err
	}
	sk, err := combiner.TESIGNewSignKeyFromSeed(pair, masterSeed)
	if err != nil {
		return nil, nil, err
	}
	return sk.VerifyKey(), sk, nil
}

// ParseVerifyKey parses and validates a Wire Format v5 signature verification key.
func ParseVerifyKey(wirePK []byte) (*VerifyKey, error) {
	return ParseVerifyKeyWithPolicy(wirePK, suite.Policy{})
}

// ParseVerifyKeyWithPolicy enforces policy before parsing a Wire Format v5 verify key.
func ParseVerifyKeyWithPolicy(wirePK []byte, policy suite.Policy) (*VerifyKey, error) {
	return combiner.TESIGParseVerifyKey(wirePK, resolverWithPolicy(policy))
}

// LoadSignKey expands a 208-byte Wire Format v5 signing key into memory and
// verifies its embedded 128-byte DualHash(pk) integrity commitment.
func LoadSignKey(wireSK []byte) (*SignKey, error) {
	return LoadSignKeyWithPolicy(wireSK, suite.Policy{})
}

// LoadSignKeyWithPolicy enforces policy before expanding a Wire Format v5 signing key.
func LoadSignKeyWithPolicy(wireSK []byte, policy suite.Policy) (*SignKey, error) {
	return combiner.TESIGLoadSignKey(wireSK, resolverWithPolicy(policy))
}

// Sign produces a truly entangled composite signature (TE-SIG) over msg with
// optional context ctx (<= 255 bytes).
func Sign(sk *SignKey, msg, ctx []byte) ([]byte, error) {
	return combiner.TESIGSign(sk, msg, ctx)
}

// SignStream produces an identical TE-SIG signature in a single pass over r
// without buffering the entire message in memory.
func SignStream(sk *SignKey, r io.Reader, ctx []byte) ([]byte, error) {
	return combiner.TESIGSignStream(sk, r, ctx)
}

// Verify verifies a TE-SIG signature over msg and ctx under vk.
func Verify(vk *VerifyKey, msg, ctx, sig []byte) bool {
	return combiner.TESIGVerify(vk, msg, ctx, sig)
}

// VerifyStream verifies a TE-SIG signature in a single pass over r.
// Returns false on any I/O error or verification failure. Callers that need to
// distinguish I/O or context-length errors from cryptographic rejection should
// use VerifyStreamErr.
func VerifyStream(vk *VerifyKey, r io.Reader, ctx, sig []byte) bool {
	return combiner.TESIGVerifyStream(vk, r, ctx, sig)
}

// VerifyStreamErr verifies a TE-SIG signature in a single pass over r,
// returning a non-nil error for nil readers, >255-byte contexts, or I/O
// failures while returning (false, nil) for malformed or cryptographically
// invalid signatures.
func VerifyStreamErr(vk *VerifyKey, r io.Reader, ctx, sig []byte) (bool, error) {
	return combiner.TESIGVerifyStreamErr(vk, r, ctx, sig)
}
