// Package suite defines the crypto-agile Cipher Suite Registry for kMOSAIC v3.
//
// Every serialized kMOSAIC v3 object carries a 16-bit big-endian SuiteID in
// its Wire Format v5 header. The SuiteID uniquely fixes:
//   - the two strictly orthogonal post-quantum primitives,
//   - exact component and composite wire byte lengths (enabling zero-allocation
//     pre-validation before touching any secret key or cryptographic code),
//   - exact NIST security category floor (3 or 5 across BOTH legs),
//   - standardization status and cryptographic-agility deprecation policies.
package suite

import (
	"fmt"

	kmosaic "github.com/BackendStack21/k-mosaic-go/v3"
)

// SuiteID uniquely identifies a kMOSAIC v3 KEM or Signature cipher suite.
type SuiteID uint16

// Standardized / pinned KEM Suite IDs (0x01xx).
// HQC suites pin HQC v2024-02-23 (SEED_BYTES=40, SHARED_SECRET_BYTES=64,
// PK=4522/7245 B, CT=8978/14421 B). Suite IDs 0x0111-0x0113 are reserved for
// finalized FIPS 207 HQC when NIST publishes the final standard.
//
// Symmetric-primitive note: while the D-SKEM combiner and KMOS3-Envelope use
// DualHash/DualPRF (SHA-512 + SHA3-512/SHAKE256) and all Signature suites
// decouple SHAKE (ML-DSA) from SHA-2 (SLH-DSA-SHA2), both internal legs of the
// standardized/pinned KEM suites rely on SHAKE256 (Keccak-f[1600]) internally
// for FO transforms and noise sampling.
const (
	// KEM_L3_FAST pairs ML-KEM-768 (FIPS 203, Go stdlib) with HQC-192 (v2024-02-23).
	KEM_L3_FAST SuiteID = 0x0101
	// KEM_L5_STD pairs ML-KEM-1024 (FIPS 203, k=4, Go stdlib) with HQC-256 (v2024-02-23).
	// Recommended default KEM suite (StatusPreFIPS until NIST finalizes FIPS 207 HQC under 0x0112).
	KEM_L5_STD SuiteID = 0x0102
	// KEM_L5_NOSTRUCT pairs FrodoKEM-1344-AES (ISO/IEC 18033-2:2006/Amd 2:2026,
	// unstructured plain LWE) with HQC-256 (v2024-02-23, quasi-cyclic code).
	// Zero structured cyclotomic lattices (archival / long-term secret suite).
	KEM_L5_NOSTRUCT SuiteID = 0x0103
)

// Standardized Signature Suite IDs (0x02xx) — 100% Finalized NIST FIPS 204 + 205.
// IDs 0x0210+ are reserved for future NIST Additional Digital Signature standards.
const (
	// SIG_L3_FIPS chains ML-DSA-65 (FIPS 204, SHAKE) into SLH-DSA-SHA2-192f (FIPS 205, SHA-2).
	SIG_L3_FIPS SuiteID = 0x0201
	// SIG_L5_FIPS chains ML-DSA-87 (FIPS 204, SHAKE) into SLH-DSA-SHA2-256f (FIPS 205, SHA-2).
	SIG_L5_FIPS SuiteID = 0x0202
	// SIG_L3_SMALL chains ML-DSA-65 (FIPS 204, SHAKE) into SLH-DSA-SHA2-192s (FIPS 205, SHA-2).
	// Compact 19.3 KiB FIPS signature optimized for verification speed (firmware/CA/release signing).
	SIG_L3_SMALL SuiteID = 0x0203
)

// Wire framing constants shared across all v3 suites.
const (
	HeaderSize     = 16
	MasterSeedSize = 64
	DualHashSize   = 128                                        // SHA-512 (64 B) || SHA3-512 (64 B)
	SecretKeySize  = HeaderSize + MasterSeedSize + DualHashSize // 208 B exact
	BUFFTagSize    = DualHashSize                               // 128 B: full dual-hash collision resilience
	SharedKeySize  = 32
	InternalKeyLen = 64
	GCMTagSize     = 16
	MaxContextLen  = 255
)

// Status describes the standardization maturity of a suite's components.
type Status uint8

const (
	// StatusFinalized means every component is a finalized NIST FIPS or ISO/IEC standard.
	StatusFinalized Status = iota + 1
	// StatusPreFIPS means at least one component is NIST-selected (HQC) awaiting final FIPS text.
	StatusPreFIPS
	// StatusDeprecated marks a suite disallowed under strict agility policies.
	StatusDeprecated
)

func (s Status) String() string {
	switch s {
	case StatusFinalized:
		return "finalized"
	case StatusPreFIPS:
		return "pre-fips-pinned"
	case StatusDeprecated:
		return "deprecated"
	default:
		return "unknown"
	}
}

// KEMSuiteInfo describes exact sizes, seeds, shared-secret lengths, and metadata for a KEM suite.
type KEMSuiteInfo struct {
	ID         SuiteID
	Name       string
	Category   int // NIST security category floor (3 or 5)
	Status     Status
	Leg1Name   string
	Leg2Name   string
	Leg1PKSize int
	Leg2PKSize int
	Leg1CTSize int
	Leg2CTSize int
	Leg1Seed   int
	Leg2Seed   int
	Leg1SSSize int // exact component shared secret length (32..64 B)
	Leg2SSSize int // exact component shared secret length (32..64 B)
	CTXTagSize int // Chan–Rogaway Dual-Hash CTX tag size: 48 B (L3) or 64 B (L5)
}

// PKSize returns the exact serialized wire public key length in bytes.
func (i KEMSuiteInfo) PKSize() int { return HeaderSize + i.Leg1PKSize + i.Leg2PKSize }

// CTSize returns the exact serialized wire ciphertext length in bytes.
func (i KEMSuiteInfo) CTSize() int { return HeaderSize + i.Leg1CTSize + i.Leg2CTSize }

// SKSize returns the exact serialized wire secret key length in bytes (208 B).
func (i KEMSuiteInfo) SKSize() int { return SecretKeySize }

// MinEnvelopeSize returns the minimum valid KMOS3-Envelope size (empty plaintext).
func (i KEMSuiteInfo) MinEnvelopeSize() int {
	return HeaderSize + i.CTSize() + GCMTagSize + i.CTXTagSize
}

// SIGSuiteInfo describes exact sizes, seeds, hedging randomness lengths, and metadata for a Signature suite.
type SIGSuiteInfo struct {
	ID          SuiteID
	Name        string
	Category    int // NIST security category floor (3 or 5)
	Status      Status
	Leg1Name    string
	Leg2Name    string
	Leg1PKSize  int
	Leg2PKSize  int
	Leg1SigSize int
	Leg2SigSize int
	Leg1Seed    int
	Leg2Seed    int
	Leg1RndSize int // FIPS 204 rnd = 32 B
	Leg2RndSize int // FIPS 205 addrnd = n (24 B for 192f/192s, 32 B for 256f)
	SaltSize    int // 48 B (L3) or 64 B (L5)
}

// PKSize returns the exact serialized wire public key length in bytes.
func (i SIGSuiteInfo) PKSize() int { return HeaderSize + i.Leg1PKSize + i.Leg2PKSize }

// SigSize returns the exact serialized wire signature length in bytes.
func (i SIGSuiteInfo) SigSize() int {
	return HeaderSize + i.SaltSize + BUFFTagSize + i.Leg1SigSize + i.Leg2SigSize
}

// SKSize returns the exact serialized wire secret key length in bytes (208 B).
func (i SIGSuiteInfo) SKSize() int { return SecretKeySize }

var kemRegistry = map[SuiteID]KEMSuiteInfo{
	KEM_L3_FAST: {
		ID:         KEM_L3_FAST,
		Name:       "KMOS3-KEM-L3-FAST",
		Category:   3,
		Status:     StatusPreFIPS,
		Leg1Name:   "ML-KEM-768",
		Leg2Name:   "HQC-192",
		Leg1PKSize: 1184,
		Leg2PKSize: 4522,
		Leg1CTSize: 1088,
		Leg2CTSize: 8978,
		Leg1Seed:   64, // FIPS 203 (d || z)
		Leg2Seed:   40, // HQC v2024-02-23 SEED_BYTES
		Leg1SSSize: 32,
		Leg2SSSize: 64, // HQC v2024-02-23 SHARED_SECRET_BYTES
		CTXTagSize: 48,
	},
	KEM_L5_STD: {
		ID:         KEM_L5_STD,
		Name:       "KMOS3-KEM-L5-STD",
		Category:   5,
		Status:     StatusPreFIPS,
		Leg1Name:   "ML-KEM-1024",
		Leg2Name:   "HQC-256",
		Leg1PKSize: 1568,
		Leg2PKSize: 7245,
		Leg1CTSize: 1568,
		Leg2CTSize: 14421,
		Leg1Seed:   64, // FIPS 203 (d || z)
		Leg2Seed:   40, // HQC v2024-02-23 SEED_BYTES
		Leg1SSSize: 32,
		Leg2SSSize: 64, // HQC v2024-02-23 SHARED_SECRET_BYTES
		CTXTagSize: 64,
	},
	KEM_L5_NOSTRUCT: {
		ID:         KEM_L5_NOSTRUCT,
		Name:       "KMOS3-KEM-L5-NOSTRUCT",
		Category:   5,
		Status:     StatusPreFIPS,
		Leg1Name:   "FrodoKEM-1344-AES",
		Leg2Name:   "HQC-256",
		Leg1PKSize: 21520,
		Leg2PKSize: 7245,
		Leg1CTSize: 21696, // ISO/IEC 18033-2:2006/Amd 2:2026 salted (21632 + 64)
		Leg2CTSize: 14421,
		Leg1Seed:   112, // ISO FrodoKEM-1344: s(32) || seedSE(64) || z(16)
		Leg2Seed:   40,  // HQC v2024-02-23 SEED_BYTES
		Leg1SSSize: 32,
		Leg2SSSize: 64, // HQC v2024-02-23 SHARED_SECRET_BYTES
		CTXTagSize: 64,
	},
}

var sigRegistry = map[SuiteID]SIGSuiteInfo{
	SIG_L3_FIPS: {
		ID:          SIG_L3_FIPS,
		Name:        "KMOS3-SIG-L3-FIPS",
		Category:    3,
		Status:      StatusFinalized,
		Leg1Name:    "ML-DSA-65",
		Leg2Name:    "SLH-DSA-SHA2-192f",
		Leg1PKSize:  1952,
		Leg2PKSize:  48,
		Leg1SigSize: 3309,
		Leg2SigSize: 35664,
		Leg1Seed:    32, // FIPS 204 xi
		Leg2Seed:    72, // FIPS 205 SK.seed(24) || SK.prf(24) || PK.seed(24)
		Leg1RndSize: 32,
		Leg2RndSize: 24, // FIPS 205 n = 24
		SaltSize:    48,
	},
	SIG_L5_FIPS: {
		ID:          SIG_L5_FIPS,
		Name:        "KMOS3-SIG-L5-FIPS",
		Category:    5,
		Status:      StatusFinalized,
		Leg1Name:    "ML-DSA-87",
		Leg2Name:    "SLH-DSA-SHA2-256f",
		Leg1PKSize:  2592,
		Leg2PKSize:  64,
		Leg1SigSize: 4627,
		Leg2SigSize: 49856,
		Leg1Seed:    32, // FIPS 204 xi
		Leg2Seed:    96, // FIPS 205 SK.seed(32) || SK.prf(32) || PK.seed(32)
		Leg1RndSize: 32,
		Leg2RndSize: 32, // FIPS 205 n = 32
		SaltSize:    64,
	},
	SIG_L3_SMALL: {
		ID:          SIG_L3_SMALL,
		Name:        "KMOS3-SIG-L3-SMALL",
		Category:    3,
		Status:      StatusFinalized,
		Leg1Name:    "ML-DSA-65",
		Leg2Name:    "SLH-DSA-SHA2-192s",
		Leg1PKSize:  1952,
		Leg2PKSize:  48,
		Leg1SigSize: 3309,
		Leg2SigSize: 16224,
		Leg1Seed:    32,
		Leg2Seed:    72,
		Leg1RndSize: 32,
		Leg2RndSize: 24, // FIPS 205 n = 24
		SaltSize:    48,
	},
}

// LookupKEM returns the metadata for a registered KEM suite ID.
func LookupKEM(id SuiteID) (KEMSuiteInfo, error) {
	info, ok := kemRegistry[id]
	if !ok {
		return KEMSuiteInfo{}, fmt.Errorf("%w: unknown KEM suite 0x%04x", kmosaic.ErrInvalidSuite, uint16(id))
	}
	return info, nil
}

// LookupSIG returns the metadata for a registered Signature suite ID.
func LookupSIG(id SuiteID) (SIGSuiteInfo, error) {
	info, ok := sigRegistry[id]
	if !ok {
		return SIGSuiteInfo{}, fmt.Errorf("%w: unknown signature suite 0x%04x", kmosaic.ErrInvalidSuite, uint16(id))
	}
	return info, nil
}

// ParseKEMName resolves a canonical KEM suite name (case-sensitive) to its SuiteID.
func ParseKEMName(name string) (SuiteID, error) {
	for id, info := range kemRegistry {
		if info.Name == name {
			return id, nil
		}
	}
	return 0, fmt.Errorf("%w: unknown KEM suite name %q", kmosaic.ErrInvalidSuite, name)
}

// ParseSIGName resolves a canonical Signature suite name to its SuiteID.
func ParseSIGName(name string) (SuiteID, error) {
	for id, info := range sigRegistry {
		if info.Name == name {
			return id, nil
		}
	}
	return 0, fmt.Errorf("%w: unknown signature suite name %q", kmosaic.ErrInvalidSuite, name)
}

// AllKEMSuites returns all registered KEM suites in ascending SuiteID order.
func AllKEMSuites() []KEMSuiteInfo {
	return []KEMSuiteInfo{
		kemRegistry[KEM_L3_FAST],
		kemRegistry[KEM_L5_STD],
		kemRegistry[KEM_L5_NOSTRUCT],
	}
}

// AllSIGSuites returns all registered Signature suites in ascending SuiteID order.
func AllSIGSuites() []SIGSuiteInfo {
	return []SIGSuiteInfo{
		sigRegistry[SIG_L3_FIPS],
		sigRegistry[SIG_L5_FIPS],
		sigRegistry[SIG_L3_SMALL],
	}
}

// Policy enforces cryptographic-agility rules (minimum NIST category,
// finalized-only restriction, and explicit suite denylists) so operators can
// rapidly disable weakened suites without protocol ambiguity.
type Policy struct {
	MinCategory   int              // <= 0 defaults to 3; cannot lower below 3
	FinalizedOnly bool             // if true, reject StatusPreFIPS suites (currently allows finalized FIPS SIG suites only until FIPS 207 finalizes)
	Deny          map[SuiteID]bool // explicitly blocked suites
}

// CheckKEM validates a KEM suite against the agility policy.
func (p Policy) CheckKEM(id SuiteID) error {
	info, err := LookupKEM(id)
	if err != nil {
		return err
	}
	return p.check(info.ID, info.Category, info.Status)
}

// CheckSIG validates a Signature suite against the agility policy.
func (p Policy) CheckSIG(id SuiteID) error {
	info, err := LookupSIG(id)
	if err != nil {
		return err
	}
	return p.check(info.ID, info.Category, info.Status)
}

func (p Policy) check(id SuiteID, category int, status Status) error {
	if status == StatusDeprecated || (p.Deny != nil && p.Deny[id]) {
		return fmt.Errorf("%w: suite 0x%04x is denied or deprecated", kmosaic.ErrDeprecatedSuite, uint16(id))
	}
	minCat := p.MinCategory
	if minCat < 3 {
		minCat = 3
	}
	if category < minCat {
		return fmt.Errorf("%w: suite 0x%04x category %d below policy minimum %d", kmosaic.ErrDeprecatedSuite, uint16(id), category, minCat)
	}
	if p.FinalizedOnly && status != StatusFinalized {
		return fmt.Errorf("%w: suite 0x%04x status %s not finalized", kmosaic.ErrDeprecatedSuite, uint16(id), status)
	}
	return nil
}
