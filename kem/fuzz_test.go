package kem_test

import (
	"bytes"
	"testing"

	"github.com/BackendStack21/k-mosaic-go/v3/kem"
	"github.com/BackendStack21/k-mosaic-go/v3/suite"
)

// FuzzKEMRealDecapsAndOpen fuzzes real-primitive KEM parsing, key loading,
// decapsulation, and KMOS3-Envelope opening across all 3 KEM suites to ensure
// untrusted inputs never panic and mutated envelopes never decrypt.
func FuzzKEMRealDecapsAndOpen(f *testing.F) {
	// Pre-generate real keys and valid objects for all 3 suites once as corpus seeds.
	suites := []suite.SuiteID{suite.KEM_L3_FAST, suite.KEM_L5_STD, suite.KEM_L5_NOSTRUCT}
	type fixture struct {
		ek  *kem.EncapsKey
		dk  *kem.DecapsKey
		ct  []byte
		env []byte
	}
	fixtures := make([]fixture, len(suites))
	aad := []byte("fuzz-aad")
	pt := []byte("fuzz-plaintext")
	for i, id := range suites {
		var seed [suite.MasterSeedSize]byte
		seed[0] = byte(i + 1)
		ek, dk, err := kem.GenerateKeyFromSeed(id, seed[:])
		if err != nil {
			f.Fatal(err)
		}
		f.Cleanup(func() { dk.Close() })
		ct, _, err := kem.Encapsulate(ek)
		if err != nil {
			f.Fatal(err)
		}
		env, err := kem.Seal(ek, pt, aad)
		if err != nil {
			f.Fatal(err)
		}
		fixtures[i] = fixture{ek: ek, dk: dk, ct: ct, env: env}
		f.Add(uint8(i), uint32(0), uint8(0x01), ct[:64])
		f.Add(uint8(i), uint32(suite.HeaderSize+1), uint8(0x80), env[:64])
	}

	f.Fuzz(func(t *testing.T, suiteIdx uint8, mutateOff uint32, xorMask uint8, raw []byte) {
		fx := fixtures[int(suiteIdx)%len(fixtures)]

		// 1. Arbitrary bytes passed to parsers and Decapsulate/Open must never panic.
		_, _ = kem.ParseEncapsKey(raw)
		if dkTmp, err := kem.LoadDecapsKey(raw); err == nil {
			dkTmp.Close()
		}
		_, _ = kem.Decapsulate(fx.dk, raw)
		if got, err := kem.Open(fx.dk, raw, aad); err == nil {
			// A random raw byte slice must never equal our sealed envelope unless identical.
			if !bytes.Equal(raw, fx.env) {
				t.Fatalf("Open unexpectedly succeeded on forged raw bytes (pt=%x)", got)
			}
		}

		// 2. Single-byte mutations on valid CT and valid Envelope must never panic;
		// mutated envelopes MUST fail authentication.
		if xorMask == 0 {
			xorMask = 1
		}
		mutCT := append([]byte(nil), fx.ct...)
		ctOff := int(mutateOff % uint32(len(mutCT)))
		mutCT[ctOff] ^= xorMask
		_, _ = kem.Decapsulate(fx.dk, mutCT)

		mutEnv := append([]byte(nil), fx.env...)
		envOff := int(mutateOff % uint32(len(mutEnv)))
		mutEnv[envOff] ^= xorMask
		if _, err := kem.Open(fx.dk, mutEnv, aad); err == nil {
			t.Fatalf("Open accepted mutated envelope at offset %d (mask=0x%02x)", envOff, xorMask)
		}
	})
}

// FuzzKEMContractInvariants fuzzes public KEM API contract invariants:
// nil/closed keys, seed lengths, agility policy enforcement, cross-suite CT/Envelope
// rejection, AAD binding, and sentinel error contracts.
func FuzzKEMContractInvariants(f *testing.F) {
	f.Add(uint16(suite.KEM_L3_FAST), []byte("seed"), []byte("plaintext"), []byte("aad"), []byte("aad2"), 3, false)
	f.Add(uint16(suite.KEM_L5_STD), make([]byte, 64), []byte{}, []byte{}, []byte{0}, 5, true)
	f.Add(uint16(0x9999), make([]byte, 63), []byte("x"), []byte("a"), []byte("a"), 0, false)

	var seedL3 [suite.MasterSeedSize]byte
	seedL3[0] = 0x33
	ekL3, dkL3, err := kem.GenerateKeyFromSeed(suite.KEM_L3_FAST, seedL3[:])
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { dkL3.Close() })

	var seedL5 [suite.MasterSeedSize]byte
	seedL5[0] = 0x55
	ekL5, dkL5, err := kem.GenerateKeyFromSeed(suite.KEM_L5_STD, seedL5[:])
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { dkL5.Close() })

	var closedSeed [suite.MasterSeedSize]byte
	closedSeed[0] = 0x77
	_, closedDK, err := kem.GenerateKeyFromSeed(suite.KEM_L3_FAST, closedSeed[:])
	if err != nil {
		f.Fatal(err)
	}
	closedDK.Close()

	f.Fuzz(func(t *testing.T, rawID uint16, seed, pt, aad, otherAAD []byte, minCat int, finalizedOnly bool) {
		if len(pt) > 2048 {
			pt = pt[:2048]
		}
		// 1. Closed and nil DecapsKey must always reject cleanly.
		if _, err := kem.Decapsulate(nil, pt); err == nil {
			t.Fatal("Decapsulate(nil) succeeded")
		}
		if _, err := kem.Open(nil, pt, aad); err == nil {
			t.Fatal("Open(nil) succeeded")
		}
		if _, err := kem.Decapsulate(closedDK, pt); err == nil {
			t.Fatal("Decapsulate(closedDK) succeeded")
		}
		if _, err := kem.Open(closedDK, pt, aad); err == nil {
			t.Fatal("Open(closedDK) succeeded")
		}

		// 2. Seed-based keygen with wrong length or blocked policy must reject cleanly.
		pol := suite.Policy{MinCategory: minCat, FinalizedOnly: finalizedOnly}
		id := suite.SuiteID(rawID)
		if len(seed) != suite.MasterSeedSize || pol.CheckKEM(id) != nil {
			if _, dkTmp, err := kem.GenerateKeyFromSeedWithPolicy(id, seed, pol); err == nil {
				dkTmp.Close()
				t.Fatalf("GenerateKeyFromSeedWithPolicy unexpectedly succeeded (id=0x%04x len=%d)", rawID, len(seed))
			}
		}

		// 3. Seal/Open round-trip, AAD binding, and cross-suite isolation on L3 key.
		env, err := kem.Seal(ekL3, pt, aad)
		if err != nil {
			t.Fatalf("Seal failed: %v", err)
		}
		got, err := kem.Open(dkL3, env, aad)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("Open round-trip failed: err=%v", err)
		}
		if !bytes.Equal(aad, otherAAD) {
			if _, err := kem.Open(dkL3, env, otherAAD); err == nil {
				t.Fatal("Open accepted wrong AAD")
			}
		}
		if _, err := kem.Open(dkL5, env, aad); err == nil {
			t.Fatal("L5 DecapsKey accepted L3 Envelope")
		}
		_ = ekL5
	})
}
