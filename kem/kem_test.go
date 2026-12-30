package kem_test

import (
	"bytes"
	"errors"
	"testing"

	kmosaic "github.com/BackendStack21/k-mosaic-go/v3"
	"github.com/BackendStack21/k-mosaic-go/v3/combiner"
	"github.com/BackendStack21/k-mosaic-go/v3/kem"
	"github.com/BackendStack21/k-mosaic-go/v3/suite"
)

func TestAllKEMSuitesEndToEnd(t *testing.T) {
	for _, info := range suite.AllKEMSuites() {
		t.Run(info.Name, func(t *testing.T) {
			ek, dk, err := kem.GenerateKey(info.ID)
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}
			defer dk.Close()

			pkWire := ek.Bytes()
			skWire, err := dk.Bytes()
			if err != nil {
				t.Fatalf("dk.Bytes: %v", err)
			}
			if len(pkWire) != info.PKSize() {
				t.Fatalf("PK size = %d, want %d", len(pkWire), info.PKSize())
			}
			if len(skWire) != info.SKSize() {
				t.Fatalf("SK size = %d, want %d", len(skWire), info.SKSize())
			}

			ek2, err := kem.ParseEncapsKey(pkWire)
			if err != nil {
				t.Fatalf("ParseEncapsKey: %v", err)
			}
			dk2, err := kem.LoadDecapsKey(skWire)
			if err != nil {
				t.Fatalf("LoadDecapsKey: %v", err)
			}
			defer dk2.Close()

			if ek2.Hash() != ek.Hash() {
				t.Fatal("parsed PK hash mismatch")
			}

			// D-SKEM Encapsulate / Decapsulate
			ctWire, ss1, err := kem.Encapsulate(ek2)
			if err != nil {
				t.Fatalf("Encapsulate: %v", err)
			}
			if len(ctWire) != info.CTSize() {
				t.Fatalf("CT size = %d, want %d", len(ctWire), info.CTSize())
			}
			if len(ss1) != suite.SharedKeySize {
				t.Fatalf("SS size = %d, want %d", len(ss1), suite.SharedKeySize)
			}

			ss2, err := kem.Decapsulate(dk2, ctWire)
			if err != nil {
				t.Fatalf("Decapsulate: %v", err)
			}
			if !bytes.Equal(ss1, ss2) {
				t.Fatal("shared secret mismatch")
			}

			// Mutated leg 1 and leg 2 ciphertexts must implicitly reject (no error, distinct deterministic key).
			badCT1 := append([]byte(nil), ctWire...)
			badCT1[suite.HeaderSize] ^= 0x01
			ssBad1, err := kem.Decapsulate(dk2, badCT1)
			if err != nil {
				t.Fatalf("Decapsulate on mutated leg1 CT errored: %v", err)
			}
			if bytes.Equal(ssBad1, ss1) {
				t.Fatal("Decapsulate returned valid key for mutated leg1 CT")
			}

			badCT2 := append([]byte(nil), ctWire...)
			badCT2[suite.HeaderSize+info.Leg1CTSize] ^= 0x01
			ssBad2, err := kem.Decapsulate(dk2, badCT2)
			if err != nil {
				t.Fatalf("Decapsulate on mutated leg2 CT errored: %v", err)
			}
			if bytes.Equal(ssBad2, ss1) {
				t.Fatal("Decapsulate returned valid key for mutated leg2 CT")
			}

			// Non-canonical HQC padding bits in CT MUST be rejected before decapsulation.
			badPadCT := append([]byte(nil), ctWire...)
			// HQC u vector ends at Leg1CTSize + VecNSizeBytes - 1 (4481 for HQC-192, 7204 for HQC-256).
			uLastIdx := suite.HeaderSize + info.Leg1CTSize + 7204
			if info.ID == suite.KEM_L3_FAST {
				uLastIdx = suite.HeaderSize + info.Leg1CTSize + 4481
			}
			badPadCT[uLastIdx] |= 0xE0
			if _, err := kem.Decapsulate(dk2, badPadCT); !errors.Is(err, kmosaic.ErrInvalidCiphertext) {
				t.Fatalf("expected ErrInvalidCiphertext for non-canonical HQC CT padding, got %v", err)
			}

			// KMOS3-Envelope Seal / Open
			pt := []byte("kMOSAIC v3 entangled post-quantum envelope payload")
			aad := []byte("v3-aad-domain")
			env, err := kem.Seal(ek2, pt, aad)
			if err != nil {
				t.Fatalf("Seal: %v", err)
			}
			gotPT, err := kem.Open(dk2, env, aad)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			if !bytes.Equal(gotPT, pt) {
				t.Fatal("envelope plaintext mismatch")
			}

			// Wrong AAD must fail authentication.
			if _, err := kem.Open(dk2, env, []byte("wrong-aad")); !errors.Is(err, kmosaic.ErrAuthentication) {
				t.Fatalf("expected ErrAuthentication for wrong AAD, got %v", err)
			}
			// Mutated CTX tag must fail authentication.
			badEnv := append([]byte(nil), env...)
			badEnv[len(badEnv)-1] ^= 0x01
			if _, err := kem.Open(dk2, badEnv, aad); !errors.Is(err, kmosaic.ErrAuthentication) {
				t.Fatalf("expected ErrAuthentication for mutated CTX tag, got %v", err)
			}
		})
	}
}

func TestKEMPolicyEnforcement(t *testing.T) {
	pL5 := suite.Policy{MinCategory: 5}
	if _, _, err := kem.GenerateKeyWithPolicy(suite.KEM_L3_FAST, pL5); !errors.Is(err, kmosaic.ErrDeprecatedSuite) {
		t.Fatalf("expected ErrDeprecatedSuite for L3 under MinCategory=5, got %v", err)
	}

	ek, dk, err := kem.GenerateKey(suite.KEM_L3_FAST)
	if err != nil {
		t.Fatal(err)
	}
	defer dk.Close()
	if _, err := kem.ParseEncapsKeyWithPolicy(ek.Bytes(), pL5); !errors.Is(err, kmosaic.ErrDeprecatedSuite) {
		t.Fatalf("expected ErrDeprecatedSuite on ParseEncapsKeyWithPolicy, got %v", err)
	}
	skBytes, err := dk.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kem.LoadDecapsKeyWithPolicy(skBytes, pL5); !errors.Is(err, kmosaic.ErrDeprecatedSuite) {
		t.Fatalf("expected ErrDeprecatedSuite on LoadDecapsKeyWithPolicy, got %v", err)
	}
}

func BenchmarkKEMSuites(b *testing.B) {
	pt := make([]byte, 1024)
	aad := []byte("bench-aad")
	for _, info := range suite.AllKEMSuites() {
		ek, dk, err := kem.GenerateKey(info.ID)
		if err != nil {
			b.Fatal(err)
		}
		ctWire, _, err := kem.Encapsulate(ek)
		if err != nil {
			b.Fatal(err)
		}
		env, err := kem.Seal(ek, pt, aad)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(info.Name+"/KeyGen", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_, k, err := kem.GenerateKey(info.ID)
				if err != nil {
					b.Fatal(err)
				}
				k.Close()
			}
		})
		b.Run(info.Name+"/Encaps", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if _, _, err := kem.Encapsulate(ek); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(info.Name+"/Decaps", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if _, err := kem.Decapsulate(dk, ctWire); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(info.Name+"/Seal1KB", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if _, err := kem.Seal(ek, pt, aad); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(info.Name+"/Open1KB", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if _, err := kem.Open(dk, env, aad); err != nil {
					b.Fatal(err)
				}
			}
		})
		dk.Close()
	}
}

func TestKEMRuntimePolicyAndK32DomainSeparation(t *testing.T) {
	// P-1: Keys already in memory MUST be rejected by runtime *WithPolicy checks when suite is denied.
	ek, dk, err := kem.GenerateKey(suite.KEM_L3_FAST)
	if err != nil {
		t.Fatal(err)
	}
	defer dk.Close()

	ctWire, ss, err := kem.Encapsulate(ek)
	if err != nil {
		t.Fatal(err)
	}
	env, err := kem.Seal(ek, []byte("payload"), []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}

	denyL3 := suite.Policy{MinCategory: 5}
	if _, _, err := kem.EncapsulateWithPolicy(ek, denyL3); !errors.Is(err, kmosaic.ErrDeprecatedSuite) {
		t.Fatalf("P-1: EncapsulateWithPolicy got %v, want ErrPolicyDenied", err)
	}
	if _, err := kem.DecapsulateWithPolicy(dk, ctWire, denyL3); !errors.Is(err, kmosaic.ErrDeprecatedSuite) {
		t.Fatalf("P-1: DecapsulateWithPolicy got %v, want ErrPolicyDenied", err)
	}
	if _, err := kem.SealWithPolicy(ek, []byte("payload"), []byte("aad"), denyL3); !errors.Is(err, kmosaic.ErrDeprecatedSuite) {
		t.Fatalf("P-1: SealWithPolicy got %v, want ErrPolicyDenied", err)
	}
	if _, err := kem.OpenWithPolicy(dk, env, []byte("aad"), denyL3); !errors.Is(err, kmosaic.ErrDeprecatedSuite) {
		t.Fatalf("P-1: OpenWithPolicy got %v, want ErrPolicyDenied", err)
	}

	// P-2: Raw KEM K32 MUST be domain-separated from Envelope root K64 (K32 != K64[0:32]).
	k64, _, err := combiner.DSKEMDecapsInternal(dk, ctWire)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(ss, k64[:len(ss)]) {
		t.Fatal("P-2 regression: raw KEM shared secret K32 equals raw prefix K64[0:32]")
	}
}
