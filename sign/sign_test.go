package sign_test

import (
	"bytes"
	"errors"
	"testing"

	kmosaic "github.com/BackendStack21/k-mosaic-go/v3"
	"github.com/BackendStack21/k-mosaic-go/v3/sign"
	"github.com/BackendStack21/k-mosaic-go/v3/suite"
)

func TestAllSIGSuitesEndToEnd(t *testing.T) {
	msg := []byte("kMOSAIC v3 FIPS 204 + FIPS 205 entangled signature verification message")
	ctx := []byte("kmosaic-v3-sig-ctx")

	for _, info := range suite.AllSIGSuites() {
		t.Run(info.Name, func(t *testing.T) {
			vk, sk, err := sign.GenerateKey(info.ID)
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}
			defer sk.Close()

			pkWire := vk.Bytes()
			skWire, err := sk.Bytes()
			if err != nil {
				t.Fatalf("sk.Bytes: %v", err)
			}
			if len(pkWire) != info.PKSize() {
				t.Fatalf("PK size = %d, want %d", len(pkWire), info.PKSize())
			}
			if len(skWire) != info.SKSize() {
				t.Fatalf("SK size = %d, want %d", len(skWire), info.SKSize())
			}

			vk2, err := sign.ParseVerifyKey(pkWire)
			if err != nil {
				t.Fatalf("ParseVerifyKey: %v", err)
			}
			sk2, err := sign.LoadSignKey(skWire)
			if err != nil {
				t.Fatalf("LoadSignKey: %v", err)
			}
			defer sk2.Close()

			if vk2.Hash() != vk.Hash() {
				t.Fatal("parsed VK hash mismatch")
			}

			// In-memory Sign + Verify + VerifyStream
			sig, err := sign.Sign(sk2, msg, ctx)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if len(sig) != info.SigSize() {
				t.Fatalf("Sig size = %d, want %d", len(sig), info.SigSize())
			}
			if !sign.Verify(vk2, msg, ctx, sig) {
				t.Fatal("Verify rejected valid signature")
			}
			if !sign.VerifyStream(vk2, bytes.NewReader(msg), ctx, sig) {
				t.Fatal("VerifyStream rejected valid signature")
			}

			// Streaming SignStream + in-memory Verify
			sigStream, err := sign.SignStream(sk2, bytes.NewReader(msg), ctx)
			if err != nil {
				t.Fatalf("SignStream: %v", err)
			}
			if !sign.Verify(vk2, msg, ctx, sigStream) {
				t.Fatal("Verify rejected valid SignStream signature")
			}

			// Negative checks: wrong context, mutated msg, mutated BUFF tag, leg1, leg2.
			if sign.Verify(vk2, msg, []byte("wrong-ctx"), sig) {
				t.Fatal("Verify accepted wrong context")
			}
			if sign.Verify(vk2, append(msg, '!'), ctx, sig) {
				t.Fatal("Verify accepted modified message")
			}
			for _, pos := range []int{
				suite.HeaderSize,                                                        // salt
				suite.HeaderSize + info.SaltSize,                                        // BUFF tag
				suite.HeaderSize + info.SaltSize + suite.BUFFTagSize,                    // leg1 sig (ML-DSA)
				suite.HeaderSize + info.SaltSize + suite.BUFFTagSize + info.Leg1SigSize, // leg2 sig (SLH-DSA)
			} {
				bad := append([]byte(nil), sig...)
				bad[pos] ^= 0x01
				if sign.Verify(vk2, msg, ctx, bad) {
					t.Fatalf("Verify accepted signature mutated at offset %d", pos)
				}
			}
		})
	}
}

func TestSIGPolicyEnforcement(t *testing.T) {
	// All 3 SIG suites are StatusFinalized; FinalizedOnly + MinCategory=5 should allow only SIG_L5_FIPS.
	p := suite.Policy{MinCategory: 5, FinalizedOnly: true}
	if _, _, err := sign.GenerateKeyWithPolicy(suite.SIG_L3_FIPS, p); !errors.Is(err, kmosaic.ErrDeprecatedSuite) {
		t.Fatalf("expected ErrDeprecatedSuite for L3 under MinCategory=5, got %v", err)
	}
	vk, sk, err := sign.GenerateKeyWithPolicy(suite.SIG_L5_FIPS, p)
	if err != nil {
		t.Fatalf("SIG_L5_FIPS should pass strict finalized L5 policy: %v", err)
	}
	defer sk.Close()
	if _, err := sign.ParseVerifyKeyWithPolicy(vk.Bytes(), p); err != nil {
		t.Fatalf("ParseVerifyKeyWithPolicy failed: %v", err)
	}
}

func BenchmarkSIGSuites(b *testing.B) {
	msg := make([]byte, 1024)
	ctx := []byte("bench-ctx")
	for _, info := range suite.AllSIGSuites() {
		vk, sk, err := sign.GenerateKey(info.ID)
		if err != nil {
			b.Fatal(err)
		}
		sig, err := sign.Sign(sk, msg, ctx)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(info.Name+"/KeyGen", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_, k, err := sign.GenerateKey(info.ID)
				if err != nil {
					b.Fatal(err)
				}
				k.Close()
			}
		})
		b.Run(info.Name+"/Sign", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if _, err := sign.Sign(sk, msg, ctx); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(info.Name+"/Verify", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if !sign.Verify(vk, msg, ctx, sig) {
					b.Fatal("verify failed")
				}
			}
		})
		sk.Close()
	}
}

func TestSignRuntimePolicyEnforcement(t *testing.T) {
	// P-1: Keys already in memory MUST be rejected by runtime *WithPolicy checks when suite is denied.
	vk, sk, err := sign.GenerateKey(suite.SIG_L3_FIPS)
	if err != nil {
		t.Fatal(err)
	}
	defer sk.Close()

	msg := []byte("runtime policy check")
	sig, err := sign.Sign(sk, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	denyL3 := suite.Policy{MinCategory: 5}
	if _, err := sign.SignWithPolicy(sk, msg, nil, denyL3); !errors.Is(err, kmosaic.ErrDeprecatedSuite) {
		t.Fatalf("P-1: SignWithPolicy got %v, want ErrPolicyDenied", err)
	}
	if _, err := sign.SignStreamWithPolicy(sk, bytes.NewReader(msg), nil, denyL3); !errors.Is(err, kmosaic.ErrDeprecatedSuite) {
		t.Fatalf("P-1: SignStreamWithPolicy got %v, want ErrPolicyDenied", err)
	}
	if sign.VerifyWithPolicy(vk, msg, nil, sig, denyL3) {
		t.Fatal("P-1: VerifyWithPolicy accepted key denied by policy")
	}
	if sign.VerifyStreamWithPolicy(vk, bytes.NewReader(msg), nil, sig, denyL3) {
		t.Fatal("P-1: VerifyStreamWithPolicy accepted key denied by policy")
	}
	if ok, err := sign.VerifyStreamErrWithPolicy(vk, bytes.NewReader(msg), nil, sig, denyL3); ok || !errors.Is(err, kmosaic.ErrDeprecatedSuite) {
		t.Fatalf("P-1: VerifyStreamErrWithPolicy got (%v, %v), want (false, ErrPolicyDenied)", ok, err)
	}
}
