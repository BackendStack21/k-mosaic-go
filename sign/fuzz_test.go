package sign_test

import (
	"bytes"
	"testing"

	"github.com/BackendStack21/k-mosaic-go/v3/sign"
	"github.com/BackendStack21/k-mosaic-go/v3/suite"
)

// FuzzSIGRealVerifyAndParse fuzzes real-primitive signature key parsing, loading,
// and TE-SIG verification across all 3 finalized NIST FIPS signature suites to
// ensure untrusted inputs never panic and mutated signatures never verify.
func FuzzSIGRealVerifyAndParse(f *testing.F) {
	suites := []suite.SuiteID{suite.SIG_L3_FIPS, suite.SIG_L5_FIPS, suite.SIG_L3_SMALL}
	type fixture struct {
		vk  *sign.VerifyKey
		sig []byte
	}
	fixtures := make([]fixture, len(suites))
	msg := []byte("fuzz-signed-message")
	ctx := []byte("fuzz-ctx")
	for i, id := range suites {
		var seed [suite.MasterSeedSize]byte
		seed[0] = byte(0x80 + i)
		vk, sk, err := sign.GenerateKeyFromSeed(id, seed[:])
		if err != nil {
			f.Fatal(err)
		}
		sig, err := sign.Sign(sk, msg, ctx)
		sk.Close()
		if err != nil {
			f.Fatal(err)
		}
		fixtures[i] = fixture{vk: vk, sig: sig}
		f.Add(uint8(i), uint32(0), uint8(0x01), sig[:64])
		f.Add(uint8(i), uint32(suite.HeaderSize+10), uint8(0x80), vk.Bytes()[:64])
	}

	f.Fuzz(func(t *testing.T, suiteIdx uint8, mutateOff uint32, xorMask uint8, raw []byte) {
		fx := fixtures[int(suiteIdx)%len(fixtures)]

		// 1. Arbitrary bytes passed to parsers and Verify must never panic.
		_, _ = sign.ParseVerifyKey(raw)
		if skTmp, err := sign.LoadSignKey(raw); err == nil {
			skTmp.Close()
		}
		if sign.Verify(fx.vk, msg, ctx, raw) && !bytes.Equal(raw, fx.sig) {
			t.Fatal("Verify accepted forged raw signature bytes")
		}

		// 2. Single-byte mutations on a valid signature MUST fail verification.
		if xorMask == 0 {
			xorMask = 1
		}
		mutSig := append([]byte(nil), fx.sig...)
		sigOff := int(mutateOff % uint32(len(mutSig)))
		mutSig[sigOff] ^= xorMask
		ok, err := sign.VerifyStreamErr(fx.vk, bytes.NewReader(msg), ctx, mutSig)
		if err != nil {
			t.Fatalf("VerifyStreamErr unexpected I/O error: %v", err)
		}
		if ok {
			t.Fatalf("VerifyStreamErr accepted mutated signature at offset %d (mask=0x%02x)", sigOff, xorMask)
		}
	})
}

// FuzzSIGContractInvariants fuzzes public signature API contracts:
// nil/closed keys, context boundary (255 vs 256 B), streaming/in-memory verify
// parity, policy enforcement, and seed length validation.
func FuzzSIGContractInvariants(f *testing.F) {
	f.Add(uint16(suite.SIG_L3_FIPS), []byte("seed"), []byte("msg"), []byte("ctx"), bytes.Repeat([]byte("a"), 256), 3, true)
	f.Add(uint16(suite.SIG_L5_FIPS), make([]byte, 64), []byte{}, bytes.Repeat([]byte("b"), 255), []byte{}, 5, true)
	f.Add(uint16(0x0101), make([]byte, 63), []byte("x"), []byte("c"), []byte("d"), 0, false)

	var seed [suite.MasterSeedSize]byte
	seed[0] = 0x91
	vk, sk, err := sign.GenerateKeyFromSeed(suite.SIG_L3_FIPS, seed[:])
	if err != nil {
		f.Fatal(err)
	}
	sig, err := sign.Sign(sk, []byte("fixed-msg"), []byte("fixed-ctx"))
	if err != nil {
		f.Fatal(err)
	}
	sk.Close() // closed key for negative contract checks

	f.Fuzz(func(t *testing.T, rawID uint16, badSeed, msg, ctx, otherCtx []byte, minCat int, finalizedOnly bool) {
		// 1. Nil and closed keys must always reject.
		if _, err := sign.Sign(nil, msg, ctx); err == nil {
			t.Fatal("Sign(nil) succeeded")
		}
		if _, err := sign.Sign(sk, msg, ctx); err == nil {
			t.Fatal("Sign(closed) succeeded")
		}
		if _, err := sign.SignStream(sk, bytes.NewReader(msg), ctx); err == nil {
			t.Fatal("SignStream(closed) succeeded")
		}
		if sign.Verify(nil, msg, ctx, sig) {
			t.Fatal("Verify(nil) returned true")
		}
		if ok, err := sign.VerifyStreamErr(vk, nil, ctx, sig); err == nil || ok {
			t.Fatalf("VerifyStreamErr(nil reader) = (%v, %v), want (false, err)", ok, err)
		}

		// 2. Context > 255 bytes must return error from VerifyStreamErr and false from Verify/VerifyStream.
		if len(ctx) > suite.MaxContextLen {
			if sign.Verify(vk, msg, ctx, sig) {
				t.Fatal("Verify accepted >255-byte context")
			}
			if sign.VerifyStream(vk, bytes.NewReader(msg), ctx, sig) {
				t.Fatal("VerifyStream accepted >255-byte context")
			}
			if ok, err := sign.VerifyStreamErr(vk, bytes.NewReader(msg), ctx, sig); err == nil || ok {
				t.Fatalf("VerifyStreamErr(>255B ctx) = (%v, %v), want (false, err)", ok, err)
			}
		} else {
			// 3. Verify, VerifyStream, and VerifyStreamErr must agree identically.
			v1 := sign.Verify(vk, msg, ctx, sig)
			v2 := sign.VerifyStream(vk, bytes.NewReader(msg), ctx, sig)
			v3, err := sign.VerifyStreamErr(vk, bytes.NewReader(msg), ctx, sig)
			if err != nil {
				t.Fatalf("VerifyStreamErr unexpected error on bytes.Reader: %v", err)
			}
			if v1 != v2 || v2 != v3 {
				t.Fatalf("verify parity mismatch: Verify=%v VerifyStream=%v VerifyStreamErr=%v", v1, v2, v3)
			}
		}

		// 4. Policy / invalid seed rejection for GenerateKeyFromSeedWithPolicy.
		pol := suite.Policy{MinCategory: minCat, FinalizedOnly: finalizedOnly}
		id := suite.SuiteID(rawID)
		if len(badSeed) != suite.MasterSeedSize || pol.CheckSIG(id) != nil {
			if _, tmpSK, err := sign.GenerateKeyFromSeedWithPolicy(id, badSeed, pol); err == nil {
				tmpSK.Close()
				t.Fatalf("GenerateKeyFromSeedWithPolicy unexpectedly succeeded (id=0x%04x len=%d)", rawID, len(badSeed))
			}
		}
		_ = otherCtx
	})
}
