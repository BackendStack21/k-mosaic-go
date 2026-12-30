package combiner

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"io"
	"testing"

	kmosaic "github.com/BackendStack21/k-mosaic-go/v3"
	"github.com/BackendStack21/k-mosaic-go/v3/internal/ct"
	"github.com/BackendStack21/k-mosaic-go/v3/suite"
	"github.com/BackendStack21/k-mosaic-go/v3/wire"
)

type mockKEMWithPK struct {
	pkSize  int
	ctSize  int
	ssSize  int
	padMask byte
	broken  bool
}

type mockKEMSKFull struct {
	pk     []byte
	reject [32]byte
}

func (m *mockKEMWithPK) KeyGen(seed []byte) ([]byte, any, error) {
	sk := &mockKEMSKFull{}
	x := sha3.NewSHAKE256()
	_, _ = x.Write([]byte("mock-kem-kg\x00"))
	_, _ = x.Write(seed)
	_, _ = x.Read(sk.reject[:])
	pk := make([]byte, m.pkSize)
	_, _ = x.Read(pk)
	if m.padMask != 0 && len(pk) > 0 {
		pk[len(pk)-1] &^= m.padMask
	}
	sk.pk = append([]byte(nil), pk...)
	return pk, sk, nil
}

func (m *mockKEMWithPK) ValidatePK(pk []byte) error {
	if len(pk) != m.pkSize {
		return errors.New("bad pk len")
	}
	if m.padMask != 0 && len(pk) > 0 && (pk[len(pk)-1]&m.padMask) != 0 {
		return errors.New("non-zero pk padding bits")
	}
	return nil
}

func (m *mockKEMWithPK) ValidateCT(c []byte) error {
	if len(c) != m.ctSize {
		return errors.New("bad ct len")
	}
	if m.padMask != 0 && len(c) > 0 && (c[len(c)-1]&m.padMask) != 0 {
		return errors.New("non-zero ct padding bits")
	}
	return nil
}

func (m *mockKEMWithPK) Encaps(pk []byte) ([]byte, []byte, error) {
	var eph [32]byte
	_, _ = io.ReadFull(rand.Reader, eph[:])
	outCT := make([]byte, m.ctSize)
	copy(outCT[:32], eph[:])
	x := sha3.NewSHAKE256()
	_, _ = x.Write([]byte("mock-kem-ct\x00"))
	_, _ = x.Write(pk)
	_, _ = x.Write(eph[:])
	_, _ = x.Read(outCT[32:])
	if m.padMask != 0 && len(outCT) > 0 {
		outCT[len(outCT)-1] &^= m.padMask
	}
	ss := make([]byte, m.ssSize)
	if !m.broken {
		s := sha3.NewSHAKE256()
		_, _ = s.Write([]byte("mock-kem-ss\x00"))
		_, _ = s.Write(pk)
		_, _ = s.Write(outCT)
		_, _ = s.Read(ss)
	}
	return outCT, ss, nil
}

func (m *mockKEMWithPK) Decaps(skAny any, c []byte) ([]byte, error) {
	sk := skAny.(*mockKEMSKFull)
	expected := make([]byte, m.ctSize)
	copy(expected[:32], c[:32])
	x := sha3.NewSHAKE256()
	_, _ = x.Write([]byte("mock-kem-ct\x00"))
	_, _ = x.Write(sk.pk)
	_, _ = x.Write(c[:32])
	_, _ = x.Read(expected[32:])
	if m.padMask != 0 && len(expected) > 0 {
		expected[len(expected)-1] &^= m.padMask
	}

	ssValid := make([]byte, m.ssSize)
	if !m.broken {
		s := sha3.NewSHAKE256()
		_, _ = s.Write([]byte("mock-kem-ss\x00"))
		_, _ = s.Write(sk.pk)
		_, _ = s.Write(c)
		_, _ = s.Read(ssValid)
	}
	ssReject := make([]byte, m.ssSize)
	r := sha3.NewSHAKE256()
	_, _ = r.Write([]byte("mock-kem-rej\x00"))
	_, _ = r.Write(sk.reject[:])
	_, _ = r.Write(c)
	_, _ = r.Read(ssReject)

	out := make([]byte, m.ssSize)
	ok := 0
	if ct.EqualBytes(c, expected) {
		ok = 1
	}
	ct.SelectBytes(ok, out, ssValid, ssReject)
	return out, nil
}

func (m *mockKEMWithPK) WipeSK(skAny any) {
	if sk, ok := skAny.(*mockKEMSKFull); ok && sk != nil {
		ct.WipeBytes(sk.reject[:])
		ct.WipeBytes(sk.pk)
	}
}

type mockSig struct {
	pkSize      int
	sigSize     int
	rndSize     int
	injectFault bool
	panicVerify bool
	broken      bool
}

type mockSigSK struct {
	secret [32]byte
	pk     []byte
}

func (m *mockSig) KeyGen(seed []byte) ([]byte, any, error) {
	sk := &mockSigSK{}
	x := sha3.NewSHAKE256()
	_, _ = x.Write([]byte("mock-sig-kg\x00"))
	_, _ = x.Write(seed)
	_, _ = x.Read(sk.secret[:])
	pk := make([]byte, m.pkSize)
	_, _ = x.Read(pk)
	sk.pk = append([]byte(nil), pk...)
	return pk, sk, nil
}

func (m *mockSig) ValidatePK(pk []byte) error {
	if len(pk) != m.pkSize {
		return errors.New("bad pk len")
	}
	return nil
}

func (m *mockSig) ValidateSig(sig []byte) error {
	if len(sig) != m.sigSize {
		return errors.New("bad sig len")
	}
	return nil
}

func (m *mockSig) Sign(skAny any, msg, ctx, rnd []byte) ([]byte, error) {
	if len(rnd) != m.rndSize {
		return nil, errors.New("unexpected rnd length")
	}
	sk := skAny.(*mockSigSK)
	sig := make([]byte, m.sigSize)
	copy(sig[:len(rnd)], rnd)
	x := sha3.NewSHAKE256()
	_, _ = x.Write([]byte("mock-sig\x00"))
	_, _ = x.Write(sk.pk)
	_, _ = x.Write(ctx)
	_, _ = x.Write(msg)
	_, _ = x.Write(rnd)
	_, _ = x.Read(sig[len(rnd):])
	if m.injectFault {
		sig[len(sig)-1] ^= 0x80
	}
	return sig, nil
}

func (m *mockSig) Verify(pk, msg, ctx, sig []byte) bool {
	if m.panicVerify {
		panic("simulated verifier panic")
	}
	if len(sig) != m.sigSize {
		return false
	}
	if m.broken {
		return true
	}
	want := make([]byte, m.sigSize-m.rndSize)
	x := sha3.NewSHAKE256()
	_, _ = x.Write([]byte("mock-sig\x00"))
	_, _ = x.Write(pk)
	_, _ = x.Write(ctx)
	_, _ = x.Write(msg)
	_, _ = x.Write(sig[:m.rndSize])
	_, _ = x.Read(want)
	return ct.EqualBytes(sig[m.rndSize:], want)
}

func (m *mockSig) WipeSK(skAny any) {
	if sk, ok := skAny.(*mockSigSK); ok && sk != nil {
		ct.WipeBytes(sk.secret[:])
		ct.WipeBytes(sk.pk)
	}
}

func testKEMPair(id suite.SuiteID, broken1, broken2 bool) KEMPair {
	info, _ := suite.LookupKEM(id)
	var pad2 byte = 0xE0 // 3 padding bits (HQC-256)
	if id == suite.KEM_L3_FAST {
		pad2 = 0xF8 // 5 padding bits (HQC-192)
	}
	return KEMPair{
		Info: info,
		Leg1: &mockKEMWithPK{pkSize: info.Leg1PKSize, ctSize: info.Leg1CTSize, ssSize: info.Leg1SSSize, broken: broken1},
		Leg2: &mockKEMWithPK{pkSize: info.Leg2PKSize, ctSize: info.Leg2CTSize, ssSize: info.Leg2SSSize, padMask: pad2, broken: broken2},
	}
}

func testSIGPair(id suite.SuiteID, broken1, broken2 bool) SigPair {
	info, _ := suite.LookupSIG(id)
	return SigPair{
		Info: info,
		Leg1: &mockSig{pkSize: info.Leg1PKSize, sigSize: info.Leg1SigSize, rndSize: info.Leg1RndSize, broken: broken1},
		Leg2: &mockSig{pkSize: info.Leg2PKSize, sigSize: info.Leg2SigSize, rndSize: info.Leg2RndSize, broken: broken2},
	}
}

func TestDSKEMRoundTripBindingAndAdversarialAttacks(t *testing.T) {
	for _, info := range suite.AllKEMSuites() {
		pair := testKEMPair(info.ID, false, false)
		resolve := func(id suite.SuiteID) (KEMPair, error) {
			if id == info.ID {
				return pair, nil
			}
			return KEMPair{}, kmosaic.ErrInvalidSuite
		}

		dk, err := DSKEMGenerateKey(pair)
		if err != nil {
			t.Fatalf("%s KeyGen: %v", info.Name, err)
		}
		ek := dk.EncapsKey()

		pkBytes := ek.Bytes()
		if len(pkBytes) != info.PKSize() {
			t.Fatalf("%s pk size = %d, want %d", info.Name, len(pkBytes), info.PKSize())
		}
		skBytes, err := dk.Bytes()
		if err != nil || len(skBytes) != suite.SecretKeySize {
			t.Fatalf("%s sk size = %d (err=%v), want %d", info.Name, len(skBytes), err, suite.SecretKeySize)
		}

		ek2, err := DSKEMParseEncapsKey(pkBytes, resolve)
		if err != nil {
			t.Fatalf("%s ParsePK: %v", info.Name, err)
		}
		dk2, err := DSKEMLoadDecapsKey(skBytes, resolve)
		if err != nil {
			t.Fatalf("%s LoadSK: %v", info.Name, err)
		}
		defer dk2.Close()

		badSK := append([]byte(nil), skBytes...)
		badSK[len(badSK)-1] ^= 0x01
		if _, err := DSKEMLoadDecapsKey(badSK, resolve); !errors.Is(err, kmosaic.ErrKeyMismatch) {
			t.Fatalf("%s tampered SK pkHash err=%v, want ErrKeyMismatch", info.Name, err)
		}

		ctWire, ss1, err := DSKEMEncaps(ek2)
		if err != nil || len(ctWire) != info.CTSize() || len(ss1) != 32 {
			t.Fatalf("%s Encaps: len=%d err=%v", info.Name, len(ctWire), err)
		}
		ss2, err := DSKEMDecaps(dk2, ctWire)
		if err != nil || !bytes.Equal(ss1, ss2) {
			t.Fatalf("%s Decaps mismatch: err=%v", info.Name, err)
		}

		// Challenge re-injection check.
		ctOther, _, err := DSKEMEncaps(ek2)
		if err != nil {
			t.Fatal(err)
		}
		hybridCT := append([]byte(nil), ctWire...)
		copy(hybridCT[wire.HeaderSize:wire.HeaderSize+info.Leg1CTSize],
			ctOther[wire.HeaderSize:wire.HeaderSize+info.Leg1CTSize])
		ssReinj, err := DSKEMDecaps(dk2, hybridCT)
		if err != nil || bytes.Equal(ssReinj, ss1) {
			t.Fatalf("%s challenge re-injection failed/collided: err=%v", info.Name, err)
		}

		// Non-canonical HQC padding bits MUST be rejected BEFORE decaps.
		badPadCT := append([]byte(nil), ctWire...)
		badPadCT[len(badPadCT)-1] |= 0x80
		if _, err := DSKEMDecaps(dk2, badPadCT); !errors.Is(err, kmosaic.ErrInvalidCiphertext) {
			t.Fatalf("%s non-canonical CT padding accepted: err=%v", info.Name, err)
		}
		badPadPK := append([]byte(nil), pkBytes...)
		badPadPK[len(badPadPK)-1] |= 0x80
		if _, err := DSKEMParseEncapsKey(badPadPK, resolve); !errors.Is(err, kmosaic.ErrInvalidKey) {
			t.Fatalf("%s non-canonical PK padding accepted: err=%v", info.Name, err)
		}

		badHdrCT := append([]byte(nil), ctWire...)
		badHdrCT[15] ^= 0x01
		if _, err := DSKEMDecaps(dk2, badHdrCT); !errors.Is(err, kmosaic.ErrInvalidCiphertext) {
			t.Fatalf("%s reserved header flip accepted: err=%v", info.Name, err)
		}

		dk.Close()
		if _, err := DSKEMDecaps(dk, ctWire); !errors.Is(err, kmosaic.ErrClosed) {
			t.Fatalf("%s closed key decaps err=%v, want ErrClosed", info.Name, err)
		}
	}
}

func TestDSKEMSingleLegCompromiseResilience(t *testing.T) {
	for _, tc := range []struct {
		name             string
		broken1, broken2 bool
	}{
		{"Leg1Broken_Leg2Secure", true, false},
		{"Leg1Secure_Leg2Broken", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pair := testKEMPair(suite.KEM_L5_STD, tc.broken1, tc.broken2)
			dk, err := DSKEMGenerateKey(pair)
			if err != nil {
				t.Fatal(err)
			}
			defer dk.Close()
			ct1, ss1, err := DSKEMEncaps(dk.EncapsKey())
			if err != nil {
				t.Fatal(err)
			}
			ct2, ss2, err := DSKEMEncaps(dk.EncapsKey())
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(ss1, ss2) {
				t.Fatal("distinct encapsulations collided under single-leg compromise")
			}
			got1, err := DSKEMDecaps(dk, ct1)
			if err != nil || !bytes.Equal(got1, ss1) {
				t.Fatalf("decaps 1 failed: %v", err)
			}
			got2, err := DSKEMDecaps(dk, ct2)
			if err != nil || !bytes.Equal(got2, ss2) {
				t.Fatalf("decaps 2 failed: %v", err)
			}
		})
	}
}

func TestTESIGRoundTripStreamingFaultAndBUFF(t *testing.T) {
	for _, info := range suite.AllSIGSuites() {
		pair := testSIGPair(info.ID, false, false)
		resolve := func(id suite.SuiteID) (SigPair, error) {
			if id == info.ID {
				return pair, nil
			}
			return SigPair{}, kmosaic.ErrInvalidSuite
		}

		sk, err := TESIGGenerateKey(pair)
		if err != nil {
			t.Fatalf("%s KeyGen: %v", info.Name, err)
		}
		defer sk.Close()
		vk := sk.VerifyKey()

		pkBytes := vk.Bytes()
		if len(pkBytes) != info.PKSize() {
			t.Fatalf("%s pk size = %d, want %d", info.Name, len(pkBytes), info.PKSize())
		}
		skBytes, err := sk.Bytes()
		if err != nil || len(skBytes) != suite.SecretKeySize {
			t.Fatalf("%s sk size = %d (err=%v)", info.Name, len(skBytes), err)
		}

		vk2, err := TESIGParseVerifyKey(pkBytes, resolve)
		if err != nil {
			t.Fatalf("%s ParsePK: %v", info.Name, err)
		}
		sk2, err := TESIGLoadSignKey(skBytes, resolve)
		if err != nil {
			t.Fatalf("%s LoadSK: %v", info.Name, err)
		}
		defer sk2.Close()

		msg := []byte("Post-quantum entangled signature test payload")
		ctx := []byte("kmosaic-app-context")

		sig, err := TESIGSign(sk2, msg, ctx)
		if err != nil {
			t.Fatalf("%s Sign: %v", info.Name, err)
		}
		if len(sig) != info.SigSize() {
			t.Fatalf("%s sig size = %d, want %d", info.Name, len(sig), info.SigSize())
		}
		if !TESIGVerify(vk2, msg, ctx, sig) || !TESIGVerifyStream(vk2, bytes.NewReader(msg), ctx, sig) {
			t.Fatalf("%s Verify valid failed", info.Name)
		}

		if TESIGVerify(vk2, msg, []byte("other-ctx"), sig) {
			t.Fatalf("%s verified under wrong context", info.Name)
		}
		if _, err := TESIGSign(sk2, msg, make([]byte, 256)); !errors.Is(err, kmosaic.ErrInvalidContext) {
			t.Fatalf("%s 256-byte context err=%v", info.Name, err)
		}
		ctx255 := bytes.Repeat([]byte{'a'}, 255)
		sig255, err := TESIGSign(sk2, msg, ctx255)
		if err != nil || !TESIGVerify(vk2, msg, ctx255, sig255) {
			t.Fatalf("%s 255-byte context failed: %v", info.Name, err)
		}

		streamSig, err := TESIGSignStream(sk2, bytes.NewReader(msg), ctx)
		if err != nil {
			t.Fatalf("%s SignStream: %v", info.Name, err)
		}
		if !TESIGVerify(vk2, msg, ctx, streamSig) || !TESIGVerifyStream(vk2, bytes.NewReader(msg), ctx, streamSig) {
			t.Fatalf("%s SignStream verification failed", info.Name)
		}

		for _, offset := range []int{
			15,
			wire.HeaderSize,
			wire.HeaderSize + info.SaltSize,
			wire.HeaderSize + info.SaltSize + suite.BUFFTagSize,
			len(sig) - 1,
		} {
			mut := append([]byte(nil), sig...)
			mut[offset] ^= 0x01
			if TESIGVerify(vk2, msg, ctx, mut) {
				t.Fatalf("%s mutated byte %d verified!", info.Name, offset)
			}
		}
	}
}

func TestTESIGSingleLegCompromiseEUFCMA(t *testing.T) {
	// Even when one leg accepts ANY signature (broken=true), forging a signature on
	// a new message MUST still fail because the surviving leg rejects it.
	for _, tc := range []struct {
		name             string
		broken1, broken2 bool
	}{
		{"Leg1Broken_Leg2Secure", true, false},
		{"Leg1Secure_Leg2Broken", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pair := testSIGPair(suite.SIG_L5_FIPS, tc.broken1, tc.broken2)
			sk, err := TESIGGenerateKey(pair)
			if err != nil {
				t.Fatal(err)
			}
			defer sk.Close()
			vk := sk.VerifyKey()

			sig, err := TESIGSign(sk, []byte("legitimate"), []byte("c"))
			if err != nil {
				t.Fatal(err)
			}
			if !TESIGVerify(vk, []byte("legitimate"), []byte("c"), sig) {
				t.Fatal("valid signature rejected")
			}
			if TESIGVerify(vk, []byte("forged"), []byte("c"), sig) {
				t.Fatal("forged message accepted under single-leg compromise!")
			}
			// Even if attacker recomputes BUFF tag for forged message and forges the broken leg:
			info := pair.Info
			hdrSig := wire.EncodeHeader(wire.TypeSignature, info.ID)
			salt := sig[wire.HeaderSize : wire.HeaderSize+info.SaltSize]
			mu0Forged := DualHash([]byte("kmosaic-v3-sig-m0\x00"), hdrSig[:], vk.pkHash[:], salt, []byte{1}, []byte("c"), []byte("forged"))
			buffForged := computeBUFFTag(&mu0Forged)
			forged := append([]byte(nil), sig...)
			copy(forged[wire.HeaderSize+info.SaltSize:wire.HeaderSize+info.SaltSize+suite.BUFFTagSize], buffForged[:])
			if TESIGVerify(vk, []byte("forged"), []byte("c"), forged) {
				t.Fatal("forged BUFF + single-leg attack accepted!")
			}
		})
	}
}

func TestTESIGFaultInjectionSignAndStream(t *testing.T) {
	info, _ := suite.LookupSIG(suite.SIG_L5_FIPS)
	for _, faultLeg := range []int{1, 2} {
		pair := SigPair{
			Info: info,
			Leg1: &mockSig{pkSize: info.Leg1PKSize, sigSize: info.Leg1SigSize, rndSize: info.Leg1RndSize, injectFault: faultLeg == 1},
			Leg2: &mockSig{pkSize: info.Leg2PKSize, sigSize: info.Leg2SigSize, rndSize: info.Leg2RndSize, injectFault: faultLeg == 2},
		}
		sk, err := TESIGGenerateKey(pair)
		if err != nil {
			t.Fatal(err)
		}
		defer sk.Close()
		if sig, err := TESIGSign(sk, []byte("fw"), []byte("c")); !errors.Is(err, kmosaic.ErrFaultDetected) || sig != nil {
			t.Fatalf("Sign fault on leg %d not caught: err=%v", faultLeg, err)
		}
		if sig, err := TESIGSignStream(sk, bytes.NewReader([]byte("fw")), []byte("c")); !errors.Is(err, kmosaic.ErrFaultDetected) || sig != nil {
			t.Fatalf("SignStream fault on leg %d not caught: err=%v", faultLeg, err)
		}
	}
}

func TestTESIGVerifierPanicRecovery(t *testing.T) {
	info, _ := suite.LookupSIG(suite.SIG_L3_FIPS)
	pair := testSIGPair(info.ID, false, false)
	sk, err := TESIGGenerateKey(pair)
	if err != nil {
		t.Fatal(err)
	}
	defer sk.Close()
	sig, err := TESIGSign(sk, []byte("hello"), nil)
	if err != nil {
		t.Fatal(err)
	}
	vk := sk.VerifyKey()
	vk.pair.Leg2 = &mockSig{pkSize: info.Leg2PKSize, sigSize: info.Leg2SigSize, rndSize: info.Leg2RndSize, panicVerify: true}
	if TESIGVerify(vk, []byte("hello"), nil, sig) {
		t.Fatal("panicking verifier returned true")
	}
}

func TestEnvelopeSealOpenAndCMT4Commitment(t *testing.T) {
	for _, info := range suite.AllKEMSuites() {
		pair := testKEMPair(info.ID, false, false)
		dk, err := DSKEMGenerateKey(pair)
		if err != nil {
			t.Fatal(err)
		}
		defer dk.Close()
		ek := dk.EncapsKey()

		for _, ptLen := range []int{0, 1, 31, 4096, 70000} {
			pt := make([]byte, ptLen)
			_, _ = io.ReadFull(rand.Reader, pt)
			aad := []byte("associated-metadata-v3")

			env, err := EnvelopeSeal(ek, pt, aad)
			if err != nil {
				t.Fatalf("%s Seal(%d): %v", info.Name, ptLen, err)
			}
			wantLen := info.MinEnvelopeSize() + ptLen
			if len(env) != wantLen {
				t.Fatalf("%s env len = %d, want %d", info.Name, len(env), wantLen)
			}
			got, err := EnvelopeOpen(dk, env, aad)
			if err != nil || !bytes.Equal(got, pt) {
				t.Fatalf("%s Open(%d) failed: err=%v", info.Name, ptLen, err)
			}

			if _, err := EnvelopeOpen(dk, env, []byte("wrong-aad")); !errors.Is(err, kmosaic.ErrAuthentication) {
				t.Fatalf("%s wrong AAD err=%v", info.Name, err)
			}
			badCTX := append([]byte(nil), env...)
			badCTX[len(badCTX)-1] ^= 0x01
			if _, err := EnvelopeOpen(dk, badCTX, aad); !errors.Is(err, kmosaic.ErrAuthentication) {
				t.Fatalf("%s tampered CTX tag err=%v", info.Name, err)
			}
			badGCM := append([]byte(nil), env...)
			badGCM[len(badGCM)-info.CTXTagSize-1] ^= 0x01
			if _, err := EnvelopeOpen(dk, badGCM, aad); !errors.Is(err, kmosaic.ErrAuthentication) {
				t.Fatalf("%s tampered GCM tag err=%v", info.Name, err)
			}
			badKEM := append([]byte(nil), env...)
			badKEM[wire.HeaderSize+wire.HeaderSize] ^= 0x01
			if _, err := EnvelopeOpen(dk, badKEM, aad); !errors.Is(err, kmosaic.ErrAuthentication) {
				t.Fatalf("%s tampered KEM ct err=%v", info.Name, err)
			}
			// Non-canonical HQC padding inside envelope ctWire MUST return ErrInvalidCiphertext.
			badPadEnv := append([]byte(nil), env...)
			badPadEnv[wire.HeaderSize+info.CTSize()-1] |= 0x80
			if _, err := EnvelopeOpen(dk, badPadEnv, aad); !errors.Is(err, kmosaic.ErrInvalidCiphertext) {
				t.Fatalf("%s non-canonical envelope ctWire err=%v, want ErrInvalidCiphertext", info.Name, err)
			}
		}
	}

	var k1, k2 [aeadKeySize]byte
	k1[0] = 1
	k2[0] = 2
	hdr := wire.EncodeHeader(wire.TypeEnvelope, suite.KEM_L5_STD)
	var nonce [gcmNonceLen]byte
	gcmTag := make([]byte, 16)
	aadHash := DualHash([]byte("aad"))
	t1 := computeCTXTag(&k1, &hdr, &nonce, gcmTag, &aadHash, 64)
	t2 := computeCTXTag(&k2, &hdr, &nonce, gcmTag, &aadHash, 64)
	if bytes.Equal(t1, t2) {
		t.Fatal("CTX tag did not commit to aeadKey!")
	}
	gcmTag2 := append([]byte(nil), gcmTag...)
	gcmTag2[0] ^= 0x01
	t3 := computeCTXTag(&k1, &hdr, &nonce, gcmTag2, &aadHash, 64)
	if bytes.Equal(t1, t3) {
		t.Fatal("CTX tag did not commit to gcmTag!")
	}
}

func TestZeroValueHandlesAndDualPRFInvariants(t *testing.T) {
	// Zero-value and nil handles MUST return errors/false, never panic.
	var zeroEK KEMEncapsKey
	var zeroDK KEMDecapsKey
	var zeroVK SigVerifyKey
	var zeroSK SigSignKey

	if _, _, err := DSKEMEncaps(&zeroEK); !errors.Is(err, kmosaic.ErrInvalidKey) {
		t.Fatalf("zero EK encaps err=%v", err)
	}
	if _, err := DSKEMDecaps(&zeroDK, nil); !errors.Is(err, kmosaic.ErrInvalidKey) {
		t.Fatalf("zero DK decaps err=%v", err)
	}
	if _, err := EnvelopeSeal(&zeroEK, nil, nil); !errors.Is(err, kmosaic.ErrInvalidKey) {
		t.Fatalf("zero EK seal err=%v", err)
	}
	if _, err := EnvelopeOpen(&zeroDK, nil, nil); !errors.Is(err, kmosaic.ErrInvalidKey) {
		t.Fatalf("zero DK open err=%v", err)
	}
	if _, err := TESIGSign(&zeroSK, nil, nil); !errors.Is(err, kmosaic.ErrInvalidKey) {
		t.Fatalf("zero SK sign err=%v", err)
	}
	if TESIGVerify(&zeroVK, nil, nil, nil) {
		t.Fatal("zero VK verify returned true")
	}
	if _, err := DSKEMParseEncapsKey(nil, nil); !errors.Is(err, kmosaic.ErrUnsupportedSuite) {
		t.Fatalf("nil resolve err=%v", err)
	}
	if _, err := TESIGParseVerifyKey(nil, nil); !errors.Is(err, kmosaic.ErrUnsupportedSuite) {
		t.Fatalf("nil resolve err=%v", err)
	}

	// Interior NUL in DualPRF64 domain MUST panic (programmer misuse guard).
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("DualPRF64 accepted interior NUL in domain")
			}
		}()
		_ = DualPRF64(make([]byte, 32), "bad\x00domain\x00", []byte("x"))
	}()
}

func TestDualHashAndPRFBlock1Invariants(t *testing.T) {
	msg := make([]byte, 100000)
	for i := range msg {
		msg[i] = byte(i * 31)
	}
	h1 := DualHash([]byte("prefix-"), msg)
	h2, err := DualHashReader([][]byte{[]byte("prefix-")}, bytes.NewReader(msg))
	if err != nil || h1 != h2 {
		t.Fatalf("DualHashReader mismatch: err=%v", err)
	}

	var master [suite.MasterSeedSize]byte
	binary.LittleEndian.PutUint64(master[:8], 0xdeadbeef)
	s1 := DeriveComponentSeed(&master, suite.KEM_L5_STD, wire.TypeKEMSecretKey, 1, 64)
	s2 := DeriveComponentSeed(&master, suite.KEM_L5_STD, wire.TypeKEMSecretKey, 2, 40)
	s3 := DeriveComponentSeed(&master, suite.KEM_L5_NOSTRUCT, wire.TypeKEMSecretKey, 1, 112)
	if bytes.Equal(s1[:40], s2) || len(s3) != 112 || bytes.Equal(s1, s3[:64]) {
		t.Fatal("DeriveComponentSeed failed domain/length separation")
	}

	sum := sha256.Sum256([]byte("seed"))
	p32 := DualPRF64(sum[:], "kmosaic-v3-test\x00", []byte("x"))
	p33 := DualPRF64(append(sum[:], 0), "kmosaic-v3-test\x00", []byte("x"))
	if p32 == p33 {
		t.Fatal("DualPRF64 did not separate secret lengths")
	}
}
