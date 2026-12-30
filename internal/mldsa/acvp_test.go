package mldsa

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func loadGzipJSON(t *testing.T, path string, dst any) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gzip %s: %v", path, err)
	}
	defer gz.Close()
	if err := json.NewDecoder(gz).Decode(dst); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

func paramByName(t *testing.T, name string) ParamSet {
	t.Helper()
	switch name {
	case "ML-DSA-65":
		return MLDSA65
	case "ML-DSA-87":
		return MLDSA87
	default:
		t.Fatalf("unexpected parameterSet %q", name)
		return ParamSet{}
	}
}

func TestACVPKeyGen(t *testing.T) {
	type vec struct {
		TgID         int    `json:"tgId"`
		ParameterSet string `json:"parameterSet"`
		Prompt       struct {
			TcID int    `json:"tcId"`
			Seed string `json:"seed"`
		} `json:"prompt"`
		Expected struct {
			TcID int    `json:"tcId"`
			PK   string `json:"pk"`
			SK   string `json:"sk"`
		} `json:"expected"`
	}
	var vecs []vec
	loadGzipJSON(t, "testdata/acvp_keygen.json.gz", &vecs)
	if len(vecs) != 20 {
		t.Fatalf("expected 20 KeyGen vectors, got %d", len(vecs))
	}
	for _, v := range vecs {
		p := paramByName(t, v.ParameterSet)
		seed := mustHex(t, v.Prompt.Seed)
		wantPK := mustHex(t, v.Expected.PK)
		wantSK := mustHex(t, v.Expected.SK)

		gotPK, sk, err := KeyGen(p, seed)
		if err != nil {
			t.Fatalf("%s tc=%d KeyGen error: %v", v.ParameterSet, v.Prompt.TcID, err)
		}
		if !bytes.Equal(gotPK, wantPK) {
			t.Fatalf("%s tc=%d PK mismatch", v.ParameterSet, v.Prompt.TcID)
		}
		if !bytes.Equal(sk.Bytes(), wantSK) {
			t.Fatalf("%s tc=%d SK mismatch", v.ParameterSet, v.Prompt.TcID)
		}
		sk.Wipe()
	}
}

func TestACVPSigGen(t *testing.T) {
	type vec struct {
		TgID               int    `json:"tgId"`
		ParameterSet       string `json:"parameterSet"`
		Deterministic      bool   `json:"deterministic"`
		SignatureInterface string `json:"signatureInterface"`
		ExternalMu         bool   `json:"externalMu"`
		PreHash            string `json:"preHash"`
		Prompt             struct {
			TcID    int    `json:"tcId"`
			SK      string `json:"sk"`
			Message string `json:"message"`
			Context string `json:"context"`
			Mu      string `json:"mu"`
			Rnd     string `json:"rnd"`
		} `json:"prompt"`
		Expected struct {
			TcID      int    `json:"tcId"`
			Signature string `json:"signature"`
		} `json:"expected"`
	}
	var vecs []vec
	loadGzipJSON(t, "testdata/acvp_siggen.json.gz", &vecs)
	if len(vecs) != 40 {
		t.Fatalf("expected 40 SigGen vectors, got %d", len(vecs))
	}
	zeroRnd := make([]byte, RndSize)

	for _, v := range vecs {
		p := paramByName(t, v.ParameterSet)
		skRaw := mustHex(t, v.Prompt.SK)
		sk, err := ParseSecretKey(p, skRaw)
		if err != nil {
			t.Fatalf("%s tc=%d ParseSecretKey: %v", v.ParameterSet, v.Prompt.TcID, err)
		}
		rnd := zeroRnd
		if !v.Deterministic {
			rnd = mustHex(t, v.Prompt.Rnd)
		}

		var gotSig []byte
		switch {
		case v.SignatureInterface == "external" && v.PreHash == "pure":
			msg := mustHex(t, v.Prompt.Message)
			ctx := mustHex(t, v.Prompt.Context)
			gotSig, err = Sign(sk, msg, ctx, rnd)
		case v.SignatureInterface == "internal" && v.ExternalMu:
			mu := mustHex(t, v.Prompt.Mu)
			gotSig, err = SignInternalMu(sk, mu, rnd)
		case v.SignatureInterface == "internal" && !v.ExternalMu:
			msg := mustHex(t, v.Prompt.Message)
			gotSig, err = SignInternal(sk, msg, rnd)
		default:
			t.Fatalf("unsupported ACVP siggen mode: %+v", v)
		}
		sk.Wipe()
		if err != nil {
			t.Fatalf("%s tc=%d Sign error: %v", v.ParameterSet, v.Prompt.TcID, err)
		}
		wantSig := mustHex(t, v.Expected.Signature)
		if !bytes.Equal(gotSig, wantSig) {
			t.Fatalf("%s tc=%d (iface=%s det=%v extMu=%v) signature mismatch",
				v.ParameterSet, v.Prompt.TcID, v.SignatureInterface, v.Deterministic, v.ExternalMu)
		}
	}
}

func TestACVPSigVer(t *testing.T) {
	type vec struct {
		TgID               int    `json:"tgId"`
		ParameterSet       string `json:"parameterSet"`
		SignatureInterface string `json:"signatureInterface"`
		ExternalMu         bool   `json:"externalMu"`
		PreHash            string `json:"preHash"`
		Prompt             struct {
			TcID      int    `json:"tcId"`
			PK        string `json:"pk"`
			Message   string `json:"message"`
			Context   string `json:"context"`
			Mu        string `json:"mu"`
			Signature string `json:"signature"`
		} `json:"prompt"`
		Expected struct {
			TcID       int  `json:"tcId"`
			TestPassed bool `json:"testPassed"`
		} `json:"expected"`
	}
	var vecs []vec
	loadGzipJSON(t, "testdata/acvp_sigver.json.gz", &vecs)
	if len(vecs) != 32 {
		t.Fatalf("expected 32 SigVer vectors, got %d", len(vecs))
	}
	for _, v := range vecs {
		p := paramByName(t, v.ParameterSet)
		pk := mustHex(t, v.Prompt.PK)
		sig := mustHex(t, v.Prompt.Signature)

		var got bool
		switch {
		case v.SignatureInterface == "external" && v.PreHash == "pure":
			msg := mustHex(t, v.Prompt.Message)
			ctx := mustHex(t, v.Prompt.Context)
			got = Verify(p, pk, msg, ctx, sig)
		case v.SignatureInterface == "internal" && v.ExternalMu:
			mu := mustHex(t, v.Prompt.Mu)
			got = VerifyInternalMu(p, pk, mu, sig)
		case v.SignatureInterface == "internal" && !v.ExternalMu:
			msg := mustHex(t, v.Prompt.Message)
			got = VerifyInternal(p, pk, msg, sig)
		default:
			t.Fatalf("unsupported ACVP sigver mode: %+v", v)
		}
		if got != v.Expected.TestPassed {
			t.Fatalf("%s tc=%d (iface=%s extMu=%v): got verify=%v, want %v",
				v.ParameterSet, v.Prompt.TcID, v.SignatureInterface, v.ExternalMu, got, v.Expected.TestPassed)
		}
	}
}

func TestMLDSARoundTripAndNegative(t *testing.T) {
	for _, p := range []ParamSet{MLDSA65, MLDSA87} {
		t.Run(p.Name, func(t *testing.T) {
			seed := make([]byte, SeedSize)
			seed[0] = 0x42
			pk, sk, err := KeyGen(p, seed)
			if err != nil {
				t.Fatalf("KeyGen: %v", err)
			}
			defer sk.Wipe()

			rnd := make([]byte, RndSize)
			rnd[0] = 0x99
			msg := []byte("kMOSAIC v3 FIPS 204 round-trip test")
			ctx := []byte("kmosaic-v3-context")

			sig, err := Sign(sk, msg, ctx, rnd)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if err := ValidatePK(p, pk); err != nil {
				t.Fatalf("ValidatePK: %v", err)
			}
			if err := ValidateSig(p, sig); err != nil {
				t.Fatalf("ValidateSig: %v", err)
			}
			if !Verify(p, pk, msg, ctx, sig) {
				t.Fatal("Verify failed on valid signature")
			}
			if Verify(p, pk, msg, []byte("wrong-ctx"), sig) {
				t.Fatal("Verify accepted wrong context")
			}
			badSig := append([]byte(nil), sig...)
			badSig[0] ^= 0x01
			if Verify(p, pk, msg, ctx, badSig) {
				t.Fatal("Verify accepted mutated signature")
			}
			// Non-canonical trailing non-zero byte in hint padding MUST fail BOTH ValidateSig and Verify.
			badHint := append([]byte(nil), sig...)
			badHint[len(badHint)-p.K-1] ^= 0xFF
			if ValidateSig(p, badHint) == nil {
				t.Fatal("ValidateSig accepted non-canonical hint padding")
			}
			if Verify(p, pk, msg, ctx, badHint) {
				t.Fatal("Verify accepted non-canonical hint padding")
			}

			// Non-canonical eta coefficient in serialized SK MUST be rejected by ParseSecretKey.
			badSK := append([]byte(nil), sk.Bytes()...)
			badSK[128] = 0xFF // > 4 (eta=2) and > 8 (eta=4)
			if _, err := ParseSecretKey(p, badSK); err == nil {
				t.Fatal("ParseSecretKey accepted non-canonical eta encoding")
			}
		})
	}
}
