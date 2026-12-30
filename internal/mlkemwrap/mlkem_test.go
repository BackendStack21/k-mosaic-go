package mlkemwrap

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/BackendStack21/k-mosaic-go/v3/combiner"
)

type acvpKeyGenCase struct {
	ParameterSet string `json:"parameterSet"`
	Prompt       struct {
		TCID int    `json:"tcId"`
		D    string `json:"d"`
		Z    string `json:"z"`
	} `json:"prompt"`
	Expected struct {
		EK string `json:"ek"`
	} `json:"expected"`
}

func TestMLKEMACVPKeyGenAndRoundTrip(t *testing.T) {
	f, err := os.Open("testdata/acvp_keygen.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()

	var cases []acvpKeyGenCase
	if err := json.NewDecoder(gz).Decode(&cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) != 20 {
		t.Fatalf("expected exactly 20 ACVP cases, got %d", len(cases))
	}

	for _, c := range cases {
		var p combiner.KEMPrimitive
		switch c.ParameterSet {
		case "ML-KEM-768":
			p = Variant768{}
		case "ML-KEM-1024":
			p = Variant1024{}
		default:
			t.Fatalf("unexpected parameterSet %q", c.ParameterSet)
		}
		d, err := hex.DecodeString(c.Prompt.D)
		if err != nil {
			t.Fatalf("%s tc=%d bad hex d: %v", c.ParameterSet, c.Prompt.TCID, err)
		}
		z, err := hex.DecodeString(c.Prompt.Z)
		if err != nil {
			t.Fatalf("%s tc=%d bad hex z: %v", c.ParameterSet, c.Prompt.TCID, err)
		}
		wantEK, err := hex.DecodeString(c.Expected.EK)
		if err != nil {
			t.Fatalf("%s tc=%d bad hex ek: %v", c.ParameterSet, c.Prompt.TCID, err)
		}
		seed := append(d, z...)

		pk, sk, err := p.KeyGen(seed)
		if err != nil {
			t.Fatalf("%s tc=%d KeyGen: %v", c.ParameterSet, c.Prompt.TCID, err)
		}
		if !bytes.Equal(pk, wantEK) {
			t.Fatalf("%s tc=%d EK mismatch against NIST FIPS 203 ACVP vector!", c.ParameterSet, c.Prompt.TCID)
		}
		if err := p.ValidatePK(pk); err != nil {
			t.Fatalf("%s tc=%d ValidatePK: %v", c.ParameterSet, c.Prompt.TCID, err)
		}

		ct, ss1, err := p.Encaps(pk)
		if err != nil {
			t.Fatalf("%s tc=%d Encaps: %v", c.ParameterSet, c.Prompt.TCID, err)
		}
		if err := p.ValidateCT(ct); err != nil {
			t.Fatalf("%s tc=%d ValidateCT: %v", c.ParameterSet, c.Prompt.TCID, err)
		}
		ss2, err := p.Decaps(sk, ct)
		if err != nil || !bytes.Equal(ss1, ss2) {
			t.Fatalf("%s tc=%d Decaps mismatch: err=%v", c.ParameterSet, c.Prompt.TCID, err)
		}
		// Deterministic implicit rejection on tampered ciphertext.
		badCT := append([]byte(nil), ct...)
		badCT[0] ^= 0x01
		ssBad1, err := p.Decaps(sk, badCT)
		if err != nil || bytes.Equal(ssBad1, ss1) {
			t.Fatalf("%s tc=%d implicit rejection failed: err=%v", c.ParameterSet, c.Prompt.TCID, err)
		}
		ssBad2, err := p.Decaps(sk, badCT)
		if err != nil || !bytes.Equal(ssBad1, ssBad2) {
			t.Fatalf("%s tc=%d implicit rejection not deterministic", c.ParameterSet, c.Prompt.TCID)
		}
	}
}

func TestMLKEMNegativeAndCanonicalChecks(t *testing.T) {
	seed := make([]byte, 64)
	seed[0] = 0x55
	pk768, sk768, err := (Variant768{}).KeyGen(seed)
	if err != nil {
		t.Fatal(err)
	}
	pk1024, sk1024, err := (Variant1024{}).KeyGen(seed)
	if err != nil {
		t.Fatal(err)
	}

	// FIPS 203 §7.2 encapsulationKeyCheck: 12-bit coefficient >= 3329 (0xFFF) MUST fail.
	badPK768 := append([]byte(nil), pk768...)
	badPK768[0] = 0xFF
	badPK768[1] = 0xFF
	if err := (Variant768{}).ValidatePK(badPK768); err == nil {
		t.Fatal("Variant768.ValidatePK accepted non-canonical coefficient 0xFFF >= 3329")
	}
	if _, _, err := (Variant768{}).Encaps(badPK768); err == nil {
		t.Fatal("Variant768.Encaps accepted non-canonical PK")
	}

	badPK1024 := append([]byte(nil), pk1024...)
	badPK1024[0] = 0xFF
	badPK1024[1] = 0xFF
	if err := (Variant1024{}).ValidatePK(badPK1024); err == nil {
		t.Fatal("Variant1024.ValidatePK accepted non-canonical coefficient 0xFFF >= 3329")
	}
	if _, _, err := (Variant1024{}).Encaps(badPK1024); err == nil {
		t.Fatal("Variant1024.Encaps accepted non-canonical PK")
	}

	// Length mismatches and cross-variant secret-key handle confusion MUST fail.
	if err := (Variant768{}).ValidatePK(pk1024); err == nil {
		t.Fatal("Variant768.ValidatePK accepted 1024 PK")
	}
	if err := (Variant768{}).ValidateCT(make([]byte, 1568)); err == nil {
		t.Fatal("Variant768.ValidateCT accepted 1024 CT len")
	}
	ct768, _, err := (Variant768{}).Encaps(pk768)
	if err != nil {
		t.Fatal(err)
	}
	ct1024, _, err := (Variant1024{}).Encaps(pk1024)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (Variant1024{}).Decaps(sk768, ct1024); err == nil {
		t.Fatal("Variant1024.Decaps accepted sk768 handle")
	}
	if _, err := (Variant768{}).Decaps(sk1024, ct768); err == nil {
		t.Fatal("Variant768.Decaps accepted sk1024 handle")
	}
}
