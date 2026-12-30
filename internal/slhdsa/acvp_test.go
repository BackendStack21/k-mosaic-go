package slhdsa

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func paramByName(t *testing.T, name string) ParamSet {
	t.Helper()
	switch name {
	case "SLH-DSA-SHA2-192f":
		return SHA2_192f
	case "SLH-DSA-SHA2-256f":
		return SHA2_256f
	case "SLH-DSA-SHA2-192s":
		return SHA2_192s
	default:
		t.Fatalf("unexpected parameterSet %q", name)
		return ParamSet{}
	}
}

func loadGZ(t *testing.T, path string, dst any) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	if err := json.NewDecoder(gz).Decode(dst); err != nil {
		t.Fatal(err)
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestACVPKeyGen(t *testing.T) {
	var cases []struct {
		ParameterSet string `json:"parameterSet"`
		Prompt       struct {
			TCID   int    `json:"tcId"`
			SKSeed string `json:"skSeed"`
			SKPrf  string `json:"skPrf"`
			PKSeed string `json:"pkSeed"`
		} `json:"prompt"`
		Expected struct {
			PK string `json:"pk"`
			SK string `json:"sk"`
		} `json:"expected"`
	}
	loadGZ(t, "testdata/acvp_keygen.json.gz", &cases)
	if len(cases) != 15 {
		t.Fatalf("expected exactly 15 keygen ACVP cases, got %d", len(cases))
	}
	for _, c := range cases {
		ps := paramByName(t, c.ParameterSet)
		seed := append(mustHex(t, c.Prompt.SKSeed), mustHex(t, c.Prompt.SKPrf)...)
		seed = append(seed, mustHex(t, c.Prompt.PKSeed)...)
		pk, sk, err := KeyGenInternal(ps, seed)
		if err != nil {
			t.Fatalf("%s tc=%d KeyGen: %v", c.ParameterSet, c.Prompt.TCID, err)
		}
		if !bytes.Equal(pk, mustHex(t, c.Expected.PK)) {
			t.Fatalf("%s tc=%d PK mismatch against NIST FIPS 205 ACVP!", c.ParameterSet, c.Prompt.TCID)
		}
		gotSK := append(append(append([]byte(nil), sk.Seed...), sk.PRF...), pk...)
		if !bytes.Equal(gotSK, mustHex(t, c.Expected.SK)) {
			t.Fatalf("%s tc=%d SK mismatch against NIST FIPS 205 ACVP!", c.ParameterSet, c.Prompt.TCID)
		}
	}
}

func TestACVPSigGen(t *testing.T) {
	var cases []struct {
		ParameterSet       string `json:"parameterSet"`
		SignatureInterface string `json:"signatureInterface"`
		Deterministic      bool   `json:"deterministic"`
		Prompt             struct {
			TCID             int    `json:"tcId"`
			SK               string `json:"sk"`
			Message          string `json:"message"`
			Context          string `json:"context"`
			AdditionalRandom string `json:"additionalRandomness"`
		} `json:"prompt"`
		Expected struct {
			Signature string `json:"signature"`
		} `json:"expected"`
	}
	loadGZ(t, "testdata/acvp_siggen.json.gz", &cases)
	if len(cases) != 24 {
		t.Fatalf("expected exactly 24 siggen ACVP cases, got %d", len(cases))
	}
	for _, c := range cases {
		ps := paramByName(t, c.ParameterSet)
		n := ps.N
		rawSK := mustHex(t, c.Prompt.SK)
		sk := &SecretKey{
			Seed:   rawSK[:n],
			PRF:    rawSK[n : 2*n],
			PKSeed: rawSK[2*n : 3*n],
			PKRoot: rawSK[3*n : 4*n],
		}
		msg := mustHex(t, c.Prompt.Message)
		var addrnd []byte
		if c.Deterministic || c.Prompt.AdditionalRandom == "" {
			addrnd = sk.PKSeed
		} else {
			addrnd = mustHex(t, c.Prompt.AdditionalRandom)
		}

		var sig []byte
		var err error
		if c.SignatureInterface == "external" {
			ctx := mustHex(t, c.Prompt.Context)
			sig, err = SignPure(ps, sk, msg, ctx, addrnd)
		} else {
			sig, err = SignInternal(ps, sk, msg, addrnd)
		}
		if err != nil {
			t.Fatalf("%s tc=%d Sign: %v", c.ParameterSet, c.Prompt.TCID, err)
		}
		if !bytes.Equal(sig, mustHex(t, c.Expected.Signature)) {
			t.Fatalf("%s tc=%d Signature mismatch against NIST FIPS 205 ACVP!", c.ParameterSet, c.Prompt.TCID)
		}
		// Positive ACVP SigVer check covering all 3 parameter sets (192f, 256f, 192s).
		pk := rawSK[2*n : 4*n]
		var verified bool
		if c.SignatureInterface == "external" {
			verified = VerifyPure(ps, pk, msg, mustHex(t, c.Prompt.Context), sig)
		} else {
			verified = VerifyInternal(ps, pk, msg, sig)
		}
		if !verified {
			t.Fatalf("%s tc=%d Verify failed on valid NIST FIPS 205 ACVP signature!", c.ParameterSet, c.Prompt.TCID)
		}
	}
}

func TestACVPSigVer(t *testing.T) {
	var cases []struct {
		ParameterSet       string `json:"parameterSet"`
		SignatureInterface string `json:"signatureInterface"`
		Prompt             struct {
			TCID      int    `json:"tcId"`
			PK        string `json:"pk"`
			Message   string `json:"message"`
			Context   string `json:"context"`
			Signature string `json:"signature"`
		} `json:"prompt"`
		Expected struct {
			TestPassed bool `json:"testPassed"`
		} `json:"expected"`
	}
	loadGZ(t, "testdata/acvp_sigver.json.gz", &cases)
	if len(cases) != 24 {
		t.Fatalf("expected exactly 24 sigver ACVP cases, got %d", len(cases))
	}
	for _, c := range cases {
		ps := paramByName(t, c.ParameterSet)
		pk := mustHex(t, c.Prompt.PK)
		msg := mustHex(t, c.Prompt.Message)
		sig := mustHex(t, c.Prompt.Signature)

		var got bool
		if c.SignatureInterface == "external" {
			ctx := mustHex(t, c.Prompt.Context)
			got = VerifyPure(ps, pk, msg, ctx, sig)
		} else {
			got = VerifyInternal(ps, pk, msg, sig)
		}
		if got != c.Expected.TestPassed {
			t.Fatalf("%s tc=%d Verify = %v, want %v", c.ParameterSet, c.Prompt.TCID, got, c.Expected.TestPassed)
		}
	}
}

func TestSLHDSANegativeAndPrimitive(t *testing.T) {
	// Zero-value Primitive MUST reject empty PK and Sig.
	var zero Primitive
	if err := zero.ValidatePK(nil); err == nil {
		t.Fatal("zero Primitive.ValidatePK accepted nil PK")
	}
	if err := zero.ValidateSig(nil); err == nil {
		t.Fatal("zero Primitive.ValidateSig accepted nil Sig")
	}

	p192f := Primitive{Set: SHA2_192f}
	p192s := Primitive{Set: SHA2_192s}
	seed := make([]byte, 3*SHA2_192f.N)
	seed[0] = 0x11
	pk, skAny, err := p192f.KeyGen(seed)
	if err != nil {
		t.Fatal(err)
	}
	rnd := make([]byte, SHA2_192f.N)
	msg := []byte("slhdsa negative test")

	// Context > 255 bytes MUST fail.
	if _, err := p192f.Sign(skAny, msg, make([]byte, 256), rnd); err == nil {
		t.Fatal("Sign accepted >255-byte context")
	}
	// Cross-param SecretKey handle MUST fail immediately.
	if _, err := p192s.Sign(skAny, msg, nil, rnd); err == nil {
		t.Fatal("SHA2_192s accepted SHA2_192f SecretKey")
	}
	// Valid sign + wrong-context verify rejection.
	sig, err := p192f.Sign(skAny, msg, []byte("ctx-a"), rnd)
	if err != nil {
		t.Fatal(err)
	}
	if p192f.Verify(pk, msg, []byte("ctx-b"), sig) {
		t.Fatal("Verify accepted wrong context")
	}
	// Post-wipe rejection.
	p192f.WipeSK(skAny)
	if _, err := p192f.Sign(skAny, msg, nil, rnd); err == nil {
		t.Fatal("Sign succeeded after WipeSK")
	}
}
