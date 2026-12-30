package suite

import (
	"errors"
	"testing"

	kmosaic "github.com/BackendStack21/k-mosaic-go/v3"
)

func TestKEMRegistryExactSizes(t *testing.T) {
	want := []struct {
		id    SuiteID
		pk    int
		ct    int
		sk    int
		cat   int
		ctx   int
		seed2 int
		ss1   int
		ss2   int
	}{
		{KEM_L3_FAST, 5722, 10082, 208, 3, 48, 40, 32, 64},
		{KEM_L5_STD, 8829, 16005, 208, 5, 64, 40, 32, 64},
		{KEM_L5_NOSTRUCT, 28781, 36133, 208, 5, 64, 40, 32, 64},
	}
	for _, w := range want {
		info, err := LookupKEM(w.id)
		if err != nil {
			t.Fatalf("LookupKEM(0x%04x): %v", uint16(w.id), err)
		}
		if info.PKSize() != w.pk || info.CTSize() != w.ct || info.SKSize() != w.sk {
			t.Fatalf("%s sizes=(%d,%d,%d) want (%d,%d,%d)", info.Name, info.PKSize(), info.CTSize(), info.SKSize(), w.pk, w.ct, w.sk)
		}
		if info.Category != w.cat || info.CTXTagSize != w.ctx || info.Leg2Seed != w.seed2 || info.Leg1SSSize != w.ss1 || info.Leg2SSSize != w.ss2 {
			t.Fatalf("%s meta mismatch", info.Name)
		}
		parsedID, err := ParseKEMName(info.Name)
		if err != nil || parsedID != w.id {
			t.Fatalf("ParseKEMName(%q) = (0x%04x, %v)", info.Name, uint16(parsedID), err)
		}
	}
	if _, err := LookupKEM(0x9999); !errors.Is(err, kmosaic.ErrInvalidSuite) {
		t.Fatalf("unknown KEM suite err = %v, want ErrInvalidSuite", err)
	}
	if len(AllKEMSuites()) != 3 {
		t.Fatalf("AllKEMSuites len = %d", len(AllKEMSuites()))
	}
}

func TestSIGRegistryExactSizes(t *testing.T) {
	want := []struct {
		id   SuiteID
		pk   int
		sig  int
		sk   int
		cat  int
		salt int
		rnd2 int
	}{
		{SIG_L3_FIPS, 2016, 39165, 208, 3, 48, 24},
		{SIG_L5_FIPS, 2672, 54691, 208, 5, 64, 32},
		{SIG_L3_SMALL, 2016, 19725, 208, 3, 48, 24},
	}
	for _, w := range want {
		info, err := LookupSIG(w.id)
		if err != nil {
			t.Fatalf("LookupSIG(0x%04x): %v", uint16(w.id), err)
		}
		if info.PKSize() != w.pk || info.SigSize() != w.sig || info.SKSize() != w.sk {
			t.Fatalf("%s sizes=(%d,%d,%d) want (%d,%d,%d)", info.Name, info.PKSize(), info.SigSize(), info.SKSize(), w.pk, w.sig, w.sk)
		}
		if info.Category != w.cat || info.SaltSize != w.salt || info.Leg2RndSize != w.rnd2 || info.Status != StatusFinalized {
			t.Fatalf("%s cat=%d salt=%d rnd2=%d status=%s", info.Name, info.Category, info.SaltSize, info.Leg2RndSize, info.Status)
		}
		parsedID, err := ParseSIGName(info.Name)
		if err != nil || parsedID != w.id {
			t.Fatalf("ParseSIGName(%q) = (0x%04x, %v)", info.Name, uint16(parsedID), err)
		}
	}
	if _, err := LookupSIG(0x0101); !errors.Is(err, kmosaic.ErrInvalidSuite) {
		t.Fatalf("KEM ID in LookupSIG err = %v, want ErrInvalidSuite", err)
	}
	if len(AllSIGSuites()) != 3 {
		t.Fatalf("AllSIGSuites len = %d", len(AllSIGSuites()))
	}
}

func TestPolicyEnforcement(t *testing.T) {
	strictL5 := Policy{MinCategory: 5}
	if err := strictL5.CheckKEM(KEM_L3_FAST); !errors.Is(err, kmosaic.ErrDeprecatedSuite) {
		t.Fatalf("L3 KEM under L5 policy: %v", err)
	}
	if err := strictL5.CheckKEM(KEM_L5_STD); err != nil {
		t.Fatalf("L5 KEM under L5 policy: %v", err)
	}

	// Negative MinCategory must clamp to 3, not bypass the floor.
	neg := Policy{MinCategory: -5}
	if err := neg.check(KEM_L3_FAST, 1, StatusFinalized); !errors.Is(err, kmosaic.ErrDeprecatedSuite) {
		t.Fatalf("negative MinCategory allowed Cat 1: %v", err)
	}

	finOnly := Policy{FinalizedOnly: true}
	if err := finOnly.CheckKEM(KEM_L5_STD); !errors.Is(err, kmosaic.ErrDeprecatedSuite) {
		t.Fatalf("pre-FIPS HQC under FinalizedOnly: %v", err)
	}
	if err := finOnly.CheckSIG(SIG_L3_FIPS); err != nil {
		t.Fatalf("finalized FIPS SIG under FinalizedOnly: %v", err)
	}

	denied := Policy{Deny: map[SuiteID]bool{SIG_L3_SMALL: true}}
	if err := denied.CheckSIG(SIG_L3_SMALL); !errors.Is(err, kmosaic.ErrDeprecatedSuite) {
		t.Fatalf("denied suite: %v", err)
	}
}
