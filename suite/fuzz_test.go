package suite_test

import (
	"errors"
	"testing"

	kmosaic "github.com/BackendStack21/k-mosaic-go/v3"
	"github.com/BackendStack21/k-mosaic-go/v3/suite"
)

// FuzzSuitePolicyContract fuzzes suite registry lookups, name parsing, and
// cryptographic agility Policy enforcement across arbitrary IDs, names,
// categories, and deny sets.
func FuzzSuitePolicyContract(f *testing.F) {
	f.Add(uint16(suite.KEM_L3_FAST), "KMOS3-KEM-L3-FAST", 3, false, true)
	f.Add(uint16(suite.KEM_L5_STD), "KMOS3-KEM-L5-STD", 5, true, false)
	f.Add(uint16(suite.SIG_L5_FIPS), "KMOS3-SIG-L5-FIPS", 0, true, false)
	f.Add(uint16(0x0112), "KMOS3-KEM-L5-FIPS", -10, false, false)
	f.Add(uint16(0xFFFF), "", 99, true, true)

	f.Fuzz(func(t *testing.T, rawID uint16, name string, minCat int, finalizedOnly, denySelf bool) {
		id := suite.SuiteID(rawID)
		pol := suite.Policy{
			MinCategory:   minCat,
			FinalizedOnly: finalizedOnly,
		}
		if denySelf {
			pol.Deny = map[suite.SuiteID]bool{id: true}
		}

		// LookupKEM + CheckKEM contract
		kInfo, kLookupErr := suite.LookupKEM(id)
		kPolErr := pol.CheckKEM(id)
		if kLookupErr != nil {
			if !errors.Is(kLookupErr, kmosaic.ErrInvalidSuite) {
				t.Fatalf("LookupKEM unknown returned %v, want ErrInvalidSuite", kLookupErr)
			}
			if !errors.Is(kPolErr, kmosaic.ErrInvalidSuite) {
				t.Fatalf("CheckKEM unknown returned %v, want ErrInvalidSuite", kPolErr)
			}
		} else {
			if kInfo.Category < 3 {
				t.Fatalf("KEM suite 0x%04x violated Cat 3 floor: %d", rawID, kInfo.Category)
			}
			effMin := minCat
			if effMin < 3 {
				effMin = 3
			}
			shouldDeny := denySelf || kInfo.Category < effMin || (finalizedOnly && kInfo.Status != suite.StatusFinalized)
			if shouldDeny {
				if !errors.Is(kPolErr, kmosaic.ErrDeprecatedSuite) {
					t.Fatalf("CheckKEM should deny 0x%04x (minCat=%d fin=%v deny=%v), got %v", rawID, minCat, finalizedOnly, denySelf, kPolErr)
				}
			} else if kPolErr != nil {
				t.Fatalf("CheckKEM unexpectedly rejected 0x%04x: %v", rawID, kPolErr)
			}
		}

		// LookupSIG + CheckSIG contract
		sInfo, sLookupErr := suite.LookupSIG(id)
		sPolErr := pol.CheckSIG(id)
		if sLookupErr != nil {
			if !errors.Is(sLookupErr, kmosaic.ErrInvalidSuite) {
				t.Fatalf("LookupSIG unknown returned %v, want ErrInvalidSuite", sLookupErr)
			}
			if !errors.Is(sPolErr, kmosaic.ErrInvalidSuite) {
				t.Fatalf("CheckSIG unknown returned %v, want ErrInvalidSuite", sPolErr)
			}
		} else {
			if sInfo.Category < 3 {
				t.Fatalf("SIG suite 0x%04x violated Cat 3 floor: %d", rawID, sInfo.Category)
			}
			effMin := minCat
			if effMin < 3 {
				effMin = 3
			}
			shouldDeny := denySelf || sInfo.Category < effMin || (finalizedOnly && sInfo.Status != suite.StatusFinalized)
			if shouldDeny {
				if !errors.Is(sPolErr, kmosaic.ErrDeprecatedSuite) {
					t.Fatalf("CheckSIG should deny 0x%04x (minCat=%d fin=%v deny=%v), got %v", rawID, minCat, finalizedOnly, denySelf, sPolErr)
				}
			} else if sPolErr != nil {
				t.Fatalf("CheckSIG unexpectedly rejected 0x%04x: %v", rawID, sPolErr)
			}
		}

		// ParseKEMName / ParseSIGName contract: disjoint families, canonical round-trip.
		if parsedKEM, err := suite.ParseKEMName(name); err == nil {
			info, err := suite.LookupKEM(parsedKEM)
			if err != nil || info.Name != name {
				t.Fatalf("ParseKEMName(%q) -> 0x%04x round-trip mismatch", name, uint16(parsedKEM))
			}
			if _, sigErr := suite.ParseSIGName(name); sigErr == nil {
				t.Fatalf("suite name %q resolved in both KEM and SIG registries", name)
			}
		} else if !errors.Is(err, kmosaic.ErrInvalidSuite) {
			t.Fatalf("ParseKEMName(%q) returned non-ErrInvalidSuite: %v", name, err)
		}

		if parsedSIG, err := suite.ParseSIGName(name); err == nil {
			info, err := suite.LookupSIG(parsedSIG)
			if err != nil || info.Name != name {
				t.Fatalf("ParseSIGName(%q) -> 0x%04x round-trip mismatch", name, uint16(parsedSIG))
			}
		} else if !errors.Is(err, kmosaic.ErrInvalidSuite) {
			t.Fatalf("ParseSIGName(%q) returned non-ErrInvalidSuite: %v", name, err)
		}
	})
}
