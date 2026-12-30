package wire

import (
	"bytes"
	"math"
	"testing"

	"github.com/BackendStack21/k-mosaic-go/v3/suite"
)

func TestHeaderRoundTripAndMutations(t *testing.T) {
	hdr := EncodeHeader(TypeKEMCiphertext, suite.KEM_L5_STD)
	raw := append(hdr[:], []byte("payload")...)

	gotHdr, gotID, body, err := ParseHeader(raw, TypeKEMCiphertext)
	if err != nil {
		t.Fatalf("ParseHeader valid: %v", err)
	}
	if gotHdr != hdr || gotID != suite.KEM_L5_STD || !bytes.Equal(body, []byte("payload")) {
		t.Fatalf("mismatch: hdr=%x id=0x%04x body=%q", gotHdr, uint16(gotID), body)
	}

	for i := 0; i < HeaderSize; i++ {
		if i == 6 || i == 7 {
			continue
		}
		mut := append([]byte(nil), raw...)
		mut[i] ^= 0x01
		if _, _, _, err := ParseHeader(mut, TypeKEMCiphertext); err == nil {
			t.Fatalf("mutating header byte %d was accepted", i)
		}
	}

	for n := 0; n < HeaderSize; n++ {
		if _, _, _, err := ParseHeader(raw[:n], TypeKEMCiphertext); err == nil {
			t.Fatalf("truncated length %d accepted", n)
		}
	}

	if _, _, _, err := ParseHeader(raw, TypeSignature); err == nil {
		t.Fatal("wrong object type accepted")
	}

	v4 := append([]byte(nil), raw...)
	v4[4] = 4
	if _, _, _, err := ParseHeader(v4, TypeKEMCiphertext); err == nil {
		t.Fatal("v4 header accepted")
	}
}

func TestSplitFixedEnvelopeAndOverflowSafety(t *testing.T) {
	body := []byte("abcdef")
	a, b, err := SplitFixed2(body, 2, 4)
	if err != nil || string(a) != "ab" || string(b) != "cdef" || cap(a) != 2 || cap(b) != 4 {
		t.Fatalf("SplitFixed2: %q(cap=%d) %q(cap=%d) %v", a, cap(a), b, cap(b), err)
	}
	if _, _, err := SplitFixed2(body, 2, 5); err == nil {
		t.Fatal("expected error on mismatch")
	}
	if _, _, err := SplitFixed2(body, -1, 7); err == nil {
		t.Fatal("expected error on negative len")
	}

	p1, p2, p3, p4, err := SplitFixed4([]byte("1234567890"), 1, 2, 3, 4)
	if err != nil || string(p1) != "1" || string(p2) != "23" || string(p3) != "456" || string(p4) != "7890" || cap(p1) != 1 || cap(p2) != 2 || cap(p3) != 3 || cap(p4) != 4 {
		t.Fatalf("SplitFixed4 failed: %v", err)
	}

	// Regression for 64-bit uint64 addition wraparound (e.g., 4 * (1<<62) == 0 mod 2^64).
	halfMax := math.MaxInt / 2
	if _, _, _, _, err := SplitFixed4([]byte{}, halfMax, halfMax, halfMax, halfMax); err == nil {
		t.Fatal("SplitFixed4 wraparound accepted")
	}
	if _, _, _, err := SplitEnvelope([]byte{}, math.MaxInt, math.MaxInt, 2); err == nil {
		t.Fatal("SplitEnvelope wraparound accepted")
	}

	envBody := make([]byte, 100+16+48)
	ctW, gcm, tag, err := SplitEnvelope(envBody, 100, 16, 48)
	if err != nil || len(ctW) != 100 || cap(ctW) != 100 || len(gcm) != 16 || cap(gcm) != 16 || len(tag) != 48 || cap(tag) != 48 {
		t.Fatalf("SplitEnvelope empty plaintext: %v", err)
	}
	if _, _, _, err := SplitEnvelope(envBody[:len(envBody)-1], 100, 16, 48); err == nil {
		t.Fatal("truncated envelope accepted")
	}
}

func FuzzParseHeader(f *testing.F) {
	hdr := EncodeHeader(TypeKEMPublicKey, suite.KEM_L5_STD)
	f.Add(hdr[:], TypeKEMPublicKey)
	f.Add([]byte("kMOS\x04\x01\x01\x00"), TypeKEMPublicKey)
	f.Add([]byte{}, TypeSignature)
	f.Fuzz(func(t *testing.T, data []byte, typ byte) {
		gotHdr, id, body, err := ParseHeader(data, typ)
		if err != nil {
			return
		}
		re := EncodeHeader(typ, id)
		if gotHdr != re {
			t.Fatalf("non-canonical header accepted: %x vs %x", gotHdr, re)
		}
		if len(body)+HeaderSize != len(data) {
			t.Fatalf("body length mismatch")
		}
	})
}
