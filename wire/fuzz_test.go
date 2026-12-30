package wire_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/BackendStack21/k-mosaic-go/v3/suite"
	"github.com/BackendStack21/k-mosaic-go/v3/wire"
)

// FuzzWireContract fuzzes Wire Format v5 header encoding/parsing and all
// overflow-free body splitters against arbitrary inputs and boundary lengths.
func FuzzWireContract(f *testing.F) {
	hdr := wire.EncodeHeader(wire.TypeKEMPublicKey, suite.KEM_L5_STD)
	f.Add(hdr[:], wire.TypeKEMPublicKey, 0, 0, 0, 0)
	f.Add(append(hdr[:], make([]byte, 32)...), wire.TypeKEMPublicKey, 16, 16, 0, 0)
	f.Add([]byte("kMOS\x05\x04\x01\x02\x00\x00\x00\x00\x00\x00\x00\x00payload"), wire.TypeEnvelope, 4, 2, 1, 0)
	f.Add([]byte{}, byte(0), -1, 1<<30, 1<<30, 1<<30)

	f.Fuzz(func(t *testing.T, data []byte, expectedType byte, n1, n2, n3, n4 int) {
		parsedHdr, id, body, err := wire.ParseHeader(data, expectedType)
		if err == nil {
			// Strict v5 header contract checks.
			if len(data) < wire.HeaderSize {
				t.Fatalf("ParseHeader accepted short buffer len=%d", len(data))
			}
			if !bytes.Equal(data[0:4], []byte("kMOS")) || data[4] != wire.Version || data[5] != expectedType {
				t.Fatalf("ParseHeader accepted invalid header prefix: %x", data[:wire.HeaderSize])
			}
			for i := 8; i < wire.HeaderSize; i++ {
				if data[i] != 0 {
					t.Fatalf("ParseHeader accepted non-zero Flags/Reserved byte %d = 0x%02x", i, data[i])
				}
			}
			if uint16(id) != binary.BigEndian.Uint16(data[6:8]) {
				t.Fatalf("SuiteID mismatch: got 0x%04x", uint16(id))
			}
			reencoded := wire.EncodeHeader(expectedType, id)
			if parsedHdr != reencoded {
				t.Fatalf("EncodeHeader round-trip mismatch: %x != %x", parsedHdr, reencoded)
			}
			if cap(body) != len(body) {
				t.Fatalf("body slice capacity not capped: cap=%d len=%d", cap(body), len(body))
			}
			if !bytes.Equal(body, data[wire.HeaderSize:]) {
				t.Fatal("body bytes mismatch")
			}
		} else if !errors.Is(err, wire.ErrBadHeader) {
			t.Fatalf("ParseHeader returned non-ErrBadHeader: %v", err)
		}

		// SplitFixed2 contract: overflow-free, exact length, non-aliasing capacity caps.
		if a, b, err := wire.SplitFixed2(data, n1, n2); err == nil {
			if n1 < 0 || n2 < 0 || len(a) != n1 || len(b) != n2 || len(a)+len(b) != len(data) {
				t.Fatalf("SplitFixed2 bad lengths: n1=%d n2=%d len=%d", n1, n2, len(data))
			}
			if cap(a) != len(a) || cap(b) != len(b) {
				t.Fatalf("SplitFixed2 capacity not capped: cap(a)=%d cap(b)=%d", cap(a), cap(b))
			}
			if !bytes.Equal(append(append([]byte(nil), a...), b...), data) {
				t.Fatal("SplitFixed2 reconstruction mismatch")
			}
		} else if !errors.Is(err, wire.ErrBadLength) {
			t.Fatalf("SplitFixed2 returned non-ErrBadLength: %v", err)
		}

		// SplitFixed4 contract.
		if a, b, c, d, err := wire.SplitFixed4(data, n1, n2, n3, n4); err == nil {
			if n1 < 0 || n2 < 0 || n3 < 0 || n4 < 0 || len(a) != n1 || len(b) != n2 || len(c) != n3 || len(d) != n4 {
				t.Fatalf("SplitFixed4 bad lengths")
			}
			if cap(a) != len(a) || cap(b) != len(b) || cap(c) != len(c) || cap(d) != len(d) {
				t.Fatal("SplitFixed4 capacity not capped")
			}
			rebuilt := make([]byte, 0, len(data))
			rebuilt = append(rebuilt, a...)
			rebuilt = append(rebuilt, b...)
			rebuilt = append(rebuilt, c...)
			rebuilt = append(rebuilt, d...)
			if !bytes.Equal(rebuilt, data) {
				t.Fatal("SplitFixed4 reconstruction mismatch")
			}
		} else if !errors.Is(err, wire.ErrBadLength) {
			t.Fatalf("SplitFixed4 returned non-ErrBadLength: %v", err)
		}

		// SplitEnvelope contract.
		if ct, gcm, tag, err := wire.SplitEnvelope(data, n1, n2, n3); err == nil {
			if n1 < 0 || n2 < 0 || n3 < 0 || len(ct) != n1 || len(gcm) < n2 || len(tag) != n3 {
				t.Fatal("SplitEnvelope bad lengths")
			}
			if cap(ct) != len(ct) || cap(gcm) != len(gcm) || cap(tag) != len(tag) {
				t.Fatal("SplitEnvelope capacity not capped")
			}
			rebuilt := make([]byte, 0, len(data))
			rebuilt = append(rebuilt, ct...)
			rebuilt = append(rebuilt, gcm...)
			rebuilt = append(rebuilt, tag...)
			if !bytes.Equal(rebuilt, data) {
				t.Fatal("SplitEnvelope reconstruction mismatch")
			}
		} else if !errors.Is(err, wire.ErrBadLength) {
			t.Fatalf("SplitEnvelope returned non-ErrBadLength: %v", err)
		}
	})
}
