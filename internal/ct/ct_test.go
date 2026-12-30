package ct

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding"
	"hash"
	"testing"
)

func TestWipeHelpers(t *testing.T) {
	b := []byte{1, 2, 3, 4, 0xff}
	WipeBytes(b)
	for i, v := range b {
		if v != 0 {
			t.Fatalf("WipeBytes[%d] = %d, want 0", i, v)
		}
	}

	u16 := []uint16{1, 2, 0xffff}
	WipeUint16(u16)
	for i, v := range u16 {
		if v != 0 {
			t.Fatalf("WipeUint16[%d] = %d", i, v)
		}
	}

	i32 := []int32{-1, 42, 1 << 20}
	WipeInt32(i32)
	for i, v := range i32 {
		if v != 0 {
			t.Fatalf("WipeInt32[%d] = %d", i, v)
		}
	}

	u64 := []uint64{1, ^uint64(0)}
	WipeUint64(u64)
	for i, v := range u64 {
		if v != 0 {
			t.Fatalf("WipeUint64[%d] = %d", i, v)
		}
	}

	i8 := []int8{-1, 1, 127}
	WipeInt8(i8)
	for i, v := range i8 {
		if v != 0 {
			t.Fatalf("WipeInt8[%d] = %d", i, v)
		}
	}
}

func TestConstantTimePrimitives(t *testing.T) {
	a := []byte{0xaa, 0xbb, 0xcc, 0xdd}
	b := []byte{0x11, 0x22, 0x33, 0x44}
	dst := make([]byte, 4)

	SelectBytes(1, dst, a, b)
	if !bytes.Equal(dst, a) {
		t.Fatalf("SelectBytes(1) = %x, want %x", dst, a)
	}
	SelectBytes(0, dst, a, b)
	if !bytes.Equal(dst, b) {
		t.Fatalf("SelectBytes(0) = %x, want %x", dst, b)
	}

	if !EqualBytes(a, []byte{0xaa, 0xbb, 0xcc, 0xdd}) || EqualBytes(a, b) || EqualBytes(a, a[:3]) {
		t.Fatal("EqualBytes failed")
	}

	for x := 0; x < 256; x++ {
		want := 0
		if x == 0 {
			want = 1
		}
		if got := IsZeroByte(byte(x)); got != want {
			t.Fatalf("IsZeroByte(%d) = %d, want %d", x, got, want)
		}
	}

	for _, x := range []uint32{0, 1, 2, 1 << 31, ^uint32(0)} {
		want := 0
		if x == 0 {
			want = 1
		}
		if got := IsZeroUint32(x); got != want {
			t.Fatalf("IsZeroUint32(%d) = %d, want %d", x, got, want)
		}
	}

	for _, x := range []uint64{0, 1, 2, 1 << 63, ^uint64(0)} {
		want := 0
		if x == 0 {
			want = 1
		}
		if got := IsZeroUint64(x); got != want {
			t.Fatalf("IsZeroUint64(%d) = %d, want %d", x, got, want)
		}
	}

	if Mask64FromBit(0) != 0 || Mask64FromBit(1) != ^uint64(0) {
		t.Fatal("Mask64FromBit failed")
	}
}

type spyHash struct {
	blockSize int
	buf       []byte
	nx        int
	resets    int
	writes    []int
}

func (s *spyHash) Write(p []byte) (int, error) {
	s.writes = append(s.writes, len(p))
	for _, b := range p {
		s.buf[s.nx] = b
		s.nx++
		if s.nx == s.blockSize {
			s.nx = 0
		}
	}
	return len(p), nil
}
func (s *spyHash) Sum(b []byte) []byte { return b }
func (s *spyHash) Reset()              { s.nx = 0; s.resets++ }
func (s *spyHash) Size() int           { return 32 }
func (s *spyHash) BlockSize() int      { return s.blockSize }

func TestWipeHash(t *testing.T) {
	// nil and small-block hashes must not panic.
	WipeHash(nil)

	// Verify WipeHash overwrites every byte of a dirty partial-block buffer
	// using (BlockSize-1) zero bytes + 1 zero byte + Reset().
	for _, bs := range []int{64, 128, 300} {
		spy := &spyHash{blockSize: bs, buf: bytes.Repeat([]byte{0xA5}, bs)}
		WipeHash(spy)
		if spy.resets != 2 {
			t.Fatalf("bs=%d: resets = %d, want 2", bs, spy.resets)
		}
		for i, b := range spy.buf {
			if b != 0 {
				t.Fatalf("bs=%d: buf[%d] = 0x%02x, want 0", bs, i, b)
			}
		}
		if len(spy.writes) < 2 || spy.writes[len(spy.writes)-1] != 1 {
			t.Fatalf("bs=%d: unexpected write chunk pattern %v", bs, spy.writes)
		}
	}

	// Verify stdlib sha256, sha512, and sha3 produce pristine empty states
	// after WipeHash and incur zero allocations.
	hashes := []struct {
		name string
		newH func() hash.Hash
	}{
		{"sha256", sha256.New},
		{"sha512", sha512.New},
		{"sha3-512", func() hash.Hash { return sha3.New512() }},
	}
	for _, tc := range hashes {
		h := tc.newH()
		empty := tc.newH()
		_, _ = h.Write([]byte("super-secret-partial-block-material-1234567890"))
		WipeHash(h)
		if !bytes.Equal(h.Sum(nil), empty.Sum(nil)) {
			t.Fatalf("%s: digest after WipeHash differs from fresh empty hash", tc.name)
		}
		if m1, ok := h.(encoding.BinaryMarshaler); ok {
			b1, err1 := m1.MarshalBinary()
			b2, err2 := empty.(encoding.BinaryMarshaler).MarshalBinary()
			if err1 != nil || err2 != nil || !bytes.Equal(b1, b2) {
				t.Fatalf("%s: marshaled state after WipeHash differs from fresh hash (err1=%v err2=%v)", tc.name, err1, err2)
			}
		}
		allocs := testing.AllocsPerRun(50, func() {
			WipeHash(h)
		})
		if allocs != 0 {
			t.Fatalf("%s: WipeHash allocated %.1f times/op, want 0", tc.name, allocs)
		}
	}
}
