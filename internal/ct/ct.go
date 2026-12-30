// Package ct provides constant-time primitives and best-effort memory
// zeroization helpers for kMOSAIC v3.
//
// Zeroization functions are marked //go:noinline and call runtime.KeepAlive
// to prevent Go dead-store elimination. Note that Go's garbage collector and
// stack copying (copystack) may retain earlier copies of secret data outside
// this package's control; zeroization is therefore defense-in-depth rather
// than a formal memory-erasure guarantee.
package ct

import (
	"crypto/subtle"
	"hash"
	"runtime"
)

// WipeBytes overwrites b with zeros using a non-inlined call and KeepAlive
// barrier to inhibit dead-store elimination.
//
//go:noinline
func WipeBytes(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}

// WipeUint16 overwrites s with zeros.
//
//go:noinline
func WipeUint16(s []uint16) {
	clear(s)
	runtime.KeepAlive(s)
}

// WipeUint32 overwrites s with zeros.
//
//go:noinline
func WipeUint32(s []uint32) {
	clear(s)
	runtime.KeepAlive(s)
}

// WipeInt32 overwrites s with zeros.
//
//go:noinline
func WipeInt32(s []int32) {
	clear(s)
	runtime.KeepAlive(s)
}

// WipeUint64 overwrites s with zeros.
//
//go:noinline
func WipeUint64(s []uint64) {
	clear(s)
	runtime.KeepAlive(s)
}

// WipeInt8 overwrites s with zeros.
//
//go:noinline
func WipeInt8(s []int8) {
	clear(s)
	runtime.KeepAlive(s)
}

var zeroBlock [256]byte

// WipeHash scrubs both the chaining state and the internal partial-block input
// buffer (d.x) of a stdlib hash.Hash (e.g., sha256/sha512). Go's Reset() clears
// nx/len and restores IVs without zeroing d.x, and writing >= BlockSize bytes
// from nx == 0 bypasses d.x; writing (BlockSize-1) zero bytes followed by 1
// zero byte forces every byte of d.x to be overwritten before resetting.
//
//go:noinline
func WipeHash(h hash.Hash) {
	if h == nil {
		return
	}
	bs := h.BlockSize()
	if bs <= 1 {
		h.Reset()
		return
	}
	h.Reset()
	rem := bs - 1
	for rem > 0 {
		n := rem
		if n > len(zeroBlock) {
			n = len(zeroBlock)
		}
		_, _ = h.Write(zeroBlock[:n])
		rem -= n
	}
	_, _ = h.Write(zeroBlock[:1])
	h.Reset()
}

// EqualBytes returns true iff a and b have identical lengths and contents,
// running in constant time with respect to their contents.
func EqualBytes(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}

// SelectBytes writes a into dst if v != 0, or b into dst if v == 0, in a single
// constant-time pass without reading stale contents of dst. dst, a, and b must
// have identical length and either be non-overlapping or share exact start offsets.
func SelectBytes(v int, dst, a, b []byte) {
	if len(dst) != len(a) || len(dst) != len(b) {
		panic("ct: SelectBytes length mismatch")
	}
	bit := IsZeroUint64(uint64(v)) ^ 1
	mask := byte(-bit) // 0xff if v != 0, 0x00 if v == 0
	for i := range dst {
		dst[i] = b[i] ^ (mask & (a[i] ^ b[i]))
	}
}

// IsZeroByte returns 1 if b == 0, else 0, without branching.
func IsZeroByte(b byte) int {
	return subtle.ConstantTimeByteEq(b, 0)
}

// IsZeroUint32 returns 1 if x == 0, else 0, without branching.
func IsZeroUint32(x uint32) int {
	return int(((x | -x) >> 31) ^ 1)
}

// IsZeroUint64 returns 1 if x == 0, else 0, without branching.
func IsZeroUint64(x uint64) int {
	return int(((x | -x) >> 63) ^ 1)
}

// Mask64FromBit expands v != 0 to ^uint64(0), or v == 0 to 0, without branching.
func Mask64FromBit(v int) uint64 {
	bit := uint64(IsZeroUint64(uint64(v)) ^ 1)
	return -bit
}
