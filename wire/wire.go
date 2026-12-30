// Package wire implements Wire Format v5 for kMOSAIC v3.
//
// Every serialized object begins with a fixed 16-byte self-describing header:
//
//	[0:4]   Magic     "kMOS"
//	[4]     Version   0x05
//	[5]     ObjType   object type code (1..7)
//	[6:8]   SuiteID   uint16 big-endian
//	[8:10]  Flags     uint16 big-endian (MUST be 0x0000 in v5)
//	[10:16] Reserved  6 bytes (MUST be 0x000000000000 in v5)
//
// Every cryptographic transcript hash in kMOSAIC v3 binds the complete 16-byte
// wire header, and parsers strictly reject non-zero Flags/Reserved bytes and
// validate exact payload lengths before allocating any memory.
package wire

import (
	"encoding/binary"
	"errors"

	"github.com/BackendStack21/k-mosaic-go/v3/suite"
)

const (
	// Version is Wire Format v5.
	Version byte = 0x05
	// HeaderSize is the exact byte size of every Wire Format v5 header.
	HeaderSize = suite.HeaderSize // 16
)

// Object type codes.
const (
	TypeKEMPublicKey  byte = 1
	TypeKEMSecretKey  byte = 2
	TypeKEMCiphertext byte = 3
	TypeEnvelope      byte = 4
	TypeSignPublicKey byte = 5
	TypeSignSecretKey byte = 6
	TypeSignature     byte = 7
)

var magic = [4]byte{'k', 'M', 'O', 'S'}

var (
	// ErrBadHeader indicates invalid magic, version, object type, flags, or reserved bytes.
	ErrBadHeader = errors.New("wire: invalid v5 header")
	// ErrBadLength indicates the object length does not match the suite's exact specification.
	ErrBadLength = errors.New("wire: invalid length")
)

// EncodeHeader builds a canonical 16-byte Wire Format v5 header.
func EncodeHeader(objType byte, id suite.SuiteID) [HeaderSize]byte {
	var h [HeaderSize]byte
	copy(h[0:4], magic[:])
	h[4] = Version
	h[5] = objType
	binary.BigEndian.PutUint16(h[6:8], uint16(id))
	return h
}

// ParseHeader validates the 16-byte header of data for expectedType.
// It strictly enforces magic, version 0x05, expectedType, Flags == 0, and Reserved == 0.
// No allocations are performed.
func ParseHeader(data []byte, expectedType byte) (hdr [HeaderSize]byte, id suite.SuiteID, body []byte, err error) {
	if len(data) < HeaderSize {
		return hdr, 0, nil, ErrBadHeader
	}
	if data[0] != magic[0] || data[1] != magic[1] || data[2] != magic[2] || data[3] != magic[3] {
		return hdr, 0, nil, ErrBadHeader
	}
	if data[4] != Version || data[5] != expectedType {
		return hdr, 0, nil, ErrBadHeader
	}
	var nonZero byte
	for i := 8; i < HeaderSize; i++ {
		nonZero |= data[i]
	}
	if nonZero != 0 {
		return hdr, 0, nil, ErrBadHeader
	}
	copy(hdr[:], data[:HeaderSize])
	id = suite.SuiteID(binary.BigEndian.Uint16(data[6:8]))
	return hdr, id, data[HeaderSize:len(data):len(data)], nil
}

// SplitFixed2 splits body into two non-aliasing subslices of exact lengths n1
// and n2 with zero allocations and overflow-free subtraction checks.
func SplitFixed2(body []byte, n1, n2 int) (a, b []byte, err error) {
	rem := len(body)
	if n1 < 0 || n1 > rem {
		return nil, nil, ErrBadLength
	}
	rem -= n1
	if n2 < 0 || n2 != rem {
		return nil, nil, ErrBadLength
	}
	return body[:n1:n1], body[n1:len(body):len(body)], nil
}

// SplitFixed4 splits body into four non-aliasing subslices of exact lengths
// n1..n4 with zero allocations and overflow-free subtraction checks.
func SplitFixed4(body []byte, n1, n2, n3, n4 int) (a, b, c, d []byte, err error) {
	rem := len(body)
	if n1 < 0 || n1 > rem {
		return nil, nil, nil, nil, ErrBadLength
	}
	rem -= n1
	if n2 < 0 || n2 > rem {
		return nil, nil, nil, nil, ErrBadLength
	}
	rem -= n2
	if n3 < 0 || n3 > rem {
		return nil, nil, nil, nil, ErrBadLength
	}
	rem -= n3
	if n4 < 0 || n4 != rem {
		return nil, nil, nil, nil, ErrBadLength
	}
	o1 := n1
	o2 := o1 + n2
	o3 := o2 + n3
	return body[:o1:o1], body[o1:o2:o2], body[o2:o3:o3], body[o3:len(body):len(body)], nil
}

// SplitEnvelope slices an envelope body into three non-aliasing subslices:
//   - ctWire (exact ctLen bytes),
//   - gcmSealed (c_gcm || T_gcm, at least gcmTagLen bytes),
//   - ctxTag (exact ctxTagLen bytes).
//
// Zero allocations; overflow-free on both 32-bit and 64-bit platforms.
func SplitEnvelope(body []byte, ctLen, gcmTagLen, ctxTagLen int) (ctWire, gcmSealed, ctxTag []byte, err error) {
	rem := len(body)
	if ctLen < 0 || gcmTagLen < 0 || ctxTagLen < 0 {
		return nil, nil, nil, ErrBadLength
	}
	if ctLen > rem {
		return nil, nil, nil, ErrBadLength
	}
	rem -= ctLen
	if ctxTagLen > rem {
		return nil, nil, nil, ErrBadLength
	}
	rem -= ctxTagLen
	if rem < gcmTagLen {
		return nil, nil, nil, ErrBadLength
	}
	tagStart := len(body) - ctxTagLen
	return body[:ctLen:ctLen], body[ctLen:tagStart:tagStart], body[tagStart:len(body):len(body)], nil
}
