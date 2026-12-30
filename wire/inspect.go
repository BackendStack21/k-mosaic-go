package wire

import (
	"fmt"

	"github.com/BackendStack21/k-mosaic-go/v3/suite"
)

// ObjectInfo describes a validated Wire Format v5 binary object inspected from
// its fixed 16-byte (or 32-byte for envelopes) header and total byte length
// without reading any secret key material or payload body.
type ObjectInfo struct {
	ObjType      uint8
	TypeName     string
	SuiteID      suite.SuiteID
	SuiteName    string
	Category     int
	Status       suite.Status
	IsKEM        bool
	FileSize     int64
	PayloadBytes int64 // plaintext byte length for TypeEnvelope; -1 for fixed-size objects
	RawHeader    [HeaderSize]byte
}

// ObjectTypeName returns the human-readable name for a Wire Format v5 object
// type code, or "" if unknown.
func ObjectTypeName(objType uint8) string {
	switch objType {
	case TypeKEMPublicKey:
		return "KEM Public Key"
	case TypeKEMSecretKey:
		return "KEM Secret Key"
	case TypeKEMCiphertext:
		return "KEM Ciphertext"
	case TypeEnvelope:
		return "KMOS3-Envelope"
	case TypeSignPublicKey:
		return "Signature Verify Key"
	case TypeSignSecretKey:
		return "Signature Sign Key"
	case TypeSignature:
		return "TE-SIG Signature"
	default:
		return ""
	}
}

// InspectHeaderAndSize validates a Wire Format v5 header prefix (at least 16 B;
// at least 32 B when ObjType == TypeEnvelope) and total fileSize against the
// suite registry without loading secret material or payload bodies.
//
// maxPlaintext bounds the plaintext length of a TypeEnvelope; pass 0 to skip
// the upper bound check (e.g. if the caller checks it separately).
func InspectHeaderAndSize(hdr []byte, fileSize int64, maxPlaintext uint64) (ObjectInfo, error) {
	if len(hdr) < HeaderSize {
		return ObjectInfo{}, fmt.Errorf("truncated Wire v5 header: %d bytes (need %d)", len(hdr), HeaderSize)
	}
	if fileSize < HeaderSize {
		return ObjectInfo{}, fmt.Errorf("file too short (%d bytes) for Wire v5 header", fileSize)
	}

	objType := hdr[5]
	typeName := ObjectTypeName(objType)
	if typeName == "" {
		return ObjectInfo{}, fmt.Errorf("unknown Wire v5 object type: 0x%02x", objType)
	}
	_, id, _, err := ParseHeader(hdr[:HeaderSize], objType)
	if err != nil {
		return ObjectInfo{}, err
	}

	info := ObjectInfo{
		ObjType:      objType,
		TypeName:     typeName,
		SuiteID:      id,
		FileSize:     fileSize,
		PayloadBytes: -1,
	}
	copy(info.RawHeader[:], hdr[:HeaderSize])

	switch objType {
	case TypeKEMPublicKey, TypeKEMSecretKey, TypeKEMCiphertext, TypeEnvelope:
		kInfo, err := suite.LookupKEM(id)
		if err != nil {
			return ObjectInfo{}, fmt.Errorf("%s references invalid KEM suite 0x%04x: %w", typeName, uint16(id), err)
		}
		info.IsKEM = true
		info.SuiteName = kInfo.Name
		info.Category = kInfo.Category
		info.Status = kInfo.Status
		switch objType {
		case TypeKEMPublicKey:
			if fileSize != int64(kInfo.PKSize()) {
				return ObjectInfo{}, fmt.Errorf("%s length %d != expected %d B for %s", typeName, fileSize, kInfo.PKSize(), kInfo.Name)
			}
		case TypeKEMSecretKey:
			if fileSize != int64(kInfo.SKSize()) {
				return ObjectInfo{}, fmt.Errorf("%s length %d != expected %d B for %s", typeName, fileSize, kInfo.SKSize(), kInfo.Name)
			}
		case TypeKEMCiphertext:
			if fileSize != int64(kInfo.CTSize()) {
				return ObjectInfo{}, fmt.Errorf("%s length %d != expected %d B for %s", typeName, fileSize, kInfo.CTSize(), kInfo.Name)
			}
		case TypeEnvelope:
			minSize := int64(kInfo.MinEnvelopeSize())
			if fileSize < minSize {
				return ObjectInfo{}, fmt.Errorf("%s length %d < minimum %d B for %s", typeName, fileSize, minSize, kInfo.Name)
			}
			ptBytes := fileSize - minSize
			if maxPlaintext > 0 && uint64(ptBytes) > maxPlaintext {
				return ObjectInfo{}, fmt.Errorf("%s payload (%d B) exceeds MaxPlaintextSize (%d B)", typeName, ptBytes, maxPlaintext)
			}
			if len(hdr) < 2*HeaderSize {
				return ObjectInfo{}, fmt.Errorf("%s missing embedded KEM ciphertext header", typeName)
			}
			_, innerID, _, err := ParseHeader(hdr[HeaderSize:2*HeaderSize], TypeKEMCiphertext)
			if err != nil {
				return ObjectInfo{}, fmt.Errorf("invalid embedded KEM ciphertext header: %w", err)
			}
			if innerID != id {
				return ObjectInfo{}, fmt.Errorf("envelope suite 0x%04x mismatches embedded KEM ciphertext suite 0x%04x", uint16(id), uint16(innerID))
			}
			info.PayloadBytes = ptBytes
		}
		return info, nil

	case TypeSignPublicKey, TypeSignSecretKey, TypeSignature:
		sInfo, err := suite.LookupSIG(id)
		if err != nil {
			return ObjectInfo{}, fmt.Errorf("%s references invalid signature suite 0x%04x: %w", typeName, uint16(id), err)
		}
		info.IsKEM = false
		info.SuiteName = sInfo.Name
		info.Category = sInfo.Category
		info.Status = sInfo.Status
		switch objType {
		case TypeSignPublicKey:
			if fileSize != int64(sInfo.PKSize()) {
				return ObjectInfo{}, fmt.Errorf("%s length %d != expected %d B for %s", typeName, fileSize, sInfo.PKSize(), sInfo.Name)
			}
		case TypeSignSecretKey:
			if fileSize != int64(sInfo.SKSize()) {
				return ObjectInfo{}, fmt.Errorf("%s length %d != expected %d B for %s", typeName, fileSize, sInfo.SKSize(), sInfo.Name)
			}
		case TypeSignature:
			if fileSize != int64(sInfo.SigSize()) {
				return ObjectInfo{}, fmt.Errorf("%s length %d != expected %d B for %s", typeName, fileSize, sInfo.SigSize(), sInfo.Name)
			}
		}
		return info, nil
	}

	return ObjectInfo{}, fmt.Errorf("unknown Wire v5 object type: 0x%02x", objType)
}
