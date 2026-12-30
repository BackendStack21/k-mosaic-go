// Package mlkemwrap adapts Go 1.24's standard-library crypto/mlkem (FIPS 203)
// for ML-KEM-768 and ML-KEM-1024 to the combiner.KEMPrimitive interface.
//
// Zero custom lattice arithmetic is implemented here; all operations delegate
// directly to the audited Go standard library.
package mlkemwrap

import (
	"crypto/mlkem"
	"errors"
	"fmt"
)

// Variant768 implements combiner.KEMPrimitive for FIPS 203 ML-KEM-768.
type Variant768 struct{}

func (Variant768) KeyGen(seed []byte) ([]byte, any, error) {
	if len(seed) != mlkem.SeedSize {
		return nil, nil, fmt.Errorf("mlkem768: seed must be %d bytes", mlkem.SeedSize)
	}
	dk, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		return nil, nil, err
	}
	return dk.EncapsulationKey().Bytes(), dk, nil
}

func (Variant768) ValidatePK(pk []byte) error {
	if len(pk) != mlkem.EncapsulationKeySize768 {
		return errors.New("mlkem768: invalid public key length")
	}
	_, err := mlkem.NewEncapsulationKey768(pk)
	return err
}

func (Variant768) ValidateCT(ct []byte) error {
	if len(ct) != mlkem.CiphertextSize768 {
		return errors.New("mlkem768: invalid ciphertext length")
	}
	// FIPS 203 §7.3: every 1088-byte string is syntactically valid for ML-KEM-768.
	return nil
}

func (Variant768) Encaps(pk []byte) ([]byte, []byte, error) {
	ek, err := mlkem.NewEncapsulationKey768(pk)
	if err != nil {
		return nil, nil, err
	}
	ss, ct := ek.Encapsulate()
	return ct, ss, nil
}

func (Variant768) Decaps(sk any, ct []byte) ([]byte, error) {
	dk, ok := sk.(*mlkem.DecapsulationKey768)
	if !ok || dk == nil {
		return nil, errors.New("mlkem768: invalid secret key handle")
	}
	return dk.Decapsulate(ct)
}

func (Variant768) WipeSK(sk any) {
	// crypto/mlkem.DecapsulationKey768 exposes no zeroization method in Go 1.24;
	// caller drops the pointer and documents Go stdlib/GC zeroization boundaries.
	_ = sk
}

// Variant1024 implements combiner.KEMPrimitive for FIPS 203 ML-KEM-1024.
type Variant1024 struct{}

func (Variant1024) KeyGen(seed []byte) ([]byte, any, error) {
	if len(seed) != mlkem.SeedSize {
		return nil, nil, fmt.Errorf("mlkem1024: seed must be %d bytes", mlkem.SeedSize)
	}
	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		return nil, nil, err
	}
	return dk.EncapsulationKey().Bytes(), dk, nil
}

func (Variant1024) ValidatePK(pk []byte) error {
	if len(pk) != mlkem.EncapsulationKeySize1024 {
		return errors.New("mlkem1024: invalid public key length")
	}
	_, err := mlkem.NewEncapsulationKey1024(pk)
	return err
}

func (Variant1024) ValidateCT(ct []byte) error {
	if len(ct) != mlkem.CiphertextSize1024 {
		return errors.New("mlkem1024: invalid ciphertext length")
	}
	// FIPS 203 §7.3: every 1568-byte string is syntactically valid for ML-KEM-1024.
	return nil
}

func (Variant1024) Encaps(pk []byte) ([]byte, []byte, error) {
	ek, err := mlkem.NewEncapsulationKey1024(pk)
	if err != nil {
		return nil, nil, err
	}
	ss, ct := ek.Encapsulate()
	return ct, ss, nil
}

func (Variant1024) Decaps(sk any, ct []byte) ([]byte, error) {
	dk, ok := sk.(*mlkem.DecapsulationKey1024)
	if !ok || dk == nil {
		return nil, errors.New("mlkem1024: invalid secret key handle")
	}
	return dk.Decapsulate(ct)
}

func (Variant1024) WipeSK(sk any) {
	_ = sk
}
