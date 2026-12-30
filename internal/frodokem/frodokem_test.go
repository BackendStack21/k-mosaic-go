package frodokem

import (
	"bytes"
	"crypto/aes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"
)

// nistDRBG implements NIST AES-256-CTR DRBG (PQCgenKAT_kem.c) to verify our
// FrodoKEM-1344-AES bit-for-bit against the official liboqs / ISO KAT SHA-256.
type nistDRBG struct {
	key [32]byte
	v   [16]byte
}

func newNISTDRBG(entropy48 []byte) *nistDRBG {
	d := &nistDRBG{}
	d.update(entropy48)
	return d
}

func (d *nistDRBG) incV() {
	for j := 15; j >= 0; j-- {
		if d.v[j] == 0xff {
			d.v[j] = 0
		} else {
			d.v[j]++
			break
		}
	}
}

func (d *nistDRBG) update(provided []byte) {
	var temp [48]byte
	blk, _ := aes.NewCipher(d.key[:])
	for i := 0; i < 3; i++ {
		d.incV()
		blk.Encrypt(temp[16*i:16*i+16], d.v[:])
	}
	if provided != nil {
		for i := range temp {
			temp[i] ^= provided[i]
		}
	}
	copy(d.key[:], temp[:32])
	copy(d.v[:], temp[32:48])
}

func (d *nistDRBG) randomBytes(out []byte) {
	blk, _ := aes.NewCipher(d.key[:])
	var block [16]byte
	pos := 0
	for pos < len(out) {
		d.incV()
		blk.Encrypt(block[:], d.v[:])
		pos += copy(out[pos:], block[:])
	}
	d.update(nil)
}

func TestFrodoKEM1344AES_ISOKAT(t *testing.T) {
	// Official liboqs/ISO FrodoKEM-1344-AES single-KAT SHA-256 digest from
	// open-quantum-safe/liboqs tests/KATs/kem/kats.json.
	const wantSingleKAT = "181fd24bb8f6b0ceb753f377e84ef8c6c376ac195ea0e6de432f20a89048527a"

	var entropy [48]byte
	for i := range entropy {
		entropy[i] = byte(i)
	}
	topDRBG := newNISTDRBG(entropy[:])

	var seed [48]byte
	topDRBG.randomBytes(seed[:])
	caseDRBG := newNISTDRBG(seed[:])

	kgSeed := make([]byte, KeyGenSeedSize)
	caseDRBG.randomBytes(kgSeed)
	pk, sk, err := KeyGenFromSeed(kgSeed)
	if err != nil {
		t.Fatalf("KeyGen: %v", err)
	}
	defer sk.Wipe()

	encSeed := make([]byte, EncapsSeedSize)
	caseDRBG.randomBytes(encSeed)
	ctBytes, ss1, err := EncapsDerand(pk, encSeed)
	if err != nil {
		t.Fatalf("Encaps: %v", err)
	}
	ss2, err := Decaps(sk, ctBytes)
	if err != nil || !bytes.Equal(ss1, ss2) {
		t.Fatalf("Decaps mismatch: err=%v", err)
	}

	// Format exact PQCgenKAT_kem output and hash with SHA-256.
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "count = 0\n")
	fmt.Fprintf(&buf, "seed = %X\n", seed[:])
	fmt.Fprintf(&buf, "pk = %X\n", pk)
	fmt.Fprintf(&buf, "sk = %X\n", sk.Serialize())
	fmt.Fprintf(&buf, "ct = %X\n", ctBytes)
	fmt.Fprintf(&buf, "ss = %X\n", ss1)
	sum := sha256.Sum256(buf.Bytes())
	got := hex.EncodeToString(sum[:])
	if got != wantSingleKAT {
		t.Fatalf("FrodoKEM-1344-AES ISO KAT SHA-256 mismatch!\n got: %s\nwant: %s", got, wantSingleKAT)
	}

	// Exact implicit rejection check: SHAKE256(badCT || sk.s, 32).
	badCT := append([]byte(nil), ctBytes...)
	badCT[0] ^= 0x01
	ssBad, err := Decaps(sk, badCT)
	if err != nil || bytes.Equal(ssBad, ss1) {
		t.Fatalf("implicit rejection failed: err=%v", err)
	}
	wantReject := make([]byte, SharedKeySize)
	shake256(wantReject, badCT, sk.s[:])
	if !bytes.Equal(ssBad, wantReject) {
		t.Fatal("implicit rejection output does not match SHAKE256(ct || s)")
	}
}

func TestFrodoCDTBoundariesAndPrimitive(t *testing.T) {
	// Verify every CDT threshold boundary in sampleN (sign=0 positive, sign=1 negative mod 2^16).
	for j, thresh := range cdfTable[:len(cdfTable)-1] {
		s := []uint16{
			uint16(thresh << 1),       // prnd == thresh, sign == 0 -> sample == j
			uint16((thresh + 1) << 1), // prnd == thresh+1, sign == 0 -> sample == j+1
			uint16((thresh << 1) | 1), // prnd == thresh, sign == 1 -> sample == -j mod 2^16
		}
		sampleN(s)
		if s[0] != uint16(j) {
			t.Fatalf("CDT boundary j=%d: got %d, want %d", j, s[0], j)
		}
		if s[1] != uint16(j+1) {
			t.Fatalf("CDT boundary+1 j=%d: got %d, want %d", j, s[1], j+1)
		}
		if s[2] != uint16(0)-uint16(j) {
			t.Fatalf("CDT negative boundary j=%d: got %d, want %d", j, s[2], uint16(0)-uint16(j))
		}
	}

	// Randomized Encaps + Primitive1344AES + Wipe guard.
	var p Primitive1344AES
	seed := make([]byte, KeyGenSeedSize)
	seed[0] = 0x33
	pk, skAny, err := p.KeyGen(seed)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.ValidatePK(pk); err != nil {
		t.Fatal(err)
	}
	ctBytes, ss1, err := p.Encaps(pk)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.ValidateCT(ctBytes); err != nil {
		t.Fatal(err)
	}
	ss2, err := p.Decaps(skAny, ctBytes)
	if err != nil || !bytes.Equal(ss1, ss2) {
		t.Fatalf("Primitive1344AES round-trip failed: err=%v", err)
	}
	p.WipeSK(skAny)
	if _, err := p.Decaps(skAny, ctBytes); err == nil {
		t.Fatal("Decaps succeeded after WipeSK")
	}
	var nilSK *SecretKey
	if nilSK.Serialize() != nil {
		t.Fatal("nil SecretKey.Serialize() must return nil")
	}
}
