package hqc

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

// hqcKATPRNG reproduces PQClean's test/common/hqckatrng.c (SHAKE256 with PRNG_DOMAIN=1).
type hqcKATPRNG struct {
	xof *sha3.SHAKE
}

func newHQCKATPRNG(entropy []byte) *hqcKATPRNG {
	xof := sha3.NewSHAKE256()
	_, _ = xof.Write(entropy)
	var dom [1]byte
	dom[0] = domainPRNG
	_, _ = xof.Write(dom[:])
	return &hqcKATPRNG{xof: xof}
}

func (r *hqcKATPRNG) Read(p []byte) (int, error) {
	return r.xof.Read(p)
}

// TestPQCleanKATSHA256 verifies bit-exact compliance against the official PQClean
// nistkat-sha256 hashes from crypto_kem/hqc-{192,256}/META.yml.
func TestPQCleanKATSHA256(t *testing.T) {
	cases := []struct {
		params *ParamSet
		want   string
	}{
		{HQC192, "771c5e421c4eea951850d5883e2329c40783a3c0f363d8dc8e1be7c4026d1ab7"},
		{HQC256, "e89c520e1ac615ecf6923f211569177c536a89bf94bebf85bb263528282092c4"},
	}

	for _, tc := range cases {
		t.Run(tc.params.Name, func(t *testing.T) {
			var entropy [48]byte
			for i := range entropy {
				entropy[i] = byte(i)
			}
			outer := newHQCKATPRNG(entropy[:])
			var seed [48]byte
			if _, err := outer.Read(seed[:]); err != nil {
				t.Fatalf("read seed: %v", err)
			}

			rng := newHQCKATPRNG(seed[:])
			pk, sk, err := keyGenFromRNG(tc.params, rng)
			if err != nil {
				t.Fatalf("keyGenFromRNG: %v", err)
			}
			defer sk.Wipe()

			ctBytes, ssEnc, err := encapsFromRNG(tc.params, pk, rng)
			if err != nil {
				t.Fatalf("encapsFromRNG: %v", err)
			}
			ssDec, err := Decaps(sk, ctBytes)
			if err != nil {
				t.Fatalf("Decaps: %v", err)
			}
			if !bytes.Equal(ssEnc, ssDec) {
				t.Fatal("shared secret mismatch in KAT")
			}

			var buf strings.Builder
			fmt.Fprintf(&buf, "count = 0\n")
			fmt.Fprintf(&buf, "seed = %s\n", strings.ToUpper(hex.EncodeToString(seed[:])))
			fmt.Fprintf(&buf, "pk = %s\n", strings.ToUpper(hex.EncodeToString(pk)))
			fmt.Fprintf(&buf, "sk = %s\n", strings.ToUpper(hex.EncodeToString(sk.Bytes())))
			fmt.Fprintf(&buf, "ct = %s\n", strings.ToUpper(hex.EncodeToString(ctBytes)))
			fmt.Fprintf(&buf, "ss = %s\n", strings.ToUpper(hex.EncodeToString(ssEnc)))

			sum := sha256.Sum256([]byte(buf.String()))
			got := hex.EncodeToString(sum[:])
			if got != tc.want {
				t.Fatalf("%s KAT SHA-256 mismatch:\n got: %s\nwant: %s", tc.params.Name, got, tc.want)
			}
		})
	}
}

func TestHQCRoundTripImplicitRejectAndPadding(t *testing.T) {
	for _, p := range []*ParamSet{HQC192, HQC256} {
		t.Run(p.Name, func(t *testing.T) {
			seed := make([]byte, SeedSize)
			seed[0] = 0xAB
			pk, sk, err := KeyGen(p, seed)
			if err != nil {
				t.Fatalf("KeyGen: %v", err)
			}
			defer sk.Wipe()

			if err := ValidatePK(p, pk); err != nil {
				t.Fatalf("ValidatePK: %v", err)
			}

			ctBytes, ssEnc, err := Encaps(p, pk)
			if err != nil {
				t.Fatalf("Encaps: %v", err)
			}
			if err := ValidateCT(p, ctBytes); err != nil {
				t.Fatalf("ValidateCT: %v", err)
			}

			ssDec, err := Decaps(sk, ctBytes)
			if err != nil {
				t.Fatalf("Decaps: %v", err)
			}
			if !bytes.Equal(ssEnc, ssDec) {
				t.Fatal("Encaps/Decaps shared secret mismatch")
			}

			// Mutated canonical ciphertext MUST implicitly reject (no error, different deterministic secret).
			badCT := append([]byte(nil), ctBytes...)
			badCT[0] ^= 0x01
			ssBad1, err := Decaps(sk, badCT)
			if err != nil {
				t.Fatalf("Decaps on canonical mutated CT returned error: %v", err)
			}
			if bytes.Equal(ssBad1, ssEnc) {
				t.Fatal("Decaps returned valid secret for mutated CT")
			}
			ssBad2, err := Decaps(sk, badCT)
			if err != nil || !bytes.Equal(ssBad1, ssBad2) {
				t.Fatal("implicit rejection must be deterministic")
			}

			// Non-zero unused top padding bits MUST be rejected by ValidatePK / ValidateCT / Decaps.
			badPadPK := append([]byte(nil), pk...)
			badPadPK[len(badPadPK)-1] |= ^p.LastByteMask
			if ValidatePK(p, badPadPK) == nil {
				t.Fatal("ValidatePK accepted non-zero padding bits")
			}
			if _, _, err := Encaps(p, badPadPK); err == nil {
				t.Fatal("Encaps accepted non-zero PK padding bits")
			}

			badPadCT := append([]byte(nil), ctBytes...)
			badPadCT[p.VecNSizeBytes-1] |= ^p.LastByteMask
			if ValidateCT(p, badPadCT) == nil {
				t.Fatal("ValidateCT accepted non-zero CT padding bits")
			}
			if _, err := Decaps(sk, badPadCT); err == nil {
				t.Fatal("Decaps accepted non-zero CT padding bits")
			}

			// Salt-only mutation MUST trigger implicit rejection.
			badSaltCT := append([]byte(nil), ctBytes...)
			badSaltCT[len(badSaltCT)-1] ^= 0x80
			ssSalt, err := Decaps(sk, badSaltCT)
			if err != nil || bytes.Equal(ssSalt, ssEnc) {
				t.Fatalf("salt-only mutation did not implicitly reject: err=%v", err)
			}
		})
	}
}

func TestHQCCodecErrorInjectionAndDomainSep(t *testing.T) {
	// Verify KeyGen domain separation across HQC-192 and HQC-256 for the same 40-byte seed.
	seed := make([]byte, SeedSize)
	seed[0] = 0x77
	_, sk192, err := KeyGen(HQC192, seed)
	if err != nil {
		t.Fatal(err)
	}
	defer sk192.Wipe()
	_, sk256, err := KeyGen(HQC256, seed)
	if err != nil {
		t.Fatal(err)
	}
	defer sk256.Wipe()
	if bytes.Equal(sk192.skSeed[:], sk256.skSeed[:]) {
		t.Fatal("HQC-192 and HQC-256 derived identical skSeed from same seed (missing domain separation)")
	}

	// Verify RS(n1, k, delta) corrects up to Delta symbol errors and remains safe on Delta+1 errors.
	for _, p := range []*ParamSet{HQC192, HQC256} {
		msg := make([]byte, p.K)
		for i := range msg {
			msg[i] = byte(3*i + 11)
		}
		cdw := make([]byte, p.N1)
		rsEncode(p, cdw, msg)

		corrupted := append([]byte(nil), cdw...)
		for e := 0; e < p.Delta; e++ {
			corrupted[e*2%p.N1] ^= byte(0x5A + e)
		}
		dec := make([]byte, p.K)
		rsDecode(p, dec, corrupted)
		if !bytes.Equal(dec, msg) {
			t.Fatalf("%s RS failed to correct %d symbol errors", p.Name, p.Delta)
		}

		// Delta+1 uncorrectable errors must execute without panic.
		over := append([]byte(nil), cdw...)
		for e := 0; e <= p.Delta; e++ {
			over[e] ^= byte(0xA5 ^ e)
		}
		rsDecode(p, dec, over)

		// Concatenated RS+RM encode/decode under bit flips.
		em := make([]uint64, p.VecN1N2Size64)
		codeEncode(p, em, msg)
		for i := 0; i < 40; i++ {
			em[i*13%len(em)] ^= 1 << (uint(i) % 64)
		}
		clear(dec)
		codeDecode(p, dec, em)
		if !bytes.Equal(dec, msg) {
			t.Fatalf("%s concatenated RS+RM failed under 40 bit flips", p.Name)
		}
	}
}

func BenchmarkHQC(b *testing.B) {
	for _, p := range []*ParamSet{HQC192, HQC256} {
		seed := make([]byte, SeedSize)
		pk, sk, err := KeyGen(p, seed)
		if err != nil {
			b.Fatal(err)
		}
		ctBytes, _, err := Encaps(p, pk)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(p.Name+"/KeyGen", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_, k, err := KeyGen(p, seed)
				if err != nil {
					b.Fatal(err)
				}
				k.Wipe()
			}
		})
		b.Run(p.Name+"/Encaps", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if _, _, err := Encaps(p, pk); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(p.Name+"/Decaps", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if _, err := Decaps(sk, ctBytes); err != nil {
					b.Fatal(err)
				}
			}
		})
		sk.Wipe()
	}
}
