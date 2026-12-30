// Example basic demonstrates kMOSAIC v3 composite KEM (D-SKEM), authenticated
// encryption envelopes (KMOS3-Envelope), and finalized NIST FIPS signatures (TE-SIG).
package main

import (
	"bytes"
	"fmt"
	"log"

	"github.com/BackendStack21/k-mosaic-go/v3/kem"
	"github.com/BackendStack21/k-mosaic-go/v3/sign"
	"github.com/BackendStack21/k-mosaic-go/v3/suite"
)

func main() {
	// 1. Category 5 Orthogonal KEM (ML-KEM-1024 + HQC-256)
	ek, dk, err := kem.GenerateKey(suite.KEM_L5_STD)
	if err != nil {
		log.Fatalf("kem.GenerateKey: %v", err)
	}
	defer dk.Close()

	ct, ssEnc, err := kem.Encapsulate(ek)
	if err != nil {
		log.Fatalf("kem.Encapsulate: %v", err)
	}
	defer clear(ssEnc)
	ssDec, err := kem.Decapsulate(dk, ct)
	if err != nil {
		log.Fatalf("kem.Decapsulate: %v", err)
	}
	defer clear(ssDec)
	if !bytes.Equal(ssEnc, ssDec) {
		log.Fatal("shared secret mismatch")
	}
	dkBytes, err := dk.Bytes()
	if err != nil {
		log.Fatalf("dk.Bytes: %v", err)
	}
	defer clear(dkBytes)
	fmt.Printf("[KEM] %s: PK=%d B, CT=%d B, SK=%d B, shared key=%x...\n",
		ek.Info().Name, len(ek.Bytes()), len(ct), len(dkBytes), ssEnc[:8])

	// 2. Key-Committing Authenticated Envelope (AES-256-GCM + Dual-Hash CTX)
	plaintext := []byte("Confidential post-quantum payload protected by kMOSAIC v3.")
	aad := []byte("example-domain-v3")
	envelope, err := kem.Seal(ek, plaintext, aad)
	if err != nil {
		log.Fatalf("kem.Seal: %v", err)
	}
	recovered, err := kem.Open(dk, envelope, aad)
	if err != nil {
		log.Fatalf("kem.Open: %v", err)
	}
	fmt.Printf("[ENV] Sealed %d B -> %d B envelope; decrypted: %q\n", len(plaintext), len(envelope), recovered)

	// 3. 100% Finalized NIST FIPS Entangled Signature (ML-DSA-65 -> SLH-DSA-SHA2-192f)
	vk, sk, err := sign.GenerateKey(suite.SIG_L3_FIPS)
	if err != nil {
		log.Fatalf("sign.GenerateKey: %v", err)
	}
	defer sk.Close()

	ctx := []byte("release-signing")
	sig, err := sign.SignStream(sk, bytes.NewReader(plaintext), ctx)
	if err != nil {
		log.Fatalf("sign.SignStream: %v", err)
	}
	ok, err := sign.VerifyStreamErr(vk, bytes.NewReader(plaintext), ctx, sig)
	if err != nil || !ok {
		log.Fatalf("sign.VerifyStreamErr failed: ok=%v err=%v", ok, err)
	}
	skBytes, err := sk.Bytes()
	if err != nil {
		log.Fatalf("sk.Bytes: %v", err)
	}
	defer clear(skBytes)
	fmt.Printf("[SIG] %s: VK=%d B, Sig=%d B, SK=%d B, verified=%v\n",
		vk.Info().Name, len(vk.Bytes()), len(sig), len(skBytes), ok)
}
