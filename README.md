# kMOSAIC v3 — Post-Quantum Entangled Composite Cryptography in Pure Go

[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go)](https://go.dev/)
[![Dependencies](https://img.shields.io/badge/Dependencies-Zero%20External-2E7D32)](#architecture--verification)
[![Wire Format](https://img.shields.io/badge/Wire%20Format-v5-1F2937)](docs/RFC_V3.md)
[![Website](https://img.shields.io/badge/Website-k--mosaic.21no.de-0F766E)](https://k-mosaic.21no.de)

**kMOSAIC v3** (`github.com/BackendStack21/k-mosaic-go/v3`) is a pure-Go, zero-external-dependency post-quantum cryptography library, authenticated envelope format, and CLI built around **strictly orthogonal 2-way composite suites** at a **NIST Category 3 & 5 security floor**.

Visit the project site at **[https://k-mosaic.21no.de](https://k-mosaic.21no.de)**.

---

## Why kMOSAIC v3?

In 2026, cryptanalytic research published by Anthropic's formal-math and security teams demonstrated two critical lessons for post-quantum deployments:

1. **Structured algebraic assumptions carry correlated risk**: Non-standard structured lattice designs (such as HAWK's Galois-involution structure, July 2026) and cyclotomic Module-LWE rings (subject to galactic quasi-polynomial quantum attacks explored in `anthropics/formal-math/lattices`, November 2026) should never be deployed as single points of failure without a mathematically orthogonal fallback.
2. **Defense-in-depth requires standardized, audited primitives and provable combiners**: Combining two schemes only improves security if their underlying hard problems are genuinely independent, their wire encodings are canonical, and their combiner has standard-model / QROM security reductions without cross-stage side-channel oracles.

kMOSAIC v3 addresses these findings from the ground up:
- **Zero bespoke hard problems** — every primitive is a finalized NIST FIPS standard (FIPS 203, 204, 205), ISO/IEC 18033-2:2006/Amd 2:2026 (`FrodoKEM-1344-AES`), or pinned NIST-selected Round-4 `HQC` (`v2024-02-23`), bit-exact verified against official NIST ACVP, ISO, and PQClean KAT vectors.
- **Strictly orthogonal 2-way pairs** — structured lattices are always paired with quasi-cyclic binary codes (`HQC`) or stateless SHA-2 hash-based signatures (`SLH-DSA-SHA2`), and an unstructured archival suite (`KMOS3-KEM-L5-NOSTRUCT`) eliminates cyclotomic rings altogether.
- **Dual-Hash combiners** — `DualHash = SHA-512 || SHA3-512` (128 B) and `DualPRF64 = HMAC-SHA-512 ⊕ SHAKE256` prevent any single hash function from breaking the combiner layer or signature suites.
- **Crypto-agile Wire Format v5** — every serialized key, ciphertext, envelope, and signature carries a self-describing 16-byte header (`"kMOS"`, version `0x05`, object type, `SuiteID`) enforced by runtime `suite.Policy` (`MinCategory`, `FinalizedOnly`, `Deny`).

---

## Cipher Suites

### KEM Suites (`D-SKEM` + `KMOS3-Envelope`)

| Suite ID | Name | Cat | Status | Orthogonal Legs | PK | CT | SK | CTX Tag |
| :--- | :--- | :---: | :--- | :--- | ---: | ---: | ---: | ---: |
| `0x0101` | `KMOS3-KEM-L3-FAST` | L3 | `pre-fips-pinned` | `ML-KEM-768` (FIPS 203) + `HQC-192` (`v2024-02-23`) | 5,722 B | 10,082 B | 208 B | 48 B |
| `0x0102` | `KMOS3-KEM-L5-STD` *(default)* | L5 | `pre-fips-pinned` | `ML-KEM-1024` (FIPS 203) + `HQC-256` (`v2024-02-23`) | 8,829 B | 16,005 B | 208 B | 64 B |
| `0x0103` | `KMOS3-KEM-L5-NOSTRUCT` | L5 | `pre-fips-pinned` | `FrodoKEM-1344-AES` (ISO 2026) + `HQC-256` (`v2024-02-23`) | 28,781 B | 36,133 B | 208 B | 64 B |

> Suite IDs `0x0111–0x0113` are reserved for finalized NIST FIPS 207 HQC. While the D-SKEM combiner and envelope use dual hashes (SHA-512 + SHA3-512/SHAKE256), note that both internal KEM legs currently use SHAKE256 internally for FO transforms and sampling.

### Signature Suites (`TE-SIG`, 100% Finalized NIST FIPS 204 + 205)

| Suite ID | Name | Cat | Status | Sequential Entangled Legs | VK | Sig | SK | Hash Families |
| :--- | :--- | :---: | :--- | :--- | ---: | ---: | ---: | :--- |
| `0x0201` | `KMOS3-SIG-L3-FIPS` | L3 | `finalized` | `ML-DSA-65` → `SLH-DSA-SHA2-192f` | 2,016 B | 39,165 B | 208 B | SHAKE + SHA-2 |
| `0x0202` | `KMOS3-SIG-L5-FIPS` *(default)* | L5 | `finalized` | `ML-DSA-87` → `SLH-DSA-SHA2-256f` | 2,672 B | 54,691 B | 208 B | SHAKE + SHA-2 |
| `0x0203` | `KMOS3-SIG-L3-SMALL` | L3 | `finalized` | `ML-DSA-65` → `SLH-DSA-SHA2-192s` | 2,016 B | 19,725 B | 208 B | SHAKE + SHA-2 |

---

## Performance Snapshot

Measured on `linux/amd64`, Intel Xeon @ 2.00 GHz (4 vCPU), Go `1.24.3`, zero external dependencies (full 1-core and 4-core tables in [`BenchmarkReport.md`](BenchmarkReport.md)):

| Suite | KeyGen (4c) | Encaps / Sign (4c) | Decaps / Verify (4c) |
| :--- | ---: | ---: | ---: |
| `KMOS3-KEM-L3-FAST` | 1.97 ms | 3.71 ms | 5.95 ms |
| `KMOS3-KEM-L5-STD` *(default)* | 3.57 ms | 7.07 ms | 10.31 ms |
| `KMOS3-KEM-L5-NOSTRUCT` | 18.13 ms | 24.47 ms | 28.09 ms |
| `KMOS3-SIG-L3-FIPS` | 8.85 ms | 33.95 ms *(incl. Verify-After-Sign)* | 5.90 ms |
| `KMOS3-SIG-L5-FIPS` *(default)* | 8.82 ms | 60.85 ms *(incl. Verify-After-Sign)* | 6.33 ms |
| `KMOS3-SIG-L3-SMALL` | 72.60 ms | 571.93 ms *(incl. Verify-After-Sign)* | 2.31 ms |

---

## Quick Start (Go 1.24+)

```bash
go get github.com/BackendStack21/k-mosaic-go/v3
```

```go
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
	// 1. Category 5 Orthogonal KEM + Key-Committing Envelope (ML-KEM-1024 + HQC-256)
	ek, dk, err := kem.GenerateKey(suite.KEM_L5_STD)
	if err != nil {
		log.Fatal(err)
	}
	defer dk.Close()

	envelope, err := kem.Seal(ek, []byte("secret payload"), []byte("app-aad-v3"))
	if err != nil {
		log.Fatal(err)
	}
	plaintext, err := kem.Open(dk, envelope, []byte("app-aad-v3"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Opened envelope: %q\n", plaintext)

	// 2. 100% Finalized NIST FIPS Streaming Signature (ML-DSA-65 -> SLH-DSA-SHA2-192f)
	vk, sk, err := sign.GenerateKey(suite.SIG_L3_FIPS)
	if err != nil {
		log.Fatal(err)
	}
	defer sk.Close()

	sig, err := sign.SignStream(sk, bytes.NewReader(plaintext), []byte("release-v3"))
	if err != nil {
		log.Fatal(err)
	}
	ok, err := sign.VerifyStreamErr(vk, bytes.NewReader(plaintext), []byte("release-v3"), sig)
	if err != nil || !ok {
		log.Fatalf("verify failed: ok=%v err=%v", ok, err)
	}
	fmt.Println("Signature verified.")
}
```

Run the included runnable example:

```bash
go run ./examples/basic
```

---

## CLI & TUI Quick Start

Install precompiled, SHA-256-verified static binaries (auto-detecting Linux, macOS, FreeBSD, and Windows across 14 OS/architecture targets for `k-mosaic-cli`, and 9 Linux/macOS targets for `k-mosaic-tui` powered by first-party [`BackendStack21/kTerminalUI`](https://github.com/BackendStack21/kTerminalUI)):

```bash
# Install k-mosaic-cli (all 14 OS/arch targets)
curl -fsSL https://k-mosaic.21no.de/install.sh | sh

# Install both k-mosaic-cli and k-mosaic-tui (Linux & macOS)
curl -fsSL https://k-mosaic.21no.de/install.sh | sh -s -- --all
```

Or build directly from source with Go 1.24+:

```bash
go build -o k-mosaic-cli ./cmd/k-mosaic-cli
make build-tui && ./k-mosaic-tui   # Interactive 5-workspace TUI (Linux & macOS)

# List all 6 registered v3 suites
./k-mosaic-cli suites

# Generate a Category 5 KEM keypair (208 B secret key, mode 0600)
./k-mosaic-cli keygen -type kem -suite KMOS3-KEM-L5-STD -pk kem.pk -sk kem.sk

# Seal and open a file with AES-256-GCM + Chan-Rogaway Dual-Hash CTX
./k-mosaic-cli seal -pk kem.pk -in secret.txt -out secret.kmos -aad "backup-2026"
./k-mosaic-cli open -sk kem.sk -in secret.kmos -out recovered.txt -aad "backup-2026"

# Generate a finalized FIPS signature keypair and sign/verify in a single streaming pass
./k-mosaic-cli keygen -type sig -suite KMOS3-SIG-L3-FIPS -finalized-only -pk sig.pk -sk sig.sk
./k-mosaic-cli sign -sk sig.sk -in release.tar.gz -out release.sig -ctx "release-2026"
./k-mosaic-cli verify -pk sig.pk -in release.tar.gz -sig release.sig -ctx "release-2026"

# Inspect any Wire Format v5 artifact without touching secret key material
./k-mosaic-cli inspect secret.kmos
```

See [`CLI.md`](CLI.md) for the complete command reference, policy flags, and exit codes.

---

## Architecture & Verification

- **Wire Format v5 & Protocol Spec**: [`docs/RFC_V3.md`](docs/RFC_V3.md)
- **Cryptographic & Adversarial Security Assessment**: [`SECURITY_ASSESSMENT.md`](SECURITY_ASSESSMENT.md)
- **Security Policy & Threat Model**: [`SECURITY.md`](SECURITY.md)
- **Benchmark Report (1-core & 4-core)**: [`BenchmarkReport.md`](BenchmarkReport.md)
- **CLI Reference**: [`CLI.md`](CLI.md)
- **Verification Gates**:
  - Official NIST ACVP bit-exact tests: 20/20 FIPS 203 (`ML-KEM-768/1024`), 92/92 FIPS 204 (`ML-DSA-65/87`), 63/63 FIPS 205 (`SLH-DSA-SHA2-192f/256f/192s`).
  - Official ISO/IEC 18033-2:2006/Amd 2:2026 `FrodoKEM-1344-AES` KAT SHA-256 and PQClean `HQC-192` / `HQC-256` KAT SHA-256 bit-exact tests.
  - Automated `go tool objdump` verification (production + `-l` builds, `GOAMD64=v1` and `v3`) asserting zero hardware `DIV`/`IDIV`, zero variable shifts (including BMI2 `SHLX`/`SHRX`/`SARX`), and PC-verified conditional jump bounds.
  - Interleaved Dudect Welch's t-test timing-flatness suite (`KMOSAIC_TIMING_TESTS=1 go test -p 1 -run '^TestDudect' ./kem/ ./internal/hqc/ ./internal/frodokem/ ./internal/mldsa/`).

## License

MIT License — see [`LICENSE`](LICENSE).
