# kMOSAIC v3 Benchmark Report

All figures below were measured directly on the compiled pure-Go `v3.0.0` codebase with zero external dependencies.

## Test Environment

- **CPU**: Intel(R) Xeon(R) CPU @ 2.00GHz (4 vCPU, AES-NI, AVX2, PCLMULQDQ)
- **OS / Arch**: `linux/amd64`
- **Go Toolchain**: `go1.24.3`
- **Commands**:
  ```bash
  go test -run=^$ -bench=. -benchmem -benchtime=500ms -cpu=1,4 ./kem/ ./sign/
  go test -run=^$ -bench='BenchmarkSIGSuites/KMOS3-SIG-L3-SMALL/Sign' -benchmem -benchtime=3x -cpu=1,4 ./sign/
  ```

---

## KEM & Authenticated Envelope Suites (`package kem`)

`D-SKEM` intentionally runs decapsulation single-threaded to eliminate goroutine-scheduling timing jitter; `Seal1KB` and `Open1KB` include `D-SKEM` + `AES-256-GCM` + Chan–Rogaway Dual-Hash `CTX` tag generation/verification over a 1 KiB payload.

| Suite | Operation | 1-Core (`-cpu=1`) | 4-Core (`-cpu=4`) | Memory / Op | Allocs / Op |
| :--- | :--- | ---: | ---: | ---: | ---: |
| **`KMOS3-KEM-L3-FAST`**<br>*(ML-KEM-768 + HQC-192)* | KeyGen | 2.42 ms | 1.97 ms | 120.8 KB | 43 |
| | Encaps | 4.16 ms | 3.71 ms | 193.0 KB | 32 |
| | Decaps | 6.04 ms | 5.95 ms | 240.0 KB | 33 |
| | Seal (1 KiB) | 3.66 ms | 3.94 ms | 209.0 KB | 42 |
| | Open (1 KiB) | 6.29 ms | 5.98 ms | 243.6 KB | 42 |
| **`KMOS3-KEM-L5-STD`** *(default)*<br>*(ML-KEM-1024 + HQC-256)* | KeyGen | 3.80 ms | 3.57 ms | 196.3 KB | 43 |
| | Encaps | 6.77 ms | 7.07 ms | 317.5 KB | 32 |
| | Decaps | 10.45 ms | 10.31 ms | 394.6 KB | 33 |
| | Seal (1 KiB) | 6.74 ms | 7.52 ms | 339.7 KB | 42 |
| | Open (1 KiB) | 10.29 ms | 10.47 ms | 398.3 KB | 42 |
| **`KMOS3-KEM-L5-NOSTRUCT`**<br>*(FrodoKEM-1344-AES + HQC-256)* | KeyGen | 18.60 ms | 18.13 ms | 328.4 KB | 2,732 |
| | Encaps | 25.01 ms | 24.47 ms | 394.7 KB | 2,720 |
| | Decaps | 27.20 ms | 28.09 ms | 438.1 KB | 2,721 |
| | Seal (1 KiB) | 24.95 ms | 27.29 ms | 439.5 KB | 2,730 |
| | Open (1 KiB) | 30.08 ms | 28.01 ms | 441.8 KB | 2,730 |

---

## Signature Suites (`package sign`)

All signature benchmarks include the **mandatory Verify-After-Sign fault defense** inside `Sign` (verifying both `ML-DSA` and `SLH-DSA-SHA2` before releasing the signature). `SLH-DSA-SHA2` parallelizes FORS and XMSS tree generation across up to `GOMAXPROCS` bounded workers, yielding a **3.16×–3.87× speedup** on 4 cores.

| Suite | Operation | 1-Core (`-cpu=1`) | 4-Core (`-cpu=4`) | 4c Speedup | Memory / Op | Allocs / Op |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| **`KMOS3-SIG-L3-FIPS`**<br>*(ML-DSA-65 → SLH-DSA-SHA2-192f)* | KeyGen | 10.49 ms | 8.85 ms | 1.19× | 92.5 KB | 73 |
| | Sign (1 KiB) | 107.13 ms | 33.95 ms | **3.16×** | 630.4 KB | 76 |
| | Verify (1 KiB) | 5.91 ms | 5.90 ms | 1.00× | 25.6 KB | 14 |
| **`KMOS3-SIG-L5-FIPS`** *(default)*<br>*(ML-DSA-87 → SLH-DSA-SHA2-256f)* | KeyGen | 14.58 ms | 8.82 ms | 1.65× | 136.7 KB | 73 |
| | Sign (1 KiB) | 205.03 ms | 60.85 ms | **3.37×** | 857.4 KB | 75 |
| | Verify (1 KiB) | 6.57 ms | 6.33 ms | 1.04× | 35.0 KB | 14 |
| **`KMOS3-SIG-L3-SMALL`**<br>*(ML-DSA-65 → SLH-DSA-SHA2-192s)* | KeyGen | 245.55 ms | 72.60 ms | **3.38×** | 104.3 KB | 73 |
| | Sign (1 KiB) | 2,214.20 ms | 571.93 ms | **3.87×** | 367.5 KB | 72 |
| | Verify (1 KiB) | 2.23 ms | 2.31 ms | 0.97× | 28.6 KB | 14 |

---

## Wire Format v5 Size Summary

| Suite | Type | Public Key | Secret Key | CT / Signature | Min Envelope |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `KMOS3-KEM-L3-FAST` (`0x0101`) | KEM | 5,722 B | 208 B | 10,082 B | 10,162 B |
| `KMOS3-KEM-L5-STD` (`0x0102`) | KEM | 8,829 B | 208 B | 16,005 B | 16,101 B |
| `KMOS3-KEM-L5-NOSTRUCT` (`0x0103`) | KEM | 28,781 B | 208 B | 36,133 B | 36,229 B |
| `KMOS3-SIG-L3-FIPS` (`0x0201`) | SIG | 2,016 B | 208 B | 39,165 B | — |
| `KMOS3-SIG-L5-FIPS` (`0x0202`) | SIG | 2,672 B | 208 B | 54,691 B | — |
| `KMOS3-SIG-L3-SMALL` (`0x0203`) | SIG | 2,016 B | 208 B | 19,725 B | — |

---

## Key Optimization Highlights

1. **HQC Constant-Time Ring Multiplication**: Thomas Pornin's 4-bit-spaced `bmul32` inside Karatsuba over `GF(2)[X]/(X^N - 1)` achieved a ~5× speedup over bit-by-bit carryless loops (enabling composite pure-Go `KMOS3-KEM-L3-FAST` Decaps at 5.95 ms and `KMOS3-KEM-L5-STD` Decaps at 10.31 ms with zero branches, zero variable shifts, and zero table lookups).
2. **FrodoKEM-1344-AES Row Streaming**: Expanding public matrix `A` row-by-row via Go stdlib hardware AES-NI (`crypto/aes`) reduces temporary working memory for `A` from 3.61 MB to ~2.7 KB while maintaining ~18–28 ms pure-Go latency.
3. **SLH-DSA-SHA2 Bounded Parallelism**: Pairing `ML-DSA` (SHAKE) with `SLH-DSA-SHA2` leverages hardware SHA-256/SHA-512 instructions alongside a bounded `GOMAXPROCS` worker pool, keeping `KMOS3-SIG-L3-FIPS` signing at 33.95 ms and `KMOS3-SIG-L3-SMALL` verification at 2.31 ms.
4. **Cheap-First Verification**: `TE-SIG` verifies the 128 B Dual-Hash BUFF tag and `ML-DSA` before touching `SLH-DSA-SHA2`, rejecting forged signatures rapidly.
