# kMOSAIC v3 — Cryptographic & Adversarial Security Assessment

**Module**: `github.com/BackendStack21/k-mosaic-go/v3`  
**Wire Format**: v5 (`0x05`)  
**Assessment Date**: December 30, 2026  

---

## 1. Threat Model & Response to 2026 Cryptanalytic Findings

kMOSAIC v3 was architected specifically in response to 2026 post-quantum cryptanalytic developments—most notably Anthropic's formal-math and security publications:

| 2026 Finding | Cryptanalytic Implication | kMOSAIC v3 Architectural Response |
| :--- | :--- | :--- |
| **July 2026 — HAWK Galois-Involution Attack** | Bespoke algebraic structure in non-standardized lattice/trapdoor designs can collapse unexpectedly via algebraic automorphisms. | **Zero bespoke hard problems.** Every primitive is a finalized NIST FIPS standard (FIPS 203, 204, 205), ISO/IEC 18033-2:2006/Amd 2:2026 (`FrodoKEM-1344-AES`), or pinned NIST-selected Round-4 `HQC`. |
| **October 2026 — ECDSA Seed Origins** | Deterministic/hedged key and nonce derivation must bind domain, suite, public key, and message unambiguously to eliminate cross-context reuse. | Wire Format v5 208 B secret keys bind `SuiteID` + `128 B DualHash(pk)`; `TE-SIG` hedges randomness with `pkHash`, `mu0`, `mu1`, and fresh CSPRNG entropy; `HQC.KeyGen` and `ML-DSA.KeyGen` domain-separate by parameter set. |
| **November 2026 — `anthropics/formal-math/lattices` (4 Papers)** | Paper 1 explores galactic quasi-polynomial quantum attacks targeting cyclotomic Module-LWE rings (scaling steeply in module rank $k$); Papers 2–4 analyze plain-LWE reductions. | 1. **Category 3 & 5 floor everywhere** (default `ML-KEM-1024` has $k=4$, significantly raising cyclotomic attack complexity).<br>2. **Strict mathematical orthogonality**: every structured lattice leg is paired with quasi-cyclic binary codes (`HQC`) or stateless SHA-2 hash trees (`SLH-DSA-SHA2`).<br>3. **Unstructured archival suite** (`KMOS3-KEM-L5-NOSTRUCT`: `FrodoKEM-1344-AES` + `HQC-256`) removes cyclotomic rings entirely. |
| **December 2026 — PQC Transition Guidance** | Production systems require cryptographic agility (ability to deprecate/disable weakened suites cleanly without protocol ambiguity). | Self-describing 16-byte Wire v5 headers with 16-bit `SuiteID` and runtime `suite.Policy` (`MinCategory`, `FinalizedOnly`, `Deny`) enforced across every `kem`, `sign`, and CLI entrypoint. |

---

## 2. Combiner Security Proofs & Design Rationale

### 2.1 Why Parallel `D-SKEM` Replaced Cascaded Ciphertext Cloaking
During the initial 4-agent design red-team, an early cascaded ciphertext-cloaking concept (`TE-KEM`) was **rejected** because:
- Cloaking HQC's non-byte-aligned vectors (`5` unused padding bits in HQC-192; `3` in HQC-256) creates a single-query Stage-1 plaintext-checking oracle ($1 - 2^{-3} = 87.5\%$ for HQC-256; $1 - 2^{-5} = 96.875\%$ for HQC-192).
- Cloaking provides zero protection against public-key-only Harvest-Now-Decrypt-Later (HNDL) attacks targeting cyclotomic keys.
- Parallel canonical ciphertexts combined via a **Dual-Hash Split-Key PRF (`D-SKEM`)** satisfy standard-model Split-Key PRF and QROM IND-CCA2 proofs with zero cross-stage side-channel amplification.

`D-SKEM` computes:
```text
ctx = "kmosaic-v3-kem-ss\x00" || hdrCT || pkHash || DualHash(ct)
k64 = DualPRF64(ss1, "kmosaic-v3-prf\x00", 0x01 || ctx)
    ⊕ DualPRF64(ss2, "kmosaic-v3-prf\x00", 0x02 || ctx)
```
where `DualPRF64` combines stack-pad RFC 2104 `HMAC-SHA-512` XOR keyed `SHAKE256` (with the secret strictly absorbed in Keccak-f[1600] Block 1). Both `pk` and `ct` are checked for exact length and canonical encoding (zero HQC padding bits; FIPS 203 §7.2 `< 3329` modulus check) **before** touching any secret key.

### 2.2 `KMOS3-Envelope` (CMT-4 Key-Committing AEAD)
`AES-256-GCM` alone is not key-committing (invisible salamanders). `KMOS3-Envelope` derives `(aeadKey[32], nonce[12])` from `k64` bound to `(envHeader, pkHash, ctHash)`, runs `AES-256-GCM`, and appends a Chan–Rogaway Dual-Hash `CTX` commitment tag `T*` (48 B for L3, 64 B for L5):
```text
T* = Trunc(DualPRF64(aeadKey, "kmosaic-v3-ctx\x00", envHeader, nonce, T_gcm, DualHash(AAD)))
```
`EnvelopeOpen` holds a single `RWMutex` read lock across decapsulation and AEAD opening (preventing TOCTOU against `dk.Close()`), enforces `MaxPlaintextSize` before secret operations, and executes **both** `gcm.Open` and `CTX` verification unconditionally before checking `gcmOK & ctxOK`.

### 2.3 `TE-SIG` (BUFF-Complete Chained Entangled Signatures)
All three signature suites use 100% finalized NIST FIPS standards (`ML-DSA` + `SLH-DSA-SHA2`) across distinct hash families (`SHAKE` vs. `SHA-2`):
1. `mu0 = DualHash("kmosaic-v3-sig-m0\x00" || hdrSig || pkHash || salt || len(ctx) || ctx || msg)` (single-pass streamable via `SignStream` / `VerifyStreamErr`, releasing `RLock` during `io.Reader` I/O).
2. `buffTag = DualHash("kmosaic-v3-sig-buff\x00" || mu0)` (full 128 B Dual-Hash BUFF tag preserving 256-bit classical / 170.7-bit quantum collision resistance even if one hash family fails).
3. `sig1 = ML-DSA.Sign(sk1, mu0, ctx1, rnd1)` where `rnd1 = Trunc(DualPRF64(prfKey || rnd, "kmosaic-v3-sig-rnd\x00", uint16BE(suiteID), 0x01, pkHash, salt, mu0))`.
4. `mu1 = DualHash("kmosaic-v3-sig-chain\x00" || hdrSig || pkHash || mu0 || DualHash(sig1))`.
5. `sig2 = SLH-DSA-SHA2.Sign(sk2, mu1, ctx2, rnd2)` where `rnd2 = Trunc(DualPRF64(prfKey || rnd, "kmosaic-v3-sig-rnd\x00", uint16BE(suiteID), 0x02, pkHash, salt, mu0, mu1))` — cryptographically entangling `sig1` inside `sig2`.
6. **Mandatory Verify-After-Sign** runs full verification before releasing `sig`, wiping `out` and returning `ErrFaultDetected` on any fault (defending against 1-fault SLH-DSA Grafting Trees and ML-DSA DFA key recovery).
7. `Verify` checks `buffTag` and cheap `ML-DSA` before `SLH-DSA-SHA2`, wrapping leg verifiers in panic recovery.

---

## 3. Official Standards & Known-Answer Vector Verification

| Component | Standard / Pin | Official Vector Verification | Result |
| :--- | :--- | :--- | :---: |
| `internal/mlkemwrap` | NIST FIPS 203 (`ML-KEM-768`, `ML-KEM-1024`) | 20/20 NIST ACVP KeyGen + §7.2 `>= 3329` canonical check + deterministic implicit rejection | **PASS** |
| `internal/mldsa` | NIST FIPS 204 (`ML-DSA-65`, `ML-DSA-87`) | 92/92 NIST ACVP KeyGen (20), SigGen (40: det/hedged, pure/externalMu), SigVer (32: pos/neg) | **PASS** |
| `internal/slhdsa` | NIST FIPS 205 §11.2.2 (`SHA2-192f/256f/192s`) | 63/63 NIST ACVP KeyGen (15), SigGen (24: internal/external), SigVer (24: pos/neg) | **PASS** |
| `internal/frodokem` | ISO/IEC 18033-2:2006/Amd 2:2026 (`FrodoKEM-1344-AES`) | Official `liboqs`/ISO KAT SHA-256 (`181fd24bb8f6b0ceb753f377e84ef8c6c376ac195ea0e6de432f20a89048527a`) + CDT boundary tests | **PASS** |
| `internal/hqc` | PQClean / Round-4 `v2024-02-23` (`HQC-192`, `HQC-256`) | Official PQClean `nistkat-sha256` (`771c5e42...1ab7` & `e89c520e...92c4`) + RS/RM error-injection & padding tests | **PASS** |

---

## 4. Machine-Code & Statistical Constant-Time Verification

### 4.1 Automated `go tool objdump` Audit (`TestObjdumpConstantTimeKernels`)
Compiled `linux/amd64` machine code is verified automatically across **both** production-optimized (inlined) binaries and non-inlined (`-gcflags=all=-l`) helper binaries under both `GOAMD64=v1` and `GOAMD64=v3` across 53 symbol checks covering:
- `internal/ct`: `SelectBytes`, `IsZeroByte`, `IsZeroUint32`, `IsZeroUint64`, `Mask64FromBit`
- `internal/frodokem`: `KeyGenFromSeed`, `EncapsDerand`, `Decaps`, `keyDecode`, `sampleN`, `ctVerifyUint16`
- `internal/hqc`: `Decaps`, `vectMul`, `vectSetRandomFixedWeight`, `singleBitMask64`, `bmul32`, `clmul64`, `karatsuba`, `rmDecode`, `rmFindPeaks`, `rsDecode`, `rsComputeSyndromes`, `rsComputeELP`, `rsComputeZPoly`, `rsComputeErrorValues`, `additiveFFT`, `fftRetrieveErrorPoly`, `gfInverse`, `gfMul`, `reduceFixedWeight`, `condSub32`, `compareU32`
- `internal/mldsa`: `KeyGen`, `SignInternalMu`, `sampleEta`, `sampleEtaProcessChunk`, `sampleEtaWriteOblivious`, `polyMakeHint`, `ntt`, `invNTTToMont`, `montReduce`, `reduce32`, `caddq`, `freeze`, `power2Round`, `decompose`, `useHint`, `polyCheckNorm`, `polyVecCheckNorm`

**Verified properties**: Zero `DIV`/`IDIV` instructions, zero variable-count shifts (`CL` shifts, `SHLD`/`SHRD CL`, and BMI2 `SHLX`/`SHRX`/`SARX`), and exact PC-target-verified bounds on conditional jumps (whitelisting only stack-split `CMPQ SP, 0x10(R14)` → `JBE runtime.morestack*` and bounds-check `JAE`/`JA runtime.panicIndex*/panicSlice*/panicBounds*`).

### 4.2 Dudect Welch's t-Test Timing Flatness (`TestDudect*`)
Run via `KMOSAIC_TIMING_TESTS=1 go test -v -p 1 -count=1 -run '^TestDudect' ./kem/ ./internal/hqc/ ./internal/frodokem/ ./internal/mldsa/` using OS thread pinning, paused GC bursts, balanced Fisher–Yates shuffled schedules, and pooled multi-percentile trimming (threshold `|t| < 4.5`). Note that end-to-end KEM runs (`n = 80–200/class`) are smoke checks for gross timing leaks, complemented by higher-sample micro-kernel Dudect tests (`n = 500–1000/class`) on `hqc.rsDecode`, `frodokem.sampleN`, and `mldsa.sampleEta`.

| Target | Samples / Class | Max `|t|` (Untrimmed, 99%, 95%, 90%) | Threshold | Verdict |
| :--- | :---: | :---: | :---: | :---: |
| `KMOS3-KEM-L3-FAST` Decaps (valid vs invalid) | 200 | `1.332` | `< 4.5` | **PASS** |
| `KMOS3-KEM-L3-FAST` SingleLeg (badLeg1 vs badLeg2) | 200 | `0.558` | `< 4.5` | **PASS** |
| `KMOS3-KEM-L3-FAST` HQC (all-zero vs random-uncorrectable) | 200 | `1.918` | `< 4.5` | **PASS** |
| `KMOS3-KEM-L5-STD` Decaps (valid vs invalid) | 150 | `0.548` | `< 4.5` | **PASS** |
| `KMOS3-KEM-L5-NOSTRUCT` Decaps (valid vs invalid) | 80 | `0.939` | `< 4.5` | **PASS** |
| `KMOS3-Envelope` Open (valid vs badCTX) | 200 | `0.656` | `< 4.5` | **PASS** |
| `KMOS3-Envelope` Open (badGCM vs badCTX) | 200 | `2.183` | `< 4.5` | **PASS** |
| `hqc.rsDecode` (0-error vs uncorrectable) | 1,000 | `1.879` | `< 4.5` | **PASS** |
| `frodokem.sampleN` (`0x0000` vs `0xFFFF`) | 1,000 | `3.428` | `< 4.5` | **PASS** |
| `mldsa.sampleEta` (`eta=2` / `eta=4`) | 500 | `1.878` / `1.442` | `< 4.5` | **PASS** |

---

## 5. Multi-Gate Adversarial Review History

Every implementation gate underwent mandatory independent review by three adversarial security personas (Quantum/Spec Cryptanalyst, Protocol/Combiner Adversary, and Side-Channel/Implementation Adversary):

- **Design Gate (4 Experts)**: Rejected cascaded ciphertext cloaking (`TE-KEM`), bespoke/unstandardized primitives, and `SLH-DSA-SHAKE` / `FrodoKEM-SHAKE` monocultures; established the 6 orthogonal suites, `D-SKEM`, `TE-SIG`, and `KMOS3-Envelope`.
- **Gate 1 (Foundations, Wire v5, Combiners)**: Remediated truncated BUFF tag → full 128 B DualHash; fixed HQC 40 B seed & SLH-DSA 24 B `addrnd` widths; replaced `crypto/hmac` with wipeable stack-pad RFC 2104 HMAC-SHA-512; fixed `wire.go` 32-bit overflow & 3-index slicing; closed `EnvelopeOpen` `RLock` TOCTOU; fixed `TESIGSignStream` lock-during-I/O and pooled Dudect trimming.
- **Gate 2 (PQ Engines, Public APIs, CLI)**: Remediated Go stdlib `sha256`/`sha512` `Reset()` partial-block buffer retention via `ct.WipeHash`; added `defer xof.Reset()` to all ML-DSA secret SHAKE256 sponges; hardened ML-DSA `sampleEta` (fixed-block squeeze + cache-line-oblivious scatter), bounded `kappa < 2^16`, and merged multi-stage signing rejections; added HQC `KeyGen` parameter-set domain separation; heap-allocated FrodoKEM large matrices to avoid `copystack` of caller secrets; added `GenerateKeyFromSeedWithPolicy` and `VerifyStreamErr`; removed pre-FIPS `KEM_L5_FIPS` alias; hardened `k-mosaic-cli` (`inspect` strict family/size validation, `os.Link` TOCTOU/dangling-symlink defense, bounded reads, exit codes, and `-finalized-only` parity).
- **Gate 3 (Verification Gates, Docs, CI, `site/`)**: Upgraded `TestObjdumpConstantTimeKernels` to audit both production-optimized and `-l` binaries under `GOAMD64=v1` and `v3` with real disassembly parsing, exact PC target verification, and Plan 9 `CX`/`CL`/BMI2 shift checks; upgraded Dudect harness + added micro-kernel Dudect tests and real-primitive KEM/SIG fuzzers; refactored `mldsa.sampleEta` (zero heap escape of secret `ctr`), `ct.WipeHash` (zero allocs + unit test), `slhdsa.run` (dynamic `GOMAXPROCS` atomic semaphore + safe `recover`/`wg.Wait`), and `timingtest.WelchT` (trim-collapse `±Inf`); locked `site/` to a strict CSP (`default-src 'none'; script-src 'self'; style-src/font-src 'self' https://assets.21no.de`) using the first-party `21no.de` central CDN with Space Grotesk and WCAG-accessible interactive controls; corrected all RFC/assessment doc formulas.
- **Final 2-Expert Zero-Findings Convergence Loop**: Executed independent 2-expert full-codebase audits until zero findings remained.
- **External 3-Reviewer Security Audit Remediation (A-1..A-9, P-1..P-2, C-1)**:
  - **A-1 (TUI Verification Trust-Anchor)**: Removed automatic public-key pairing in `k-mosaic-tui` (`FindUniqueMatchingKey` strictly forbids public keys; `jumpVaultToVerify` requires explicit user selection) and added verified key basename + SHA-256 fingerprint (`[sha256:...]`) to both TUI and CLI `Verify` output banners.
  - **A-2 & A-9 (Supply-Chain & CI Hardening)**: Added GitHub SLSA Build Provenance attestations (`actions/attest-build-provenance`) to `release.yml`, removed `--clobber` (fail-closed on existing release tags), added `--verify-attestation` to `site/install.sh`, pinned all GitHub Actions by full 40-char commit SHA with `persist-credentials: false`, pinned Go `1.24.3`, and enabled `KMOSAIC_TIMING_TESTS=1` Dudect checks in CI.
  - **P-1 & P-2 (Protocol Hardening)**: Added operation-time `*WithPolicy` enforcement across all `kem` and `sign` operations (stopping already-loaded keys when runtime policy changes) and domain-separated raw KEM `K32` (`"kmosaic-v3-kem-k32\x00"`) from Envelope root `K64` (`"kmosaic-v3-env-kdf\x00"`).
  - **C-1 (ML-DSA `sampleInBall`)**: Replaced secret-indexed array reads/writes in `sampleInBall` with a constant-time linear scan over `0..i` and clarified FIPS 204 rejection-sampling SHAKE pulls.
  - **A-3..A-8 (CLI & FS Hardening)**: Pre-validated 32 B Wire v5 Envelope headers and `-max-size` (default 256 MiB) before reading in `open`; added signal-driven `.kmosaic-tmp-*` cleanup and TUI `App.Close()` worker wait; reordered `keygen` to write PK before SK so `-force` failures never destroy existing SKs; stripped terminal escape sequences (`SanitizeTerminal`) across CLI output/errors; added pure-Go stdlib Windows owner-only protected DACLs (`D:P(A;;FA;;;OW)`); made `verify ... -h` exit `2`; added `-aad-file`/`-ctx-file`; and added positive ACVP SigVer checks across all 24 SLH-DSA SigGen vectors (`192f`/`256f`/`192s`).

---

## 6. Residual Risks & Transparent Limitations

1. **KEM Internal `SHAKE256` Dependency**: While signature suites (`ML-DSA` SHAKE + `SLH-DSA-SHA2` SHA-2) and the `D-SKEM` combiner (`SHA-512` + `SHA3-512`/`SHAKE256`) decouple hash families, both internal legs of all three KEM suites rely internally on `SHAKE256`.
2. **HQC Pre-FIPS Status**: Suites `0x0101–0x0103` pin `HQC v2024-02-23` (`StatusPreFIPS`) and will not interoperate with final NIST FIPS 207. Finalized FIPS 207 HQC suites will be assigned reserved IDs `0x0111–0x0113` with clean Wire v5 migration.
3. **Go Runtime, `crypto/mlkem`, & `crypto/aes` Scope**: `Close()` zeroes caller-owned seeds, PRF keys, and pure-Go secret buffers (`hqc`, `frodokem`, `mldsa`, `slhdsa`), while Go 1.24's `crypto/mlkem` and `crypto/aes` expanded key schedules are runtime-managed and Go's GC does not formally guarantee erasure across heap compaction. On CPUs without hardware AES-NI / ARMv8-AES extensions, Go's software `crypto/aes` fallback uses lookup tables with cache-timing exposure.
4. **Integer `MUL` Constant-Time Hardware Assumption**: `hqc.bmul32`, `mldsa.montReduce`, and `frodokem` matrix ops assume constant-time hardware integer multiplication (holds on modern `amd64`/`arm64`).
5. **BUFF Tag Scope**: The 128-byte BUFF tag `h` in `TE-SIG` is an unkeyed public-input collision-resistant hash commitment (per Cremers et al. BUFF) binding `(pkHash, salt, ctx, message)` against key-substitution / re-signing attacks; it is recomputable by anyone from public inputs, while signature unforgeability relies on both entangled legs (`ML-DSA` and `SLH-DSA-SHA2`).
6. **Non-AES-NI Software AES-GCM (`gcm_generic.go`)**: On CPUs with hardware AES-NI / ARMv8-AES, Go stdlib uses stitched AES-GCM; on software-only targets (`gcm_generic.go`), Go's `gcm.Open` verifies GHASH before CTR decryption.
