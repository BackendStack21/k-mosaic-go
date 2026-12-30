# Security Policy — kMOSAIC v3

## Supported Versions

| Version | Wire Format | Status |
| :--- | :--- | :--- |
| `v3.x` (`github.com/BackendStack21/k-mosaic-go/v3`) | Wire Format v5 (`0x05`) | Actively maintained |
| `< v3.0.0` | Legacy | End-of-life (unsupported; replaced completely by v3) |

## Reporting a Vulnerability

Please report suspected cryptographic, side-channel, protocol, or implementation vulnerabilities privately via GitHub Security Advisories for `BackendStack21/k-mosaic-go` rather than opening a public issue.

Include:
- Affected package(s), suite ID(s), and Go version / architecture (`GOOS`/`GOARCH`).
- Minimal reproduction case or proof-of-concept test.
- Impact assessment (key recovery, forgery, timing/memory leak, DoS, or policy bypass).

## Cryptographic Security Guarantees & Explicit Boundaries

kMOSAIC v3 is designed for honest, auditable post-quantum defense-in-depth. Operators must understand both what v3 guarantees and what its explicit engineering boundaries are:

### Guarantees
1. **Strict 2-Way Post-Quantum Orthogonality (NIST Category 3 & 5 Floor)**:
   - Every suite pairs two primitives from genuinely distinct hard-problem families (`Module-LWE` or `Plain LWE` + `Quasi-Cyclic Codes` for KEM; `Module-LWE/SIS` + `Stateless SHA-2 Hash Trees` for Signatures).
   - No NIST Category 1 suite exists in v3.
2. **Provable Combiners**:
   - **D-SKEM**: Dual-Hash Split-Key PRF (`HMAC-SHA-512 ⊕ SHAKE256`) binding the 16-byte Wire v5 header, 128-byte `DualHash(pk)`, and 128-byte `DualHash(ct)`. Canonical public-key and ciphertext validation (including zero unused HQC padding bits) executes before any secret key is touched.
   - **KMOS3-Envelope**: `D-SKEM` + Go stdlib `AES-256-GCM` + Chan–Rogaway Dual-Hash `CTX` (48 B / 64 B key-committing tag) with unconditional dual verification before checking the combined constant-time validity bit.
   - **TE-SIG**: Sequential cryptographic chaining (`ML-DSA → SLH-DSA-SHA2`), full 128-byte Dual-Hash BUFF tag, Halevi–Krawczyk randomized hashing (48 B / 64 B salt), single-pass streaming (`SignStream` / `VerifyStreamErr`), and mandatory Verify-After-Sign fault defense.
3. **Constant-Time Execution & Memory Hygiene**:
   - Constant-time arithmetic across `internal/mldsa`, `internal/hqc`, `internal/frodokem`, and `internal/ct`, verified on `amd64` (`GOAMD64=v1` and `v3`) via automated `go tool objdump` checks on both production-optimized and `-l` helper builds (`TestObjdumpConstantTimeKernels`) and Dudect Welch's t-tests (`TestDudect*`).
   - Best-effort zeroization via `//go:noinline` + `runtime.KeepAlive` helpers (`internal/ct.WipeBytes`, `WipeUint16`, `WipeUint32`, `WipeInt32`, `WipeUint64`, and `WipeHash` to scrub Go stdlib `sha256`/`sha512` partial-block buffers `d.x`), plus `xof.Reset()` on all secret-keyed SHAKE256 sponges.

### Explicit Engineering Boundaries
1. **Go Garbage Collector & Stdlib `crypto/mlkem` / `crypto/aes` Zeroization**:
   - Calling `dk.Close()` / `sk.Close()` wipes all secret buffers owned by kMOSAIC v3, but Go's runtime does not offer guaranteed memory erasure across GC compaction or stack copying.
   - Go 1.24's `crypto/mlkem.DecapsulationKey{768,1024}` and `crypto/aes` expanded key schedules (used by FrodoKEM and AES-256-GCM) do not expose zeroization methods; `internal/mlkemwrap.WipeSK` is therefore a documented no-op until Go exposes an explicit zeroization or `runtime/secret` API.
2. **KEM Internal Symmetric Dependency (`SHAKE256`)**:
   - While all Signature suites decouple hash families completely (`ML-DSA` SHAKE vs. `SLH-DSA-SHA2` SHA-256/SHA-512) and the `D-SKEM`/`KMOS3-Envelope` combiner uses dual hashes (`SHA-512` + `SHA3-512`/`SHAKE256`), both internal legs of the three KEM suites (`ML-KEM`, `FrodoKEM-1344-AES`, and `HQC-192/256`) rely internally on `SHAKE256` for Fujisaki–Okamoto transforms and noise sampling.
3. **HQC Standardization Status (`StatusPreFIPS`)**:
   - Suites `0x0101–0x0103` pin PQClean / Round-4 `HQC v2024-02-23` (`StatusPreFIPS`). Suite IDs `0x0111–0x0113` are reserved for finalized NIST FIPS 207 HQC. Use `suite.Policy{FinalizedOnly: true}` when finalized NIST FIPS standards only are required (currently permits all three Signature suites `0x0201–0x0203`).
4. **64-Bit Constant-Time Integer Multiply Assumption**:
   - `internal/hqc` (`bmul32` carryless multiplication and Barrett reduction), `internal/mldsa` (Montgomery multiplication), and `internal/frodokem` (dense matrix multiplication) rely on constant-time hardware integer multiplication, which holds on modern `amd64` and `arm64` CPUs but may not hold on legacy or embedded cores without constant-time multipliers.
5. **Non-AES-NI AES-GCM Rejection**:
   - On CPUs with hardware AES-NI / ARMv8-AES, Go stdlib uses stitched AES-GCM. On generic software-only targets, Go's fallback verifies GHASH prior to CTR decryption.

For the full cryptanalytic and red-team analysis, see [`SECURITY_ASSESSMENT.md`](SECURITY_ASSESSMENT.md).
