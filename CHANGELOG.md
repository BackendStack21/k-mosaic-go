# Changelog

## v3.1.0 — Safe Delete (Encrypt-Then-Delete) for CLI & TUI (2027-01-01)

### Added
- **Cryptographic Safe Delete Engine (`internal/fsutil/safedelete.go`, mirrored in `tui/internal/fsutil/`)**:
  - In-place streaming **encrypt-then-delete** in fixed 256 KiB chunks (`O(1)` memory) using fresh per-pass ephemeral AES-256-CTR keys derived from 64 B `crypto/rand` seeds via pure-Go `HMAC-SHA-512 ⊕ SHAKE256` (`kmosaic-v3-safedel\x00`), wiping seeds and key material immediately after `fsync`.
  - Optional final zero-fill pass (`-zero`), configurable passes (`1..32`), `Truncate(0)` + `fsync`, random filename obfuscation (`.kmosaic-del-<16hex>`) before unlink, and parent directory `fsync`.
  - Hardened OS/FS invariants: refuses symlinks (`O_NOFOLLOW`), directories, FIFOs/devices/sockets (`O_NONBLOCK` / Windows `GetFileType == FILE_TYPE_DISK`), read-only files, and hardlinked files (`nlink > 1`) unless explicitly overridden (`-allow-hardlinks`).
- **CLI (`k-mosaic-cli`)**:
  - New `safe-delete -yes [-passes 1..32] [-zero] [-allow-hardlinks] <file> [file...]` subcommand.
  - Enhanced `seal -delete [-passes 1..32] [-zero] [-allow-hardlinks]`: runs safe-delete preflight before sealing, writes `-out` atomically, verifies exact on-disk size, SHA-512 digest, and Wire Format v5 envelope header/suite before erasing `-in`, and returns exit code `3` if sealing succeeded but deleting `-in` failed.
- **TUI (`k-mosaic-tui`)**:
  - Vault shortcut `x` / `Del` opens a high-friction **Safe Delete confirmation modal** displaying file metadata, red Secret Key warning, SSD/CoW best-effort caveat, paste-spoof protection, and explicit confirmation (`DELETE` for regular files, exact filename for `.sk` secret keys).
  - Envelope `Seal` mode adds an opt-in `[ ] Safe-delete plaintext after verified Seal` toggle (`Alt+D`, OFF by default, auto-reset on tab/mode switch and operation completion).

## v3.0.1 — Security Audit Remediations & SLSA Build Provenance (2026-12-30)

- Fixed all 12 external security-review findings (`A-1`..`A-9`, `P-1`..`P-2`, `C-1`): removed TUI verify-key auto-pairing and added trusted key SHA-256 fingerprints to verify banners; enabled GitHub SLSA Build Provenance attestations (`--verify-attestation` in `install.sh`), pinned all Actions by SHA and Go `1.24.3`, enabled `KMOSAIC_TIMING_TESTS=1` Dudect tests in CI; added runtime `*WithPolicy` enforcement across all KEM/SIG ops; domain-separated raw KEM `K32` from envelope `K64`; hardened `open` pre-read header checks, `SIGINT`/`SIGTERM` temp cleanup, `keygen` PK-before-SK ordering, terminal escape sanitization, Windows protected owner-only DACL, constant-time `sampleInBall`, and `verify -h` exit code `2`.

## v3.0.0 — Complete Ground-Up Post-Quantum Rewrite (2026-12-30)

`kMOSAIC v3` (`github.com/BackendStack21/k-mosaic-go/v3`) is a complete, breaking architectural rewrite replacing all prior designs and wire formats with standardized, strictly orthogonal post-quantum cryptography hardened against 2026 cryptanalytic findings.

### Breaking Changes
- Module path bumped to `github.com/BackendStack21/k-mosaic-go/v3` (requires **Go 1.24+**; zero external dependencies).
- Removed all legacy packages, bespoke problem constructions, and prior wire formats.
- Introduced **Wire Format v5** (`0x05`) with 16-byte self-describing headers and 208-byte seed-based secret keys (`header || masterSeed || DualHash(pk)`).

### Added
- **6 Strictly Orthogonal 2-Way Cipher Suites (NIST Category 3 & 5 Floor)** (`suite/`):
  - `KMOS3-KEM-L3-FAST` (`0x0101`): `ML-KEM-768` (FIPS 203) + `HQC-192` (`v2024-02-23`)
  - `KMOS3-KEM-L5-STD` (`0x0102`, default): `ML-KEM-1024` (FIPS 203) + `HQC-256` (`v2024-02-23`)
  - `KMOS3-KEM-L5-NOSTRUCT` (`0x0103`): `FrodoKEM-1344-AES` (ISO/IEC 18033-2:2006/Amd 2:2026) + `HQC-256` (`v2024-02-23`)
  - `KMOS3-SIG-L3-FIPS` (`0x0201`): `ML-DSA-65` (FIPS 204) → `SLH-DSA-SHA2-192f` (FIPS 205)
  - `KMOS3-SIG-L5-FIPS` (`0x0202`, default): `ML-DSA-87` (FIPS 204) → `SLH-DSA-SHA2-256f` (FIPS 205)
  - `KMOS3-SIG-L3-SMALL` (`0x0203`): `ML-DSA-65` (FIPS 204) → `SLH-DSA-SHA2-192s` (FIPS 205)
- **Hardened Entangled Combiners** (`combiner/`):
  - `DualHash` (`SHA-512 || SHA3-512`, 128 B) and `DualPRF64` (stack-pad RFC 2104 `HMAC-SHA-512 ⊕ SHAKE256`).
  - `D-SKEM` Dual-Hash Split-Key PRF KEM combiner with canonical pre-validation and implicit rejection.
  - `KMOS3-Envelope` (`D-SKEM` + `AES-256-GCM` + Chan–Rogaway Dual-Hash `CTX` CMT-4 key commitment).
  - `TE-SIG` sequential chained entangled signatures with 128 B Dual-Hash BUFF tags, single-pass streaming (`SignStream` / `VerifyStreamErr`), and mandatory Verify-After-Sign fault defense.
- **Standardized & Pinned Pure-Go PQ Engines** (`internal/`):
  - `internal/mlkemwrap`: Go 1.24 stdlib `crypto/mlkem` wrapper (20/20 NIST FIPS 203 ACVP KeyGen vectors + §7.2 canonical checks).
  - `internal/mldsa`: Pure-Go FIPS 204 `ML-DSA-65` / `ML-DSA-87` (92/92 NIST ACVP KeyGen/SigGen/SigVer vectors, constant-time `sampleEta`, bounded `kappa`, single-stage merged rejection check).
  - `internal/slhdsa`: Pure-Go FIPS 205 §11.2.2 `SLH-DSA-SHA2-192f/256f/192s` (63/63 NIST ACVP vectors, bounded worker pool, `ct.WipeHash` scrubbing of Go stdlib `sha256`/`sha512` `d.x` buffers).
  - `internal/frodokem`: Pure-Go ISO/IEC 18033-2:2006/Amd 2:2026 `FrodoKEM-1344-AES` (exact ISO KAT SHA-256 match, row-streamed AES-NI matrix `A`, branchless CDT).
  - `internal/hqc`: Pure-Go pinned `HQC-192` / `HQC-256` (`v2024-02-23`, exact PQClean `nistkat-sha256` match for both, BearSSL-style `bmul32` Karatsuba ring multiply, 6-stage constant-time bit-barrel, canonical padding validation).
- **Public APIs, CLI, Example & Verification Gates**:
  - Public packages [`kem/`](kem/kem.go) and [`sign/`](sign/sign.go) with `suite.Policy` enforcement across all entrypoints.
  - Hardened [`cmd/k-mosaic-cli`](cmd/k-mosaic-cli/main.go) and [`examples/basic`](examples/basic/main.go).
  - Automated `go tool objdump` constant-time verification and Dudect Welch's t-test timing-flatness suite (`kem/ct_verify_test.go`).
  - New documentation suite and project website (`site/`) for `https://k-mosaic.21no.de`.
