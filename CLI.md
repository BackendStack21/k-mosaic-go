# k-mosaic-cli v3 Reference

`k-mosaic-cli` is the zero-dependency command-line interface for **kMOSAIC v3** (Wire Format v5).

## Installation

### Precompiled Multi-Arch Binary (Recommended)

Auto-detects your OS and CPU architecture across 14 supported OS/architecture targets for `k-mosaic-cli` (`linux/{amd64,arm64,386,armv7,riscv64,ppc64le,s390x}`, `darwin/{amd64,arm64}`, `freebsd/{amd64,arm64}`, `windows/{amd64,arm64,386}`) and 9 Linux/macOS targets for `k-mosaic-tui` (first-party `kTerminalUI`), verifying `SHA256SUMS` before installing:

```bash
curl -fsSL https://k-mosaic.21no.de/install.sh | sh              # k-mosaic-cli
curl -fsSL https://k-mosaic.21no.de/install.sh | sh -s -- --all # k-mosaic-cli + k-mosaic-tui
```

Optional overrides: `KMOSAIC_INSTALL=cli|tui|all` (or `--cli`/`--tui`/`--all`), `KMOSAIC_VERSION=v3.0.0`, `KMOSAIC_INSTALL_DIR=/usr/local/bin`, `KMOSAIC_REPO=BackendStack21/k-mosaic-go`, `KMOSAIC_DRY_RUN=1` (or `--dry-run`).

### From Source (Go 1.24+, Zero External Dependencies)

```bash
go build -o k-mosaic-cli ./cmd/k-mosaic-cli
# or install directly:
go install github.com/BackendStack21/k-mosaic-go/v3/cmd/k-mosaic-cli@latest
```

## Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Success (including `-h` / `--help` and `version`) |
| `1` | Runtime, I/O, policy violation, authentication, or signature verification failure |
| `2` | CLI usage error (unknown command, invalid flags, missing required paths, invalid `-min-cat`, or `-ctx` > 255 bytes) |

## Security Hygiene Built Into the CLI

- **Atomic Writes & Overwrite Protection**: Outputs are written to a unique temporary file in the target directory, synced, and linked atomically via `os.Link` when `-force` is omitted—preventing TOCTOU overwrites and refusing to follow or clobber dangling symlinks.
- **Strict Secret Permissions**: Secret keys (`-sk`), shared-secret files (`-ss`), and decrypted `open` outputs are created directly with mode `0600`. Public outputs respect the process `umask`. Reading a secret key with group/world permission bits (`mode & 0077 != 0`) emits a warning to `stderr`.
- **Bounded Reads & Memory Hygiene**: Fixed-size Wire Format v5 objects (`-sk` capped at 208 B; `-pk`, `-ct`, `-sig` capped at 64 KiB) use `io.LimitReader` to prevent OOM DoS. Secret buffers and hex-encoded shared secrets are scrubbed with `ct.WipeBytes` before exit.
- **Crypto-Agility Policy Flags**: All cryptographic subcommands accept `-min-cat 3|5` and `-finalized-only`. Note that `-finalized-only` currently accepts all three finalized NIST FIPS signature suites (`0x0201–0x0203`) and rejects the three `pre-fips-pinned` KEM suites (`0x0101–0x0103`) until NIST FIPS 207 HQC is finalized.

---

## Commands

### `suites`
List all 6 registered v3 KEM and Signature suites with IDs, NIST categories, standardization statuses, legs, and exact wire sizes.

```bash
k-mosaic-cli suites
```

### `keygen`
Generate a KEM or Signature keypair (208-byte seed-based Wire Format v5 secret key).

```bash
k-mosaic-cli keygen -type kem [-suite KMOS3-KEM-L5-STD] -pk kem.pk -sk kem.sk [-min-cat 3|5] [-finalized-only] [-force]
k-mosaic-cli keygen -type sig [-suite KMOS3-SIG-L5-FIPS] -pk sig.pk -sk sig.sk [-min-cat 3|5] [-finalized-only] [-force]
```

- `-type`: `kem` (default) or `sig`.
- `-suite`: Canonical suite name (`KMOS3-KEM-L3-FAST`, `KMOS3-KEM-L5-STD`, `KMOS3-KEM-L5-NOSTRUCT`, `KMOS3-SIG-L3-FIPS`, `KMOS3-SIG-L5-FIPS`, `KMOS3-SIG-L3-SMALL`).
- `-pk` and `-sk` must not resolve to the same file path; if writing `-pk` fails, the newly written `-sk` is removed.

### `encaps` / `decaps`
Run `D-SKEM` key encapsulation and decapsulation producing a 32-byte shared key.

```bash
k-mosaic-cli encaps -pk kem.pk -ct msg.ct [-ss shared.bin] [-min-cat 3|5] [-finalized-only] [-force]
k-mosaic-cli decaps -sk kem.sk -ct msg.ct [-ss shared.bin] [-min-cat 3|5] [-finalized-only] [-force]
```

- When `-ss` is omitted, the 32-byte shared secret is printed as lowercase hex via a wipeable stack buffer to `stdout`.

### `seal` / `open`
Encrypt and authenticate a file into a key-committing `KMOS3-Envelope` (`D-SKEM` + `AES-256-GCM` + Chan–Rogaway Dual-Hash `CTX`).

```bash
k-mosaic-cli seal -pk kem.pk -in plaintext.bin -out archive.kmos [-aad "context-metadata"] [-min-cat 3|5] [-finalized-only] [-force]
k-mosaic-cli open -sk kem.sk -in archive.kmos -out recovered.bin [-aad "context-metadata"] [-min-cat 3|5] [-finalized-only] [-force]
```

- `open` verifies BOTH `AES-256-GCM` and the Dual-Hash `CTX` tag before writing output; unauthenticated plaintext is never written to disk.

### `sign` / `verify`
Sign or verify a file in a single streaming pass (`TE-SIG`) without buffering the full file in RAM.

```bash
k-mosaic-cli sign -sk sig.sk -in artifact.tar.gz -out artifact.sig [-ctx "release-v3"] [-min-cat 3|5] [-finalized-only] [-force]
k-mosaic-cli verify -pk sig.pk -in artifact.tar.gz -sig artifact.sig [-ctx "release-v3"] [-min-cat 3|5] [-finalized-only]
```

- `-ctx`: Optional FIPS 204/205 pure-mode domain-separation context (maximum 255 bytes).
- `verify` uses `sign.VerifyStreamErr` so I/O errors (such as passing a directory or unreadable file) are reported distinctly from cryptographic signature verification failures.

### `inspect`
Inspect and structurally validate any Wire Format v5 file without loading secret key payloads or envelope bodies into memory.

```bash
k-mosaic-cli inspect <file>
```

Validates:
1. Magic (`kMOS`), Wire Format version (`0x05`), zero `Flags`/`Reserved` bytes.
2. Valid object type (`1..7`) matching the KEM vs. Signature suite family.
3. Exact byte length (`PKSize`, `SKSize`, `CTSize`, `SigSize`) or, for `KMOS3-Envelope`, minimum envelope size plus embedded KEM ciphertext header consistency.

### `version`
```bash
k-mosaic-cli version
```
