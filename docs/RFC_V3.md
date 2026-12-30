# kMOSAIC v3 Protocol Specification (RFC v3.0 — Wire Format v5)

## 1. Motivation & Threat Model

kMOSAIC v3 is a pure-Go, zero-dependency, post-quantum multi-assumption cryptographic library designed in response to 2026 cryptographic developments:

1. **Structured-Lattice Asymptotic Quantum Progress:** Anthropic's November 30, 2026 lattice package (`anthropics/formal-math/lattices`, Lean 4 formalized) introduced a galactic quasi-polynomial quantum algorithm ($2^{c \cdot k^8 \log^2 n}$) for small-rank module lattices over power-of-two cyclotomic rings and NTRU, while three companion papers strengthened worst-case-to-average-case reductions for unstructured plain LWE.
2. **AI-Accelerated Cryptanalysis of Bespoke/Compressed Structures:** Anthropic's July 28, 2026 Mythos Preview discovery of an order-2 Galois involution in NIST Round 3 candidate HAWK (and December 2026 legacy classical findings) demonstrated that bespoke unreviewed transplants and young algebraic compressions carry unacceptable risk.
3. **CIRG & Agency Guidance:** Use highest feasible security levels, compose strictly orthogonal post-quantum mathematical families, minimize symmetric-hash monocultures, and build first-class cryptographic agility.

## 2. Wire Format v5

Every serialized object starts with a fixed 16-byte self-describing header:

```text
Offset  Size  Field      Value / Rules
0       4     Magic      "kMOS" (0x6b 0x4d 0x4f 0x53)
4       1     Version    0x05
5       1     ObjType    1=KEM_PK, 2=KEM_SK, 3=KEM_CT, 4=ENVELOPE, 5=SIG_PK, 6=SIG_SK, 7=SIGNATURE
6       2     SuiteID    uint16 big-endian
8       2     Flags      uint16 big-endian (MUST be 0x0000 in v5)
10      6     Reserved   6 bytes (MUST be 0x00..00 in v5)
```

Parsers MUST reject any object with wrong magic, version $\ne 5$, non-zero `Flags` or `Reserved`, unknown `SuiteID`, or non-exact payload length (or `MaxPlaintextSize` overflow) BEFORE allocating buffers or touching secret key material. Every cryptographic transcript hash binds the complete 16-byte wire header.

## 3. Crypto-Agile Suite Registry

### 3.1 KEM Suites (`0x01xx`)

| SuiteID | Name | Cat | Leg 1 | Leg 2 (HQC v2024-02-23) | PK | CT | SK | CTX Tag | Leg Seeds | Leg SS | Status |
| :--- | :--- | :-: | :--- | :--- | :-: | :-: | :-: | :-: | :-: | :-: | :--- |
| `0x0101` | `KMOS3-KEM-L3-FAST` | 3 | ML-KEM-768 (FIPS 203) | HQC-192 | 5,722 B | 10,082 B | 208 B | 48 B | 64 / 40 B | 32 / 64 B | Pre-FIPS (HQC) |
| `0x0102` | `KMOS3-KEM-L5-STD` | 5 | ML-KEM-1024 (FIPS 203, $k=4$) | HQC-256 | 8,829 B | 16,005 B | 208 B | 64 B | 64 / 40 B | 32 / 64 B | Pre-FIPS (HQC) |
| `0x0103` | `KMOS3-KEM-L5-NOSTRUCT` | 5 | FrodoKEM-1344-AES (ISO 2026) | HQC-256 | 28,781 B | 36,133 B | 208 B | 64 B | 112 / 40 B | 32 / 64 B | Pre-FIPS (HQC) |

*HQC suites pin `HQC v2024-02-23` (`SEED_BYTES=40`, `SHARED_SECRET_BYTES=64`). Suite IDs `0x0111`–`0x0113` are reserved for finalized FIPS 207 HQC. `KMOS3-KEM-L5-NOSTRUCT` eliminates structured cyclotomic lattices (Leg 1 is plain LWE; Leg 2 uses quasi-cyclic binary codes over $\mathbb{F}_2[X]/(X^n-1)$).*

### 3.2 Signature Suites (`0x02xx`) — 100% Finalized NIST FIPS

| SuiteID | Name | Cat | Stage 1 (Inner, SUF-CMA) | Stage 2 (Outer, SUF-CMA) | PK | Sig | SK | Salt | BUFF | Leg Seeds | Leg Rnd | Status |
| :--- | :--- | :-: | :--- | :--- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :--- |
| `0x0201` | `KMOS3-SIG-L3-FIPS` | 3 | ML-DSA-65 (FIPS 204, SHAKE) | SLH-DSA-SHA2-192f (FIPS 205, SHA-2) | 2,016 B | 39,165 B | 208 B | 48 B | 128 B | 32 / 72 B | 32 / 24 B | Finalized |
| `0x0202` | `KMOS3-SIG-L5-FIPS` | 5 | ML-DSA-87 (FIPS 204, SHAKE) | SLH-DSA-SHA2-256f (FIPS 205, SHA-2) | 2,672 B | 54,691 B | 208 B | 64 B | 128 B | 32 / 96 B | 32 / 32 B | Finalized |
| `0x0203` | `KMOS3-SIG-L3-SMALL` | 3 | ML-DSA-65 (FIPS 204, SHAKE) | SLH-DSA-SHA2-192s (FIPS 205, SHA-2) | 2,016 B | 19,725 B | 208 B | 48 B | 128 B | 32 / 72 B | 32 / 24 B | Finalized |

*Suite IDs `0x0210+` are reserved for future NIST Additional Digital Signature standards.*

## 4. Dual-Hash Primitives & Seed Derivation

- **`DualHash(x)` (128 B):** `SHA-512(x) || SHA3-512(x)`.
- **`DualPRF64(secret, domain, parts...)` (64 B):**
  $$\text{HMAC-SHA-512}(\text{secret},\; \text{domain} \parallel \text{uint8}(|\text{secret}|) \parallel \text{parts}\dots) \;\oplus\; \text{SHAKE256}(\text{domain} \parallel \text{uint8}(|\text{secret}|) \parallel \text{secret} \parallel \text{parts}\dots,\; 64)$$
  Every `domain` MUST end with a single NUL byte (`\x00`, no interior NULs), and `len(domain) + 1 + len(secret) <= 136` so the entire secret always absorbs strictly inside Keccak-f[1600] Block 1.
- **`DualPRFExpand(secret, domain, outLen, parts...)` (`outLen` $\in [1, 128]$):**
  Concatenate `DualPRF64(secret, domain, uint16BE(outLen) || uint8(block) || parts...)` for `block = 1, 2, ...` and truncate to `outLen` bytes.
- **`DeriveComponentSeed(masterSeed[64], suiteID, objKind, leg, outLen)`:**
  `DualPRFExpand(masterSeed, "kmosaic-v3-seed\x00", outLen, uint16BE(suiteID) || objKind || leg)` where `objKind` is `TypeKEMSecretKey` (`0x02`) or `TypeSignSecretKey` (`0x06`), `leg` is `0x01` or `0x02`, and `leg = 0xFF` (`outLen = 32`) derives the TE-SIG hedging `prfKey`.

### 4.1 Normative Component Seed-to-KeyGen Mapping

Each derived component seed maps deterministically to the underlying primitive's key generation as follows:

- **ML-KEM-768 / ML-KEM-1024 (64 B):** Passed directly as `d[32] || z[32]` to FIPS 203 `ML-KEM.KeyGen_internal`.
- **FrodoKEM-1344-AES (112 B):** Split as `s[32] || seedSE[64] || z[16]` for ISO/IEC 18033-2:2006/Amd 2:2026 `FrodoKEM.KeyGen`.
- **HQC-192 / HQC-256 (40 B):** Because PQClean `HQC v2024-02-23` KeyGen consumes three RNG outputs `(skSeed[40], sigma[K], pkSeed[40])`, kMOSAIC v3 expands the 40-byte component seed via parameter-bound SHAKE256:
  $$\text{skSeed}[40] \parallel \sigma[K] \parallel \text{pkSeed}[40] = \text{SHAKE256}(\text{seed}[40] \parallel \text{"KMOS3-HQC-KG-v1\textbackslash x00"} \parallel \text{paramName},\; 80 + K)$$
  where `paramName` is `"HQC-192"` ($K=24$) or `"HQC-256"` ($K=32$).
- **ML-DSA-65 / ML-DSA-87 (32 B):** Passed directly as `xi[32]` to FIPS 204 `ML-DSA.KeyGen_internal`.
- **SLH-DSA-SHA2-192f/256f/192s (72 B or 96 B = $3n$):** Split as `SK.seed[n] || SK.prf[n] || PK.seed[n]` for FIPS 205 `slh_keygen_internal`.

## 5. `D-SKEM` — Dual-Hash Split-Key Entangled KEM

- **Wire Layouts:**
  - `KEM_PK`: `hdr_pk[16] || pk_1 || pk_2`
  - `KEM_SK`: `hdr_sk[16] || masterSeed[64] || pkHash[128]` (208 B exact, where `pkHash = DualHash(KEM_PK)`)
  - `KEM_CT`: `hdr_ct[16] || ct_1 || ct_2`
- **KeyGen & Load:** `Load` MUST re-derive `pk` from `masterSeed` and abort with `ErrKeyMismatch` unless `ConstantTimeEqual(DualHash(pk), storedPKHash)`.
- **Encaps / Decaps:** Public canonicality of `pk_i` and `ct_i` (including zero HQC unused padding bits) is validated BEFORE touching secrets. Decaps runs both components unconditionally (single-threaded by default) and combines:
  $$\text{ctx} = \text{"kmosaic-v3-kem-ss\textbackslash x00"} \parallel \text{hdr}_{\text{ct}} \parallel \text{pkHash} \parallel \text{DualHash}(\text{ct})$$
  $$K_{64} = \text{DualPRF64}(ss_1, \text{"kmosaic-v3-prf\textbackslash x00"}, \text{0x01} \parallel \text{ctx}) \;\oplus\; \text{DualPRF64}(ss_2, \text{"kmosaic-v3-prf\textbackslash x00"}, \text{0x02} \parallel \text{ctx})$$
  Standard KEM API outputs domain-separated `K_32 = DualPRF64(K_64, "kmosaic-v3-kem-k32\x00", hdr_ct, pkHash, ctHash)[0:32]`; `KMOS3-Envelope` independently derives `(aeadKey, nonce)` from `K_64` under `"kmosaic-v3-env-kdf\x00"`.

## 6. `TE-SIG` — BUFF-Complete Chained Entangled Signatures

- **Wire Layouts:**
  - `SIG_PK`: `hdr_pk[16] || pk_1 || pk_2`
  - `SIG_SK`: `hdr_sk[16] || masterSeed[64] || pkHash[128]` (208 B exact)
  - `SIGNATURE`: `hdr_sig[16] || salt[48|64] || buffTag[128] || sig_1 || sig_2`
- **Inputs:** User `context` MUST be $\le 255$ bytes (`uint8` length-prefixed). Fresh `rnd[32]` from CSPRNG forms `hedgeSecret[64] = prfKey[32] || rnd[32]`.
- **Hedged Salt:**
  - In-memory `Sign`: `salt = Trunc_{saltLen}(DualPRF64(hedgeSecret, "kmosaic-v3-sig-salt\x00", hdr_sig, pkHash, uint8(|ctx|), ctx, DualHash(message)))`.
  - Single-pass `SignStream`: `salt = Trunc_{saltLen}(DualPRF64(hedgeSecret, "kmosaic-v3-sig-salt-stream\x00", hdr_sig, pkHash, uint8(|ctx|), ctx))` computed before streaming `message` once through `DualHashReader` (preserving Halevi–Krawczyk randomized hashing; note `SignStream` relies on CSPRNG freshness for distinct `salt` across same-context messages).
- **Root Digest & Full 128-Byte BUFF Commitment:**
  $$\mu_0 = \text{DualHash}(\text{"kmosaic-v3-sig-m0\textbackslash x00"} \parallel \text{hdr}_{\text{sig}} \parallel \text{pkHash} \parallel \text{salt} \parallel \text{uint8}(|ctx|) \parallel ctx \parallel message) \quad (128\text{ B})$$
  $$h = \text{DualHash}(\text{"kmosaic-v3-sig-buff\textbackslash x00"} \parallel \mu_0) \quad (128\text{ B})$$
- **Chained Signing & Per-Component Randomness:**
  - `ctx_i = "kmosaic-v3-sig\x00" || uint16BE(suiteID) || byte(i)` (18 B FIPS 204/205 context).
  - `rnd_1 = Trunc_{Leg1RndSize}(DualPRF64(hedgeSecret, "kmosaic-v3-sig-rnd\x00", uint16BE(suiteID), 0x01, pkHash, salt, mu0))`.
  - $\sigma_1 = \text{Leg1.Sign}(sk_1, \mu_0, ctx_1, rnd_1)$.
  - $\mu_1 = \text{DualHash}(\text{"kmosaic-v3-sig-chain\textbackslash x00"} \parallel \text{hdr}_{\text{sig}} \parallel \text{pkHash} \parallel \mu_0 \parallel \text{DualHash}(\sigma_1))$.
  - `rnd_2 = Trunc_{Leg2RndSize}(DualPRF64(hedgeSecret, "kmosaic-v3-sig-rnd\x00", uint16BE(suiteID), 0x02, pkHash, salt, mu0, mu1))`.
  - $\sigma_2 = \text{Leg2.Sign}(sk_2, \mu_1, ctx_2, rnd_2)$.
- **Mandatory Verify-After-Sign:** `Sign` and `SignStream` MUST verify $\Sigma$ (including `salt` integrity in `SignStream`) before returning; any failure wipes `out`, `sig_1`, `sig_2`, and `salt`, returning `ErrFaultDetected`.
- **Verification & Streaming Contract (`Verify`, `VerifyStream`, `VerifyStreamErr`):**
  1. Validate Wire v5 `SIGNATURE` header, exact `SigSize`, matching `SuiteID`, `len(context) <= 255`, and canonical component signature lengths BEFORE hashing or invoking leg verifiers.
  2. Recompute $\mu_0$ (in-memory or via single-pass `DualHashReader`) and verify `ConstantTimeEqual(DualHash("kmosaic-v3-sig-buff\x00" || mu0), buffTag)`.
  3. Verify cheap inner `Leg1.Verify(pk_1, mu0, ctx_1, sig_1)` first, then compute $\mu_1$ and verify outer `Leg2.Verify(pk_2, mu1, ctx_2, sig_2)`; both leg verifiers MUST be wrapped in panic recovery so malformed inputs return `false`.
  4. `VerifyStreamErr` distinguishes `io.Reader` I/O failures (returning `(false, err)`) from cryptographic signature invalidity (returning `(false, nil)`); `VerifyStream` collapses both to `bool`.
- **Provable Security Bounds:**
  - **EUF-CMA:** Resilient to total compromise of *either* Leg 1 (ML-DSA) or Leg 2 (SLH-DSA-SHA2).
  - **BUFF (CEO, DEO, MBS, NR):** `h` is an unkeyed public-input collision-resistant hash commitment binding `pkHash`, `salt`, `ctx`, and message stream per the Cremers et al. BUFF transform (256-bit classical / 170.7-bit quantum collision resistance even under single-hash failure; anyone can recompute `h` from public inputs, while forgery still requires breaking both signature legs).
  - **SUF-CMA:** Holds when both legs are SUF-CMA and survives total compromise of inner Leg 1 (ML-DSA) as long as outer Leg 2 (SLH-DSA-SHA2) remains SUF-CMA; degrades to EUF-CMA if outer Leg 2 is compromised.
  - **Operational Limit:** FIPS 205 SLH-DSA caps each keypair at $2^{64}$ signatures.

## 7. `KMOS3-Envelope` — Chan–Rogaway Dual-Hash CTX

- **Wire Layout:** `envHeader[16] || ctWire[CTSize] || c_gcm[len(plaintext)] || T_gcm[16] || T*[48|64]`
- **KDF:** `aeadKey[32] || nonce[12] = DualPRF64(K_64, "kmosaic-v3-env-kdf\x00", envHeader, pkHash, ctHash)[0:44]`.
- **AAD:** `envHeader[16] || pkHash[128] || ctHash[128] || uint64LE(|callerAAD|) || callerAAD`.
- **CTX Tag (`48 B` for L3, `64 B` for L5):**
  $$T^* = \text{Trunc}_{\text{tagLen}}(\text{DualPRF64}(aeadKey, \text{"kmosaic-v3-ctx\textbackslash x00"}, envHeader, nonce, T_{\text{gcm}}, \text{DualHash}(\text{AAD})))$$
- **Unconditional Open:** `EnvelopeOpen` MUST enforce `MaxPlaintextSize` BEFORE decapsulation, execute BOTH `AES-256-GCM.Open` and `T*` verification unconditionally, combine `gcmOK & ctxOK`, wipe the plaintext buffer and `expectedCTX` on failure, and return opaque `ErrAuthentication`.

## 8. Security Considerations & Scope Boundaries

1. **Symmetric-Hash Diversity Scope:** The combiner layer (`DualHash`/`DualPRF64`) and all Signature suites (`ML-DSA` SHAKE + `SLH-DSA-SHA2` SHA-2) have no symmetric-hash single point of failure. Standardized KEM primitives (`ML-KEM`, `FrodoKEM-1344-AES`, `HQC`) all internally rely on `SHAKE256` (Keccak) per their respective FIPS/ISO/NIST specifications; a catastrophic Keccak break would affect both KEM legs internally.
2. **AEAD INT-CTXT vs. CMT-4 Bounds:** `KMOS3-Envelope` achieves 192-bit / 128-bit Q (L3) and 256-bit / 170.7-bit Q (L5) **CMT-4** key commitment (in the ROM for the surviving hash family of the XOR-PRF combiner), while AES-256-GCM's 128-bit GHASH polynomial MAC bounds online **INT-CTXT** forgery probability as standard for AES-GCM ($\approx \ell \cdot 2^{-128}$ for $\ell$-block ciphertexts).
3. **MAL-BIND Bounds:** `D-SKEM` binds full `hdr_ct || pkHash || ctHash`. The domain-separated 32-byte API secret `K_32` has an inherent $2^{128}$ classical / $2^{85.3}$ quantum `MAL-BIND` output-collision ceiling; the 64-byte internal `K_64` used by `KMOS3-Envelope` provides $2^{256}$ classical / $2^{170.7}$ quantum binding and is cryptographically separated from `K_32`.
4. **Go Runtime, Hardware AES, & Generic GCM:** On platforms with hardware AES-NI / ARMv8-AES, Go stdlib's stitched AES-GCM decrypts unconditionally before checking GHASH and AES runs in constant time; on generic software-only CPUs lacking hardware AES instructions, Go's fallback `crypto/aes` uses lookup tables (cache-timing dependent) and `gcm_generic.go` returns early on GHASH mismatch. Go runtime GC copies, `crypto/mlkem`, and `crypto/aes` key schedules remain outside `Close()` zeroization guarantees.
