// Package kmosaic defines the root sentinel errors and top-level documentation
// for kMOSAIC v3: a pure-Go, zero-dependency, post-quantum multi-assumption
// cryptographic library built exclusively from standardized and NIST-selected
// post-quantum primitives.
//
// kMOSAIC v3 composes strictly orthogonal post-quantum pairs across distinct
// mathematical families and dual hash families (SHA-2 and SHA-3) through:
//
//   - D-SKEM: Dual-Hash Split-Key Entangled KEM combiner (IND-CCA2 in the
//     standard-model Split-Key PRF model and QROM; strong key/ciphertext
//     binding; zero cross-stage side-channel amplification).
//   - TE-SIG: BUFF-complete chained entangled signatures with mandatory
//     verify-after-sign fault protection and resilient SUF-CMA.
//   - KMOS3-Envelope: Chan–Rogaway Dual-Hash CTX key-committing AEAD envelope.
//
// See docs/RFC_V3.md for the normative protocol specification.
package kmosaic
