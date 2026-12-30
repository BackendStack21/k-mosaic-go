# Contributing to kMOSAIC v3

Thank you for contributing to **kMOSAIC v3** (`github.com/BackendStack21/k-mosaic-go/v3`).

## Core Invariants

All changes must preserve these non-negotiable engineering invariants:
1. **Zero external dependencies**: `go.mod` must remain pure Go 1.24+ standard library only (`require` lines are disallowed).
2. **Strict NIST Category 3 & 5 floor**: No Category 1 suite or bespoke unstandardized hard problem may be introduced.
3. **Constant-time discipline**: Secret-handling code must contain zero secret-dependent branches, zero secret-indexed memory accesses, zero variable-count shifts on secrets, and zero hardware `DIV`/`IDIV` instructions.
4. **Memory hygiene**: Wipe secret buffers via `internal/ct.Wipe*` (`//go:noinline` + `runtime.KeepAlive`), reset secret `sha3.SHAKE` sponges (`defer xof.Reset()`), and scrub secret `sha256`/`sha512` hashers via `ct.WipeHash`.
5. **Standards compliance**: Any change to a cryptographic engine must pass 100% of official NIST ACVP / ISO / PQClean KAT vectors bit-for-bit.

## Verification Checklist Before Opening a PR

```bash
make fmt
make vet
make test-race
make test-386
make fuzz
make cross-build
# On a quiet machine, verify timing flatness:
make test-timing
```

## Security Issues

Do not open public issues or pull requests for undisclosed security vulnerabilities. Follow [`SECURITY.md`](SECURITY.md).
