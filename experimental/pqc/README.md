# BearBoot Sovereign PQC

Status: **experimental implementation — FIPS 202, FIPS 204 and RFC 8032 primitives plus the versioned authenticated envelope are implemented and tested. The library is not yet part of the frozen BBP ABI or a production boot path.**

This directory contains BearBoot's dependency-free post-quantum cryptographic
library. It is intentionally independent of BBP v1/v2, OSIF, boot policy and
any particular operating system. No OpenSSL, liboqs, BearSSL or other
third-party cryptography is used in the production path.

## Implemented

- FIPS 202 Keccak-f[1600], SHA3-256/384/512 and SHAKE128/256, including
  incremental absorption and multi-call squeezing.
- FIPS 180-4 SHA-512 for the RFC 8032 construction.
- FIPS 204 ML-DSA-44/65/87 verification in the verify-only translation unit.
- FIPS 204 ML-DSA key generation and deterministic/hedged signing in the
  separate host-side `mldsa_sign.c` translation unit.
- RFC 8032 Ed25519 key generation, deterministic signing and verification,
  with canonical-encoding, small-order and prime-subgroup checks.
- NIST ACVP vectors for all pure external ML-DSA verification, key generation
  and signing cases; RFC 8032 and NIST vectors for Ed25519/SHA-512.
- Versioned authenticated envelope (RFC 0005) with algorithm IDs, variable
  key/signature extents, exact payload bounds, key identity and rollback
  binding.
- Pure ML-DSA and conjunctive Ed25519 + ML-DSA suites. A hybrid suite requires
  every proof; removing either proof or downgrading to a pure suite fails.
- Allocation-free parsing and fragmented signing/verification for large
  payloads. The caller supplies all workspace and randomness.
- Host CLI for key generation, signing, verification and inspection.
- BBP evidence adapter that binds an authenticated payload to the exact
  canonical stream produced by a consumer-validated handoff.
- ASan/UBSan runs, exhaustive single-byte envelope mutation tests, a
  libFuzzer smoke campaign for the public ML-DSA verifier, and Bear/blibc
  compilation tests.

## Not implemented yet

- ML-KEM.
- A production boot path, firmware key provisioning or a key ceremony.
- Constant-time/power/EM qualification of signing or verification.
- Independent external audit and physical-hardware evidence.
- Production rollback storage, revocation or release policy.

## Layout

```text
include/pqc/pqc.h          common IDs, status codes, sizes and workspace
include/pqc/sha3.h         SHA-3/SHAKE API
include/pqc/sha512.h       SHA-512 API
include/pqc/mldsa.h        verify-only ML-DSA API
include/pqc/mldsa_sign.h   host-side ML-DSA key generation and signing
include/pqc/ed25519.h      Ed25519 API
include/pqc/envelope.h     versioned authenticated envelope
src/                       implementation
tests/                     ACVP, RFC, negative and round-trip tests
tools/                     host envelope CLI
vectors/                   provenance for public test vectors
```

## Build

```sh
make -C experimental/pqc check
python3 -m unittest tests.test_pqc_envelope_tool
```

The gate covers metadata, SHA-3/SHAKE, SHA-512, ML-DSA verification, key
generation, signing, Ed25519, the envelope, exhaustive mutation tests and the
BBP evidence adapter. It does not claim production qualification.

## API rules

- The caller selects the algorithm and suite explicitly.
- Key, signature and workspace sizes are exact and checked; workspace memory
  is caller-owned and aligned to `BBP_PQC_WORKSPACE_ALIGN`.
- The library never obtains randomness. Key generation takes a 32-byte seed;
  hedged signing takes a 32-byte random input. Deterministic signing uses the
  all-zero random input defined by the API.
- Verification is public-input-only and has no RNG dependency.
- Context strings are bounded to the FIPS 204 limit of 255 bytes.
- No function may silently truncate, downgrade or substitute an algorithm.
- A production verifier must pin the expected suite, key count and all key
  IDs. Pinning only the ML-DSA key does not satisfy a hybrid profile.

## Integration

BBP integration lives in `adapters/pqc_bbp`; SDK packaging and the hosted
`ports/pqc_native` proof consume the same library. None of this changes the
frozen BBP v1.1 ABI. The Rust `bbp-wire` crate remains a framing-only surface
until a PQC binding is explicitly versioned.