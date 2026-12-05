# ADR 0022: Sovereign post-quantum cryptography for BearBoot

- Status: **Accepted**
- Date: 2026-12-04
- Scope: experimental PQC library and future authenticated transport profiles

## Context

BearBoot's CRC-64 framing detects corruption; it does not authenticate a
producer. BBP v1.1 is ABI-frozen, the BBP v2 capsule is experimental and
offline-only, and the existing HMAC and ECDSA P-256 authentication proofs are
algorithm-specific. The ECDSA proof is host-only and delegates its cryptography
to OpenSSL. A branch used by SecureBox also contains a vendored BearSSL P-256
verifier, but that branch is not part of BearBoot `main`.

BearBoot needs a post-quantum authentication foundation that can be reused by
Linux, BSD and other consumers without turning the frozen handoff ABI into a
cryptographic policy engine. The owner requires the production implementation
to be sovereign: no OpenSSL, liboqs, BearSSL or other third-party cryptographic
library in the production path.

## Decision

Create an independent library under `crypto/pqc/` (experimental in maturity,
not in location) with the following properties:

1. **Public standards, own implementation.** Implement FIPS 204 (ML-DSA) first,
   from the public specification, with source lineage recorded in-tree. Do not
   invent a proprietary algorithm and do not vendor a reference implementation.
2. **Verify-only first.** The initial target is ML-DSA verification for boot and
   release consumers. Signing and key generation are separate host-side APIs.
   ML-KEM is deferred until a concrete confidentiality protocol exists.
3. **No dependency on BBP.** The library must not include `bbp.h`, OSIF, the
   frozen parser, or a particular boot policy. BBP integration is an adapter.
4. **Freestanding and caller-owned.** C11, no libc, no allocation, no VLA, no
   mandatory FPU/SIMD, explicit caller-provided workspace, and bounded inputs.
5. **Portable by construction.** The same source must compile for i386,
   x86-64, AArch64 and RV64, including `-nostdinc` kernel environments with
   suitable integer headers. No unaligned or endian-dependent wire casts.
6. **Algorithm agility.** Algorithm IDs and key/signature/ciphertext lengths
   are explicit. Unknown algorithms fail closed. A future hybrid profile must
   require every declared signature, not permit an Ed25519-or-ML-DSA downgrade.
7. **RNG outside the primitive.** Key generation consumes a caller-supplied
   32-byte seed. Hedged signing consumes caller-supplied randomness. The
   library never falls back to time, TSC, xorshift or a silent DRBG.
8. **Evidence before claims.** NIST KAT/ACVP vectors are test data, not a code
   dependency. Add malformed-input tests, fuzzing, sanitizer runs, generated
   code review, timing measurements and reproducible source/object manifests.

The initial API uses ML-DSA-65 as the production candidate, while exposing the
ML-DSA-44 and ML-DSA-87 parameter sets for explicit policy choices. A caller
must select the algorithm; the library never negotiates it implicitly.

## Consequences

- PQC can be reused without changing the frozen BBP v1.1 ABI or the OSIF
  contract. Ports may compile the same sources directly.
- A future authenticated transport needs a new versioned format with variable
  key/signature/ciphertext extents. Existing 80-byte HMAC and 136-byte ECDSA
  envelopes cannot be made PQC-safe by changing only an algorithm number.
- Firmware verification has no RNG requirement. Host key generation and signing
  must still obtain strong randomness from the operating environment.
- BearBoot remains a handoff/authentication building block, not a complete
  Secure Boot implementation. Each OS still owns key provisioning, rollback,
  revocation and boot policy.
- The library is developed in a public repository under the BearBoot license.
  No private key, SecureBox owner policy, election logic or product-specific
  secret may be placed in this tree.

## Non-goals

- A proprietary or secret cryptographic algorithm.
- A claim of constant-time behavior from C source alone.
- Automatic PQC adoption by existing ports or SDK consumers.
- ML-KEM before a protocol needs key establishment.
- Election, capability, CPD or Jash policy in BearBoot.

## Implementation waves

1. Architecture, API and threat model.
2. Keccak/SHA-3/SHAKE.
3. ML-DSA verify-only.
4. ML-DSA host sign/keygen.
5. Versioned PQC authenticated envelope.
6. BearBoot adapter and host tools.
7. C SDK and port integration.
8. SecureBox/Bear + blibc consumer proof.
9. Security hardening and fuzzing.
10. Multi-ISA portability and performance.
11. Release candidate and migration documentation.
12. Independent audit packet and release preparation.
## Implementation status (2026-12-05)

Waves 1 through 8 have implementation and host-side evidence in `main`:

- FIPS 202, FIPS 180-4 and FIPS 204 primitives are implemented in
  `crypto/pqc/`; ML-DSA verify/keygen/sign pass the published ACVP cases.
- RFC 8032 Ed25519 is implemented for the conjunctive hybrid envelope. The
  field arithmetic uses a 64-bit-limb representation with no `__int128`, so it
  also compiles with the Bear/blibc toolchain.
- RFC 0005 defines the versioned envelope, suite pinning, exact extents and
  key identity. The BBP adapter in `adapters/pqc_bbp/` binds a payload to the
  canonical handoff evidence stream without modifying frozen BBP v1.1.
- `ports/pqc_native/`, the C/host SDK surfaces and SecureBox's
  `libs/crypto/pqc` consumer proof exercise the same sources.
- The core parser/builder/importer hardening is merged into `main`; the
  auxiliary hardening and PQC worktrees have been removed.

Remaining work is release/audit packaging, multi-ISA execution evidence,
Rust PQC framing, and any independent external audit or physical-hardware
qualification. None of those are implied by the host tests.
