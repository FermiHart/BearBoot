# Migration guide: sovereign PQC in BearBoot

Date: 2026-12-05

## What changed

- The PQC library is now `crypto/pqc` (formerly `experimental/pqc`).
- BBP v1.1, OSIF and BBP v2 remain separate. No PQC field or algorithm
  negotiation was added to the frozen BBP v1.1 ABI.
- The versioned authenticated envelope is defined by RFC 0005. It authenticates
  an opaque payload; it does not replace the handoff.
- `adapters/pqc_bbp` binds an envelope payload to the exact canonical
  `bbp_evidence()` stream produced after BBP validation.
- Host key generation/signing are separate from the verify-only boot surface.

## Required production choices

1. Select one suite explicitly. ML-DSA-65 is the default production candidate;
   ML-DSA-44 and ML-DSA-87 are also available.
2. For a transition deployment, select `ed25519-ml-dsa-65` (or the matching
   44/87 suite). The verifier requires both signatures. There is no
   Ed25519-or-ML-DSA fallback.
3. Pin the expected suite, key count and every key ID in policy. Use
   `bbp_pqc_envelope_verify_profile()` or
   `bbp_pqc_adapter_verify_evidence_profile()`.
4. Provision public roots through a trusted channel. The envelope carries
   public keys and key IDs; it does not make them trusted.
5. Enforce rollback with a real monotonic provider. The envelope only
   authenticates the supplied index.
6. Keep input, output and workspace buffers disjoint. Workspace must be
   aligned to `BBP_PQC_WORKSPACE_ALIGN`.

## Build integration

Verify-only consumers compile:

```text
sha3.c sha512.c mldsa.c ed25519.c envelope.c pqc_meta.c
```

Host signing additionally compiles:

```text
mldsa_sign.c ed25519_sign.c envelope_sign.c
```

`mldsa_sign.c` and `ed25519_sign.c` include their respective verify units;
do not compile `mldsa.c` or `ed25519.c` twice in the same link.

Run:

```sh
make pqc-check
make ports-hosted-check
make pqc-portability
make pqc-bench
```

## SecureBox

The SecureBox tree keeps its BBP v1.2 ABI and product-specific BBAP, BEmu,
loader, owner, Jash and election policy. The PQC library is synchronized into
`SecureBox/libs/crypto/pqc`; the BBAP consumer proof lives in
`SecureBox/tests/pqc`. The Bear compiler is exercised against blibc headers
and the test suite is run with `make pqc-check` from the SecureBox root.

## Rollback and compatibility

The new envelope is versioned and rejects unknown versions, suites, flags and
algorithms. Existing BBP consumers do not gain PQC automatically: they must
opt in and provide policy. There is no silent fallback from hybrid to pure
ML-DSA or Ed25519.