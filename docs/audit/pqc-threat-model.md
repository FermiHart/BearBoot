# Sovereign PQC threat model and audit scope

Date: 2026-12-05

## Scope

This packet covers the sovereign cryptographic library in `crypto/pqc/`, the
BBP evidence adapter in `adapters/pqc_bbp/`, the host envelope CLI, and the
`ports/pqc_native` integration proof.

It does not cover SecureBox owner policy, election logic, Jash, BBAP policy
decisions, key provisioning, hardware roots of trust or a complete Secure Boot
implementation.

## Security goals

1. Authenticate an exact payload extent under a caller-selected algorithm
   suite without third-party cryptography in the production path.
2. Require every proof in a hybrid suite. A valid Ed25519 proof must not make a
   missing ML-DSA proof acceptable, and vice versa.
3. Bind algorithm IDs, suite, key IDs, context, rollback index, payload and
   signature metadata to the signed message.
4. Keep parsing and verification allocation-free, bounded and independent of
   BBP v1.1, BBP v2 and OSIF.
5. Reject malformed encodings, truncation, trailing bytes, unknown algorithms,
   overflowing offsets and workspace aliasing without publishing an output
   view.

## Assets

- Host secret seeds and ML-DSA/Ed25519 secret keys.
- Caller-pinned public root keys and key IDs.
- The exact authenticated payload and its rollback/release context.
- The canonical BBP evidence stream produced by a consumer-validated handoff.
- The integrity of parser and importer state in the presence of a buggy or
  malicious producer.

## Adversaries

- A remote or disk attacker that modifies, truncates, reorders or appends
  envelope bytes.
- A malicious or buggy bootloader/firmware producer that supplies malformed
  BBP structures, HHDM offsets or out-of-line references.
- An attacker attempting hybrid downgrade by presenting a pure-ML-DSA
  envelope to a policy that only pins an ML-DSA key.
- An attacker attempting key substitution, replay at a lower rollback index,
  or cross-profile confusion between BBP v1.1, BBP v2 and the PQC envelope.

## Required caller controls

- Pin the expected suite, key count and every key ID. Production code should
  use `bbp_pqc_envelope_verify_profile()` or the equivalent adapter profile
  entry point. Pinning only an ML-DSA key does not satisfy a hybrid profile.
- Enforce rollback monotonicity, revocation and release policy in a durable,
  trusted store. The envelope authenticates a rollback index; it does not make
  it monotonic.
- Supply caller-owned workspace aligned to `BBP_PQC_WORKSPACE_ALIGN`, exclusive
  with all inputs and outputs. Keep input and output buffers disjoint.
- Obtain strong randomness from the operating environment for key generation
  and hedged signing. The library has no RNG or entropy fallback.
- Keep the BBP handoff memory mapped and immutable during parsing and use.
  `bbp_init_bounded()` must describe the real mapped tag arena. Copy validated
  data before allowing a producer or DMA to modify it.
- Validate BBP tag semantics before using memory maps, devices or security
  state. Structural validity is not semantic validity.

## Out of scope / residual risks

- CRC is not authentication. BBP v1.1 remains a frozen integrity format; PQC
  authenticity is provided only by the new envelope.
- `bbp_evidence()` covers INFO and CRC-valid tags, not out-of-line payloads
  such as cmdline, DTB or measurement logs. Consumers must bind those blobs
  through their own verified fields and policy.
- ML-DSA signing and Ed25519 arithmetic are not qualified for constant-time,
  power, EM or fault adversaries. Compiler and microarchitecture behavior is
  outside the source-level claims.
- No physical hardware, physical TPM, production firmware or independent
  external audit is claimed.
- ML-KEM, confidentiality, key transport and a production key ceremony are
  not implemented.
- Python host tools are convenience/test surfaces. The boot/verify target is
  the C library.

## Evidence index

- `make check` — core parser, builder, importers, v2, SDK, PQC, ports and site.
- `make audit-packet` — deterministic source/object manifests, normalized test
  evidence and threat-model packet.
- `make pqc-check` — primitive and envelope conformance, mutation and adapter
  tests, plus the host CLI.
- `make pqc-portability` — freestanding i386/AArch64/RV64 compile evidence.
- `make ports-hosted-check` — TinaLinux, MINIX, Josh, Linux 0.01 and the
  hosted BBP/PQC proof.
- `make pqc-bench` — informational performance measurements.
- SecureBox `make pqc-check` — Bear/blibc compilation and BBAP consumer proof.

## Auditor checklist

1. Rebuild the packet from the recorded git revision and compare source hashes.
2. Review RFC 0005 against `envelope.c` and `envelope_sign.c`.
3. Review ML-DSA key decoding, rejection sampling, hint packing and all secret
   cleanup paths.
4. Review Ed25519 field arithmetic, canonical decoding, subgroup checks and
   scalar reduction. Test with malformed/non-canonical points.
5. Exercise 32-bit builds, short workspaces, aliased buffers and truncated or
   trailing envelope extents.
6. Confirm that production integrations call the profile-pinned API and pin
   every key ID.
7. Treat side-channel qualification and independent review as separate
   activities; do not infer them from test success.