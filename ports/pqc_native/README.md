# pqc_native — hosted BBP + PQC native-consumer proof

Status: **Wave 4 hosted proof**. This directory contains only new proof
files. It does not modify the root `Makefile`, `experimental/pqc`, existing
adapters, the SDK, or other ports.

The harness plays both roles of a native OS handoff in one hosted process:

1. a bootloader-side producer builds `bbp_info` plus real BBP v1.1 tags;
2. a kernel-side consumer validates the handoff and produces the canonical
   `bbp_evidence()` byte stream;
3. a host signs that exact stream as the payload of a PQC envelope
   (suite 1, ML-DSA-44);
4. the consumer verifies the envelope and binds it to its own local evidence
   through `bbp_pqc_adapter_verify_evidence()`;
5. mutated handoffs and mutated envelopes are rejected.

## Files

| File | Purpose |
|---|---|
| `Makefile` | Strict C11 build (`-Wall -Wextra -Werror -std=c11`), repo-relative paths, no cargo |
| `harness.c` | Producer, consumer, signing, verification and negative tests |
| `README.md` | This scope and evidence description |
| `.gitignore` | Ignores the local `build/` directory |

## Real sources used

The proof links the production-intent sources directly; it does not
reimplement BBP or PQC logic:

- `bootloader/bbp_build.c` — INFO/tag construction and final CRC sealing;
- `kernel/bbp_kernel.c` — bounded handoff validation, tag lookup, blob
  verification and `bbp_evidence()`;
- `adapters/pqc_bbp/bbp_pqc_adapter.c` — envelope verification plus exact
  evidence binding;
- `experimental/pqc/src/mldsa_sign.c` — ML-DSA verify/keygen/sign (the file
  includes `mldsa.c` with signing enabled);
- `experimental/pqc/src/envelope.c` and `envelope_sign.c` — versioned PQC
  envelope verification and host signing;
- `experimental/pqc/src/sha3.c` and `pqc_meta.c` — ML-DSA dependencies.

The generic envelope translation units reference Ed25519 entry points for
their hybrid suites. This proof links the sovereign Ed25519/SHA-512 sources
as well, so the complete envelope implementation is exercised and hybrid
suites remain available; the harness itself currently selects ML-DSA-44.

## Build and run

From the repository root:

```sh
make -C ports/pqc_native clean test
```

Or build only, then run:

```sh
make -C ports/pqc_native
./ports/pqc_native/build/pqc_native
```

`make -C ports/pqc_native check` is an alias for `test`. `clean` removes only
`ports/pqc_native/build`.

## What the harness checks

### Handoff production and consumption

- The builder creates, in a fake physical arena:
  - HHDM tag;
  - cmdline tag plus an out-of-line NUL-terminated string and its CRC64;
  - memory-map tag with three entries;
  - kernel-address tag.
- `bbp_builder_finalize()` seals every tag CRC and the INFO CRC.
- The consumer calls `bbp_init_bounded()` with the fake physical arena, uses
  HHDM translation to reach tags, finds all four tags, and verifies the
  out-of-line cmdline with `bbp_verify_blob()`.
- `bbp_evidence()` is captured through a caller-supplied update callback. The
  stream starts with the 16-byte `BBP-EVIDENCE` v1 domain, then the fixed
  `struct bbp_info`, then each CRC-valid tag body in chain order.
- Building the same handoff twice must produce byte-identical evidence.

### PQC authentication

- ML-DSA-44 key generation uses a **public deterministic test seed** and
  deterministic (all-zero randomizer) signing. No real secret is present.
- The key policy pins suite, rollback index, context, component algorithm
  and key ID.
- The envelope is verified with `bbp_pqc_adapter_verify_evidence()` against
  the consumer's local evidence; the adapter checks the payload only after
  all envelope signatures and the key policy pass.
- The proof asserts that the verified payload is exactly the local
  `bbp_evidence()` bytes.

### Rejection checks

| Mutation | Expected rejection |
|---|---|
| Envelope payload bit flip | ML-DSA signature verification fails |
| Envelope `rollback_index` bit flip | ML-DSA signature verification fails (header is authenticated) |
| Envelope signature bit flip | Verification fails |
| Truncated envelope | Envelope framing/extent check fails |
| INFO field mutation | `bbp_init_bounded()` returns `BBP_ERR_CHECKSUM` |
| CRC-covered tag body mutation | Tag is skipped by the kernel; local evidence changes; adapter rejects with `BBP_PQC_ERR_POLICY` |
| Out-of-line cmdline mutation | `bbp_verify_blob()` returns `BBP_ERR_TAG_CHECKSUM` |

The out-of-line cmdline check matters because `bbp_evidence()` deliberately
covers INFO and tag bodies, not blobs referenced by tags. A real consumer
must verify those blobs separately (and decide whether to attest them
separately); this proof does not claim the envelope authenticates the
cmdline bytes.

## What this does NOT demonstrate

- **Not an OS boot.** No kernel entry, no QEMU, no firmware, no bare metal,
  no hardware and no device measurements. It is a hosted process simulating
  the producer/consumer boundary.
- **Not production key management.** The seed, timestamps, UUID and
  randomizer are public deterministic test values. There is no TRNG,
  secure storage, key provisioning, revocation, anti-rollback storage or
  release policy.
- **Not a side-channel qualification.** Hosted ML-DSA signing is used for
  convenience; no constant-time, fault, power or microarchitectural claim.
- **Not a hybrid/Ed25519 policy proof.** The harness exercises only
  ML-DSA-44 suite 1. Hybrid suites are implemented and tested in the PQC
  library, but this port does not configure or claim a hybrid policy.
- **Not a measurement of a kernel image or modules.** The signed payload is
  exactly the canonical BBP handoff evidence stream. Kernel/image
  measurement and measured-boot policy are consumer responsibilities.
- **Not a change to frozen BBP v1.1.** No protocol structure or ABI is
  modified.

## Captured result

The hosted run produced:

```text
BBP handoff: OK (info_size=462, tags=4, arena=16384 bytes)
BBP evidence: OK (4 tags, 440 bytes)
BBP evidence determinism: OK
PQC envelope: OK (ML-DSA-44, 4313 envelope bytes, 440 payload bytes)
BBP adapter evidence binding: OK
Envelope tamper checks:
  rejected payload bit flip                       [verification failed]
  rejected rollback_index bit flip                [verification failed]
  rejected signature bit flip                     [invalid encoding]
  rejected truncated envelope                     [invalid envelope framing]
  restored envelope: OK
Handoff tamper checks:
  rejected INFO mutation                          [info CRC64 mismatch]
  rejected tag mutation changes local evidence    [envelope policy rejected]
  rejected out-of-line cmdline mutation           [tag CRC64 mismatch]
pqc_native: PASS
```