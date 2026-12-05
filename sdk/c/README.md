# BearBoot C SDK

This package contains the frozen BBP v1.1 wire ABI, the freestanding producer
builder, bounded Limine/Multiboot2/UEFI importers, and the defensive consumer
parser. The SDK release version and wire version are deliberately independent.
The C wire structs require a little-endian target, as mandated by BBP v1.1; the
host conformance report fails rather than claiming support on big-endian hosts.

## Five-minute onboarding

Requirements: a C11 compiler and `make`.

```sh
make onboarding
```

The target compiles every importer, builds a producer-to-consumer round trip,
checks CRC and tamper behavior, runs the PQC verify/envelope smoke, and writes
`build/conformance.json`. To emit the same deterministic report on stdout:

```sh
make -s conformance
```

The report schema is `docs/bbp-conformance-report-v1.schema.json`.

The package also carries the explicitly experimental, offline-only BBP v2
capsule, Profile 0, and injected-verifier authentication framing. Build and run
the fixed-buffer Profile 0 example with:

```sh
make -s v2-profile-roundtrip
```

Start v2 evaluation with `examples/v2_profile_roundtrip.c`, the RFCs under
`docs/rfc/`, and the shared vector under `tests/vectors/`. These draft surfaces
do not change the frozen v1.1 ABI and are not covered by a v2 stability promise.

Start with `examples/sdk_roundtrip.c`. A real kernel should call
`bbp_init_bounded()` with a mapped, immutable physical span for the tag arena.
New integrations that already know the trusted HHDM mapping should prefer
`bbp_init_bounded_strict()`; the legacy initializer remains source-compatible
with BBP v1.1 producer-HHDM adoption.
Every trailing count must pass through `bbp_tag_array()`, and every out-of-line
payload must pass through `bbp_verify_blob()` before use.

## PQC verify-only surface

The archive also carries the sovereign post-quantum verify path under `pqc/`
and the BBP evidence-stream adapter. It is independent of the frozen v1.1 ABI
and the experimental v2 capsule.

- `pqc/include/pqc/` has the public PQC headers: `pqc.h`, `sha3.h`, `sha512.h`,
  `mldsa.h`, `ed25519.h`, and `envelope.h`.
- `pqc/src/` has the verify/hash sources and the ML-DSA internal tables.
- `pqc/adapter/` binds an authenticated envelope payload to the canonical BBP
  evidence stream produced by a consumer after `bbp_init_bounded()`.

Build and run the verify/envelope conformance smoke with:

```sh
make pqc-verify-smoke
```

The smoke target uses only `sha3.c`, `sha512.c`, `mldsa.c`, `ed25519.c`,
`envelope.c`, `pqc_meta.c`, and the adapter. It does not compile
`mldsa_sign.c`, `ed25519_sign.c`, or `envelope_sign.c`, and it does not define
the signing enable macros. `sha512.c` is required by Ed25519 verification and
is not a signing surface. `make onboarding` runs this smoke as well.

The smoke uses a pre-generated ML-DSA-44 envelope, so verification needs no
private key or randomness. The Ed25519 hybrid path is compiled and linked but
is not exercised while that implementation is still being qualified.

## Security boundary

CRC-64/XZ detects accidental corruption; it is not authentication. The parser
validates framing and integrity, not the platform semantics of addresses or
memory-map entries. The caller remains responsible for mapping physical ranges,
preventing handoff mutation during validation, and applying platform policy.

See `SECURITY.md` and `SPEC.md` for the complete contract.
