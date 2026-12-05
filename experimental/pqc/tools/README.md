# `pqc_envelope_tool` (Wave 3 host tool)

`pqc_envelope_tool` is a C11 host-side CLI for the RFC 0005 BBP2PQC envelope.
It is deliberately **not** part of the frozen BBP v1.1/v2 ABIs and is not wired
into the root `Makefile` or `experimental/pqc/Makefile` yet.

It supports:

- ML-DSA-44/65/87 and Ed25519 key generation;
- pure ML-DSA envelope signing;
- conjunctive Ed25519 + ML-DSA hybrid envelope signing;
- verification with mandatory key-ID pinning and a minimum rollback index;
- framing-only inspection, with no authenticity claim and no payload output.

## Build

The CLI must be linked with the library sources, not with a prebuilt verify-only
object.  `mldsa_sign.c` includes `mldsa.c`, so compile **one or the other**, not
both.  Ed25519 signing is opt-in at compile time and requires
`BBP_PQC_ED25519_ENABLE_SIGN`.

```sh
cd experimental/pqc
cc -Wall -Wextra -Werror -std=c11 -O2 -g \
  -DBBP_PQC_ED25519_ENABLE_SIGN -Iinclude \
  src/pqc_meta.c src/sha3.c src/sha512.c src/mldsa_sign.c \
  src/ed25519.c src/envelope.c src/envelope_sign.c \
  tools/pqc_envelope_tool.c -o pqc_envelope_tool
```

If `src/ed25519.c` or `src/sha512.c` is not present yet, the full tool cannot be
linked because `envelope.c` and `envelope_sign.c` reference Ed25519.  In that
case the Python test skips compilation rather than substituting a stub or a
weak implementation.

The equivalent Python test compiles into a temporary directory:

```sh
python3 -m unittest tests.test_pqc_envelope_tool
```

## Key file format (`.bbpk`, or any filename)

All integers are unsigned little-endian.  A key file is exactly one 64-byte
header followed by the public key and, for a secret key file, the secret key.
There is no padding and no trailing data.  The parser rejects a length mismatch
and any trailing bytes.

| Offset | Size | Field | Rule |
|---:|---:|---|---|
| 0 | 8 | magic | `BBP2KEY\0` |
| 8 | 2 | version | 1 |
| 10 | 2 | header_size | 64 |
| 12 | 2 | algorithm | 1 = ML-DSA-44, 2 = ML-DSA-65, 3 = ML-DSA-87, 4 = Ed25519 |
| 14 | 2 | key_kind | 1 = public, 2 = secret |
| 16 | 2 | flags | zero |
| 18 | 2 | reserved | zero |
| 20 | 4 | public_key_size | exact algorithm size |
| 24 | 4 | secret_key_size | zero for public, exact algorithm size for secret |
| 28 | 4 | total_size | exact file length |
| 32 | 32 | key_id | RFC 0005 key identity |

The key identity is:

```text
SHA3-256("BBP-PQC-KEY\0" || algorithm_le16 || public_key_bytes)
```

The key ID is a lookup/pinning aid, not an authenticator.  It is checked against
the embedded public key to catch accidental corruption, but an attacker can
replace both values.  Trust comes from the expected key IDs supplied to
`verify`.

Secret key files contain `public_key || secret_key`.  This lets `sign` use one
secret key file per component while still supplying the public key required by
the envelope API.  Ed25519 secret keys use the RFC 8032 layout
`seed || public_key`; ML-DSA secret keys use the library's exact FIPS 204
encoding.

Secret key files are created with mode `0600`.  When loaded, they must be
regular files owned by the effective user and must have **all group/other
permission bits clear** (`0400` and `0600` are typical accepted modes).  Public
key files may be world-readable.

All output files are created with `O_CREAT | O_EXCL`; an existing path is never
overwritten, even with `--force` (there is no `--force`).  Remove an obsolete
file explicitly before generating a new one.

## Randomness and deterministic tests

Without a test option, 32 bytes are read directly from `/dev/urandom`.
There is no `rand()`, time-based seed, zero-fill, or other fallback.  Failure to
open or read `/dev/urandom` is fatal.

For reproducible tests only:

- `keygen --seed-file FILE` or `keygen --random-file FILE` supplies the 32-byte
  key-generation seed;
- `sign --random-file FILE` or `sign --seed-file FILE` supplies the 32-byte
  ML-DSA signing random input.

The file must contain exactly 32 bytes; short and trailing data are rejected.
An all-zero ML-DSA random input explicitly selects the API's deterministic
signing variant.  Ed25519 signing is deterministic as specified by RFC 8032.
Never use production secrets in these test files.

## Commands

### `keygen`

```sh
./pqc_envelope_tool keygen --alg ml-dsa-65 \
  --public-key release-mldsa.pub --secret-key release-mldsa.sec

./pqc_envelope_tool keygen --alg ed25519 \
  --public-key release-ed.pub --secret-key release-ed.sec \
  --seed-file test-seed-32-bytes.bin
```

On success, stdout reports the algorithm and key ID.  It never prints private
key bytes.

### `sign`

Pure ML-DSA:

```sh
./pqc_envelope_tool sign --suite ml-dsa-65 \
  --mldsa-key release-mldsa.sec \
  --payload firmware.bin --context release-v1 --rollback 42 \
  --output firmware.bbp2pqc
```

Hybrid (both proofs are mandatory):

```sh
./pqc_envelope_tool sign --suite ed25519-ml-dsa-65 \
  --ed25519-key release-ed.sec --mldsa-key release-mldsa.sec \
  --payload firmware.bin --context-file release.context \
  --rollback 42 --output firmware.bbp2pqc
```

`--key` is accepted as an alias for `--mldsa-key`.  A pure suite rejects
`--ed25519-key`; a hybrid suite requires it.  Context is at most 255 bytes,
payload is at most 64 MiB, and rollback is an unsigned 64-bit decimal (or
`0x`-prefixed hexadecimal) value.

### `verify`

```sh
./pqc_envelope_tool verify --envelope firmware.bbp2pqc \
  --suite ed25519-ml-dsa-65 \
  --min-rollback 42 \
  --expect-key-id "$(key_id_of release-ed.pub)" \
  --expect-key-id "$(key_id_of release-mldsa.pub)" \
  > firmware.verified.bin
```

The example shell function `key_id_of` is illustrative; the key ID is printed
by `keygen` and is also present in the public key header.

`--expect-key-id` is repeatable and **required**.  Supply one ID per key in
RFC 0005 order: one for a pure suite, Ed25519 then ML-DSA for a hybrid suite.
`--min-rollback` is also required; use `--min-rollback 0` to state explicitly
that no positive floor is being imposed.  Verification checks exact framing,
every suite signature, then the policy.  A wrong key set, wrong key order,
wrong key count, or a rollback index below the floor produces no stdout
payload.  Diagnostics go to stderr.

On success stdout contains exactly the authenticated payload bytes, with no
added newline or metadata.  The output must only be consumed after the command
returns success; do not use it from a failed or still-running pipeline.

### `inspect`

```sh
./pqc_envelope_tool inspect --envelope firmware.bbp2pqc
```

This parses framing and prints suite, rollback, sizes, key IDs, and signature
algorithms.  It always prints `authenticity: UNVERIFIED` and
`signatures: not checked by inspect`.  It does not perform policy checks and
never prints the payload.  A signature-byte corruption can therefore still
look like valid framing in `inspect`; use `verify` for a security decision.

## Exit status

- `0`: success (for `verify`, signatures and policy both passed);
- `1`: usage, I/O, format, cryptographic verification, or policy failure.

No failure path intentionally writes payload bytes to stdout.

## Test coverage notes

`tests/test_pqc_envelope_tool.py` builds the CLI from source and exercises
key formats, permissions, overwrite refusal, trailing-byte rejection, pure and
hybrid signing, expected key-ID and rollback policy, payload-after-policy
behavior, and framing-only inspection.  All private keys are generated at test
runtime from fixed, test-only seeds; no real private key is stored in the test.

The test skips compilation if required Ed25519 source files are absent.  It also
probes Ed25519 signing/verification at runtime and skips only the hybrid test
when an in-progress Ed25519 implementation fails its own round trip; pure
ML-DSA tests continue to run.