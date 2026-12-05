# BearBoot Host Tools

This package ships `bin/bbpctl.py`, a dependency-free inspector for host-only
BBPC v1 captures. BBPC is an archival and test container, not the BBP boot wire
ABI and not a preview of BBP v2.

```sh
python3 bin/bbpctl.py --help
python3 bin/bbpctl.py verify capture.bbpc
python3 bin/bbpctl.py inspect --json capture.bbpc
```

The tool treats captures as untrusted input and does not dereference physical
addresses recorded in them. See `docs/bbpc-v1.md` for the container format.

The package also includes the dependency-free experimental BBP v2 HMAC envelope
module at `lib/bbp_v2_envelope.py`. Its example seals and verifies the shared
Profile 0 vector, including rollback-state validation:

```sh
python3 examples/host_v2_roundtrip.py
```

This is offline host tooling for the draft RFCs under `docs/rfc/`; it is not a
firmware verifier, key-provisioning design, or stable v2 release surface.

## PQC envelope CLI (experimental)

The archive also carries the sovereign PQC host surface under `pqc/`: public
headers, verify and signing sources, the BBP evidence adapter, and
`tools/pqc_envelope_tool.c`. Build the CLI from the package root with:

```sh
cc -Wall -Wextra -Werror -std=c11 -O2 -g \
  -DBBP_PQC_ED25519_ENABLE_SIGN -Ipqc/include \
  pqc/src/pqc_meta.c pqc/src/sha3.c pqc/src/sha512.c \
  pqc/src/mldsa_sign.c pqc/src/ed25519.c \
  pqc/src/envelope.c pqc/src/envelope_sign.c \
  pqc/tools/pqc_envelope_tool.c -o pqc_envelope_tool
./pqc_envelope_tool --help
```

`mldsa_sign.c` includes the ML-DSA verify implementation, so do not also
compile `mldsa.c`. Likewise, `ed25519_sign.c` includes `ed25519.c`; the command
above uses `ed25519.c` with `BBP_PQC_ED25519_ENABLE_SIGN` instead of compiling
both translation units. `pqc/tools/README.md` documents key formats,
permissions, randomness, and the `keygen`, `sign`, `verify`, and `inspect`
commands.
