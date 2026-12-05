# Secret-path and zeroization review

Date: 2026-12-05

This is a source review, not a side-channel certification.

## ML-DSA

- Key generation clears the expanded seed, `tr`, the Keccak state and the
  caller workspace. The public key and secret key are the intended outputs.
- Signing decodes `K`, `rho`, `tr`, the secret vectors and NTT representations
  from the secret key. It clears `rho` after matrix expansion, `key` after
  deriving `rho_prime`, `tr` after the message representative, the Keccak
  states used with secret-derived input, `rho_prime`, `mu`, `c_tilde` and the
  workspace on every post-decode exit path.
- Eta/gamma expansion and signed packing clear their temporary input, buffer
  and encoded polynomial arrays.
- Verification uses public inputs only. Its workspace is not treated as
  secret, though it may be reused as scratch by callers.

## Ed25519

- Key generation clears the SHA-512 digest and expanded point. Signing clears
  the digest, nonce hash, nonce, challenge, `k`, `s`, SHA-512 state and
  workspace.
- Field multiplication uses 64/32-bit limbs and no `__int128`, avoiding
  compiler-runtime helpers and allowing the Bear/blibc build.
- Secret scalar multiplication uses fixed loop counts and source-level
  branchless point selection. There are no secret-indexed tables.
- Verification is public-input-only and applies canonical encoding, `S < L`,
  small-order and prime-subgroup checks before accepting a signature.

## Residual risk

C-level cleanup and fixed loops do not prove constant-time behavior after
compilation, nor do they address cache, power, EM, speculative execution or
fault attacks. The compiler may inline, reorder or optimize these operations.
A production deployment needs target-specific assembly review, timing
measurements on the actual CPU, and a policy for core dumps and swap.

## Review checks

- `make pqc-check` passes with ASan/UBSan builds in the development evidence.
- Bear-compiled Ed25519, ML-DSA and envelope tests pass against blibc headers.
- No libc dependency remains in the PQC sources (`string.h`, allocator,
  `__int128` and compiler runtime helpers are absent).
- No private key, owner policy or SecureBox-specific secret is present in the
  BearBoot tree.