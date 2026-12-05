/* SPDX-License-Identifier: BSD-3-Clause */
/* RFC 8032 Ed25519 (PureEdDSA, empty context).
 *
 * Verification is a public operation: it has no RNG dependency. Signing
 * is deterministic and lives in ed25519_sign.c for host builds.
 *
 * Constant-time limits: secret scalar multiplication uses fixed trip
 * counts and source-level branchless point selection, and scalar
 * reduction/multiplication has no secret-indexed table. The compiler,
 * CPU microarchitecture and the SHA-512 implementation are not audited
 * for timing; no claim is made against power, EM or cache adversaries. */
#ifndef BBP_PQC_ED25519_H
#define BBP_PQC_ED25519_H

#include <stddef.h>
#include <stdint.h>
#include <pqc/pqc.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BBP_PQC_ED25519_SEED_SIZE 32u
#define BBP_PQC_ED25519_PUBLIC_KEY_SIZE 32u
#define BBP_PQC_ED25519_SECRET_KEY_SIZE 64u
#define BBP_PQC_ED25519_SIGNATURE_SIZE 64u

size_t bbp_pqc_ed25519_public_key_size(void);
size_t bbp_pqc_ed25519_secret_key_size(void);
size_t bbp_pqc_ed25519_signature_size(void);
size_t bbp_pqc_ed25519_verify_workspace_size(void);
size_t bbp_pqc_ed25519_sign_workspace_size(void);

/* Deterministic RFC 8032 key generation. secret_key = seed || public_key.
 * The caller owns seed entropy; this function never acquires randomness. */
int bbp_pqc_ed25519_keypair_from_seed(
    const uint8_t seed[BBP_PQC_ED25519_SEED_SIZE],
    uint8_t public_key[BBP_PQC_ED25519_PUBLIC_KEY_SIZE],
    uint8_t secret_key[BBP_PQC_ED25519_SECRET_KEY_SIZE]);

/* Verify one signature over the concatenation of parts. The workspace
 * must be writable and exclusive with at least
 * bbp_pqc_ed25519_verify_workspace_size() bytes, 8-byte aligned. */
int bbp_pqc_ed25519_verify_parts(
    const uint8_t public_key[BBP_PQC_ED25519_PUBLIC_KEY_SIZE],
    const struct bbp_pqc_message_part *parts, size_t part_count,
    const uint8_t signature[BBP_PQC_ED25519_SIGNATURE_SIZE],
    struct bbp_pqc_workspace *workspace);

/* Contiguous-message wrapper. message may be NULL only if size is zero. */
int bbp_pqc_ed25519_verify(
    const uint8_t public_key[BBP_PQC_ED25519_PUBLIC_KEY_SIZE],
    const uint8_t *message, size_t message_size,
    const uint8_t signature[BBP_PQC_ED25519_SIGNATURE_SIZE],
    struct bbp_pqc_workspace *workspace);

/* Deterministic RFC 8032 signing. secret_key is seed || public_key.
 * The workspace must be writable and exclusive with at least
 * bbp_pqc_ed25519_sign_workspace_size() bytes, 8-byte aligned. */
int bbp_pqc_ed25519_sign_parts(
    const uint8_t secret_key[BBP_PQC_ED25519_SECRET_KEY_SIZE],
    const struct bbp_pqc_message_part *parts, size_t part_count,
    uint8_t signature[BBP_PQC_ED25519_SIGNATURE_SIZE],
    struct bbp_pqc_workspace *workspace);

/* Contiguous-message wrapper. message may be NULL only if size is zero. */
int bbp_pqc_ed25519_sign(
    const uint8_t secret_key[BBP_PQC_ED25519_SECRET_KEY_SIZE],
    const uint8_t *message, size_t message_size,
    uint8_t signature[BBP_PQC_ED25519_SIGNATURE_SIZE],
    struct bbp_pqc_workspace *workspace);

#ifdef __cplusplus
}
#endif

#endif /* BBP_PQC_ED25519_H */