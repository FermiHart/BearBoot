/* SPDX-License-Identifier: BSD-3-Clause */
/* FIPS 204 ML-DSA host-side key generation and signing. Wave 4. */
#ifndef BBP_PQC_MLDSA_SIGN_H
#define BBP_PQC_MLDSA_SIGN_H

#include <stddef.h>
#include <stdint.h>
#include <pqc/pqc.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Deterministic key generation from a caller-supplied 32-byte seed. The
 * caller is responsible for obtaining that seed from an approved entropy
 * source. The library never acquires randomness. */
int bbp_pqc_mldsa_keypair_from_seed(
    uint16_t algorithm,
    const uint8_t seed[BBP_PQC_MLDSA_SEED_SIZE],
    uint8_t *public_key, size_t public_key_size,
    uint8_t *secret_key, size_t secret_key_size,
    struct bbp_pqc_workspace *workspace);

/* Hedged signing. random_input must contain 32 fresh random bytes for hedged
 * operation; an all-zero value selects the deterministic FIPS 204 variant.
 * The caller owns entropy quality and uniqueness. */
int bbp_pqc_mldsa_sign(
    uint16_t algorithm,
    const uint8_t *secret_key, size_t secret_key_size,
    const uint8_t *context, size_t context_size,
    const uint8_t *message, size_t message_size,
    const uint8_t random_input[BBP_PQC_MLDSA_RANDOM_SIZE],
    uint8_t *signature, size_t signature_size,
    struct bbp_pqc_workspace *workspace);

/* Same operation over message fragments hashed in array order. */
int bbp_pqc_mldsa_sign_parts(
    uint16_t algorithm,
    const uint8_t *secret_key, size_t secret_key_size,
    const uint8_t *context, size_t context_size,
    const struct bbp_pqc_message_part *parts, size_t part_count,
    const uint8_t random_input[BBP_PQC_MLDSA_RANDOM_SIZE],
    uint8_t *signature, size_t signature_size,
    struct bbp_pqc_workspace *workspace);

#ifdef __cplusplus
}
#endif

#endif /* BBP_PQC_MLDSA_SIGN_H */