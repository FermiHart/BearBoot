/* SPDX-License-Identifier: BSD-3-Clause */
/* FIPS 204 ML-DSA verify-only interface. Implementation arrives in wave 3. */
#ifndef BBP_PQC_MLDSA_H
#define BBP_PQC_MLDSA_H

#include <stddef.h>
#include <stdint.h>
#include <pqc/pqc.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Verify one ML-DSA signature over the exact message and optional context.
 *
 * Returns BBP_PQC_OK only for a valid signature. Every length is checked
 * against the selected algorithm. The context may be NULL only when
 * context_size is zero. The workspace must be writable and exclusive.
 *
 * This operation uses public inputs only and has no RNG dependency. */
int bbp_pqc_mldsa_verify(
    uint16_t algorithm,
    const uint8_t *public_key, size_t public_key_size,
    const uint8_t *context, size_t context_size,
    const uint8_t *message, size_t message_size,
    const uint8_t *signature, size_t signature_size,
    struct bbp_pqc_workspace *workspace);

/* Same verification over a fragmented message. Fragments are hashed in array
 * order as one exact byte string. This is intended for authenticated
 * envelopes that must not copy large payloads. */
int bbp_pqc_mldsa_verify_parts(
    uint16_t algorithm,
    const uint8_t *public_key, size_t public_key_size,
    const uint8_t *context, size_t context_size,
    const struct bbp_pqc_message_part *parts, size_t part_count,
    const uint8_t *signature, size_t signature_size,
    struct bbp_pqc_workspace *workspace);

#ifdef __cplusplus
}
#endif

#endif /* BBP_PQC_MLDSA_H */