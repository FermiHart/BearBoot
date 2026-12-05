/* SPDX-License-Identifier: BSD-3-Clause */
/* Versioned authenticated PQC envelope. The payload is opaque to this layer. */
#ifndef BBP_PQC_ENVELOPE_H
#define BBP_PQC_ENVELOPE_H

#include <stddef.h>
#include <stdint.h>
#include <pqc/pqc.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BBP_PQC_ENVELOPE_VERSION 1u
#define BBP_PQC_ENVELOPE_HEADER_SIZE 64u
#define BBP_PQC_ENVELOPE_KEY_ENTRY_SIZE 48u
#define BBP_PQC_ENVELOPE_SIGNATURE_ENTRY_SIZE 16u
#define BBP_PQC_ENVELOPE_KEY_ID_SIZE 32u
#define BBP_PQC_ENVELOPE_MAX_PAYLOAD (64u * 1024u * 1024u)
#define BBP_PQC_ENVELOPE_MAX_CONTEXT BBP_PQC_MLDSA_MAX_CONTEXT_SIZE

/* Suite IDs are not component algorithm IDs. In particular, a hybrid suite
 * requires every proof; it never means "one of these algorithms". */
enum bbp_pqc_envelope_suite {
    BBP_PQC_SUITE_ML_DSA_44 = 1,
    BBP_PQC_SUITE_ML_DSA_65 = 2,
    BBP_PQC_SUITE_ML_DSA_87 = 3,
    BBP_PQC_SUITE_ED25519_ML_DSA_44 = 257,
    BBP_PQC_SUITE_ED25519_ML_DSA_65 = 258,
    BBP_PQC_SUITE_ED25519_ML_DSA_87 = 259
};

struct bbp_pqc_envelope_key {
    uint16_t algorithm;
    const uint8_t *public_key;
    size_t public_key_size;
    const uint8_t *key_id;
};

struct bbp_pqc_envelope_view {
    uint16_t suite;
    uint64_t rollback_index;
    const uint8_t *context;
    size_t context_size;
    const uint8_t *payload;
    size_t payload_size;
    struct bbp_pqc_envelope_key keys[2];
    size_t key_count;
    const uint8_t *envelope;
    size_t envelope_size;
};

/* Policy runs only after all suite signatures have verified. Return nonzero
 * to accept. It must pin the expected suite (or use
 * bbp_pqc_envelope_verify_profile()), key_count and every key ID, and enforce
 * rollback/release policy. Pinning only an ML-DSA key does not satisfy a
 * hybrid profile. */
typedef int (*bbp_pqc_envelope_policy_fn)(
    void *policy_context, const struct bbp_pqc_envelope_view *view);

size_t bbp_pqc_envelope_size(uint16_t suite, size_t context_size,
                             size_t payload_size);

size_t bbp_pqc_envelope_verify_workspace_size(uint16_t suite);
size_t bbp_pqc_envelope_sign_workspace_size(uint16_t suite);

/* Compute the 32-byte key identity used in the key directory. */
int bbp_pqc_envelope_key_id(uint16_t algorithm,
                            const uint8_t *public_key, size_t public_key_size,
                            uint8_t out[BBP_PQC_ENVELOPE_KEY_ID_SIZE]);

/* Verify exact framing, every signature and then caller policy. `out` is not
 * modified on any failure. The payload is never copied. This general entry
 * point accepts any known suite; production profiles should use
 * bbp_pqc_envelope_verify_profile() to pin the suite as well. */
int bbp_pqc_envelope_verify(
    const uint8_t *envelope, size_t envelope_size,
    struct bbp_pqc_workspace *workspace,
    bbp_pqc_envelope_policy_fn policy, void *policy_context,
    struct bbp_pqc_envelope_view *out);

/* Same as bbp_pqc_envelope_verify(), but expected_suite must exactly match
 * the envelope suite. This is the preferred production entry point: a
 * policy that pins only ML-DSA key IDs would otherwise allow a pure-ML-DSA
 * envelope in place of a configured hybrid one. Returns BBP_PQC_ERR_POLICY
 * when the suite does not match. */
int bbp_pqc_envelope_verify_profile(
    const uint8_t *envelope, size_t envelope_size,
    uint16_t expected_suite,
    struct bbp_pqc_workspace *workspace,
    bbp_pqc_envelope_policy_fn policy, void *policy_context,
    struct bbp_pqc_envelope_view *out);

/* Build and sign an envelope into `out`. For pure ML-DSA suites pass the
 * Ed25519 arguments as NULL/0. For hybrid suites supply both key pairs.
 * random_input may be all-zero for deterministic ML-DSA signing, or fresh
 * randomness for hedged signing. Output and all input buffers must not
 * overlap. */
int bbp_pqc_envelope_sign(
    uint16_t suite,
    const uint8_t *ed25519_public_key, size_t ed25519_public_key_size,
    const uint8_t *ed25519_secret_key, size_t ed25519_secret_key_size,
    const uint8_t *mldsa_public_key, size_t mldsa_public_key_size,
    const uint8_t *mldsa_secret_key, size_t mldsa_secret_key_size,
    const uint8_t *context, size_t context_size,
    uint64_t rollback_index,
    const uint8_t *payload, size_t payload_size,
    const uint8_t random_input[BBP_PQC_MLDSA_RANDOM_SIZE],
    uint8_t *out, size_t out_size,
    struct bbp_pqc_workspace *workspace);

#ifdef __cplusplus
}
#endif

#endif /* BBP_PQC_ENVELOPE_H */