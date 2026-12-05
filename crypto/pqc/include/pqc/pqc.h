/* SPDX-License-Identifier: BSD-3-Clause */
/* BearBoot sovereign PQC common metadata. No cryptographic operation here. */
#ifndef BBP_PQC_H
#define BBP_PQC_H

#include <stddef.h>
#include <stdint.h>

/* Freestanding kernel shims may provide types without the optional constant
 * macros from hosted <stdint.h>. */
#ifndef UINT64_C
#define UINT64_C(value) value##ULL
#endif
#ifndef UINT32_C
#define UINT32_C(value) value##U
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define BBP_PQC_ABI_VERSION 1u
#define BBP_PQC_WORKSPACE_ALIGN 8u
#define BBP_PQC_MLDSA_SEED_SIZE 32u
#define BBP_PQC_MLDSA_RANDOM_SIZE 32u
#define BBP_PQC_MLDSA_MAX_CONTEXT_SIZE 255u

/* Algorithm identifiers are explicit and never negotiated implicitly. */
enum bbp_pqc_algorithm {
    BBP_PQC_ALG_ML_DSA_44 = 1,
    BBP_PQC_ALG_ML_DSA_65 = 2,
    BBP_PQC_ALG_ML_DSA_87 = 3,
    BBP_PQC_ALG_ED25519 = 4,
    BBP_PQC_ALG_ML_KEM_768 = 101,
    BBP_PQC_ALG_ML_KEM_1024 = 102
};

enum bbp_pqc_status {
    BBP_PQC_OK = 0,
    BBP_PQC_ERR_NULL = 1,
    BBP_PQC_ERR_ALGORITHM = 2,
    BBP_PQC_ERR_LENGTH = 3,
    BBP_PQC_ERR_ENCODING = 4,
    BBP_PQC_ERR_VERIFY = 5,
    BBP_PQC_ERR_WORKSPACE = 6,
    BBP_PQC_ERR_CONTEXT = 7,
    BBP_PQC_ERR_RANDOM = 8,
    BBP_PQC_ERR_UNSUPPORTED = 9,
    BBP_PQC_ERR_LIMIT = 10,
    BBP_PQC_ERR_FORMAT = 11,
    BBP_PQC_ERR_POLICY = 12
};

/* The caller owns this storage and must keep it writable, exclusive and
 * aligned to BBP_PQC_WORKSPACE_ALIGN for the complete operation. The required
 * size is algorithm-specific. */
struct bbp_pqc_workspace {
    uint8_t *data;
    size_t size;
};

/* Message fragments for streaming signature APIs. The fragments are
 * concatenated in order; no canonicalization is performed. */
struct bbp_pqc_message_part {
    const uint8_t *data;
    size_t size;
};

const char *bbp_pqc_status_string(int status);
const char *bbp_pqc_algorithm_name(uint16_t algorithm);

size_t bbp_pqc_mldsa_public_key_size(uint16_t algorithm);
size_t bbp_pqc_mldsa_secret_key_size(uint16_t algorithm);
size_t bbp_pqc_mldsa_signature_size(uint16_t algorithm);
size_t bbp_pqc_mldsa_verify_workspace_size(uint16_t algorithm);
size_t bbp_pqc_mldsa_sign_workspace_size(uint16_t algorithm);
size_t bbp_pqc_mldsa_keygen_workspace_size(uint16_t algorithm);

size_t bbp_pqc_mlkem_public_key_size(uint16_t algorithm);
size_t bbp_pqc_mlkem_secret_key_size(uint16_t algorithm);
size_t bbp_pqc_mlkem_ciphertext_size(uint16_t algorithm);

#ifdef __cplusplus
}
#endif

#endif /* BBP_PQC_H */