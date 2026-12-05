/* SPDX-License-Identifier: BSD-3-Clause */
/* Public metadata only. Cryptographic operations are implemented in later
 * waves; no function in this file may be treated as a PQC operation. */
#include <pqc/pqc.h>

const char *bbp_pqc_status_string(int status)
{
    switch (status) {
    case BBP_PQC_OK: return "ok";
    case BBP_PQC_ERR_NULL: return "null argument";
    case BBP_PQC_ERR_ALGORITHM: return "unknown algorithm";
    case BBP_PQC_ERR_LENGTH: return "invalid length";
    case BBP_PQC_ERR_ENCODING: return "invalid encoding";
    case BBP_PQC_ERR_VERIFY: return "verification failed";
    case BBP_PQC_ERR_WORKSPACE: return "insufficient workspace";
    case BBP_PQC_ERR_CONTEXT: return "invalid context";
    case BBP_PQC_ERR_RANDOM: return "randomness requirement not met";
    case BBP_PQC_ERR_UNSUPPORTED: return "operation not implemented";
    case BBP_PQC_ERR_LIMIT: return "operation limit exceeded";
    case BBP_PQC_ERR_FORMAT: return "invalid envelope framing";
    case BBP_PQC_ERR_POLICY: return "envelope policy rejected";
    default: return "unknown status";
    }
}

const char *bbp_pqc_algorithm_name(uint16_t algorithm)
{
    switch (algorithm) {
    case BBP_PQC_ALG_ML_DSA_44: return "ML-DSA-44";
    case BBP_PQC_ALG_ML_DSA_65: return "ML-DSA-65";
    case BBP_PQC_ALG_ML_DSA_87: return "ML-DSA-87";
    case BBP_PQC_ALG_ED25519: return "Ed25519";
    case BBP_PQC_ALG_ML_KEM_768: return "ML-KEM-768";
    case BBP_PQC_ALG_ML_KEM_1024: return "ML-KEM-1024";
    default: return "unknown";
    }
}

size_t bbp_pqc_mldsa_public_key_size(uint16_t algorithm)
{
    switch (algorithm) {
    case BBP_PQC_ALG_ML_DSA_44: return 1312u;
    case BBP_PQC_ALG_ML_DSA_65: return 1952u;
    case BBP_PQC_ALG_ML_DSA_87: return 2592u;
    default: return 0;
    }
}

size_t bbp_pqc_mldsa_secret_key_size(uint16_t algorithm)
{
    switch (algorithm) {
    case BBP_PQC_ALG_ML_DSA_44: return 2560u;
    case BBP_PQC_ALG_ML_DSA_65: return 4032u;
    case BBP_PQC_ALG_ML_DSA_87: return 4896u;
    default: return 0;
    }
}

size_t bbp_pqc_mldsa_signature_size(uint16_t algorithm)
{
    switch (algorithm) {
    case BBP_PQC_ALG_ML_DSA_44: return 2420u;
    case BBP_PQC_ALG_ML_DSA_65: return 3309u;
    case BBP_PQC_ALG_ML_DSA_87: return 4627u;
    default: return 0;
    }
}

size_t bbp_pqc_mlkem_public_key_size(uint16_t algorithm)
{
    switch (algorithm) {
    case BBP_PQC_ALG_ML_KEM_768: return 1184u;
    case BBP_PQC_ALG_ML_KEM_1024: return 1568u;
    default: return 0;
    }
}

size_t bbp_pqc_mlkem_secret_key_size(uint16_t algorithm)
{
    switch (algorithm) {
    case BBP_PQC_ALG_ML_KEM_768: return 2400u;
    case BBP_PQC_ALG_ML_KEM_1024: return 3168u;
    default: return 0;
    }
}

size_t bbp_pqc_mlkem_ciphertext_size(uint16_t algorithm)
{
    switch (algorithm) {
    case BBP_PQC_ALG_ML_KEM_768: return 1088u;
    case BBP_PQC_ALG_ML_KEM_1024: return 1568u;
    default: return 0;
    }
}