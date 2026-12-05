/* SPDX-License-Identifier: BSD-3-Clause */
#include <pqc/pqc.h>
#include <pqc/mldsa.h>
#include <pqc/mldsa_sign.h>

#include <stdio.h>
#include <string.h>

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "CHECK failed at line %d: %s\n", __LINE__, #expr); \
        return 1; \
    } \
} while (0)

int main(void)
{
    CHECK(BBP_PQC_ABI_VERSION == 1u);
    CHECK(bbp_pqc_mldsa_public_key_size(BBP_PQC_ALG_ML_DSA_44) == 1312u);
    CHECK(bbp_pqc_mldsa_public_key_size(BBP_PQC_ALG_ML_DSA_65) == 1952u);
    CHECK(bbp_pqc_mldsa_public_key_size(BBP_PQC_ALG_ML_DSA_87) == 2592u);
    CHECK(bbp_pqc_mldsa_secret_key_size(BBP_PQC_ALG_ML_DSA_44) == 2560u);
    CHECK(bbp_pqc_mldsa_secret_key_size(BBP_PQC_ALG_ML_DSA_65) == 4032u);
    CHECK(bbp_pqc_mldsa_secret_key_size(BBP_PQC_ALG_ML_DSA_87) == 4896u);
    CHECK(bbp_pqc_mldsa_signature_size(BBP_PQC_ALG_ML_DSA_44) == 2420u);
    CHECK(bbp_pqc_mldsa_signature_size(BBP_PQC_ALG_ML_DSA_65) == 3309u);
    CHECK(bbp_pqc_mldsa_signature_size(BBP_PQC_ALG_ML_DSA_87) == 4627u);
    CHECK(bbp_pqc_mlkem_public_key_size(BBP_PQC_ALG_ML_KEM_768) == 1184u);
    CHECK(bbp_pqc_mlkem_ciphertext_size(BBP_PQC_ALG_ML_KEM_768) == 1088u);
    CHECK(bbp_pqc_mlkem_secret_key_size(BBP_PQC_ALG_ML_KEM_1024) == 3168u);
    CHECK(bbp_pqc_mldsa_public_key_size(0) == 0);
    CHECK(bbp_pqc_mldsa_signature_size(BBP_PQC_ALG_ML_KEM_768) == 0);
    CHECK(strcmp(bbp_pqc_algorithm_name(BBP_PQC_ALG_ML_DSA_65), "ML-DSA-65") == 0);
    CHECK(strcmp(bbp_pqc_algorithm_name(BBP_PQC_ALG_ED25519), "Ed25519") == 0);
    CHECK(strcmp(bbp_pqc_status_string(BBP_PQC_ERR_VERIFY), "verification failed") == 0);
    CHECK(strcmp(bbp_pqc_status_string(BBP_PQC_ERR_FORMAT), "invalid envelope framing") == 0);
    CHECK(strcmp(bbp_pqc_status_string(BBP_PQC_ERR_POLICY), "envelope policy rejected") == 0);
    CHECK(strcmp(bbp_pqc_status_string(999), "unknown status") == 0);
    puts("pqc api metadata: OK");
    return 0;
}