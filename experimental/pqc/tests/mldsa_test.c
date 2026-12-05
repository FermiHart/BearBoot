/* SPDX-License-Identifier: BSD-3-Clause */
#include <pqc/mldsa.h>
#include <pqc/pqc.h>

#include "mldsa_vectors.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "CHECK failed at line %d: %s\n", __LINE__, #expr); \
        return 1; \
    } \
} while (0)

int main(void)
{
    size_t i;
    for (i = 0; i < sizeof(mldsa_vectors) / sizeof(mldsa_vectors[0]); ++i) {
        const struct mldsa_vector *v = &mldsa_vectors[i];
        size_t workspace_size = bbp_pqc_mldsa_verify_workspace_size(v->algorithm);
        struct bbp_pqc_workspace workspace;
        int result;
        uint8_t *storage;

        CHECK(workspace_size > 0);
        storage = (uint8_t *)malloc(workspace_size);
        CHECK(storage != NULL);
        memset(storage, 0xa5, workspace_size);
        workspace.data = storage;
        workspace.size = workspace_size;
        result = bbp_pqc_mldsa_verify(v->algorithm,
                                      v->pk, bbp_pqc_mldsa_public_key_size(v->algorithm),
                                      v->context, v->context_size,
                                      v->message, v->message_size,
                                      v->sig, bbp_pqc_mldsa_signature_size(v->algorithm),
                                      &workspace);
        if (v->expected) {
            if (result != BBP_PQC_OK) {
                fprintf(stderr, "%s: expected valid, got %s\n",
                        v->name, bbp_pqc_status_string(result));
                free(storage);
                return 1;
            }
        } else if (result == BBP_PQC_OK) {
            fprintf(stderr, "%s: expected invalid, got valid\n", v->name);
            free(storage);
            return 1;
        }

        workspace.size = workspace_size - 1u;
        CHECK(bbp_pqc_mldsa_verify(v->algorithm,
                                   v->pk, bbp_pqc_mldsa_public_key_size(v->algorithm),
                                   v->context, v->context_size,
                                   v->message, v->message_size,
                                   v->sig, bbp_pqc_mldsa_signature_size(v->algorithm),
                                   &workspace) == BBP_PQC_ERR_WORKSPACE);
        free(storage);
    }

    CHECK(bbp_pqc_mldsa_verify_workspace_size(0) == 0);
    CHECK(bbp_pqc_mldsa_verify_workspace_size(BBP_PQC_ALG_ML_DSA_44) > 0);
    CHECK(bbp_pqc_mldsa_verify(0, (const uint8_t *)"x", 0, (const uint8_t *)0, 0,
                               (const uint8_t *)0, 0, (const uint8_t *)0, 0,
                               (struct bbp_pqc_workspace *)0) == BBP_PQC_ERR_ALGORITHM);
    puts("pqc mldsa verify: OK (NIST ACVP valid/invalid vectors)");
    return 0;
}