/* SPDX-License-Identifier: BSD-3-Clause */
/* Exhaustive single-byte mutation test for a signed PQC envelope. */
#include <pqc/envelope.h>
#include <pqc/mldsa.h>
#include <pqc/mldsa_sign.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "mutation CHECK failed at line %d: %s\n", \
                __LINE__, #expr); \
        return 1; \
    } \
} while (0)

static int accept_all(void *opaque, const struct bbp_pqc_envelope_view *view)
{
    (void)opaque;
    (void)view;
    return 1;
}

int main(void)
{
    static const uint8_t seed[32] = {1, 2, 3, 4};
    static const uint8_t random[32] = {0};
    uint8_t payload[128];
    uint8_t public_key[1312];
    uint8_t secret_key[2560];
    uint8_t *envelope;
    uint8_t *mutated;
    uint8_t *keygen_storage;
    uint8_t *sign_storage;
    uint8_t *verify_storage;
    struct bbp_pqc_workspace keygen_ws;
    struct bbp_pqc_workspace sign_ws;
    struct bbp_pqc_workspace verify_ws;
    struct bbp_pqc_envelope_view view;
    size_t envelope_size;
    size_t i;
    int result = 1;

    for (i = 0; i < sizeof(payload); ++i)
        payload[i] = (uint8_t)(i * 9u);
    envelope_size = bbp_pqc_envelope_size(BBP_PQC_SUITE_ML_DSA_44,
                                          0, sizeof(payload));
    envelope = (uint8_t *)malloc(envelope_size);
    mutated = (uint8_t *)malloc(envelope_size);
    keygen_storage = (uint8_t *)malloc(bbp_pqc_mldsa_keygen_workspace_size(
                                           BBP_PQC_ALG_ML_DSA_44));
    sign_storage = (uint8_t *)malloc(bbp_pqc_envelope_sign_workspace_size(
                                         BBP_PQC_SUITE_ML_DSA_44));
    verify_storage = (uint8_t *)malloc(bbp_pqc_envelope_verify_workspace_size(
                                           BBP_PQC_SUITE_ML_DSA_44));
    CHECK(envelope != NULL && mutated != NULL && keygen_storage != NULL &&
          sign_storage != NULL && verify_storage != NULL);
    keygen_ws.data = keygen_storage;
    keygen_ws.size = bbp_pqc_mldsa_keygen_workspace_size(
                         BBP_PQC_ALG_ML_DSA_44);
    sign_ws.data = sign_storage;
    sign_ws.size = bbp_pqc_envelope_sign_workspace_size(
                       BBP_PQC_SUITE_ML_DSA_44);
    verify_ws.data = verify_storage;
    verify_ws.size = bbp_pqc_envelope_verify_workspace_size(
                         BBP_PQC_SUITE_ML_DSA_44);
    CHECK(bbp_pqc_mldsa_keypair_from_seed(
              BBP_PQC_ALG_ML_DSA_44, seed, public_key, sizeof(public_key),
              secret_key, sizeof(secret_key), &keygen_ws) == BBP_PQC_OK);
    CHECK(bbp_pqc_envelope_sign(
              BBP_PQC_SUITE_ML_DSA_44,
              NULL, 0, NULL, 0,
              public_key, sizeof(public_key),
              secret_key, sizeof(secret_key),
              NULL, 0, 9, payload, sizeof(payload), random,
              envelope, envelope_size, &sign_ws) == BBP_PQC_OK);
    CHECK(bbp_pqc_envelope_verify(envelope, envelope_size, &verify_ws,
                                  accept_all, NULL, &view) == BBP_PQC_OK);

    for (i = 0; i < envelope_size; ++i) {
        memcpy(mutated, envelope, envelope_size);
        mutated[i] ^= 1u;
        if (bbp_pqc_envelope_verify(mutated, envelope_size, &verify_ws,
                                    accept_all, NULL, &view) == BBP_PQC_OK) {
            fprintf(stderr, "single-byte mutation at %lu was accepted\n",
                    (unsigned long)i);
            goto cleanup;
        }
    }
    for (i = 0; i < envelope_size; ++i) {
        if (bbp_pqc_envelope_verify(envelope, i, &verify_ws,
                                    accept_all, NULL,
                                    &view) == BBP_PQC_OK) {
            fprintf(stderr, "truncation to %lu was accepted\n",
                    (unsigned long)i);
            goto cleanup;
        }
    }
    result = 0;

cleanup:
    free(envelope);
    free(mutated);
    free(keygen_storage);
    free(sign_storage);
    free(verify_storage);
    if (result == 0)
        puts("pqc envelope mutation: OK (every single-byte mutation rejected)");
    return result;
}