/* SPDX-License-Identifier: BSD-3-Clause */
#include "bbp_pqc_adapter.h"
#include <pqc/mldsa.h>
#include <pqc/mldsa_sign.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "adapter CHECK failed at line %d: %s\n", \
                __LINE__, #expr); \
        return 1; \
    } \
} while (0)

static int key_policy(void *opaque, const struct bbp_pqc_envelope_view *view)
{
    const uint8_t *expected = (const uint8_t *)opaque;
    return view->key_count == 1 &&
           memcmp(view->keys[0].key_id, expected,
                  BBP_PQC_ENVELOPE_KEY_ID_SIZE) == 0;
}

int main(void)
{
    static const uint8_t seed[32] = {7};
    static const uint8_t random[32] = {0};
    static const uint8_t evidence[] = "BBP-EVIDENCE\0\1\0\0adapter test";
    uint8_t public_key[1312];
    uint8_t secret_key[2560];
    uint8_t key_id[BBP_PQC_ENVELOPE_KEY_ID_SIZE];
    uint8_t *envelope;
    uint8_t *keygen_storage;
    uint8_t *sign_storage;
    uint8_t *verify_storage;
    struct bbp_pqc_workspace keygen_ws;
    struct bbp_pqc_workspace sign_ws;
    struct bbp_pqc_workspace verify_ws;
    struct bbp_pqc_envelope_view view;
    size_t envelope_size;
    size_t keygen_size = bbp_pqc_mldsa_keygen_workspace_size(
                             BBP_PQC_ALG_ML_DSA_44);
    size_t sign_size = bbp_pqc_envelope_sign_workspace_size(
                           BBP_PQC_SUITE_ML_DSA_44);
    size_t verify_size = bbp_pqc_envelope_verify_workspace_size(
                             BBP_PQC_SUITE_ML_DSA_44);
    int result = 1;

    envelope_size = bbp_pqc_envelope_size(BBP_PQC_SUITE_ML_DSA_44,
                                          3, sizeof(evidence) - 1u);
    envelope = (uint8_t *)malloc(envelope_size);
    keygen_storage = (uint8_t *)malloc(keygen_size);
    sign_storage = (uint8_t *)malloc(sign_size);
    verify_storage = (uint8_t *)malloc(verify_size);
    CHECK(envelope != NULL && keygen_storage != NULL &&
          sign_storage != NULL && verify_storage != NULL);
    keygen_ws.data = keygen_storage;
    keygen_ws.size = keygen_size;
    sign_ws.data = sign_storage;
    sign_ws.size = sign_size;
    verify_ws.data = verify_storage;
    verify_ws.size = verify_size;
    CHECK(bbp_pqc_mldsa_keypair_from_seed(
              BBP_PQC_ALG_ML_DSA_44, seed, public_key, sizeof(public_key),
              secret_key, sizeof(secret_key), &keygen_ws) == BBP_PQC_OK);
    CHECK(bbp_pqc_envelope_key_id(BBP_PQC_ALG_ML_DSA_44, public_key,
                                  sizeof(public_key),
                                  key_id) == BBP_PQC_OK);
    CHECK(bbp_pqc_envelope_sign(
              BBP_PQC_SUITE_ML_DSA_44,
              NULL, 0, NULL, 0,
              public_key, sizeof(public_key),
              secret_key, sizeof(secret_key),
              (const uint8_t *)"ctx", 3, 1,
              evidence, sizeof(evidence) - 1u, random,
              envelope, envelope_size, &sign_ws) == BBP_PQC_OK);
    CHECK(bbp_pqc_adapter_verify_evidence(
              envelope, envelope_size,
              evidence, sizeof(evidence) - 1u,
              &verify_ws, key_policy, key_id, &view) == BBP_PQC_OK);
    CHECK(view.payload_size == sizeof(evidence) - 1u);
    CHECK(bbp_pqc_adapter_verify_evidence(
              envelope, envelope_size,
              evidence, sizeof(evidence) - 2u,
              &verify_ws, key_policy, key_id,
              &view) == BBP_PQC_ERR_POLICY);
    result = 0;
    free(envelope);
    free(keygen_storage);
    free(sign_storage);
    free(verify_storage);
    if (result == 0)
        puts("pqc BBP adapter: OK");
    return result;
}