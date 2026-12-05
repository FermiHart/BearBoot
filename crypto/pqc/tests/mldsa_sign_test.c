/* SPDX-License-Identifier: BSD-3-Clause */
#include <pqc/mldsa.h>
#include <pqc/mldsa_sign.h>
#include <pqc/pqc.h>

#include "mldsa_sign_vectors.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "CHECK failed at line %d: %s\n", __LINE__, #expr); \
        return 1; \
    } \
} while (0)

static int check_keygen(const struct mldsa_keygen_vector *v)
{
    size_t pk_size = bbp_pqc_mldsa_public_key_size(v->algorithm);
    size_t sk_size = bbp_pqc_mldsa_secret_key_size(v->algorithm);
    size_t ws_size = bbp_pqc_mldsa_keygen_workspace_size(v->algorithm);
    uint8_t *pk = (uint8_t *)malloc(pk_size);
    uint8_t *sk = (uint8_t *)malloc(sk_size);
    uint8_t *storage = (uint8_t *)malloc(ws_size);
    struct bbp_pqc_workspace ws;
    int result;

    if (!pk || !sk || !storage) return 1;
    ws.data = storage;
    ws.size = ws_size;
    result = bbp_pqc_mldsa_keypair_from_seed(v->algorithm, v->seed,
                                             pk, pk_size, sk, sk_size, &ws);
    if (result != BBP_PQC_OK) {
        fprintf(stderr, "%s: keygen failed: %s\n",
                v->name, bbp_pqc_status_string(result));
        return 1;
    }
    if (memcmp(pk, v->pk, pk_size) != 0 || memcmp(sk, v->sk, sk_size) != 0) {
        fprintf(stderr, "%s: key pair differs from ACVP\n", v->name);
        return 1;
    }
    ws.size = ws_size - 1u;
    CHECK(bbp_pqc_mldsa_keypair_from_seed(v->algorithm, v->seed,
                                          pk, pk_size, sk, sk_size, &ws) ==
          BBP_PQC_ERR_WORKSPACE);
    free(storage);
    free(sk);
    free(pk);
    return 0;
}

static int check_sign(const struct mldsa_sign_vector *v)
{
    size_t sig_size = bbp_pqc_mldsa_signature_size(v->algorithm);
    size_t ws_size = bbp_pqc_mldsa_sign_workspace_size(v->algorithm);
    uint8_t *sig = (uint8_t *)malloc(sig_size);
    uint8_t *storage = (uint8_t *)malloc(ws_size);
    struct bbp_pqc_workspace ws;
    int result;

    if (!sig || !storage) return 1;
    ws.data = storage;
    ws.size = ws_size;
    result = bbp_pqc_mldsa_sign(v->algorithm, v->sk,
                                bbp_pqc_mldsa_secret_key_size(v->algorithm),
                                v->context, v->context_size,
                                v->message, v->message_size,
                                v->rnd, sig, sig_size, &ws);
    if (result != BBP_PQC_OK) {
        fprintf(stderr, "%s: sign failed: %s\n",
                v->name, bbp_pqc_status_string(result));
        return 1;
    }
    if (memcmp(sig, v->signature, sig_size) != 0) {
        fprintf(stderr, "%s: signature differs from ACVP\n", v->name);
        return 1;
    }
    free(storage);
    free(sig);
    return 0;
}

static int check_roundtrip(void)
{
    const struct mldsa_keygen_vector *v = &keygen_vectors[0];
    size_t pk_size = bbp_pqc_mldsa_public_key_size(v->algorithm);
    size_t sk_size = bbp_pqc_mldsa_secret_key_size(v->algorithm);
    size_t sig_size = bbp_pqc_mldsa_signature_size(v->algorithm);
    uint8_t *pk = (uint8_t *)malloc(pk_size);
    uint8_t *sk = (uint8_t *)malloc(sk_size);
    uint8_t *sig = (uint8_t *)malloc(sig_size);
    uint8_t *kg_ws = (uint8_t *)malloc(bbp_pqc_mldsa_keygen_workspace_size(v->algorithm));
    uint8_t *sign_ws = (uint8_t *)malloc(bbp_pqc_mldsa_sign_workspace_size(v->algorithm));
    uint8_t *verify_ws = (uint8_t *)malloc(bbp_pqc_mldsa_verify_workspace_size(v->algorithm));
    struct bbp_pqc_workspace ws;
    uint8_t rnd[32] = {0};
    uint8_t message[64];
    unsigned int i;

    if (!pk || !sk || !sig || !kg_ws || !sign_ws || !verify_ws) return 1;
    for (i = 0; i < sizeof(message); ++i) message[i] = (uint8_t)(i * 3u);
    ws.data = kg_ws;
    ws.size = bbp_pqc_mldsa_keygen_workspace_size(v->algorithm);
    CHECK(bbp_pqc_mldsa_keypair_from_seed(v->algorithm, v->seed,
                                          pk, pk_size, sk, sk_size, &ws) == BBP_PQC_OK);
    ws.data = sign_ws;
    ws.size = bbp_pqc_mldsa_sign_workspace_size(v->algorithm);
    CHECK(bbp_pqc_mldsa_sign(v->algorithm, sk, sk_size,
                             (const uint8_t *)"ctx", 3,
                             message, sizeof(message), rnd,
                             sig, sig_size, &ws) == BBP_PQC_OK);
    ws.data = verify_ws;
    ws.size = bbp_pqc_mldsa_verify_workspace_size(v->algorithm);
    CHECK(bbp_pqc_mldsa_verify(v->algorithm, pk, pk_size,
                               (const uint8_t *)"ctx", 3,
                               message, sizeof(message),
                               sig, sig_size, &ws) == BBP_PQC_OK);
    message[0] ^= 1u;
    CHECK(bbp_pqc_mldsa_verify(v->algorithm, pk, pk_size,
                               (const uint8_t *)"ctx", 3,
                               message, sizeof(message),
                               sig, sig_size, &ws) != BBP_PQC_OK);
    free(verify_ws);
    free(sign_ws);
    free(kg_ws);
    free(sig);
    free(sk);
    free(pk);
    return 0;
}

int main(void)
{
    size_t i;
    for (i = 0; i < sizeof(keygen_vectors) / sizeof(keygen_vectors[0]); ++i) {
        CHECK(check_keygen(&keygen_vectors[i]) == 0);
    }
    for (i = 0; i < sizeof(sign_vectors) / sizeof(sign_vectors[0]); ++i) {
        CHECK(check_sign(&sign_vectors[i]) == 0);
    }
    CHECK(check_roundtrip() == 0);
    puts("pqc mldsa keygen/sign: OK (NIST ACVP + roundtrip)");
    return 0;
}