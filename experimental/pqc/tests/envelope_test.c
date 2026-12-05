/* SPDX-License-Identifier: BSD-3-Clause */
#include <pqc/envelope.h>
#include <pqc/mldsa.h>
#include <pqc/mldsa_sign.h>
#include <pqc/ed25519.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "CHECK failed at line %d: %s\n", __LINE__, #expr); \
        return 1; \
    } \
} while (0)

struct policy_context {
    uint16_t suite;
    uint64_t rollback;
    const uint8_t *payload;
    size_t payload_size;
    uint8_t expected_key_id[2][BBP_PQC_ENVELOPE_KEY_ID_SIZE];
    int check_key_ids;
};

static int accept_policy(void *opaque, const struct bbp_pqc_envelope_view *view)
{
    struct policy_context *expected = (struct policy_context *)opaque;
    size_t i;
    if (view->suite != expected->suite ||
        view->rollback_index != expected->rollback ||
        view->payload_size != expected->payload_size)
        return 0;
    if (expected->payload_size != 0 &&
        memcmp(view->payload, expected->payload, expected->payload_size) != 0)
        return 0;
    if (expected->check_key_ids) {
        if (view->key_count != (expected->suite >= 257u ? 2u : 1u))
            return 0;
        for (i = 0; i < view->key_count; ++i) {
            if (memcmp(view->keys[i].key_id,
                       expected->expected_key_id[i],
                       BBP_PQC_ENVELOPE_KEY_ID_SIZE) != 0)
                return 0;
        }
    }
    return 1;
}

static int reject_policy(void *opaque, const struct bbp_pqc_envelope_view *view)
{
    (void)opaque;
    (void)view;
    return 0;
}

static int test_mldsa_sign_parts(void)
{
    uint8_t seed[BBP_PQC_MLDSA_SEED_SIZE];
    uint8_t public_key[1312];
    uint8_t secret_key[2560];
    uint8_t signature_a[2420];
    uint8_t signature_b[2420];
    uint8_t message[137];
    struct bbp_pqc_message_part parts[3];
    struct bbp_pqc_workspace keygen_workspace;
    struct bbp_pqc_workspace sign_workspace;
    uint8_t *keygen_storage;
    uint8_t *sign_storage;
    size_t i;

    for (i = 0; i < sizeof(seed); ++i)
        seed[i] = (uint8_t)(i * 7u + 3u);
    for (i = 0; i < sizeof(message); ++i)
        message[i] = (uint8_t)(i * 11u + 1u);
    keygen_storage = (uint8_t *)malloc(bbp_pqc_mldsa_keygen_workspace_size(
                                           BBP_PQC_ALG_ML_DSA_44));
    sign_storage = (uint8_t *)malloc(bbp_pqc_mldsa_sign_workspace_size(
                                         BBP_PQC_ALG_ML_DSA_44));
    CHECK(keygen_storage != NULL && sign_storage != NULL);
    keygen_workspace.data = keygen_storage;
    keygen_workspace.size = bbp_pqc_mldsa_keygen_workspace_size(
                                BBP_PQC_ALG_ML_DSA_44);
    sign_workspace.data = sign_storage;
    sign_workspace.size = bbp_pqc_mldsa_sign_workspace_size(
                              BBP_PQC_ALG_ML_DSA_44);
    CHECK(bbp_pqc_mldsa_keypair_from_seed(
              BBP_PQC_ALG_ML_DSA_44, seed, public_key, sizeof(public_key),
              secret_key, sizeof(secret_key), &keygen_workspace) == BBP_PQC_OK);
    parts[0].data = message;
    parts[0].size = 1;
    parts[1].data = message + 1;
    parts[1].size = 63;
    parts[2].data = message + 64;
    parts[2].size = sizeof(message) - 64;
    {
        static const uint8_t random[BBP_PQC_MLDSA_RANDOM_SIZE] = {0};
        CHECK(bbp_pqc_mldsa_sign(
                  BBP_PQC_ALG_ML_DSA_44, secret_key, sizeof(secret_key),
                  (const uint8_t *)"ctx", 3, message, sizeof(message),
                  random, signature_a, sizeof(signature_a),
                  &sign_workspace) == BBP_PQC_OK);
        CHECK(bbp_pqc_mldsa_sign_parts(
                  BBP_PQC_ALG_ML_DSA_44, secret_key, sizeof(secret_key),
                  (const uint8_t *)"ctx", 3, parts, 3, random,
                  signature_b, sizeof(signature_b),
                  &sign_workspace) == BBP_PQC_OK);
    }
    CHECK(memcmp(signature_a, signature_b, sizeof(signature_a)) == 0);
    free(keygen_storage);
    free(sign_storage);
    return 0;
}

static int test_suite(uint16_t suite)
{
    const size_t payload_size = 256u * 1024u + 17u;
    const char context[] = "BBP envelope test context";
    uint8_t seed[32];
    uint8_t ed_seed[32];
    uint8_t random[BBP_PQC_MLDSA_RANDOM_SIZE];
    uint8_t *payload = NULL;
    uint8_t *envelope = NULL;
    uint8_t *ed_public = NULL;
    uint8_t *ed_secret = NULL;
    uint8_t *mldsa_public = NULL;
    uint8_t *mldsa_secret = NULL;
    uint8_t *keygen_storage = NULL;
    uint8_t *sign_storage = NULL;
    uint8_t *verify_storage = NULL;
    struct bbp_pqc_workspace keygen_workspace;
    struct bbp_pqc_workspace sign_workspace;
    struct bbp_pqc_workspace verify_workspace;
    struct bbp_pqc_envelope_view view;
    struct policy_context policy;
    size_t mldsa_algorithm = suite >= 257u ? (size_t)(suite - 256u) : suite;
    size_t envelope_size;
    size_t i;
    int status = 1;

    for (i = 0; i < sizeof(seed); ++i) {
        seed[i] = (uint8_t)(i * 13u + (unsigned int)suite);
        ed_seed[i] = (uint8_t)(i * 5u + 9u);
        random[i] = (uint8_t)(i * 3u + 1u);
    }
    payload = (uint8_t *)malloc(payload_size);
    if (payload == NULL)
        return 1;
    for (i = 0; i < payload_size; ++i)
        payload[i] = (uint8_t)((i * 17u + (i >> 8)) & 0xffu);
    envelope_size = bbp_pqc_envelope_size(
        suite, sizeof(context) - 1u, payload_size);
    if (envelope_size == 0)
        goto cleanup;
    envelope = (uint8_t *)malloc(envelope_size + 1u);
    mldsa_public = (uint8_t *)malloc(bbp_pqc_mldsa_public_key_size(
                                         (uint16_t)mldsa_algorithm));
    mldsa_secret = (uint8_t *)malloc(bbp_pqc_mldsa_secret_key_size(
                                         (uint16_t)mldsa_algorithm));
    if (envelope == NULL || mldsa_public == NULL || mldsa_secret == NULL)
        goto cleanup;

    keygen_storage = (uint8_t *)malloc(bbp_pqc_mldsa_keygen_workspace_size(
                                           (uint16_t)mldsa_algorithm));
    sign_storage = (uint8_t *)malloc(bbp_pqc_envelope_sign_workspace_size(suite));
    verify_storage = (uint8_t *)malloc(
        bbp_pqc_envelope_verify_workspace_size(suite));
    if (keygen_storage == NULL || sign_storage == NULL ||
        verify_storage == NULL)
        goto cleanup;
    keygen_workspace.data = keygen_storage;
    keygen_workspace.size = bbp_pqc_mldsa_keygen_workspace_size(
                                (uint16_t)mldsa_algorithm);
    sign_workspace.data = sign_storage;
    sign_workspace.size = bbp_pqc_envelope_sign_workspace_size(suite);
    verify_workspace.data = verify_storage;
    verify_workspace.size = bbp_pqc_envelope_verify_workspace_size(suite);

    if (bbp_pqc_mldsa_keypair_from_seed(
            (uint16_t)mldsa_algorithm, seed, mldsa_public,
            bbp_pqc_mldsa_public_key_size((uint16_t)mldsa_algorithm),
            mldsa_secret,
            bbp_pqc_mldsa_secret_key_size((uint16_t)mldsa_algorithm),
            &keygen_workspace) != BBP_PQC_OK)
        goto cleanup;

    memset(&policy, 0, sizeof(policy));
    policy.suite = suite;
    policy.rollback = 42;
    policy.payload = payload;
    policy.payload_size = payload_size;
    policy.check_key_ids = 1;
    if (bbp_pqc_envelope_key_id(
            (uint16_t)mldsa_algorithm, mldsa_public,
            bbp_pqc_mldsa_public_key_size((uint16_t)mldsa_algorithm),
            policy.expected_key_id[suite >= 257u ? 1 : 0]) != BBP_PQC_OK)
        goto cleanup;

    if (suite >= 257u) {
        ed_public = (uint8_t *)malloc(bbp_pqc_ed25519_public_key_size());
        ed_secret = (uint8_t *)malloc(bbp_pqc_ed25519_secret_key_size());
        if (ed_public == NULL || ed_secret == NULL)
            goto cleanup;
        if (bbp_pqc_ed25519_keypair_from_seed(ed_seed, ed_public,
                                               ed_secret) != BBP_PQC_OK)
            goto cleanup;
        if (bbp_pqc_envelope_key_id(BBP_PQC_ALG_ED25519, ed_public,
                                    bbp_pqc_ed25519_public_key_size(),
                                    policy.expected_key_id[0]) != BBP_PQC_OK)
            goto cleanup;
    }

    if (bbp_pqc_envelope_sign(
            suite,
            ed_public, suite >= 257u ? bbp_pqc_ed25519_public_key_size() : 0,
            ed_secret, suite >= 257u ? bbp_pqc_ed25519_secret_key_size() : 0,
            mldsa_public, bbp_pqc_mldsa_public_key_size(
                              (uint16_t)mldsa_algorithm),
            mldsa_secret, bbp_pqc_mldsa_secret_key_size(
                              (uint16_t)mldsa_algorithm),
            (const uint8_t *)context, sizeof(context) - 1u, 42,
            payload, payload_size, random,
            envelope, envelope_size, &sign_workspace) != BBP_PQC_OK)
        goto cleanup;
    if (bbp_pqc_envelope_verify(envelope, envelope_size, &verify_workspace,
                                accept_policy, &policy, &view) != BBP_PQC_OK)
        goto cleanup;
    if (bbp_pqc_envelope_verify_profile(
            envelope, envelope_size,
            (uint16_t)(suite >= 257u ? suite - 256u : suite + 256u),
            &verify_workspace, accept_policy, &policy,
            &view) != BBP_PQC_ERR_POLICY)
        goto cleanup;
    if (view.suite != suite || view.payload_size != payload_size ||
        view.rollback_index != 42 || view.context_size != sizeof(context) - 1u)
        goto cleanup;

    /* Any signed-byte mutation must be rejected, never downgraded. */
    envelope[envelope_size - 1u] ^= 1u;
    if (bbp_pqc_envelope_verify(envelope, envelope_size, &verify_workspace,
                                accept_policy, &policy,
                                &view) == BBP_PQC_OK)
        goto cleanup;
    envelope[envelope_size - 1u] ^= 1u;

    if (bbp_pqc_envelope_verify(envelope, envelope_size - 1u,
                                &verify_workspace, accept_policy, &policy,
                                &view) == BBP_PQC_OK)
        goto cleanup;
    if (bbp_pqc_envelope_verify(envelope, envelope_size + 1u,
                                &verify_workspace, accept_policy, &policy,
                                &view) == BBP_PQC_OK)
        goto cleanup;
    if (bbp_pqc_envelope_verify(envelope, envelope_size, &verify_workspace,
                                reject_policy, &policy,
                                &view) != BBP_PQC_ERR_POLICY)
        goto cleanup;
    if (bbp_pqc_envelope_verify(envelope, envelope_size, &verify_workspace,
                                accept_policy, &policy,
                                NULL) != BBP_PQC_ERR_NULL)
        goto cleanup;
    status = 0;

cleanup:
    free(payload);
    free(envelope);
    free(ed_public);
    free(ed_secret);
    free(mldsa_public);
    free(mldsa_secret);
    free(keygen_storage);
    free(sign_storage);
    free(verify_storage);
    return status;
}

int main(void)
{
    CHECK(test_mldsa_sign_parts() == 0);
    CHECK(test_suite(BBP_PQC_SUITE_ML_DSA_44) == 0);
    CHECK(test_suite(BBP_PQC_SUITE_ML_DSA_65) == 0);
    CHECK(test_suite(BBP_PQC_SUITE_ML_DSA_87) == 0);
    CHECK(test_suite(BBP_PQC_SUITE_ED25519_ML_DSA_65) == 0);
    CHECK(bbp_pqc_envelope_size(0, 0, 0) == 0);
    CHECK(bbp_pqc_envelope_size(BBP_PQC_SUITE_ML_DSA_65, 256, 0) == 0);
    CHECK(bbp_pqc_envelope_size(BBP_PQC_SUITE_ML_DSA_65, 0,
                                BBP_PQC_ENVELOPE_MAX_PAYLOAD + 1u) == 0);
    puts("pqc envelope: OK (ML-DSA suites, hybrid AND, malformed extents)");
    return 0;
}