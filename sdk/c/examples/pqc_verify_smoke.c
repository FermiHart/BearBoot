/* Hosted verify-only PQC envelope and BBP adapter conformance smoke.
 *
 * The embedded envelope was produced by the host signing API.  This program
 * compiles against the verify-only SDK surface only: no signing translation
 * unit and no private key is needed to run it. */
#include <pqc/ed25519.h>
#include <pqc/envelope.h>
#include <pqc/mldsa.h>
#include <pqc/pqc.h>

#include "bbp_pqc_adapter.h"
#include "pqc_verify_smoke_vector.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct smoke_policy {
    const uint8_t *key_id;
    uint64_t minimum_rollback;
};

static int smoke_policy(void *opaque,
                        const struct bbp_pqc_envelope_view *view)
{
    const struct smoke_policy *policy =
        (const struct smoke_policy *)opaque;

    if (view->key_count != 1u)
        return 0;
    if (view->keys[0].algorithm != BBP_PQC_ALG_ML_DSA_44)
        return 0;
    if (view->rollback_index < policy->minimum_rollback)
        return 0;
    if (view->context_size != sizeof(BBP_SDK_PQC_SMOKE_CONTEXT) - 1u)
        return 0;
    if (memcmp(view->context, BBP_SDK_PQC_SMOKE_CONTEXT,
               view->context_size) != 0)
        return 0;
    if (memcmp(view->keys[0].key_id, policy->key_id,
               BBP_PQC_ENVELOPE_KEY_ID_SIZE) != 0)
        return 0;
    return 1;
}

static int view_matches_fixture(const struct bbp_pqc_envelope_view *view)
{
    if (view->suite != BBP_PQC_SUITE_ML_DSA_44)
        return 0;
    if (view->rollback_index != BBP_SDK_PQC_SMOKE_ROLLBACK)
        return 0;
    if (view->payload_size != sizeof(BBP_SDK_PQC_SMOKE_PAYLOAD) - 1u)
        return 0;
    if (memcmp(view->payload, BBP_SDK_PQC_SMOKE_PAYLOAD,
               view->payload_size) != 0)
        return 0;
    return 1;
}

int main(void)
{
    static const size_t envelope_size =
        sizeof(bbp_sdk_pqc_smoke_envelope);
    static const size_t payload_size =
        sizeof(BBP_SDK_PQC_SMOKE_PAYLOAD) - 1u;
    uint8_t tampered[sizeof(bbp_sdk_pqc_smoke_envelope)];
    uint8_t extended[sizeof(bbp_sdk_pqc_smoke_envelope) + 1u];
    struct bbp_pqc_envelope_view view;
    struct bbp_pqc_workspace workspace;
    struct smoke_policy policy;
    size_t workspace_size;
    uint8_t *workspace_data;
    int failures = 0;
    int status;

#define CHECK(expression) do { \
    if (!(expression)) { \
        fprintf(stderr, "BBP PQC smoke check failed at line %d: %s\n", \
                __LINE__, #expression); \
        ++failures; \
    } \
} while (0)

    workspace_size = bbp_pqc_envelope_verify_workspace_size(
        BBP_PQC_SUITE_ML_DSA_44);
    CHECK(workspace_size != 0u);
    if (workspace_size == 0u)
        return 1;
    workspace_data = (uint8_t *)malloc(workspace_size);
    CHECK(workspace_data != NULL);
    if (workspace_data == NULL)
        return 1;
    workspace.data = workspace_data;
    workspace.size = workspace_size;
    policy.key_id = bbp_sdk_pqc_smoke_key_id;
    policy.minimum_rollback = BBP_SDK_PQC_SMOKE_ROLLBACK;

    memset(&view, 0, sizeof(view));
    status = bbp_pqc_envelope_verify(
        bbp_sdk_pqc_smoke_envelope, envelope_size, &workspace,
        smoke_policy, &policy, &view);
    CHECK(status == BBP_PQC_OK);
    if (status == BBP_PQC_OK)
        CHECK(view_matches_fixture(&view));

    memset(&view, 0, sizeof(view));
    status = bbp_pqc_adapter_verify_evidence(
        bbp_sdk_pqc_smoke_envelope, envelope_size,
        (const uint8_t *)BBP_SDK_PQC_SMOKE_PAYLOAD, payload_size,
        &workspace, smoke_policy, &policy, &view);
    CHECK(status == BBP_PQC_OK);
    if (status == BBP_PQC_OK)
        CHECK(view_matches_fixture(&view));

    memset(&view, 0, sizeof(view));
    status = bbp_pqc_adapter_verify_evidence(
        bbp_sdk_pqc_smoke_envelope, envelope_size,
        (const uint8_t *)BBP_SDK_PQC_SMOKE_PAYLOAD, payload_size - 1u,
        &workspace, smoke_policy, &policy, &view);
    CHECK(status == BBP_PQC_ERR_POLICY);

    memcpy(tampered, bbp_sdk_pqc_smoke_envelope,
           sizeof(bbp_sdk_pqc_smoke_envelope));
    tampered[sizeof(tampered) - 1u] ^= 1u;
    memset(&view, 0, sizeof(view));
    status = bbp_pqc_envelope_verify(tampered, sizeof(tampered), &workspace,
                                     smoke_policy, &policy, &view);
    CHECK(status != BBP_PQC_OK);

    memcpy(extended, bbp_sdk_pqc_smoke_envelope,
           sizeof(bbp_sdk_pqc_smoke_envelope));
    extended[sizeof(bbp_sdk_pqc_smoke_envelope)] = 0u;
    memset(&view, 0, sizeof(view));
    status = bbp_pqc_envelope_verify(extended, sizeof(extended), &workspace,
                                     smoke_policy, &policy, &view);
    CHECK(status == BBP_PQC_ERR_FORMAT);

    memset(&view, 0, sizeof(view));
    status = bbp_pqc_envelope_verify(
        bbp_sdk_pqc_smoke_envelope, envelope_size - 1u, &workspace,
        smoke_policy, &policy, &view);
    CHECK(status == BBP_PQC_ERR_FORMAT);

    policy.minimum_rollback = BBP_SDK_PQC_SMOKE_ROLLBACK + 1u;
    memset(&view, 0, sizeof(view));
    status = bbp_pqc_envelope_verify(
        bbp_sdk_pqc_smoke_envelope, envelope_size, &workspace,
        smoke_policy, &policy, &view);
    CHECK(status == BBP_PQC_ERR_POLICY);
    policy.minimum_rollback = BBP_SDK_PQC_SMOKE_ROLLBACK;

    workspace.size = workspace_size - 1u;
    memset(&view, 0, sizeof(view));
    status = bbp_pqc_envelope_verify(
        bbp_sdk_pqc_smoke_envelope, envelope_size, &workspace,
        smoke_policy, &policy, &view);
    CHECK(status == BBP_PQC_ERR_WORKSPACE);
    workspace.size = workspace_size;

    free(workspace_data);
    if (failures != 0) {
        fprintf(stderr, "BBP PQC verify/envelope smoke: FAIL (%d checks)\n",
                failures);
        return 1;
    }
    puts("BBP PQC verify/envelope smoke: PASS");
    return 0;
}