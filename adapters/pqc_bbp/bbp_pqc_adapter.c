/* SPDX-License-Identifier: BSD-3-Clause */
#include "bbp_pqc_adapter.h"

struct adapter_policy_context {
    const uint8_t *evidence;
    size_t evidence_size;
    bbp_pqc_envelope_policy_fn key_policy;
    void *key_policy_context;
};

static int bytes_equal(const uint8_t *a, const uint8_t *b, size_t size)
{
    uint8_t diff = 0;
    size_t i;
    for (i = 0; i < size; ++i)
        diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

static int adapter_policy(void *opaque,
                          const struct bbp_pqc_envelope_view *view)
{
    const struct adapter_policy_context *context =
        (const struct adapter_policy_context *)opaque;
    if (!context->key_policy(context->key_policy_context, view))
        return 0;
    if (view->payload_size != context->evidence_size)
        return 0;
    if (view->payload_size == 0)
        return 1;
    return bytes_equal(view->payload, context->evidence,
                       context->evidence_size);
}

int bbp_pqc_adapter_verify_evidence_profile(
    const uint8_t *envelope, size_t envelope_size,
    const uint8_t *expected_evidence, size_t expected_evidence_size,
    uint16_t expected_suite,
    struct bbp_pqc_workspace *workspace,
    bbp_pqc_envelope_policy_fn key_policy, void *key_policy_context,
    struct bbp_pqc_envelope_view *out)
{
    struct adapter_policy_context context;

    if (key_policy == (bbp_pqc_envelope_policy_fn)0 ||
        workspace == (struct bbp_pqc_workspace *)0 ||
        out == (struct bbp_pqc_envelope_view *)0)
        return BBP_PQC_ERR_NULL;
    if (expected_evidence == (const uint8_t *)0 && expected_evidence_size != 0)
        return BBP_PQC_ERR_NULL;
    context.evidence = expected_evidence;
    context.evidence_size = expected_evidence_size;
    context.key_policy = key_policy;
    context.key_policy_context = key_policy_context;
    return bbp_pqc_envelope_verify_profile(envelope, envelope_size,
                                       expected_suite, workspace,
                                       adapter_policy, &context, out);
}

int bbp_pqc_adapter_verify_evidence(
    const uint8_t *envelope, size_t envelope_size,
    const uint8_t *expected_evidence, size_t expected_evidence_size,
    struct bbp_pqc_workspace *workspace,
    bbp_pqc_envelope_policy_fn key_policy, void *key_policy_context,
    struct bbp_pqc_envelope_view *out)
{
    return bbp_pqc_adapter_verify_evidence_profile(
        envelope, envelope_size, expected_evidence, expected_evidence_size,
        0, workspace, key_policy, key_policy_context, out);
}