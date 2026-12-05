/* SPDX-License-Identifier: BSD-3-Clause */
/* BBP integration adapter: bind a PQC envelope to the exact evidence stream
 * produced by a consumer that has already validated its boot handoff. */
#ifndef BBP_PQC_ADAPTER_H
#define BBP_PQC_ADAPTER_H

#include <stddef.h>
#include <stdint.h>
#include <pqc/envelope.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Verify the envelope and require its payload to equal the caller's canonical
 * BBP evidence stream byte-for-byte. key_policy is mandatory and runs only
 * after all envelope signatures. This function does not parse BBP tags; the
 * caller obtains expected_evidence from bbp_evidence() after bbp_init_bounded()
 * has accepted the handoff. */
int bbp_pqc_adapter_verify_evidence(
    const uint8_t *envelope, size_t envelope_size,
    const uint8_t *expected_evidence, size_t expected_evidence_size,
    struct bbp_pqc_workspace *workspace,
    bbp_pqc_envelope_policy_fn key_policy, void *key_policy_context,
    struct bbp_pqc_envelope_view *out);

/* Profile-pinned form. expected_suite must match exactly; production
 * integrations should use it to prevent a hybrid deployment from accepting a
 * pure-ML-DSA envelope. */
int bbp_pqc_adapter_verify_evidence_profile(
    const uint8_t *envelope, size_t envelope_size,
    const uint8_t *expected_evidence, size_t expected_evidence_size,
    uint16_t expected_suite,
    struct bbp_pqc_workspace *workspace,
    bbp_pqc_envelope_policy_fn key_policy, void *key_policy_context,
    struct bbp_pqc_envelope_view *out);

#ifdef __cplusplus
}
#endif

#endif /* BBP_PQC_ADAPTER_H */