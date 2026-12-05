/* SPDX-License-Identifier: BSD-3-Clause */
/* Versioned authenticated PQC envelope: wire parser and verification. */
#include <pqc/envelope.h>
#include <pqc/mldsa.h>
#include <pqc/ed25519.h>
#include <pqc/sha3.h>

#define ENVELOPE_MAX_KEYS 2u
#define ENVELOPE_MAX_SIGNATURES 2u

struct envelope_suite_desc {
    uint16_t suite;
    uint8_t key_count;
    uint8_t signature_count;
    uint16_t algorithm[2];
};

static const uint8_t envelope_magic[8] = {
    'B', 'B', 'P', '2', 'P', 'Q', 'C', 0
};

static const uint8_t key_id_domain[12] = {
    'B', 'B', 'P', '-', 'P', 'Q', 'C', '-', 'K', 'E', 'Y', 0
};

static uint16_t get16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t get64(const uint8_t *p)
{
    uint64_t value = 0;
    unsigned int i;
    for (i = 0; i < 8u; ++i)
        value |= (uint64_t)p[i] << (8u * i);
    return value;
}

static int bytes_equal(const uint8_t *a, const uint8_t *b, size_t size)
{
    uint8_t diff = 0;
    size_t i;
    for (i = 0; i < size; ++i)
        diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

static void bytes_zero(uint8_t *p, size_t size)
{
    size_t i;
    for (i = 0; i < size; ++i)
        p[i] = 0;
}

static int suite_describe(uint16_t suite, struct envelope_suite_desc *out)
{
    if (suite == BBP_PQC_SUITE_ML_DSA_44 ||
        suite == BBP_PQC_SUITE_ML_DSA_65 ||
        suite == BBP_PQC_SUITE_ML_DSA_87) {
        out->suite = suite;
        out->key_count = 1;
        out->signature_count = 1;
        out->algorithm[0] = suite;
        out->algorithm[1] = 0;
        return 1;
    }
    if (suite == BBP_PQC_SUITE_ED25519_ML_DSA_44 ||
        suite == BBP_PQC_SUITE_ED25519_ML_DSA_65 ||
        suite == BBP_PQC_SUITE_ED25519_ML_DSA_87) {
        out->suite = suite;
        out->key_count = 2;
        out->signature_count = 2;
        out->algorithm[0] = BBP_PQC_ALG_ED25519;
        out->algorithm[1] = (uint16_t)(suite - 256u);
        return 1;
    }
    return 0;
}

static size_t component_key_size(uint16_t algorithm)
{
    switch (algorithm) {
    case BBP_PQC_ALG_ML_DSA_44:
    case BBP_PQC_ALG_ML_DSA_65:
    case BBP_PQC_ALG_ML_DSA_87:
        return bbp_pqc_mldsa_public_key_size(algorithm);
    case BBP_PQC_ALG_ED25519:
        return bbp_pqc_ed25519_public_key_size();
    default:
        return 0;
    }
}

static size_t component_signature_size(uint16_t algorithm)
{
    switch (algorithm) {
    case BBP_PQC_ALG_ML_DSA_44:
    case BBP_PQC_ALG_ML_DSA_65:
    case BBP_PQC_ALG_ML_DSA_87:
        return bbp_pqc_mldsa_signature_size(algorithm);
    case BBP_PQC_ALG_ED25519:
        return bbp_pqc_ed25519_signature_size();
    default:
        return 0;
    }
}

static int size_add(size_t *total, size_t amount)
{
    if (*total > (size_t)-1 - amount)
        return 0;
    *total += amount;
    return 1;
}

static int suite_sizes(const struct envelope_suite_desc *desc,
                       size_t context_size, size_t payload_size,
                       size_t *key_bytes_out, size_t *signature_bytes_out,
                       size_t *total_out)
{
    size_t key_bytes = 0;
    size_t signature_bytes = 0;
    size_t total = BBP_PQC_ENVELOPE_HEADER_SIZE;
    size_t i;

    if (context_size > BBP_PQC_ENVELOPE_MAX_CONTEXT ||
        payload_size > BBP_PQC_ENVELOPE_MAX_PAYLOAD)
        return 0;
    if (!size_add(&total, (size_t)desc->key_count *
                           BBP_PQC_ENVELOPE_KEY_ENTRY_SIZE))
        return 0;
    for (i = 0; i < desc->key_count; ++i) {
        size_t size = component_key_size(desc->algorithm[i]);
        if (size == 0 || !size_add(&key_bytes, size))
            return 0;
    }
    if (!size_add(&total, key_bytes) ||
        !size_add(&total, context_size) ||
        !size_add(&total, payload_size) ||
        !size_add(&total, (size_t)desc->signature_count *
                           BBP_PQC_ENVELOPE_SIGNATURE_ENTRY_SIZE))
        return 0;
    for (i = 0; i < desc->signature_count; ++i) {
        size_t size = component_signature_size(desc->algorithm[i]);
        if (size == 0 || !size_add(&signature_bytes, size))
            return 0;
    }
    if (!size_add(&total, signature_bytes))
        return 0;
    *key_bytes_out = key_bytes;
    *signature_bytes_out = signature_bytes;
    *total_out = total;
    return 1;
}

size_t bbp_pqc_envelope_size(uint16_t suite, size_t context_size,
                             size_t payload_size)
{
    struct envelope_suite_desc desc;
    size_t key_bytes, signature_bytes, total;
    if (!suite_describe(suite, &desc))
        return 0;
    if (!suite_sizes(&desc, context_size, payload_size, &key_bytes,
                     &signature_bytes, &total))
        return 0;
    return total;
}

size_t bbp_pqc_envelope_verify_workspace_size(uint16_t suite)
{
    struct envelope_suite_desc desc;
    size_t required = 0;
    size_t i;
    if (!suite_describe(suite, &desc))
        return 0;
    for (i = 0; i < desc.key_count; ++i) {
        size_t size = 0;
        if (desc.algorithm[i] == BBP_PQC_ALG_ED25519)
            size = bbp_pqc_ed25519_verify_workspace_size();
        else
            size = bbp_pqc_mldsa_verify_workspace_size(desc.algorithm[i]);
        if (size == 0)
            return 0;
        if (size > required)
            required = size;
    }
    return required;
}

int bbp_pqc_envelope_key_id(uint16_t algorithm,
                            const uint8_t *public_key, size_t public_key_size,
                            uint8_t out[BBP_PQC_ENVELOPE_KEY_ID_SIZE])
{
    struct bbp_pqc_keccak_ctx ctx;
    uint8_t encoded[2];
    size_t expected = component_key_size(algorithm);

    if (out == (uint8_t *)0)
        return BBP_PQC_ERR_NULL;
    if (expected == 0)
        return BBP_PQC_ERR_ALGORITHM;
    if (public_key == (const uint8_t *)0)
        return BBP_PQC_ERR_NULL;
    if (public_key_size != expected)
        return BBP_PQC_ERR_LENGTH;

    encoded[0] = (uint8_t)(algorithm & 0xffu);
    encoded[1] = (uint8_t)(algorithm >> 8);
    bbp_pqc_sha3_256_init(&ctx);
    bbp_pqc_sha3_update(&ctx, key_id_domain, sizeof(key_id_domain));
    bbp_pqc_sha3_update(&ctx, encoded, sizeof(encoded));
    bbp_pqc_sha3_update(&ctx, public_key, public_key_size);
    bbp_pqc_sha3_256_final(&ctx, out);
    return BBP_PQC_OK;
}

int bbp_pqc_envelope_verify_profile(
    const uint8_t *envelope, size_t envelope_size,
    uint16_t expected_suite,
    struct bbp_pqc_workspace *workspace,
    bbp_pqc_envelope_policy_fn policy, void *policy_context,
    struct bbp_pqc_envelope_view *out)
{
    struct envelope_suite_desc desc;
    struct bbp_pqc_envelope_view candidate;
    struct bbp_pqc_message_part parts[2];
    size_t key_directory_end;
    size_t context_offset;
    size_t payload_offset;
    size_t signature_directory_offset;
    size_t signature_directory_end;
    size_t expected_key_data;
    size_t expected_signature_data;
    size_t context_size;
    size_t payload_size;
    uint64_t payload_size_raw;
    size_t key_bytes, signature_bytes, expected_total;
    size_t workspace_required;
    size_t i;

    if (envelope == (const uint8_t *)0 ||
        workspace == (struct bbp_pqc_workspace *)0 ||
        policy == (bbp_pqc_envelope_policy_fn)0 ||
        out == (struct bbp_pqc_envelope_view *)0)
        return BBP_PQC_ERR_NULL;
    bytes_zero((uint8_t *)&candidate, sizeof(candidate));
    if (envelope_size < BBP_PQC_ENVELOPE_HEADER_SIZE)
        return BBP_PQC_ERR_FORMAT;
    if (!bytes_equal(envelope, envelope_magic, sizeof(envelope_magic)))
        return BBP_PQC_ERR_FORMAT;
    if (get16(envelope + 8) != BBP_PQC_ENVELOPE_VERSION ||
        get16(envelope + 10) != BBP_PQC_ENVELOPE_HEADER_SIZE)
        return BBP_PQC_ERR_FORMAT;
    if (!suite_describe(get16(envelope + 12), &desc))
        return BBP_PQC_ERR_ALGORITHM;
    if (expected_suite != 0 && desc.suite != expected_suite)
        return BBP_PQC_ERR_POLICY;
    if (envelope[14] != desc.key_count ||
        envelope[15] != desc.signature_count)
        return BBP_PQC_ERR_FORMAT;
    if (get32(envelope + 16) != 0 || get16(envelope + 22) != 0)
        return BBP_PQC_ERR_FORMAT;
    if (get64(envelope + 56) != (uint64_t)envelope_size)
        return BBP_PQC_ERR_FORMAT;
    context_size = get16(envelope + 20);
    payload_size_raw = get64(envelope + 32);
    if (context_size > BBP_PQC_ENVELOPE_MAX_CONTEXT ||
        payload_size_raw > BBP_PQC_ENVELOPE_MAX_PAYLOAD)
        return BBP_PQC_ERR_LIMIT;
    if (payload_size_raw > (uint64_t)(size_t)-1)
        return BBP_PQC_ERR_LIMIT;
    payload_size = (size_t)payload_size_raw;
    if (!suite_sizes(&desc, context_size, payload_size, &key_bytes,
                     &signature_bytes, &expected_total))
        return BBP_PQC_ERR_FORMAT;
    if (expected_total != envelope_size)
        return BBP_PQC_ERR_FORMAT;

    if (get32(envelope + 40) != BBP_PQC_ENVELOPE_HEADER_SIZE)
        return BBP_PQC_ERR_FORMAT;
    key_directory_end = BBP_PQC_ENVELOPE_HEADER_SIZE +
        (size_t)desc.key_count * BBP_PQC_ENVELOPE_KEY_ENTRY_SIZE;
    if (key_directory_end > envelope_size)
        return BBP_PQC_ERR_FORMAT;

    for (i = 0; i < desc.key_count; ++i)
        candidate.keys[i].key_id = (const uint8_t *)0;

    expected_key_data = key_directory_end;
    for (i = 0; i < desc.key_count; ++i) {
        const uint8_t *entry = envelope + BBP_PQC_ENVELOPE_HEADER_SIZE +
                               i * BBP_PQC_ENVELOPE_KEY_ENTRY_SIZE;
        uint16_t algorithm = get16(entry);
        size_t key_offset = get32(entry + 4);
        size_t key_size = get32(entry + 8);
        size_t expected_size = component_key_size(desc.algorithm[i]);
        uint8_t computed_id[BBP_PQC_ENVELOPE_KEY_ID_SIZE];
        int id_status;

        if (algorithm != desc.algorithm[i] || get16(entry + 2) != 0 ||
            get32(entry + 12) != 0 || expected_size == 0 ||
            key_offset != expected_key_data || key_size != expected_size ||
            key_size > envelope_size - key_offset)
            return BBP_PQC_ERR_FORMAT;
        id_status = bbp_pqc_envelope_key_id(algorithm,
                                             envelope + key_offset, key_size,
                                             computed_id);
        if (id_status != BBP_PQC_OK)
            return id_status;
        if (!bytes_equal(computed_id, entry + 16,
                         BBP_PQC_ENVELOPE_KEY_ID_SIZE))
            return BBP_PQC_ERR_FORMAT;
        candidate.keys[i].algorithm = algorithm;
        candidate.keys[i].public_key = envelope + key_offset;
        candidate.keys[i].public_key_size = key_size;
        candidate.keys[i].key_id = entry + 16;
        expected_key_data += key_size;
    }
    candidate.key_count = desc.key_count;

    context_offset = get32(envelope + 48);
    payload_offset = get32(envelope + 52);
    signature_directory_offset = get32(envelope + 44);
    if (context_offset != expected_key_data ||
        context_offset > envelope_size ||
        context_size > envelope_size - context_offset)
        return BBP_PQC_ERR_FORMAT;
    if (payload_offset != context_offset + context_size ||
        payload_offset > envelope_size ||
        payload_size > envelope_size - payload_offset)
        return BBP_PQC_ERR_FORMAT;
    if (signature_directory_offset != payload_offset + payload_size ||
        signature_directory_offset > envelope_size)
        return BBP_PQC_ERR_FORMAT;
    signature_directory_end = signature_directory_offset +
        (size_t)desc.signature_count *
        BBP_PQC_ENVELOPE_SIGNATURE_ENTRY_SIZE;
    if (signature_directory_end < signature_directory_offset ||
        signature_directory_end > envelope_size)
        return BBP_PQC_ERR_FORMAT;

    expected_signature_data = signature_directory_end;
    for (i = 0; i < desc.signature_count; ++i) {
        const uint8_t *entry = envelope + signature_directory_offset +
                               i * BBP_PQC_ENVELOPE_SIGNATURE_ENTRY_SIZE;
        uint16_t algorithm = get16(entry);
        size_t signature_offset = get32(entry + 4);
        size_t signature_size = get32(entry + 8);
        size_t expected_size = component_signature_size(desc.algorithm[i]);

        if (algorithm != desc.algorithm[i] || get16(entry + 2) != 0 ||
            get32(entry + 12) != 0 || expected_size == 0 ||
            signature_offset != expected_signature_data ||
            signature_size != expected_size ||
            signature_size > envelope_size - signature_offset)
            return BBP_PQC_ERR_FORMAT;
        expected_signature_data += signature_size;
    }
    if (expected_signature_data != envelope_size)
        return BBP_PQC_ERR_FORMAT;

    workspace_required = bbp_pqc_envelope_verify_workspace_size(desc.suite);
    if (workspace_required == 0)
        return BBP_PQC_ERR_ALGORITHM;
    if (workspace->data == (uint8_t *)0 ||
        workspace->size < workspace_required)
        return BBP_PQC_ERR_WORKSPACE;

    parts[0].data = envelope;
    parts[0].size = signature_directory_offset;
    parts[1].data = envelope + signature_directory_offset;
    parts[1].size = signature_directory_end - signature_directory_offset;

    for (i = 0; i < desc.signature_count; ++i) {
        const uint8_t *entry = envelope + signature_directory_offset +
                               i * BBP_PQC_ENVELOPE_SIGNATURE_ENTRY_SIZE;
        size_t signature_offset = get32(entry + 4);
        size_t signature_size = get32(entry + 8);
        const uint8_t *public_key = candidate.keys[i].public_key;
        size_t public_key_size = candidate.keys[i].public_key_size;
        int status;

        if (desc.algorithm[i] == BBP_PQC_ALG_ED25519) {
            status = bbp_pqc_ed25519_verify_parts(
                public_key, parts, 2, envelope + signature_offset, workspace);
        } else {
            status = bbp_pqc_mldsa_verify_parts(
                desc.algorithm[i], public_key, public_key_size,
                envelope + context_offset, context_size,
                parts, 2, envelope + signature_offset, signature_size,
                workspace);
        }
        if (status != BBP_PQC_OK)
            return status;
    }

    candidate.suite = desc.suite;
    candidate.rollback_index = get64(envelope + 24);
    candidate.context = envelope + context_offset;
    candidate.context_size = context_size;
    candidate.payload = envelope + payload_offset;
    candidate.payload_size = payload_size;
    candidate.envelope = envelope;
    candidate.envelope_size = envelope_size;
    if (!policy(policy_context, &candidate))
        return BBP_PQC_ERR_POLICY;
    *out = candidate;
    return BBP_PQC_OK;
}

int bbp_pqc_envelope_verify(
    const uint8_t *envelope, size_t envelope_size,
    struct bbp_pqc_workspace *workspace,
    bbp_pqc_envelope_policy_fn policy, void *policy_context,
    struct bbp_pqc_envelope_view *out)
{
    return bbp_pqc_envelope_verify_profile(
        envelope, envelope_size, 0, workspace, policy, policy_context, out);
}