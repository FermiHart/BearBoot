/* SPDX-License-Identifier: BSD-3-Clause */
/* Host-side signing for the versioned authenticated PQC envelope. */
#include <pqc/envelope.h>
#include <pqc/mldsa.h>
#include <pqc/mldsa_sign.h>
#include <pqc/ed25519.h>

struct envelope_suite_desc {
    uint16_t suite;
    uint8_t key_count;
    uint8_t signature_count;
    uint16_t algorithm[2];
};

static const uint8_t envelope_magic[8] = {
    'B', 'B', 'P', '2', 'P', 'Q', 'C', 0
};

static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void put16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
}

static void put32(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
    p[2] = (uint8_t)(value >> 16);
    p[3] = (uint8_t)(value >> 24);
}

static void put64(uint8_t *p, uint64_t value)
{
    unsigned int i;
    for (i = 0; i < 8u; ++i)
        p[i] = (uint8_t)(value >> (8u * i));
}

static void bytes_zero(uint8_t *p, size_t size)
{
    size_t i;
    for (i = 0; i < size; ++i)
        p[i] = 0;
}

static void bytes_copy(uint8_t *destination, const uint8_t *source, size_t size)
{
    size_t i;
    for (i = 0; i < size; ++i)
        destination[i] = source[i];
}

static int ranges_overlap(const uint8_t *a, size_t a_size,
                          const uint8_t *b, size_t b_size)
{
    uintptr_t a_start, a_end, b_start, b_end;
    if (a_size == 0 || b_size == 0)
        return 0;
    a_start = (uintptr_t)a;
    b_start = (uintptr_t)b;
    if ((const uint8_t *)(uintptr_t)a_start != a ||
        (const uint8_t *)(uintptr_t)b_start != b)
        return 1;
    if (a_size > (uintptr_t)-1 - a_start ||
        b_size > (uintptr_t)-1 - b_start)
        return 1;
    a_end = a_start + a_size;
    b_end = b_start + b_size;
    return a_start < b_end && b_start < a_end;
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

static size_t component_secret_size(uint16_t algorithm)
{
    switch (algorithm) {
    case BBP_PQC_ALG_ML_DSA_44:
    case BBP_PQC_ALG_ML_DSA_65:
    case BBP_PQC_ALG_ML_DSA_87:
        return bbp_pqc_mldsa_secret_key_size(algorithm);
    case BBP_PQC_ALG_ED25519:
        return bbp_pqc_ed25519_secret_key_size();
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

static int suite_layout(const struct envelope_suite_desc *desc,
                        size_t context_size, size_t payload_size,
                        size_t *total_out)
{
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
        if (size == 0 || !size_add(&total, size))
            return 0;
    }
    if (!size_add(&total, context_size) ||
        !size_add(&total, payload_size) ||
        !size_add(&total, (size_t)desc->signature_count *
                           BBP_PQC_ENVELOPE_SIGNATURE_ENTRY_SIZE))
        return 0;
    for (i = 0; i < desc->signature_count; ++i) {
        size_t size = component_signature_size(desc->algorithm[i]);
        if (size == 0 || !size_add(&total, size))
            return 0;
    }
    *total_out = total;
    return 1;
}

size_t bbp_pqc_envelope_sign_workspace_size(uint16_t suite)
{
    struct envelope_suite_desc desc;
    size_t required = 0;
    size_t i;
    if (!suite_describe(suite, &desc))
        return 0;
    for (i = 0; i < desc.key_count; ++i) {
        size_t size;
        if (desc.algorithm[i] == BBP_PQC_ALG_ED25519)
            size = bbp_pqc_ed25519_sign_workspace_size();
        else
            size = bbp_pqc_mldsa_sign_workspace_size(desc.algorithm[i]);
        if (size == 0)
            return 0;
        if (size > required)
            required = size;
    }
    return required;
}

int bbp_pqc_envelope_sign(
    uint16_t suite,
    const uint8_t *ed25519_public_key, size_t ed25519_public_key_size,
    const uint8_t *ed25519_secret_key, size_t ed25519_secret_key_size,
    const uint8_t *mldsa_public_key, size_t mldsa_public_key_size,
    const uint8_t *mldsa_secret_key, size_t mldsa_secret_key_size,
    const uint8_t *context, size_t context_size,
    uint64_t rollback_index,
    const uint8_t *payload, size_t payload_size,
    const uint8_t random_input[BBP_PQC_MLDSA_RANDOM_SIZE],
    uint8_t *out, size_t out_size,
    struct bbp_pqc_workspace *workspace)
{
    struct envelope_suite_desc desc;
    struct bbp_pqc_message_part parts[2];
    size_t key_directory_end;
    size_t key_data_offset;
    size_t context_offset;
    size_t payload_offset;
    size_t signature_directory_offset;
    size_t signature_directory_end;
    size_t signature_data_offset;
    size_t total_size;
    size_t workspace_required;
    size_t i;

    if (!suite_describe(suite, &desc))
        return BBP_PQC_ERR_ALGORITHM;
    if (context == (const uint8_t *)0 && context_size != 0)
        return BBP_PQC_ERR_NULL;
    if (payload == (const uint8_t *)0 && payload_size != 0)
        return BBP_PQC_ERR_NULL;
    if (random_input == (const uint8_t *)0 ||
        out == (uint8_t *)0 ||
        workspace == (struct bbp_pqc_workspace *)0)
        return BBP_PQC_ERR_NULL;
    if (!suite_layout(&desc, context_size, payload_size, &total_size))
        return BBP_PQC_ERR_LIMIT;
    if (out_size < total_size)
        return BBP_PQC_ERR_LENGTH;
    if (ranges_overlap(out, total_size, context, context_size) ||
        ranges_overlap(out, total_size, payload, payload_size) ||
        ranges_overlap(out, total_size, random_input,
                       BBP_PQC_MLDSA_RANDOM_SIZE) ||
        ranges_overlap(out, total_size, ed25519_public_key,
                       ed25519_public_key_size) ||
        ranges_overlap(out, total_size, ed25519_secret_key,
                       ed25519_secret_key_size) ||
        ranges_overlap(out, total_size, mldsa_public_key,
                       mldsa_public_key_size) ||
        ranges_overlap(out, total_size, mldsa_secret_key,
                       mldsa_secret_key_size))
        return BBP_PQC_ERR_FORMAT;

    workspace_required = bbp_pqc_envelope_sign_workspace_size(suite);
    if (workspace_required == 0)
        return BBP_PQC_ERR_ALGORITHM;
    if (workspace->data == (uint8_t *)0 ||
        workspace->size < workspace_required)
        return BBP_PQC_ERR_WORKSPACE;
    if (ranges_overlap(out, total_size, workspace->data, workspace->size) ||
        ranges_overlap(workspace->data, workspace->size,
                       context, context_size) ||
        ranges_overlap(workspace->data, workspace->size,
                       payload, payload_size) ||
        ranges_overlap(workspace->data, workspace->size, random_input,
                       BBP_PQC_MLDSA_RANDOM_SIZE) ||
        ranges_overlap(workspace->data, workspace->size,
                       ed25519_public_key, ed25519_public_key_size) ||
        ranges_overlap(workspace->data, workspace->size,
                       ed25519_secret_key, ed25519_secret_key_size) ||
        ranges_overlap(workspace->data, workspace->size,
                       mldsa_public_key, mldsa_public_key_size) ||
        ranges_overlap(workspace->data, workspace->size,
                       mldsa_secret_key, mldsa_secret_key_size))
        return BBP_PQC_ERR_FORMAT;

    if (desc.key_count == 1) {
        if (ed25519_public_key != (const uint8_t *)0 ||
            ed25519_secret_key != (const uint8_t *)0 ||
            ed25519_public_key_size != 0 || ed25519_secret_key_size != 0 ||
            mldsa_public_key == (const uint8_t *)0 ||
            mldsa_secret_key == (const uint8_t *)0 ||
            mldsa_public_key_size != component_key_size(desc.algorithm[0]) ||
            mldsa_secret_key_size != component_secret_size(desc.algorithm[0]))
            return BBP_PQC_ERR_LENGTH;
    } else {
        if (ed25519_public_key == (const uint8_t *)0 ||
            ed25519_secret_key == (const uint8_t *)0 ||
            mldsa_public_key == (const uint8_t *)0 ||
            mldsa_secret_key == (const uint8_t *)0 ||
            ed25519_public_key_size !=
                component_key_size(BBP_PQC_ALG_ED25519) ||
            ed25519_secret_key_size !=
                component_secret_size(BBP_PQC_ALG_ED25519) ||
            mldsa_public_key_size != component_key_size(desc.algorithm[1]) ||
            mldsa_secret_key_size != component_secret_size(desc.algorithm[1]))
            return BBP_PQC_ERR_LENGTH;
    }

    key_directory_end = BBP_PQC_ENVELOPE_HEADER_SIZE +
        (size_t)desc.key_count * BBP_PQC_ENVELOPE_KEY_ENTRY_SIZE;
    key_data_offset = key_directory_end;
    context_offset = key_data_offset;
    for (i = 0; i < desc.key_count; ++i)
        context_offset += component_key_size(desc.algorithm[i]);
    payload_offset = context_offset + context_size;
    signature_directory_offset = payload_offset + payload_size;
    signature_directory_end = signature_directory_offset +
        (size_t)desc.signature_count *
        BBP_PQC_ENVELOPE_SIGNATURE_ENTRY_SIZE;
    signature_data_offset = signature_directory_end;

    bytes_zero(out, total_size);
    bytes_copy(out, envelope_magic, sizeof(envelope_magic));
    put16(out + 8, BBP_PQC_ENVELOPE_VERSION);
    put16(out + 10, BBP_PQC_ENVELOPE_HEADER_SIZE);
    put16(out + 12, suite);
    out[14] = desc.key_count;
    out[15] = desc.signature_count;
    put32(out + 16, 0);
    put16(out + 20, (uint16_t)context_size);
    put16(out + 22, 0);
    put64(out + 24, rollback_index);
    put64(out + 32, (uint64_t)payload_size);
    put32(out + 40, BBP_PQC_ENVELOPE_HEADER_SIZE);
    put32(out + 44, (uint32_t)signature_directory_offset);
    put32(out + 48, (uint32_t)context_offset);
    put32(out + 52, (uint32_t)payload_offset);
    put64(out + 56, (uint64_t)total_size);

    for (i = 0; i < desc.key_count; ++i) {
        uint8_t *entry = out + BBP_PQC_ENVELOPE_HEADER_SIZE +
                         i * BBP_PQC_ENVELOPE_KEY_ENTRY_SIZE;
        const uint8_t *public_key = i == 0 && desc.key_count == 2
            ? ed25519_public_key : mldsa_public_key;
        size_t public_key_size = i == 0 && desc.key_count == 2
            ? ed25519_public_key_size : mldsa_public_key_size;
        uint8_t key_id[BBP_PQC_ENVELOPE_KEY_ID_SIZE];
        int status;

        if (desc.key_count == 1)
            public_key = mldsa_public_key;
        status = bbp_pqc_envelope_key_id(desc.algorithm[i], public_key,
                                         public_key_size, key_id);
        if (status != BBP_PQC_OK)
            return status;
        put16(entry, desc.algorithm[i]);
        put16(entry + 2, 0);
        put32(entry + 4, (uint32_t)key_data_offset);
        put32(entry + 8, (uint32_t)public_key_size);
        put32(entry + 12, 0);
        bytes_copy(entry + 16, key_id, sizeof(key_id));
        bytes_copy(out + key_data_offset, public_key, public_key_size);
        key_data_offset += public_key_size;
    }

    if (context_size != 0)
        bytes_copy(out + context_offset, context, context_size);
    if (payload_size != 0)
        bytes_copy(out + payload_offset, payload, payload_size);

    for (i = 0; i < desc.signature_count; ++i) {
        uint8_t *entry = out + signature_directory_offset +
                         i * BBP_PQC_ENVELOPE_SIGNATURE_ENTRY_SIZE;
        size_t signature_size = component_signature_size(desc.algorithm[i]);
        put16(entry, desc.algorithm[i]);
        put16(entry + 2, 0);
        put32(entry + 4, (uint32_t)signature_data_offset);
        put32(entry + 8, (uint32_t)signature_size);
        put32(entry + 12, 0);
        signature_data_offset += signature_size;
    }

    parts[0].data = out;
    parts[0].size = signature_directory_offset;
    parts[1].data = out + signature_directory_offset;
    parts[1].size = signature_directory_end - signature_directory_offset;

    for (i = 0; i < desc.signature_count; ++i) {
        const uint8_t *entry = out + signature_directory_offset +
                               i * BBP_PQC_ENVELOPE_SIGNATURE_ENTRY_SIZE;
        size_t signature_offset = get32(entry + 4);
        int status;

        if (desc.algorithm[i] == BBP_PQC_ALG_ED25519) {
            status = bbp_pqc_ed25519_sign_parts(
                ed25519_secret_key, parts, 2,
                out + signature_offset, workspace);
        } else {
            status = bbp_pqc_mldsa_sign_parts(
                desc.algorithm[i], mldsa_secret_key, mldsa_secret_key_size,
                context, context_size, parts, 2, random_input,
                out + signature_offset,
                component_signature_size(desc.algorithm[i]), workspace);
        }
        if (status != BBP_PQC_OK)
            return status;
    }
    return BBP_PQC_OK;
}