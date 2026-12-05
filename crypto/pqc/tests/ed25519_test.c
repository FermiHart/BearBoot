/* SPDX-License-Identifier: BSD-3-Clause */
#include <pqc/ed25519.h>
#include <pqc/pqc.h>

#include "ed25519_vectors.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_MESSAGE 2048u
#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "CHECK failed at line %d: %s\n", __LINE__, #expr); \
        return 1; \
    } \
} while (0)

union aligned_workspace {
    uint64_t alignment;
    uint8_t bytes[2048];
};

static const uint8_t ed25519_l_bytes_for_test[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
};

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int from_hex(uint8_t *out, size_t out_size, const char *hex)
{
    size_t i;
    if (strlen(hex) != out_size * 2u) return 0;
    for (i = 0; i < out_size; ++i) {
        int hi = hex_value(hex[i * 2u]);
        int lo = hex_value(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

static void set_noncanonical_p(uint8_t out[32])
{
    memset(out, 0xff, 32u);
    out[0] = 0xed;
    out[31] = 0x7f;
}

static void set_identity(uint8_t out[32])
{
    memset(out, 0, 32u);
    out[0] = 1;
}

static int check_vector(const struct ed25519_vector *v,
                        uint8_t *message)
{
    uint8_t seed[BBP_PQC_ED25519_SEED_SIZE];
    uint8_t expected_pk[BBP_PQC_ED25519_PUBLIC_KEY_SIZE];
    uint8_t expected_sig[BBP_PQC_ED25519_SIGNATURE_SIZE];
    uint8_t pk[BBP_PQC_ED25519_PUBLIC_KEY_SIZE];
    uint8_t sk[BBP_PQC_ED25519_SECRET_KEY_SIZE];
    uint8_t sig[BBP_PQC_ED25519_SIGNATURE_SIZE];
    uint8_t sig2[BBP_PQC_ED25519_SIGNATURE_SIZE];
    union aligned_workspace storage;
    struct bbp_pqc_workspace ws;
    struct bbp_pqc_message_part parts[4];
    size_t third;

    CHECK(v->message_size <= MAX_MESSAGE);
    CHECK(from_hex(seed, sizeof(seed), v->seed));
    CHECK(from_hex(expected_pk, sizeof(expected_pk), v->public_key));
    CHECK(from_hex(expected_sig, sizeof(expected_sig), v->signature));
    if (v->message_size != 0) {
        CHECK(from_hex(message, v->message_size, v->message));
    }

    CHECK(bbp_pqc_ed25519_keypair_from_seed(seed, pk, sk) == BBP_PQC_OK);
    CHECK(memcmp(pk, expected_pk, sizeof(pk)) == 0);
    CHECK(memcmp(sk, seed, BBP_PQC_ED25519_SEED_SIZE) == 0);
    CHECK(memcmp(sk + BBP_PQC_ED25519_SEED_SIZE, expected_pk,
                 BBP_PQC_ED25519_PUBLIC_KEY_SIZE) == 0);

    ws.data = storage.bytes;
    ws.size = bbp_pqc_ed25519_sign_workspace_size();
    CHECK(ws.size <= sizeof(storage.bytes));
    CHECK(bbp_pqc_ed25519_sign(sk, message, v->message_size,
                               sig, &ws) == BBP_PQC_OK);
    CHECK(memcmp(sig, expected_sig, sizeof(sig)) == 0);

    ws.size = bbp_pqc_ed25519_verify_workspace_size();
    CHECK(ws.size <= sizeof(storage.bytes));
    CHECK(bbp_pqc_ed25519_verify(expected_pk, message, v->message_size,
                                 expected_sig, &ws) == BBP_PQC_OK);

    /* Fragmented signing must be deterministic and identical. */
    third = v->message_size / 3u;
    parts[0].data = message;
    parts[0].size = 0;
    parts[1].data = message;
    parts[1].size = third;
    parts[2].data = message + third;
    parts[2].size = v->message_size - third;
    parts[3].data = message + v->message_size;
    parts[3].size = 0;
    ws.size = bbp_pqc_ed25519_sign_workspace_size();
    CHECK(bbp_pqc_ed25519_sign_parts(sk, parts, 4, sig2, &ws) == BBP_PQC_OK);
    CHECK(memcmp(sig, sig2, sizeof(sig)) == 0);
    ws.size = bbp_pqc_ed25519_verify_workspace_size();
    CHECK(bbp_pqc_ed25519_verify_parts(expected_pk, parts, 4,
                                       expected_sig, &ws) == BBP_PQC_OK);

    if (v->message_size != 0) {
        message[0] ^= 1u;
        CHECK(bbp_pqc_ed25519_verify(expected_pk, message, v->message_size,
                                     expected_sig, &ws) == BBP_PQC_ERR_VERIFY);
        message[0] ^= 1u;
    }
    return 0;
}

static int check_malformed(const struct ed25519_vector *v)
{
    uint8_t pk[BBP_PQC_ED25519_PUBLIC_KEY_SIZE];
    uint8_t sk[BBP_PQC_ED25519_SECRET_KEY_SIZE];
    uint8_t sig[BBP_PQC_ED25519_SIGNATURE_SIZE];
    uint8_t seed[BBP_PQC_ED25519_SEED_SIZE];
    union aligned_workspace storage;
    struct bbp_pqc_workspace ws;
    uint8_t message[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    size_t i;

    CHECK(from_hex(seed, sizeof(seed), v->seed));
    CHECK(from_hex(pk, sizeof(pk), v->public_key));
    CHECK(from_hex(sig, sizeof(sig), v->signature));
    CHECK(bbp_pqc_ed25519_keypair_from_seed(seed, pk, sk) == BBP_PQC_OK);

    ws.data = storage.bytes;
    ws.size = bbp_pqc_ed25519_verify_workspace_size();

    /* S >= L must be rejected as an encoding error. */
    memcpy(sig + 32u, ed25519_l_bytes_for_test, 32u);
    CHECK(bbp_pqc_ed25519_verify(pk, message, sizeof(message),
                                 sig, &ws) == BBP_PQC_ERR_ENCODING);
    CHECK(from_hex(sig, sizeof(sig), v->signature));

    /* Non-canonical y = p for R and for the public key. */
    set_noncanonical_p(sig);
    CHECK(bbp_pqc_ed25519_verify(pk, message, sizeof(message),
                                 sig, &ws) == BBP_PQC_ERR_ENCODING);
    CHECK(from_hex(sig, sizeof(sig), v->signature));
    set_noncanonical_p(pk);
    CHECK(bbp_pqc_ed25519_verify(pk, message, sizeof(message),
                                 sig, &ws) == BBP_PQC_ERR_ENCODING);
    CHECK(from_hex(pk, sizeof(pk), v->public_key));

    /* x = 0 with sign bit 1 has no valid decoding. */
    memset(sig, 0, 32u);
    sig[0] = 1;
    sig[31] = 0x80;
    CHECK(bbp_pqc_ed25519_verify(pk, message, sizeof(message),
                                 sig, &ws) == BBP_PQC_ERR_ENCODING);
    CHECK(from_hex(sig, sizeof(sig), v->signature));
    memset(pk, 0, 32u);
    pk[0] = 1;
    pk[31] = 0x80;
    CHECK(bbp_pqc_ed25519_verify(pk, message, sizeof(message),
                                 sig, &ws) == BBP_PQC_ERR_ENCODING);
    CHECK(from_hex(pk, sizeof(pk), v->public_key));

    /* Identity and other small-order encodings are valid points but not
     * acceptable verification keys or nonce commitments. */
    set_identity(sig);
    CHECK(bbp_pqc_ed25519_verify(pk, message, sizeof(message),
                                 sig, &ws) == BBP_PQC_ERR_VERIFY);
    CHECK(from_hex(sig, sizeof(sig), v->signature));
    set_identity(pk);
    CHECK(bbp_pqc_ed25519_verify(pk, message, sizeof(message),
                                 sig, &ws) == BBP_PQC_ERR_VERIFY);
    CHECK(from_hex(pk, sizeof(pk), v->public_key));

    memset(sig, 0, 32u); /* order-4 point, y = 0, sign = 0 */
    CHECK(bbp_pqc_ed25519_verify(pk, message, sizeof(message),
                                 sig, &ws) == BBP_PQC_ERR_VERIFY);
    CHECK(from_hex(sig, sizeof(sig), v->signature));

    /* Malformed signature bits must fail (not necessarily with one code). */
    for (i = 0; i < 64u; ++i) {
        sig[i] ^= 1u;
        CHECK(bbp_pqc_ed25519_verify(pk, message, sizeof(message),
                                     sig, &ws) != BBP_PQC_OK);
        sig[i] ^= 1u;
    }
    return 0;
}

static int check_roundtrip(void)
{
    uint8_t seed[BBP_PQC_ED25519_SEED_SIZE];
    uint8_t pk[BBP_PQC_ED25519_PUBLIC_KEY_SIZE];
    uint8_t sk[BBP_PQC_ED25519_SECRET_KEY_SIZE];
    uint8_t sig[BBP_PQC_ED25519_SIGNATURE_SIZE];
    uint8_t sig2[BBP_PQC_ED25519_SIGNATURE_SIZE];
    uint8_t message[256];
    struct bbp_pqc_message_part parts[2];
    union aligned_workspace storage;
    struct bbp_pqc_workspace ws;
    size_t splits[] = {0, 1, 2, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256};
    unsigned i;

    for (i = 0; i < sizeof(seed); ++i) seed[i] = (uint8_t)(i * 7u + 3u);
    for (i = 0; i < sizeof(message); ++i) message[i] = (uint8_t)(i * 11u);
    CHECK(bbp_pqc_ed25519_keypair_from_seed(seed, pk, sk) == BBP_PQC_OK);

    ws.data = storage.bytes;
    ws.size = bbp_pqc_ed25519_sign_workspace_size();
    CHECK(bbp_pqc_ed25519_sign(sk, message, sizeof(message),
                               sig, &ws) == BBP_PQC_OK);
    CHECK(bbp_pqc_ed25519_sign(sk, message, sizeof(message),
                               sig2, &ws) == BBP_PQC_OK);
    CHECK(memcmp(sig, sig2, sizeof(sig)) == 0);

    ws.size = bbp_pqc_ed25519_verify_workspace_size();
    CHECK(bbp_pqc_ed25519_verify(pk, message, sizeof(message),
                                 sig, &ws) == BBP_PQC_OK);

    for (i = 0; i < sizeof(splits) / sizeof(splits[0]); ++i) {
        size_t split = splits[i];
        parts[0].data = message;
        parts[0].size = split;
        parts[1].data = message + split;
        parts[1].size = sizeof(message) - split;
        ws.size = bbp_pqc_ed25519_sign_workspace_size();
        CHECK(bbp_pqc_ed25519_sign_parts(sk, parts, 2,
                                         sig2, &ws) == BBP_PQC_OK);
        CHECK(memcmp(sig, sig2, sizeof(sig)) == 0);
        ws.size = bbp_pqc_ed25519_verify_workspace_size();
        CHECK(bbp_pqc_ed25519_verify_parts(pk, parts, 2,
                                           sig, &ws) == BBP_PQC_OK);
    }

    /* Empty fragments are legal and preserve the byte string. */
    parts[0].data = (const uint8_t *)0;
    parts[0].size = 0;
    parts[1].data = (const uint8_t *)0;
    parts[1].size = 0;
    ws.size = bbp_pqc_ed25519_verify_workspace_size();
    CHECK(bbp_pqc_ed25519_verify_parts(pk, parts, 2, sig, &ws) != BBP_PQC_OK);
    ws.size = bbp_pqc_ed25519_sign_workspace_size();
    CHECK(bbp_pqc_ed25519_sign_parts(sk, parts, 2, sig2, &ws) == BBP_PQC_OK);
    ws.size = bbp_pqc_ed25519_verify_workspace_size();
    CHECK(bbp_pqc_ed25519_verify_parts(pk, (const struct bbp_pqc_message_part *)0,
                                       0, sig2, &ws) == BBP_PQC_OK);

    message[0] ^= 0x80u;
    ws.size = bbp_pqc_ed25519_verify_workspace_size();
    CHECK(bbp_pqc_ed25519_verify(pk, message, sizeof(message),
                                 sig, &ws) == BBP_PQC_ERR_VERIFY);
    return 0;
}

static int check_workspace_and_nulls(void)
{
    uint8_t seed[BBP_PQC_ED25519_SEED_SIZE] = {0};
    uint8_t pk[BBP_PQC_ED25519_PUBLIC_KEY_SIZE];
    uint8_t sk[BBP_PQC_ED25519_SECRET_KEY_SIZE];
    uint8_t sig[BBP_PQC_ED25519_SIGNATURE_SIZE];
    uint8_t message[3] = {1, 2, 3};
    union aligned_workspace storage;
    struct bbp_pqc_workspace ws;
    struct bbp_pqc_message_part part;

    CHECK(bbp_pqc_ed25519_keypair_from_seed(seed, pk, sk) == BBP_PQC_OK);
    ws.data = storage.bytes;
    ws.size = bbp_pqc_ed25519_sign_workspace_size();
    CHECK(bbp_pqc_ed25519_sign(sk, message, sizeof(message),
                               sig, &ws) == BBP_PQC_OK);

    ws.size = bbp_pqc_ed25519_sign_workspace_size() - 1u;
    CHECK(bbp_pqc_ed25519_sign(sk, message, sizeof(message),
                               sig, &ws) == BBP_PQC_ERR_WORKSPACE);
    ws.data = (uint8_t *)0;
    ws.size = bbp_pqc_ed25519_sign_workspace_size();
    CHECK(bbp_pqc_ed25519_sign(sk, message, sizeof(message),
                               sig, &ws) == BBP_PQC_ERR_WORKSPACE);
    ws.data = storage.bytes + 1u;
    CHECK(bbp_pqc_ed25519_sign(sk, message, sizeof(message),
                               sig, &ws) == BBP_PQC_ERR_WORKSPACE);
    ws.data = storage.bytes;
    CHECK(bbp_pqc_ed25519_sign(sk, message, sizeof(message), sig,
                               (struct bbp_pqc_workspace *)0) == BBP_PQC_ERR_NULL);

    ws.size = bbp_pqc_ed25519_verify_workspace_size();
    CHECK(bbp_pqc_ed25519_verify(pk, message, sizeof(message),
                                 sig, &ws) == BBP_PQC_OK);
    ws.size = bbp_pqc_ed25519_verify_workspace_size() - 1u;
    CHECK(bbp_pqc_ed25519_verify(pk, message, sizeof(message),
                                 sig, &ws) == BBP_PQC_ERR_WORKSPACE);
    ws.size = bbp_pqc_ed25519_verify_workspace_size();
    CHECK(bbp_pqc_ed25519_verify(pk, message, sizeof(message), sig,
                                 (struct bbp_pqc_workspace *)0) == BBP_PQC_ERR_NULL);

    part.data = (const uint8_t *)0;
    part.size = 1;
    CHECK(bbp_pqc_ed25519_sign_parts(sk, &part, 1, sig, &ws) == BBP_PQC_ERR_NULL);
    CHECK(bbp_pqc_ed25519_verify_parts(pk, &part, 1, sig,
                                       &ws) == BBP_PQC_ERR_NULL);
    CHECK(bbp_pqc_ed25519_sign_parts(sk, (const struct bbp_pqc_message_part *)0,
                                     1, sig, &ws) == BBP_PQC_ERR_NULL);
    CHECK(bbp_pqc_ed25519_verify_parts(pk, (const struct bbp_pqc_message_part *)0,
                                       1, sig, &ws) == BBP_PQC_ERR_NULL);
    CHECK(bbp_pqc_ed25519_sign((const uint8_t *)0, message, sizeof(message),
                               sig, &ws) == BBP_PQC_ERR_NULL);
    CHECK(bbp_pqc_ed25519_verify(pk, (const uint8_t *)0, 1,
                                 sig, &ws) == BBP_PQC_ERR_NULL);
    CHECK(bbp_pqc_ed25519_keypair_from_seed((const uint8_t *)0, pk,
                                            sk) == BBP_PQC_ERR_NULL);
    return 0;
}

int main(void)
{
    uint8_t *message = (uint8_t *)malloc(MAX_MESSAGE);
    size_t i;

    CHECK(message != NULL);
    CHECK(bbp_pqc_ed25519_public_key_size() == 32u);
    CHECK(bbp_pqc_ed25519_secret_key_size() == 64u);
    CHECK(bbp_pqc_ed25519_signature_size() == 64u);
    CHECK(bbp_pqc_ed25519_sign_workspace_size() > 0u);
    CHECK(bbp_pqc_ed25519_verify_workspace_size() > 0u);

    for (i = 0; i < sizeof(ed25519_vectors) / sizeof(ed25519_vectors[0]); ++i) {
        CHECK(check_vector(&ed25519_vectors[i], message) == 0);
        CHECK(check_malformed(&ed25519_vectors[i]) == 0);
    }
    CHECK(check_roundtrip() == 0);
    CHECK(check_workspace_and_nulls() == 0);

    free(message);
    puts("ed25519_test: ok");
    return 0;
}