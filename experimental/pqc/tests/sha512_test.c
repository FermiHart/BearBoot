/* SPDX-License-Identifier: BSD-3-Clause */
#include <pqc/sha512.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "CHECK failed at line %d: %s\n", __LINE__, #expr); \
        return 1; \
    } \
} while (0)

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

static int check_vector(const char *name,
                        const uint8_t *message, size_t message_size,
                        const char *expected_hex)
{
    uint8_t expected[BBP_PQC_SHA512_SIZE];
    uint8_t actual[BBP_PQC_SHA512_SIZE];
    struct bbp_pqc_sha512_ctx ctx;
    size_t split;

    CHECK(from_hex(expected, sizeof(expected), expected_hex));
    bbp_pqc_sha512(message, message_size, actual);
    CHECK(memcmp(actual, expected, sizeof(actual)) == 0);

    bbp_pqc_sha512_init(&ctx);
    bbp_pqc_sha512_update(&ctx, message, message_size);
    bbp_pqc_sha512_final(&ctx, actual);
    CHECK(memcmp(actual, expected, sizeof(actual)) == 0);

    /* Split at every byte of a two-block-or-shorter input. */
    if (message_size <= 256u) {
        for (split = 0; split <= message_size; ++split) {
            bbp_pqc_sha512_init(&ctx);
            bbp_pqc_sha512_update(&ctx, message, split);
            bbp_pqc_sha512_update(&ctx, message + split, message_size - split);
            bbp_pqc_sha512_final(&ctx, actual);
            CHECK(memcmp(actual, expected, sizeof(actual)) == 0);
        }
    }
    (void)name;
    return 0;
}

int main(void)
{
    static const char empty_digest[] =
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
        "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e";
    static const char abc_digest[] =
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";
    static const char two_block[] =
        "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
        "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    static const char two_block_digest[] =
        "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
        "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909";
    static const char million_a_digest[] =
        "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb"
        "de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b";
    uint8_t *million;
    struct bbp_pqc_sha512_ctx ctx;
    uint8_t actual[BBP_PQC_SHA512_SIZE];
    uint8_t expected[BBP_PQC_SHA512_SIZE];
    size_t i;

    CHECK(check_vector("empty", (const uint8_t *)"", 0, empty_digest) == 0);
    CHECK(check_vector("abc", (const uint8_t *)"abc", 3, abc_digest) == 0);
    CHECK(check_vector("two-block", (const uint8_t *)two_block,
                       sizeof(two_block) - 1u, two_block_digest) == 0);

    million = (uint8_t *)malloc(1000000u);
    CHECK(million != NULL);
    memset(million, 'a', 1000000u);
    CHECK(check_vector("million-a", million, 1000000u,
                       million_a_digest) == 0);

    /* Feed the long vector in irregular pieces. */
    CHECK(from_hex(expected, sizeof(expected), million_a_digest));
    bbp_pqc_sha512_init(&ctx);
    i = 0;
    while (i < 1000000u) {
        size_t step = (i % 997u) + 1u;
        if (step > 1000000u - i) step = 1000000u - i;
        bbp_pqc_sha512_update(&ctx, million + i, step);
        i += step;
    }
    bbp_pqc_sha512_final(&ctx, actual);
    CHECK(memcmp(actual, expected, sizeof(actual)) == 0);

    free(million);
    puts("sha512_test: ok");
    return 0;
}