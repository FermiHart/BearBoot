/* SPDX-License-Identifier: BSD-3-Clause */
/* FIPS 202 Keccak-f[1600], SHA-3 and SHAKE.
 *
 * The implementation is deliberately byte-oriented at the absorption and
 * squeezing boundaries. That keeps it alignment-safe and endian-neutral on
 * i386, x86-64, AArch64 and RV64. Hot paths may be optimized later only with
 * differential tests and generated-code review. */
#include <pqc/sha3.h>

#define KECCAK_ROUNDS 24u

static const uint64_t round_constants[KECCAK_ROUNDS] = {
    UINT64_C(0x0000000000000001), UINT64_C(0x0000000000008082),
    UINT64_C(0x800000000000808a), UINT64_C(0x8000000080008000),
    UINT64_C(0x000000000000808b), UINT64_C(0x0000000080000001),
    UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008009),
    UINT64_C(0x000000000000008a), UINT64_C(0x0000000000000088),
    UINT64_C(0x0000000080008009), UINT64_C(0x000000008000000a),
    UINT64_C(0x000000008000808b), UINT64_C(0x800000000000008b),
    UINT64_C(0x8000000000008089), UINT64_C(0x8000000000008003),
    UINT64_C(0x8000000000008002), UINT64_C(0x8000000000000080),
    UINT64_C(0x000000000000800a), UINT64_C(0x800000008000000a),
    UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008080),
    UINT64_C(0x0000000080000001), UINT64_C(0x8000000080008008)
};

static const unsigned rotation[KECCAK_ROUNDS] = {
     1,  3,  6, 10, 15, 21, 28, 36, 45, 55,  2, 14,
    27, 41, 56,  8, 25, 43, 62, 18, 39, 61, 20, 44
};

static const unsigned pi_lane[KECCAK_ROUNDS] = {
    10,  7, 11, 17, 18,  3,  5, 16,  8, 21, 24,  4,
    15, 23, 19, 13, 12,  2, 20, 14, 22,  9,  6,  1
};

static uint64_t rotate_left(uint64_t value, unsigned shift)
{
    return (value << shift) | (value >> (64u - shift));
}

static void keccak_permute(uint64_t state[25])
{
    uint64_t lanes[5];
    uint64_t t;
    unsigned round;
    unsigned i;
    unsigned j;

    for (round = 0; round < KECCAK_ROUNDS; ++round) {
        for (i = 0; i < 5u; ++i) {
            lanes[i] = state[i] ^ state[i + 5u] ^ state[i + 10u] ^
                       state[i + 15u] ^ state[i + 20u];
        }
        for (i = 0; i < 5u; ++i) {
            t = lanes[(i + 4u) % 5u] ^ rotate_left(lanes[(i + 1u) % 5u], 1u);
            for (j = 0; j < 25u; j += 5u) state[j + i] ^= t;
        }

        t = state[1];
        for (i = 0; i < KECCAK_ROUNDS; ++i) {
            uint64_t previous;
            j = pi_lane[i];
            previous = state[j];
            state[j] = rotate_left(t, rotation[i]);
            t = previous;
        }

        for (j = 0; j < 25u; j += 5u) {
            for (i = 0; i < 5u; ++i) lanes[i] = state[j + i];
            for (i = 0; i < 5u; ++i) {
                state[j + i] ^= (~lanes[(i + 1u) % 5u]) & lanes[(i + 2u) % 5u];
            }
        }
        state[0] ^= round_constants[round];
    }
}

static void keccak_init(struct bbp_pqc_keccak_ctx *ctx,
                        uint32_t rate, uint8_t suffix)
{
    unsigned i;
    for (i = 0; i < 25u; ++i) ctx->state[i] = 0;
    ctx->rate = rate;
    ctx->position = 0;
    ctx->suffix = suffix;
}

static void keccak_absorb(struct bbp_pqc_keccak_ctx *ctx,
                          const uint8_t *data, size_t size)
{
    size_t i;
    for (i = 0; i < size; ++i) {
        uint32_t lane = ctx->position >> 3;
        unsigned shift = (ctx->position & 7u) << 3;
        ctx->state[lane] ^= (uint64_t)data[i] << shift;
        ++ctx->position;
        if (ctx->position == ctx->rate) {
            keccak_permute(ctx->state);
            ctx->position = 0;
        }
    }
}

static void keccak_squeeze(struct bbp_pqc_keccak_ctx *ctx,
                           uint8_t *out, size_t out_size)
{
    size_t i = 0;
    while (i < out_size) {
        if (ctx->position == ctx->rate) {
            keccak_permute(ctx->state);
            ctx->position = 0;
        }
        out[i++] = (uint8_t)(ctx->state[ctx->position >> 3] >>
                             ((ctx->position & 7u) << 3));
        ++ctx->position;
    }
}

static void keccak_final(struct bbp_pqc_keccak_ctx *ctx,
                         uint8_t *out, size_t out_size)
{
    uint32_t lane = ctx->position >> 3;
    unsigned shift = (ctx->position & 7u) << 3;

    ctx->state[lane] ^= (uint64_t)ctx->suffix << shift;
    lane = (ctx->rate - 1u) >> 3;
    shift = ((ctx->rate - 1u) & 7u) << 3;
    ctx->state[lane] ^= UINT64_C(0x80) << shift;
    keccak_permute(ctx->state);
    ctx->position = 0;
    keccak_squeeze(ctx, out, out_size);
}

void bbp_pqc_sha3_256_init(struct bbp_pqc_keccak_ctx *ctx)
{
    keccak_init(ctx, 136u, 0x06u);
}

void bbp_pqc_sha3_384_init(struct bbp_pqc_keccak_ctx *ctx)
{
    keccak_init(ctx, 104u, 0x06u);
}

void bbp_pqc_sha3_512_init(struct bbp_pqc_keccak_ctx *ctx)
{
    keccak_init(ctx, 72u, 0x06u);
}

void bbp_pqc_shake128_init(struct bbp_pqc_keccak_ctx *ctx)
{
    keccak_init(ctx, 168u, 0x1fu);
}

void bbp_pqc_shake256_init(struct bbp_pqc_keccak_ctx *ctx)
{
    keccak_init(ctx, 136u, 0x1fu);
}

void bbp_pqc_sha3_update(struct bbp_pqc_keccak_ctx *ctx,
                         const uint8_t *data, size_t size)
{
    if (size != 0) keccak_absorb(ctx, data, size);
}

void bbp_pqc_sha3_256_final(struct bbp_pqc_keccak_ctx *ctx,
                            uint8_t out[BBP_PQC_SHA3_256_SIZE])
{
    keccak_final(ctx, out, BBP_PQC_SHA3_256_SIZE);
}

void bbp_pqc_sha3_384_final(struct bbp_pqc_keccak_ctx *ctx,
                            uint8_t out[BBP_PQC_SHA3_384_SIZE])
{
    keccak_final(ctx, out, BBP_PQC_SHA3_384_SIZE);
}

void bbp_pqc_sha3_512_final(struct bbp_pqc_keccak_ctx *ctx,
                            uint8_t out[BBP_PQC_SHA3_512_SIZE])
{
    keccak_final(ctx, out, BBP_PQC_SHA3_512_SIZE);
}

void bbp_pqc_shake128_final(struct bbp_pqc_keccak_ctx *ctx,
                            uint8_t *out, size_t out_size)
{
    keccak_final(ctx, out, out_size);
}

void bbp_pqc_shake256_final(struct bbp_pqc_keccak_ctx *ctx,
                            uint8_t *out, size_t out_size)
{
    keccak_final(ctx, out, out_size);
}

void bbp_pqc_shake128_squeeze(struct bbp_pqc_keccak_ctx *ctx,
                              uint8_t *out, size_t out_size)
{
    keccak_squeeze(ctx, out, out_size);
}

void bbp_pqc_shake256_squeeze(struct bbp_pqc_keccak_ctx *ctx,
                              uint8_t *out, size_t out_size)
{
    keccak_squeeze(ctx, out, out_size);
}

void bbp_pqc_sha3_256(const uint8_t *data, size_t size,
                      uint8_t out[BBP_PQC_SHA3_256_SIZE])
{
    struct bbp_pqc_keccak_ctx ctx;
    bbp_pqc_sha3_256_init(&ctx);
    bbp_pqc_sha3_update(&ctx, data, size);
    bbp_pqc_sha3_256_final(&ctx, out);
}

void bbp_pqc_sha3_384(const uint8_t *data, size_t size,
                      uint8_t out[BBP_PQC_SHA3_384_SIZE])
{
    struct bbp_pqc_keccak_ctx ctx;
    bbp_pqc_sha3_384_init(&ctx);
    bbp_pqc_sha3_update(&ctx, data, size);
    bbp_pqc_sha3_384_final(&ctx, out);
}

void bbp_pqc_sha3_512(const uint8_t *data, size_t size,
                      uint8_t out[BBP_PQC_SHA3_512_SIZE])
{
    struct bbp_pqc_keccak_ctx ctx;
    bbp_pqc_sha3_512_init(&ctx);
    bbp_pqc_sha3_update(&ctx, data, size);
    bbp_pqc_sha3_512_final(&ctx, out);
}

void bbp_pqc_shake128(const uint8_t *data, size_t size,
                      uint8_t *out, size_t out_size)
{
    struct bbp_pqc_keccak_ctx ctx;
    bbp_pqc_shake128_init(&ctx);
    bbp_pqc_sha3_update(&ctx, data, size);
    bbp_pqc_shake128_final(&ctx, out, out_size);
}

void bbp_pqc_shake256(const uint8_t *data, size_t size,
                      uint8_t *out, size_t out_size)
{
    struct bbp_pqc_keccak_ctx ctx;
    bbp_pqc_shake256_init(&ctx);
    bbp_pqc_sha3_update(&ctx, data, size);
    bbp_pqc_shake256_final(&ctx, out, out_size);
}