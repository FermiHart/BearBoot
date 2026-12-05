/* SPDX-License-Identifier: BSD-3-Clause */
/* FIPS 180-4 SHA-512.
 *
 * Byte-oriented absorption keeps this alignment-safe and endian-neutral.
 * The 128-bit input length is maintained explicitly so streams larger
 * than 2^61 bytes do not alias the FIPS 180-4 length field. */
#include <pqc/sha512.h>

#include <stdint.h>

static void sha512_copy(uint8_t *destination, const uint8_t *source,
                        size_t size)
{
    size_t i;
    for (i = 0; i < size; ++i)
        destination[i] = source[i];
}

static void sha512_zero(uint8_t *p, size_t size)
{
    size_t i;
    for (i = 0; i < size; ++i)
        p[i] = 0;
}

static const uint64_t round_constants[80] = {
    UINT64_C(0x428a2f98d728ae22), UINT64_C(0x7137449123ef65cd),
    UINT64_C(0xb5c0fbcfec4d3b2f), UINT64_C(0xe9b5dba58189dbbc),
    UINT64_C(0x3956c25bf348b538), UINT64_C(0x59f111f1b605d019),
    UINT64_C(0x923f82a4af194f9b), UINT64_C(0xab1c5ed5da6d8118),
    UINT64_C(0xd807aa98a3030242), UINT64_C(0x12835b0145706fbe),
    UINT64_C(0x243185be4ee4b28c), UINT64_C(0x550c7dc3d5ffb4e2),
    UINT64_C(0x72be5d74f27b896f), UINT64_C(0x80deb1fe3b1696b1),
    UINT64_C(0x9bdc06a725c71235), UINT64_C(0xc19bf174cf692694),
    UINT64_C(0xe49b69c19ef14ad2), UINT64_C(0xefbe4786384f25e3),
    UINT64_C(0x0fc19dc68b8cd5b5), UINT64_C(0x240ca1cc77ac9c65),
    UINT64_C(0x2de92c6f592b0275), UINT64_C(0x4a7484aa6ea6e483),
    UINT64_C(0x5cb0a9dcbd41fbd4), UINT64_C(0x76f988da831153b5),
    UINT64_C(0x983e5152ee66dfab), UINT64_C(0xa831c66d2db43210),
    UINT64_C(0xb00327c898fb213f), UINT64_C(0xbf597fc7beef0ee4),
    UINT64_C(0xc6e00bf33da88fc2), UINT64_C(0xd5a79147930aa725),
    UINT64_C(0x06ca6351e003826f), UINT64_C(0x142929670a0e6e70),
    UINT64_C(0x27b70a8546d22ffc), UINT64_C(0x2e1b21385c26c926),
    UINT64_C(0x4d2c6dfc5ac42aed), UINT64_C(0x53380d139d95b3df),
    UINT64_C(0x650a73548baf63de), UINT64_C(0x766a0abb3c77b2a8),
    UINT64_C(0x81c2c92e47edaee6), UINT64_C(0x92722c851482353b),
    UINT64_C(0xa2bfe8a14cf10364), UINT64_C(0xa81a664bbc423001),
    UINT64_C(0xc24b8b70d0f89791), UINT64_C(0xc76c51a30654be30),
    UINT64_C(0xd192e819d6ef5218), UINT64_C(0xd69906245565a910),
    UINT64_C(0xf40e35855771202a), UINT64_C(0x106aa07032bbd1b8),
    UINT64_C(0x19a4c116b8d2d0c8), UINT64_C(0x1e376c085141ab53),
    UINT64_C(0x2748774cdf8eeb99), UINT64_C(0x34b0bcb5e19b48a8),
    UINT64_C(0x391c0cb3c5c95a63), UINT64_C(0x4ed8aa4ae3418acb),
    UINT64_C(0x5b9cca4f7763e373), UINT64_C(0x682e6ff3d6b2b8a3),
    UINT64_C(0x748f82ee5defb2fc), UINT64_C(0x78a5636f43172f60),
    UINT64_C(0x84c87814a1f0ab72), UINT64_C(0x8cc702081a6439ec),
    UINT64_C(0x90befffa23631e28), UINT64_C(0xa4506cebde82bde9),
    UINT64_C(0xbef9a3f7b2c67915), UINT64_C(0xc67178f2e372532b),
    UINT64_C(0xca273eceea26619c), UINT64_C(0xd186b8c721c0c207),
    UINT64_C(0xeada7dd6cde0eb1e), UINT64_C(0xf57d4f7fee6ed178),
    UINT64_C(0x06f067aa72176fba), UINT64_C(0x0a637dc5a2c898a6),
    UINT64_C(0x113f9804bef90dae), UINT64_C(0x1b710b35131c471b),
    UINT64_C(0x28db77f523047d84), UINT64_C(0x32caab7b40c72493),
    UINT64_C(0x3c9ebe0a15c9bebc), UINT64_C(0x431d67c49c100d4c),
    UINT64_C(0x4cc5d4becb3e42b6), UINT64_C(0x597f299cfc657e2a),
    UINT64_C(0x5fcb6fab3ad6faec), UINT64_C(0x6c44198c4a475817)
};

static uint64_t rotate_right(uint64_t value, unsigned shift)
{
    return (value >> shift) | (value << (64u - shift));
}

static uint64_t load_be64(const uint8_t *p)
{
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8) | (uint64_t)p[7];
}

static void store_be64(uint8_t *p, uint64_t value)
{
    p[0] = (uint8_t)(value >> 56);
    p[1] = (uint8_t)(value >> 48);
    p[2] = (uint8_t)(value >> 40);
    p[3] = (uint8_t)(value >> 32);
    p[4] = (uint8_t)(value >> 24);
    p[5] = (uint8_t)(value >> 16);
    p[6] = (uint8_t)(value >> 8);
    p[7] = (uint8_t)value;
}

static void sha512_compress(struct bbp_pqc_sha512_ctx *ctx,
                            const uint8_t block[BBP_PQC_SHA512_BLOCK_SIZE])
{
    uint64_t w[80];
    uint64_t a, b, c, d, e, f, g, h;
    unsigned i;

    for (i = 0; i < 16u; ++i) {
        w[i] = load_be64(block + (size_t)i * 8u);
    }
    for (i = 16u; i < 80u; ++i) {
        uint64_t s0 = rotate_right(w[i - 15u], 1u) ^
                      rotate_right(w[i - 15u], 8u) ^ (w[i - 15u] >> 7);
        uint64_t s1 = rotate_right(w[i - 2u], 19u) ^
                      rotate_right(w[i - 2u], 61u) ^ (w[i - 2u] >> 6);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }

    a = ctx->state[0];
    b = ctx->state[1];
    c = ctx->state[2];
    d = ctx->state[3];
    e = ctx->state[4];
    f = ctx->state[5];
    g = ctx->state[6];
    h = ctx->state[7];

    for (i = 0; i < 80u; ++i) {
        uint64_t s1 = rotate_right(e, 14u) ^ rotate_right(e, 18u) ^
                      rotate_right(e, 41u);
        uint64_t choose = (e & f) ^ ((~e) & g);
        uint64_t t1 = h + s1 + choose + round_constants[i] + w[i];
        uint64_t s0 = rotate_right(a, 28u) ^ rotate_right(a, 34u) ^
                      rotate_right(a, 39u);
        uint64_t majority = (a & b) ^ (a & c) ^ (b & c);
        uint64_t t2 = s0 + majority;

        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

void bbp_pqc_sha512_init(struct bbp_pqc_sha512_ctx *ctx)
{
    ctx->state[0] = UINT64_C(0x6a09e667f3bcc908);
    ctx->state[1] = UINT64_C(0xbb67ae8584caa73b);
    ctx->state[2] = UINT64_C(0x3c6ef372fe94f82b);
    ctx->state[3] = UINT64_C(0xa54ff53a5f1d36f1);
    ctx->state[4] = UINT64_C(0x510e527fade682d1);
    ctx->state[5] = UINT64_C(0x9b05688c2b3e6c1f);
    ctx->state[6] = UINT64_C(0x1f83d9abfb41bd6b);
    ctx->state[7] = UINT64_C(0x5be0cd19137e2179);
    ctx->total_size = 0;
    ctx->total_high = 0;
    ctx->position = 0;
    sha512_zero(ctx->block, sizeof(ctx->block));
}

void bbp_pqc_sha512_update(struct bbp_pqc_sha512_ctx *ctx,
                          const uint8_t *data, size_t size)
{
    uint64_t previous = ctx->total_size;

    ctx->total_size += (uint64_t)size;
    if (ctx->total_size < previous) ++ctx->total_high;

    while (size != 0) {
        size_t available = BBP_PQC_SHA512_BLOCK_SIZE - ctx->position;
        size_t take = size < available ? size : available;

        sha512_copy(ctx->block + ctx->position, data, take);
        ctx->position += take;
        data += take;
        size -= take;
        if (ctx->position == BBP_PQC_SHA512_BLOCK_SIZE) {
            sha512_compress(ctx, ctx->block);
            ctx->position = 0;
        }
    }
}

void bbp_pqc_sha512_final(struct bbp_pqc_sha512_ctx *ctx,
                         uint8_t out[BBP_PQC_SHA512_SIZE])
{
    uint64_t bit_low = ctx->total_size << 3;
    uint64_t bit_high = (ctx->total_high << 3) | (ctx->total_size >> 61);
    uint8_t padding[BBP_PQC_SHA512_BLOCK_SIZE];
    uint8_t length_block[16];
    size_t padding_size;
    unsigned i;

    sha512_zero(padding, sizeof(padding));
    padding[0] = 0x80;
    if (ctx->position < 112u) {
        padding_size = 112u - ctx->position;
    } else {
        padding_size = BBP_PQC_SHA512_BLOCK_SIZE + 112u - ctx->position;
    }
    bbp_pqc_sha512_update(ctx, padding, padding_size);

    store_be64(length_block, bit_high);
    store_be64(length_block + 8, bit_low);
    sha512_copy(ctx->block + 112u, length_block, sizeof(length_block));
    sha512_compress(ctx, ctx->block);

    for (i = 0; i < 8u; ++i) store_be64(out + (size_t)i * 8u, ctx->state[i]);

    /* Best-effort hygiene; callers must still protect secret material. */
    sha512_zero((uint8_t *)(void *)ctx, sizeof(*ctx));
}

void bbp_pqc_sha512(const uint8_t *data, size_t size,
                   uint8_t out[BBP_PQC_SHA512_SIZE])
{
    struct bbp_pqc_sha512_ctx ctx;
    bbp_pqc_sha512_init(&ctx);
    bbp_pqc_sha512_update(&ctx, data, size);
    bbp_pqc_sha512_final(&ctx, out);
}