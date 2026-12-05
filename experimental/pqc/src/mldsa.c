/* SPDX-License-Identifier: BSD-3-Clause */
/* FIPS 204 ML-DSA verification.
 *
 * This first implementation favors clarity and exact FIPS 204 behavior over
 * micro-optimization. All modular arithmetic uses a constant modulus and
 * 64-bit intermediates; later waves may replace the reduction step after
 * differential and generated-code validation. Verification consumes public
 * inputs only. Signing and key generation are separate host-side operations. */
#include <pqc/mldsa.h>
#include <pqc/sha3.h>

#include "mldsa_internal.h"
#include "mldsa_zetas.h"

#define MLDSA_T1_BITS 10u
#define MLDSA_T1_BYTES 320u
#define MLDSA_T0_BITS 13u
#define MLDSA_T0_BYTES 416u
#define MLDSA_SEED_BYTES 32u
#define MLDSA_TR_BYTES 64u
#define MLDSA_RHO_PRIME_BYTES 64u
#define MLDSA_K_BYTES 32u

struct mldsa_verify_workspace {
    mldsa_polyvecl z;
    mldsa_polyveck t1;
    mldsa_polyveck h;
    mldsa_polyvecl z_hat;
    mldsa_poly c_hat;
    mldsa_poly a;
    mldsa_poly acc;
    mldsa_poly tmp;
    uint8_t w1_encoded[MLDSA_MAX_W1_BYTES];
};

struct mldsa_keygen_workspace {
    mldsa_polyvecl matrix[MLDSA_MAX_K];
    mldsa_polyvecl s1;
    mldsa_polyveck s2;
    mldsa_polyveck t;
    mldsa_polyveck t0;
    mldsa_polyveck t1;
    mldsa_polyvecl s1_hat;
    mldsa_poly a;
    mldsa_poly acc;
};

struct mldsa_sign_workspace {
    mldsa_polyvecl matrix[MLDSA_MAX_K];
    mldsa_polyvecl s1_hat;
    mldsa_polyveck s2_hat;
    mldsa_polyveck t0_hat;
    mldsa_polyvecl y;
    mldsa_polyvecl y_hat;
    mldsa_polyveck w;
    mldsa_polyveck cs2;
    mldsa_polyveck ct0;
    mldsa_polyveck r0;
    mldsa_polyveck h;
    mldsa_polyvecl z;
    mldsa_poly c_hat;
    mldsa_poly a;
    mldsa_poly acc;
    mldsa_poly tmp;
    uint8_t w1_encoded[MLDSA_MAX_W1_BYTES];
};

static const struct mldsa_params params[] = {
    {
        BBP_PQC_ALG_ML_DSA_44, 4u, 4u, 2u, 39u, 80u, 32u,
        1u << 17, (MLDSA_Q - 1u) / 88u, 78u,
        3u, 18u, 6u, 1312u, 2560u, 2420u
    },
    {
        BBP_PQC_ALG_ML_DSA_65, 6u, 5u, 4u, 49u, 55u, 48u,
        1u << 19, (MLDSA_Q - 1u) / 32u, 196u,
        4u, 20u, 4u, 1952u, 4032u, 3309u
    },
    {
        BBP_PQC_ALG_ML_DSA_87, 8u, 7u, 2u, 60u, 75u, 64u,
        1u << 19, (MLDSA_Q - 1u) / 32u, 120u,
        3u, 20u, 4u, 2592u, 4896u, 4627u
    }
};

const struct mldsa_params *mldsa_params_get(uint16_t algorithm)
{
    size_t i;
    for (i = 0; i < sizeof(params) / sizeof(params[0]); ++i) {
        if (params[i].algorithm == algorithm) return &params[i];
    }
    return (const struct mldsa_params *)0;
}

static void secure_zero(void *pointer, size_t size)
{
    volatile uint8_t *p = (volatile uint8_t *)pointer;
    while (size-- != 0) *p++ = 0;
}

static void copy_bytes(uint8_t *destination, const uint8_t *source, size_t size)
{
    size_t i;
    for (i = 0; i < size; ++i) destination[i] = source[i];
}

static int bytes_equal(const uint8_t *a, const uint8_t *b, size_t size)
{
    uint8_t different = 0;
    size_t i;
    for (i = 0; i < size; ++i) different |= (uint8_t)(a[i] ^ b[i]);
    return different == 0;
}

static int32_t add_mod(int32_t a, int32_t b)
{
    int32_t result = a + b;
    if (result >= MLDSA_Q) result -= MLDSA_Q;
    return result;
}

static int32_t sub_mod(int32_t a, int32_t b)
{
    int32_t result = a - b;
    if (result < 0) result += MLDSA_Q;
    return result;
}

static int32_t mul_mod(int32_t a, int32_t b)
{
    return (int32_t)(((int64_t)a * (int64_t)b) % MLDSA_Q);
}

static void poly_ntt(mldsa_poly a)
{
    unsigned int m = 0;
    unsigned int len;
    for (len = 128u; len >= 1u; len >>= 1) {
        unsigned int start;
        for (start = 0; start < MLDSA_N; start += 2u * len) {
            int32_t z;
            unsigned int j;
            ++m;
            z = mldsa_zetas[m];
            for (j = start; j < start + len; ++j) {
                int32_t t = mul_mod(z, a[j + len]);
                a[j + len] = sub_mod(a[j], t);
                a[j] = add_mod(a[j], t);
            }
        }
    }
}

static void poly_invntt(mldsa_poly a)
{
    unsigned int m = MLDSA_N;
    unsigned int len;
    for (len = 1u; len < MLDSA_N; len <<= 1) {
        unsigned int start;
        for (start = 0; start < MLDSA_N; start += 2u * len) {
            int32_t z;
            unsigned int j;
            --m;
            z = MLDSA_Q - mldsa_zetas[m];
            for (j = start; j < start + len; ++j) {
                int32_t t = a[j];
                a[j] = add_mod(t, a[j + len]);
                a[j + len] = sub_mod(t, a[j + len]);
                a[j + len] = mul_mod(z, a[j + len]);
            }
        }
    }
    for (len = 0; len < MLDSA_N; ++len) {
        a[len] = mul_mod(a[len], 8347681);
    }
}

static void poly_pointwise(mldsa_poly out, const mldsa_poly a, const mldsa_poly b)
{
    unsigned int i;
    for (i = 0; i < MLDSA_N; ++i) out[i] = mul_mod(a[i], b[i]);
}

static void poly_add(mldsa_poly out, const mldsa_poly a, const mldsa_poly b)
{
    unsigned int i;
    for (i = 0; i < MLDSA_N; ++i) out[i] = add_mod(a[i], b[i]);
}

static void poly_sub(mldsa_poly out, const mldsa_poly a, const mldsa_poly b)
{
    unsigned int i;
    for (i = 0; i < MLDSA_N; ++i) out[i] = sub_mod(a[i], b[i]);
}

static void poly_zero(mldsa_poly a)
{
    unsigned int i;
    for (i = 0; i < MLDSA_N; ++i) a[i] = 0;
}

static void poly_scale_power2(mldsa_poly a)
{
    unsigned int i;
    for (i = 0; i < MLDSA_N; ++i) {
        a[i] = (int32_t)(((int64_t)a[i] * (1u << MLDSA_D)) % MLDSA_Q);
    }
}

static int poly_check_norm(const mldsa_poly a, int32_t bound)
{
    unsigned int i;
    for (i = 0; i < MLDSA_N; ++i) {
        int32_t value = a[i];
        if (value > MLDSA_Q / 2) value -= MLDSA_Q;
        if (value < 0) value = -value;
        if (value >= bound) return 1;
    }
    return 0;
}

static void pack_bits(const mldsa_poly value, unsigned int bits, uint8_t *out)
{
    uint64_t accumulator = 0;
    unsigned int available = 0;
    size_t out_index = 0;
    unsigned int i;

    for (i = 0; i < MLDSA_N; ++i) {
        accumulator |= (uint64_t)(uint32_t)value[i] << available;
        available += bits;
        while (available >= 8u) {
            out[out_index++] = (uint8_t)(accumulator & 0xffu);
            accumulator >>= 8;
            available -= 8u;
        }
    }
    if (available != 0) out[out_index] = (uint8_t)(accumulator & 0xffu);
}

static void unpack_bits(mldsa_poly value, unsigned int bits, const uint8_t *in)
{
    uint64_t accumulator = 0;
    unsigned int available = 0;
    size_t in_index = 0;
    uint32_t mask = (1u << bits) - 1u;
    unsigned int i;

    for (i = 0; i < MLDSA_N; ++i) {
        while (available < bits) {
            accumulator |= (uint64_t)in[in_index++] << available;
            available += 8u;
        }
        value[i] = (int32_t)(accumulator & mask);
        accumulator >>= bits;
        available -= bits;
    }
}

static void unpack_signed(mldsa_poly value, int32_t b,
                          unsigned int bits, const uint8_t *in)
{
    mldsa_poly encoded;
    unsigned int i;
    unpack_bits(encoded, bits, in);
    for (i = 0; i < MLDSA_N; ++i) {
        int32_t coefficient = b - encoded[i];
        if (coefficient < 0) coefficient += MLDSA_Q;
        value[i] = coefficient;
    }
}

static void poly_uniform_ntt(mldsa_poly a, const uint8_t rho[32],
                             uint8_t column, uint8_t row)
{
    struct bbp_pqc_keccak_ctx ctx;
    uint8_t input[34];
    uint8_t bytes[3];
    unsigned int j = 0;

    copy_bytes(input, rho, 32u);
    input[32] = column;
    input[33] = row;
    bbp_pqc_shake128_init(&ctx);
    bbp_pqc_sha3_update(&ctx, input, sizeof(input));
    bbp_pqc_shake128_final(&ctx, bytes, 3u);
    while (j < MLDSA_N) {
        uint32_t candidate = (uint32_t)bytes[0] |
                             ((uint32_t)bytes[1] << 8) |
                             (((uint32_t)bytes[2] & 0x7fu) << 16);
        if (candidate < (uint32_t)MLDSA_Q) a[j++] = (int32_t)candidate;
        if (j < MLDSA_N) bbp_pqc_shake128_squeeze(&ctx, bytes, 3u);
    }
}

static void poly_challenge(mldsa_poly c, const uint8_t *seed,
                           size_t seed_size, uint8_t tau)
{
    struct bbp_pqc_keccak_ctx ctx;
    uint8_t signs[8];
    unsigned int i;

    poly_zero(c);
    bbp_pqc_shake256_init(&ctx);
    bbp_pqc_sha3_update(&ctx, seed, seed_size);
    bbp_pqc_shake256_final(&ctx, signs, sizeof(signs));
    for (i = MLDSA_N - tau; i < MLDSA_N; ++i) {
        uint8_t j;
        bbp_pqc_shake256_squeeze(&ctx, &j, 1u);
        while ((unsigned int)j > i) bbp_pqc_shake256_squeeze(&ctx, &j, 1u);
        c[i] = c[j];
        c[j] = (signs[(i + tau - MLDSA_N) >> 3] >>
                ((i + tau - MLDSA_N) & 7u)) & 1u ? MLDSA_Q - 1 : 1;
    }
}

static int hint_unpack(mldsa_polyveck *h, const uint8_t *encoded,
                       uint8_t omega, uint8_t k)
{
    unsigned int index = 0;
    unsigned int i;
    for (i = 0; i < k; ++i) {
        unsigned int end = encoded[omega + i];
        unsigned int first;
        poly_zero(h->v[i]);
        if (end < index || end > omega) return 0;
        first = index;
        while (index < end) {
            if (index > first && encoded[index - 1u] >= encoded[index]) return 0;
            h->v[i][encoded[index]] = 1;
            ++index;
        }
    }
    for (i = index; i < omega; ++i) {
        if (encoded[i] != 0) return 0;
    }
    return 1;
}

static int32_t decompose_low(int32_t r, uint32_t gamma2)
{
    int32_t r0 = r % (int32_t)(2u * gamma2);
    if (r0 > (int32_t)gamma2) r0 -= (int32_t)(2u * gamma2);
    return r0;
}

static int32_t use_hint(int hint, int32_t r, uint32_t gamma2)
{
    int32_t r0 = decompose_low(r, gamma2);
    int32_t r1;
    int32_t m = (int32_t)(((uint32_t)MLDSA_Q - 1u) / (2u * gamma2));

    if (r - r0 == MLDSA_Q - 1) {
        r1 = 0;
        r0 -= 1;
    } else {
        r1 = (r - r0) / (int32_t)(2u * gamma2);
    }
    if (hint == 0) return r1;
    if (r0 > 0) {
        ++r1;
        if (r1 == m) r1 = 0;
    } else {
        --r1;
        if (r1 < 0) r1 = m - 1;
    }
    return r1;
}

static void message_representative_parts_tr(
    uint8_t mu[64],
    const uint8_t tr[MLDSA_TR_BYTES],
    const uint8_t *context,
    size_t context_size,
    const struct bbp_pqc_message_part *parts,
    size_t part_count)
{
    struct bbp_pqc_keccak_ctx ctx;
    uint8_t prefix[2];
    size_t i;

    prefix[0] = 0;
    prefix[1] = (uint8_t)context_size;
    bbp_pqc_shake256_init(&ctx);
    bbp_pqc_sha3_update(&ctx, tr, MLDSA_TR_BYTES);
    bbp_pqc_sha3_update(&ctx, prefix, sizeof(prefix));
    if (context_size != 0) bbp_pqc_sha3_update(&ctx, context, context_size);
    for (i = 0; i < part_count; ++i) {
        if (parts[i].size != 0) {
            bbp_pqc_sha3_update(&ctx, parts[i].data, parts[i].size);
        }
    }
    bbp_pqc_shake256_final(&ctx, mu, 64u);
}

static void message_representative_parts(uint8_t mu[64],
                                         const uint8_t *public_key,
                                         size_t public_key_size,
                                         const uint8_t *context,
                                         size_t context_size,
                                         const struct bbp_pqc_message_part *parts,
                                         size_t part_count)
{
    uint8_t tr[MLDSA_TR_BYTES];
    bbp_pqc_shake256(public_key, public_key_size, tr, sizeof(tr));
    message_representative_parts_tr(mu, tr, context, context_size,
                                    parts, part_count);
}

size_t bbp_pqc_mldsa_verify_workspace_size(uint16_t algorithm)
{
    if (mldsa_params_get(algorithm) == (const struct mldsa_params *)0) return 0;
    return sizeof(struct mldsa_verify_workspace);
}

static int mldsa_verify_parts(
    uint16_t algorithm,
    const uint8_t *public_key, size_t public_key_size,
    const uint8_t *context, size_t context_size,
    const struct bbp_pqc_message_part *parts, size_t part_count,
    const uint8_t *signature, size_t signature_size,
    struct bbp_pqc_workspace *workspace)
{
    const struct mldsa_params *p = mldsa_params_get(algorithm);
    struct mldsa_verify_workspace *w;
    struct bbp_pqc_keccak_ctx hash;
    uint8_t rho[32];
    uint8_t c_tilde[MLDSA_MAX_CTILDE];
    uint8_t computed[MLDSA_MAX_CTILDE];
    uint8_t mu[64];
    size_t offset;
    unsigned int i;
    unsigned int row;

    if (p == (const struct mldsa_params *)0) return BBP_PQC_ERR_ALGORITHM;
    if (public_key == (const uint8_t *)0 || signature == (const uint8_t *)0 ||
        workspace == (struct bbp_pqc_workspace *)0)
        return BBP_PQC_ERR_NULL;
    if ((context_size != 0 && context == (const uint8_t *)0) ||
        (part_count != 0 && parts == (const struct bbp_pqc_message_part *)0))
        return BBP_PQC_ERR_NULL;
    if (public_key_size != p->public_key_size ||
        signature_size != p->signature_size)
        return BBP_PQC_ERR_LENGTH;
    if (context_size > BBP_PQC_MLDSA_MAX_CONTEXT_SIZE)
        return BBP_PQC_ERR_CONTEXT;
    {
        size_t part_index;
        for (part_index = 0; part_index < part_count; ++part_index) {
            if (parts[part_index].size != 0 &&
                parts[part_index].data == (const uint8_t *)0)
                return BBP_PQC_ERR_NULL;
        }
    }
    if (workspace->data == (uint8_t *)0)
        return BBP_PQC_ERR_WORKSPACE;
    if (workspace->size < sizeof(*w) ||
        ((uintptr_t)workspace->data & 7u) != 0)
        return BBP_PQC_ERR_WORKSPACE;
    w = (struct mldsa_verify_workspace *)(void *)workspace->data;

    copy_bytes(rho, public_key, sizeof(rho));
    for (i = 0; i < p->k; ++i) {
        unpack_bits(w->t1.v[i], MLDSA_T1_BITS,
                    public_key + 32u + (size_t)i * MLDSA_T1_BYTES);
        poly_scale_power2(w->t1.v[i]);
        poly_ntt(w->t1.v[i]);
    }

    copy_bytes(c_tilde, signature, p->ctilde_bytes);
    offset = p->ctilde_bytes;
    for (i = 0; i < p->l; ++i) {
        unpack_signed(w->z.v[i], (int32_t)p->gamma1, p->z_bits,
                      signature + offset);
        offset += (size_t)p->z_bits * 32u;
        if (poly_check_norm(w->z.v[i], (int32_t)(p->gamma1 - p->beta)))
            return BBP_PQC_ERR_VERIFY;
        poly_ntt(w->z.v[i]);
        copy_bytes((uint8_t *)(void *)w->z_hat.v[i],
                   (const uint8_t *)(const void *)w->z.v[i],
                   sizeof(mldsa_poly));
    }
    if (!hint_unpack(&w->h, signature + offset, p->omega, p->k))
        return BBP_PQC_ERR_ENCODING;

    poly_challenge(w->c_hat, c_tilde, p->ctilde_bytes, p->tau);
    poly_ntt(w->c_hat);
    message_representative_parts(mu, public_key, public_key_size,
                                  context, context_size, parts, part_count);

    bbp_pqc_shake256_init(&hash);
    bbp_pqc_sha3_update(&hash, mu, sizeof(mu));
    for (row = 0; row < p->k; ++row) {
        unsigned int column;
        poly_zero(w->acc);
        for (column = 0; column < p->l; ++column) {
            poly_uniform_ntt(w->a, rho, (uint8_t)column, (uint8_t)row);
            poly_pointwise(w->tmp, w->a, w->z_hat.v[column]);
            poly_add(w->acc, w->acc, w->tmp);
        }
        poly_pointwise(w->tmp, w->c_hat, w->t1.v[row]);
        poly_sub(w->acc, w->acc, w->tmp);
        poly_invntt(w->acc);
        for (i = 0; i < MLDSA_N; ++i) {
            w->tmp[i] = use_hint(w->h.v[row][i], w->acc[i], p->gamma2);
        }
        pack_bits(w->tmp, p->w1_bits,
                  w->w1_encoded + (size_t)row * p->w1_bits * 32u);
    }
    bbp_pqc_sha3_update(&hash, w->w1_encoded,
                        (size_t)p->k * p->w1_bits * 32u);
    bbp_pqc_shake256_final(&hash, computed, p->ctilde_bytes);
    if (!bytes_equal(c_tilde, computed, p->ctilde_bytes))
        return BBP_PQC_ERR_VERIFY;

    secure_zero(w, sizeof(*w));
    return BBP_PQC_OK;
}

int bbp_pqc_mldsa_verify_parts(
    uint16_t algorithm,
    const uint8_t *public_key, size_t public_key_size,
    const uint8_t *context, size_t context_size,
    const struct bbp_pqc_message_part *parts, size_t part_count,
    const uint8_t *signature, size_t signature_size,
    struct bbp_pqc_workspace *workspace)
{
    return mldsa_verify_parts(algorithm, public_key, public_key_size,
                              context, context_size, parts, part_count,
                              signature, signature_size, workspace);
}

int bbp_pqc_mldsa_verify(
    uint16_t algorithm,
    const uint8_t *public_key, size_t public_key_size,
    const uint8_t *context, size_t context_size,
    const uint8_t *message, size_t message_size,
    const uint8_t *signature, size_t signature_size,
    struct bbp_pqc_workspace *workspace)
{
    struct bbp_pqc_message_part part;
    part.data = message;
    part.size = message_size;
    return mldsa_verify_parts(algorithm, public_key, public_key_size,
                              context, context_size, &part,
                              message_size != 0 ? 1u : 0u,
                              signature, signature_size, workspace);
}

size_t bbp_pqc_mldsa_sign_workspace_size(uint16_t algorithm)
{
    if (mldsa_params_get(algorithm) == (const struct mldsa_params *)0) return 0;
    return sizeof(struct mldsa_sign_workspace);
}

size_t bbp_pqc_mldsa_keygen_workspace_size(uint16_t algorithm)
{
    if (mldsa_params_get(algorithm) == (const struct mldsa_params *)0) return 0;
    return sizeof(struct mldsa_keygen_workspace);
}

#ifdef BBP_PQC_ENABLE_SIGN
#include "mldsa_sign_impl.inc"
#endif