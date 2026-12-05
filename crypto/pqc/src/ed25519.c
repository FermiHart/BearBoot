/* SPDX-License-Identifier: BSD-3-Clause */
/* RFC 8032 Ed25519, implemented from the standard.
 *
 * Field arithmetic uses five 51-bit limbs over p = 2^255 - 19.
 * Points use extended homogeneous coordinates and the complete a = -1
 * formulas from RFC 8032 section 5.1.4. Verification additionally checks
 * canonical encodings, S < L, small-order inputs and prime-subgroup
 * membership; it does not multiply by the cofactor in the equation. */
#include <pqc/ed25519.h>
#include <pqc/sha512.h>

#define ED25519_FE_LIMBS 5u
#define ED25519_FE_MASK UINT64_C(0x7ffffffffffff)

typedef struct ed25519_u128_s {
    uint64_t lo;
    uint64_t hi;
} ed25519_u128;

static void ed25519_copy(uint8_t *destination, const uint8_t *source,
                         size_t size)
{
    size_t i;
    for (i = 0; i < size; ++i)
        destination[i] = source[i];
}

static int ed25519_equal(const uint8_t *a, const uint8_t *b, size_t size)
{
    uint8_t diff = 0;
    size_t i;
    for (i = 0; i < size; ++i)
        diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

struct ed25519_fe {
    uint64_t v[ED25519_FE_LIMBS];
};

struct ed25519_point {
    struct ed25519_fe x;
    struct ed25519_fe y;
    struct ed25519_fe z;
    struct ed25519_fe t;
};

struct ed25519_verify_workspace {
    struct ed25519_point a;
    struct ed25519_point r;
    struct ed25519_point p;
    struct ed25519_point q;
};

struct ed25519_sign_workspace {
    struct ed25519_point r;
};

/* d = -121665 / 121666 mod p, 2*d and sqrt(-1), generated from the
 * RFC 8032 integer definitions. */
static const struct ed25519_fe ed25519_d = {{
    UINT64_C(0x00034dca135978a3), UINT64_C(0x0001a8283b156ebd),
    UINT64_C(0x0005e7a26001c029), UINT64_C(0x000739c663a03cbb),
    UINT64_C(0x00052036cee2b6ff)
}};

static const struct ed25519_fe ed25519_d2 = {{
    UINT64_C(0x00069b9426b2f159), UINT64_C(0x00035050762add7a),
    UINT64_C(0x0003cf44c0038052), UINT64_C(0x0006738cc7407977),
    UINT64_C(0x0002406d9dc56dff)
}};

static const struct ed25519_fe ed25519_sqrt_m1 = {{
    UINT64_C(0x00061b274a0ea0b0), UINT64_C(0x0000d5a5fc8f189d),
    UINT64_C(0x0007ef5e9cbd0c60), UINT64_C(0x00078595a6804c9e),
    UINT64_C(0x0002b8324804fc1d)
}};

static const struct ed25519_fe ed25519_zero = {{0, 0, 0, 0, 0}};
static const struct ed25519_fe ed25519_one = {{1, 0, 0, 0, 0}};

/* Base point B, including T = X*Y. */
static const struct ed25519_fe ed25519_base_x = {{
    UINT64_C(0x00062d608f25d51a), UINT64_C(0x000412a4b4f6592a),
    UINT64_C(0x00075b7171a4b31d), UINT64_C(0x0001ff60527118fe),
    UINT64_C(0x000216936d3cd6e5)
}};
static const struct ed25519_fe ed25519_base_y = {{
    UINT64_C(0x0006666666666658), UINT64_C(0x0004cccccccccccc),
    UINT64_C(0x0001999999999999), UINT64_C(0x0003333333333333),
    UINT64_C(0x0006666666666666)
}};
static const struct ed25519_fe ed25519_base_z = {{1, 0, 0, 0, 0}};
static const struct ed25519_fe ed25519_base_t = {{
    UINT64_C(0x00068ab3a5b7dda3), UINT64_C(0x00000eea2a5eadbb),
    UINT64_C(0x0002af8df483c27e), UINT64_C(0x000332b375274732),
    UINT64_C(0x00067875f0fd78b7)
}};

static void ed25519_set_basepoint(struct ed25519_point *point)
{
    point->x = ed25519_base_x;
    point->y = ed25519_base_y;
    point->z = ed25519_base_z;
    point->t = ed25519_base_t;
}

/* L = 2^252 + 27742317777372353535851937790883648493. */
static const uint64_t ed25519_l_limbs[4] = {
    UINT64_C(0x5812631a5cf5d3ed), UINT64_C(0x14def9dea2f79cd6),
    UINT64_C(0x0000000000000000), UINT64_C(0x1000000000000000)
};

static const uint8_t ed25519_l_bytes[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
};

/* 8*p in redundant 51-bit limbs, used to keep subtraction positive. */
static const uint64_t ed25519_p8[5] = {
    UINT64_C(0x3fffffffffff68), UINT64_C(0x3ffffffffffff8),
    UINT64_C(0x3ffffffffffff8), UINT64_C(0x3ffffffffffff8),
    UINT64_C(0x3ffffffffffff8)
};

static const uint8_t ed25519_exp_p_minus_2[32] = {
    0xeb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f
};

static const uint8_t ed25519_exp_sqrt[32] = {
    0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x0f
};

static uint64_t load64_le(const uint8_t *p)
{
    return (uint64_t)p[0] | ((uint64_t)p[1] << 8) |
           ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static void store64_le(uint8_t *p, uint64_t value)
{
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
    p[2] = (uint8_t)(value >> 16);
    p[3] = (uint8_t)(value >> 24);
    p[4] = (uint8_t)(value >> 32);
    p[5] = (uint8_t)(value >> 40);
    p[6] = (uint8_t)(value >> 48);
    p[7] = (uint8_t)(value >> 56);
}

static void secure_wipe(void *ptr, size_t size)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (size-- != 0) *p++ = 0;
}

/* Weak reduction: enough for the next arithmetic operation. The strong
 * reducer below is used at encoding boundaries. */
static void fe_reduce_weak(struct ed25519_fe *h)
{
    uint64_t c;
    unsigned round;

    for (round = 0; round < 4u; ++round) {
        c = h->v[0] >> 51; h->v[0] &= ED25519_FE_MASK; h->v[1] += c;
        c = h->v[1] >> 51; h->v[1] &= ED25519_FE_MASK; h->v[2] += c;
        c = h->v[2] >> 51; h->v[2] &= ED25519_FE_MASK; h->v[3] += c;
        c = h->v[3] >> 51; h->v[3] &= ED25519_FE_MASK; h->v[4] += c;
        c = h->v[4] >> 51; h->v[4] &= ED25519_FE_MASK; h->v[0] += 19u * c;
    }
    c = h->v[0] >> 51; h->v[0] &= ED25519_FE_MASK; h->v[1] += c;
}

/* Strong reduction. Four carry/fold rounds turn any intermediate into
 * five limbs below 2^51 representing the same residue modulo p. */
static void fe_reduce_strong(struct ed25519_fe *h)
{
    uint64_t t0, t1, t2, t3, t4, high;
    unsigned round;

    for (round = 0; round < 4u; ++round) {
        t0 = h->v[0];
        t1 = h->v[1];
        t2 = h->v[2];
        t3 = h->v[3];
        t4 = h->v[4];

        high = t0 >> 51; t0 &= ED25519_FE_MASK; t1 = t1 + high;
        high = t1 >> 51; t1 &= ED25519_FE_MASK; t2 = t2 + high;
        high = t2 >> 51; t2 &= ED25519_FE_MASK; t3 = t3 + high;
        high = t3 >> 51; t3 &= ED25519_FE_MASK; t4 = t4 + high;
        high = t4 >> 51; t4 &= ED25519_FE_MASK;

        h->v[0] = t0 + 19u * high;
        h->v[1] = t1;
        h->v[2] = t2;
        h->v[3] = t3;
        h->v[4] = t4;
    }
}

static void fe_from_bytes(struct ed25519_fe *h, const uint8_t in[32])
{
    h->v[0] = load64_le(in) & ED25519_FE_MASK;
    h->v[1] = (load64_le(in + 6u) >> 3) & ED25519_FE_MASK;
    h->v[2] = (load64_le(in + 12u) >> 6) & ED25519_FE_MASK;
    h->v[3] = (load64_le(in + 19u) >> 1) & ED25519_FE_MASK;
    h->v[4] = (load64_le(in + 24u) >> 12) & ED25519_FE_MASK;
}

static void fe_to_bytes(uint8_t out[32], const struct ed25519_fe *f)
{
    struct ed25519_fe h = *f;
    uint64_t t0, t1, t2, t3, t4, mask;

    fe_reduce_strong(&h);

    /* h < 2^255 now. Add 19 and test bit 255 to subtract p once. */
    t0 = h.v[0] + 19u;
    t1 = h.v[1] + (t0 >> 51); t0 &= ED25519_FE_MASK;
    t2 = h.v[2] + (t1 >> 51); t1 &= ED25519_FE_MASK;
    t3 = h.v[3] + (t2 >> 51); t2 &= ED25519_FE_MASK;
    t4 = h.v[4] + (t3 >> 51); t3 &= ED25519_FE_MASK;

    mask = 0u - (t4 >> 51);
    t4 &= ED25519_FE_MASK;
    t0 = (h.v[0] & ~mask) | (t0 & mask);
    t1 = (h.v[1] & ~mask) | (t1 & mask);
    t2 = (h.v[2] & ~mask) | (t2 & mask);
    t3 = (h.v[3] & ~mask) | (t3 & mask);
    t4 = (h.v[4] & ~mask) | (t4 & mask);

    store64_le(out, t0 | (t1 << 51));
    store64_le(out + 8u, (t1 >> 13) | (t2 << 38));
    store64_le(out + 16u, (t2 >> 26) | (t3 << 25));
    store64_le(out + 24u, (t3 >> 39) | (t4 << 12));
}

static int fe_equal(const struct ed25519_fe *a, const struct ed25519_fe *b)
{
    uint8_t encoded_a[32];
    uint8_t encoded_b[32];
    uint8_t difference = 0;
    unsigned i;

    fe_to_bytes(encoded_a, a);
    fe_to_bytes(encoded_b, b);
    for (i = 0; i < 32u; ++i) difference |= encoded_a[i] ^ encoded_b[i];
    return difference == 0;
}

static int fe_is_zero(const struct ed25519_fe *a)
{
    uint8_t encoded[32];
    uint8_t difference = 0;
    unsigned i;

    fe_to_bytes(encoded, a);
    for (i = 0; i < 32u; ++i) difference |= encoded[i];
    return difference == 0;
}

static void fe_add(struct ed25519_fe *h,
                   const struct ed25519_fe *f, const struct ed25519_fe *g)
{
    unsigned i;
    for (i = 0; i < ED25519_FE_LIMBS; ++i) h->v[i] = f->v[i] + g->v[i];
    fe_reduce_weak(h);
}

static void fe_sub(struct ed25519_fe *h,
                   const struct ed25519_fe *f, const struct ed25519_fe *g)
{
    unsigned i;
    for (i = 0; i < ED25519_FE_LIMBS; ++i) {
        h->v[i] = f->v[i] + ed25519_p8[i] - g->v[i];
    }
    fe_reduce_weak(h);
}

static void fe_neg(struct ed25519_fe *h, const struct ed25519_fe *f)
{
    fe_sub(h, &ed25519_zero, f);
}

static ed25519_u128 u128_from_u64(uint64_t value)
{
    ed25519_u128 out;
    out.lo = value;
    out.hi = 0;
    return out;
}

static ed25519_u128 u128_add(ed25519_u128 a, ed25519_u128 b)
{
    ed25519_u128 out;
    out.lo = a.lo + b.lo;
    out.hi = a.hi + b.hi + (out.lo < a.lo ? 1u : 0u);
    return out;
}

static ed25519_u128 u128_mul64(uint64_t a, uint64_t b)
{
    uint64_t a0 = a & 0xffffffffu;
    uint64_t a1 = a >> 32;
    uint64_t b0 = b & 0xffffffffu;
    uint64_t b1 = b >> 32;
    uint64_t p00 = a0 * b0;
    uint64_t p01 = a0 * b1;
    uint64_t p10 = a1 * b0;
    uint64_t p11 = a1 * b1;
    uint64_t middle = (p00 >> 32) + (p01 & 0xffffffffu) +
                      (p10 & 0xffffffffu);
    ed25519_u128 out;
    out.lo = (p00 & 0xffffffffu) | (middle << 32);
    out.hi = p11 + (p01 >> 32) + (p10 >> 32) + (middle >> 32);
    return out;
}

static ed25519_u128 u128_mul_small(ed25519_u128 a, uint64_t b)
{
    ed25519_u128 low = u128_mul64(a.lo, b);
    ed25519_u128 high = u128_mul64(a.hi, b);
    low.hi += high.lo;
    return low;
}

static uint64_t u128_low(ed25519_u128 a)
{
    return a.lo;
}

static uint64_t u128_shr51(ed25519_u128 a)
{
    return (a.lo >> 51) | (a.hi << 13);
}

static void fe_mul(struct ed25519_fe *h,
                    const struct ed25519_fe *f, const struct ed25519_fe *g)
{
    uint64_t f0 = f->v[0], f1 = f->v[1], f2 = f->v[2];
    uint64_t f3 = f->v[3], f4 = f->v[4];
    uint64_t g0 = g->v[0], g1 = g->v[1], g2 = g->v[2];
    uint64_t g3 = g->v[3], g4 = g->v[4];
    ed25519_u128 t0, t1, t2, t3, t4, u;
    uint64_t h0, h1, h2, h3, h4, c;

    t0 = u128_mul64(f0, g0);
    u = u128_mul64(f1, g4);
    u = u128_add(u, u128_mul64(f2, g3));
    u = u128_add(u, u128_mul64(f3, g2));
    u = u128_add(u, u128_mul64(f4, g1));
    t0 = u128_add(t0, u128_mul_small(u, 19u));

    t1 = u128_mul64(f0, g1);
    t1 = u128_add(t1, u128_mul64(f1, g0));
    u = u128_mul64(f2, g4);
    u = u128_add(u, u128_mul64(f3, g3));
    u = u128_add(u, u128_mul64(f4, g2));
    t1 = u128_add(t1, u128_mul_small(u, 19u));

    t2 = u128_mul64(f0, g2);
    t2 = u128_add(t2, u128_mul64(f1, g1));
    t2 = u128_add(t2, u128_mul64(f2, g0));
    u = u128_mul64(f3, g4);
    u = u128_add(u, u128_mul64(f4, g3));
    t2 = u128_add(t2, u128_mul_small(u, 19u));

    t3 = u128_mul64(f0, g3);
    t3 = u128_add(t3, u128_mul64(f1, g2));
    t3 = u128_add(t3, u128_mul64(f2, g1));
    t3 = u128_add(t3, u128_mul64(f3, g0));
    t3 = u128_add(t3, u128_mul_small(u128_mul64(f4, g4), 19u));

    t4 = u128_mul64(f0, g4);
    t4 = u128_add(t4, u128_mul64(f1, g3));
    t4 = u128_add(t4, u128_mul64(f2, g2));
    t4 = u128_add(t4, u128_mul64(f3, g1));
    t4 = u128_add(t4, u128_mul64(f4, g0));

    c = u128_shr51(t0); h0 = u128_low(t0) & ED25519_FE_MASK;
    t1 = u128_add(t1, u128_from_u64(c));
    c = u128_shr51(t1); h1 = u128_low(t1) & ED25519_FE_MASK;
    t2 = u128_add(t2, u128_from_u64(c));
    c = u128_shr51(t2); h2 = u128_low(t2) & ED25519_FE_MASK;
    t3 = u128_add(t3, u128_from_u64(c));
    c = u128_shr51(t3); h3 = u128_low(t3) & ED25519_FE_MASK;
    t4 = u128_add(t4, u128_from_u64(c));
    c = u128_shr51(t4); h4 = u128_low(t4) & ED25519_FE_MASK;
    h0 += 19u * c;

    h->v[0] = h0;
    h->v[1] = h1;
    h->v[2] = h2;
    h->v[3] = h3;
    h->v[4] = h4;
    fe_reduce_weak(h);
}

static void fe_sq(struct ed25519_fe *h, const struct ed25519_fe *f)
{
    fe_mul(h, f, f);
}

static void fe_pow(struct ed25519_fe *out, const struct ed25519_fe *base,
                   const uint8_t exponent[32], unsigned highest_bit)
{
    struct ed25519_fe result = ed25519_one;
    struct ed25519_fe b = *base;
    unsigned i;

    for (i = highest_bit + 1u; i-- > 0u;) {
        unsigned bit = (exponent[i >> 3] >> (i & 7u)) & 1u;
        fe_sq(&result, &result);
        if (bit != 0) fe_mul(&result, &result, &b);
    }
    *out = result;
    secure_wipe(&result, sizeof(result));
    secure_wipe(&b, sizeof(b));
}

static void fe_invert(struct ed25519_fe *out, const struct ed25519_fe *z)
{
    fe_pow(out, z, ed25519_exp_p_minus_2, 254u);
}

static void point_identity(struct ed25519_point *p)
{
    p->x = ed25519_zero;
    p->y = ed25519_one;
    p->z = ed25519_one;
    p->t = ed25519_zero;
}

static void point_add(struct ed25519_point *r,
                      const struct ed25519_point *p,
                      const struct ed25519_point *q)
{
    struct ed25519_fe a, b, c, d, e, f, g, h, t0, t1;
    struct ed25519_fe x3, y3, z3, t3;

    fe_sub(&t0, &p->y, &p->x);
    fe_sub(&t1, &q->y, &q->x);
    fe_mul(&a, &t0, &t1);
    fe_add(&t0, &p->y, &p->x);
    fe_add(&t1, &q->y, &q->x);
    fe_mul(&b, &t0, &t1);
    fe_mul(&c, &p->t, &q->t);
    fe_mul(&c, &c, &ed25519_d2);
    fe_mul(&d, &p->z, &q->z);
    fe_add(&d, &d, &d);
    fe_sub(&e, &b, &a);
    fe_sub(&f, &d, &c);
    fe_add(&g, &d, &c);
    fe_add(&h, &b, &a);
    fe_mul(&x3, &e, &f);
    fe_mul(&y3, &g, &h);
    fe_mul(&t3, &e, &h);
    fe_mul(&z3, &f, &g);

    r->x = x3;
    r->y = y3;
    r->z = z3;
    r->t = t3;
}

static void point_double(struct ed25519_point *r,
                         const struct ed25519_point *p)
{
    struct ed25519_fe a, b, c, e, f, g, h, t;
    struct ed25519_fe x3, y3, z3, t3;

    fe_sq(&a, &p->x);
    fe_sq(&b, &p->y);
    fe_sq(&c, &p->z);
    fe_add(&c, &c, &c);
    fe_add(&h, &a, &b);
    fe_add(&t, &p->x, &p->y);
    fe_sq(&t, &t);
    fe_sub(&e, &h, &t);
    fe_sub(&g, &a, &b);
    fe_add(&f, &c, &g);
    fe_mul(&x3, &e, &f);
    fe_mul(&y3, &g, &h);
    fe_mul(&t3, &e, &h);
    fe_mul(&z3, &f, &g);

    r->x = x3;
    r->y = y3;
    r->z = z3;
    r->t = t3;
}

static void point_select(struct ed25519_point *r,
                         const struct ed25519_point *p,
                         const struct ed25519_point *q, uint64_t bit)
{
    uint64_t mask = 0u - (bit & 1u);
    unsigned i;

    for (i = 0; i < ED25519_FE_LIMBS; ++i) {
        r->x.v[i] = (p->x.v[i] & ~mask) | (q->x.v[i] & mask);
        r->y.v[i] = (p->y.v[i] & ~mask) | (q->y.v[i] & mask);
        r->z.v[i] = (p->z.v[i] & ~mask) | (q->z.v[i] & mask);
        r->t.v[i] = (p->t.v[i] & ~mask) | (q->t.v[i] & mask);
    }
}

/* Fixed 256-iteration schedule. The C source has no secret-dependent
 * branch or table index; compiler/CPU behavior is not guaranteed. */
static void point_scalarmult(struct ed25519_point *r,
                             const uint8_t scalar[32],
                             const struct ed25519_point *p)
{
    struct ed25519_point q;
    struct ed25519_point t;
    unsigned i;

    point_identity(&q);
    for (i = 256u; i-- > 0u;) {
        uint64_t bit = (scalar[i >> 3] >> (i & 7u)) & 1u;
        point_double(&q, &q);
        point_add(&t, &q, p);
        point_select(&q, &q, &t, bit);
    }
    *r = q;
    secure_wipe(&q, sizeof(q));
    secure_wipe(&t, sizeof(t));
}

static int point_equal(const struct ed25519_point *p,
                       const struct ed25519_point *q)
{
    struct ed25519_fe lhs, rhs;

    fe_mul(&lhs, &p->x, &q->z);
    fe_mul(&rhs, &q->x, &p->z);
    if (!fe_equal(&lhs, &rhs)) return 0;
    fe_mul(&lhs, &p->y, &q->z);
    fe_mul(&rhs, &q->y, &p->z);
    return fe_equal(&lhs, &rhs);
}

static void point_compress(uint8_t out[32], const struct ed25519_point *p)
{
    struct ed25519_fe zinv, x, y;
    uint8_t x_bytes[32];

    fe_invert(&zinv, &p->z);
    fe_mul(&x, &p->x, &zinv);
    fe_mul(&y, &p->y, &zinv);
    fe_to_bytes(out, &y);
    fe_to_bytes(x_bytes, &x);
    out[31] |= (uint8_t)((x_bytes[0] & 1u) << 7);
    secure_wipe(&zinv, sizeof(zinv));
    secure_wipe(&x, sizeof(x));
    secure_wipe(&y, sizeof(y));
    secure_wipe(x_bytes, sizeof(x_bytes));
}

static int point_decode(struct ed25519_point *p, const uint8_t in[32])
{
    uint8_t y_bytes[32];
    uint8_t canonical[32];
    uint8_t x_bytes[32];
    uint8_t sign = (uint8_t)(in[31] >> 7);
    struct ed25519_fe y, y2, u, v, vinv, x2, x, check;

    ed25519_copy(y_bytes, in, 32u);
    y_bytes[31] &= 0x7fu;
    fe_from_bytes(&y, y_bytes);
    fe_to_bytes(canonical, &y);
    if (!ed25519_equal(canonical, y_bytes, 32u)) return 0;

    fe_sq(&y2, &y);
    fe_mul(&v, &ed25519_d, &y2);
    fe_add(&v, &v, &ed25519_one);
    fe_sub(&u, &y2, &ed25519_one);
    fe_invert(&vinv, &v);
    fe_mul(&x2, &u, &vinv);

    fe_pow(&x, &x2, ed25519_exp_sqrt, 251u);
    fe_sq(&check, &x);
    if (!fe_equal(&check, &x2)) {
        fe_mul(&x, &x, &ed25519_sqrt_m1);
        fe_sq(&check, &x);
        if (!fe_equal(&check, &x2)) return 0;
    }

    if (fe_is_zero(&x) && sign != 0) return 0;
    fe_to_bytes(x_bytes, &x);
    if ((x_bytes[0] & 1u) != sign) fe_neg(&x, &x);

    p->x = x;
    p->y = y;
    p->z = ed25519_one;
    fe_mul(&p->t, &x, &y);
    return 1;
}

static int point_is_small_order(const struct ed25519_point *p)
{
    struct ed25519_point q = *p;
    struct ed25519_point identity;
    unsigned i;

    point_identity(&identity);
    for (i = 0; i < 3u; ++i) point_double(&q, &q);
    return point_equal(&q, &identity);
}

static int point_in_prime_subgroup(const struct ed25519_point *p)
{
    struct ed25519_point q;
    struct ed25519_point identity;

    point_identity(&identity);
    point_scalarmult(&q, ed25519_l_bytes, p);
    return point_equal(&q, &identity);
}

static int message_parts_validate(const struct bbp_pqc_message_part *parts,
                                  size_t part_count)
{
    size_t i;

    if (part_count != 0 && parts == (const struct bbp_pqc_message_part *)0) {
        return BBP_PQC_ERR_NULL;
    }
    for (i = 0; i < part_count; ++i) {
        if (parts[i].size != 0 && parts[i].data == (const uint8_t *)0) {
            return BBP_PQC_ERR_NULL;
        }
    }
    return BBP_PQC_OK;
}

static void hash_parts(struct bbp_pqc_sha512_ctx *ctx,
                       const struct bbp_pqc_message_part *parts,
                       size_t part_count)
{
    size_t i;
    for (i = 0; i < part_count; ++i) {
        bbp_pqc_sha512_update(ctx, parts[i].data, parts[i].size);
    }
}

static void scalar_load4(uint64_t out[4], const uint8_t in[32])
{
    out[0] = load64_le(in);
    out[1] = load64_le(in + 8u);
    out[2] = load64_le(in + 16u);
    out[3] = load64_le(in + 24u);
}

static void scalar_store4(uint8_t out[32], const uint64_t in[4])
{
    store64_le(out, in[0]);
    store64_le(out + 8u, in[1]);
    store64_le(out + 16u, in[2]);
    store64_le(out + 24u, in[3]);
}

/* out = a - L, returns borrow. a and L are 256-bit little-endian. */
static uint64_t scalar_sub_l(uint64_t out[4], const uint64_t a[4])
{
    uint64_t borrow = 0;
    unsigned i;

    for (i = 0; i < 4u; ++i) {
        uint64_t sub = ed25519_l_limbs[i] + borrow;
        uint64_t ai = a[i];
        out[i] = ai - sub;
        borrow = ai < sub ? 1u : 0u;
    }
    return borrow;
}

/* Multiply the accumulator by two, add one bit and reduce modulo L.
 * Fixed schedule; selection is branchless at the C level. */
static void scalar_double_reduce(uint64_t r[4], uint64_t bit)
{
    uint64_t doubled[4];
    uint64_t reduced[4];
    uint64_t borrow, mask;
    unsigned i;

    doubled[0] = (r[0] << 1) | (bit & 1u);
    doubled[1] = (r[1] << 1) | (r[0] >> 63);
    doubled[2] = (r[2] << 1) | (r[1] >> 63);
    doubled[3] = (r[3] << 1) | (r[2] >> 63);

    borrow = scalar_sub_l(reduced, doubled);
    mask = 0u - (borrow ^ 1u);
    for (i = 0; i < 4u; ++i) {
        r[i] = (doubled[i] & ~mask) | (reduced[i] & mask);
    }
}

static void scalar_reduce512(uint8_t out[32], const uint8_t in[64])
{
    uint64_t r[4] = {0, 0, 0, 0};
    unsigned i;

    for (i = 512u; i-- > 0u;) {
        uint64_t bit = (in[i >> 3] >> (i & 7u)) & 1u;
        scalar_double_reduce(r, bit);
    }
    scalar_store4(out, r);
    secure_wipe(r, sizeof(r));
}

#ifdef BBP_PQC_ED25519_ENABLE_SIGN
static void scalar_multiply_wide(uint8_t out[64],
                                  const uint8_t a[32], const uint8_t b[32])
{
    uint64_t av[4], bv[4], product[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    ed25519_u128 carry;
    unsigned i;
    unsigned j;

    scalar_load4(av, a);
    scalar_load4(bv, b);
    for (i = 0; i < 4u; ++i) {
        carry = u128_from_u64(0);
        for (j = 0; j < 4u; ++j) {
            ed25519_u128 t = u128_add(
                u128_add(u128_mul64(av[i], bv[j]),
                         u128_from_u64(product[i + j])), carry);
            product[i + j] = u128_low(t);
            carry = u128_from_u64(t.hi);
        }
        product[i + 4u] = u128_low(carry);
    }
    for (i = 0; i < 8u; ++i) store64_le(out + (size_t)i * 8u, product[i]);
    secure_wipe(av, sizeof(av));
    secure_wipe(bv, sizeof(bv));
    secure_wipe(product, sizeof(product));
}

/* out = (a*b + r) mod L, with a, b, r interpreted little-endian. */
static void scalar_muladd(uint8_t out[32], const uint8_t a[32],
                          const uint8_t b[32], const uint8_t r[32])
{
    uint8_t wide[64];
    uint8_t reduced[32];
    uint64_t av[4], rv[4], sum[4], sub[4];
    ed25519_u128 carry;
    uint64_t borrow, mask;
    unsigned i;

    scalar_multiply_wide(wide, a, b);
    scalar_reduce512(reduced, wide);
    scalar_load4(av, reduced);
    scalar_load4(rv, r);

    carry = u128_from_u64(0);
    for (i = 0; i < 4u; ++i) {
        ed25519_u128 t = u128_add(
            u128_add(u128_from_u64(av[i]), u128_from_u64(rv[i])), carry);
        sum[i] = u128_low(t);
        carry = u128_from_u64(t.hi);
    }
    borrow = scalar_sub_l(sub, sum);
    mask = 0u - (borrow ^ 1u);
    for (i = 0; i < 4u; ++i) {
        sum[i] = (sum[i] & ~mask) | (sub[i] & mask);
    }
    scalar_store4(out, sum);
    secure_wipe(wide, sizeof(wide));
    secure_wipe(reduced, sizeof(reduced));
    secure_wipe(av, sizeof(av));
    secure_wipe(rv, sizeof(rv));
    secure_wipe(sum, sizeof(sum));
    secure_wipe(sub, sizeof(sub));
}
#endif /* BBP_PQC_ED25519_ENABLE_SIGN */

size_t bbp_pqc_ed25519_public_key_size(void)
{
    return BBP_PQC_ED25519_PUBLIC_KEY_SIZE;
}

size_t bbp_pqc_ed25519_secret_key_size(void)
{
    return BBP_PQC_ED25519_SECRET_KEY_SIZE;
}

size_t bbp_pqc_ed25519_signature_size(void)
{
    return BBP_PQC_ED25519_SIGNATURE_SIZE;
}

size_t bbp_pqc_ed25519_verify_workspace_size(void)
{
    return sizeof(struct ed25519_verify_workspace);
}

size_t bbp_pqc_ed25519_sign_workspace_size(void)
{
    return sizeof(struct ed25519_sign_workspace);
}

int bbp_pqc_ed25519_keypair_from_seed(
    const uint8_t seed[BBP_PQC_ED25519_SEED_SIZE],
    uint8_t public_key[BBP_PQC_ED25519_PUBLIC_KEY_SIZE],
    uint8_t secret_key[BBP_PQC_ED25519_SECRET_KEY_SIZE])
{
    struct ed25519_point a;
    struct ed25519_point base;
    uint8_t digest[BBP_PQC_SHA512_SIZE];

    if (seed == (const uint8_t *)0 || public_key == (uint8_t *)0 ||
        secret_key == (uint8_t *)0) {
        return BBP_PQC_ERR_NULL;
    }

    bbp_pqc_sha512(seed, BBP_PQC_ED25519_SEED_SIZE, digest);
    digest[0] &= 248u;
    digest[31] &= 127u;
    digest[31] |= 64u;
    ed25519_set_basepoint(&base);
    point_scalarmult(&a, digest, &base);
    point_compress(public_key, &a);

    ed25519_copy(secret_key, seed, BBP_PQC_ED25519_SEED_SIZE);
    ed25519_copy(secret_key + BBP_PQC_ED25519_SEED_SIZE, public_key,
           BBP_PQC_ED25519_PUBLIC_KEY_SIZE);
    secure_wipe(digest, sizeof(digest));
    secure_wipe(&a, sizeof(a));
    return BBP_PQC_OK;
}

int bbp_pqc_ed25519_verify_parts(
    const uint8_t public_key[BBP_PQC_ED25519_PUBLIC_KEY_SIZE],
    const struct bbp_pqc_message_part *parts, size_t part_count,
    const uint8_t signature[BBP_PQC_ED25519_SIGNATURE_SIZE],
    struct bbp_pqc_workspace *workspace)
{
    struct ed25519_verify_workspace *w;
    struct bbp_pqc_sha512_ctx hash;
    struct ed25519_point base;
    uint8_t digest[BBP_PQC_SHA512_SIZE];
    uint8_t k[32];
    int status;

    if (public_key == (const uint8_t *)0 ||
        signature == (const uint8_t *)0 ||
        workspace == (struct bbp_pqc_workspace *)0) {
        return BBP_PQC_ERR_NULL;
    }
    status = message_parts_validate(parts, part_count);
    if (status != BBP_PQC_OK) return status;
    if (workspace->data == (uint8_t *)0 ||
        workspace->size < sizeof(*w) ||
        ((uintptr_t)workspace->data & 7u) != 0) {
        return BBP_PQC_ERR_WORKSPACE;
    }
    w = (struct ed25519_verify_workspace *)(void *)workspace->data;

    ed25519_set_basepoint(&base);
    if (!point_decode(&w->a, public_key) || !point_decode(&w->r, signature)) {
        return BBP_PQC_ERR_ENCODING;
    }
    {
        uint64_t sv[4];
        uint64_t reduced[4];
        scalar_load4(sv, signature + 32u);
        if (scalar_sub_l(reduced, sv) == 0) return BBP_PQC_ERR_ENCODING;
    }
    if (point_is_small_order(&w->a) || point_is_small_order(&w->r)) {
        return BBP_PQC_ERR_VERIFY;
    }
    if (!point_in_prime_subgroup(&w->a) ||
        !point_in_prime_subgroup(&w->r)) {
        return BBP_PQC_ERR_VERIFY;
    }

    bbp_pqc_sha512_init(&hash);
    bbp_pqc_sha512_update(&hash, signature, 32u);
    bbp_pqc_sha512_update(&hash, public_key, 32u);
    hash_parts(&hash, parts, part_count);
    bbp_pqc_sha512_final(&hash, digest);
    scalar_reduce512(k, digest);

    point_scalarmult(&w->p, signature + 32u, &base);
    point_scalarmult(&w->q, k, &w->a);
    point_add(&w->q, &w->r, &w->q);
    if (!point_equal(&w->p, &w->q)) return BBP_PQC_ERR_VERIFY;
    return BBP_PQC_OK;
}

int bbp_pqc_ed25519_verify(
    const uint8_t public_key[BBP_PQC_ED25519_PUBLIC_KEY_SIZE],
    const uint8_t *message, size_t message_size,
    const uint8_t signature[BBP_PQC_ED25519_SIGNATURE_SIZE],
    struct bbp_pqc_workspace *workspace)
{
    struct bbp_pqc_message_part part;

    part.data = message;
    part.size = message_size;
    return bbp_pqc_ed25519_verify_parts(
        public_key, &part, message_size != 0 ? 1u : 0u, signature, workspace);
}

#ifdef BBP_PQC_ED25519_ENABLE_SIGN
int bbp_pqc_ed25519_sign_parts(
    const uint8_t secret_key[BBP_PQC_ED25519_SECRET_KEY_SIZE],
    const struct bbp_pqc_message_part *parts, size_t part_count,
    uint8_t signature[BBP_PQC_ED25519_SIGNATURE_SIZE],
    struct bbp_pqc_workspace *workspace)
{
    struct ed25519_sign_workspace *w;
    struct bbp_pqc_sha512_ctx hash;
    struct ed25519_point base;
    uint8_t digest[BBP_PQC_SHA512_SIZE];
    uint8_t nonce_hash[BBP_PQC_SHA512_SIZE];
    uint8_t nonce[32];
    uint8_t challenge[BBP_PQC_SHA512_SIZE];
    uint8_t k[32];
    uint8_t s[32];
    int status;

    if (secret_key == (const uint8_t *)0 ||
        signature == (uint8_t *)0 ||
        workspace == (struct bbp_pqc_workspace *)0) {
        return BBP_PQC_ERR_NULL;
    }
    status = message_parts_validate(parts, part_count);
    if (status != BBP_PQC_OK) return status;
    if (workspace->data == (uint8_t *)0 ||
        workspace->size < sizeof(*w) ||
        ((uintptr_t)workspace->data & 7u) != 0) {
        return BBP_PQC_ERR_WORKSPACE;
    }
    w = (struct ed25519_sign_workspace *)(void *)workspace->data;

    ed25519_set_basepoint(&base);
    bbp_pqc_sha512(secret_key, BBP_PQC_ED25519_SEED_SIZE, digest);
    digest[0] &= 248u;
    digest[31] &= 127u;
    digest[31] |= 64u;

    bbp_pqc_sha512_init(&hash);
    bbp_pqc_sha512_update(&hash, digest + 32u, 32u);
    hash_parts(&hash, parts, part_count);
    bbp_pqc_sha512_final(&hash, nonce_hash);
    scalar_reduce512(nonce, nonce_hash);

    point_scalarmult(&w->r, nonce, &base);
    point_compress(signature, &w->r);

    bbp_pqc_sha512_init(&hash);
    bbp_pqc_sha512_update(&hash, signature, 32u);
    bbp_pqc_sha512_update(&hash, secret_key + BBP_PQC_ED25519_SEED_SIZE,
                          BBP_PQC_ED25519_PUBLIC_KEY_SIZE);
    hash_parts(&hash, parts, part_count);
    bbp_pqc_sha512_final(&hash, challenge);
    scalar_reduce512(k, challenge);

    scalar_muladd(s, k, digest, nonce);
    ed25519_copy(signature + 32u, s, 32u);

    secure_wipe(digest, sizeof(digest));
    secure_wipe(nonce_hash, sizeof(nonce_hash));
    secure_wipe(nonce, sizeof(nonce));
    secure_wipe(challenge, sizeof(challenge));
    secure_wipe(k, sizeof(k));
    secure_wipe(s, sizeof(s));
    secure_wipe(&hash, sizeof(hash));
    secure_wipe(w, sizeof(*w));
    return BBP_PQC_OK;
}

int bbp_pqc_ed25519_sign(
    const uint8_t secret_key[BBP_PQC_ED25519_SECRET_KEY_SIZE],
    const uint8_t *message, size_t message_size,
    uint8_t signature[BBP_PQC_ED25519_SIGNATURE_SIZE],
    struct bbp_pqc_workspace *workspace)
{
    struct bbp_pqc_message_part part;

    part.data = message;
    part.size = message_size;
    return bbp_pqc_ed25519_sign_parts(
        secret_key, &part, message_size != 0 ? 1u : 0u, signature, workspace);
}
#endif /* BBP_PQC_ED25519_ENABLE_SIGN */