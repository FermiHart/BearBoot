/* Included by mldsa.c with BBP_PQC_ENABLE_SIGN. Host-side key generation and
 * signing. This code is deliberately excluded from verify-only builds. */

static int sign_coeff_from_halfbyte(uint8_t value, uint8_t eta)
{
    if (eta == 2u) {
        if (value < 15u) return 2 - (int)(value % 5u);
    } else if (eta == 4u) {
        if (value < 9u) return 4 - (int)value;
    }
    return -99;
}

static void sign_poly_uniform_eta(mldsa_poly a, const uint8_t seed[64],
                                  uint16_t nonce, uint8_t eta)
{
    struct bbp_pqc_keccak_ctx ctx;
    uint8_t input[66];
    uint8_t byte;
    unsigned int j = 0;

    copy_bytes(input, seed, 64u);
    input[64] = (uint8_t)(nonce & 0xffu);
    input[65] = (uint8_t)(nonce >> 8);
    bbp_pqc_shake256_init(&ctx);
    bbp_pqc_sha3_update(&ctx, input, sizeof(input));
    bbp_pqc_shake256_final(&ctx, &byte, 1u);
    while (j < MLDSA_N) {
        int first = sign_coeff_from_halfbyte((uint8_t)(byte & 0x0fu), eta);
        int second = sign_coeff_from_halfbyte((uint8_t)(byte >> 4), eta);
        if (first != -99) {
            int32_t value = first;
            if (value < 0) value += MLDSA_Q;
            a[j++] = value;
        }
        if (second != -99 && j < MLDSA_N) {
            int32_t value = second;
            if (value < 0) value += MLDSA_Q;
            a[j++] = value;
        }
        if (j < MLDSA_N) bbp_pqc_shake256_squeeze(&ctx, &byte, 1u);
    }
    secure_zero(input, sizeof(input));
    secure_zero(&ctx, sizeof(ctx));
    secure_zero(&byte, sizeof(byte));
}

static void sign_poly_uniform_gamma1(mldsa_poly a, const uint8_t seed[64],
                                     uint16_t nonce, uint32_t gamma1,
                                     unsigned int z_bits)
{
    struct bbp_pqc_keccak_ctx ctx;
    uint8_t input[66];
    uint8_t buffer[640];
    size_t size = (size_t)z_bits * 32u;

    copy_bytes(input, seed, 64u);
    input[64] = (uint8_t)(nonce & 0xffu);
    input[65] = (uint8_t)(nonce >> 8);
    bbp_pqc_shake256_init(&ctx);
    bbp_pqc_sha3_update(&ctx, input, sizeof(input));
    bbp_pqc_shake256_final(&ctx, buffer, size);
    unpack_signed(a, (int32_t)gamma1, z_bits, buffer);
    secure_zero(input, sizeof(input));
    secure_zero(buffer, sizeof(buffer));
    secure_zero(&ctx, sizeof(ctx));
}

static void sign_poly_power2round(mldsa_poly t1, mldsa_poly t0,
                                  const mldsa_poly t)
{
    unsigned int i;
    for (i = 0; i < MLDSA_N; ++i) {
        int32_t r = t[i];
        int32_t r0 = r & ((1 << MLDSA_D) - 1);
        if (r0 > (1 << (MLDSA_D - 1))) r0 -= (1 << MLDSA_D);
        t0[i] = r0;
        t1[i] = (r - r0) >> MLDSA_D;
    }
}

static int32_t sign_decompose_low(int32_t r, uint32_t gamma2)
{
    int32_t r0 = r % (int32_t)(2u * gamma2);
    if (r0 > (int32_t)gamma2) r0 -= (int32_t)(2u * gamma2);
    return r0;
}

static int32_t sign_high_bits(int32_t r, uint32_t gamma2)
{
    int32_t r0 = sign_decompose_low(r, gamma2);
    if (r - r0 == MLDSA_Q - 1) return 0;
    return (r - r0) / (int32_t)(2u * gamma2);
}

static int32_t sign_low_bits(int32_t r, uint32_t gamma2)
{
    int32_t r0 = sign_decompose_low(r, gamma2);
    if (r - r0 == MLDSA_Q - 1) return r0 - 1;
    return r0;
}

static void sign_poly_low_bits(mldsa_poly out, const mldsa_poly in,
                               uint32_t gamma2)
{
    unsigned int i;
    for (i = 0; i < MLDSA_N; ++i) out[i] = sign_low_bits(in[i], gamma2);
}

static void sign_poly_high_bits(mldsa_poly out, const mldsa_poly in,
                                uint32_t gamma2)
{
    unsigned int i;
    for (i = 0; i < MLDSA_N; ++i) out[i] = sign_high_bits(in[i], gamma2);
}

static void sign_make_hint(mldsa_poly h, const mldsa_poly r,
                           const mldsa_poly z, uint32_t gamma2)
{
    unsigned int i;
    for (i = 0; i < MLDSA_N; ++i) {
        int32_t r1 = sign_high_bits(r[i], gamma2);
        int32_t v1 = sign_high_bits(add_mod(r[i], z[i]), gamma2);
        h[i] = (r1 != v1) ? 1 : 0;
    }
}

static int sign_hint_pack(uint8_t *out, const mldsa_polyveck *h,
                          const struct mldsa_params *p)
{
    unsigned int index = 0;
    unsigned int i;
    unsigned int j;

    for (i = 0; i < (unsigned int)p->omega + p->k; ++i) out[i] = 0;
    for (i = 0; i < p->k; ++i) {
        for (j = 0; j < MLDSA_N; ++j) {
            if (h->v[i][j] != 0) {
                if (index >= p->omega) return 0;
                out[index++] = (uint8_t)j;
            }
        }
        out[p->omega + i] = (uint8_t)index;
    }
    return 1;
}

static void sign_expand_matrix(mldsa_polyvecl matrix[MLDSA_MAX_K],
                               const uint8_t rho[32],
                               const struct mldsa_params *p)
{
    unsigned int row;
    unsigned int column;
    for (row = 0; row < p->k; ++row) {
        for (column = 0; column < p->l; ++column) {
            poly_uniform_ntt(matrix[row].v[column], rho,
                             (uint8_t)column, (uint8_t)row);
        }
    }
}

static void sign_expand_s(mldsa_polyvecl *s1, mldsa_polyveck *s2,
                          const uint8_t rho_prime[64],
                          const struct mldsa_params *p)
{
    unsigned int i;
    for (i = 0; i < p->l; ++i) {
        sign_poly_uniform_eta(s1->v[i], rho_prime, (uint16_t)i, p->eta);
    }
    for (i = 0; i < p->k; ++i) {
        sign_poly_uniform_eta(s2->v[i], rho_prime,
                              (uint16_t)(i + p->l), p->eta);
    }
}

static void sign_unpack_signed_raw(mldsa_poly value, int32_t b,
                                   unsigned int bits, const uint8_t *in)
{
    mldsa_poly encoded;
    unsigned int i;
    unpack_bits(encoded, bits, in);
    for (i = 0; i < MLDSA_N; ++i) value[i] = b - encoded[i];
    secure_zero(encoded, sizeof(encoded));
}

static void sign_poly_to_mod(mldsa_poly a)
{
    unsigned int i;
    for (i = 0; i < MLDSA_N; ++i) {
        if (a[i] < 0) a[i] += MLDSA_Q;
    }
}

static void sign_poly_center(mldsa_poly a)
{
    unsigned int i;
    for (i = 0; i < MLDSA_N; ++i) {
        if (a[i] > MLDSA_Q / 2) a[i] -= MLDSA_Q;
    }
}

static void sign_pack_signed(const mldsa_poly value, int32_t b,
                             unsigned int bits, uint8_t *out)
{
    mldsa_poly encoded;
    unsigned int i;
    for (i = 0; i < MLDSA_N; ++i) {
        int32_t v = value[i];
        if (v > MLDSA_Q / 2) v -= MLDSA_Q;
        encoded[i] = b - v;
    }
    pack_bits(encoded, bits, out);
    secure_zero(encoded, sizeof(encoded));
}

static void sign_sk_encode(uint8_t *sk,
                           const uint8_t rho[32],
                           const uint8_t key[32],
                           const uint8_t tr[64],
                           const mldsa_polyvecl *s1,
                           const mldsa_polyveck *s2,
                           const mldsa_polyveck *t0,
                           const struct mldsa_params *p)
{
    size_t offset = 0;
    unsigned int i;

    copy_bytes(sk + offset, rho, 32u); offset += 32u;
    copy_bytes(sk + offset, key, 32u); offset += 32u;
    copy_bytes(sk + offset, tr, 64u); offset += 64u;
    for (i = 0; i < p->l; ++i) {
        sign_pack_signed(s1->v[i], p->eta, p->eta_bits, sk + offset);
        offset += (size_t)p->eta_bits * 32u;
    }
    for (i = 0; i < p->k; ++i) {
        sign_pack_signed(s2->v[i], p->eta, p->eta_bits, sk + offset);
        offset += (size_t)p->eta_bits * 32u;
    }
    for (i = 0; i < p->k; ++i) {
        sign_pack_signed(t0->v[i], 1 << (MLDSA_D - 1), MLDSA_T0_BITS,
                         sk + offset);
        offset += MLDSA_T0_BYTES;
    }
}

static void sign_sk_decode(uint8_t rho[32], uint8_t key[32],
                           uint8_t tr[64],
                           mldsa_polyvecl *s1,
                           mldsa_polyveck *s2,
                           mldsa_polyveck *t0,
                           const uint8_t *sk,
                           const struct mldsa_params *p)
{
    size_t offset = 0;
    unsigned int i;

    copy_bytes(rho, sk + offset, 32u); offset += 32u;
    copy_bytes(key, sk + offset, 32u); offset += 32u;
    copy_bytes(tr, sk + offset, 64u); offset += 64u;
    for (i = 0; i < p->l; ++i) {
        sign_unpack_signed_raw(s1->v[i], p->eta, p->eta_bits, sk + offset);
        sign_poly_to_mod(s1->v[i]);
        offset += (size_t)p->eta_bits * 32u;
    }
    for (i = 0; i < p->k; ++i) {
        sign_unpack_signed_raw(s2->v[i], p->eta, p->eta_bits, sk + offset);
        sign_poly_to_mod(s2->v[i]);
        offset += (size_t)p->eta_bits * 32u;
    }
    for (i = 0; i < p->k; ++i) {
        sign_unpack_signed_raw(t0->v[i], 1 << (MLDSA_D - 1),
                               MLDSA_T0_BITS, sk + offset);
        sign_poly_to_mod(t0->v[i]);
        offset += MLDSA_T0_BYTES;
    }
}

int bbp_pqc_mldsa_keypair_from_seed(
    uint16_t algorithm,
    const uint8_t seed[BBP_PQC_MLDSA_SEED_SIZE],
    uint8_t *public_key, size_t public_key_size,
    uint8_t *secret_key, size_t secret_key_size,
    struct bbp_pqc_workspace *workspace)
{
    const struct mldsa_params *p = mldsa_params_get(algorithm);
    struct mldsa_keygen_workspace *w;
    struct bbp_pqc_keccak_ctx ctx;
    uint8_t expanded[128];
    uint8_t tr[64];
    unsigned int row;
    unsigned int column;
    unsigned int i;

    if (p == (const struct mldsa_params *)0) return BBP_PQC_ERR_ALGORITHM;
    if (seed == (const uint8_t *)0 || public_key == (uint8_t *)0 ||
        secret_key == (uint8_t *)0 || workspace == (struct bbp_pqc_workspace *)0)
        return BBP_PQC_ERR_NULL;
    if (public_key_size != p->public_key_size ||
        secret_key_size != p->secret_key_size)
        return BBP_PQC_ERR_LENGTH;
    if (workspace->data == (uint8_t *)0)
        return BBP_PQC_ERR_WORKSPACE;
    if (workspace->size < sizeof(*w) ||
        ((uintptr_t)workspace->data & 7u) != 0)
        return BBP_PQC_ERR_WORKSPACE;
    w = (struct mldsa_keygen_workspace *)(void *)workspace->data;

    bbp_pqc_shake256_init(&ctx);
    bbp_pqc_sha3_update(&ctx, seed, 32u);
    {
        uint8_t domain[2];
        domain[0] = p->k;
        domain[1] = p->l;
        bbp_pqc_sha3_update(&ctx, domain, sizeof(domain));
    }
    bbp_pqc_shake256_final(&ctx, expanded, sizeof(expanded));
    secure_zero(&ctx, sizeof(ctx));

    sign_expand_matrix(w->matrix, expanded, p);
    sign_expand_s(&w->s1, &w->s2, expanded + 32u, p);
    for (i = 0; i < p->l; ++i) {
        copy_bytes((uint8_t *)(void *)w->s1_hat.v[i],
                   (const uint8_t *)(const void *)w->s1.v[i],
                   sizeof(mldsa_poly));
        poly_ntt(w->s1_hat.v[i]);
    }
    for (row = 0; row < p->k; ++row) {
        poly_zero(w->acc);
        for (column = 0; column < p->l; ++column) {
            poly_pointwise(w->a, w->matrix[row].v[column], w->s1_hat.v[column]);
            poly_add(w->acc, w->acc, w->a);
        }
        poly_invntt(w->acc);
        poly_add(w->t.v[row], w->acc, w->s2.v[row]);
    }
    for (row = 0; row < p->k; ++row) {
        sign_poly_power2round(w->t1.v[row], w->t0.v[row], w->t.v[row]);
    }

    copy_bytes(public_key, expanded, 32u);
    for (row = 0; row < p->k; ++row) {
        pack_bits(w->t1.v[row], MLDSA_T1_BITS,
                  public_key + 32u + (size_t)row * MLDSA_T1_BYTES);
    }
    bbp_pqc_shake256(public_key, p->public_key_size, tr, sizeof(tr));
    sign_sk_encode(secret_key, expanded, expanded + 96u, tr,
                   &w->s1, &w->s2, &w->t0, p);

    secure_zero(expanded, sizeof(expanded));
    secure_zero(tr, sizeof(tr));
    secure_zero(w, sizeof(*w));
    return BBP_PQC_OK;
}

static int mldsa_sign_parts(
    uint16_t algorithm,
    const uint8_t *secret_key, size_t secret_key_size,
    const uint8_t *context, size_t context_size,
    const struct bbp_pqc_message_part *parts, size_t part_count,
    const uint8_t random_input[BBP_PQC_MLDSA_RANDOM_SIZE],
    uint8_t *signature, size_t signature_size,
    struct bbp_pqc_workspace *workspace)
{
    const struct mldsa_params *p = mldsa_params_get(algorithm);
    struct mldsa_sign_workspace *w;
    uint8_t rho[32];
    uint8_t key[32];
    uint8_t tr[64];
    uint8_t rho_prime[64];
    uint8_t mu[64];
    uint8_t c_tilde[MLDSA_MAX_CTILDE] = {0};
    uint16_t kappa = 0;
    unsigned int attempt;
    int result = BBP_PQC_ERR_LIMIT;

    if (p == (const struct mldsa_params *)0) return BBP_PQC_ERR_ALGORITHM;
    if (secret_key == (const uint8_t *)0 ||
        random_input == (const uint8_t *)0 ||
        signature == (uint8_t *)0 ||
        workspace == (struct bbp_pqc_workspace *)0)
        return BBP_PQC_ERR_NULL;
    if ((context_size != 0 && context == (const uint8_t *)0) ||
        (part_count != 0 && parts == (const struct bbp_pqc_message_part *)0))
        return BBP_PQC_ERR_NULL;
    if (secret_key_size != p->secret_key_size ||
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
    w = (struct mldsa_sign_workspace *)(void *)workspace->data;

    sign_sk_decode(rho, key, tr, &w->s1_hat, &w->s2_hat, &w->t0_hat,
                   secret_key, p);
    {
        unsigned int i;
        for (i = 0; i < p->l; ++i) poly_ntt(w->s1_hat.v[i]);
        for (i = 0; i < p->k; ++i) {
            poly_ntt(w->s2_hat.v[i]);
            poly_ntt(w->t0_hat.v[i]);
        }
    }
    sign_expand_matrix(w->matrix, rho, p);
    secure_zero(rho, sizeof(rho));
    message_representative_parts_tr(mu, tr, context, context_size,
                              parts, part_count);
    secure_zero(tr, sizeof(tr));
    {
        struct bbp_pqc_keccak_ctx ctx;
        bbp_pqc_shake256_init(&ctx);
        bbp_pqc_sha3_update(&ctx, key, 32u);
        bbp_pqc_sha3_update(&ctx, random_input, 32u);
        bbp_pqc_sha3_update(&ctx, mu, 64u);
        bbp_pqc_shake256_final(&ctx, rho_prime, sizeof(rho_prime));
        secure_zero(&ctx, sizeof(ctx));
    }
    secure_zero(key, sizeof(key));
    for (attempt = 0; attempt < 1024u; ++attempt) {
        unsigned int row;
        unsigned int column;
        unsigned int hints = 0;

        for (row = 0; row < p->l; ++row) {
            sign_poly_uniform_gamma1(w->y.v[row], rho_prime,
                                     (uint16_t)(kappa + row), p->gamma1,
                                     p->z_bits);
            copy_bytes((uint8_t *)(void *)w->y_hat.v[row],
                       (const uint8_t *)(const void *)w->y.v[row],
                       sizeof(mldsa_poly));
            poly_ntt(w->y_hat.v[row]);
        }
        for (row = 0; row < p->k; ++row) {
            poly_zero(w->acc);
            for (column = 0; column < p->l; ++column) {
                poly_pointwise(w->tmp, w->matrix[row].v[column],
                               w->y_hat.v[column]);
                poly_add(w->acc, w->acc, w->tmp);
            }
            poly_invntt(w->acc);
            copy_bytes((uint8_t *)(void *)w->w.v[row],
                       (const uint8_t *)(const void *)w->acc,
                       sizeof(mldsa_poly));
            sign_poly_high_bits(w->tmp, w->w.v[row], p->gamma2);
            pack_bits(w->tmp, p->w1_bits,
                      w->w1_encoded + (size_t)row * p->w1_bits * 32u);
        }
        {
            struct bbp_pqc_keccak_ctx ctx;
            bbp_pqc_shake256_init(&ctx);
            bbp_pqc_sha3_update(&ctx, mu, sizeof(mu));
            bbp_pqc_sha3_update(&ctx, w->w1_encoded,
                                (size_t)p->k * p->w1_bits * 32u);
            bbp_pqc_shake256_final(&ctx, c_tilde, p->ctilde_bytes);
            secure_zero(&ctx, sizeof(ctx));
        }
        poly_challenge(w->c_hat, c_tilde, p->ctilde_bytes, p->tau);
        poly_ntt(w->c_hat);

        for (row = 0; row < p->l; ++row) {
            poly_pointwise(w->tmp, w->c_hat, w->s1_hat.v[row]);
            poly_invntt(w->tmp);
            poly_add(w->z.v[row], w->y.v[row], w->tmp);
        }
        for (row = 0; row < p->k; ++row) {
            poly_pointwise(w->tmp, w->c_hat, w->s2_hat.v[row]);
            poly_invntt(w->tmp);
            copy_bytes((uint8_t *)(void *)w->cs2.v[row],
                       (const uint8_t *)(const void *)w->tmp,
                       sizeof(mldsa_poly));
            poly_sub(w->tmp, w->w.v[row], w->cs2.v[row]);
            sign_poly_low_bits(w->r0.v[row], w->tmp, p->gamma2);
        }

        {
            int reject = 0;
            for (row = 0; row < p->l; ++row) {
                if (poly_check_norm(w->z.v[row],
                                    (int32_t)(p->gamma1 - p->beta))) {
                    reject = 1;
                    break;
                }
            }
            for (row = 0; row < p->k && !reject; ++row) {
                unsigned int j;
                for (j = 0; j < MLDSA_N; ++j) {
                    int32_t value = w->r0.v[row][j];
                    if (value < 0) value = -value;
                    if (value >= (int32_t)(p->gamma2 - p->beta)) {
                        reject = 1;
                        break;
                    }
                }
            }
            if (reject) {
                kappa = (uint16_t)(kappa + p->l);
                continue;
            }
        }

        for (row = 0; row < p->k; ++row) {
            poly_pointwise(w->tmp, w->c_hat, w->t0_hat.v[row]);
            poly_invntt(w->tmp);
            copy_bytes((uint8_t *)(void *)w->ct0.v[row],
                       (const uint8_t *)(const void *)w->tmp,
                       sizeof(mldsa_poly));
        }
        {
            int reject_ct0 = 0;
            for (row = 0; row < p->k; ++row) {
                if (poly_check_norm(w->ct0.v[row], (int32_t)p->gamma2)) {
                    reject_ct0 = 1;
                    break;
                }
            }
            if (reject_ct0) {
                kappa = (uint16_t)(kappa + p->l);
                continue;
            }
        }

        for (row = 0; row < p->k; ++row) {
            unsigned int j;
            poly_sub(w->tmp, w->w.v[row], w->cs2.v[row]);
            poly_add(w->acc, w->tmp, w->ct0.v[row]);
            for (j = 0; j < MLDSA_N; ++j) {
                w->a[j] = w->ct0.v[row][j] == 0 ? 0 : MLDSA_Q - w->ct0.v[row][j];
            }
            sign_make_hint(w->h.v[row], w->acc, w->a, p->gamma2);
            for (j = 0; j < MLDSA_N; ++j) hints += (unsigned int)w->h.v[row][j];
        }
        if (hints > p->omega) {
            kappa = (uint16_t)(kappa + p->l);
            continue;
        }

        {
            size_t offset = 0;
            copy_bytes(signature, c_tilde, p->ctilde_bytes);
            offset += p->ctilde_bytes;
            for (row = 0; row < p->l; ++row) {
                sign_poly_center(w->z.v[row]);
                sign_pack_signed(w->z.v[row], (int32_t)p->gamma1,
                                 p->z_bits, signature + offset);
                offset += (size_t)p->z_bits * 32u;
            }
            if (!sign_hint_pack(signature + offset, &w->h, p)) {
                result = BBP_PQC_ERR_VERIFY;
                break;
            }
        }
        result = BBP_PQC_OK;
        break;
    }

    secure_zero(rho_prime, sizeof(rho_prime));
    secure_zero(mu, sizeof(mu));
    secure_zero(c_tilde, sizeof(c_tilde));
    secure_zero(w, sizeof(*w));
    return result;
}

int bbp_pqc_mldsa_sign_parts(
    uint16_t algorithm,
    const uint8_t *secret_key, size_t secret_key_size,
    const uint8_t *context, size_t context_size,
    const struct bbp_pqc_message_part *parts, size_t part_count,
    const uint8_t random_input[BBP_PQC_MLDSA_RANDOM_SIZE],
    uint8_t *signature, size_t signature_size,
    struct bbp_pqc_workspace *workspace)
{
    return mldsa_sign_parts(algorithm, secret_key, secret_key_size,
                            context, context_size, parts, part_count,
                            random_input, signature, signature_size,
                            workspace);
}

int bbp_pqc_mldsa_sign(
    uint16_t algorithm,
    const uint8_t *secret_key, size_t secret_key_size,
    const uint8_t *context, size_t context_size,
    const uint8_t *message, size_t message_size,
    const uint8_t random_input[BBP_PQC_MLDSA_RANDOM_SIZE],
    uint8_t *signature, size_t signature_size,
    struct bbp_pqc_workspace *workspace)
{
    struct bbp_pqc_message_part part;
    part.data = message;
    part.size = message_size;
    return mldsa_sign_parts(algorithm, secret_key, secret_key_size,
                            context, context_size, &part,
                            message_size != 0 ? 1u : 0u,
                            random_input, signature, signature_size,
                            workspace);
}