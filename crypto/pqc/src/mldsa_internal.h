/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef BBP_PQC_MLDSA_INTERNAL_H
#define BBP_PQC_MLDSA_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#define MLDSA_N 256u
#define MLDSA_Q 8380417
#define MLDSA_D 13u
#define MLDSA_MAX_K 8u
#define MLDSA_MAX_L 7u
#define MLDSA_MAX_CTILDE 64u
#define MLDSA_MAX_W1_BYTES (MLDSA_MAX_K * 32u * 6u)

typedef int32_t mldsa_poly[MLDSA_N];

typedef struct {
    mldsa_poly v[MLDSA_MAX_L];
} mldsa_polyvecl;

typedef struct {
    mldsa_poly v[MLDSA_MAX_K];
} mldsa_polyveck;

struct mldsa_params {
    uint16_t algorithm;
    uint8_t k;
    uint8_t l;
    uint8_t eta;
    uint8_t tau;
    uint8_t omega;
    uint8_t ctilde_bytes;
    uint32_t gamma1;
    uint32_t gamma2;
    uint32_t beta;
    uint8_t eta_bits;
    uint8_t z_bits;
    uint8_t w1_bits;
    size_t public_key_size;
    size_t secret_key_size;
    size_t signature_size;
};

const struct mldsa_params *mldsa_params_get(uint16_t algorithm);

#endif /* BBP_PQC_MLDSA_INTERNAL_H */