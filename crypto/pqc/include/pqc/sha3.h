/* SPDX-License-Identifier: BSD-3-Clause */
/* FIPS 202 SHA-3 and SHAKE. Portable, freestanding, no allocation. */
#ifndef BBP_PQC_SHA3_H
#define BBP_PQC_SHA3_H

#include <stddef.h>
#include <stdint.h>

/* Freestanding kernel shims may provide types without the optional constant
 * macros from hosted <stdint.h>. */
#ifndef UINT64_C
#define UINT64_C(value) value##ULL
#endif
#ifndef UINT32_C
#define UINT32_C(value) value##U
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define BBP_PQC_SHA3_256_SIZE 32u
#define BBP_PQC_SHA3_384_SIZE 48u
#define BBP_PQC_SHA3_512_SIZE 64u

/* 25 lanes plus absorption position and domain suffix. The representation is
 * private to the implementation; callers must treat it as opaque storage. */
struct bbp_pqc_keccak_ctx {
    uint64_t state[25];
    uint32_t rate;
    uint32_t position;
    uint8_t suffix;
};

void bbp_pqc_sha3_256_init(struct bbp_pqc_keccak_ctx *ctx);
void bbp_pqc_sha3_384_init(struct bbp_pqc_keccak_ctx *ctx);
void bbp_pqc_sha3_512_init(struct bbp_pqc_keccak_ctx *ctx);
void bbp_pqc_shake128_init(struct bbp_pqc_keccak_ctx *ctx);
void bbp_pqc_shake256_init(struct bbp_pqc_keccak_ctx *ctx);

void bbp_pqc_sha3_update(struct bbp_pqc_keccak_ctx *ctx,
                         const uint8_t *data, size_t size);

void bbp_pqc_sha3_256_final(struct bbp_pqc_keccak_ctx *ctx,
                            uint8_t out[BBP_PQC_SHA3_256_SIZE]);
void bbp_pqc_sha3_384_final(struct bbp_pqc_keccak_ctx *ctx,
                            uint8_t out[BBP_PQC_SHA3_384_SIZE]);
void bbp_pqc_sha3_512_final(struct bbp_pqc_keccak_ctx *ctx,
                            uint8_t out[BBP_PQC_SHA3_512_SIZE]);
void bbp_pqc_shake128_final(struct bbp_pqc_keccak_ctx *ctx,
                            uint8_t *out, size_t out_size);
void bbp_pqc_shake256_final(struct bbp_pqc_keccak_ctx *ctx,
                            uint8_t *out, size_t out_size);

/* Continue squeezing after final(). This is required by FIPS 204 rejection
 * sampling, where the number of XOF bytes is data-dependent. */
void bbp_pqc_shake128_squeeze(struct bbp_pqc_keccak_ctx *ctx,
                              uint8_t *out, size_t out_size);
void bbp_pqc_shake256_squeeze(struct bbp_pqc_keccak_ctx *ctx,
                              uint8_t *out, size_t out_size);

void bbp_pqc_sha3_256(const uint8_t *data, size_t size,
                      uint8_t out[BBP_PQC_SHA3_256_SIZE]);
void bbp_pqc_sha3_384(const uint8_t *data, size_t size,
                      uint8_t out[BBP_PQC_SHA3_384_SIZE]);
void bbp_pqc_sha3_512(const uint8_t *data, size_t size,
                      uint8_t out[BBP_PQC_SHA3_512_SIZE]);
void bbp_pqc_shake128(const uint8_t *data, size_t size,
                      uint8_t *out, size_t out_size);
void bbp_pqc_shake256(const uint8_t *data, size_t size,
                      uint8_t *out, size_t out_size);

#ifdef __cplusplus
}
#endif

#endif /* BBP_PQC_SHA3_H */