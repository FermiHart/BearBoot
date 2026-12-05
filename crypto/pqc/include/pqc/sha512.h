/* SPDX-License-Identifier: BSD-3-Clause */
/* FIPS 180-4 SHA-512. Portable, freestanding, no allocation. */
#ifndef BBP_PQC_SHA512_H
#define BBP_PQC_SHA512_H

#include <stddef.h>
#include <stdint.h>

#ifndef UINT64_C
#define UINT64_C(value) value##ULL
#endif
#ifndef UINT32_C
#define UINT32_C(value) value##U
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define BBP_PQC_SHA512_SIZE 64u
#define BBP_PQC_SHA512_BLOCK_SIZE 128u

/* Opaque to callers: init/update/final keep all state here. */
struct bbp_pqc_sha512_ctx {
    uint64_t state[8];
    uint64_t total_size;
    uint64_t total_high;
    uint8_t block[BBP_PQC_SHA512_BLOCK_SIZE];
    size_t position;
};

void bbp_pqc_sha512_init(struct bbp_pqc_sha512_ctx *ctx);
void bbp_pqc_sha512_update(struct bbp_pqc_sha512_ctx *ctx,
                          const uint8_t *data, size_t size);
void bbp_pqc_sha512_final(struct bbp_pqc_sha512_ctx *ctx,
                         uint8_t out[BBP_PQC_SHA512_SIZE]);
void bbp_pqc_sha512(const uint8_t *data, size_t size,
                   uint8_t out[BBP_PQC_SHA512_SIZE]);

#ifdef __cplusplus
}
#endif

#endif /* BBP_PQC_SHA512_H */