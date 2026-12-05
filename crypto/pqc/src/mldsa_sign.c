/* SPDX-License-Identifier: BSD-3-Clause */
/* Host-side ML-DSA key generation and signing translation unit.
 * Including the implementation keeps the verify-only source free of signing
 * code when BBP_PQC_ENABLE_SIGN is not defined. */
#define BBP_PQC_ENABLE_SIGN 1
#include "mldsa.c"