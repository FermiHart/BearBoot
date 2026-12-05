/* SPDX-License-Identifier: BSD-3-Clause */
/* Host-side Ed25519 deterministic signing translation unit.
 * Including the implementation keeps the verify-only source free of
 * signing code when BBP_PQC_ED25519_ENABLE_SIGN is not defined. */
#define BBP_PQC_ED25519_ENABLE_SIGN 1
#include "ed25519.c"