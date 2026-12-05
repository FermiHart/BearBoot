/* SPDX-License-Identifier: BSD-3-Clause */
#include <pqc/mldsa.h>
#include <pqc/mldsa_sign.h>
#include <pqc/pqc.h>
#include <stdio.h>

int main(void)
{
    if (bbp_pqc_mldsa_keygen_workspace_size(BBP_PQC_ALG_ML_DSA_44) == 0) return 1;
    if (bbp_pqc_mldsa_sign_workspace_size(BBP_PQC_ALG_ML_DSA_65) == 0) return 1;
    puts("pqc mldsa sign: workspace sizes OK");
    return 0;
}