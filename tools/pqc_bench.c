/* SPDX-License-Identifier: BSD-3-Clause */
/* Informational CRC/parser/PQC benchmark. It prints measurements and applies
 * only generous sanity budgets; it is not a cryptographic qualification. */
#define _POSIX_C_SOURCE 200809L
#include <bbp/bbp.h>
#include <bbp/bbp_crc64.h>
#include "bootloader/bbp_build.h"
#include "kernel/bbp_kernel.h"
#include <pqc/mldsa.h>
#include <pqc/pqc.h>

#include "mldsa_vectors.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define ARENA_BYTES (1024u * 1024u)
#define TAG_COUNT 64u
#define TAG_BYTES (ARENA_BYTES / TAG_COUNT)
#define CRC_BYTES (64u * 1024u * 1024u)

static double now_seconds(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1000000000.0;
}

static int count_tag(const struct bbp_tag_header *tag, void *user)
{
    uint32_t *count = (uint32_t *)user;
    (void)tag;
    (*count)++;
    return 0;
}

static int bench_crc(void)
{
    uint8_t *data = (uint8_t *)malloc(CRC_BYTES);
    double best = 1.0e30;
    size_t i;
    if (data == NULL)
        return 1;
    for (i = 0; i < CRC_BYTES; ++i)
        data[i] = (uint8_t)i;
    for (i = 0; i < 5u; ++i) {
        double start = now_seconds();
        volatile uint64_t digest = bbp_crc64(data, CRC_BYTES);
        double elapsed = now_seconds() - start;
        (void)digest;
        if (elapsed < best)
            best = elapsed;
    }
    printf("crc64_xz: %.1f MiB/s\n", (double)CRC_BYTES / best / 1048576.0);
    free(data);
    return 0;
}

static int bench_parser(void)
{
    uint8_t *storage = (uint8_t *)malloc(sizeof(struct bbp_info) + ARENA_BYTES);
    struct bbp_builder builder;
    struct bbp_info *info;
    struct bbp_kctx context;
    double best = 1.0e30;
    uint32_t count = 0;
    size_t i;
    if (storage == NULL)
        return 1;
    memset(storage, 0, sizeof(struct bbp_info));
    info = (struct bbp_info *)storage;
    bbp_builder_init(&builder, storage + sizeof(*info),
                     (bbp_phys_t)(uintptr_t)(storage + sizeof(*info)),
                     ARENA_BYTES);
    for (i = 0; i < TAG_COUNT; ++i) {
        struct bbp_tag_acpi *tag = (struct bbp_tag_acpi *)bbp_alloc_tag(
            &builder, BBP_TAG_ACPI, 1, TAG_BYTES);
        if (tag == NULL)
            return 1;
        tag->rsdp_address = 0xe0000u;
    }
    if (bbp_builder_finalize(&builder, info,
                             (bbp_phys_t)(uintptr_t)info) == 0)
        return 1;
    if (bbp_init_bounded(&context, info, 0,
                         (bbp_phys_t)(uintptr_t)(storage + sizeof(*info)),
                         ARENA_BYTES) != BBP_OK)
        return 1;
    for (i = 0; i < 20u; ++i) {
        double start = now_seconds();
        uint32_t visited = bbp_for_each_tag(&context, count_tag, &count);
        double elapsed = now_seconds() - start;
        if (visited != TAG_COUNT)
            return 1;
        if (elapsed < best)
            best = elapsed;
    }
    printf("parser_crc_walk: %.0f tags/s (%.1f MiB/s)\n",
           (double)TAG_COUNT / best,
           ((double)TAG_COUNT * (double)TAG_BYTES) / best / 1048576.0);
    free(storage);
    return 0;
}

static int bench_mldsa(void)
{
    size_t i;
    for (i = 0; i < sizeof(mldsa_vectors) / sizeof(mldsa_vectors[0]); ++i) {
        const struct mldsa_vector *v = &mldsa_vectors[i];
        size_t workspace_size;
        uint8_t *workspace_data;
        struct bbp_pqc_workspace workspace;
        double start, elapsed;
        int iterations = 20;
        int j;
        if (!v->expected)
            continue;
        workspace_size = bbp_pqc_mldsa_verify_workspace_size(v->algorithm);
        workspace_data = (uint8_t *)malloc(workspace_size);
        if (workspace_data == NULL)
            return 1;
        workspace.data = workspace_data;
        workspace.size = workspace_size;
        start = now_seconds();
        for (j = 0; j < iterations; ++j) {
            if (bbp_pqc_mldsa_verify(v->algorithm, v->pk,
                    bbp_pqc_mldsa_public_key_size(v->algorithm),
                    v->context, v->context_size, v->message, v->message_size,
                    v->sig, bbp_pqc_mldsa_signature_size(v->algorithm),
                    &workspace) != BBP_PQC_OK)
                return 1;
        }
        elapsed = now_seconds() - start;
        printf("mldsa_verify_%u: %.1f us/op\n",
               (unsigned int)v->algorithm,
               elapsed * 1000000.0 / (double)iterations);
        free(workspace_data);
    }
    return 0;
}

int main(void)
{
    if (bench_crc() != 0 || bench_parser() != 0 || bench_mldsa() != 0)
        return 1;
    puts("benchmark: OK (informational measurements)");
    return 0;
}