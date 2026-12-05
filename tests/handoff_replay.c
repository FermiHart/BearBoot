/*
 * Host-only handoff replay shim for Wave 1 compatibility evidence.
 *
 * The same source is compiled against an old and a new BBP tree. It consumes a
 * normalized replay image, maps it at its declared physical addresses, runs
 * the real parser, and emits stable text metadata plus the canonical evidence
 * stream. No BBPC or host parsing code is shared with the parser under test.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "bbp_kernel.h"

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE MAP_FIXED
#endif

#define REPLAY_MAGIC "BBPRPL01"
#define REPLAY_HEADER_SIZE 80u
#define REPLAY_ENTRY_SIZE 32u
#define MAX_REPLAY_FILE (64u * 1024u * 1024u)
#define MAX_REPLAY_TAGS 1024u

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd64(const uint8_t *p)
{
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}

static int tag_line(const struct bbp_tag_header *tag, void *user)
{
    (void)user;
    printf("TAG %016" PRIx64 " %u %u %u %016" PRIx64 "\n",
           tag->tag_id, tag->tag_size, tag->tag_version, tag->flags,
           tag->checksum);
    return 0;
}

static void count_bytes(void *state, const void *data, size_t len)
{
    uint64_t *total = (uint64_t *)state;
    (void)data;
    *total += len;
}

static void write_bytes(void *state, const void *data, size_t len)
{
    FILE *out = (FILE *)state;
    if (len && fwrite(data, 1, len, out) != len) {
        fprintf(stderr, "replay: evidence write failed\n");
        exit(2);
    }
}

static uint8_t *read_file(const char *path, size_t *out_size)
{
    FILE *file = fopen(path, "rb");
    uint8_t *data;
    long length;

    if (!file) {
        fprintf(stderr, "replay: open %s: %s\n", path, strerror(errno));
        return NULL;
    }
    if (fseek(file, 0, SEEK_END) != 0 || (length = ftell(file)) < 0 ||
        fseek(file, 0, SEEK_SET) != 0 || (unsigned long)length > MAX_REPLAY_FILE) {
        fprintf(stderr, "replay: invalid replay file size\n");
        fclose(file);
        return NULL;
    }
    data = (uint8_t *)malloc((size_t)length);
    if (!data) {
        fclose(file);
        return NULL;
    }
    if (length && fread(data, 1, (size_t)length, file) != (size_t)length) {
        fprintf(stderr, "replay: short read\n");
        free(data);
        fclose(file);
        return NULL;
    }
    fclose(file);
    *out_size = (size_t)length;
    return data;
}

int main(int argc, char **argv)
{
    uint8_t *file;
    size_t file_size = 0;
    uint32_t tag_count;
    uint32_t info_size;
    uint64_t info_phys;
    uint64_t info_offset;
    uint64_t mapping_base;
    uint64_t mapping_size;
    uint64_t declared_size;
    uint64_t entries_offset;
    uint64_t page = (uint64_t)sysconf(_SC_PAGESIZE);
    void *mapping;
    struct bbp_kctx context;
    const struct bbp_info *info;
    bbp_status_t status;
    uint64_t evidence_size = 0;
    uint32_t fed;
    FILE *evidence;

    if (argc != 3) {
        fprintf(stderr, "usage: %s REPLAY_IMAGE EVIDENCE_OUT\n", argv[0]);
        return 2;
    }
    file = read_file(argv[1], &file_size);
    if (!file)
        return 2;
    if (file_size < REPLAY_HEADER_SIZE ||
        memcmp(file, REPLAY_MAGIC, 8) != 0 ||
        rd32(file + 8) != 1 || rd32(file + 12) != REPLAY_HEADER_SIZE) {
        fprintf(stderr, "replay: invalid replay header\n");
        free(file);
        return 2;
    }
    tag_count = rd32(file + 16);
    info_size = rd32(file + 20);
    info_phys = rd64(file + 24);
    info_offset = rd64(file + 32);
    mapping_base = rd64(file + 40);
    mapping_size = rd64(file + 48);
    declared_size = rd64(file + 56);
    entries_offset = rd64(file + 64);
    if (info_size != sizeof(struct bbp_info) ||
        tag_count > MAX_REPLAY_TAGS ||
        declared_size != file_size ||
        entries_offset != REPLAY_HEADER_SIZE ||
        REPLAY_HEADER_SIZE + (uint64_t)tag_count * REPLAY_ENTRY_SIZE > file_size ||
        info_offset > file_size || info_size > file_size - info_offset ||
        mapping_base == 0 || mapping_base % page != 0 ||
        mapping_size == 0 || mapping_size % page != 0 ||
        info_phys != mapping_base + info_offset) {
        fprintf(stderr, "replay: inconsistent replay extents\n");
        free(file);
        return 2;
    }

    mapping = mmap((void *)(uintptr_t)mapping_base, (size_t)mapping_size,
                   PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (mapping == MAP_FAILED) {
        fprintf(stderr, "replay: mmap 0x%" PRIx64 ": %s\n",
                mapping_base, strerror(errno));
        free(file);
        return 2;
    }
    memcpy((uint8_t *)mapping + info_offset, file + info_offset, info_size);

    for (uint32_t index = 0; index < tag_count; index++) {
        const uint8_t *entry = file + entries_offset + index * REPLAY_ENTRY_SIZE;
        uint64_t source_phys = rd64(entry);
        uint64_t payload_offset = rd64(entry + 8);
        uint64_t payload_size = rd64(entry + 16);
        if (payload_size < 32 || payload_size > file_size ||
            payload_offset > file_size - payload_size ||
            payload_offset > mapping_size ||
            payload_size > mapping_size - payload_offset ||
            source_phys != mapping_base + payload_offset) {
            fprintf(stderr, "replay: invalid tag extent %u\n", index);
            free(file);
            return 2;
        }
        memcpy((uint8_t *)mapping + payload_offset,
               file + payload_offset, (size_t)payload_size);
    }
    free(file);

    info = (const struct bbp_info *)((uint8_t *)mapping + info_offset);
    status = bbp_init_bounded(&context, info, 0, mapping_base,
                              (size_t)mapping_size);
    printf("INIT %d\n", (int)status);
    if (status != BBP_OK)
        return 0;

    printf("HHDM %016" PRIx64 "\n", (uint64_t)context.hhdm_offset);
    printf("WALK %u\n", bbp_for_each_tag(&context, tag_line, NULL));
    fed = bbp_evidence(&context, count_bytes, &evidence_size);
    printf("FED %u\n", fed);
    printf("EVIDENCE %" PRIu64 "\n", evidence_size);

    evidence = fopen(argv[2], "wb");
    if (!evidence) {
        fprintf(stderr, "replay: open evidence output: %s\n", strerror(errno));
        return 2;
    }
    if (bbp_evidence(&context, write_bytes, evidence) != fed ||
        fclose(evidence) != 0) {
        fprintf(stderr, "replay: evidence pass mismatch\n");
        return 2;
    }
    return 0;
}