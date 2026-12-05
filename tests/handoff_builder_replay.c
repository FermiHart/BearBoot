/*
 * Host-only builder replay shim for Wave 1 compatibility evidence.
 *
 * Builds a deterministic valid BBP v1.1 handoff with fixed physical addresses
 * so the old and new builder implementations can be compared byte-for-byte.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "bbp_build.h"

#define BUILDER_PHYS UINT64_C(0x400000)
#define ARENA_BYTES 8192u

static uint8_t storage[sizeof(struct bbp_info) + ARENA_BYTES];

static int write_file(const char *path, const void *data, size_t size)
{
    FILE *file = fopen(path, "wb");
    if (!file)
        return 0;
    if (size && fwrite(data, 1, size, file) != size) {
        fclose(file);
        return 0;
    }
    return fclose(file) == 0;
}

int main(int argc, char **argv)
{
    struct bbp_builder builder;
    struct bbp_info *info = (struct bbp_info *)storage;
    struct bbp_tag_hhdm *hhdm;
    struct bbp_tag_memory_map *map;
    struct bbp_tag_acpi *acpi;
    struct bbp_tag_cmdline *cmdline;
    struct bbp_memory_entry *entries;
    bbp_phys_t text;
    uint32_t text_len = 0;
    bbp_phys_t finalized;

    if (argc != 3) {
        fprintf(stderr, "usage: %s INFO_OUT ARENA_OUT\n", argv[0]);
        return 2;
    }
    memset(storage, 0, sizeof(storage));
    bbp_builder_init(&builder, storage + sizeof(*info),
                     BUILDER_PHYS + sizeof(*info), ARENA_BYTES);

    hhdm = bbp_alloc_tag(&builder, BBP_TAG_HHDM, 1, sizeof(*hhdm));
    hhdm->offset = 0;
    bbp_seal_tag(&builder, hhdm);

    map = bbp_alloc_tag(&builder, BBP_TAG_MEMORY_MAP, 1,
                        sizeof(*map) + 2u * sizeof(*entries));
    map->entry_count = 2;
    map->entry_size = sizeof(*entries);
    entries = (struct bbp_memory_entry *)((uint8_t *)map + sizeof(*map));
    entries[0].base = UINT64_C(0x1000);
    entries[0].length = UINT64_C(0x9f000);
    entries[0].type = BBP_MEM_USABLE;
    entries[1].base = UINT64_C(0x100000);
    entries[1].length = UINT64_C(0x7f00000);
    entries[1].type = BBP_MEM_USABLE;
    bbp_seal_tag(&builder, map);

    acpi = bbp_alloc_tag(&builder, BBP_TAG_ACPI, 1, sizeof(*acpi));
    acpi->rsdp_address = UINT64_C(0xe0000);
    acpi->acpi_version = 0x0604;
    bbp_seal_tag(&builder, acpi);

    text = bbp_arena_strdup(&builder, "console=ttyS0 root=/dev/ram", &text_len);
    cmdline = bbp_alloc_tag(&builder, BBP_TAG_CMDLINE, 1, sizeof(*cmdline));
    cmdline->string = text;
    cmdline->length = text_len;
    cmdline->string_crc = 0;
    bbp_seal_tag(&builder, cmdline);

    finalized = bbp_builder_finalize(&builder, info, BUILDER_PHYS);
    printf("FINALIZE %llu\n", (unsigned long long)finalized);
    printf("OVERFLOW %d\n", builder.overflow);
    printf("TAG_COUNT %u\n", builder.tag_count);
    printf("USED %llu\n", (unsigned long long)builder.used);
    printf("FIRST %llu\n", (unsigned long long)builder.first_phys);
    printf("INFO_SIZE %u\n", info->info_size);
    if (!write_file(argv[1], info, sizeof(*info)) ||
        !write_file(argv[2], storage + sizeof(*info), ARENA_BYTES))
        return 2;
    return 0;
}