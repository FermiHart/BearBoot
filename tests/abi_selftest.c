/*
 * abi_selftest.c — Bear Boot Protocol regression suite.
 *
 *   Author: F E R M I  ∞  H A R T  <contact@fermihart.com>
 *   SPDX-License-Identifier: BSD-3-Clause
 *
 * Hosted test (runs on the build machine) that proves:
 *   1. CRC-64/XZ matches the canonical check vector for "123456789".
 *   2. Every ABI struct has the exact expected size (defense in depth on
 *      top of the _Static_asserts in bbp.h).
 *   3. The bootloader builder and the kernel parser agree: a full info+tag
 *      arena built by bbp_build.c is validated and walked by bbp_kernel.c.
 *   4. CRC tampering is detected (info-level and tag-level).
 *
 * Built and run by `make test`. Identity-mapped model: phys == virt, hhdm=0.
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <unistd.h>
#include <signal.h>

#include <bbp/bbp.h>
#include <bbp/bbp_crc64.h>
#include "../bootloader/bbp_build.h"
#include "../kernel/bbp_kernel.h"

static int failures = 0;

/* ── Hang watchdog ─────────────────────────────────────────────────────────
 * The parser is explicitly bounded against cyclic/forged tag chains
 * (BBP_MAX_TAGS, the `&& steps < ...` loop guards). But a REGRESSION that drops
 * one of those guards would turn a malformed input into an infinite loop — and
 * a test with no timeout would then spin at 100% forever, a silent zombie that
 * never reports failure. So the harness arms its OWN deadline: if any test does
 * not finish within BBP_SELFTEST_TIMEOUT seconds, SIGALRM fires, we report the
 * hanging test by name, and exit non-zero. A hang becomes a VISIBLE failure.
 * (The Makefile `test` target also wraps this in `timeout` as a second belt.) */
#ifndef BBP_SELFTEST_TIMEOUT
#define BBP_SELFTEST_TIMEOUT 30   /* the whole suite runs in <1s normally */
#endif

static volatile const char *current_test = "(startup)";

/* async-signal-safe: only write() + a manual strlen, no stdio in the handler. */
static void watchdog_write(const char *s)
{
    size_t n = 0;
    while (s[n]) n++;
    (void)!write(STDERR_FILENO, s, n);
}

static void watchdog_handler(int sig)
{
    (void)sig;
    watchdog_write("\nFAILED: self-test TIMED OUT in (or just after) test: ");
    watchdog_write((const char *)current_test);
    watchdog_write("\n  -> likely an INFINITE-LOOP REGRESSION in the parser "
                   "(a dropped BBP_MAX_TAGS / loop guard).\n"
                   "  -> the culprit is the LAST '[run]' line printed above.\n");
    _exit(124);   /* 124 = timeout, distinct from 1 (assertion failures) */
}

/* Run a named test under the watchdog. The name is written to STDERR (which is
 * unbuffered) the instant the test STARTS — so if it hangs, the last '[run]'
 * line on the console is the definitive culprit, independent of stdout
 * buffering or any compiler reordering of the volatile `current_test` hint. */
#define RUN(fn) do { \
    current_test = #fn; \
    watchdog_write("[run] " #fn "\n"); \
    fn(); \
} while (0)

#define CHECK(cond, ...) do { \
    if (!(cond)) { printf("FAIL: " __VA_ARGS__); printf("\n"); failures++; } \
    else         { printf("ok:   " __VA_ARGS__); printf("\n"); } \
} while (0)

static void test_crc64_vector(void)
{
    uint64_t c = bbp_crc64("123456789", 9);
    CHECK(c == 0x995DC9BBDF1939FAULL,
          "CRC-64/XZ('123456789') = 0x%016llX (want 0x995DC9BBDF1939FA)",
          (unsigned long long)c);
}

static void test_abi_sizes(void)
{
    CHECK(sizeof(struct bbp_header)         == 160, "sizeof bbp_header == 160 (%zu)", sizeof(struct bbp_header));
    CHECK(sizeof(struct bbp_info)           == 144, "sizeof bbp_info == 144 (%zu)", sizeof(struct bbp_info));
    CHECK(sizeof(struct bbp_tag_header)     == 32,  "sizeof bbp_tag_header == 32 (%zu)", sizeof(struct bbp_tag_header));
    CHECK(sizeof(struct bbp_tag_request)    == 24,  "sizeof bbp_tag_request == 24 (%zu)", sizeof(struct bbp_tag_request));
    CHECK(sizeof(struct bbp_memory_entry)   == 32,  "sizeof bbp_memory_entry == 32 (%zu)", sizeof(struct bbp_memory_entry));
    CHECK(sizeof(struct bbp_tag_memory_map) == 40,  "sizeof bbp_tag_memory_map == 40 (%zu)", sizeof(struct bbp_tag_memory_map));
    CHECK(sizeof(struct bbp_tag_hhdm)       == 40,  "sizeof bbp_tag_hhdm == 40 (%zu)", sizeof(struct bbp_tag_hhdm));
    CHECK(sizeof(struct bbp_cpu_info)       == 48,  "sizeof bbp_cpu_info == 48 (%zu)", sizeof(struct bbp_cpu_info));
    CHECK(sizeof(struct bbp_measurement)    == 144, "sizeof bbp_measurement == 144 (%zu)", sizeof(struct bbp_measurement));
    CHECK(sizeof(struct bbp_pcie_device)    == 168, "sizeof bbp_pcie_device == 168 (%zu)", sizeof(struct bbp_pcie_device));
    /* v1.1 out-of-line CRC growth (ADR-0006) */
    CHECK(sizeof(struct bbp_tag_security)   == 128, "sizeof bbp_tag_security == 128 (%zu)", sizeof(struct bbp_tag_security));
    CHECK(sizeof(struct bbp_tag_cmdline)    == 56,  "sizeof bbp_tag_cmdline == 56 (%zu)", sizeof(struct bbp_tag_cmdline));
    CHECK(sizeof(struct bbp_display_info)   == 48,  "sizeof bbp_display_info == 48 (%zu)", sizeof(struct bbp_display_info));
    CHECK(sizeof(struct bbp_tag_devicetree) == 80,  "sizeof bbp_tag_devicetree == 80 (%zu)", sizeof(struct bbp_tag_devicetree));
}

static void test_builder_bounds(void)
{
    uint8_t bytes[128];
    struct bbp_builder b;
    struct bbp_info info;

    bbp_builder_init(&b, bytes, UINT64_MAX - 7, sizeof(bytes));
    CHECK(bbp_alloc_tag(&b, BBP_TAG_ACPI, 1, sizeof(struct bbp_tag_acpi)) == NULL,
          "builder rejects a physical extent beyond its architectural ceiling");

    bbp_builder_init(&b, bytes, 0x1000, sizeof(bytes));
    CHECK(bbp_alloc_tag(&b, BBP_TAG_ACPI, 1, 16u * 1024u * 1024u + 1u) == NULL,
          "builder rejects tags larger than the parser ceiling");

    bbp_builder_init(&b, bytes, 0x1000, sizeof(bytes));
    b.tag_count = 1024;
    CHECK(bbp_alloc_tag(&b, BBP_TAG_ACPI, 1, sizeof(struct bbp_tag_acpi)) == NULL,
          "builder rejects tags beyond the consumer walk ceiling");

    bbp_builder_init(&b, bytes, 0, sizeof(bytes));
    CHECK(b.overflow
          && bbp_alloc_tag(&b, BBP_TAG_ACPI, 1,
                           sizeof(struct bbp_tag_acpi)) == NULL,
          "builder rejects the null physical-chain sentinel as an arena base");

    bbp_builder_init(&b, bytes, 0x1001, sizeof(bytes));
    CHECK(b.overflow
          && bbp_alloc_tag(&b, BBP_TAG_ACPI, 1,
                           sizeof(struct bbp_tag_acpi)) == NULL,
          "builder rejects a misaligned physical arena base");

    bbp_builder_init(&b, bytes, 0x1000, sizeof(bytes));
    CHECK(bbp_arena_blob(&b, NULL, 8) == 0 && b.overflow,
          "builder rejects a nonempty NULL blob");
    memset(&info, 0, sizeof(info));
    CHECK(bbp_builder_finalize(&b, &info, 0x800) == 0,
          "builder cannot finalize a partial result after overflow");

    bbp_builder_init(&b, bytes, 0x1000, sizeof(bytes));
    CHECK(bbp_arena_strdup_n(&b, "unterminated", 5, NULL) == 0 && b.overflow,
          "bounded string copy rejects a missing NUL");

    memset(&info, 0, sizeof(info));
    bbp_builder_init(&b, bytes, 0x1000, sizeof(bytes));
    b.used = 64u * 1024u * 1024u;
    b.capacity = b.used;
    CHECK(bbp_builder_finalize(&b, &info, 0x800) == 0 && b.overflow,
          "builder rejects info_size beyond the parser ceiling");

    memset(&info, 0xff, sizeof(info));
    bbp_builder_init(&b, bytes, 0x1000, sizeof(bytes));
    CHECK(bbp_builder_finalize(&b, &info, 0x800) == 0x800,
          "builder finalizes an empty valid handoff");
    CHECK(memcmp(info.magic, BBP_INFO_MAGIC, sizeof(BBP_INFO_MAGIC) - 1) == 0
          && info.magic[sizeof(BBP_INFO_MAGIC) - 1] == 0
          && info.magic[sizeof(info.magic) - 1] == 0,
          "builder canonicalizes all INFO magic bytes");
}

/* Build a realistic arena and round-trip it through the kernel parser. */
static uint8_t arena[64 * 1024];

static uint64_t test_info_crc(const struct bbp_info *info)
{
    struct bbp_info copy = *info;
    copy.checksum = 0;
    return bbp_crc64(&copy, sizeof(copy));
}

static void test_roundtrip(void)
{
    struct bbp_builder b;
    /* Reserve the info at the front; arena phys == virt (identity). */
    struct bbp_info *info = (struct bbp_info *)arena;
    memset(arena, 0, sizeof(arena));

    bbp_builder_init(&b, arena + sizeof(struct bbp_info),
                     (bbp_phys_t)(uintptr_t)(arena + sizeof(struct bbp_info)),
                     sizeof(arena) - sizeof(struct bbp_info));

    /* HHDM tag (offset 0 => identity, so parser pointers stay valid). */
    struct bbp_tag_hhdm *h = bbp_alloc_tag(&b, BBP_TAG_HHDM, 1, sizeof(*h));
    h->offset = 0;
    bbp_seal_tag(&b, h);

    /* Memory map with 2 entries. */
    size_t mmsz = sizeof(struct bbp_tag_memory_map) + 2 * sizeof(struct bbp_memory_entry);
    struct bbp_tag_memory_map *mm = bbp_alloc_tag(&b, BBP_TAG_MEMORY_MAP, 1, mmsz);
    mm->entry_count = 2;
    mm->entry_size  = sizeof(struct bbp_memory_entry);
    struct bbp_memory_entry *e =
        (struct bbp_memory_entry *)((uint8_t *)mm + sizeof(*mm));
    e[0] = (struct bbp_memory_entry){ .base = 0x1000, .length = 0x9F000, .type = BBP_MEM_USABLE };
    e[1] = (struct bbp_memory_entry){ .base = 0x100000, .length = 0x7F00000, .type = BBP_MEM_USABLE };
    bbp_seal_tag(&b, mm);

    /* ACPI tag. */
    struct bbp_tag_acpi *a = bbp_alloc_tag(&b, BBP_TAG_ACPI, 1, sizeof(*a));
    a->rsdp_address = 0xE0000;
    a->acpi_version = 0x0604;
    bbp_seal_tag(&b, a);

    bbp_builder_finalize(&b, info, (bbp_phys_t)(uintptr_t)info);

    CHECK(!b.overflow, "builder did not overflow");
    CHECK(b.tag_count == 3, "builder produced 3 tags (%u)", b.tag_count);

    /* Now consume as the kernel would. */
    struct bbp_kctx k;
    bbp_status_t st = bbp_init(&k, info);
    CHECK(st == BBP_OK, "bbp_init: %s", bbp_strstatus(st));
    CHECK(k.hhdm_offset == 0, "hhdm offset picked up (%llu)", (unsigned long long)k.hhdm_offset);

    const struct bbp_tag_header *t = bbp_find_tag(&k, BBP_TAG_MEMORY_MAP);
    CHECK(t != NULL, "found memory map tag");
    if (t) {
        const struct bbp_tag_memory_map *m = (const struct bbp_tag_memory_map *)t;
        CHECK(m->entry_count == 2, "memory map has 2 entries (%u)", m->entry_count);
    }
    t = bbp_find_tag(&k, BBP_TAG_ACPI);
    CHECK(t != NULL, "found ACPI tag");
    if (t) {
        const struct bbp_tag_acpi *aa = (const struct bbp_tag_acpi *)t;
        CHECK(aa->rsdp_address == 0xE0000, "ACPI rsdp preserved (0x%llX)",
              (unsigned long long)aa->rsdp_address);
    }
    CHECK(bbp_find_tag(&k, BBP_TAG_FRAMEBUFFER) == NULL, "absent tag returns NULL");

    /* count via iterator */
    uint32_t n = bbp_for_each_tag(&k, (bbp_tag_cb)(void *)0, NULL);
    (void)n;
}

static int dummy_cb(const struct bbp_tag_header *t, void *u) { (*(int *)u)++; (void)t; return 0; }

static void test_iter_and_tamper(void)
{
    struct bbp_builder b;
    struct bbp_info *info = (struct bbp_info *)arena;
    memset(arena, 0, sizeof(arena));
    bbp_builder_init(&b, arena + sizeof(struct bbp_info),
                     (bbp_phys_t)(uintptr_t)(arena + sizeof(struct bbp_info)),
                     sizeof(arena) - sizeof(struct bbp_info));
    struct bbp_tag_hhdm *h = bbp_alloc_tag(&b, BBP_TAG_HHDM, 1, sizeof(*h));
    h->offset = 0; bbp_seal_tag(&b, h);
    struct bbp_tag_acpi *a = bbp_alloc_tag(&b, BBP_TAG_ACPI, 1, sizeof(*a));
    a->rsdp_address = 0xE0000; bbp_seal_tag(&b, a);
    bbp_builder_finalize(&b, info, (bbp_phys_t)(uintptr_t)info);

    struct bbp_kctx k;
    bbp_init(&k, info);
    int count = 0;
    bbp_for_each_tag(&k, dummy_cb, &count);
    CHECK(count == 2, "iterator visited 2 tags (%d)", count);

    /* Tamper the ACPI tag body -> CRC must now reject it on lookup. */
    a->rsdp_address = 0xDEADBEEF;
    CHECK(bbp_find_tag(&k, BBP_TAG_ACPI) == NULL, "tampered tag rejected by CRC");

    /* Tamper the info -> bbp_init must fail. */
    bbp_builder_finalize(&b, info, (bbp_phys_t)(uintptr_t)info); /* reseal */
    info->cpu_count = 99; /* mutate after seal */
    struct bbp_kctx k2;
    CHECK(bbp_init(&k2, info) == BBP_ERR_CHECKSUM, "tampered info rejected by CRC");

    bbp_builder_finalize(&b, info, (bbp_phys_t)(uintptr_t)info);
    info->magic[15] = 1;
    info->checksum = test_info_crc(info);
    CHECK(bbp_init(&k2, info) == BBP_ERR_MAGIC,
          "nonzero INFO magic padding rejected across all 16 bytes");
}

/* ── Adversarial tests: the bootloader/firmware is UNTRUSTED. ──────────────
 * These inject malformed tags directly into the arena and prove the parser
 * bounds framing inside the test's known-mapped arena, terminates walks, and
 * does not hand CRC-corrupt data to a subsystem. */

static void test_hostile_undersized_tag(void)
{
    struct bbp_builder b;
    struct bbp_info *info = (struct bbp_info *)arena;
    memset(arena, 0, sizeof(arena));
    bbp_builder_init(&b, arena + sizeof(struct bbp_info),
                     (bbp_phys_t)(uintptr_t)(arena + sizeof(struct bbp_info)),
                     sizeof(arena) - sizeof(struct bbp_info));
    struct bbp_tag_hhdm *h = bbp_alloc_tag(&b, BBP_TAG_HHDM, 1, sizeof(*h));
    h->offset = 0;
    struct bbp_tag_acpi *a = bbp_alloc_tag(&b, BBP_TAG_ACPI, 1, sizeof(*a));
    a->rsdp_address = 0xE0000;
    bbp_builder_finalize(&b, info, (bbp_phys_t)(uintptr_t)info);

    /* Corrupt the ACPI tag's size to an underflowing value (< header). This
     * used to drive bbp_crc_skip's (len - off - 8) to ~16 EiB -> OOB read. */
    a->header.tag_size = 4;

    struct bbp_kctx k;
    bbp_init(&k, info);
    CHECK(bbp_find_tag(&k, BBP_TAG_ACPI) == NULL,
          "undersized tag_size rejected (no underflow OOB)");
}

static void test_hostile_huge_tag(void)
{
    struct bbp_builder b;
    struct bbp_info *info = (struct bbp_info *)arena;
    memset(arena, 0, sizeof(arena));
    bbp_builder_init(&b, arena + sizeof(struct bbp_info),
                     (bbp_phys_t)(uintptr_t)(arena + sizeof(struct bbp_info)),
                     sizeof(arena) - sizeof(struct bbp_info));
    struct bbp_tag_hhdm *h = bbp_alloc_tag(&b, BBP_TAG_HHDM, 1, sizeof(*h));
    h->offset = 0;
    struct bbp_tag_acpi *a = bbp_alloc_tag(&b, BBP_TAG_ACPI, 1, sizeof(*a));
    a->rsdp_address = 0xE0000;
    bbp_builder_finalize(&b, info, (bbp_phys_t)(uintptr_t)info);

    a->header.tag_size = 0xFFFFFFFFu; /* would CRC-scan 4 GiB */
    struct bbp_kctx k;
    bbp_init(&k, info);
    CHECK(bbp_find_tag(&k, BBP_TAG_ACPI) == NULL, "oversized tag_size rejected");
}

static void test_hostile_cycle(void)
{
    struct bbp_builder b;
    struct bbp_info *info = (struct bbp_info *)arena;
    memset(arena, 0, sizeof(arena));
    bbp_builder_init(&b, arena + sizeof(struct bbp_info),
                     (bbp_phys_t)(uintptr_t)(arena + sizeof(struct bbp_info)),
                     sizeof(arena) - sizeof(struct bbp_info));
    struct bbp_tag_hhdm *h = bbp_alloc_tag(&b, BBP_TAG_HHDM, 1, sizeof(*h));
    h->offset = 0;
    bbp_builder_finalize(&b, info, (bbp_phys_t)(uintptr_t)info);

    /* Point the HHDM tag's next_tag back at itself: infinite cycle. */
    h->header.next_tag = info->first_tag;

    struct bbp_kctx k;
    bbp_init(&k, info);
    /* Must terminate (BBP_MAX_TAGS ceiling) and not hang. */
    int count = 0;
    uint32_t visited = bbp_for_each_tag(&k, dummy_cb, &count);
    CHECK(visited <= 1024, "cyclic next_tag bounded by BBP_MAX_TAGS (%u)", visited);
    CHECK(bbp_find_tag(&k, BBP_TAG_ACPI) == NULL, "cycle search terminates");
}

static void test_hostile_misaligned_ptr(void)
{
    struct bbp_builder b;
    struct bbp_info *info = (struct bbp_info *)arena;
    memset(arena, 0, sizeof(arena));
    bbp_builder_init(&b, arena + sizeof(struct bbp_info),
                     (bbp_phys_t)(uintptr_t)(arena + sizeof(struct bbp_info)),
                     sizeof(arena) - sizeof(struct bbp_info));
    struct bbp_tag_hhdm *h = bbp_alloc_tag(&b, BBP_TAG_HHDM, 1, sizeof(*h));
    h->offset = 0;
    bbp_builder_finalize(&b, info, (bbp_phys_t)(uintptr_t)info);

    info->first_tag |= 3; /* misalign the very first pointer */
    /* bbp_init re-reads HHDM via find_tag; misaligned ptr must be refused. */
    struct bbp_kctx k;
    bbp_init(&k, info);
    int count = 0;
    bbp_for_each_tag(&k, dummy_cb, &count);
    CHECK(count == 0, "misaligned first_tag refused (visited 0)");
}

static void test_for_each_skips_corrupt(void)
{
    struct bbp_builder b;
    struct bbp_info *info = (struct bbp_info *)arena;
    memset(arena, 0, sizeof(arena));
    bbp_builder_init(&b, arena + sizeof(struct bbp_info),
                     (bbp_phys_t)(uintptr_t)(arena + sizeof(struct bbp_info)),
                     sizeof(arena) - sizeof(struct bbp_info));
    struct bbp_tag_hhdm *h = bbp_alloc_tag(&b, BBP_TAG_HHDM, 1, sizeof(*h));
    h->offset = 0;
    struct bbp_tag_acpi *a = bbp_alloc_tag(&b, BBP_TAG_ACPI, 1, sizeof(*a));
    a->rsdp_address = 0xE0000;
    bbp_builder_finalize(&b, info, (bbp_phys_t)(uintptr_t)info);

    a->rsdp_address = 0xBADBAD; /* tamper body -> CRC fails */
    struct bbp_kctx k;
    bbp_init(&k, info);
    int count = 0;
    bbp_for_each_tag(&k, dummy_cb, &count);
    CHECK(count == 1, "for_each skips CRC-failed tag (visited %d, want 1)", count);
}

static void test_verify_header(void)
{
    /* Build a valid header in a buffer, stamp its CRC, verify it. */
    static struct bbp_header hdr;
    memset(&hdr, 0, sizeof(hdr));
    memcpy(hdr.magic, BBP_HEADER_MAGIC, sizeof(BBP_HEADER_MAGIC) - 1);
    hdr.version_major = BBP_VERSION_MAJOR;
    hdr.version_minor = BBP_VERSION_MINOR;
    hdr.header_size   = sizeof(struct bbp_header);
    hdr.entry_point   = 0x100000;
    hdr.checksum      = 0;
    hdr.checksum      = bbp_header_crc(&hdr);

    CHECK(bbp_verify_header(&hdr) == BBP_OK, "valid header verified");

    hdr.entry_point = 0xDEAD; /* tamper after stamp */
    CHECK(bbp_verify_header(&hdr) == BBP_ERR_CHECKSUM, "tampered header rejected");

    hdr.entry_point = 0x100000; hdr.checksum = bbp_header_crc(&hdr);
    hdr.magic[0] = 'X';
    CHECK(bbp_verify_header(&hdr) == BBP_ERR_MAGIC, "bad header magic rejected");

    memcpy(hdr.magic, BBP_HEADER_MAGIC, sizeof(BBP_HEADER_MAGIC) - 1);
    hdr.magic[15] = 1;
    hdr.checksum = bbp_header_crc(&hdr);
    CHECK(bbp_verify_header(&hdr) == BBP_ERR_MAGIC,
          "nonzero magic padding rejected across all 16 bytes");
    CHECK(bbp_verify_header(NULL) == BBP_ERR_NULL, "NULL header rejected");
}

static void test_undersized_hhdm(void)
{
    struct bbp_builder b;
    struct bbp_info *info = (struct bbp_info *)arena;
    memset(arena, 0, sizeof(arena));
    bbp_builder_init(&b, arena + sizeof(struct bbp_info),
                     (bbp_phys_t)(uintptr_t)(arena + sizeof(struct bbp_info)),
                     sizeof(arena) - sizeof(struct bbp_info));

    struct bbp_tag_header *tag =
        bbp_alloc_tag(&b, BBP_TAG_HHDM, 1, sizeof(struct bbp_tag_header));
    bbp_builder_finalize(&b, info, (bbp_phys_t)(uintptr_t)info);
    memset((uint8_t *)tag + sizeof(*tag), 0xA5, sizeof(uint64_t));

    struct bbp_kctx k;
    bbp_status_t st = bbp_init_win(
        &k, info, 0, (bbp_phys_t)(uintptr_t)tag,
        (bbp_phys_t)(uintptr_t)tag + sizeof(*tag));
    CHECK(st == BBP_OK, "undersized HHDM framing does not fail INFO validation");
    CHECK(k.hhdm_offset == 0,
          "undersized HHDM cannot expose bytes beyond its validated extent");
}

static void test_walk_window_extent(void)
{
    static uint8_t low_arena[128];
    static struct bbp_info info;
    struct bbp_builder b;
    memset(low_arena, 0, sizeof(low_arena));
    memset(&info, 0, sizeof(info));

    bbp_builder_init(&b, low_arena, 8, sizeof(low_arena));
    struct bbp_tag_acpi *acpi =
        bbp_alloc_tag(&b, BBP_TAG_ACPI, 1, sizeof(*acpi));
    acpi->rsdp_address = 0xE0000;
    bbp_builder_finalize(&b, &info, 0);

    struct bbp_kctx k;
    bbp_status_t st = bbp_init_win(
        &k, &info, (bbp_virt_t)(uintptr_t)low_arena - 8, 8, 24);
    CHECK(st == BBP_OK, "INFO remains valid with a deliberately narrow tag window");
    CHECK(bbp_find_tag(&k, BBP_TAG_ACPI) == NULL,
          "tag extent larger than walk window is rejected without unsigned wrap");
}

static void test_hhdm_hint_is_authoritative(void)
{
    static uint8_t tag_arena[128];
    static struct bbp_info info;
    const bbp_virt_t hint = 0x1000;
    const bbp_phys_t tag_phys = (bbp_phys_t)(uintptr_t)tag_arena - hint;
    struct bbp_builder b;
    memset(tag_arena, 0, sizeof(tag_arena));
    memset(&info, 0, sizeof(info));

    bbp_builder_init(&b, tag_arena, tag_phys, sizeof(tag_arena));
    struct bbp_tag_hhdm *hhdm =
        bbp_alloc_tag(&b, BBP_TAG_HHDM, 1, sizeof(*hhdm));
    hhdm->offset = 0xBAD000;
    bbp_builder_finalize(&b, &info, 0);

    struct bbp_kctx k;
    bbp_status_t st = bbp_init_win(&k, &info, hint, tag_phys,
                                    tag_phys + sizeof(*hhdm));
    CHECK(st == BBP_OK, "trusted HHDM hint can reach a non-identity tag arena");
    CHECK(k.hhdm_offset == hint,
          "producer HHDM tag cannot replace an explicit consumer hint");
}

static void test_bounded_init(void)
{
    static uint8_t storage[512];
    struct bbp_info *info = (struct bbp_info *)storage;
    uint8_t *tagbase = storage + sizeof(*info);
    const size_t tag_capacity = 128;
    static const uint8_t payload[] = "outside-the-tag-arena";
    uint8_t *blob = storage + 384;
    struct bbp_builder b;
    memset(storage, 0, sizeof(storage));
    memcpy(blob, payload, sizeof(payload));

    bbp_builder_init(&b, tagbase, (bbp_phys_t)(uintptr_t)tagbase, tag_capacity);
    struct bbp_tag_acpi *acpi =
        bbp_alloc_tag(&b, BBP_TAG_ACPI, 1, sizeof(*acpi));
    acpi->rsdp_address = 0xE0000;
    bbp_builder_finalize(&b, info, (bbp_phys_t)(uintptr_t)info);

    struct bbp_kctx k;
    CHECK(bbp_init_bounded(&k, info, 0, (bbp_phys_t)(uintptr_t)tagbase,
                           tag_capacity) == BBP_OK,
          "strict bounded init accepts a valid mapped tag arena");
    CHECK(bbp_find_tag(&k, BBP_TAG_ACPI) != NULL,
          "strict bounded init exposes tags inside its arena");
    CHECK(bbp_verify_blob(&k, (bbp_phys_t)(uintptr_t)blob, sizeof(payload),
                          bbp_crc64(blob, sizeof(payload)), 0) == BBP_OK,
          "tag walk bounds do not reject a valid external blob");

    struct bbp_kctx untouched;
    struct bbp_kctx before;
    memset(&untouched, 0xA5, sizeof(untouched));
    before = untouched;
    CHECK(bbp_init_bounded(&untouched, info, 0,
                           (bbp_phys_t)(uintptr_t)tagbase, 0) == BBP_ERR_SIZE,
          "strict bounded init rejects an empty arena");
    CHECK(memcmp(&untouched, &before, sizeof(before)) == 0,
          "strict bounded init does not publish a partial context on failure");
    CHECK(bbp_init_bounded(&untouched, info, 0, ~(bbp_phys_t)7, 16)
              == BBP_ERR_SIZE,
          "strict bounded init rejects a wrapping arena extent");
}

static void test_init_failure_atomic(void)
{
    static const struct bbp_info bad;
    struct bbp_kctx context;
    struct bbp_kctx before;
    memset(&context, 0xA5, sizeof(context));
    before = context;
    CHECK(bbp_init(&context, &bad) == BBP_ERR_MAGIC,
          "legacy init rejects malformed INFO");
    CHECK(memcmp(&context, &before, sizeof(context)) == 0,
          "legacy init failure publishes no partial context");
    CHECK(bbp_init_ex(&context, &bad, 0) == BBP_ERR_MAGIC,
          "legacy init_ex rejects malformed INFO");
    CHECK(memcmp(&context, &before, sizeof(context)) == 0,
          "legacy init_ex failure leaves the context untouched");
    CHECK(bbp_init_win(&context, &bad, 0x0000800000000000ULL, 0, 0)
          == BBP_ERR_HHDM,
          "legacy init rejects an HHDM hint in the canonical hole");
    CHECK(memcmp(&context, &before, sizeof(context)) == 0,
          "canonical-hole HHDM failure leaves the context untouched");
}

static void test_array_clamp(void)
{
    /* A memory-map tag that CLAIMS 1000 entries but only has room for 2.
     * bbp_tag_array must clamp to 2 — trusting entry_count would OOB-read. */
    struct bbp_builder b;
    struct bbp_info *info = (struct bbp_info *)arena;
    memset(arena, 0, sizeof(arena));
    bbp_builder_init(&b, arena + sizeof(struct bbp_info),
                     (bbp_phys_t)(uintptr_t)(arena + sizeof(struct bbp_info)),
                     sizeof(arena) - sizeof(struct bbp_info));
    struct bbp_tag_hhdm *h = bbp_alloc_tag(&b, BBP_TAG_HHDM, 1, sizeof(*h));
    h->offset = 0;
    size_t mmsz = sizeof(struct bbp_tag_memory_map) + 2 * sizeof(struct bbp_memory_entry);
    struct bbp_tag_memory_map *mm = bbp_alloc_tag(&b, BBP_TAG_MEMORY_MAP, 1, mmsz);
    mm->entry_count = 1000;  /* lie */
    mm->entry_size  = sizeof(struct bbp_memory_entry);
    bbp_builder_finalize(&b, info, (bbp_phys_t)(uintptr_t)info);

    struct bbp_kctx k;
    bbp_init(&k, info);
    const struct bbp_tag_header *t = bbp_find_tag(&k, BBP_TAG_MEMORY_MAP);
    CHECK(t != NULL, "memory map found");
    uint32_t safe = 0;
    bbp_tag_array(t, sizeof(struct bbp_tag_memory_map),
                  sizeof(struct bbp_memory_entry),
                  ((const struct bbp_tag_memory_map *)t)->entry_count, &safe);
    CHECK(safe == 2, "array count clamped to what fits in tag_size (%u, want 2)", safe);
}

static void test_verify_blob(void)
{
    /* An out-of-line blob (e.g. a measurement log) protected by a sibling CRC
     * (ADR-0006). Identity-mapped, so hhdm offset 0. */
    static const uint8_t blob[] = "measured-boot-log-payload";
    uint64_t good = bbp_crc64(blob, sizeof(blob));

    struct bbp_kctx k;
    memset(&k, 0, sizeof(k));
    /* k.info is unused by bbp_verify_blob except via phys_to_virt; hhdm=0. */
    static struct bbp_info dummy;
    k.info = &dummy; k.hhdm_offset = 0; k.verify_tag_crc = 1;

    CHECK(bbp_verify_blob(&k, (bbp_phys_t)(uintptr_t)blob, sizeof(blob), good, 0) == BBP_OK,
          "out-of-line blob CRC verified");
    CHECK(bbp_verify_blob(&k, (bbp_phys_t)(uintptr_t)blob, sizeof(blob), good ^ 1, 0)
          == BBP_ERR_TAG_CHECKSUM, "tampered blob CRC rejected");
    CHECK(bbp_verify_blob(&k, (bbp_phys_t)(uintptr_t)blob, sizeof(blob), 0, 0)
          == BBP_ERR_TAG_CHECKSUM, "unchecked blob refused without opt-in");
    CHECK(bbp_verify_blob(&k, (bbp_phys_t)(uintptr_t)blob, sizeof(blob), 0, 1)
          == BBP_OK, "unchecked blob allowed with opt-in");
    CHECK(bbp_verify_blob(&k, 0, sizeof(blob), good, 0) == BBP_ERR_NULL,
          "null blob ptr rejected");
    CHECK(bbp_verify_blob(&k, (bbp_phys_t)(uintptr_t)blob, 0x10000000ULL, good, 0)
          == BBP_ERR_SIZE, "oversized blob length rejected");

    /* A2/A3: a near-top physical address + length that would WRAP the address
     * space must be rejected by the overflow-safe region check, not scanned. */
    CHECK(bbp_verify_blob(&k, (bbp_phys_t)0xFFFFFFFFFFFFFF00ULL, 0x1000, good, 0)
          == BBP_ERR_SIZE, "wrapping blob region rejected (overflow-safe)");
    /* A phys just under the 2^48 cap with a length crossing it: rejected. */
    CHECK(bbp_verify_blob(&k, (bbp_phys_t)((1ULL<<48) - 16), 0x100, good, 0)
          == BBP_ERR_SIZE, "blob crossing BBP_MAX_PHYS rejected");
}

/* ── bbp_evidence (SDK 1.2) ──────────────────────────────────────────
 * Determinism + integrity-sensitivity, with a toy FNV-1a 64 as the
 * caller hash (the API is hash-agnostic; the kernel will use BLAKE3).
 */
static void fnv_update(void *state, const void *data, size_t len)
{
    uint64_t *h = (uint64_t *)state;
    const uint8_t *p = (const uint8_t *)data;
    for (size_t i = 0; i < len; i++) {
        *h ^= p[i];
        *h *= 0x100000001B3ULL;
    }
}

struct evidence_trace {
    size_t lengths[8];
    size_t calls;
};

static void trace_update(void *state, const void *data, size_t len)
{
    struct evidence_trace *trace = (struct evidence_trace *)state;
    (void)data;
    if (trace->calls < sizeof(trace->lengths) / sizeof(trace->lengths[0]))
        trace->lengths[trace->calls] = len;
    trace->calls++;
}

static void test_evidence(void)
{
    struct bbp_builder b;
    struct bbp_info *info = (struct bbp_info *)arena;
    memset(arena, 0, sizeof(arena));
    bbp_builder_init(&b, arena + sizeof(struct bbp_info),
                     (bbp_phys_t)(uintptr_t)(arena + sizeof(struct bbp_info)),
                     sizeof(arena) - sizeof(struct bbp_info));

    struct bbp_tag_hhdm *h = bbp_alloc_tag(&b, BBP_TAG_HHDM, 1, sizeof(*h));
    h->offset = 0;
    struct bbp_tag_acpi *a = bbp_alloc_tag(&b, BBP_TAG_ACPI, 1, sizeof(*a));
    a->rsdp_address = 0xE0000;
    bbp_builder_finalize(&b, info, (bbp_phys_t)(uintptr_t)info);

    struct bbp_kctx k;
    CHECK(bbp_init(&k, info) == BBP_OK, "evidence: init ok");

    uint64_t h1 = 0xcbf29ce484222325ULL, h2 = 0xcbf29ce484222325ULL;
    uint32_t n1 = bbp_evidence(&k, fnv_update, &h1);
    uint32_t n2 = bbp_evidence(&k, fnv_update, &h2);
    CHECK(n1 == 2 && n2 == 2, "evidence fed both tags (%u/%u)", n1, n2);
    CHECK(h1 == h2, "evidence is deterministic (same digest twice)");

    struct evidence_trace trace = {{0}, 0};
    CHECK(bbp_evidence(&k, trace_update, &trace) == 2,
          "evidence trace includes both validated tags");
    CHECK(trace.calls == 4, "evidence stream has domain, INFO, and two tag frames (%zu)",
          trace.calls);
    CHECK(trace.lengths[0] == 16, "evidence domain separator is 16 bytes (%zu)",
          trace.lengths[0]);
    CHECK(trace.lengths[1] == sizeof(struct bbp_info),
          "evidence hashes fixed INFO bytes once, not info_size (%zu)", trace.lengths[1]);
    CHECK(trace.lengths[2] == sizeof(struct bbp_tag_hhdm)
          && trace.lengths[3] == sizeof(struct bbp_tag_acpi),
          "evidence hashes each validated tag exactly once (%zu/%zu)",
          trace.lengths[2], trace.lengths[3]);

    /* Flip one byte INSIDE a sealed tag body: CRC gate must drop the
     * tag from the evidence stream → digest changes AND tag count
     * drops. The digest is integrity-sensitive end to end. */
    a->rsdp_address ^= 1;
    uint64_t h3 = 0xcbf29ce484222325ULL;
    uint32_t n3 = bbp_evidence(&k, fnv_update, &h3);
    CHECK(n3 == 1, "tampered tag excluded from evidence (%u)", n3);
    CHECK(h3 != h1, "tamper changes the evidence digest");

    CHECK(bbp_evidence(NULL, fnv_update, &h1) == 0, "NULL ctx returns 0");
    CHECK(bbp_evidence(&k, NULL, &h1) == 0, "NULL update returns 0");
}

static void test_hostile_wrapping_tag_ptr(void)
{
    /* A4: first_tag set to a near-top address. Translating + reading the tag
     * header would wrap / fault; the region check must refuse the walk. */
    static struct bbp_info info;
    memset(&info, 0, sizeof(info));
    memcpy(info.magic, BBP_INFO_MAGIC, sizeof(BBP_INFO_MAGIC) - 1);
    info.version_major = BBP_VERSION_MAJOR;
    info.info_size = sizeof(struct bbp_info);
    info.tag_count = 1;
    info.first_tag = 0xFFFFFFFFFFFFFF00ULL;   /* hostile, would wrap */
    /* Seal the info CRC with the checksum field zeroed (same scheme as runtime). */
    {
        struct bbp_info tmp = info; tmp.checksum = 0;
        /* mimic bbp_crc_skip: crc over [0,off)+8 zero+[off+8,end) */
        uint64_t c = bbp_crc64_init();
        size_t off = offsetof(struct bbp_info, checksum);
        static const uint8_t z8[8] = {0};
        c = bbp_crc64_update(c, &tmp, off);
        c = bbp_crc64_update(c, z8, 8);
        c = bbp_crc64_update(c, (const uint8_t *)&tmp + off + 8, sizeof(tmp) - off - 8);
        info.checksum = bbp_crc64_final(c);
    }
    struct bbp_kctx k;
    bbp_status_t st = bbp_init(&k, &info);
    /* init succeeds (info CRC valid) but the HHDM lookup over a wrapping
     * first_tag must find nothing and must NOT fault. */
    CHECK(st == BBP_OK, "info with hostile first_tag still validates (CRC ok)");
    CHECK(bbp_find_tag(&k, BBP_TAG_ACPI) == NULL, "wrapping first_tag walk refused (no fault)");
}

static uint64_t test_tag_crc(const struct bbp_tag_header *tag)
{
    static const uint8_t zeros[8] = {0};
    size_t off = offsetof(struct bbp_tag_header, checksum);
    uint64_t c = bbp_crc64_init();
    c = bbp_crc64_update(c, tag, off);
    c = bbp_crc64_update(c, zeros, 8);
    c = bbp_crc64_update(c, (const uint8_t *)tag + off + 8,
                         tag->tag_size - off - 8);
    return bbp_crc64_final(c);
}

static void test_walk_crc_budget(void)
{
    const size_t big = 16u * 1024u * 1024u;
    uint8_t *mem = (uint8_t *)malloc(big);
    struct bbp_tag_header *tag = (struct bbp_tag_header *)mem;
    struct bbp_info info;
    CHECK(mem != NULL, "allocate 16 MiB tag");
    memset(mem, 0, big);
    memset(&info, 0, sizeof(info));
    tag->tag_id = BBP_TAG_ACPI;
    tag->tag_size = (uint32_t)big;
    tag->tag_version = 1;
    tag->next_tag = (bbp_phys_t)(uintptr_t)tag;
    tag->checksum = 0;
    tag->checksum = test_tag_crc(tag);

    memcpy(info.magic, BBP_INFO_MAGIC, sizeof(BBP_INFO_MAGIC) - 1);
    info.version_major = BBP_VERSION_MAJOR;
    info.info_size = sizeof(info);
    info.tag_count = 1;
    info.first_tag = (bbp_phys_t)(uintptr_t)tag;
    info.checksum = test_info_crc(&info);

    struct bbp_kctx k;
    CHECK(bbp_init(&k, &info) == BBP_OK, "budget test INFO validates");
    int count = 0;
    uint32_t visited = bbp_for_each_tag(&k, dummy_cb, &count);
    CHECK(visited == 4 && count == 4,
          "cumulative tag-byte budget stops a repeated 16 MiB chain (%u/%d)",
          visited, count);
    free(mem);
}

static void test_builder_hardening(void)
{
    struct bbp_builder b;
    struct bbp_info *info = (struct bbp_info *)arena;
    memset(arena, 0, sizeof(arena));
    bbp_builder_init(&b, arena + 1,
                     (bbp_phys_t)(uintptr_t)(arena + sizeof(*info)),
                     sizeof(arena) - sizeof(*info) - 1);
    CHECK(b.overflow, "builder rejects a misaligned virtual arena base");

    memset(arena, 0, sizeof(arena));
    bbp_builder_init(&b, arena + sizeof(*info),
                     (bbp_phys_t)(uintptr_t)(arena + sizeof(*info)),
                     sizeof(arena) - sizeof(*info));
    struct bbp_tag_acpi *a = bbp_alloc_tag(&b, BBP_TAG_ACPI, 1, sizeof(*a));
    CHECK(a != NULL, "allocated ACPI tag");
    a->rsdp_address = 0xE0000;
    a->header.next_tag = b.arena_phys + b.used + 8u;
    {
        uint8_t before[sizeof(arena)];
        memcpy(before, arena, sizeof(arena));
        CHECK(bbp_builder_finalize(&b, info,
                                   (bbp_phys_t)(uintptr_t)info) == 0,
              "builder rejects a next_tag outside the arena");
        CHECK(memcmp(before, arena, sizeof(arena)) == 0,
              "failed builder finalize leaves every tag byte untouched");
    }

    /* A truncated chain must not re-seal an earlier valid prefix. */
    memset(arena, 0, sizeof(arena));
    bbp_builder_init(&b, arena + sizeof(*info),
                     (bbp_phys_t)(uintptr_t)(arena + sizeof(*info)),
                     sizeof(arena) - sizeof(*info));
    a = bbp_alloc_tag(&b, BBP_TAG_ACPI, 1, sizeof(*a));
    a->rsdp_address = 0xE0000;
    {
        struct bbp_tag_hhdm *h = bbp_alloc_tag(
            &b, BBP_TAG_HHDM, 1, sizeof(*h));
        uint8_t before[sizeof(arena)];
        h->offset = 0;
        b.tag_count = 3; /* actual chain has only two tags */
        memcpy(before, arena, sizeof(arena));
        CHECK(bbp_builder_finalize(&b, info,
                                   (bbp_phys_t)(uintptr_t)info) == 0,
              "builder rejects a prematurely terminated tag chain");
        CHECK(memcmp(before, arena, sizeof(arena)) == 0,
              "truncated chain does not seal a partial prefix");
    }

    struct bbp_tag_header short_tag;
    memset(&short_tag, 0, sizeof(short_tag));
    short_tag.tag_size = sizeof(short_tag) - 1u;
    uint32_t out_count = 99;
    CHECK(bbp_tag_array(&short_tag, sizeof(short_tag), 4, 10, &out_count) == NULL,
          "short tag array returns NULL");
    CHECK(out_count == 0, "short tag array count is zero");
}

static void test_hhdm_strict_and_virtual_window(void)
{
    struct bbp_builder b;
    struct bbp_info *info = (struct bbp_info *)arena;
    memset(arena, 0, sizeof(arena));
    bbp_builder_init(&b, arena + sizeof(*info),
                     (bbp_phys_t)(uintptr_t)(arena + sizeof(*info)),
                     sizeof(arena) - sizeof(*info));
    struct bbp_tag_hhdm *h = bbp_alloc_tag(&b, BBP_TAG_HHDM, 1, sizeof(*h));
    h->offset = 0x200000;
    bbp_builder_finalize(&b, info, (bbp_phys_t)(uintptr_t)info);

    struct bbp_kctx k;
    CHECK(bbp_init_bounded(&k, info, 0,
                           (bbp_phys_t)(uintptr_t)(arena + sizeof(*info)),
                           sizeof(arena) - sizeof(*info)) == BBP_OK,
          "legacy bounded init adopts a valid producer HHDM offset");
    CHECK(k.hhdm_offset == 0x200000,
          "legacy bounded init preserves BBP v1.1 HHDM behavior");
    CHECK(bbp_init_bounded_strict(&k, info, 0,
                                  (bbp_phys_t)(uintptr_t)(arena + sizeof(*info)),
                                  sizeof(arena) - sizeof(*info)) == BBP_ERR_HHDM,
          "strict bounded init rejects a nonzero producer HHDM offset");

    memset(arena, 0, sizeof(arena));
    bbp_builder_init(&b, arena + sizeof(*info),
                     (bbp_phys_t)(uintptr_t)(arena + sizeof(*info)),
                     sizeof(arena) - sizeof(*info));
    struct bbp_tag_acpi *a = bbp_alloc_tag(&b, BBP_TAG_ACPI, 1, sizeof(*a));
    a->rsdp_address = 0xE0000;
    bbp_builder_finalize(&b, info, (bbp_phys_t)(uintptr_t)info);
    CHECK(bbp_init_bounded(&k, info, 0,
                           (bbp_phys_t)(uintptr_t)(arena + sizeof(*info)),
                           sizeof(arena) - sizeof(*info)) == BBP_OK,
          "strict bounded init accepts identity mapping");
    CHECK(bbp_set_hhdm_window(&k, 0, 4096) == BBP_OK,
          "set a page-aligned virtual direct-map window");
    CHECK(bbp_find_tag(&k, BBP_TAG_ACPI) == NULL,
          "tag outside the virtual direct-map window is rejected");
    CHECK(bbp_set_hhdm_window(&k, 0, 0) == BBP_OK,
          "disable the virtual direct-map window");
    CHECK(bbp_find_tag(&k, BBP_TAG_ACPI) != NULL,
          "tag visible again after disabling the virtual window");
}

int main(void)
{
    /* Arm the hang watchdog FIRST: install the SIGALRM handler and set the
     * deadline. If any test below spins forever (an infinite-loop regression),
     * the alarm fires, names the culprit, and exits 124 — a hang can never be a
     * silent 100%-CPU zombie. */
    signal(SIGALRM, watchdog_handler);
    alarm(BBP_SELFTEST_TIMEOUT);

    printf("== Bear Boot Protocol self-test ==\n");
    RUN(test_crc64_vector);
    RUN(test_abi_sizes);
    RUN(test_builder_bounds);
    RUN(test_roundtrip);
    RUN(test_iter_and_tamper);
    printf("-- adversarial (untrusted bootloader) --\n");
    RUN(test_hostile_undersized_tag);
    RUN(test_hostile_huge_tag);
    RUN(test_hostile_cycle);
    RUN(test_hostile_misaligned_ptr);
    RUN(test_for_each_skips_corrupt);
    RUN(test_verify_header);
    RUN(test_undersized_hhdm);
    RUN(test_walk_window_extent);
    RUN(test_hhdm_hint_is_authoritative);
    RUN(test_bounded_init);
    RUN(test_init_failure_atomic);
    RUN(test_array_clamp);
    RUN(test_verify_blob);
    RUN(test_hostile_wrapping_tag_ptr);
    printf("-- hardening regressions --\n");
    RUN(test_walk_crc_budget);
    RUN(test_builder_hardening);
    RUN(test_hhdm_strict_and_virtual_window);
    printf("-- evidence (SDK 1.2) --\n");
    RUN(test_evidence);

    alarm(0);   /* finished in time: disarm the watchdog */
    printf("\n%s (%d failure%s)\n", failures ? "FAILED" : "PASSED",
           failures, failures == 1 ? "" : "s");
    return failures ? 1 : 0;
}
