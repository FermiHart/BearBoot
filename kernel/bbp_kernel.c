/*
 * bbp_kernel.c — kernel-side Bear Boot Protocol parser (freestanding).
 *
 *   Author: F E R M I  ∞  H A R T  <contact@fermihart.com>
 *   SPDX-License-Identifier: BSD-3-Clause
 *
 * No libc dependency: provides its own tiny memcmp. HHDM-aware so the tag
 * walk keeps working after the kernel installs its own page tables.
 */
#include <bbp/bbp.h>
#include <bbp/bbp_crc64.h>
#include "bbp_kernel.h"

static const uint8_t bbp_header_magic[BBP_MAGIC_LEN] = BBP_HEADER_MAGIC;
static const uint8_t bbp_info_magic[BBP_MAGIC_LEN] = BBP_INFO_MAGIC;

/* Local memcmp — kernels often lack libc this early. */
static int bbp_memcmp(const void *a, const void *b, size_t n)
{
    const unsigned char *x = (const unsigned char *)a;
    const unsigned char *y = (const unsigned char *)b;
    for (size_t i = 0; i < n; i++) {
        if (x[i] != y[i]) return (int)x[i] - (int)y[i];
    }
    return 0;
}

/* CRC64 over a struct with one 8-byte checksum field zeroed in place.
 * We checksum [0, off) then 8 zero bytes then [off+8, len).
 *
 * SAFETY: `len` may originate from untrusted memory (a tag's tag_size). The
 * caller MUST guarantee len >= off + 8 before calling; bbp_tag_len_ok() is
 * the gate. We assert the invariant here too so a mistake fails loudly in
 * the hosted self-test rather than reading 16 EiB on real hardware. */
static uint64_t bbp_crc_skip(const void *base, size_t len, size_t off)
{
    static const uint8_t zeros[8] = {0};
    /* Defensive: never let an underflowed length drive the final update. */
    if (len < off + 8) return ~(uint64_t)0; /* sentinel: cannot match a real CRC */
    uint64_t c = bbp_crc64_init();
    c = bbp_crc64_update(c, base, off);
    c = bbp_crc64_update(c, zeros, 8);
    c = bbp_crc64_update(c, (const uint8_t *)base + off + 8, len - off - 8);
    return bbp_crc64_final(c);
}

/* Absolute ceiling on tags walked, regardless of the (untrusted) tag_count.
 * A cyclic or corrupt next_tag chain can never spin the kernel forever. */
#define BBP_MAX_TAGS 1024u

/* Cumulative tag bytes a single walk may CRC/hand to a callback. A chain of
 * 1024 tags may otherwise force ~16 GiB of work even though each tag is
 * individually within the 16 MiB structural limit. */
#define BBP_MAX_WALK_TAG_BYTES (64u * 1024u * 1024u)

/* A tag is structurally plausible if its size is at least the fixed header
 * and within a sane bound. This MUST pass before we CRC `tag_size` bytes. */
static int bbp_tag_len_ok(const struct bbp_tag_header *tag)
{
    return tag->tag_size >= sizeof(struct bbp_tag_header)
        && tag->tag_size <= (16u * 1024u * 1024u);
}

/* A physical tag pointer must be 8-byte aligned (the builder guarantees it).
 * A misaligned next_tag is corruption; reject the whole chain rather than
 * fault on an unaligned 8-byte load on strict-alignment targets. */
static int bbp_tag_ptr_ok(bbp_phys_t p)
{
    return p != 0 && (p & 7u) == 0;
}

/* Highest physical address we will ever translate/scan. Bounds a hostile
 * pointer to the canonical lower half (well under any sane HHDM base) and,
 * together with the overflow checks below, prevents phys+hhdm or phys+len
 * from wrapping the address space. 256 TiB covers 48-bit phys; raise only
 * with a matching threat review. */
#define BBP_MAX_PHYS (1ULL << 48)

/* Overflow-safe [phys, phys+len) check against the address space and HHDM
 * translation. It deliberately does not apply the tag walk window: external
 * blobs may live in a different mapped allocation. */
static int bbp_address_region_ok(const struct bbp_kctx *k, bbp_phys_t phys,
                                 uint64_t len)
{
    if (phys == 0 || len == 0)             return 0;
    if (len > BBP_MAX_PHYS)                return 0;
    if (phys > BBP_MAX_PHYS - len)         return 0;   /* phys+len wrap / OOB */
    /* Reject truncation before any uintptr_t arithmetic. On a 32-bit kernel a
     * 64-bit physical/HHDM address must not silently alias a low address. */
    if ((bbp_phys_t)(uintptr_t)phys != phys) return 0;
    if ((bbp_phys_t)(uintptr_t)k->hhdm_offset != k->hhdm_offset) return 0;
    if (len > (uint64_t)(uintptr_t)-1)     return 0;
    uintptr_t base = (uintptr_t)phys;
    uintptr_t off  = (uintptr_t)k->hhdm_offset;
    if (base > (uintptr_t)-1 - off)        return 0;   /* base+off wrap */
    uintptr_t v = base + off;
    if (v > (uintptr_t)-1 - (uintptr_t)len) return 0;  /* virt+len wrap */
    return 1;
}

/* Apply the caller's mapped tag span after generic address checks. */
static int bbp_tag_region_ok(const struct bbp_kctx *k, bbp_phys_t phys,
                             uint64_t len)
{
    if (!bbp_address_region_ok(k, phys, len)) return 0;
    if (k->walk_hi > k->walk_lo) {
        if (phys < k->walk_lo || phys >= k->walk_hi) return 0;
        if (len > k->walk_hi - phys) return 0;
    }
    if (k->hhdm_virt_hi > k->hhdm_virt_lo) {
        uintptr_t base = (uintptr_t)phys + (uintptr_t)k->hhdm_offset;
        uintptr_t lo = (uintptr_t)k->hhdm_virt_lo;
        uintptr_t hi = (uintptr_t)k->hhdm_virt_hi;
        if (base < lo || base >= hi) return 0;
        if (len > (uint64_t)(hi - base)) return 0;
    }
    return 1;
}

/* Page-aligned, canonical direct-map offset. 0 is valid (identity mapping). */
static int bbp_hhdm_offset_ok(bbp_virt_t offset)
{
    uint64_t top;
    if ((offset & 7u) != 0) return 0;
    top = ((uint64_t)offset) >> 48;
    /* 48-bit canonical sign extension: low mappings stay below bit 47 and
     * high mappings must have bit 47 set. Checking only the top 16 bits would
     * otherwise accept non-canonical addresses in the x86 canonical hole. */
    if (top == 0)      return (offset & (1ULL << 47)) == 0;
    if (top == 0xffffu) return (offset & (1ULL << 47)) != 0;
    return 0;
}

static int bbp_hhdm_offset_page_ok(bbp_virt_t offset)
{
    return bbp_hhdm_offset_ok(offset) && (offset & 0xfffu) == 0;
}

bbp_status_t bbp_verify_header(const struct bbp_header *hdr)
{
    if (!hdr) return BBP_ERR_NULL;
    if (bbp_memcmp(hdr->magic, bbp_header_magic, BBP_MAGIC_LEN) != 0)
        return BBP_ERR_MAGIC;
    if (hdr->version_major != BBP_VERSION_MAJOR)
        return BBP_ERR_VERSION;
    if (hdr->header_size != sizeof(struct bbp_header))
        return BBP_ERR_SIZE;
    uint64_t got = bbp_crc_skip(hdr, sizeof(struct bbp_header),
                                offsetof(struct bbp_header, checksum));
    if (got != hdr->checksum)
        return BBP_ERR_CHECKSUM;
    return BBP_OK;
}

/* Cap on any single out-of-line blob we will CRC-scan. Bounds the work a
 * malicious producer can induce and keeps the scan inside plausible memory. */
#define BBP_MAX_BLOB (64u * 1024u * 1024u)

bbp_status_t bbp_verify_blob(const struct bbp_kctx *k, bbp_phys_t phys,
                             size_t len, uint64_t expected_crc,
                             int allow_unchecked)
{
    if (!k || phys == 0 || len == 0) return BBP_ERR_NULL;
    if (len > BBP_MAX_BLOB)           return BBP_ERR_SIZE;
    /* Region must be in-bounds and not wrap under HHDM translation (A2/A3). */
    if (!bbp_address_region_ok(k, phys, (uint64_t)len)) return BBP_ERR_SIZE;

    if (expected_crc == 0) {
        /* Producer did not provide a CRC. Trust only if the caller opts in. */
        return allow_unchecked ? BBP_OK : BBP_ERR_TAG_CHECKSUM;
    }

    const void *p = bbp_phys_to_virt(k, phys);
    uint64_t got = bbp_crc64(p, len);
    return (got == expected_crc) ? BBP_OK : BBP_ERR_TAG_CHECKSUM;
}


static bbp_status_t bbp_init_common(struct bbp_kctx *out,
                                    const struct bbp_info *info,
                                    bbp_virt_t hhdm_hint,
                                    bbp_phys_t walk_lo,
                                    bbp_phys_t walk_hi,
                                    int strict_hhdm)
{
    struct bbp_kctx result;
    if (!out || !info) return BBP_ERR_NULL;

    result.info = info;
    result.hhdm_offset = hhdm_hint;
    result.verify_tag_crc = 1;
    result.walk_lo = walk_lo;
    result.walk_hi = walk_hi;
    result.hhdm_virt_lo = 0;
    result.hhdm_virt_hi = 0;
    result.hhdm_strict = strict_hhdm;

    if (hhdm_hint != 0) {
        if (!bbp_hhdm_offset_ok(hhdm_hint)) return BBP_ERR_HHDM;
        if (strict_hhdm && !bbp_hhdm_offset_page_ok(hhdm_hint))
            return BBP_ERR_HHDM;
    }

    if (bbp_memcmp(info->magic, bbp_info_magic, BBP_MAGIC_LEN) != 0)
        return BBP_ERR_MAGIC;

    if (info->version_major != BBP_VERSION_MAJOR)
        return BBP_ERR_VERSION;

    if (info->info_size < sizeof(struct bbp_info) ||
        info->info_size > (64u * 1024u * 1024u))
        return BBP_ERR_SIZE;

    uint64_t want = info->checksum;
    uint64_t got  = bbp_crc_skip(info, sizeof(struct bbp_info),
                                  offsetof(struct bbp_info, checksum));
    if (want != got)
        return BBP_ERR_CHECKSUM;

    /* Pick up HHDM offset early so subsequent lookups translate correctly.
     * The first_tag pointer is physical; with hhdm_hint applied the parser
     * can reach the tag list even when it lives outside the identity map.
     * A nonzero consumer hint remains authoritative. In the identity-mapped
     * zero-hint case, a complete HHDM tag supplies the offset for later walks.
     * This lookup is already window-bounded when the caller supplied one.
     *
     * In strict bounded mode a nonzero producer offset is refused: the
     * consumer must provide the trusted mapping with a nonzero hint, or the
     * producer may only declare an identity mapping (offset zero). */
    const struct bbp_tag_header *t = bbp_find_tag(&result, BBP_TAG_HHDM);
    if (hhdm_hint == 0 && t && t->tag_size >= sizeof(struct bbp_tag_hhdm)) {
        const struct bbp_tag_hhdm *h = (const struct bbp_tag_hhdm *)t;
        if (!bbp_hhdm_offset_page_ok(h->offset)) return BBP_ERR_HHDM;
        if (strict_hhdm && h->offset != 0) return BBP_ERR_HHDM;
        result.hhdm_offset = h->offset;
    }

    /* Publish only a complete, validated context. Callers that ignore the
     * status cannot accidentally consume a half-initialized context. */
    *out = result;
    return BBP_OK;
}

bbp_status_t bbp_init_win(struct bbp_kctx *out, const struct bbp_info *info,
                           bbp_virt_t hhdm_hint, bbp_phys_t walk_lo,
                           bbp_phys_t walk_hi)
{
    return bbp_init_common(out, info, hhdm_hint, walk_lo, walk_hi, 0);
}

bbp_status_t bbp_init_ex(struct bbp_kctx *out, const struct bbp_info *info,
                         bbp_virt_t hhdm_hint)
{
    return bbp_init_win(out, info, hhdm_hint, 0, 0);   /* window disabled */
}

static bbp_status_t bbp_init_bounded_common(struct bbp_kctx *out,
                                            const struct bbp_info *info,
                                            bbp_virt_t hhdm_hint,
                                            bbp_phys_t arena_phys,
                                            size_t arena_bytes,
                                            int strict_hhdm)
{
    if (!out || !info) return BBP_ERR_NULL;
    if (arena_phys == 0 || arena_bytes == 0)
        return BBP_ERR_SIZE;
    if ((bbp_phys_t)(uintptr_t)arena_phys != arena_phys ||
        (uint64_t)(uintptr_t)arena_bytes != (uint64_t)arena_bytes)
        return BBP_ERR_SIZE;
#if SIZE_MAX > (1ULL << 48)
    if ((uint64_t)arena_bytes > BBP_MAX_PHYS)
        return BBP_ERR_SIZE;
#endif
    if (arena_phys > BBP_MAX_PHYS - (bbp_phys_t)arena_bytes)
        return BBP_ERR_SIZE;

    struct bbp_kctx candidate;
    bbp_status_t st = bbp_init_common(&candidate, info, hhdm_hint, arena_phys,
                                      arena_phys + (bbp_phys_t)arena_bytes,
                                      strict_hhdm);
    if (st == BBP_OK)
        *out = candidate;
    return st;
}

bbp_status_t bbp_init_bounded(struct bbp_kctx *out,
                              const struct bbp_info *info,
                              bbp_virt_t hhdm_hint,
                              bbp_phys_t arena_phys,
                              size_t arena_bytes)
{
    /* BBP v1.1 compatibility: a valid producer HHDM tag may supply the
     * offset when the caller passes hint zero. New integrations that already
     * know the trusted mapping should use bbp_init_bounded_strict(). */
    return bbp_init_bounded_common(out, info, hhdm_hint, arena_phys,
                                   arena_bytes, 0);
}

bbp_status_t bbp_init_bounded_strict(struct bbp_kctx *out,
                                     const struct bbp_info *info,
                                     bbp_virt_t hhdm_hint,
                                     bbp_phys_t arena_phys,
                                     size_t arena_bytes)
{
    return bbp_init_bounded_common(out, info, hhdm_hint, arena_phys,
                                   arena_bytes, 1);
}

bbp_status_t bbp_init(struct bbp_kctx *out, const struct bbp_info *info)
{
    return bbp_init_ex(out, info, 0);
}

bbp_status_t bbp_set_walk_window(struct bbp_kctx *k, bbp_phys_t lo, bbp_phys_t hi)
{
    if (!k) return BBP_ERR_NULL;
    k->walk_lo = lo;
    k->walk_hi = hi;
    return BBP_OK;
}

bbp_status_t bbp_set_hhdm_window(struct bbp_kctx *k,
                                 bbp_virt_t lo, bbp_virt_t hi)
{
    if (!k) return BBP_ERR_NULL;
    if ((bbp_virt_t)(uintptr_t)lo != lo ||
        (bbp_virt_t)(uintptr_t)hi != hi)
        return BBP_ERR_HHDM;
    if (hi <= lo) {
        k->hhdm_virt_lo = 0;
        k->hhdm_virt_hi = 0;
        return BBP_OK;
    }
    if ((lo & 0xfffu) != 0 || (hi & 0xfffu) != 0)
        return BBP_ERR_HHDM;
    k->hhdm_virt_lo = lo;
    k->hhdm_virt_hi = hi;
    return BBP_OK;
}

/* Validate ONE tag at physical address `cur` and return its virtual pointer
 * via *out_tag, or NULL on any structural failure. Performs, in order:
 *   1. pointer alignment/non-null         (bbp_tag_ptr_ok)
 *   2. header region in-bounds + no wrap   (bbp_tag_region_ok for 32B header)
 *   3. tag_size plausibility               (bbp_tag_len_ok)
 *   4. FULL tag region in-bounds + no wrap (bbp_tag_region_ok for tag_size)
 * Only after all four is it safe to read tag_size bytes (CRC). Returns 1 and
 * sets *out_tag on success; returns 0 to STOP the walk (hard corruption).
 * (Audit A4: previously tag_id/tag_size were read before the region check.) */
static int bbp_tag_at(const struct bbp_kctx *k, bbp_phys_t cur,
                      const struct bbp_tag_header **out_tag)
{
    if (!bbp_tag_ptr_ok(cur)) return 0;
    if (!bbp_tag_region_ok(k, cur, sizeof(struct bbp_tag_header))) return 0;

    const struct bbp_tag_header *tag =
        (const struct bbp_tag_header *)bbp_phys_to_virt(k, cur);

    if (!bbp_tag_len_ok(tag)) return 0;
    if (!bbp_tag_region_ok(k, cur, (uint64_t)tag->tag_size)) return 0;

    *out_tag = tag;
    return 1;
}

/* CRC a fully-validated tag. Returns 1 if its checksum matches. */
static int bbp_tag_crc_ok(const struct bbp_tag_header *tag)
{
    uint64_t got = bbp_crc_skip(tag, tag->tag_size,
                                offsetof(struct bbp_tag_header, checksum));
    return got == tag->checksum;
}

const struct bbp_tag_header *bbp_find_tag(const struct bbp_kctx *k, uint64_t tag_id)
{
    if (!k || !k->info) return (void *)0;

    bbp_phys_t cur = k->info->first_tag;
    uint32_t steps = 0;
    uint64_t crc_bytes = 0;

    while (cur && steps++ < BBP_MAX_TAGS) {
        const struct bbp_tag_header *tag;
        if (!bbp_tag_at(k, cur, &tag)) break;   /* hard corruption: stop */

        if (tag->tag_id == tag_id) {
            if (k->verify_tag_crc) {
                if (tag->tag_size > BBP_MAX_WALK_TAG_BYTES - crc_bytes)
                    break;
                crc_bytes += tag->tag_size;
                if (!bbp_tag_crc_ok(tag)) {
                    cur = tag->next_tag;        /* corrupt: skip, keep looking */
                    continue;
                }
            }
            return tag;
        }
        cur = tag->next_tag;
    }
    return (void *)0;
}

uint32_t bbp_for_each_tag(const struct bbp_kctx *k, bbp_tag_cb cb, void *user)
{
    if (!k || !k->info || !cb) return 0;

    bbp_phys_t cur = k->info->first_tag;
    uint32_t n = 0;       /* tags actually delivered to the callback */
    uint32_t steps = 0;   /* iterations, incl. CRC-skipped tags — bounds the loop */
    uint64_t tag_bytes = 0;

    while (cur && steps++ < BBP_MAX_TAGS) {
        const struct bbp_tag_header *tag;
        if (!bbp_tag_at(k, cur, &tag)) break;

        /* Bound cumulative CRC/callback work even when every tag is valid. */
        if (tag->tag_size > BBP_MAX_WALK_TAG_BYTES - tag_bytes) break;
        tag_bytes += tag->tag_size;

        /* Same integrity contract as bbp_find_tag: a CRC-failed tag is skipped,
         * never handed to the callback. The `steps` guard (not `n`) bounds the
         * walk, so a cyclic chain of CRC-failing tags still terminates. */
        if (k->verify_tag_crc && !bbp_tag_crc_ok(tag)) {
            cur = tag->next_tag;
            continue;
        }

        n++;
        if (cb(tag, user)) break;
        cur = tag->next_tag;
    }
    return n;
}

struct bbp_evidence_walk {
    bbp_hash_update_fn update;
    void *state;
};

static int bbp_evidence_cb(const struct bbp_tag_header *tag, void *user)
{
    struct bbp_evidence_walk *w = (struct bbp_evidence_walk *)user;
    w->update(w->state, tag, (size_t)tag->tag_size);
    return 0;
}

uint32_t bbp_evidence(const struct bbp_kctx *k,
                      bbp_hash_update_fn update, void *state)
{
    static const uint8_t domain[16] = {
        'B', 'B', 'P', '-', 'E', 'V', 'I', 'D',
        'E', 'N', 'C', 'E', 0, 1, 0, 0
    };
    if (!k || !k->info || !update) return 0;

    /* Domain-separate the stream, then hash the fixed INFO object exactly
     * once. info_size is an informational span and may include a separate
     * builder arena; using it here would read past INFO or hash tags twice. */
    update(state, domain, sizeof(domain));
    update(state, k->info, sizeof(struct bbp_info));

    struct bbp_evidence_walk w = { update, state };
    return bbp_for_each_tag(k, bbp_evidence_cb, &w);
}

const char *bbp_strstatus(bbp_status_t s)
{
    switch (s) {
    case BBP_OK:               return "ok";
    case BBP_ERR_NULL:         return "null info pointer";
    case BBP_ERR_MAGIC:        return "bad magic (not BEAR_INFO/BEAR_BOOT)";
    case BBP_ERR_VERSION:      return "incompatible protocol major version";
    case BBP_ERR_SIZE:         return "implausible info_size";
    case BBP_ERR_CHECKSUM:     return "info CRC64 mismatch";
    case BBP_ERR_TAG_CHECKSUM: return "tag CRC64 mismatch";
    case BBP_ERR_HHDM:         return "invalid/untrusted HHDM translation";
    default:                   return "unknown";
    }
}
