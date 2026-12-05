/*
 * bbp_kernel.h — kernel-side helper API for the Bear Boot Protocol.
 *
 *   Author: F E R M I  ∞  H A R T  <contact@fermihart.com>
 *   SPDX-License-Identifier: BSD-3-Clause
 *
 * Drop this + bbp_kernel.c into a freestanding kernel. It validates the
 * handoff struct and lets you find tags by UUID. It is HHDM-aware: once you
 * tell it the direct-map offset, every physical pointer in the tag list is
 * translated for you, so the helpers keep working after you switch CR3.
 */
#ifndef BBP_KERNEL_H
#define BBP_KERNEL_H

#include <bbp/bbp.h>

/* Validation result codes. */
typedef enum {
    BBP_OK = 0,
    BBP_ERR_NULL,            /* info pointer was NULL */
    BBP_ERR_MAGIC,           /* bad "BEAR_INFO" / "BEAR_BOOT" magic */
    BBP_ERR_VERSION,         /* incompatible version_major */
    BBP_ERR_SIZE,            /* info_size implausible */
    BBP_ERR_CHECKSUM,        /* CRC64 mismatch */
    BBP_ERR_TAG_CHECKSUM,    /* a tag failed CRC during iteration */
    BBP_ERR_HHDM,            /* invalid/untrusted HHDM translation */
} bbp_status_t;

/* Opaque-ish context the kernel keeps after a successful handoff. */
struct bbp_kctx {
    const struct bbp_info *info;   /* virtual ptr to validated info */
    bbp_virt_t hhdm_offset;        /* phys->virt offset (0 until known) */
    int verify_tag_crc;            /* 1 = check each tag's CRC on lookup */

    /* OPTIONAL walk window (ADR-0009). When walk_hi > walk_lo, EVERY tag
     * pointer the parser dereferences must lie fully within the physical range
     * [walk_lo, walk_hi). This closes a gap the fuzzer found: bbp_region_ok
     * only bounds a pointer to the architectural max (BBP_MAX_PHYS, 256 TiB),
     * but the HHDM maps only actual RAM — so a hostile next_tag in
     * (top_of_RAM, BBP_MAX_PHYS) passes the arithmetic check yet page-faults on
     * dereference. A kernel that knows the bootloader-reserved tag region is
     * mapped sets this window to that region; then a pointer outside it is
     * rejected as corruption rather than faulting. 0/0 (the default after
     * bbp_init) disables the window — fully backward compatible. Set it with
     * bbp_set_walk_window() AFTER bbp_init/bbp_init_ex. */
    bbp_phys_t walk_lo;
    bbp_phys_t walk_hi;

    /* OPTIONAL virtual direct-map window for tag translation. When
     * hhdm_virt_hi > hhdm_virt_lo, every tag header/body translated through
     * hhdm_offset must lie fully inside this virtual range. This complements
     * the physical walk window: physical bounds alone cannot prove that a
     * producer-supplied HHDM offset points into mapped RAM. Set with
     * bbp_set_hhdm_window(). 0/0 disables the virtual check. */
    bbp_virt_t hhdm_virt_lo;
    bbp_virt_t hhdm_virt_hi;

    /* 1 when bbp_init_bounded_strict() was used: a producer HHDM tag may not
     * replace the caller's trusted mapping. Nonzero producer offsets require
     * an explicit consumer hint. Legacy bbp_init_bounded() leaves this zero
     * for BBP v1.1 compatibility. */
    int hhdm_strict;
};

/* Preferred initializer for a consumer that knows the mapped physical span
 * containing its tag chain. Unlike bbp_init_win, invalid/empty bounds are an
 * error rather than an opt-out. The context is published to `out` only after
 * INFO validation succeeds. `arena_phys`/`arena_bytes` bound tag framing only;
 * out-of-line blobs have their own overflow/CRC validation.
 *
 * BBP v1.1 compatibility: when hhdm_hint is zero, a valid nonzero producer
 * HHDM offset is adopted. Use bbp_init_bounded_strict() when the consumer
 * already knows the trusted mapping and wants a producer offset to be
 * rejected unless it matches that hint. */
bbp_status_t bbp_init_bounded(struct bbp_kctx *out,
                              const struct bbp_info *info,
                              bbp_virt_t hhdm_hint,
                              bbp_phys_t arena_phys,
                              size_t arena_bytes);

/* Strict bounded initializer. A nonzero producer HHDM offset is accepted only
 * when the caller supplies the same nonzero hhdm_hint; identity (offset zero)
 * remains valid. The context is failure-atomic like bbp_init_bounded(). */
bbp_status_t bbp_init_bounded_strict(struct bbp_kctx *out,
                                     const struct bbp_info *info,
                                     bbp_virt_t hhdm_hint,
                                     bbp_phys_t arena_phys,
                                     size_t arena_bytes);

/* Translate a physical address to a kernel-virtual one using the HHDM
 * offset. Before the offset is known (early boot, identity-mapped) pass
 * offset 0 and this is the identity. */
static inline void *bbp_phys_to_virt(const struct bbp_kctx *k, bbp_phys_t p)
{
    if (p == 0) return (void *)0;
    /* Never truncate a 64-bit physical/HHDM address to a 32-bit pointer. */
    if ((bbp_phys_t)(uintptr_t)p != p) return (void *)0;
    if ((bbp_phys_t)(uintptr_t)k->hhdm_offset != k->hhdm_offset)
        return (void *)0;
    if (p > (bbp_phys_t)(uintptr_t)-1 - k->hhdm_offset)
        return (void *)0;
    return (void *)(uintptr_t)(p + k->hhdm_offset);
}

/* Validate the handoff structure (magic, version, size, CRC64).
 * `info` is the pointer the bootloader put in RDI/X0/A0. On BBP_OK, `out`
 * is initialized with hhdm_offset taken from the HHDM tag if present.
 * All initializers publish `out` only on success; a failed call leaves the
 * caller's context byte-for-byte untouched. */
bbp_status_t bbp_init(struct bbp_kctx *out, const struct bbp_info *info);

/* Find the first tag with the given UUID. Returns NULL if absent.
 * When k->verify_tag_crc is set, a tag whose CRC fails is skipped (treated
 * as absent) — a corrupt tag must never be handed to a subsystem. */
const struct bbp_tag_header *bbp_find_tag(const struct bbp_kctx *k, uint64_t tag_id);

/* Iterate every tag. `cb` returns non-zero to stop early. `user` is opaque.
 * Returns the number of tags visited. */
typedef int (*bbp_tag_cb)(const struct bbp_tag_header *tag, void *user);
uint32_t bbp_for_each_tag(const struct bbp_kctx *k, bbp_tag_cb cb, void *user);

/* Convenience accessor for the trailing array of a variable-length tag.
 * Returns a pointer just past the fixed tag struct of `fixed_size` bytes. */
static inline const void *bbp_tag_payload(const struct bbp_tag_header *tag,
                                           size_t fixed_size)
{
    return (const void *)((const uint8_t *)tag + fixed_size);
}

/* SAFE trailing-array accessor. A tag declares its element count in its own
 * body (e.g. memory_map.entry_count), but a corrupt/malicious producer can
 * claim more elements than tag_size actually holds — a consumer that trusts
 * the count walks past the CRC'd region into adjacent memory (OOB read).
 * This clamps the usable count to what physically fits in tag_size and writes
 * it to *out_count. Returns the array base. ALWAYS iterate *out_count, not the
 * raw field. */
static inline const void *bbp_tag_array(const struct bbp_tag_header *tag,
                                        size_t fixed_size, size_t elem_size,
                                        uint32_t claimed, uint32_t *out_count)
{
    uint32_t fit = 0;
    if (out_count) *out_count = 0;
    if (!tag || tag->tag_size < fixed_size) return (const void *)0;
    if (elem_size && tag->tag_size > fixed_size) {
        size_t room = (size_t)tag->tag_size - fixed_size;
        size_t n = room / elem_size;
        fit = (n > 0xFFFFFFFFu) ? 0xFFFFFFFFu : (uint32_t)n;
    }
    if (out_count) *out_count = (claimed < fit) ? claimed : fit;
    return (const void *)((const uint8_t *)tag + fixed_size);
}

/* Validate a kernel's Bear Header (magic, version, header_size, CRC64).
 * The bootloader calls this on the header it scraped from .bbp_hdr BEFORE
 * trusting entry_point / requests. v1.0 shipped with no such check. */
bbp_status_t bbp_verify_header(const struct bbp_header *hdr);

/* Verify an OUT-OF-LINE blob referenced by a tag (ADR-0006). `phys` is the
 * physical pointer stored in the tag, `len` its byte length, `expected_crc`
 * the sibling *_crc field. Returns:
 *   BBP_OK            CRC matches (or expected_crc==0 meaning "unchecked" AND
 *                     the caller passed allow_unchecked != 0),
 *   BBP_ERR_NULL      phys/len zero,
 *   BBP_ERR_SIZE      len exceeds the sane cap,
 *   BBP_ERR_TAG_CHECKSUM  CRC mismatch.
 * The blob is reached HHDM-aware via k. A consumer MUST call this before
 * trusting a measurement log / cmdline / EDID / dtb. */
bbp_status_t bbp_verify_blob(const struct bbp_kctx *k, bbp_phys_t phys,
                             size_t len, uint64_t expected_crc,
                             int allow_unchecked);

/* Like bbp_init, but seeds the HHDM offset from a caller-supplied hint when
 * the producer placed the tag list OUTSIDE the bootloader's identity map
 * (the HHDM chicken-and-egg: you may need the offset to read the HHDM tag).
 * A nonzero consumer hint is authoritative and is not replaced by the
 * producer's HHDM tag. Pass hint=0 for identity-mapped handoff (same as
 * bbp_init), where a well-sized, CRC-valid HHDM tag supplies the offset. */
bbp_status_t bbp_init_ex(struct bbp_kctx *out, const struct bbp_info *info,
                         bbp_virt_t hhdm_hint);

/* Compatibility initializer that seeds the walk window (ADR-0009) BEFORE the
 * internal HHDM-tag lookup runs — so even bbp_init's own first walk of the tag
 * list is bounded to [walk_lo, walk_hi). Use this (not bbp_init + a later
 * bbp_set_walk_window) when the producer's tag list is untrusted and you know
 * the mapped region up front: it is the only way to bound the lookup that
 * happens inside init itself. Pass walk_lo>=walk_hi to disable the window
 * (then it behaves exactly like bbp_init_ex). New bounded integrations should
 * use bbp_init_bounded so invalid bounds fail closed. */
bbp_status_t bbp_init_win(struct bbp_kctx *out, const struct bbp_info *info,
                          bbp_virt_t hhdm_hint, bbp_phys_t walk_lo,
                          bbp_phys_t walk_hi);

/* Restrict every subsequent tag-pointer dereference to the physical range
 * [lo, hi) (ADR-0009). Call AFTER bbp_init/bbp_init_ex. A consumer that knows
 * the bootloader-reserved region holding the tag list is mapped should pass
 * that region; the parser then rejects any tag pointer outside it instead of
 * trusting bbp_region_ok's architectural bound (which can point at unmapped
 * RAM and fault on dereference). Passing lo>=hi (e.g. 0,0) disables the window.
 * Returns BBP_ERR_NULL on a NULL ctx, else BBP_OK. */
bbp_status_t bbp_set_walk_window(struct bbp_kctx *k, bbp_phys_t lo, bbp_phys_t hi);

/* Restrict tag translation to a known virtual direct-map window. This is the
 * virtual counterpart of bbp_set_walk_window(): when hi > lo, every tag
 * header/body translated through hhdm_offset must fit in [lo, hi). Pass
 * lo >= hi to disable. Returns BBP_ERR_NULL on NULL ctx, BBP_ERR_HHDM on
 * misaligned bounds, else BBP_OK. */
bbp_status_t bbp_set_hhdm_window(struct bbp_kctx *k,
                                 bbp_virt_t lo, bbp_virt_t hi);

/* ── BOOT EVIDENCE (SDK 1.2) ─────────────────────────────────────────
 * Feed the canonical validated handoff stream — a domain separator, the fixed
 * info struct, then every tag that passes the walk/CRC gates in chain order —
 * into a caller-
 * supplied hash function. The caller owns the hash (BLAKE3, SHA-256,
 * whatever its trust stack uses); the core stays dependency-free.
 *
 * Why this exists: CRC-64 is integrity against ACCIDENT, not against
 * an adversary, and on every shipping OS the boot handoff dies after
 * consumption — measured boot stops at kernel load. bbp_evidence lets
 * a kernel reduce its boot input to ONE digest and anchor it in a
 * runtime attestation chain (audit log, TPM PCR, sealed store) the
 * moment its crypto comes up. The handoff becomes link zero of the
 * system's tamper-evident history instead of a forgotten struct.
 *
 * Determinism contract: same info + same tag chain produces the same stream:
 * the 16-byte "BBP-EVIDENCE" v1 domain, the fixed sizeof(struct bbp_info)
 * bytes, then each surviving tag[tag_size] in chain order. info_size is not
 * used because it is an informational span and need not describe contiguous
 * storage. CRC-skipped tags are not fed. Returns the number of tags fed, or 0
 * on a NULL context/callback.
 */
typedef void (*bbp_hash_update_fn)(void *state, const void *data, size_t len);
uint32_t bbp_evidence(const struct bbp_kctx *k,
                      bbp_hash_update_fn update, void *state);

/* Human-readable status string (static storage). */
const char *bbp_strstatus(bbp_status_t s);

#endif /* BBP_KERNEL_H */
