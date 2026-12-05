/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * pqc_native — hosted "native OS" integration proof for BBP + sovereign PQC.
 *
 * Producer side (bootloader role):
 *   - bootloader/bbp_build.c builds a real bbp_info and BBP v1.1 tags in a
 *     fake physical arena (HHDM tag, cmdline, memory map, kernel address).
 *
 * Consumer side (kernel role):
 *   - kernel/bbp_kernel.c validates the handoff with bbp_init_bounded(),
 *     finds tags, verifies the out-of-line cmdline blob, and emits the
 *     canonical bbp_evidence() stream.
 *
 * Authentication:
 *   - experimental/pqc signs that exact evidence stream as the payload of a
 *     versioned PQC envelope (suite 1, ML-DSA-44).
 *   - adapters/pqc_bbp/bbp_pqc_adapter_verify_evidence() verifies every
 *     envelope signature, runs the caller's key policy, and only then checks
 *     that the authenticated payload equals the consumer's local evidence.
 *
 * Negative checks:
 *   - handoff INFO mutation, tag-body mutation, and out-of-line blob mutation
 *     are rejected by the BBP consumer;
 *   - a mutated tag makes the local bbp_evidence() stream differ, so the
 *     adapter rejects the previously signed evidence;
 *   - envelope payload, rollback_index, signature and truncation mutations
 *     are rejected.
 *
 * This is a hosted test. It does not boot an OS or run on hardware.
 */
#include <bbp/bbp.h>
#include <bbp/bbp_crc64.h>
#include <bbp_build.h>
#include <bbp_kernel.h>
#include <bbp_pqc_adapter.h>
#include <pqc/envelope.h>
#include <pqc/mldsa.h>
#include <pqc/mldsa_sign.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ARENA_BYTES       (16u * 1024u)
#define HANDOFF_PHYS_BASE UINT64_C(0x00100000)
#define EVIDENCE_CAP      (16u + sizeof(struct bbp_info) + ARENA_BYTES)
#define ROLLBACK_INDEX    UINT64_C(7)

#define CMDLINE_TEXT "console=ttyS0 rdinit=/sbin/pqc-native"

/* Public, deterministic test material only. Never use this seed or the
 * all-zero signing randomizer for real keys. */
static const uint8_t test_seed[BBP_PQC_MLDSA_SEED_SIZE] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
};
static const uint8_t deterministic_random[BBP_PQC_MLDSA_RANDOM_SIZE] = {0};
static const uint8_t pqc_context[] = "pqc-native-v1";

static const uint8_t evidence_domain[16] = {
    'B', 'B', 'P', '-', 'E', 'V', 'I', 'D',
    'E', 'N', 'C', 'E', 0, 1, 0, 0
};

struct handoff_view {
    struct bbp_info *info;
    uint8_t *arena;
    bbp_phys_t arena_phys;
    bbp_virt_t hhdm;
};

struct memory_map_tag {
    struct bbp_tag_memory_map map;
    struct bbp_memory_entry entries[3];
} __attribute__((packed));

struct evidence_sink {
    uint8_t *data;
    size_t size;
    size_t capacity;
    int overflow;
};

struct expected_policy {
    uint16_t suite;
    uint64_t rollback_index;
    uint8_t key_id[BBP_PQC_ENVELOPE_KEY_ID_SIZE];
};

static uint8_t handoff_storage[sizeof(struct bbp_info) + ARENA_BYTES]
    __attribute__((aligned(8)));
static uint8_t evidence_original[EVIDENCE_CAP];
static uint8_t evidence_rebuilt[EVIDENCE_CAP];
static uint8_t evidence_tampered[EVIDENCE_CAP];

#define CHECK(expr) do {                                                     \
    if (!(expr)) {                                                           \
        fprintf(stderr, "FAIL:%d: %s\n", __LINE__, #expr);                  \
        return 1;                                                            \
    }                                                                        \
} while (0)

static void evidence_update(void *state, const void *data, size_t len)
{
    struct evidence_sink *sink = (struct evidence_sink *)state;

    if (len == 0)
        return;
    if (sink->size > sink->capacity ||
        len > sink->capacity - sink->size) {
        sink->overflow = 1;
        return;
    }
    memcpy(sink->data + sink->size, data, len);
    sink->size += len;
}

/* Build the handoff exactly as a bootloader would. The arena has a fake
 * physical base; the kernel consumer uses the HHDM offset to translate tag
 * physical pointers back into this hosted process. */
static int make_handoff(struct handoff_view *out)
{
    struct bbp_builder builder;
    struct bbp_tag_hhdm *hhdm_tag;
    struct bbp_tag_cmdline *cmdline;
    struct memory_map_tag *mmap_tag;
    struct bbp_tag_kernel_address *kernel_address;
    bbp_phys_t info_phys;
    uint32_t cmdline_length = 0;

    memset(handoff_storage, 0, sizeof(handoff_storage));
    out->info = (struct bbp_info *)handoff_storage;
    out->arena = handoff_storage + sizeof(struct bbp_info);
    out->arena_phys = HANDOFF_PHYS_BASE +
                      (bbp_phys_t)sizeof(struct bbp_info);
    out->hhdm = (bbp_virt_t)((uintptr_t)out->arena -
                             (uintptr_t)out->arena_phys);

    bbp_builder_init(&builder, out->arena, out->arena_phys, ARENA_BYTES);

    hhdm_tag = (struct bbp_tag_hhdm *)bbp_alloc_tag(
        &builder, BBP_TAG_HHDM, 1, sizeof(*hhdm_tag));
    cmdline = (struct bbp_tag_cmdline *)bbp_alloc_tag(
        &builder, BBP_TAG_CMDLINE, 1, sizeof(*cmdline));
    mmap_tag = (struct memory_map_tag *)bbp_alloc_tag(
        &builder, BBP_TAG_MEMORY_MAP, 1, sizeof(*mmap_tag));
    kernel_address = (struct bbp_tag_kernel_address *)bbp_alloc_tag(
        &builder, BBP_TAG_KERNEL_ADDRESS, 1, sizeof(*kernel_address));
    CHECK(hhdm_tag != NULL && cmdline != NULL && mmap_tag != NULL &&
          kernel_address != NULL);

    hhdm_tag->offset = out->hhdm;

    cmdline->string = bbp_arena_strdup(&builder, CMDLINE_TEXT,
                                       &cmdline_length);
    CHECK(cmdline->string != 0);
    cmdline->length = cmdline_length;
    cmdline->flags = 0;
    cmdline->string_crc = bbp_crc64(CMDLINE_TEXT, cmdline_length);

    mmap_tag->map.entry_count = 3;
    mmap_tag->map.entry_size = (uint32_t)sizeof(struct bbp_memory_entry);
    mmap_tag->entries[0].base = UINT64_C(0x00100000);
    mmap_tag->entries[0].length = UINT64_C(0x00900000);
    mmap_tag->entries[0].type = BBP_MEM_USABLE;
    mmap_tag->entries[0].attributes = BBP_MEM_ATTR_READABLE |
                                      BBP_MEM_ATTR_WRITABLE |
                                      BBP_MEM_ATTR_EXECUTABLE;
    mmap_tag->entries[1].base = UINT64_C(0x01000000);
    mmap_tag->entries[1].length = UINT64_C(0x00100000);
    mmap_tag->entries[1].type = BBP_MEM_KERNEL_AND_MODULES;
    mmap_tag->entries[1].attributes = BBP_MEM_ATTR_READABLE |
                                      BBP_MEM_ATTR_WRITABLE |
                                      BBP_MEM_ATTR_EXECUTABLE;
    mmap_tag->entries[2].base = UINT64_C(0x01100000);
    mmap_tag->entries[2].length = UINT64_C(0x00010000);
    mmap_tag->entries[2].type = BBP_MEM_BOOTLOADER_RECLAIM;
    mmap_tag->entries[2].attributes = BBP_MEM_ATTR_READABLE |
                                      BBP_MEM_ATTR_WRITABLE;

    kernel_address->physical_base = UINT64_C(0x01000000);
    kernel_address->virtual_base = UINT64_C(0xffffffff80000000);

    memcpy(out->info->bootloader_name, "pqc-native-loader",
           sizeof("pqc-native-loader") - 1u);
    memcpy(out->info->bootloader_version, "1.0-hosted",
           sizeof("1.0-hosted") - 1u);
    out->info->bootloader_uuid[0] = UINT64_C(0x7071632d6e617469);
    out->info->bootloader_uuid[1] = UINT64_C(0x76652d70726f6f66);
    out->info->bootloader_start_ts = UINT64_C(1000);
    out->info->kernel_load_ts = UINT64_C(2000);
    out->info->handoff_ts = UINT64_C(3000);
    out->info->architecture = BBP_ARCH_X86_64;
    out->info->cpu_count = 1;
    out->info->next_context = 0;

    info_phys = bbp_builder_finalize(&builder, out->info,
                                     HANDOFF_PHYS_BASE);
    CHECK(info_phys == HANDOFF_PHYS_BASE);
    CHECK(builder.overflow == 0);
    CHECK(builder.tag_count == 4);
    return 0;
}

static int init_consumer(const struct handoff_view *handoff,
                         struct bbp_kctx *kctx)
{
    bbp_status_t status = bbp_init_bounded(kctx, handoff->info,
                                           handoff->hhdm,
                                           handoff->arena_phys,
                                           ARENA_BYTES);
    CHECK(status == BBP_OK);
    return 0;
}

static int capture_evidence(const struct bbp_kctx *kctx,
                            uint8_t *out, size_t capacity,
                            size_t *out_size, uint32_t *out_tags)
{
    struct evidence_sink sink;

    sink.data = out;
    sink.size = 0;
    sink.capacity = capacity;
    sink.overflow = 0;
    *out_tags = bbp_evidence(kctx, evidence_update, &sink);
    CHECK(sink.overflow == 0);
    *out_size = sink.size;
    return 0;
}

static int key_policy(void *opaque,
                      const struct bbp_pqc_envelope_view *view)
{
    const struct expected_policy *expected =
        (const struct expected_policy *)opaque;

    if (view->suite != expected->suite)
        return 0;
    if (view->rollback_index != expected->rollback_index)
        return 0;
    if (view->key_count != 1)
        return 0;
    if (view->keys[0].algorithm != BBP_PQC_ALG_ML_DSA_44)
        return 0;
    if (view->context_size != sizeof(pqc_context) - 1u)
        return 0;
    if (view->context_size != 0 &&
        memcmp(view->context, pqc_context, view->context_size) != 0)
        return 0;
    if (memcmp(view->keys[0].key_id, expected->key_id,
               BBP_PQC_ENVELOPE_KEY_ID_SIZE) != 0)
        return 0;
    return 1;
}

/* expected_status < 0 means "any non-OK status". */
static int expect_reject(const char *what,
                         const uint8_t *envelope, size_t envelope_size,
                         const uint8_t *expected_evidence,
                         size_t expected_evidence_size,
                         struct bbp_pqc_workspace *workspace,
                         const struct expected_policy *policy,
                         int expected_status)
{
    struct bbp_pqc_envelope_view out;
    int status;

    memset(&out, 0, sizeof(out));
    status = bbp_pqc_adapter_verify_evidence(
        envelope, envelope_size,
        expected_evidence, expected_evidence_size,
        workspace, key_policy, (void *)policy, &out);
    if (status == BBP_PQC_OK) {
        fprintf(stderr, "FAIL: %s was accepted\n", what);
        return 1;
    }
    if (expected_status >= 0 && status != expected_status) {
        fprintf(stderr,
                "FAIL: %s returned %d (%s), expected %d (%s)\n",
                what, status, bbp_pqc_status_string(status),
                expected_status,
                bbp_pqc_status_string(expected_status));
        return 1;
    }
    printf("  rejected %-38s [%s]\n", what,
           bbp_pqc_status_string(status));
    return 0;
}

int main(void)
{
    struct handoff_view handoff;
    struct bbp_kctx kctx;
    const struct bbp_tag_cmdline *cmdline;
    struct bbp_pqc_workspace keygen_workspace;
    struct bbp_pqc_workspace sign_workspace;
    struct bbp_pqc_workspace verify_workspace;
    struct bbp_pqc_envelope_view view;
    struct expected_policy policy;
    uint8_t *public_key;
    uint8_t *secret_key;
    uint8_t *keygen_storage;
    uint8_t *sign_storage;
    uint8_t *verify_storage;
    uint8_t *envelope;
    uint8_t key_id[BBP_PQC_ENVELOPE_KEY_ID_SIZE];
    size_t public_key_size;
    size_t secret_key_size;
    size_t keygen_size;
    size_t sign_size;
    size_t verify_size;
    size_t envelope_size;
    size_t evidence_size;
    size_t rebuilt_size;
    size_t tampered_size;
    size_t payload_offset;
    size_t signature_size;
    uint32_t tag_count;
    uint32_t rebuilt_tags;
    uint32_t tampered_tags;
    bbp_status_t bbp_status;
    int status;

    /* ---- Producer: build INFO + tags with the real bootloader builder. */
    CHECK(make_handoff(&handoff) == 0);

    /* ---- Consumer: validate the handoff with the real kernel parser. */
    CHECK(init_consumer(&handoff, &kctx) == 0);
    cmdline = (const struct bbp_tag_cmdline *)bbp_find_tag(
        &kctx, BBP_TAG_CMDLINE);
    CHECK(cmdline != NULL);
    CHECK(cmdline->length == (uint32_t)(sizeof(CMDLINE_TEXT) - 1u));
    CHECK(bbp_verify_blob(&kctx, cmdline->string, cmdline->length,
                          cmdline->string_crc, 0) == BBP_OK);
    CHECK(bbp_find_tag(&kctx, BBP_TAG_HHDM) != NULL);
    CHECK(bbp_find_tag(&kctx, BBP_TAG_MEMORY_MAP) != NULL);
    CHECK(bbp_find_tag(&kctx, BBP_TAG_KERNEL_ADDRESS) != NULL);
    printf("BBP handoff: OK (info_size=%u, tags=%u, arena=%u bytes)\n",
           (unsigned)kctx.info->info_size,
           (unsigned)kctx.info->tag_count,
           (unsigned)ARENA_BYTES);

    /* ---- Consumer: canonical evidence stream (INFO + CRC-valid tags). */
    CHECK(capture_evidence(&kctx, evidence_original, EVIDENCE_CAP,
                           &evidence_size, &tag_count) == 0);
    CHECK(tag_count == 4);
    CHECK(evidence_size > 16u + sizeof(struct bbp_info));
    CHECK(memcmp(evidence_original, evidence_domain,
                 sizeof(evidence_domain)) == 0);
    printf("BBP evidence: OK (%u tags, %zu bytes)\n",
           (unsigned)tag_count, evidence_size);

    /* Rebuilding the same handoff must reproduce the exact same stream. */
    CHECK(make_handoff(&handoff) == 0);
    CHECK(init_consumer(&handoff, &kctx) == 0);
    CHECK(capture_evidence(&kctx, evidence_rebuilt, EVIDENCE_CAP,
                           &rebuilt_size, &rebuilt_tags) == 0);
    CHECK(rebuilt_tags == tag_count);
    CHECK(rebuilt_size == evidence_size);
    CHECK(memcmp(evidence_rebuilt, evidence_original, evidence_size) == 0);
    puts("BBP evidence determinism: OK");

    /* ---- Host: ML-DSA-44 key generation from a public test seed. */
    public_key_size = bbp_pqc_mldsa_public_key_size(
        BBP_PQC_ALG_ML_DSA_44);
    secret_key_size = bbp_pqc_mldsa_secret_key_size(
        BBP_PQC_ALG_ML_DSA_44);
    keygen_size = bbp_pqc_mldsa_keygen_workspace_size(
        BBP_PQC_ALG_ML_DSA_44);
    sign_size = bbp_pqc_envelope_sign_workspace_size(
        BBP_PQC_SUITE_ML_DSA_44);
    verify_size = bbp_pqc_envelope_verify_workspace_size(
        BBP_PQC_SUITE_ML_DSA_44);
    CHECK(public_key_size != 0 && secret_key_size != 0);
    CHECK(keygen_size != 0 && sign_size != 0 && verify_size != 0);

    public_key = (uint8_t *)malloc(public_key_size);
    secret_key = (uint8_t *)malloc(secret_key_size);
    keygen_storage = (uint8_t *)malloc(keygen_size);
    sign_storage = (uint8_t *)malloc(sign_size);
    verify_storage = (uint8_t *)malloc(verify_size);
    CHECK(public_key != NULL && secret_key != NULL &&
          keygen_storage != NULL && sign_storage != NULL &&
          verify_storage != NULL);

    keygen_workspace.data = keygen_storage;
    keygen_workspace.size = keygen_size;
    sign_workspace.data = sign_storage;
    sign_workspace.size = sign_size;
    verify_workspace.data = verify_storage;
    verify_workspace.size = verify_size;

    CHECK(bbp_pqc_mldsa_keypair_from_seed(
              BBP_PQC_ALG_ML_DSA_44, test_seed,
              public_key, public_key_size,
              secret_key, secret_key_size,
              &keygen_workspace) == BBP_PQC_OK);
    CHECK(bbp_pqc_envelope_key_id(BBP_PQC_ALG_ML_DSA_44,
                                  public_key, public_key_size,
                                  key_id) == BBP_PQC_OK);

    policy.suite = BBP_PQC_SUITE_ML_DSA_44;
    policy.rollback_index = ROLLBACK_INDEX;
    memcpy(policy.key_id, key_id, sizeof(policy.key_id));

    /* ---- Host: sign the canonical evidence as the envelope payload. */
    envelope_size = bbp_pqc_envelope_size(
        BBP_PQC_SUITE_ML_DSA_44,
        sizeof(pqc_context) - 1u, evidence_size);
    CHECK(envelope_size != 0);
    envelope = (uint8_t *)malloc(envelope_size);
    CHECK(envelope != NULL);
    CHECK(bbp_pqc_envelope_sign(
              BBP_PQC_SUITE_ML_DSA_44,
              NULL, 0, NULL, 0,
              public_key, public_key_size,
              secret_key, secret_key_size,
              pqc_context, sizeof(pqc_context) - 1u,
              ROLLBACK_INDEX,
              evidence_original, evidence_size,
              deterministic_random,
              envelope, envelope_size,
              &sign_workspace) == BBP_PQC_OK);

    /* ---- Consumer: verify envelope + bind payload to local evidence. */
    memset(&view, 0, sizeof(view));
    status = bbp_pqc_adapter_verify_evidence_profile(
        envelope, envelope_size,
        evidence_original, evidence_size,
        BBP_PQC_SUITE_ML_DSA_44,
        &verify_workspace, key_policy, &policy, &view);
    CHECK(status == BBP_PQC_OK);
    CHECK(view.suite == BBP_PQC_SUITE_ML_DSA_44);
    CHECK(view.rollback_index == ROLLBACK_INDEX);
    CHECK(view.payload_size == evidence_size);
    CHECK(view.payload != NULL);
    CHECK(memcmp(view.payload, evidence_original, evidence_size) == 0);
    payload_offset = (size_t)(view.payload - envelope);
    CHECK(payload_offset < envelope_size);
    signature_size = bbp_pqc_mldsa_signature_size(
        BBP_PQC_ALG_ML_DSA_44);
    CHECK(signature_size != 0 && signature_size < envelope_size);
    printf("PQC envelope: OK (ML-DSA-44, %zu envelope bytes, "
           "%zu payload bytes)\n", envelope_size, view.payload_size);
    puts("BBP adapter evidence binding: OK");

    /* ---- Negative: envelope mutations must be rejected. */
    puts("Envelope tamper checks:");
    envelope[payload_offset] ^= 0x01u;
    CHECK(expect_reject("payload bit flip",
                        envelope, envelope_size,
                        evidence_original, evidence_size,
                        &verify_workspace, &policy,
                        BBP_PQC_ERR_VERIFY) == 0);
    envelope[payload_offset] ^= 0x01u;

    envelope[24] ^= 0x01u; /* rollback_index is authenticated */
    CHECK(expect_reject("rollback_index bit flip",
                        envelope, envelope_size,
                        evidence_original, evidence_size,
                        &verify_workspace, &policy,
                        BBP_PQC_ERR_VERIFY) == 0);
    envelope[24] ^= 0x01u;

    envelope[envelope_size - 1u] ^= 0x80u;
    CHECK(expect_reject("signature bit flip",
                        envelope, envelope_size,
                        evidence_original, evidence_size,
                        &verify_workspace, &policy, -1) == 0);
    envelope[envelope_size - 1u] ^= 0x80u;

    CHECK(expect_reject("truncated envelope",
                        envelope, envelope_size - 1u,
                        evidence_original, evidence_size,
                        &verify_workspace, &policy,
                        BBP_PQC_ERR_FORMAT) == 0);

    memset(&view, 0, sizeof(view));
    CHECK(bbp_pqc_adapter_verify_evidence(
              envelope, envelope_size,
              evidence_original, evidence_size,
              &verify_workspace, key_policy, &policy,
              &view) == BBP_PQC_OK);
    puts("  restored envelope: OK");

    /* ---- Negative: handoff mutations must be rejected. */
    puts("Handoff tamper checks:");

    CHECK(make_handoff(&handoff) == 0);
    handoff.info->handoff_ts ^= UINT64_C(1);
    bbp_status = bbp_init_bounded(&kctx, handoff.info, handoff.hhdm,
                                  handoff.arena_phys, ARENA_BYTES);
    CHECK(bbp_status == BBP_ERR_CHECKSUM);
    printf("  rejected %-38s [%s]\n", "INFO mutation",
           bbp_strstatus(bbp_status));

    /* Mutate a CRC-covered tag body. The kernel skips the bad tag, so its
     * canonical evidence no longer matches the signed payload. */
    CHECK(make_handoff(&handoff) == 0);
    CHECK(init_consumer(&handoff, &kctx) == 0);
    {
        struct bbp_tag_cmdline *mutable_cmdline =
            (struct bbp_tag_cmdline *)(uintptr_t)bbp_find_tag(
                &kctx, BBP_TAG_CMDLINE);
        CHECK(mutable_cmdline != NULL);
        mutable_cmdline->flags ^= 1u;
    }
    CHECK(init_consumer(&handoff, &kctx) == 0);
    CHECK(bbp_find_tag(&kctx, BBP_TAG_CMDLINE) == NULL);
    CHECK(capture_evidence(&kctx, evidence_tampered, EVIDENCE_CAP,
                           &tampered_size, &tampered_tags) == 0);
    CHECK(tampered_tags == tag_count - 1u);
    CHECK(tampered_size != evidence_size);
    CHECK(expect_reject("tag mutation changes local evidence",
                        envelope, envelope_size,
                        evidence_tampered, tampered_size,
                        &verify_workspace, &policy,
                        BBP_PQC_ERR_POLICY) == 0);

    /* Out-of-line blobs are NOT part of bbp_evidence(); a consumer must
     * verify them before use. Show that the cmdline blob check catches a
     * mutation that would otherwise leave the tag stream untouched. */
    CHECK(make_handoff(&handoff) == 0);
    CHECK(init_consumer(&handoff, &kctx) == 0);
    cmdline = (const struct bbp_tag_cmdline *)bbp_find_tag(
        &kctx, BBP_TAG_CMDLINE);
    CHECK(cmdline != NULL);
    {
        uint8_t *cmdline_bytes =
            (uint8_t *)bbp_phys_to_virt(&kctx, cmdline->string);
        CHECK(cmdline_bytes != NULL);
        cmdline_bytes[0] ^= 0x01u;
        bbp_status = bbp_verify_blob(&kctx, cmdline->string,
                                     cmdline->length,
                                     cmdline->string_crc, 0);
        CHECK(bbp_status == BBP_ERR_TAG_CHECKSUM);
        printf("  rejected %-38s [%s]\n",
               "out-of-line cmdline mutation",
               bbp_strstatus(bbp_status));
    }

    puts("pqc_native: PASS");

    free(envelope);
    free(public_key);
    free(secret_key);
    free(keygen_storage);
    free(sign_storage);
    free(verify_storage);
    return 0;
}