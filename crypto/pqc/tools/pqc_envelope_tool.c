/* SPDX-License-Identifier: BSD-3-Clause */
/* Host CLI for BBP2PQC envelopes.  All private-key randomness comes from
 * /dev/urandom unless the caller explicitly supplies a test file. */
#define _POSIX_C_SOURCE 200809L

#include <pqc/envelope.h>
#include <pqc/ed25519.h>
#include <pqc/mldsa.h>
#include <pqc/mldsa_sign.h>

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define TOOL_KEY_VERSION 1u
#define TOOL_KEY_HEADER_SIZE 64u
#define TOOL_KEY_KIND_PUBLIC 1u
#define TOOL_KEY_KIND_SECRET 2u
#define TOOL_KEY_FILE_LIMIT 65536u
#define TOOL_SEED_SIZE 32u
#define TOOL_MAX_KEYS 2u

struct suite_info {
    uint16_t suite;
    const char *name;
    uint16_t algorithm[TOOL_MAX_KEYS];
    size_t key_count;
};

struct key_material {
    uint16_t algorithm;
    uint16_t kind;
    uint8_t key_id[BBP_PQC_ENVELOPE_KEY_ID_SIZE];
    uint8_t *public_key;
    size_t public_key_size;
    uint8_t *secret_key;
    size_t secret_key_size;
};

struct envelope_key_view {
    uint16_t algorithm;
    const uint8_t *key_id;
    const uint8_t *public_key;
    size_t public_key_size;
};

struct envelope_signature_view {
    uint16_t algorithm;
    size_t offset;
    size_t size;
};

struct envelope_info {
    uint16_t suite;
    const char *suite_name;
    uint64_t rollback_index;
    size_t context_size;
    size_t payload_size;
    size_t envelope_size;
    const uint8_t *context;
    const uint8_t *payload;
    size_t key_count;
    struct envelope_key_view keys[TOOL_MAX_KEYS];
    size_t signature_count;
    struct envelope_signature_view signatures[TOOL_MAX_KEYS];
};

struct verify_policy {
    size_t expected_count;
    uint8_t expected_key_id[TOOL_MAX_KEYS][BBP_PQC_ENVELOPE_KEY_ID_SIZE];
    uint64_t minimum_rollback;
};

static const uint8_t tool_key_magic[8] = {
    'B', 'B', 'P', '2', 'K', 'E', 'Y', 0
};
static const uint8_t envelope_magic[8] = {
    'B', 'B', 'P', '2', 'P', 'Q', 'C', 0
};

static const struct suite_info suite_table[] = {
    { BBP_PQC_SUITE_ML_DSA_44, "ml-dsa-44",
      { BBP_PQC_ALG_ML_DSA_44, 0 }, 1 },
    { BBP_PQC_SUITE_ML_DSA_65, "ml-dsa-65",
      { BBP_PQC_ALG_ML_DSA_65, 0 }, 1 },
    { BBP_PQC_SUITE_ML_DSA_87, "ml-dsa-87",
      { BBP_PQC_ALG_ML_DSA_87, 0 }, 1 },
    { BBP_PQC_SUITE_ED25519_ML_DSA_44, "ed25519-ml-dsa-44",
      { BBP_PQC_ALG_ED25519, BBP_PQC_ALG_ML_DSA_44 }, 2 },
    { BBP_PQC_SUITE_ED25519_ML_DSA_65, "ed25519-ml-dsa-65",
      { BBP_PQC_ALG_ED25519, BBP_PQC_ALG_ML_DSA_65 }, 2 },
    { BBP_PQC_SUITE_ED25519_ML_DSA_87, "ed25519-ml-dsa-87",
      { BBP_PQC_ALG_ED25519, BBP_PQC_ALG_ML_DSA_87 }, 2 }
};

static void secure_zero(void *opaque, size_t size)
{
    volatile uint8_t *p = (volatile uint8_t *)opaque;
    while (size-- != 0u)
        *p++ = 0;
}

static uint16_t get16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t get64(const uint8_t *p)
{
    uint64_t value = 0;
    unsigned int i;
    for (i = 0; i < 8u; ++i)
        value |= (uint64_t)p[i] << (8u * i);
    return value;
}

static void put16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
}

static void put32(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
    p[2] = (uint8_t)(value >> 16);
    p[3] = (uint8_t)(value >> 24);
}

static int bytes_equal(const uint8_t *a, const uint8_t *b, size_t size)
{
    uint8_t difference = 0;
    size_t i;
    for (i = 0; i < size; ++i)
        difference |= (uint8_t)(a[i] ^ b[i]);
    return difference == 0;
}

static int error_message(const char *message)
{
    fprintf(stderr, "pqc_envelope_tool: %s\n", message);
    return -1;
}

static int error_path(const char *action, const char *path)
{
    fprintf(stderr, "pqc_envelope_tool: %s '%s': %s\n",
            action, path, strerror(errno));
    return -1;
}

static void print_hex(const uint8_t *bytes, size_t size)
{
    size_t i;
    for (i = 0; i < size; ++i)
        printf("%02x", (unsigned int)bytes[i]);
}

static const struct suite_info *suite_by_id(uint16_t suite)
{
    size_t i;
    for (i = 0; i < sizeof(suite_table) / sizeof(suite_table[0]); ++i) {
        if (suite_table[i].suite == suite)
            return &suite_table[i];
    }
    return NULL;
}

static const struct suite_info *suite_by_name(const char *name)
{
    size_t i;
    for (i = 0; i < sizeof(suite_table) / sizeof(suite_table[0]); ++i) {
        if (strcmp(suite_table[i].name, name) == 0)
            return &suite_table[i];
    }
    return NULL;
}

static uint16_t algorithm_by_name(const char *name, int *ok)
{
    if (strcmp(name, "ml-dsa-44") == 0) {
        *ok = 1;
        return BBP_PQC_ALG_ML_DSA_44;
    }
    if (strcmp(name, "ml-dsa-65") == 0) {
        *ok = 1;
        return BBP_PQC_ALG_ML_DSA_65;
    }
    if (strcmp(name, "ml-dsa-87") == 0) {
        *ok = 1;
        return BBP_PQC_ALG_ML_DSA_87;
    }
    if (strcmp(name, "ed25519") == 0) {
        *ok = 1;
        return BBP_PQC_ALG_ED25519;
    }
    *ok = 0;
    return 0;
}

static const char *algorithm_name(uint16_t algorithm)
{
    switch (algorithm) {
    case BBP_PQC_ALG_ML_DSA_44:
        return "ml-dsa-44";
    case BBP_PQC_ALG_ML_DSA_65:
        return "ml-dsa-65";
    case BBP_PQC_ALG_ML_DSA_87:
        return "ml-dsa-87";
    case BBP_PQC_ALG_ED25519:
        return "ed25519";
    default:
        return "unknown";
    }
}

static size_t component_public_size(uint16_t algorithm)
{
    switch (algorithm) {
    case BBP_PQC_ALG_ML_DSA_44:
    case BBP_PQC_ALG_ML_DSA_65:
    case BBP_PQC_ALG_ML_DSA_87:
        return bbp_pqc_mldsa_public_key_size(algorithm);
    case BBP_PQC_ALG_ED25519:
        return BBP_PQC_ED25519_PUBLIC_KEY_SIZE;
    default:
        return 0;
    }
}

static size_t component_secret_size(uint16_t algorithm)
{
    switch (algorithm) {
    case BBP_PQC_ALG_ML_DSA_44:
    case BBP_PQC_ALG_ML_DSA_65:
    case BBP_PQC_ALG_ML_DSA_87:
        return bbp_pqc_mldsa_secret_key_size(algorithm);
    case BBP_PQC_ALG_ED25519:
        return BBP_PQC_ED25519_SECRET_KEY_SIZE;
    default:
        return 0;
    }
}

static size_t component_signature_size(uint16_t algorithm)
{
    switch (algorithm) {
    case BBP_PQC_ALG_ML_DSA_44:
    case BBP_PQC_ALG_ML_DSA_65:
    case BBP_PQC_ALG_ML_DSA_87:
        return bbp_pqc_mldsa_signature_size(algorithm);
    case BBP_PQC_ALG_ED25519:
        return BBP_PQC_ED25519_SIGNATURE_SIZE;
    default:
        return 0;
    }
}

static int range_fits(size_t offset, size_t length, size_t total)
{
    return offset <= total && length <= total - offset;
}

static void usage_main(FILE *stream)
{
    fprintf(stream,
        "usage: pqc_envelope_tool <keygen|sign|verify|inspect> [options]\n"
        "\n"
        "Commands:\n"
        "  keygen   generate an ML-DSA or Ed25519 key pair\n"
        "  sign     create a pure or hybrid BBP2PQC envelope\n"
        "  verify   verify signatures, then enforce key-ID/rollback policy\n"
        "  inspect  parse envelope framing only; never authenticates it\n"
        "\n"
        "Use '<command> --help' for command-specific options.\n");
}

static void usage_keygen(FILE *stream)
{
    fprintf(stream,
        "usage: pqc_envelope_tool keygen --alg ALG --public-key FILE\n"
        "              --secret-key FILE [--seed-file FILE | --random-file FILE]\n"
        "\n"
        "ALG: ml-dsa-44, ml-dsa-65, ml-dsa-87, ed25519\n"
        "The optional test-entropy file must contain exactly 32 bytes.\n"
        "Without it, the seed is read from /dev/urandom.  Outputs are created\n"
        "with O_EXCL: existing files are never overwritten.\n");
}

static void usage_sign(FILE *stream)
{
    fprintf(stream,
        "usage: pqc_envelope_tool sign --suite SUITE --mldsa-key FILE\n"
        "              [--ed25519-key FILE] --payload FILE --rollback N\n"
        "              --output FILE [--context-file FILE | --context TEXT]\n"
        "              [--random-file FILE | --seed-file FILE]\n"
        "\n"
        "SUITE: ml-dsa-44, ml-dsa-65, ml-dsa-87,\n"
        "       ed25519-ml-dsa-44, ed25519-ml-dsa-65, ed25519-ml-dsa-87\n"
        "Hybrid suites require both --ed25519-key and --mldsa-key.\n"
        "Pure suites reject --ed25519-key.  Test randomness must contain exactly\n"
        "32 bytes; the default source is /dev/urandom.  The output is never\n"
        "overwritten.\n");
}

static void usage_verify(FILE *stream)
{
    fprintf(stream,
        "usage: pqc_envelope_tool verify --envelope FILE --suite SUITE\n"
        "              --min-rollback N --expect-key-id HEX [--expect-key-id HEX]\n"
        "\n"
        "Pin the expected suite (same names as sign), then verify every\n"
        "signature and enforce key-ID and rollback policy.\n"
        "Each expected key ID is 64 hexadecimal characters.  Repeat the option\n"
        "once per suite key, in RFC 0005 key order.  Both a key-ID mismatch and\n"
        "an authenticated rollback index below N reject the envelope.  The\n"
        "payload is written to stdout only after every signature and the full\n"
        "policy have succeeded.\n");
}

static void usage_inspect(FILE *stream)
{
    fprintf(stream,
        "usage: pqc_envelope_tool inspect --envelope FILE\n"
        "\n"
        "Parses framing only.  It does not verify signatures and makes no\n"
        "authenticity claim.  Payload bytes are never printed.\n");
}

static const char *option_value(int argc, char **argv, int *index)
{
    if (*index + 1 >= argc) {
        fprintf(stderr, "pqc_envelope_tool: %s requires a value\n",
                argv[*index]);
        return NULL;
    }
    ++(*index);
    return argv[*index];
}

static int parse_u64(const char *text, uint64_t *out)
{
    uint64_t value;
    char *end = NULL;
    const char *digits = text;
    int base = 10;

    if (text == NULL || *text == '\0' || *text == '-' || *text == '+')
        return -1;
    if (text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
        base = 16;
        digits = text + 2;
        if (*digits == '\0')
            return -1;
    }
    errno = 0;
    value = strtoull(digits, &end, base);
    if (errno == ERANGE || end == digits || end == NULL || *end != '\0')
        return -1;
    *out = (uint64_t)value;
    return 0;
}

static int hex_digit(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static int parse_key_id(const char *text,
                        uint8_t out[BBP_PQC_ENVELOPE_KEY_ID_SIZE])
{
    size_t i;
    if (strlen(text) != BBP_PQC_ENVELOPE_KEY_ID_SIZE * 2u)
        return -1;
    for (i = 0; i < BBP_PQC_ENVELOPE_KEY_ID_SIZE; ++i) {
        int high = hex_digit(text[i * 2u]);
        int low = hex_digit(text[i * 2u + 1u]);
        if (high < 0 || low < 0)
            return -1;
        out[i] = (uint8_t)((high << 4) | low);
    }
    return 0;
}

static int read_entire_file(const char *path, size_t limit, int private_key,
                            uint8_t **out, size_t *out_size)
{
    struct stat st;
    uint8_t *data = NULL;
    size_t size;
    size_t done = 0;
    int fd;
    int flags = O_RDONLY;
    int saved_errno;

    *out = NULL;
    *out_size = 0;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    fd = open(path, flags);
    if (fd < 0)
        return error_path("cannot open", path);
    if (fstat(fd, &st) != 0) {
        error_path("cannot stat", path);
        close(fd);
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        fprintf(stderr, "pqc_envelope_tool: '%s' is not a regular file\n", path);
        close(fd);
        return -1;
    }
    if (private_key) {
        if ((st.st_mode & 077u) != 0) {
            fprintf(stderr,
                    "pqc_envelope_tool: private key '%s' has insecure "
                    "permissions (group/other access is forbidden)\n", path);
            close(fd);
            return -1;
        }
        if (st.st_uid != geteuid()) {
            fprintf(stderr,
                    "pqc_envelope_tool: private key '%s' is not owned by "
                    "the current user\n", path);
            close(fd);
            return -1;
        }
    }
    if (st.st_size < 0 || (uintmax_t)st.st_size > (uintmax_t)limit) {
        fprintf(stderr, "pqc_envelope_tool: '%s' exceeds the %zu-byte "
                "input limit\n", path, limit);
        close(fd);
        return -1;
    }
    size = (size_t)st.st_size;
    data = (uint8_t *)malloc(size == 0u ? 1u : size);
    if (data == NULL) {
        error_message("out of memory");
        close(fd);
        return -1;
    }
    while (done < size) {
        ssize_t got = read(fd, data + done, size - done);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0) {
            fprintf(stderr, "pqc_envelope_tool: cannot read '%s'\n", path);
            free(data);
            close(fd);
            return -1;
        }
        done += (size_t)got;
    }
    {
        uint8_t extra;
        ssize_t got;
        do {
            got = read(fd, &extra, 1);
        } while (got < 0 && errno == EINTR);
        if (got != 0) {
            fprintf(stderr, "pqc_envelope_tool: '%s' changed size while "
                    "being read\n", path);
            free(data);
            close(fd);
            return -1;
        }
    }
    if (close(fd) != 0) {
        saved_errno = errno;
        free(data);
        errno = saved_errno;
        return error_path("cannot close", path);
    }
    *out = data;
    *out_size = size;
    return 0;
}

static int write_new_file(const char *path, const uint8_t *data, size_t size,
                          mode_t mode)
{
    int flags = O_WRONLY | O_CREAT | O_EXCL;
    int fd;
    size_t done = 0;
    int failed = 0;

#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    fd = open(path, flags, mode);
    if (fd < 0) {
        if (errno == EEXIST)
            fprintf(stderr, "pqc_envelope_tool: refusing to overwrite '%s'\n",
                    path);
        else
            error_path("cannot create", path);
        return -1;
    }
    if (fchmod(fd, mode) != 0) {
        error_path("cannot set permissions on", path);
        failed = 1;
    }
    while (!failed && done < size) {
        ssize_t put = write(fd, data + done, size - done);
        if (put < 0 && errno == EINTR)
            continue;
        if (put <= 0) {
            error_path("cannot write", path);
            failed = 1;
            break;
        }
        done += (size_t)put;
    }
    if (close(fd) != 0) {
        error_path("cannot close", path);
        failed = 1;
    }
    if (failed) {
        unlink(path);
        return -1;
    }
    return 0;
}

static int build_key_file(uint16_t algorithm, uint16_t kind,
                          const uint8_t *public_key, size_t public_key_size,
                          const uint8_t *secret_key, size_t secret_key_size,
                          uint8_t **out, size_t *out_size)
{
    uint8_t *file;
    uint8_t key_id[BBP_PQC_ENVELOPE_KEY_ID_SIZE];
    size_t total = TOOL_KEY_HEADER_SIZE;
    int status;

    if (public_key_size > UINT32_MAX || secret_key_size > UINT32_MAX ||
        public_key_size > (size_t)-1 - total ||
        secret_key_size > (size_t)-1 - total - public_key_size)
        return error_message("key file is too large");
    total += public_key_size + secret_key_size;
    if (total > UINT32_MAX)
        return error_message("key file is too large");
    status = bbp_pqc_envelope_key_id(algorithm, public_key, public_key_size,
                                     key_id);
    if (status != BBP_PQC_OK) {
        fprintf(stderr, "pqc_envelope_tool: cannot derive key ID: %s\n",
                bbp_pqc_status_string(status));
        return -1;
    }
    file = (uint8_t *)calloc(1, total);
    if (file == NULL)
        return error_message("out of memory");
    memcpy(file, tool_key_magic, sizeof(tool_key_magic));
    put16(file + 8, TOOL_KEY_VERSION);
    put16(file + 10, TOOL_KEY_HEADER_SIZE);
    put16(file + 12, algorithm);
    put16(file + 14, kind);
    put16(file + 16, 0);
    put16(file + 18, 0);
    put32(file + 20, (uint32_t)public_key_size);
    put32(file + 24, (uint32_t)secret_key_size);
    put32(file + 28, (uint32_t)total);
    memcpy(file + 32, key_id, sizeof(key_id));
    memcpy(file + TOOL_KEY_HEADER_SIZE, public_key, public_key_size);
    if (secret_key_size != 0u)
        memcpy(file + TOOL_KEY_HEADER_SIZE + public_key_size,
               secret_key, secret_key_size);
    *out = file;
    *out_size = total;
    return 0;
}

static int write_key_file(const char *path, uint16_t algorithm, uint16_t kind,
                          const uint8_t *public_key, size_t public_key_size,
                          const uint8_t *secret_key, size_t secret_key_size)
{
    uint8_t *file = NULL;
    size_t file_size = 0;
    int result;

    if (build_key_file(algorithm, kind, public_key, public_key_size,
                       secret_key, secret_key_size, &file, &file_size) != 0)
        return -1;
    result = write_new_file(path, file, file_size,
                            kind == TOOL_KEY_KIND_SECRET ? 0600u : 0644u);
    secure_zero(file, file_size);
    free(file);
    return result;
}

static void clear_key_material(struct key_material *key)
{
    if (key->secret_key != NULL) {
        secure_zero(key->secret_key, key->secret_key_size);
        free(key->secret_key);
    }
    free(key->public_key);
    memset(key, 0, sizeof(*key));
}

static int load_key_file(const char *path, uint16_t expected_algorithm,
                         uint16_t expected_kind, struct key_material *key)
{
    uint8_t *file = NULL;
    size_t file_size = 0;
    size_t public_size;
    size_t secret_size;
    size_t total;
    uint8_t computed_id[BBP_PQC_ENVELOPE_KEY_ID_SIZE];
    int status;

    memset(key, 0, sizeof(*key));
    if (read_entire_file(path, TOOL_KEY_FILE_LIMIT,
                         expected_kind == TOOL_KEY_KIND_SECRET,
                         &file, &file_size) != 0)
        return -1;
    if (file_size < TOOL_KEY_HEADER_SIZE ||
        memcmp(file, tool_key_magic, sizeof(tool_key_magic)) != 0 ||
        get16(file + 8) != TOOL_KEY_VERSION ||
        get16(file + 10) != TOOL_KEY_HEADER_SIZE) {
        error_message("invalid key file header");
        goto malformed;
    }
    key->algorithm = get16(file + 12);
    key->kind = get16(file + 14);
    if (key->algorithm != expected_algorithm || key->kind != expected_kind) {
        fprintf(stderr, "pqc_envelope_tool: key '%s' has algorithm/kind "
                "%s/%s, expected %s/%s\n", path,
                algorithm_name(key->algorithm),
                key->kind == TOOL_KEY_KIND_SECRET ? "secret" :
                key->kind == TOOL_KEY_KIND_PUBLIC ? "public" : "unknown",
                algorithm_name(expected_algorithm),
                expected_kind == TOOL_KEY_KIND_SECRET ? "secret" : "public");
        goto malformed;
    }
    if (get16(file + 16) != 0 || get16(file + 18) != 0) {
        error_message("key file flags/reserved fields are nonzero");
        goto malformed;
    }
    public_size = get32(file + 20);
    secret_size = get32(file + 24);
    total = get32(file + 28);
    if (public_size != component_public_size(key->algorithm) ||
        secret_size != (expected_kind == TOOL_KEY_KIND_SECRET
                        ? component_secret_size(key->algorithm) : 0u) ||
        total != file_size ||
        !range_fits(TOOL_KEY_HEADER_SIZE, public_size, file_size) ||
        !range_fits(TOOL_KEY_HEADER_SIZE + public_size,
                    secret_size, file_size) ||
        TOOL_KEY_HEADER_SIZE + public_size + secret_size != file_size) {
        error_message("key file lengths are inconsistent or trailing bytes "
                      "are present");
        goto malformed;
    }
    status = bbp_pqc_envelope_key_id(key->algorithm,
                                     file + TOOL_KEY_HEADER_SIZE,
                                     public_size, computed_id);
    if (status != BBP_PQC_OK) {
        fprintf(stderr, "pqc_envelope_tool: cannot derive key ID: %s\n",
                bbp_pqc_status_string(status));
        goto malformed;
    }
    if (!bytes_equal(computed_id, file + 32, sizeof(computed_id))) {
        error_message("key file key ID does not match its public key");
        goto malformed;
    }
    memcpy(key->key_id, computed_id, sizeof(computed_id));
    key->public_key = (uint8_t *)malloc(public_size);
    if (key->public_key == NULL) {
        error_message("out of memory");
        goto malformed;
    }
    memcpy(key->public_key, file + TOOL_KEY_HEADER_SIZE, public_size);
    key->public_key_size = public_size;
    if (secret_size != 0u) {
        key->secret_key = (uint8_t *)malloc(secret_size);
        if (key->secret_key == NULL) {
            error_message("out of memory");
            goto malformed;
        }
        memcpy(key->secret_key, file + TOOL_KEY_HEADER_SIZE + public_size,
               secret_size);
        key->secret_key_size = secret_size;
    }
    if (expected_kind == TOOL_KEY_KIND_SECRET)
        secure_zero(file, file_size);
    free(file);
    return 0;

malformed:
    if (file != NULL) {
        secure_zero(file, file_size);
        free(file);
    }
    clear_key_material(key);
    return -1;
}

static int read_test_random(const char *path, uint8_t out[TOOL_SEED_SIZE])
{
    uint8_t *data = NULL;
    size_t size = 0;

    if (path == NULL) {
        int fd;
        size_t done = 0;
        int flags = O_RDONLY;
#ifdef O_CLOEXEC
        flags |= O_CLOEXEC;
#endif
        fd = open("/dev/urandom", flags);
        if (fd < 0) {
            error_path("cannot open /dev/urandom", "/dev/urandom");
            return -1;
        }
        while (done < TOOL_SEED_SIZE) {
            ssize_t got = read(fd, out + done, TOOL_SEED_SIZE - done);
            if (got < 0 && errno == EINTR)
                continue;
            if (got <= 0) {
                error_message("cannot read 32 bytes from /dev/urandom; "
                              "no fallback randomness is available");
                close(fd);
                secure_zero(out, TOOL_SEED_SIZE);
                return -1;
            }
            done += (size_t)got;
        }
        if (close(fd) != 0) {
            error_message("cannot close /dev/urandom");
            secure_zero(out, TOOL_SEED_SIZE);
            return -1;
        }
        return 0;
    }
    if (read_entire_file(path, TOOL_SEED_SIZE, 0, &data, &size) != 0)
        return -1;
    if (size != TOOL_SEED_SIZE) {
        fprintf(stderr, "pqc_envelope_tool: test entropy file '%s' must "
                "contain exactly 32 bytes\n", path);
        secure_zero(data, size);
        free(data);
        return -1;
    }
    memcpy(out, data, TOOL_SEED_SIZE);
    secure_zero(data, size);
    free(data);
    return 0;
}

static int parse_envelope(const uint8_t *envelope, size_t envelope_size,
                          struct envelope_info *info)
{
    const struct suite_info *suite;
    size_t key_directory_end;
    size_t expected_offset;
    size_t context_offset;
    size_t payload_offset;
    size_t signature_directory_offset;
    size_t signature_directory_end;
    uint64_t payload_size_raw;
    uint64_t total_size_raw;
    size_t i;

    memset(info, 0, sizeof(*info));
    if (envelope_size < BBP_PQC_ENVELOPE_HEADER_SIZE) {
        error_message("envelope is shorter than its fixed header");
        return -1;
    }
    if (memcmp(envelope, envelope_magic, sizeof(envelope_magic)) != 0 ||
        get16(envelope + 8) != BBP_PQC_ENVELOPE_VERSION ||
        get16(envelope + 10) != BBP_PQC_ENVELOPE_HEADER_SIZE) {
        error_message("invalid envelope magic, version, or header size");
        return -1;
    }
    suite = suite_by_id(get16(envelope + 12));
    if (suite == NULL) {
        error_message("unknown envelope suite");
        return -1;
    }
    if (envelope[14] != suite->key_count ||
        envelope[15] != suite->key_count ||
        get32(envelope + 16) != 0 || get16(envelope + 22) != 0) {
        error_message("invalid envelope counts, flags, or reserved fields");
        return -1;
    }
    info->context_size = get16(envelope + 20);
    payload_size_raw = get64(envelope + 32);
    total_size_raw = get64(envelope + 56);
    if (info->context_size > BBP_PQC_ENVELOPE_MAX_CONTEXT ||
        payload_size_raw > BBP_PQC_ENVELOPE_MAX_PAYLOAD ||
        payload_size_raw > (uint64_t)(size_t)-1 ||
        total_size_raw != (uint64_t)envelope_size) {
        error_message("invalid envelope sizes or trailing bytes");
        return -1;
    }
    if (get32(envelope + 40) != BBP_PQC_ENVELOPE_HEADER_SIZE) {
        error_message("invalid key directory offset");
        return -1;
    }
    info->payload_size = (size_t)payload_size_raw;
    info->suite = suite->suite;
    info->suite_name = suite->name;
    info->rollback_index = get64(envelope + 24);
    info->envelope_size = envelope_size;
    info->key_count = suite->key_count;
    info->signature_count = suite->key_count;

    key_directory_end = BBP_PQC_ENVELOPE_HEADER_SIZE +
                        suite->key_count * BBP_PQC_ENVELOPE_KEY_ENTRY_SIZE;
    if (!range_fits(BBP_PQC_ENVELOPE_HEADER_SIZE,
                    key_directory_end - BBP_PQC_ENVELOPE_HEADER_SIZE,
                    envelope_size)) {
        error_message("truncated key directory");
        return -1;
    }
    expected_offset = key_directory_end;
    for (i = 0; i < suite->key_count; ++i) {
        const uint8_t *entry = envelope + BBP_PQC_ENVELOPE_HEADER_SIZE +
                               i * BBP_PQC_ENVELOPE_KEY_ENTRY_SIZE;
        size_t key_offset = get32(entry + 4);
        size_t key_size = get32(entry + 8);
        size_t expected_size = component_public_size(suite->algorithm[i]);
        uint8_t computed_id[BBP_PQC_ENVELOPE_KEY_ID_SIZE];
        int status;

        if (get16(entry) != suite->algorithm[i] || get16(entry + 2) != 0 ||
            get32(entry + 12) != 0 || expected_size == 0u ||
            key_offset != expected_offset || key_size != expected_size ||
            !range_fits(key_offset, key_size, envelope_size)) {
            error_message("invalid key directory entry");
            return -1;
        }
        status = bbp_pqc_envelope_key_id(suite->algorithm[i],
                                         envelope + key_offset, key_size,
                                         computed_id);
        if (status != BBP_PQC_OK) {
            fprintf(stderr, "pqc_envelope_tool: cannot compute key ID: %s\n",
                    bbp_pqc_status_string(status));
            return -1;
        }
        if (!bytes_equal(computed_id, entry + 16, sizeof(computed_id))) {
            error_message("envelope key ID does not match its public key");
            return -1;
        }
        info->keys[i].algorithm = suite->algorithm[i];
        info->keys[i].key_id = entry + 16;
        info->keys[i].public_key = envelope + key_offset;
        info->keys[i].public_key_size = key_size;
        expected_offset += key_size;
    }

    context_offset = get32(envelope + 48);
    payload_offset = get32(envelope + 52);
    signature_directory_offset = get32(envelope + 44);
    if (context_offset != expected_offset ||
        !range_fits(context_offset, info->context_size, envelope_size)) {
        error_message("invalid context extent");
        return -1;
    }
    if (payload_offset != context_offset + info->context_size ||
        !range_fits(payload_offset, info->payload_size, envelope_size)) {
        error_message("invalid payload extent");
        return -1;
    }
    if (signature_directory_offset != payload_offset + info->payload_size ||
        !range_fits(signature_directory_offset,
                    suite->key_count * BBP_PQC_ENVELOPE_SIGNATURE_ENTRY_SIZE,
                    envelope_size)) {
        error_message("invalid signature directory extent");
        return -1;
    }
    signature_directory_end = signature_directory_offset +
        suite->key_count * BBP_PQC_ENVELOPE_SIGNATURE_ENTRY_SIZE;
    expected_offset = signature_directory_end;
    for (i = 0; i < suite->key_count; ++i) {
        const uint8_t *entry = envelope + signature_directory_offset +
                               i * BBP_PQC_ENVELOPE_SIGNATURE_ENTRY_SIZE;
        size_t signature_offset = get32(entry + 4);
        size_t signature_size = get32(entry + 8);
        size_t expected_size = component_signature_size(suite->algorithm[i]);

        if (get16(entry) != suite->algorithm[i] || get16(entry + 2) != 0 ||
            get32(entry + 12) != 0 || expected_size == 0u ||
            signature_offset != expected_offset ||
            signature_size != expected_size ||
            !range_fits(signature_offset, signature_size, envelope_size)) {
            error_message("invalid signature directory entry");
            return -1;
        }
        info->signatures[i].algorithm = suite->algorithm[i];
        info->signatures[i].offset = signature_offset;
        info->signatures[i].size = signature_size;
        expected_offset += signature_size;
    }
    if (expected_offset != envelope_size) {
        error_message("envelope has trailing bytes or an invalid exact size");
        return -1;
    }
    info->context = envelope + context_offset;
    info->payload = envelope + payload_offset;
    return 0;
}

static int cmd_keygen(int argc, char **argv)
{
    const char *algorithm_name_arg = NULL;
    const char *public_path = NULL;
    const char *secret_path = NULL;
    const char *seed_path = NULL;
    const char *random_path = NULL;
    uint16_t algorithm;
    int algorithm_ok = 0;
    uint8_t seed[BBP_PQC_MLDSA_SEED_SIZE];
    uint8_t *public_key = NULL;
    uint8_t *secret_key = NULL;
    size_t public_size;
    size_t secret_size;
    uint8_t key_id[BBP_PQC_ENVELOPE_KEY_ID_SIZE];
    int result = 1;
    int i;

    if (argc == 1 && (strcmp(argv[0], "--help") == 0 ||
                      strcmp(argv[0], "-h") == 0)) {
        usage_keygen(stdout);
        return 0;
    }
    for (i = 0; i < argc; ++i) {
        const char *value;
        if (strcmp(argv[i], "--alg") == 0) {
            value = option_value(argc, argv, &i);
            if (value == NULL)
                return 1;
            algorithm_name_arg = value;
        } else if (strcmp(argv[i], "--public-key") == 0) {
            value = option_value(argc, argv, &i);
            if (value == NULL)
                return 1;
            public_path = value;
        } else if (strcmp(argv[i], "--secret-key") == 0) {
            value = option_value(argc, argv, &i);
            if (value == NULL)
                return 1;
            secret_path = value;
        } else if (strcmp(argv[i], "--seed-file") == 0) {
            value = option_value(argc, argv, &i);
            if (value == NULL)
                return 1;
            seed_path = value;
        } else if (strcmp(argv[i], "--random-file") == 0) {
            value = option_value(argc, argv, &i);
            if (value == NULL)
                return 1;
            random_path = value;
        } else {
            fprintf(stderr, "pqc_envelope_tool: unknown keygen option '%s'\n",
                    argv[i]);
            usage_keygen(stderr);
            return 1;
        }
    }
    if (algorithm_name_arg == NULL || public_path == NULL ||
        secret_path == NULL || (seed_path != NULL && random_path != NULL)) {
        usage_keygen(stderr);
        return 1;
    }
    if (strcmp(public_path, secret_path) == 0) {
        error_message("public and secret key outputs must be different files");
        return 1;
    }
    algorithm = algorithm_by_name(algorithm_name_arg, &algorithm_ok);
    if (!algorithm_ok) {
        error_message("unknown key algorithm");
        return 1;
    }
    public_size = component_public_size(algorithm);
    secret_size = component_secret_size(algorithm);
    if (public_size == 0u || secret_size == 0u) {
        error_message("unsupported key algorithm");
        return 1;
    }
    if (read_test_random(seed_path != NULL ? seed_path : random_path,
                         seed) != 0)
        return 1;
    public_key = (uint8_t *)malloc(public_size);
    secret_key = (uint8_t *)malloc(secret_size);
    if (public_key == NULL || secret_key == NULL) {
        error_message("out of memory");
        goto cleanup;
    }
    if (algorithm == BBP_PQC_ALG_ED25519) {
        if (bbp_pqc_ed25519_keypair_from_seed(seed, public_key,
                                              secret_key) != BBP_PQC_OK) {
            error_message("Ed25519 key generation failed");
            goto cleanup;
        }
    } else {
        size_t workspace_size = bbp_pqc_mldsa_keygen_workspace_size(algorithm);
        uint8_t *workspace_data;
        struct bbp_pqc_workspace workspace;
        if (workspace_size == 0u) {
            error_message("invalid ML-DSA keygen workspace size");
            goto cleanup;
        }
        workspace_data = (uint8_t *)malloc(workspace_size);
        if (workspace_data == NULL) {
            error_message("out of memory");
            goto cleanup;
        }
        workspace.data = workspace_data;
        workspace.size = workspace_size;
        {
            int status = bbp_pqc_mldsa_keypair_from_seed(
                algorithm, seed, public_key, public_size,
                secret_key, secret_size, &workspace);
            secure_zero(workspace_data, workspace_size);
            free(workspace_data);
            if (status != BBP_PQC_OK) {
                fprintf(stderr, "pqc_envelope_tool: ML-DSA key generation "
                        "failed: %s\n", bbp_pqc_status_string(status));
                goto cleanup;
            }
        }
    }
    if (bbp_pqc_envelope_key_id(algorithm, public_key, public_size,
                                key_id) != BBP_PQC_OK) {
        error_message("cannot derive key ID");
        goto cleanup;
    }
    if (write_key_file(public_path, algorithm, TOOL_KEY_KIND_PUBLIC,
                       public_key, public_size, NULL, 0) != 0)
        goto cleanup;
    if (write_key_file(secret_path, algorithm, TOOL_KEY_KIND_SECRET,
                       public_key, public_size,
                       secret_key, secret_size) != 0) {
        unlink(public_path);
        goto cleanup;
    }
    printf("algorithm: %s\n", algorithm_name(algorithm));
    printf("key_id: ");
    print_hex(key_id, sizeof(key_id));
    putchar('\n');
    printf("public_key_file: %s\n", public_path);
    printf("secret_key_file: %s\n", secret_path);
    result = 0;

cleanup:
    secure_zero(seed, sizeof(seed));
    if (secret_key != NULL) {
        secure_zero(secret_key, secret_size);
        free(secret_key);
    }
    free(public_key);
    return result;
}

static int validate_ed25519_pair(const struct key_material *key)
{
    uint8_t public_key[BBP_PQC_ED25519_PUBLIC_KEY_SIZE];
    uint8_t secret_key[BBP_PQC_ED25519_SECRET_KEY_SIZE];
    int status;
    int valid;

    if (key->public_key_size != BBP_PQC_ED25519_PUBLIC_KEY_SIZE ||
        key->secret_key_size != BBP_PQC_ED25519_SECRET_KEY_SIZE)
        return 0;
    status = bbp_pqc_ed25519_keypair_from_seed(key->secret_key,
                                               public_key, secret_key);
    valid = status == BBP_PQC_OK &&
            bytes_equal(public_key, key->public_key,
                        BBP_PQC_ED25519_PUBLIC_KEY_SIZE) &&
            bytes_equal(secret_key, key->secret_key,
                        BBP_PQC_ED25519_SECRET_KEY_SIZE);
    secure_zero(public_key, sizeof(public_key));
    secure_zero(secret_key, sizeof(secret_key));
    return valid;
}

static int cmd_sign(int argc, char **argv)
{
    const char *suite_name = NULL;
    const char *mldsa_path = NULL;
    const char *ed25519_path = NULL;
    const char *payload_path = NULL;
    const char *context_path = NULL;
    const char *context_text = NULL;
    const char *rollback_text = NULL;
    const char *output_path = NULL;
    const char *random_path = NULL;
    const struct suite_info *suite;
    struct key_material mldsa;
    struct key_material ed25519;
    uint8_t *payload = NULL;
    size_t payload_size = 0;
    uint8_t *context_data = NULL;
    size_t context_size = 0;
    const uint8_t *context = NULL;
    uint64_t rollback_index;
    uint8_t random_input[BBP_PQC_MLDSA_RANDOM_SIZE] = {0};
    uint8_t *envelope = NULL;
    size_t envelope_size = 0;
    uint8_t *workspace_data = NULL;
    size_t workspace_size = 0;
    struct bbp_pqc_workspace workspace;
    int have_mldsa = 0;
    int have_ed25519 = 0;
    int result = 1;
    int i;

    memset(&mldsa, 0, sizeof(mldsa));
    memset(&ed25519, 0, sizeof(ed25519));
    if (argc == 1 && (strcmp(argv[0], "--help") == 0 ||
                      strcmp(argv[0], "-h") == 0)) {
        usage_sign(stdout);
        return 0;
    }
    for (i = 0; i < argc; ++i) {
        const char *value;
        if (strcmp(argv[i], "--suite") == 0) {
            value = option_value(argc, argv, &i);
            if (value == NULL)
                goto cleanup;
            suite_name = value;
        } else if (strcmp(argv[i], "--mldsa-key") == 0 ||
                   strcmp(argv[i], "--key") == 0) {
            value = option_value(argc, argv, &i);
            if (value == NULL)
                goto cleanup;
            mldsa_path = value;
        } else if (strcmp(argv[i], "--ed25519-key") == 0) {
            value = option_value(argc, argv, &i);
            if (value == NULL)
                goto cleanup;
            ed25519_path = value;
        } else if (strcmp(argv[i], "--payload") == 0) {
            value = option_value(argc, argv, &i);
            if (value == NULL)
                goto cleanup;
            payload_path = value;
        } else if (strcmp(argv[i], "--context-file") == 0) {
            value = option_value(argc, argv, &i);
            if (value == NULL)
                goto cleanup;
            context_path = value;
        } else if (strcmp(argv[i], "--context") == 0) {
            value = option_value(argc, argv, &i);
            if (value == NULL)
                goto cleanup;
            context_text = value;
        } else if (strcmp(argv[i], "--rollback") == 0) {
            value = option_value(argc, argv, &i);
            if (value == NULL)
                goto cleanup;
            rollback_text = value;
        } else if (strcmp(argv[i], "--output") == 0) {
            value = option_value(argc, argv, &i);
            if (value == NULL)
                goto cleanup;
            output_path = value;
        } else if (strcmp(argv[i], "--random-file") == 0) {
            value = option_value(argc, argv, &i);
            if (value == NULL)
                goto cleanup;
            if (random_path != NULL) {
                error_message("--seed-file and --random-file are aliases; "
                              "use only one");
                goto cleanup;
            }
            random_path = value;
        } else if (strcmp(argv[i], "--seed-file") == 0) {
            value = option_value(argc, argv, &i);
            if (value == NULL)
                goto cleanup;
            if (random_path != NULL) {
                error_message("--seed-file and --random-file are aliases; "
                              "use only one");
                goto cleanup;
            }
            random_path = value;
        } else {
            fprintf(stderr, "pqc_envelope_tool: unknown sign option '%s'\n",
                    argv[i]);
            usage_sign(stderr);
            goto cleanup;
        }
    }
    if (suite_name == NULL || mldsa_path == NULL || payload_path == NULL ||
        rollback_text == NULL || output_path == NULL ||
        (context_path != NULL && context_text != NULL)) {
        usage_sign(stderr);
        goto cleanup;
    }
    suite = suite_by_name(suite_name);
    if (suite == NULL) {
        error_message("unknown envelope suite");
        goto cleanup;
    }
    if (parse_u64(rollback_text, &rollback_index) != 0) {
        error_message("invalid rollback index");
        goto cleanup;
    }
    if (suite->key_count == 1u && ed25519_path != NULL) {
        error_message("a pure suite does not accept --ed25519-key");
        goto cleanup;
    }
    if (suite->key_count == 2u && ed25519_path == NULL) {
        error_message("a hybrid suite requires --ed25519-key");
        goto cleanup;
    }
    if (load_key_file(mldsa_path, suite->algorithm[suite->key_count - 1u],
                      TOOL_KEY_KIND_SECRET, &mldsa) != 0)
        goto cleanup;
    have_mldsa = 1;
    if (suite->key_count == 2u) {
        if (load_key_file(ed25519_path, BBP_PQC_ALG_ED25519,
                          TOOL_KEY_KIND_SECRET, &ed25519) != 0)
            goto cleanup;
        have_ed25519 = 1;
        if (!validate_ed25519_pair(&ed25519)) {
            error_message("Ed25519 secret/public key pair is inconsistent");
            goto cleanup;
        }
    }
    if (read_entire_file(payload_path, BBP_PQC_ENVELOPE_MAX_PAYLOAD, 0,
                         &payload, &payload_size) != 0)
        goto cleanup;
    if (context_path != NULL) {
        if (read_entire_file(context_path, BBP_PQC_ENVELOPE_MAX_CONTEXT, 0,
                             &context_data, &context_size) != 0)
            goto cleanup;
        context = context_data;
    } else if (context_text != NULL) {
        size_t length = strlen(context_text);
        if (length > BBP_PQC_ENVELOPE_MAX_CONTEXT) {
            error_message("context exceeds 255 bytes");
            goto cleanup;
        }
        context = (const uint8_t *)context_text;
        context_size = length;
    }
    if (read_test_random(random_path, random_input) != 0)
        goto cleanup;
    envelope_size = bbp_pqc_envelope_size(suite->suite, context_size,
                                          payload_size);
    workspace_size = bbp_pqc_envelope_sign_workspace_size(suite->suite);
    if (envelope_size == 0u || workspace_size == 0u) {
        error_message("cannot determine envelope/workspace size");
        goto cleanup;
    }
    envelope = (uint8_t *)malloc(envelope_size);
    workspace_data = (uint8_t *)malloc(workspace_size);
    if (envelope == NULL || workspace_data == NULL) {
        error_message("out of memory");
        goto cleanup;
    }
    workspace.data = workspace_data;
    workspace.size = workspace_size;
    {
        int status;
        if (suite->key_count == 1u) {
            status = bbp_pqc_envelope_sign(
                suite->suite,
                NULL, 0, NULL, 0,
                mldsa.public_key, mldsa.public_key_size,
                mldsa.secret_key, mldsa.secret_key_size,
                context, context_size, rollback_index,
                payload, payload_size, random_input,
                envelope, envelope_size, &workspace);
        } else {
            status = bbp_pqc_envelope_sign(
                suite->suite,
                ed25519.public_key, ed25519.public_key_size,
                ed25519.secret_key, ed25519.secret_key_size,
                mldsa.public_key, mldsa.public_key_size,
                mldsa.secret_key, mldsa.secret_key_size,
                context, context_size, rollback_index,
                payload, payload_size, random_input,
                envelope, envelope_size, &workspace);
        }
        if (status != BBP_PQC_OK) {
            fprintf(stderr, "pqc_envelope_tool: envelope signing failed: %s\n",
                    bbp_pqc_status_string(status));
            goto cleanup;
        }
    }
    if (write_new_file(output_path, envelope, envelope_size, 0644u) != 0)
        goto cleanup;
    printf("envelope: %s\n", output_path);
    printf("suite: %s\n", suite->name);
    if (suite->key_count == 2u) {
        printf("key_id: ");
        print_hex(ed25519.key_id, sizeof(ed25519.key_id));
        putchar('\n');
    }
    printf("key_id: ");
    print_hex(mldsa.key_id, sizeof(mldsa.key_id));
    putchar('\n');
    printf("rollback_index: %" PRIu64 "\n", rollback_index);
    result = 0;

cleanup:
    secure_zero(random_input, sizeof(random_input));
    if (workspace_data != NULL) {
        secure_zero(workspace_data, workspace_size);
        free(workspace_data);
    }
    if (envelope != NULL) {
        secure_zero(envelope, envelope_size);
        free(envelope);
    }
    free(payload);
    if (context_data != NULL)
        free(context_data);
    if (have_mldsa)
        clear_key_material(&mldsa);
    if (have_ed25519)
        clear_key_material(&ed25519);
    return result;
}

static int envelope_policy(void *opaque,
                           const struct bbp_pqc_envelope_view *view)
{
    const struct verify_policy *policy =
        (const struct verify_policy *)opaque;
    size_t i;

    if (view->key_count != policy->expected_count)
        return 0;
    if (view->rollback_index < policy->minimum_rollback)
        return 0;
    for (i = 0; i < view->key_count; ++i) {
        if (!bytes_equal(view->keys[i].key_id,
                         policy->expected_key_id[i],
                         BBP_PQC_ENVELOPE_KEY_ID_SIZE))
            return 0;
    }
    return 1;
}

static int cmd_verify(int argc, char **argv)
{
    const char *envelope_path = NULL;
    const char *minimum_text = NULL;
    const char *suite_name = NULL;
    const struct suite_info *expected_suite;
    struct verify_policy policy;
    uint8_t *envelope = NULL;
    size_t envelope_size = 0;
    struct envelope_info info;
    struct bbp_pqc_envelope_view view;
    struct bbp_pqc_workspace workspace;
    uint8_t *workspace_data = NULL;
    size_t workspace_size;
    int result = 1;
    int i;

    memset(&policy, 0, sizeof(policy));
    memset(&workspace, 0, sizeof(workspace));
    memset(&view, 0, sizeof(view));
    if (argc == 1 && (strcmp(argv[0], "--help") == 0 ||
                      strcmp(argv[0], "-h") == 0)) {
        usage_verify(stdout);
        return 0;
    }
    for (i = 0; i < argc; ++i) {
        const char *value;
        if (strcmp(argv[i], "--envelope") == 0) {
            value = option_value(argc, argv, &i);
            if (value == NULL)
                goto cleanup;
            envelope_path = value;
        } else if (strcmp(argv[i], "--min-rollback") == 0) {
            value = option_value(argc, argv, &i);
            if (value == NULL)
                goto cleanup;
            minimum_text = value;
        } else if (strcmp(argv[i], "--suite") == 0) {
            value = option_value(argc, argv, &i);
            if (value == NULL)
                goto cleanup;
            suite_name = value;
        } else if (strcmp(argv[i], "--expect-key-id") == 0) {
            if (policy.expected_count >= TOOL_MAX_KEYS) {
                error_message("too many --expect-key-id options (maximum 2)");
                goto cleanup;
            }
            value = option_value(argc, argv, &i);
            if (value == NULL)
                goto cleanup;
            if (parse_key_id(
                    value, policy.expected_key_id[policy.expected_count]) != 0) {
                error_message("expected key ID must be exactly 64 "
                              "hexadecimal characters");
                goto cleanup;
            }
            ++policy.expected_count;
        } else {
            fprintf(stderr, "pqc_envelope_tool: unknown verify option '%s'\n",
                    argv[i]);
            usage_verify(stderr);
            goto cleanup;
        }
    }
    if (envelope_path == NULL || minimum_text == NULL ||
        suite_name == NULL || policy.expected_count == 0u) {
        usage_verify(stderr);
        goto cleanup;
    }
    expected_suite = suite_by_name(suite_name);
    if (expected_suite == NULL) {
        error_message("unknown suite in --suite");
        goto cleanup;
    }
    if (policy.expected_count != expected_suite->key_count) {
        error_message("the number of --expect-key-id options must match --suite");
        goto cleanup;
    }
    if (parse_u64(minimum_text, &policy.minimum_rollback) != 0) {
        error_message("invalid minimum rollback index");
        goto cleanup;
    }
    if (read_entire_file(envelope_path,
                         BBP_PQC_ENVELOPE_MAX_PAYLOAD + 65536u, 0,
                         &envelope, &envelope_size) != 0)
        goto cleanup;
    if (parse_envelope(envelope, envelope_size, &info) != 0)
        goto cleanup;
    workspace_size = bbp_pqc_envelope_verify_workspace_size(info.suite);
    if (workspace_size == 0u) {
        error_message("cannot determine verification workspace size");
        goto cleanup;
    }
    workspace_data = (uint8_t *)malloc(workspace_size);
    if (workspace_data == NULL) {
        error_message("out of memory");
        goto cleanup;
    }
    workspace.data = workspace_data;
    workspace.size = workspace_size;
    {
        int status = bbp_pqc_envelope_verify_profile(
            envelope, envelope_size, expected_suite->suite,
            &workspace, envelope_policy, &policy, &view);
        if (status != BBP_PQC_OK) {
            if (status == BBP_PQC_ERR_POLICY) {
                error_message("policy rejected the envelope (suite, key "
                              "IDs or minimum rollback)");
            } else {
                fprintf(stderr, "pqc_envelope_tool: verification failed: %s\n",
                        bbp_pqc_status_string(status));
            }
            goto cleanup;
        }
    }
    if (view.payload_size != 0u &&
        fwrite(view.payload, 1, view.payload_size, stdout) != view.payload_size) {
        error_message("cannot write payload to stdout");
        goto cleanup;
    }
    if (fflush(stdout) != 0) {
        error_message("cannot flush payload on stdout");
        goto cleanup;
    }
    result = 0;

cleanup:
    if (workspace_data != NULL) {
        secure_zero(workspace_data, workspace_size);
        free(workspace_data);
    }
    free(envelope);
    return result;
}

static int cmd_inspect(int argc, char **argv)
{
    const char *envelope_path = NULL;
    uint8_t *envelope = NULL;
    size_t envelope_size = 0;
    struct envelope_info info;
    int result = 1;
    int i;

    if (argc == 1 && (strcmp(argv[0], "--help") == 0 ||
                      strcmp(argv[0], "-h") == 0)) {
        usage_inspect(stdout);
        return 0;
    }
    for (i = 0; i < argc; ++i) {
        const char *value;
        if (strcmp(argv[i], "--envelope") == 0) {
            value = option_value(argc, argv, &i);
            if (value == NULL)
                goto cleanup;
            envelope_path = value;
        } else {
            fprintf(stderr, "pqc_envelope_tool: unknown inspect option '%s'\n",
                    argv[i]);
            usage_inspect(stderr);
            goto cleanup;
        }
    }
    if (envelope_path == NULL) {
        usage_inspect(stderr);
        goto cleanup;
    }
    if (read_entire_file(envelope_path,
                         BBP_PQC_ENVELOPE_MAX_PAYLOAD + 65536u, 0,
                         &envelope, &envelope_size) != 0)
        goto cleanup;
    if (parse_envelope(envelope, envelope_size, &info) != 0)
        goto cleanup;
    printf("format: BBP2PQC envelope version %u\n",
           (unsigned int)BBP_PQC_ENVELOPE_VERSION);
    printf("authenticity: UNVERIFIED\n");
    printf("signatures: not checked by inspect\n");
    printf("suite: %u (%s)\n", (unsigned int)info.suite, info.suite_name);
    printf("rollback_index: %" PRIu64 "\n", info.rollback_index);
    printf("context_size: %zu\n", info.context_size);
    printf("payload_size: %zu\n", info.payload_size);
    printf("envelope_size: %zu\n", info.envelope_size);
    for (i = 0; i < (int)info.key_count; ++i) {
        printf("key[%d].algorithm: %u (%s)\n", i,
               (unsigned int)info.keys[i].algorithm,
               algorithm_name(info.keys[i].algorithm));
        printf("key[%d].key_id: ", i);
        print_hex(info.keys[i].key_id, BBP_PQC_ENVELOPE_KEY_ID_SIZE);
        putchar('\n');
    }
    for (i = 0; i < (int)info.signature_count; ++i) {
        printf("signature[%d].algorithm: %u (%s)\n", i,
               (unsigned int)info.signatures[i].algorithm,
               algorithm_name(info.signatures[i].algorithm));
    }
    result = 0;

cleanup:
    free(envelope);
    return result;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        usage_main(stderr);
        return 1;
    }
    if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        usage_main(stdout);
        return 0;
    }
    if (strcmp(argv[1], "keygen") == 0)
        return cmd_keygen(argc - 2, argv + 2) == 0 ? 0 : 1;
    if (strcmp(argv[1], "sign") == 0)
        return cmd_sign(argc - 2, argv + 2) == 0 ? 0 : 1;
    if (strcmp(argv[1], "verify") == 0)
        return cmd_verify(argc - 2, argv + 2) == 0 ? 0 : 1;
    if (strcmp(argv[1], "inspect") == 0)
        return cmd_inspect(argc - 2, argv + 2) == 0 ? 0 : 1;
    fprintf(stderr, "pqc_envelope_tool: unknown command '%s'\n", argv[1]);
    usage_main(stderr);
    return 1;
}