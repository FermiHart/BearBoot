# Standalone BearBoot C SDK onboarding and conformance build.
# In the source tree use: make -f sdk/c/Makefile ROOT=. BUILD=build/sdk onboarding

ROOT ?= .
BUILD ?= build
CC ?= cc
CFLAGS ?= -Wall -Wextra -Werror -std=c11 -O2 -g
SDK_INCLUDE := $(if $(wildcard $(ROOT)/sdk/c/include/bbp/bbp_sdk.h),$(ROOT)/sdk/c/include,$(ROOT)/include)
CPPFLAGS := -I$(ROOT)/include -I$(SDK_INCLUDE)
CRC_HEADERS := $(ROOT)/include/bbp/bbp_crc64.h \
	$(ROOT)/include/bbp/bbp_crc64_table.h

CORE_SOURCES := $(ROOT)/bootloader/bbp_build.c $(ROOT)/kernel/bbp_kernel.c
IMPORT_SOURCES := $(ROOT)/bootloader/bbp_import.c \
	$(ROOT)/bootloader/bbp_import_limine.c \
	$(ROOT)/bootloader/bbp_import_multiboot2.c \
	$(ROOT)/bootloader/bbp_import_uefi.c
IMPORT_OBJECTS := $(patsubst $(ROOT)/bootloader/%.c,$(BUILD)/%.o,$(IMPORT_SOURCES))
V2_SOURCES := $(ROOT)/v2/bbp_v2.c $(ROOT)/v2/bbp_v2_profile.c \
	$(ROOT)/v2/bbp_v2_auth.c
V2_OBJECTS := $(patsubst $(ROOT)/v2/%.c,$(BUILD)/%.o,$(V2_SOURCES))
CONFORMANCE := $(BUILD)/bbp_sdk_conformance
V2_PROFILE := $(BUILD)/v2_profile_roundtrip
REPORT := $(BUILD)/conformance.json
PQC_DIR := $(if $(wildcard $(ROOT)/pqc/include/pqc/pqc.h),$(ROOT)/pqc,$(ROOT)/experimental/pqc)
PQC_INCLUDE := $(PQC_DIR)/include
PQC_ADAPTER_DIR := $(if $(wildcard $(ROOT)/pqc/adapter/bbp_pqc_adapter.h),$(ROOT)/pqc/adapter,$(ROOT)/adapters/pqc_bbp)
PQC_SMOKE_SOURCE := $(if $(wildcard $(ROOT)/examples/pqc_verify_smoke.c),$(ROOT)/examples/pqc_verify_smoke.c,$(ROOT)/sdk/c/examples/pqc_verify_smoke.c)
PQC_SMOKE_DIR := $(dir $(PQC_SMOKE_SOURCE))
PQC_VERIFY_SOURCES := $(PQC_DIR)/src/sha3.c $(PQC_DIR)/src/sha512.c \
	$(PQC_DIR)/src/mldsa.c $(PQC_DIR)/src/ed25519.c \
	$(PQC_DIR)/src/envelope.c $(PQC_DIR)/src/pqc_meta.c \
	$(PQC_ADAPTER_DIR)/bbp_pqc_adapter.c
PQC_VERIFY_HEADERS := $(PQC_INCLUDE)/pqc/pqc.h $(PQC_INCLUDE)/pqc/sha3.h \
	$(PQC_INCLUDE)/pqc/sha512.h $(PQC_INCLUDE)/pqc/mldsa.h \
	$(PQC_INCLUDE)/pqc/ed25519.h $(PQC_INCLUDE)/pqc/envelope.h \
	$(PQC_DIR)/src/mldsa_internal.h $(PQC_DIR)/src/mldsa_zetas.h \
	$(PQC_ADAPTER_DIR)/bbp_pqc_adapter.h
PQC_SMOKE := $(BUILD)/pqc_verify_smoke

.PHONY: all onboarding compile-sdk conformance v2-profile-roundtrip report clean pqc-verify-smoke

all: compile-sdk

onboarding: compile-sdk report pqc-verify-smoke
	@$(CONFORMANCE) --human
	@echo "BBP SDK onboarding: PASS"
	@echo "Deterministic report: $(REPORT)"

compile-sdk: $(CONFORMANCE) $(IMPORT_OBJECTS) $(V2_OBJECTS)

conformance: $(CONFORMANCE)
	@$(CONFORMANCE) --json

v2-profile-roundtrip: $(V2_PROFILE)
	@$(V2_PROFILE)

pqc-verify-smoke: $(PQC_SMOKE)
	@$(PQC_SMOKE)

report: $(CONFORMANCE)
	@mkdir -p $(BUILD)
	@$(CONFORMANCE) --json > $(REPORT)

$(CONFORMANCE): $(ROOT)/examples/sdk_roundtrip.c $(CORE_SOURCES) \
		$(ROOT)/include/bbp/bbp.h $(CRC_HEADERS) \
		$(ROOT)/bootloader/bbp_build.h $(ROOT)/kernel/bbp_kernel.h \
		$(SDK_INCLUDE)/bbp/bbp_sdk.h
	@mkdir -p $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(ROOT)/examples/sdk_roundtrip.c \
		$(CORE_SOURCES) -o $@

$(IMPORT_OBJECTS): $(BUILD)/%.o: $(ROOT)/bootloader/%.c \
		$(ROOT)/bootloader/bbp_import.h $(ROOT)/bootloader/bbp_build.h \
		$(ROOT)/include/bbp/bbp.h $(CRC_HEADERS)
	@mkdir -p $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(V2_OBJECTS): $(BUILD)/%.o: $(ROOT)/v2/%.c \
		$(ROOT)/include/bbp/bbp_v2.h $(ROOT)/include/bbp/bbp_v2_profile.h \
		$(ROOT)/include/bbp/bbp_v2_auth.h $(CRC_HEADERS)
	@mkdir -p $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(V2_PROFILE): $(ROOT)/examples/v2_profile_roundtrip.c \
		$(ROOT)/v2/bbp_v2.c $(ROOT)/v2/bbp_v2_profile.c \
		$(ROOT)/include/bbp/bbp_v2.h $(ROOT)/include/bbp/bbp_v2_profile.h \
		$(CRC_HEADERS)
	@mkdir -p $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(ROOT)/examples/v2_profile_roundtrip.c \
		$(ROOT)/v2/bbp_v2.c $(ROOT)/v2/bbp_v2_profile.c -o $@

$(PQC_SMOKE): $(PQC_SMOKE_SOURCE) $(PQC_VERIFY_SOURCES) \
		$(PQC_VERIFY_HEADERS) $(PQC_SMOKE_DIR)pqc_verify_smoke_vector.h
	@mkdir -p $(BUILD)
	$(CC) $(CPPFLAGS) -I$(PQC_INCLUDE) -I$(PQC_ADAPTER_DIR) $(CFLAGS) \
		$(PQC_SMOKE_SOURCE) $(PQC_VERIFY_SOURCES) -o $@

clean:
	rm -rf $(BUILD)
