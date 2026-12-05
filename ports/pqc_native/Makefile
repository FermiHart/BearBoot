# SPDX-License-Identifier: BSD-3-Clause
# ports/pqc_native/Makefile — hosted native-OS BBP + PQC integration proof.
#
# Builds only new proof files from this directory plus the real producer,
# consumer, adapter and sovereign PQC sources. No cargo, no SDK, no root
# Makefile changes.

ROOT     := ../..
PQC_DIR  := $(ROOT)/crypto/pqc
ADAPTER  := $(ROOT)/adapters/pqc_bbp

BUILD_DIR := build
TARGET    := $(BUILD_DIR)/pqc_native

CC        ?= cc
OPTFLAGS  ?= -O2 -g
WARNFLAGS := -Wall -Wextra -Werror -std=c11
INCLUDES  := -I$(ROOT)/include \
             -I$(ROOT)/bootloader \
             -I$(ROOT)/kernel \
             -I$(PQC_DIR)/include \
             -I$(ADAPTER)

# ML-DSA verify + host sign/keygen are in the same translation unit:
# mldsa_sign.c includes mldsa.c with BBP_PQC_ENABLE_SIGN. Do not also compile
# mldsa.c, or symbols would be defined twice. ed25519_sign.c follows the same
# pattern for ed25519.c.
PQC_SRC := $(PQC_DIR)/src/sha3.c \
           $(PQC_DIR)/src/pqc_meta.c \
           $(PQC_DIR)/src/mldsa_sign.c \
           $(PQC_DIR)/src/envelope.c \
           $(PQC_DIR)/src/envelope_sign.c \
           $(PQC_DIR)/src/ed25519_sign.c \
           $(PQC_DIR)/src/sha512.c
PROOF_SRC :=
SOURCES := harness.c $(PROOF_SRC) \
           $(ROOT)/bootloader/bbp_build.c \
           $(ROOT)/kernel/bbp_kernel.c \
           $(ADAPTER)/bbp_pqc_adapter.c \
           $(PQC_SRC)

HEADERS := $(ROOT)/include/bbp/bbp.h \
           $(ROOT)/include/bbp/bbp_crc64.h \
           $(ROOT)/bootloader/bbp_build.h \
           $(ROOT)/kernel/bbp_kernel.h \
           $(ADAPTER)/bbp_pqc_adapter.h \
           $(PQC_DIR)/include/pqc/pqc.h \
           $(PQC_DIR)/include/pqc/envelope.h \
           $(PQC_DIR)/include/pqc/mldsa.h \
           $(PQC_DIR)/include/pqc/mldsa_sign.h \
           $(PQC_DIR)/include/pqc/ed25519.h

.PHONY: all check scaffold-check test test-hosted clean

all: $(TARGET)

check: test

# The repository-wide ports gate builds every port against the frozen core.
# This proof is hosted-only, so its scaffold check builds the real harness
# without executing it; test-hosted runs it.
scaffold-check: $(TARGET)

test-hosted: test

test: $(TARGET)
	./$(TARGET)

$(TARGET): $(SOURCES) $(HEADERS)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(INCLUDES) $(WARNFLAGS) $(OPTFLAGS) $(SOURCES) -o $@

clean:
	rm -rf $(BUILD_DIR)