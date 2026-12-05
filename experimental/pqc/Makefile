# SPDX-License-Identifier: BSD-3-Clause
# Sovereign PQC library: public standards, authorial implementations.

HOSTCC ?= cc
HOSTFLAGS ?= -Wall -Wextra -Werror -std=c11 -O2 -g
CPPFLAGS ?= -Iinclude
BUILD ?= build

API_TEST := tests/api_smoke.c
SHA3_TEST := tests/sha3_test.c
SHA512_TEST := tests/sha512_test.c
MLDSA_TEST := tests/mldsa_test.c
MLDSA_SIGN_TEST := tests/mldsa_sign_test.c
ED25519_TEST := tests/ed25519_test.c
ENVELOPE_TEST := tests/envelope_test.c
MUTATION_TEST := tests/envelope_mutation_test.c
ADAPTER_TEST := ../../adapters/pqc_bbp/test_adapter.c
ADAPTER_SRC := ../../adapters/pqc_bbp/bbp_pqc_adapter.c

COMMON_SRC := src/sha3.c src/pqc_meta.c
VERIFY_SRC := src/mldsa.c src/envelope.c src/ed25519.c
SIGN_SRC := src/mldsa_sign.c src/envelope_sign.c src/ed25519_sign.c src/sha512.c
ENVELOPE_SRC := src/mldsa_sign.c src/sha3.c src/pqc_meta.c src/envelope.c \
	src/envelope_sign.c src/ed25519_sign.c src/sha512.c

.PHONY: all check clean

all: check

check: $(BUILD)/api_smoke $(BUILD)/sha3_test $(BUILD)/sha512_test \
       $(BUILD)/mldsa_test $(BUILD)/mldsa_sign_test $(BUILD)/ed25519_test \
       $(BUILD)/envelope_test $(BUILD)/mutation_test $(BUILD)/adapter_test
	$(BUILD)/api_smoke
	$(BUILD)/sha3_test
	$(BUILD)/sha512_test
	$(BUILD)/mldsa_test
	$(BUILD)/mldsa_sign_test
	$(BUILD)/ed25519_test
	$(BUILD)/envelope_test
	$(BUILD)/mutation_test
	$(BUILD)/adapter_test

$(BUILD)/api_smoke: src/pqc_meta.c $(API_TEST) include/pqc/pqc.h include/pqc/mldsa.h include/pqc/mldsa_sign.h
	@mkdir -p $(BUILD)
	$(HOSTCC) $(HOSTFLAGS) $(CPPFLAGS) src/pqc_meta.c $(API_TEST) -o $@

$(BUILD)/sha3_test: src/sha3.c $(SHA3_TEST) include/pqc/sha3.h
	@mkdir -p $(BUILD)
	$(HOSTCC) $(HOSTFLAGS) $(CPPFLAGS) src/sha3.c $(SHA3_TEST) -o $@

$(BUILD)/sha512_test: src/sha512.c $(SHA512_TEST) include/pqc/sha512.h
	@mkdir -p $(BUILD)
	$(HOSTCC) $(HOSTFLAGS) $(CPPFLAGS) src/sha512.c $(SHA512_TEST) -o $@

$(BUILD)/mldsa_test: src/mldsa.c src/sha3.c src/pqc_meta.c $(MLDSA_TEST) include/pqc/mldsa.h include/pqc/sha3.h src/mldsa_internal.h src/mldsa_zetas.h
	@mkdir -p $(BUILD)
	$(HOSTCC) $(HOSTFLAGS) $(CPPFLAGS) src/mldsa.c src/sha3.c src/pqc_meta.c $(MLDSA_TEST) -o $@

$(BUILD)/mldsa_sign_test: src/mldsa_sign.c src/sha3.c src/pqc_meta.c $(MLDSA_SIGN_TEST) include/pqc/mldsa_sign.h src/mldsa_sign_impl.inc tests/mldsa_sign_vectors.h
	@mkdir -p $(BUILD)
	$(HOSTCC) $(HOSTFLAGS) $(CPPFLAGS) src/mldsa_sign.c src/sha3.c src/pqc_meta.c $(MLDSA_SIGN_TEST) -o $@

$(BUILD)/ed25519_test: src/ed25519.c src/ed25519_sign.c src/sha512.c src/pqc_meta.c $(ED25519_TEST) include/pqc/ed25519.h include/pqc/sha512.h
	@mkdir -p $(BUILD)
	$(HOSTCC) $(HOSTFLAGS) $(CPPFLAGS) src/ed25519_sign.c src/sha512.c src/pqc_meta.c $(ED25519_TEST) -o $@

$(BUILD)/envelope_test: src/mldsa_sign.c src/ed25519.c $(COMMON_SRC) $(ENVELOPE_SRC) $(ENVELOPE_TEST) include/pqc/envelope.h include/pqc/mldsa_sign.h include/pqc/ed25519.h
	@mkdir -p $(BUILD)
	$(HOSTCC) $(HOSTFLAGS) $(CPPFLAGS) $(ENVELOPE_SRC) $(ENVELOPE_TEST) -o $@

$(BUILD)/adapter_test: $(ENVELOPE_SRC) src/ed25519.c $(ADAPTER_SRC) $(ADAPTER_TEST) include/pqc/envelope.h
	@mkdir -p $(BUILD)
	$(HOSTCC) $(HOSTFLAGS) $(CPPFLAGS) -I../../adapters/pqc_bbp $(ENVELOPE_SRC) $(ADAPTER_SRC) $(ADAPTER_TEST) -o $@

$(BUILD)/mutation_test: $(ENVELOPE_SRC) src/ed25519.c $(MUTATION_TEST) include/pqc/envelope.h include/pqc/mldsa_sign.h
	@mkdir -p $(BUILD)
	$(HOSTCC) $(HOSTFLAGS) $(CPPFLAGS) $(ENVELOPE_SRC) $(MUTATION_TEST) -o $@

clean:
	rm -rf $(BUILD)