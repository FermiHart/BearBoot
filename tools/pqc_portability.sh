#!/bin/sh
# Compile the sovereign PQC sources as freestanding objects for additional
# ISAs. This is compile evidence only; it does not claim an OS boot or a
# physical-hardware run.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CLANG=${CLANG:-clang}
OUT=${1:-$ROOT/build/pqc-portability}
COMPAT=$ROOT/ports/linux01/compat

if ! command -v "$CLANG" >/dev/null 2>&1; then
    echo "clang unavailable; PQC cross-ISA compile skipped"
    exit 0
fi

for target in i386 aarch64 riscv64; do
    mkdir -p "$OUT/$target"
    for source in sha3 sha512 mldsa ed25519 envelope pqc_meta \
                  mldsa_sign ed25519_sign envelope_sign; do
        "$CLANG" --target="$target-linux-gnu" -O2 -ffreestanding \
            -fno-builtin -fno-stack-protector -Wall -Wextra -Werror \
            -std=c11 -nostdinc -I "$COMPAT" -I "$ROOT/crypto/pqc/include" \
            -c "$ROOT/crypto/pqc/src/$source.c" \
            -o "$OUT/$target/$source.o"
    done
    "$CLANG" --target="$target-linux-gnu" -O2 -ffreestanding \
        -fno-builtin -fno-stack-protector -Wall -Wextra -Werror \
        -std=c11 -nostdinc -I "$COMPAT" -I "$ROOT/crypto/pqc/include" \
        -I "$ROOT/adapters/pqc_bbp" \
        -c "$ROOT/adapters/pqc_bbp/bbp_pqc_adapter.c" \
        -o "$OUT/$target/bbp_pqc_adapter.o"
done

echo "PQC clang freestanding i386/AArch64/RV64: PASS"