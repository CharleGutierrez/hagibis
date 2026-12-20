#!/usr/bin/env bash
# Hardened C/Mojo FFI builder enforcing -D_FORTIFY_SOURCE=3, stack protection,
# overflow safety, and optional Address/UBSan sanitizers (`HGB_ENABLE_SAN=1`).
# vfat-safe: invoke via `bash scripts/build-mojo-c-hardened.sh`.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT_DIR="${HGB_MOJO_OUT_DIR:-${HOME}/.local/lib}"
LIB_NAME="${HGB_MOJO_C_LIB_NAME:-libhgb_mojo_governor.so}"
mkdir -p "$OUT_DIR"

HARDEN_FLAGS=(
    -O2
    -D_FORTIFY_SOURCE=3
    -fstack-protector-strong
    -fno-strict-overflow
    -Wall
    -Wextra
    -Werror
    -Wno-unused-parameter
    -Wl,-z,relro,-z,now
)

if [[ "${HGB_ENABLE_SAN:-0}" == "1" ]]; then
    HARDEN_FLAGS+=(-fsanitize=address,undefined -fno-omit-frame-pointer -g)
fi

zig cc -shared -fPIC "${HARDEN_FLAGS[@]}" \
    -o "${OUT_DIR}/${LIB_NAME}.new" \
    "${REPO_ROOT}/mojo/governor/libhgb_mojo_governor.c" \
    -lm
mv -f "${OUT_DIR}/${LIB_NAME}.new" "${OUT_DIR}/${LIB_NAME}"

echo "[OK] Built hardened ${OUT_DIR}/${LIB_NAME} (FORTIFY_SOURCE=3, RELRO+NOW)"
