#!/usr/bin/env bash
# ==============================================================================
# scripts/continuous-pgo-heal-pipeline.sh
# Integrated Continuous Build, Zero-Slop Sanitization, Autopoietic Healing,
# Security Audit, and PGO/BOLT Optimization Loop.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_ROOT="$(cd "$SCRIPT_DIR/.." 2>/dev/null && pwd || pwd)"
cd "$WORKSPACE_ROOT"

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/var/tmp/hagibis-lexar-target}"
CHECK_ONLY=false
WITH_PGO_BUILD=false
SANITIZE_TARGET=""

while [ $# -gt 0 ]; do
    case "$1" in
        --check-only)
            CHECK_ONLY=true
            shift
            ;;
        --with-pgo-build)
            WITH_PGO_BUILD=true
            shift
            ;;
        --sanitize-file)
            SANITIZE_TARGET="${2:-}"
            shift 2
            ;;
        --help|-h)
            cat <<EOF
Usage: continuous-pgo-heal-pipeline.sh [OPTIONS]
  --check-only           Run hygiene, sanitization, eBPF/security audit, and PGO advisor checks
  --with-pgo-build       Execute full PGO/BOLT build pass for hgb, hgbd, hgb-otel, hgb-wasm-kernel
  --sanitize-file PATH   Sanitize & validate a source file via unslop_sanitize.py + atomic backup
EOF
            exit 0
            ;;
        *)
            shift
            ;;
    esac
done

echo "=== [1/5] Zero-Slop Sanitization & AST Hygiene ==="
if [ -n "$SANITIZE_TARGET" ] && [ -f "$SANITIZE_TARGET" ]; then
    local_man=$(bash "$SCRIPT_DIR/circuit-breaker-governor.sh" atomic-backup "$SANITIZE_TARGET" "pre_sanitize")
    tmp_out="${SANITIZE_TARGET}.unslop.tmp"
    report_json=$(python3 "$SCRIPT_DIR/unslop_sanitize.py" --mode auto -i "$SANITIZE_TARGET" -o "$tmp_out" --cache-db "${WORKSPACE_ROOT}/.hgb/zeroslop_cache.db" --json)
    ast_ok=$(python3 -c "import json,sys; print(json.loads(sys.argv[1]).get('ast_syntax_valid', False))" "$report_json")
    if [ "$ast_ok" = "True" ] && [ -s "$tmp_out" ]; then
        mv -f "$tmp_out" "$SANITIZE_TARGET"
        echo "✔ Sanitized $SANITIZE_TARGET (atomic backup: $local_man)"
    else
        rm -f "$tmp_out"
        bash "$SCRIPT_DIR/circuit-breaker-governor.sh" atomic-rollback "$local_man" "unslop_ast_invalid"
        exit 1
    fi
else
    python3 - <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, "scripts")
from unslop_sanitize import sanitize_text

probe = "Sure! Here is the code:\n```rust\npub fn add(a: i32, b: i32) -> i32 { a + b }\n```\nHope this helps!"
rep = sanitize_text(probe, mode="rust")
assert rep.ast_syntax_valid and "Hope this helps" not in rep.sanitized_code
print(f"✔ Unslop engine healthy (tokens_saved={rep.tokens_saved}, blake3={rep.blake3_digest[:12]}...)")
PY
fi

echo "=== [2/5] Mojo Kernels & Heterogeneous FFI Check ==="
bash "$SCRIPT_DIR/mojo-build.sh" --target-dir "${CARGO_TARGET_DIR}/release" | tail -n 8

echo "=== [3/5] Kernel eBPF, LSM & Seccomp Sandbox Integrity ==="
bash "$SCRIPT_DIR/security-integrity-check.sh" --json | tail -n 12

echo "=== [4/5] Autopoietic Compiler Healer & Circuit Breaker Gate ==="
if [ "$CHECK_ONLY" = true ]; then
    bash "$SCRIPT_DIR/autonomous-compiler-healer.sh" --dry-run --demo | tail -n 8
else
    bash "$SCRIPT_DIR/circuit-breaker-governor.sh" --test | tail -n 8
    bash "$SCRIPT_DIR/chaos-ci-runner.sh" --mode all | tail -n 10
fi

echo "=== [5/5] Predictive PGO / BOLT Optimizer ==="
if [ "$WITH_PGO_BUILD" = true ]; then
    HGB_LOCK_CARGO_BUILD_JOBS=true CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}" OMP_NUM_THREADS=1 RAYON_NUM_THREADS=1 CARGO_TARGET_DIR="$CARGO_TARGET_DIR" \
        bash "$SCRIPT_DIR/pgo-bolt-optimize.sh" all --ci --verify
else
    bash "$SCRIPT_DIR/pgo-bolt-optimize.sh" --status --json
fi
echo "✔ Continuous Sanitize-Heal-PGO Pipeline completed cleanly."
