#!/usr/bin/env bash
# Power-User Shell Helper Pack for Hagibis v2.0.0 (vfat-safe!)
# Usage: source /media/toshiba/Lexar/hagibis/scripts/hgb_poweruser_recipes.sh

export HGB_REPO="${HGB_REPO:-/media/toshiba/Lexar/hagibis}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/var/tmp/hagibis-lexar-target}"
export PYTHONDONTWRITEBYTECODE=1

hgb_check() {
    python3 "${HGB_REPO}/scripts/workshop_check.py" "$@"
}

hgb_forensics() {
    python3 "${HGB_REPO}/scripts/hgb_forensics_bundle.py" "$@"
}

hgb_parity() {
    PYTHONPATH="${HGB_REPO}" python3 -c \
        "from integrations.unified_sandbox_policy import verify_cross_runtime_parity as v; r=v(); print(r); raise SystemExit(0 if r.ok else 1)"
}

hgb_deleted_libs() {
    local pid
    pid="$(pgrep -x hgbd || true)"
    if [[ -z "${pid}" ]]; then
        echo "hgbd is not running"
        return 1
    fi
    grep 'libhgb_mojo.*(deleted)' "/proc/${pid}/maps" || echo "[OK] Zero deleted libhgb_mojo mappings in hgbd (PID ${pid})"
}

hgb_ports() {
    ss -tlnp | grep -E ':(8084|8085|8970|8998)\b' || echo "No Hagibis listeners detected"
}

hgb_services() {
    systemctl --user status hgbd.service hgb-otel-sink.service hagibis.service --no-pager
}

hgb_build_c_safe() {
    HGB_MOJO_C_LIB_NAME="libhgb_mojo_governor_c.so" bash "${HGB_REPO}/scripts/build-mojo-c-hardened.sh"
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    echo "Hagibis v2.0.0 Power-User Shell Recipes (source this file to load helpers):"
    echo "  hgb_check [--run-tests|--json]"
    echo "  hgb_forensics [--markdown|--out path.json]"
    echo "  hgb_parity | hgb_deleted_libs | hgb_ports | hgb_services | hgb_build_c_safe"
fi
