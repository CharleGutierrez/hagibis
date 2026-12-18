#!/usr/bin/env bash
# ==============================================================================
# scripts/mojo-build.sh
# Autonomous Mojo AI Kernel & Governance Shared Library Build Automation
# Project Hagibis - Pillar 1: High-Performance Polyglot AI Kernel Engine
# ==============================================================================
# Outputs:
#   - /var/tmp/hagibis-target/release/libhgb_mojo_npu.so
#   - /var/tmp/hagibis-target/release/libhgb_mojo_governor.so
#   - /home/toshiba/hagibis/target/release/libhgb_mojo_npu.so
#   - /home/toshiba/hagibis/target/release/libhgb_mojo_governor.so
#
# Sources:
#   - mojo/kernels/npu_tensor_router.mojo
#   - mojo/kernels/ast_vector_compact.mojo
#   - mojo/kernels/ast_weight_compiler.mojo
#   - mojo/governance/pid_adaptive_governor.mojo
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
MOJO_DIR="${WORKSPACE_DIR}/mojo"

# Ensure tools are in PATH
export PATH="${HOME}/.pixi/bin:${HOME}/.pixi/envs/mojo/bin:${HOME}/.modular/bin:${PATH}"
if [ -z "${MODULAR_HOME:-}" ] && [ -d "${HOME}/.pixi/envs/mojo/share/max" ]; then
    export MODULAR_HOME="${HOME}/.pixi/envs/mojo/share/max"
fi

TARGET_DIR="${CARGO_TARGET_DIR:-/var/tmp/hagibis-target}/release"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --target-dir)
            TARGET_DIR="$2"
            shift 2
            ;;
        -h|--help)
            echo "Usage: $0 [--target-dir <DIR>]"
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            shift
            ;;
    esac
done

# ANSI Colors
RED="\033[31m"
GREEN="\033[32m"
YELLOW="\033[33m"
BLUE="\033[34m"
CYAN="\033[36m"
BOLD="\033[1m"
RESET="\033[0m"

log_info()    { echo -e "${BLUE}ℹ [MOJO-BUILD]${RESET} $*"; }
log_ok()      { echo -e "${GREEN}✔ [MOJO-BUILD]${RESET} $*"; }
log_warn()    { echo -e "${YELLOW}⚠ [MOJO-BUILD]${RESET} $*"; }
log_err()     { echo -e "${RED}✖ [MOJO-BUILD]${RESET} $*" >&2; }
log_section() { echo -e "\n${CYAN}${BOLD}=== $* ===${RESET}"; }

log_section "Hagibis Mojo AI Kernel & Governor Build Automation"

# Detect Mojo Compiler
MOJO_BIN=""
if command -v mojo >/dev/null 2>&1; then
    MOJO_BIN="$(command -v mojo)"
elif [ -x "${HOME}/.pixi/bin/mojo" ]; then
    MOJO_BIN="${HOME}/.pixi/bin/mojo"
elif [ -x "${HOME}/.pixi/envs/mojo/bin/mojo" ]; then
    MOJO_BIN="${HOME}/.pixi/envs/mojo/bin/mojo"
elif [ -x "${HOME}/.modular/bin/mojo" ]; then
    MOJO_BIN="${HOME}/.modular/bin/mojo"
fi

if [ -n "${MOJO_BIN}" ]; then
    log_ok "Found Modular Mojo Compiler: ${MOJO_BIN} ($("${MOJO_BIN}" --version 2>&1 | head -n 1))"
else
    log_err "Mojo compiler not found in PATH or standard installation prefixes."
    exit 1
fi

BUILD_TMP="$(mktemp -d -t hgb_mojo_build_XXXXXX)"
trap 'rm -rf "${BUILD_TMP}"' EXIT

NPU_SRC="${MOJO_DIR}/kernels/npu_tensor_router.mojo"
AST_WEIGHTS_SRC="${MOJO_DIR}/kernels/ast_weight_compiler.mojo"
GOV_SRC="${MOJO_DIR}/governance/pid_adaptive_governor.mojo"
ARROW_SRC="${MOJO_DIR}/ipc/arrow_flatbuffers_bridge.mojo"
POWER_APEX_SRC="${MOJO_DIR}/kernels/power_apex_bridge_kernel.mojo"
HDV_SRC="${MOJO_DIR}/kernels/hdv_associative_memory.mojo"
NPU_C_SRC="${MOJO_DIR}/npu/libhgb_mojo_npu.c"

if [ ! -f "${NPU_SRC}" ]; then
    log_err "NPU tensor router source missing at: ${NPU_SRC}"
    exit 1
fi

if [ ! -f "${GOV_SRC}" ]; then
    log_err "PID adaptive governor source missing at: ${GOV_SRC}"
    exit 1
fi

# ------------------------------------------------------------------------------
# 1. Compile libhgb_mojo_npu.so
# ------------------------------------------------------------------------------
log_section "Compiling libhgb_mojo_npu.so"
TMP_NPU_SO="${BUILD_TMP}/libhgb_mojo_npu.so"

"${MOJO_BIN}" build \
    -I "${MOJO_DIR}" \
    --optimization-level 3 \
    --emit shared-lib \
    -o "${TMP_NPU_SO}" \
    "${NPU_SRC}"

if [ ! -f "${TMP_NPU_SO}" ] || [ ! -s "${TMP_NPU_SO}" ]; then
    log_err "Failed to produce libhgb_mojo_npu.so"
    exit 1
fi
log_ok "Successfully compiled libhgb_mojo_npu.so ($(stat -c%s "${TMP_NPU_SO}") bytes)"

# ------------------------------------------------------------------------------
# 2. Compile libhgb_mojo_governor.so
# ------------------------------------------------------------------------------
log_section "Compiling libhgb_mojo_governor.so"
TMP_GOV_SO="${BUILD_TMP}/libhgb_mojo_governor.so"

"${MOJO_BIN}" build \
    -I "${MOJO_DIR}" \
    --optimization-level 3 \
    --emit shared-lib \
    -o "${TMP_GOV_SO}" \
    "${GOV_SRC}"

if [ ! -f "${TMP_GOV_SO}" ] || [ ! -s "${TMP_GOV_SO}" ]; then
    log_err "Failed to produce libhgb_mojo_governor.so"
    exit 1
fi
log_ok "Successfully compiled libhgb_mojo_governor.so ($(stat -c%s "${TMP_GOV_SO}") bytes)"

TMP_ARROW_SO="${BUILD_TMP}/libhgb_mojo_arrow_ipc.so"
if [ -f "${ARROW_SRC}" ]; then
    log_section "Compiling libhgb_mojo_arrow_ipc.so"
    "${MOJO_BIN}" build \
        -I "${MOJO_DIR}" \
        --optimization-level 3 \
        --emit shared-lib \
        -o "${TMP_ARROW_SO}" \
        "${ARROW_SRC}"
    if [ ! -f "${TMP_ARROW_SO}" ] || [ ! -s "${TMP_ARROW_SO}" ]; then
        log_err "Failed to produce libhgb_mojo_arrow_ipc.so"
        exit 1
    fi
    log_ok "Successfully compiled libhgb_mojo_arrow_ipc.so ($(stat -c%s "${TMP_ARROW_SO}") bytes)"
fi

TMP_AST_SO="${BUILD_TMP}/libhgb_mojo_ast_weights.so"
if [ -f "${AST_WEIGHTS_SRC}" ]; then
    log_section "Compiling libhgb_mojo_ast_weights.so"
    "${MOJO_BIN}" build \
        -I "${MOJO_DIR}" \
        --optimization-level 3 \
        --emit shared-lib \
        -o "${TMP_AST_SO}" \
        "${AST_WEIGHTS_SRC}"
    if [ ! -f "${TMP_AST_SO}" ] || [ ! -s "${TMP_AST_SO}" ]; then
        log_err "Failed to produce libhgb_mojo_ast_weights.so"
        exit 1
    fi
    log_ok "Successfully compiled libhgb_mojo_ast_weights.so ($(stat -c%s "${TMP_AST_SO}") bytes)"
fi

TMP_POWER_APEX_SO="${BUILD_TMP}/libhgb_mojo_power_apex.so"
if [ -f "${POWER_APEX_SRC}" ]; then
    log_section "Compiling libhgb_mojo_power_apex.so"
    "${MOJO_BIN}" build \
        -I "${MOJO_DIR}" \
        --optimization-level 3 \
        --emit shared-lib \
        -o "${TMP_POWER_APEX_SO}" \
        "${POWER_APEX_SRC}"
    if [ ! -f "${TMP_POWER_APEX_SO}" ] || [ ! -s "${TMP_POWER_APEX_SO}" ]; then
        log_err "Failed to produce libhgb_mojo_power_apex.so"
        exit 1
    fi
    log_ok "Successfully compiled libhgb_mojo_power_apex.so ($(stat -c%s "${TMP_POWER_APEX_SO}") bytes)"
fi

TMP_NPU_C_SO="${BUILD_TMP}/libhgb_mojo_npu_c.so"
if [ -f "${NPU_C_SRC}" ]; then
    log_section "Compiling libhgb_mojo_npu_c.so (CUDA/ROCm/NPU/AVX2 C-FFI)"
    CC_BIN="$(command -v gcc 2>/dev/null || command -v clang 2>/dev/null || command -v cc 2>/dev/null || true)"
    if [ -n "${CC_BIN}" ]; then
        "${CC_BIN}" -O3 -mavx2 -mfma -fPIC -shared -Wall -Wextra -Werror \
            -I "${MOJO_DIR}/include" "${NPU_C_SRC}" -o "${TMP_NPU_C_SO}" -ldl -lm
        log_ok "Successfully compiled libhgb_mojo_npu_c.so ($(stat -c%s "${TMP_NPU_C_SO}") bytes)"
    else
        log_warn "No C compiler found; skipping libhgb_mojo_npu_c.so"
    fi
fi

TMP_HDV_SO="${BUILD_TMP}/libhgb_mojo_hdv.so"
if [ -f "${HDV_SRC}" ]; then
    log_section "Compiling libhgb_mojo_hdv.so (SIMD Hyper-Dimensional Memory)"
    "${MOJO_BIN}" build \
        -I "${MOJO_DIR}" \
        --optimization-level 3 \
        --emit shared-lib \
        -o "${TMP_HDV_SO}" \
        "${HDV_SRC}"
    if [ ! -f "${TMP_HDV_SO}" ] || [ ! -s "${TMP_HDV_SO}" ]; then
        log_err "Failed to produce libhgb_mojo_hdv.so"
        exit 1
    fi
    log_ok "Successfully compiled libhgb_mojo_hdv.so ($(stat -c%s "${TMP_HDV_SO}") bytes)"
fi

# ------------------------------------------------------------------------------
# 3. Distribute to target directories
# ------------------------------------------------------------------------------
DEST_DIRS=(
    "${TARGET_DIR}"
    "/var/tmp/hagibis-lexar-target/release"
    "${HOME}/.local/lib"
    "${HOME}/.cargo/bin"
    "/var/tmp/hagibis-target/release"
    "/home/toshiba/hagibis/target/release"
    "${WORKSPACE_DIR}/target/release"
)

log_section "Distributing Libraries to Target Locations"
for dest in "${DEST_DIRS[@]}"; do
    mkdir -p "${dest}" 2>/dev/null || true
    if [ -d "${dest}" ] && [ -w "${dest}" ]; then
        cp -f "${TMP_NPU_SO}" "${dest}/libhgb_mojo_npu.so"
        cp -f "${TMP_GOV_SO}" "${dest}/libhgb_mojo_governor.so"
        chmod 755 "${dest}/libhgb_mojo_npu.so" "${dest}/libhgb_mojo_governor.so"
        if [ -f "${TMP_ARROW_SO}" ]; then
            cp -f "${TMP_ARROW_SO}" "${dest}/libhgb_mojo_arrow_ipc.so"
            chmod 755 "${dest}/libhgb_mojo_arrow_ipc.so"
        fi
        if [ -f "${TMP_AST_SO}" ]; then
            cp -f "${TMP_AST_SO}" "${dest}/libhgb_mojo_ast_weights.so"
            chmod 755 "${dest}/libhgb_mojo_ast_weights.so"
        fi
        if [ -f "${TMP_POWER_APEX_SO}" ]; then
            cp -f "${TMP_POWER_APEX_SO}" "${dest}/libhgb_mojo_power_apex.so"
            chmod 755 "${dest}/libhgb_mojo_power_apex.so"
        fi
        if [ -f "${TMP_NPU_C_SO}" ]; then
            cp -f "${TMP_NPU_C_SO}" "${dest}/libhgb_mojo_npu_c.so"
            chmod 755 "${dest}/libhgb_mojo_npu_c.so"
        fi
        if [ -f "${TMP_HDV_SO}" ]; then
            cp -f "${TMP_HDV_SO}" "${dest}/libhgb_mojo_hdv.so"
            chmod 755 "${dest}/libhgb_mojo_hdv.so"
        fi
        log_ok "Installed into: ${dest}"
    else
        log_warn "Target directory unwritable or inaccessible: ${dest}"
    fi
done

# ------------------------------------------------------------------------------
# 4. Verify C-ABI symbols
# ------------------------------------------------------------------------------
log_section "Validating Exported C-ABI Symbols via Python FFI"
HGB_MOJO_VERIFY_DIR="${TARGET_DIR}" python3 - <<'EOF'
import ctypes
import os
import sys

verification_targets = []
for cand in (
    os.environ.get("HGB_MOJO_VERIFY_DIR", ""),
    os.path.expanduser("~/.local/lib"),
    "/var/tmp/hagibis-lexar-target/release",
    "/var/tmp/hagibis-target/release",
    "/home/toshiba/hagibis/target/release",
):
    if cand and os.path.isdir(cand) and cand not in verification_targets:
        verification_targets.append(cand)

all_ok = True
for target in verification_targets:
    npu_so = f"{target}/libhgb_mojo_npu.so"
    gov_so = f"{target}/libhgb_mojo_governor.so"
    
    try:
        npu = ctypes.CDLL(npu_so)
        assert hasattr(npu, "hgb_mojo_cosine_similarity"), "Missing hgb_mojo_cosine_similarity"
        assert hasattr(npu, "hgb_mojo_compact_ast_vectors"), "Missing hgb_mojo_compact_ast_vectors"
        assert hasattr(npu, "hgb_mojo_thermal_batch_threshold"), "Missing hgb_mojo_thermal_batch_threshold"
        assert hasattr(npu, "hgb_mojo_route_tensor_batch"), "Missing hgb_mojo_route_tensor_batch"
        assert hasattr(npu, "hgb_mojo_route_tensor_watts_optimal"), "Missing hgb_mojo_route_tensor_watts_optimal"
        assert hasattr(npu, "hgb_mojo_stream_storage_shm_cosine"), "Missing hgb_mojo_stream_storage_shm_cosine"
        assert hasattr(npu, "hgb_mojo_compile_ast_weights"), "Missing hgb_mojo_compile_ast_weights"
        assert hasattr(npu, "hgb_mojo_eval_weight_tensor_healing"), "Missing hgb_mojo_eval_weight_tensor_healing"
        assert hasattr(npu, "hgb_mojo_quantized_match_top_k"), "Missing hgb_mojo_quantized_match_top_k"
        assert hasattr(npu, "hgb_mojo_ast_weights_verify_checksum"), "Missing hgb_mojo_ast_weights_verify_checksum"
        assert hasattr(npu, "hgb_mojo_npu_route_cognitive_fabric_zero_copy"), "Missing hgb_mojo_npu_route_cognitive_fabric_zero_copy"
        
        gov = ctypes.CDLL(gov_so)
        assert hasattr(gov, "hgb_mojo_pid_hysteresis_step"), "Missing hgb_mojo_pid_hysteresis_step"
        assert hasattr(gov, "hgb_mojo_balance_heterogeneous_tensor"), "Missing hgb_mojo_balance_heterogeneous_tensor"
        assert hasattr(gov, "hgb_mojo_spsc_ring_drain"), "Missing hgb_mojo_spsc_ring_drain"
        assert hasattr(gov, "hgb_mojo_pid_get_state"), "Missing hgb_mojo_pid_get_state"
        assert hasattr(gov, "hgb_mojo_pid_reset"), "Missing hgb_mojo_pid_reset"
        assert hasattr(gov, "hgb_mojo_security_anomaly_step"), "Missing hgb_mojo_security_anomaly_step"
        assert hasattr(gov, "hgb_mojo_model_hotswap_governor_step"), "Missing hgb_mojo_model_hotswap_governor_step"
        assert hasattr(gov, "hgb_mojo_deadlock_watchdog_step"), "Missing hgb_mojo_deadlock_watchdog_step"
        assert hasattr(gov, "hgb_mojo_neural_causal_homeostatic_init"), "Missing hgb_mojo_neural_causal_homeostatic_init"
        assert hasattr(gov, "hgb_mojo_neural_causal_homeostatic_step"), "Missing hgb_mojo_neural_causal_homeostatic_step"
        ast_so = f"{target}/libhgb_mojo_ast_weights.so"
        ast_lib = ctypes.CDLL(ast_so)
        assert hasattr(ast_lib, "hgb_mojo_ast_weights_compile_mmap_v2"), "Missing hgb_mojo_ast_weights_compile_mmap_v2"
        assert hasattr(ast_lib, "hgb_mojo_ast_weights_attach_mmap_v2"), "Missing hgb_mojo_ast_weights_attach_mmap_v2"
        assert hasattr(ast_lib, "hgb_mojo_ast_weights_compile_int4_packed"), "Missing hgb_mojo_ast_weights_compile_int4_packed"
        assert hasattr(ast_lib, "hgb_mojo_eval_int4_packed_cosine"), "Missing hgb_mojo_eval_int4_packed_cosine"
        assert hasattr(ast_lib, "hgb_mojo_autopoietic_profile_to_ast_mutation"), "Missing hgb_mojo_autopoietic_profile_to_ast_mutation"
        assert hasattr(ast_lib, "hgb_mojo_ast_weights_mutate_online"), "Missing hgb_mojo_ast_weights_mutate_online"
        arrow_so = f"{target}/libhgb_mojo_arrow_ipc.so"
        arrow = ctypes.CDLL(arrow_so)
        assert hasattr(arrow, "hgb_mojo_arrow_cosine_batch"), "Missing hgb_mojo_arrow_cosine_batch"
        assert hasattr(arrow, "hgb_mojo_arrow_int8_dequant_dot"), "Missing hgb_mojo_arrow_int8_dequant_dot"
        assert hasattr(arrow, "hgb_mojo_flatbuf_verify_and_sum_f32"), "Missing hgb_mojo_flatbuf_verify_and_sum_f32"
        assert hasattr(arrow, "hgb_mojo_arrow_ring_init"), "Missing hgb_mojo_arrow_ring_init"
        assert hasattr(arrow, "hgb_mojo_arrow_ring_push_f32"), "Missing hgb_mojo_arrow_ring_push_f32"
        assert hasattr(arrow, "hgb_mojo_arrow_ring_pop_cosine"), "Missing hgb_mojo_arrow_ring_pop_cosine"
        assert hasattr(arrow, "hgb_mojo_arrow_multimodal_ring_init"), "Missing hgb_mojo_arrow_multimodal_ring_init"
        assert hasattr(arrow, "hgb_mojo_arrow_multimodal_push_video_u8"), "Missing hgb_mojo_arrow_multimodal_push_video_u8"
        assert hasattr(arrow, "hgb_mojo_arrow_multimodal_push_audio_f32"), "Missing hgb_mojo_arrow_multimodal_push_audio_f32"
        assert hasattr(arrow, "hgb_mojo_arrow_multimodal_pop_npu_batch"), "Missing hgb_mojo_arrow_multimodal_pop_npu_batch"
        assert hasattr(arrow, "hgb_mojo_cognitive_fabric_init"), "Missing hgb_mojo_cognitive_fabric_init"
        assert hasattr(arrow, "hgb_mojo_cognitive_fabric_ingest_otel_f32"), "Missing hgb_mojo_cognitive_fabric_ingest_otel_f32"
        assert hasattr(arrow, "hgb_mojo_cognitive_fabric_bind_slot_arrow"), "Missing hgb_mojo_cognitive_fabric_bind_slot_arrow"
        power_apex_so = f"{target}/libhgb_mojo_power_apex.so"
        pa = ctypes.CDLL(power_apex_so)
        assert hasattr(pa, "hgb_mojo_apex_fibonacci_backoff_ms"), "Missing hgb_mojo_apex_fibonacci_backoff_ms"
        assert hasattr(pa, "hgb_mojo_apex_batch_latency_stats"), "Missing hgb_mojo_apex_batch_latency_stats"
        assert hasattr(pa, "hgb_mojo_apex_partition_health_score"), "Missing hgb_mojo_apex_partition_health_score"
        npu_c_so = f"{target}/libhgb_mojo_npu_c.so"
        if os.path.isfile(npu_c_so):
            npu_c = ctypes.CDLL(npu_c_so)
            assert hasattr(npu_c, "hgb_mojo_probe_accelerator_backends"), "Missing hgb_mojo_probe_accelerator_backends"
            assert hasattr(npu_c, "hgb_mojo_dispatch_tensor_arrow_shm"), "Missing hgb_mojo_dispatch_tensor_arrow_shm"
            assert hasattr(npu_c, "hgb_mojo_canonical_abi_cosine_zero_copy"), "Missing hgb_mojo_canonical_abi_cosine_zero_copy"
        hdv_so = f"{target}/libhgb_mojo_hdv.so"
        if os.path.isfile(hdv_so):
            hdv = ctypes.CDLL(hdv_so)
            assert hasattr(hdv, "hgb_mojo_hdv_xor_bind"), "Missing hgb_mojo_hdv_xor_bind"
            assert hasattr(hdv, "hgb_mojo_hdv_permute_shift"), "Missing hgb_mojo_hdv_permute_shift"
            assert hasattr(hdv, "hgb_mojo_hdv_bundle_majority"), "Missing hgb_mojo_hdv_bundle_majority"
            assert hasattr(hdv, "hgb_mojo_hdv_associative_lookup"), "Missing hgb_mojo_hdv_associative_lookup"
            assert hasattr(hdv, "hgb_mojo_hdv_holographic_triple_bind"), "Missing hgb_mojo_hdv_holographic_triple_bind"
            assert hasattr(hdv, "hgb_mojo_hdv_holographic_unbind_object"), "Missing hgb_mojo_hdv_holographic_unbind_object"
            assert hasattr(hdv, "hgb_mojo_hdv_zeroslop_semantic_prune"), "Missing hgb_mojo_hdv_zeroslop_semantic_prune"
        print(f"✔ [C-ABI OK] All symbols verified in {target}")
    except Exception as err:
        print(f"✖ [C-ABI FAIL] Verification failure in {target}: {err}", file=sys.stderr)
        all_ok = False

if not all_ok:
    sys.exit(1)
EOF

log_ok "All Mojo shared libraries compiled and verified successfully!"
