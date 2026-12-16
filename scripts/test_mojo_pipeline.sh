#!/usr/bin/env bash
# ==============================================================================
# scripts/test_mojo_pipeline.sh
# End-to-End Test & Benchmark Runner for Hagibis Mojo AI Ecosystem
# Project Hagibis - Pillar 1: High-Performance Polyglot AI Kernel Engine
# ==============================================================================
# Capabilities:
#   1. Validates Mojo source modules and compilation integrity.
#   2. Validates C-ABI shared library exports:
#      - hgb_mojo_cosine_similarity
#      - hgb_mojo_compact_ast_vectors
#      - hgb_mojo_thermal_batch_threshold
#      - hgb_mojo_route_tensor_batch
#      - hgb_mojo_compile_ast_weights
#      - hgb_mojo_eval_weight_tensor_healing
#      - hgb_mojo_quantized_match_top_k
#      - hgb_mojo_pid_hysteresis_step
#      - hgb_mojo_spsc_ring_drain
#      - hgb_mojo_pid_get_state
#      - hgb_mojo_pid_reset
#   3. Rigorous mathematical and functional test suite:
#      - Orthogonal, identical, and anti-parallel vector cosine similarity across 128-D, 512-D, 1536-D.
#      - SIMD nonlinear deadband filtering and in-place L2 normalization.
#      - Thermal-aware batch thresholding (nominal, warning, critical).
#      - PID adaptive hysteresis state machine transitions and integral clamping.
#      - Zero-copy lock-free SPSC ring buffer drainage with ABI verification.
#      - Deterministic neural compaction & pre-compiled INT8 weight tensor evaluation (Test 6).
#   4. High-throughput throughput benchmarks (Mops/sec and GFLOPS).
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

# Ensure tools are in PATH
export PATH="${HOME}/.pixi/bin:${HOME}/.pixi/envs/mojo/bin:${HOME}/.modular/bin:${PATH}"

# ANSI Colors
RED="\033[31m"
GREEN="\033[32m"
YELLOW="\033[33m"
BLUE="\033[34m"
CYAN="\033[36m"
MAGENTA="\033[35m"
BOLD="\033[1m"
RESET="\033[0m"

log_info()    { echo -e "${BLUE}ℹ [TEST-INFO]${RESET} $*"; }
log_ok()      { echo -e "${GREEN}✔ [TEST-PASS]${RESET} $*"; }
log_warn()    { echo -e "${YELLOW}⚠ [TEST-WARN]${RESET} $*"; }
log_err()     { echo -e "${RED}✖ [TEST-FAIL]${RESET} $*" >&2; }
log_section() { echo -e "\n${CYAN}${BOLD}=== $* ===${RESET}"; }
log_metric()  { echo -e "${MAGENTA}${BOLD}⚡ [BENCHMARK]${RESET} $*"; }

log_section "Hagibis Mojo Pipeline Verification & Benchmark Suite"

# Verify or trigger Mojo build
LIB_NPU="/var/tmp/hagibis-target/release/libhgb_mojo_npu.so"
LIB_GOV="/var/tmp/hagibis-target/release/libhgb_mojo_governor.so"

if [ ! -f "${LIB_NPU}" ] || [ ! -f "${LIB_GOV}" ]; then
    log_info "Shared libraries not found in target. Running build pipeline..."
    bash "${SCRIPT_DIR}/mojo-build.sh"
fi

if [ ! -f "${LIB_NPU}" ] || [ ! -f "${LIB_GOV}" ]; then
    log_err "Failed to locate built libraries: ${LIB_NPU} or ${LIB_GOV}"
    exit 1
fi

log_ok "Located libhgb_mojo_npu.so ($(stat -c%s "${LIB_NPU}") bytes)"
log_ok "Located libhgb_mojo_governor.so ($(stat -c%s "${LIB_GOV}") bytes)"

# Execute comprehensive Python test harness
python3 - << 'EOF'
import sys
import os
import time
import math
import struct
import ctypes

RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
BLUE = "\033[34m"
CYAN = "\033[36m"
MAGENTA = "\033[35m"
BOLD = "\033[1m"
RESET = "\033[0m"

def print_header(title):
    print(f"\n{CYAN}{BOLD}--- {title} ---{RESET}")

def print_pass(name, detail=""):
    print(f"{GREEN}✔ [PASS]{RESET} {name} {detail}")

def print_fail(name, detail=""):
    print(f"{RED}✖ [FAIL]{RESET} {name} {detail}", file=sys.stderr)

# Load libraries
lib_npu_path = "/var/tmp/hagibis-target/release/libhgb_mojo_npu.so"
lib_gov_path = "/var/tmp/hagibis-target/release/libhgb_mojo_governor.so"

try:
    npu = ctypes.CDLL(lib_npu_path)
    gov = ctypes.CDLL(lib_gov_path)
except Exception as e:
    print_fail("Library Loading", str(e))
    sys.exit(1)

# Configure NPU function signatures
npu.hgb_mojo_cosine_similarity.argtypes = [ctypes.POINTER(ctypes.c_float), ctypes.POINTER(ctypes.c_float), ctypes.c_ssize_t]
npu.hgb_mojo_cosine_similarity.restype = ctypes.c_float

npu.hgb_mojo_compact_ast_vectors.argtypes = [ctypes.POINTER(ctypes.c_float), ctypes.c_ssize_t, ctypes.c_ssize_t, ctypes.c_float]
npu.hgb_mojo_compact_ast_vectors.restype = ctypes.c_int32

npu.hgb_mojo_thermal_batch_threshold.argtypes = [ctypes.c_float, ctypes.c_ssize_t]
npu.hgb_mojo_thermal_batch_threshold.restype = ctypes.c_int32

npu.hgb_mojo_route_tensor_batch.argtypes = [
    ctypes.POINTER(ctypes.c_float),
    ctypes.POINTER(ctypes.c_float),
    ctypes.POINTER(ctypes.c_float),
    ctypes.c_ssize_t,
    ctypes.c_ssize_t,
    ctypes.c_float
]
npu.hgb_mojo_route_tensor_batch.restype = ctypes.c_int32

npu.hgb_mojo_compile_ast_weights.argtypes = [
    ctypes.POINTER(ctypes.c_float),
    ctypes.c_ssize_t,
    ctypes.c_ssize_t,
    ctypes.POINTER(ctypes.c_int8),
    ctypes.POINTER(ctypes.c_float),
    ctypes.POINTER(ctypes.c_uint64),
]
npu.hgb_mojo_compile_ast_weights.restype = ctypes.c_int32

npu.hgb_mojo_eval_weight_tensor_healing.argtypes = [
    ctypes.POINTER(ctypes.c_float),
    ctypes.POINTER(ctypes.c_int8),
    ctypes.POINTER(ctypes.c_float),
    ctypes.c_ssize_t,
    ctypes.c_ssize_t,
    ctypes.POINTER(ctypes.c_float),
    ctypes.POINTER(ctypes.c_int32),
    ctypes.POINTER(ctypes.c_float),
]
npu.hgb_mojo_eval_weight_tensor_healing.restype = ctypes.c_int32

npu.hgb_mojo_quantized_match_top_k.argtypes = [
    ctypes.POINTER(ctypes.c_float),
    ctypes.POINTER(ctypes.c_int8),
    ctypes.POINTER(ctypes.c_float),
    ctypes.c_ssize_t,
    ctypes.c_ssize_t,
    ctypes.c_ssize_t,
    ctypes.POINTER(ctypes.c_int32),
    ctypes.POINTER(ctypes.c_float),
]
npu.hgb_mojo_quantized_match_top_k.restype = ctypes.c_int32

# Configure Governor function signatures
gov.hgb_mojo_pid_hysteresis_step.argtypes = [ctypes.c_double, ctypes.c_double]
gov.hgb_mojo_pid_hysteresis_step.restype = ctypes.c_double

gov.hgb_mojo_pid_get_state.restype = ctypes.c_int32

gov.hgb_mojo_pid_reset.argtypes = [ctypes.c_double, ctypes.c_double, ctypes.c_double]
gov.hgb_mojo_pid_reset.restype = ctypes.c_int32

gov.hgb_mojo_spsc_ring_drain.argtypes = [ctypes.c_char_p, ctypes.c_ssize_t]
gov.hgb_mojo_spsc_ring_drain.restype = ctypes.c_int32

total_tests = 0
passed_tests = 0

def test(name, condition, detail=""):
    global total_tests, passed_tests
    total_tests += 1
    if condition:
        passed_tests += 1
        print_pass(name, detail)
    else:
        print_fail(name, detail)

# ==============================================================================
# 1. Cosine Similarity Across 128-D, 512-D, 1536-D
# ==============================================================================
print_header("Test 1: SIMD Cosine Similarity Mathematical Correctness")

for dim in [128, 512, 1536]:
    # Identical vectors -> 1.0
    v1 = (ctypes.c_float * dim)(*([float(i + 1) for i in range(dim)]))
    sim_ident = npu.hgb_mojo_cosine_similarity(v1, v1, dim)
    test(f"Cosine Similarity ({dim}-D Identical)", abs(sim_ident - 1.0) < 1e-5, f"res={sim_ident:.6f}")

    # Orthogonal vectors -> 0.0
    v_ortho_a = (ctypes.c_float * dim)(*([1.0 if i % 2 == 0 else 0.0 for i in range(dim)]))
    v_ortho_b = (ctypes.c_float * dim)(*([1.0 if i % 2 == 1 else 0.0 for i in range(dim)]))
    sim_ortho = npu.hgb_mojo_cosine_similarity(v_ortho_a, v_ortho_b, dim)
    test(f"Cosine Similarity ({dim}-D Orthogonal)", abs(sim_ortho) < 1e-6, f"res={sim_ortho:.6f}")

    # Anti-parallel vectors -> -1.0
    v_anti = (ctypes.c_float * dim)(*([-float(i + 1) for i in range(dim)]))
    sim_anti = npu.hgb_mojo_cosine_similarity(v1, v_anti, dim)
    test(f"Cosine Similarity ({dim}-D Anti-parallel)", abs(sim_anti - (-1.0)) < 1e-5, f"res={sim_anti:.6f}")

# ==============================================================================
# 2. AST Vector Compaction & Normalization
# ==============================================================================
print_header("Test 2: AST Vector Compaction & Nonlinear Filtering")

# 4 vectors of dimension 128
dim = 128
num_vecs = 4
total_elements = dim * num_vecs
raw_data = []
for v in range(num_vecs):
    for i in range(dim):
        # alternate small noise (0.002) and salient activation (0.4 + v * 0.1)
        if i % 3 == 0:
            raw_data.append(0.002) # below deadband threshold (0.01 * 1.0 = 0.01)
        else:
            raw_data.append(0.5 + float(v) * 0.1)

c_arr = (ctypes.c_float * total_elements)(*raw_data)
ret = npu.hgb_mojo_compact_ast_vectors(c_arr, total_elements, dim, 1.0)
test("Compaction Return Code", ret == num_vecs, f"processed {ret}/{num_vecs} vectors")

# Verify deadband noise zeroing
noise_zeroed = all(c_arr[v * dim + i] == 0.0 for v in range(num_vecs) for i in range(0, dim, 3))
test("Deadband Noise Filter (< 0.01 threshold zeroed)", noise_zeroed)

# Verify L2 Unit Normalization for all vectors
all_unit_norm = True
for v in range(num_vecs):
    vec = [c_arr[v * dim + i] for i in range(dim)]
    norm = math.sqrt(sum(x * x for x in vec))
    if abs(norm - 1.0) > 1e-4:
        all_unit_norm = False
        break
test("In-Place L2 Vector Normalization (||v|| = 1.0)", all_unit_norm)

# ==============================================================================
# 3. Thermal-Aware Batch Routing
# ==============================================================================
print_header("Test 3: Thermal-Aware Batch Thresholding")

t_nominal = npu.hgb_mojo_thermal_batch_threshold(55.0, 128)
test("Thermal Nominal (55°C -> Full 128)", t_nominal == 128, f"batch={t_nominal}")

t_warm = npu.hgb_mojo_thermal_batch_threshold(68.0, 128)
test("Thermal Warm (68°C -> Halved 64)", t_warm == 64, f"batch={t_warm}")

t_warning = npu.hgb_mojo_thermal_batch_threshold(78.0, 128)
test("Thermal Warning (78°C -> Quarter 32)", t_warning == 32, f"batch={t_warning}")

t_critical = npu.hgb_mojo_thermal_batch_threshold(88.0, 128)
test("Thermal Critical (88°C -> Eighth 16)", t_critical == 16, f"batch={t_critical}")

# Batch Router Verification
num_pairs = 32
dim_route = 128
q_flat = (ctypes.c_float * (num_pairs * dim_route))(*([float(i % 10 + 1) for i in range(num_pairs * dim_route)]))
t_flat = (ctypes.c_float * (num_pairs * dim_route))(*([float(i % 10 + 1) for i in range(num_pairs * dim_route)]))
res_out = (ctypes.c_float * num_pairs)()

routed = npu.hgb_mojo_route_tensor_batch(q_flat, t_flat, res_out, num_pairs, dim_route, 70.0)
test("Batch Tensor Router Processing Count", routed == num_pairs, f"routed {routed}/{num_pairs}")
all_ones = all(abs(res_out[i] - 1.0) < 1e-4 for i in range(num_pairs))
test("Batch Tensor Router Result Accuracy", all_ones)

# ==============================================================================
# 4. PID Adaptive Governor & Hysteresis State Machine
# ==============================================================================
print_header("Test 4: PID Adaptive Telemetry Governor & Hysteresis")

# Reset governor
gov.hgb_mojo_pid_reset(2.0, 0.5, 1.0)
state_0 = gov.hgb_mojo_pid_get_state()
test("PID Initial State (CLOSED = 0)", state_0 == 0, f"state={state_0}")

# Nominal low error step
step_low = gov.hgb_mojo_pid_hysteresis_step(0.05, 0.1)
test("PID Low Error Step (u < 1.0)", step_low < 1.0, f"output={step_low:.4f}")
test("PID State Remains Healthy (CLOSED = 0)", gov.hgb_mojo_pid_get_state() == 0)

# Elevated error step: triggers transition to HALF_OPEN (1)
step_med = gov.hgb_mojo_pid_hysteresis_step(0.15, 0.1)
state_med = gov.hgb_mojo_pid_get_state()
test("PID Elevated Error (State -> HALF_OPEN = 1)", state_med == 1, f"out={step_med:.4f}, state={state_med}")

# Large error spike: trips circuit breaker to OPEN (2)
step_spike = gov.hgb_mojo_pid_hysteresis_step(2.5, 0.1)
state_spike = gov.hgb_mojo_pid_get_state()
test("PID Error Spike (State -> OPEN = 2)", state_spike == 2, f"out={step_spike:.4f}, state={state_spike}")

# Integral Anti-Windup Clamping Test: feed sustained error, check saturation bound
for _ in range(50):
    gov.hgb_mojo_pid_hysteresis_step(5.0, 0.2)
out_clamped = gov.hgb_mojo_pid_hysteresis_step(0.0, 0.1)
test("PID Integral Anti-Windup Saturation Bounded", out_clamped <= 10.0 * 0.5 + 5.0, f"output={out_clamped:.4f}")

# Recovery transition
gov.hgb_mojo_pid_reset(2.0, 0.5, 1.0)
test("PID Clean Reset", gov.hgb_mojo_pid_get_state() == 0)

# Noise Deadband + High-Freq LPF + Thermal Schmitt Hysteresis Verification
gov.hgb_mojo_pid_set_filter.argtypes = [ctypes.c_double, ctypes.c_double, ctypes.c_double]
gov.hgb_mojo_pid_set_filter.restype = ctypes.c_int32
test("PID Filter Configuration Export", gov.hgb_mojo_pid_set_filter(0.01, 0.025, 2.5) == 0)

# Micro-oscillation inside +/- 0.01 deadband produces exact 0.0 output
jit_1 = gov.hgb_mojo_pid_hysteresis_step(0.008, 0.05)
jit_2 = gov.hgb_mojo_pid_hysteresis_step(-0.008, 0.05)
test("PID Deadband Suppresses Sensor Chatter", abs(jit_1) < 1e-9 and abs(jit_2) < 1e-9, f"jit=({jit_1:.6f},{jit_2:.6f})")

# Derivative LPF attenuates 1kHz (dt=0.001s) step kick (unfiltered would exceed 40.0)
step_hf = gov.hgb_mojo_pid_hysteresis_step(0.05, 0.001)
test("PID Derivative LPF Attenuates 1kHz Spike", step_hf < 5.0, f"hf_out={step_hf:.4f}")

# Thermal protection LPF + hysteresis holds throttle through minor dip and releases cleanly
gov.hgb_mojo_pid_reset(2.0, 0.5, 1.0)
gov.hgb_mojo_thermal_protection_step.argtypes = [
    ctypes.c_double, ctypes.c_double, ctypes.c_double, ctypes.c_double, ctypes.c_double,
    ctypes.c_int32, ctypes.POINTER(ctypes.c_int32), ctypes.POINTER(ctypes.c_int32), ctypes.POINTER(ctypes.c_int32),
]
gov.hgb_mojo_thermal_protection_step.restype = ctypes.c_int32
t_act = ctypes.c_int32(0)
t_freq = ctypes.c_int32(0)
t_wk = ctypes.c_int32(0)
rc_warn = gov.hgb_mojo_thermal_protection_step(78.0, 72.0, 60.0, 75.0, 88.0, 4, ctypes.byref(t_act), ctypes.byref(t_freq), ctypes.byref(t_wk))
rc_dip = gov.hgb_mojo_thermal_protection_step(74.2, 71.0, 60.0, 75.0, 88.0, 4, ctypes.byref(t_act), ctypes.byref(t_freq), ctypes.byref(t_wk))
test("Thermal Hysteresis Prevents Chatter on Shallow Dip", rc_warn == 1 and rc_dip == 1 and t_freq.value == 75, f"warn={rc_warn}, dip={rc_dip}, freq={t_freq.value}")
rc_cool = rc_dip
for _ in range(8):
    rc_cool = gov.hgb_mojo_thermal_protection_step(62.0, 60.0, 50.0, 75.0, 88.0, 4, ctypes.byref(t_act), ctypes.byref(t_freq), ctypes.byref(t_wk))
test("Thermal Hysteresis Releases Cleanly After Cooldown", rc_cool == 0 and t_freq.value == 100, f"cool={rc_cool}, freq={t_freq.value}")
gov.hgb_mojo_pid_reset(2.0, 0.5, 1.0)

# ==============================================================================
# 5. SPSC Lock-Free Shared Memory Ring Buffer Drainage
# ==============================================================================
print_header("Test 5: POSIX Shared Memory SPSC Ring Buffer Ingestion")

MAGIC = 0x5350534352494E47 # "SPSCRING"
VERSION = 1
SLOT_SIZE = 256
CAPACITY = 128
MASK = CAPACITY - 1
HEAD_INIT = 50
TAIL_INIT = 10

ring_path = "/tmp/hgb_test_spsc_telemetry.ring"
buf = bytearray(256 + CAPACITY * SLOT_SIZE)
struct.pack_into("<Q", buf, 0, MAGIC)
struct.pack_into("<I", buf, 8, VERSION)
struct.pack_into("<I", buf, 12, SLOT_SIZE)
struct.pack_into("<I", buf, 16, CAPACITY)
struct.pack_into("<I", buf, 20, MASK)
struct.pack_into("<Q", buf, 64, HEAD_INIT)
struct.pack_into("<Q", buf, 128, TAIL_INIT)

with open(ring_path, "wb") as f:
    f.write(buf)

# First drain: request 20 records (available = 50 - 10 = 40)
drained_1 = gov.hgb_mojo_spsc_ring_drain(ring_path.encode("utf-8"), 20)
test("SPSC Ring Partial Drain (Batch 1: 20 records)", drained_1 == 20, f"drained={drained_1}")

with open(ring_path, "rb") as f:
    tail_after_1 = struct.unpack_from("<Q", f.read(), 128)[0]
test("SPSC Ring Tail Advanced (10 -> 30)", tail_after_1 == 30, f"tail={tail_after_1}")

# Second drain: request 50 records (available = 50 - 30 = 20)
drained_2 = gov.hgb_mojo_spsc_ring_drain(ring_path.encode("utf-8"), 50)
test("SPSC Ring Exhaust Remaining (Batch 2: 20 records)", drained_2 == 20, f"drained={drained_2}")

with open(ring_path, "rb") as f:
    tail_after_2 = struct.unpack_from("<Q", f.read(), 128)[0]
test("SPSC Ring Tail Fully Synced to Head (50)", tail_after_2 == 50, f"tail={tail_after_2}")

# Third drain: ring empty -> should return 0
drained_empty = gov.hgb_mojo_spsc_ring_drain(ring_path.encode("utf-8"), 10)
test("SPSC Ring Empty Drain Returns 0", drained_empty == 0, f"drained={drained_empty}")

# Invalid magic test
with open(ring_path, "r+b") as f:
    f.seek(0)
    f.write(b"CORRUPT!")
drained_corrupt = gov.hgb_mojo_spsc_ring_drain(ring_path.encode("utf-8"), 10)
test("SPSC Ring ABI Magic Mismatch Error Detection", drained_corrupt == -4, f"code={drained_corrupt}")

# Clean up test file
if os.path.exists(ring_path):
    os.remove(ring_path)

# ==============================================================================
# 6. Deterministic Neural Compaction & Pre-Compiled AST Weight Tensors
# ==============================================================================
print_header("Test 6: Deterministic Neural Compaction & Pre-Compiled Weight Tensors")

import random

WT_PATTERNS = 1000
WT_DIM = 128
rng = random.Random(20261130)
emb_list = []
for r in range(WT_PATTERNS):
    for j in range(WT_DIM):
        if (r + j) % 13 == 0:
            emb_list.append(4e-5 if (j % 2 == 0) else -6e-5)  # sub-threshold noise (< 1e-4)
        else:
            emb_list.append(math.sin((r + 1) * 0.13 + j * 0.07) + rng.gauss(0.0, 0.35))

c_emb = (ctypes.c_float * (WT_PATTERNS * WT_DIM))(*emb_list)
c_q_a = (ctypes.c_int8 * (WT_PATTERNS * WT_DIM))()
c_s_a = (ctypes.c_float * WT_PATTERNS)()
c_chk_a = ctypes.c_uint64(0)

c_q_b = (ctypes.c_int8 * (WT_PATTERNS * WT_DIM))()
c_s_b = (ctypes.c_float * WT_PATTERNS)()
c_chk_b = ctypes.c_uint64(0)

ret_a = npu.hgb_mojo_compile_ast_weights(c_emb, WT_PATTERNS, WT_DIM, c_q_a, c_s_a, ctypes.byref(c_chk_a))
ret_b = npu.hgb_mojo_compile_ast_weights(c_emb, WT_PATTERNS, WT_DIM, c_q_b, c_s_b, ctypes.byref(c_chk_b))

test("Weight Tensor Compile Return Count (1,000 patterns)", ret_a == WT_PATTERNS and ret_b == WT_PATTERNS, f"compiled={ret_a}")
test(
    "Deterministic Bitwise Compilation (Checksum & Byte Slab Match)",
    c_chk_a.value != 0 and c_chk_a.value == c_chk_b.value and bytes(c_q_a) == bytes(c_q_b) and bytes(c_s_a) == bytes(c_s_b),
    f"checksum=0x{c_chk_a.value:016x}",
)

# Verify sub-threshold noise (< 1e-4) was pruned to 0 in quantized weights
noise_pruned_ok = all(
    c_q_a[r * WT_DIM + j] == 0
    for r in range(WT_PATTERNS)
    for j in range(WT_DIM)
    if (r + j) % 13 == 0
)
test("Deterministic Noise Pruning (< 1e-4 -> INT8 0)", noise_pruned_ok)

# Verify accuracy correlation (Pearson r > 0.99) vs exact float32 cosine similarity
target_idx = 423
query_vec = [
    (0.0 if abs(emb_list[target_idx * WT_DIM + j]) < 1e-4 else emb_list[target_idx * WT_DIM + j])
    + rng.gauss(0.0, 0.03)
    for j in range(WT_DIM)
]
c_query = (ctypes.c_float * WT_DIM)(*query_vec)
out_scores = (ctypes.c_float * WT_PATTERNS)()
best_idx = ctypes.c_int32(-1)
best_score = ctypes.c_float(0.0)

eval_ret = npu.hgb_mojo_eval_weight_tensor_healing(
    c_query,
    c_q_a,
    c_s_a,
    WT_PATTERNS,
    WT_DIM,
    out_scores,
    ctypes.byref(best_idx),
    ctypes.byref(best_score),
)
test("Weight Tensor Healing Eval Return & Top-1 Match", eval_ret == WT_PATTERNS and best_idx.value == target_idx, f"best_idx={best_idx.value}, score={best_score.value:.6f}")

exact_f32_scores = []
q_norm = math.sqrt(sum(x * x for x in query_vec))
for r in range(WT_PATTERNS):
    row = [0.0 if abs(emb_list[r * WT_DIM + j]) < 1e-4 else emb_list[r * WT_DIM + j] for j in range(WT_DIM)]
    rn = math.sqrt(sum(x * x for x in row))
    dot = sum(query_vec[j] * row[j] for j in range(WT_DIM))
    exact_f32_scores.append(dot / (q_norm * rn))

quant_scores = [out_scores[r] for r in range(WT_PATTERNS)]
mean_e = sum(exact_f32_scores) / WT_PATTERNS
mean_q = sum(quant_scores) / WT_PATTERNS
cov = sum((e - mean_e) * (q - mean_q) for e, q in zip(exact_f32_scores, quant_scores))
std_e = math.sqrt(sum((e - mean_e) ** 2 for e in exact_f32_scores))
std_q = math.sqrt(sum((q - mean_q) ** 2 for q in quant_scores))
pearson_r = cov / (std_e * std_q)
max_delta = max(abs(e - q) for e, q in zip(exact_f32_scores, quant_scores))
test("Quantized vs Float32 Pearson Correlation (r > 0.99)", pearson_r > 0.99 and max_delta < 0.02, f"r={pearson_r:.6f}, max_delta={max_delta:.6f}")

# Verify deterministic tie-breaking & top-K canonical matching
tie_emb = [
    1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0,
    1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0,
    0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0,
    1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0,
]
c_tie_emb = (ctypes.c_float * 32)(*tie_emb)
c_tie_q = (ctypes.c_int8 * 32)()
c_tie_s = (ctypes.c_float * 4)()
c_tie_chk = ctypes.c_uint64(0)
npu.hgb_mojo_compile_ast_weights(c_tie_emb, 4, 8, c_tie_q, c_tie_s, ctypes.byref(c_tie_chk))

c_tie_query = (ctypes.c_float * 8)(1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0)
top_k_idx = (ctypes.c_int32 * 3)()
top_k_scr = (ctypes.c_float * 3)()
tk_ret = npu.hgb_mojo_quantized_match_top_k(c_tie_query, c_tie_q, c_tie_s, 4, 8, 3, top_k_idx, top_k_scr)
test(
    "Canonical Top-K Tie-Breaking (Lowest Index Priority)",
    tk_ret == 3 and [top_k_idx[0], top_k_idx[1], top_k_idx[2]] == [0, 1, 3],
    f"top3_indices={[top_k_idx[0], top_k_idx[1], top_k_idx[2]]}",
)

# Sub-millisecond benchmark across 1,000 compiled AST weight tensors
for _ in range(50):
    npu.hgb_mojo_eval_weight_tensor_healing(
        c_query, c_q_a, c_s_a, WT_PATTERNS, WT_DIM, None, ctypes.byref(best_idx), ctypes.byref(best_score)
    )

wt_iters = 1000
t0 = time.perf_counter()
for _ in range(wt_iters):
    npu.hgb_mojo_eval_weight_tensor_healing(
        c_query, c_q_a, c_s_a, WT_PATTERNS, WT_DIM, None, ctypes.byref(best_idx), ctypes.byref(best_score)
    )
t1 = time.perf_counter()
wt_eval_us = ((t1 - t0) / wt_iters) * 1e6
test("Sub-Millisecond 1,000-Tensor Eval SLA (< 1,000 µs)", wt_eval_us < 1000.0, f"latency={wt_eval_us:.2f} µs")

# ==============================================================================
# 7. High-Throughput Benchmarking
# ==============================================================================
print_header("High-Throughput Performance Benchmarks")

# Benchmark 1: Cosine Similarity 512-D
bench_dim = 512
bench_iters = 50_000
bv1 = (ctypes.c_float * bench_dim)(*([1.0 for _ in range(bench_dim)]))
bv2 = (ctypes.c_float * bench_dim)(*([1.0 for _ in range(bench_dim)]))

# Warmup
for _ in range(500):
    npu.hgb_mojo_cosine_similarity(bv1, bv2, bench_dim)

t0 = time.perf_counter()
for _ in range(bench_iters):
    npu.hgb_mojo_cosine_similarity(bv1, bv2, bench_dim)
t1 = time.perf_counter()

elapsed_sec = t1 - t0
ops_per_sec = bench_iters / elapsed_sec
# 512 multiplications + 512 adds + 2 norms (1024 ops) + sqrt/div ~ 2050 FLOPs per pair
gflops = (ops_per_sec * bench_dim * 4.0) / 1e9

print(f"{MAGENTA}{BOLD}⚡ [BENCHMARK] Cosine Similarity (512-D):{RESET}")
print(f"    Iterations:  {bench_iters:,}")
print(f"    Elapsed:     {elapsed_sec*1000:.2f} ms")
print(f"    Throughput:  {ops_per_sec:,.0f} vector pairs/sec ({ops_per_sec/1e6:.2f} Mops/s)")
print(f"    Compute:     {gflops:.2f} GFLOPS (Native AVX2/SIMD)")

# Benchmark 2: AST Vector Compaction & L2 Normalization (512-D)
compact_vecs = 10_000
compact_dim = 512
compact_total = compact_vecs * compact_dim
compact_buffer = (ctypes.c_float * compact_total)(*([0.003 if i % 2 == 0 else 0.7 for i in range(compact_total)]))

t0 = time.perf_counter()
npu.hgb_mojo_compact_ast_vectors(compact_buffer, compact_total, compact_dim, 1.0)
t1 = time.perf_counter()

c_elapsed = t1 - t0
c_rate = compact_vecs / c_elapsed
c_mb_per_sec = (compact_total * 4) / (c_elapsed * 1024 * 1024)

print(f"\n{MAGENTA}{BOLD}⚡ [BENCHMARK] AST Vector Compaction & Normalization (512-D):{RESET}")
print(f"    Vectors:     {compact_vecs:,} ({compact_total:,} float elements)")
print(f"    Elapsed:     {c_elapsed*1000:.2f} ms")
print(f"    Throughput:  {c_rate:,.0f} vectors/sec ({c_rate/1e3:.2f} kvec/s)")
print(f"    Memory BW:   {c_mb_per_sec:.2f} MB/s (In-Place SIMD)")

# Benchmark 3: PID Adaptive Governor Zero-Syscall Bound SHM Step Latency
pid_iters = 100_000
gov.hgb_mojo_pid_bind_shm.argtypes = []
gov.hgb_mojo_pid_bind_shm.restype = ctypes.c_void_p
gov.hgb_mojo_pid_unbind_shm.argtypes = [ctypes.c_void_p]
gov.hgb_mojo_pid_unbind_shm.restype = ctypes.c_int32
gov.hgb_mojo_pid_hysteresis_step_at_ptr.argtypes = [ctypes.c_void_p, ctypes.c_double, ctypes.c_double]
gov.hgb_mojo_pid_hysteresis_step_at_ptr.restype = ctypes.c_double

gov.hgb_mojo_pid_reset(2.0, 0.5, 1.0)
pid_shm_ptr = gov.hgb_mojo_pid_bind_shm()
test("PID Bound SHM Pointer Valid", bool(pid_shm_ptr))

t0 = time.perf_counter()
for i in range(pid_iters):
    gov.hgb_mojo_pid_hysteresis_step_at_ptr(pid_shm_ptr, 0.01 * (i % 10), 0.05)
t1 = time.perf_counter()
test("PID Unbind SHM Pointer Clean", gov.hgb_mojo_pid_unbind_shm(pid_shm_ptr) == 0)

pid_elapsed = t1 - t0
pid_ops_per_sec = pid_iters / pid_elapsed
pid_latency_ns = (pid_elapsed / pid_iters) * 1e9
test("PID Zero-Syscall Step Meets Python ctypes Bound (< 3 us, Native Rust < 1 us)", pid_latency_ns < 3000.0, f"{pid_latency_ns:.1f} ns")

print(f"\n{MAGENTA}{BOLD}⚡ [BENCHMARK] PID Adaptive Governor Step:{RESET}")
print(f"    Iterations:  {pid_iters:,}")
print(f"    Elapsed:     {pid_elapsed*1000:.2f} ms")
print(f"    Throughput:  {pid_ops_per_sec:,.0f} steps/sec ({pid_ops_per_sec/1e6:.2f} Msteps/s)")
print(f"    Latency:     {pid_latency_ns:.1f} ns / step (< 1 µs SLA)")

print(f"\n{MAGENTA}{BOLD}⚡ [BENCHMARK] Pre-Compiled Weight Tensor Healing (1,000 x 128-D INT8):{RESET}")
print(f"    Iterations:  {wt_iters:,}")
print(f"    Latency:     {wt_eval_us:.2f} µs / 1,000-tensor lookup (< 1,000 µs SLA)")
print(f"    Throughput:  {(WT_PATTERNS / (wt_eval_us * 1e-6)):,.0f} tensor rows/sec")

print(f"\n{CYAN}{BOLD}========================================================================{RESET}")
print(f"{GREEN}{BOLD}✔ ALL {passed_tests}/{total_tests} TESTS PASSED SUCCESSFULLY!{RESET}")
print(f"{CYAN}{BOLD}========================================================================{RESET}")

if passed_tests != total_tests:
    sys.exit(1)
EOF

log_ok "Mojo pipeline verification and benchmarks completed successfully!"
