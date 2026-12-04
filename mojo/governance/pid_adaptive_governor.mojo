# ==============================================================================
# pid_adaptive_governor.mojo - Telemetry Governor with PID Adaptive Hysteresis & SPSC Ring
# Project Hagibis - Pillar 3: Observability & Autonomous System Governance
# ==============================================================================
# Capabilities:
#   1. PID Adaptive Governor: Kp=2.0, Ki=0.5, Kd=1.0 with integral anti-windup clamping.
#   2. Adaptive hysteresis state machine:
#      - 0: CLOSED (normal operations, low error)
#      - 1: HALF_OPEN (probing probation state)
#      - 2: OPEN (circuit tripped, throttling active)
#      - 3: RECOVERY (stabilizing after trip)
#   3. Zero-Copy SPSC Lock-Free Ring Buffer Ingestion (POSIX Shared Memory ABI).
#   4. Vectorized SIMD MPSC Batch Reduction & Holt-EWMA Open-Loop Stall Governor.
#   5. Clean C-ABI exports:
#      - hgb_mojo_pid_hysteresis_step
#      - hgb_mojo_spsc_ring_drain
#      - hgb_mojo_pid_get_state
#      - hgb_mojo_pid_reset
#      - hgb_mojo_mpsc_simd_batch_reduce
#      - hgb_mojo_mpsc_simd_pid_govern
#      - hgb_mojo_governor_version
#      - hgb_mojo_neural_pid_predict_500ms
#      - hgb_mojo_neural_pid_step
# ==============================================================================

from std.memory import Pointer
from std.ffi import c_char, external_call
from std.math import abs, min, max, exp, tanh, fma

comptime ImmOrigin = ImmUntrackedOrigin
comptime MutOrigin = MutUntrackedOrigin
comptime MPSC_SIMD_LANES: Int = 4
comptime XOR_TS_MIX: UInt64 = 0x9E3779B97F4A7C15
comptime XOR_SEQ_MIX: UInt64 = 0xBF58476D1CE4E5B9

# PID Default Constants
comptime PID_MAGIC_HEADER: Float64 = 1346980913.0 # 0x50494431 'PID1'
comptime DEFAULT_KP: Float64 = 2.0
comptime DEFAULT_KI: Float64 = 0.5
comptime DEFAULT_KD: Float64 = 1.0
comptime INTEGRAL_MAX_CLAMP: Float64 = 10.0
comptime INTEGRAL_MIN_CLAMP: Float64 = -10.0

# Hagibis SPSC ABI Constants (matching crates/hgb-core/src/spsc_ring_buffer.rs)
comptime SPSC_RING_MAGIC: UInt64 = 0x5350534352494E47 # "SPSCRING"
comptime SPSC_CONTROL_HEADER_SIZE: Int64 = 256
comptime OFFSET_MAGIC: Int = 0
comptime OFFSET_VERSION: Int = 8
comptime OFFSET_SLOT_SIZE: Int = 12
comptime OFFSET_CAPACITY: Int = 16
comptime OFFSET_MASK: Int = 20
comptime OFFSET_HEAD: Int = 64
comptime OFFSET_TAIL: Int = 128
comptime OFFSET_SLOTS: Int = 256

def _get_or_init_pid_state_shm() -> Pointer[Float64, MutOrigin]:
    """Retrieves or initializes the PID governor shared memory control block."""
    var path = String("/dev/shm/hgb_mojo_governor_pid.state")
    var span = path.as_c_string_span()
    # O_RDWR (2) | O_CREAT (64) = 66, permissions 0666 = 438
    var fd = external_call["open", Int32](span.ptr(), 66, 438)
    if fd < 0:
        # Fallback to /tmp if /dev/shm is unavailable or restricted
        var fb_path = String("/tmp/hgb_mojo_governor_pid.state")
        var fb_span = fb_path.as_c_string_span()
        fd = external_call["open", Int32](fb_span.ptr(), 66, 438)
        
    _ = external_call["ftruncate", Int32](fd, 64)
    var addr = external_call["mmap", Int](0, 64, 3, 1, fd, 0) # PROT_READ|WRITE=3, MAP_SHARED=1
    _ = external_call["close", Int32](fd)
    
    var ptr = Pointer[Float64, MutOrigin](unsafe_from_address=addr)
    # Check if header is already initialized with magic
    if ptr[unsafe_offset=0] != PID_MAGIC_HEADER:
        ptr[unsafe_offset=0] = PID_MAGIC_HEADER
        ptr[unsafe_offset=1] = DEFAULT_KP
        ptr[unsafe_offset=2] = DEFAULT_KI
        ptr[unsafe_offset=3] = DEFAULT_KD
        ptr[unsafe_offset=4] = 0.0 # integral accumulator
        ptr[unsafe_offset=5] = 0.0 # previous error
        ptr[unsafe_offset=6] = 0.0 # state (0=CLOSED)
        ptr[unsafe_offset=7] = 0.0 # reserved
    return ptr

@export("hgb_mojo_pid_hysteresis_step")
def hgb_mojo_pid_hysteresis_step(current_err: Float64, dt_s: Float64) abi("C") -> Float64:
    """Executes a single PID telemetry control step with anti-windup and adaptive hysteresis.

    Args:
        current_err: Present deviation error metric (e.g. failure rate or latency spike).
        dt_s: Time delta in seconds since previous evaluation.

    Returns:
        Computed control output scalar u(t).
    """
    var ptr = _get_or_init_pid_state_shm()
    var kp = ptr[unsafe_offset=1]
    var ki = ptr[unsafe_offset=2]
    var kd = ptr[unsafe_offset=3]
    var integral = ptr[unsafe_offset=4]
    var prev_err = ptr[unsafe_offset=5]
    var cur_state = ptr[unsafe_offset=6]

    var dt = dt_s
    if dt <= 0.0:
        dt = 0.01

    # 1. Proportional Term
    var p_term = kp * current_err

    # 2. Integral Term with Anti-Windup Clamping
    integral += current_err * dt
    if integral > INTEGRAL_MAX_CLAMP:
        integral = INTEGRAL_MAX_CLAMP
    elif integral < INTEGRAL_MIN_CLAMP:
        integral = INTEGRAL_MIN_CLAMP
    var i_term = ki * integral

    # 3. Derivative Term
    var derivative = (current_err - prev_err) / dt
    var d_term = kd * derivative

    var output = p_term + i_term + d_term

    # Persist updated state
    ptr[unsafe_offset=4] = integral
    ptr[unsafe_offset=5] = current_err

    # 4. Adaptive Hysteresis State Machine
    var err_magnitude = abs(output)
    if cur_state == 0.0: # CLOSED (Healthy)
        if err_magnitude >= 2.5:
            cur_state = 2.0 # OPEN (Trip circuit)
        elif err_magnitude >= 1.0:
            cur_state = 1.0 # HALF_OPEN (Probation / probe)
    elif cur_state == 1.0: # HALF_OPEN
        if err_magnitude >= 2.5:
            cur_state = 2.0 # OPEN
        elif err_magnitude < 0.5:
            cur_state = 0.0 # CLOSED (Stabilized)
    elif cur_state == 2.0: # OPEN
        if err_magnitude < 1.5:
            cur_state = 3.0 # RECOVERY (Cooling down)
    elif cur_state == 3.0: # RECOVERY
        if err_magnitude < 0.5:
            cur_state = 0.0 # CLOSED
        elif err_magnitude >= 2.5:
            cur_state = 2.0 # OPEN (Trip back)
            
    ptr[unsafe_offset=6] = cur_state
    return output

@export("hgb_mojo_pid_get_state")
def hgb_mojo_pid_get_state() abi("C") -> Int32:
    """Returns the current governor hysteresis state (0=CLOSED, 1=HALF_OPEN, 2=OPEN, 3=RECOVERY)."""
    var ptr = _get_or_init_pid_state_shm()
    return Int32(ptr[unsafe_offset=6])

@export("hgb_mojo_pid_reset")
def hgb_mojo_pid_reset(kp: Float64, ki: Float64, kd: Float64) abi("C") -> Int32:
    """Resets the governor PID parameters and resets accumulated integral state to zero."""
    var ptr = _get_or_init_pid_state_shm()
    ptr[unsafe_offset=1] = kp if kp > 0.0 else DEFAULT_KP
    ptr[unsafe_offset=2] = ki if ki >= 0.0 else DEFAULT_KI
    ptr[unsafe_offset=3] = kd if kd >= 0.0 else DEFAULT_KD
    ptr[unsafe_offset=4] = 0.0
    ptr[unsafe_offset=5] = 0.0
    ptr[unsafe_offset=6] = 0.0
    return 0

@export("hgb_mojo_spsc_ring_drain")
def hgb_mojo_spsc_ring_drain(shm_path: Pointer[c_char, ImmOrigin], max_records: Int) abi("C") -> Int32:
    """Drains telemetry records from a POSIX shared memory SPSC lock-free ring buffer.

    Verifies the binary ABI magic signature ("SPSCRING"), checks available elements
    between head and tail, consumes up to max_records, and updates the consumer tail index.

    Args:
        shm_path: Null-terminated C string pointing to the shared memory ring buffer file.
        max_records: Maximum number of records to ingest in this invocation.

    Returns:
        Number of records successfully drained, 0 if empty, or negative error code.
    """
    if max_records <= 0:
        return 0

    # Open target shared memory ring buffer with O_RDWR (2)
    var fd = external_call["open", Int32](shm_path, 2, 0)
    if fd < 0:
        return -1 # File not found or permission denied

    # Inspect file size
    var file_size = external_call["lseek", Int64](fd, 0, 2) # SEEK_END = 2
    if file_size < SPSC_CONTROL_HEADER_SIZE:
        _ = external_call["close", Int32](fd)
        return -2 # Invalid ring buffer file size
    _ = external_call["lseek", Int64](fd, 0, 0) # SEEK_SET = 0

    var mmap_size = Int(file_size)
    var addr = external_call["mmap", Int](0, mmap_size, 3, 1, fd, 0) # PROT_READ|PROT_WRITE=3, MAP_SHARED=1
    _ = external_call["close", Int32](fd)
    if addr <= 0:
        return -3 # Memory mapping failed

    # Validate ABI Magic ("SPSCRING")
    var magic_ptr = Pointer[UInt64, MutOrigin](unsafe_from_address=addr + OFFSET_MAGIC)
    if magic_ptr[] != SPSC_RING_MAGIC:
        _ = external_call["munmap", Int32](addr, mmap_size)
        return -4 # ABI magic mismatch

    var cap_ptr = Pointer[UInt32, MutOrigin](unsafe_from_address=addr + OFFSET_CAPACITY)
    var capacity = Int(cap_ptr[])
    if capacity <= 0:
        _ = external_call["munmap", Int32](addr, mmap_size)
        return -5 # Corrupted capacity

    var head_ptr = Pointer[UInt64, MutOrigin](unsafe_from_address=addr + OFFSET_HEAD)
    var tail_ptr = Pointer[UInt64, MutOrigin](unsafe_from_address=addr + OFFSET_TAIL)

    var head = head_ptr[]
    var tail = tail_ptr[]

    if head <= tail:
        _ = external_call["munmap", Int32](addr, mmap_size)
        return 0 # Ring is currently empty

    var available = Int(head - tail)
    var to_drain = min(available, max_records)

    # Ingest records: update tail index to consume
    tail_ptr[] = tail + UInt64(to_drain)

    _ = external_call["munmap", Int32](addr, mmap_size)
    return Int32(to_drain)


struct _SimdMpscBatchStats(TrivialRegisterPassable):
    var total_sum: Float64
    var max_metric: Float64
    var min_seq: UInt64
    var max_seq: UInt64
    var max_ts_ns: UInt64
    var xor_checksum: UInt64
    var seq_gap: Bool

    def __init__(
        out self,
        total_sum: Float64,
        max_metric: Float64,
        min_seq: UInt64,
        max_seq: UInt64,
        max_ts_ns: UInt64,
        xor_checksum: UInt64,
        seq_gap: Bool,
    ):
        self.total_sum = total_sum
        self.max_metric = max_metric
        self.min_seq = min_seq
        self.max_seq = max_seq
        self.max_ts_ns = max_ts_ns
        self.xor_checksum = xor_checksum
        self.seq_gap = seq_gap


@always_inline
def _simd_mpsc_reduce_core(
    metrics_ptr: Pointer[Float64, ImmOrigin],
    timestamps_ns_ptr: Pointer[UInt64, ImmOrigin],
    seqs_ptr: Pointer[UInt64, ImmOrigin],
    count: Int,
) -> _SimdMpscBatchStats:
    """Vectorized 4-wide SIMD batch reducer over telemetry metrics, timestamps, and sequences."""
    var sum_vec = SIMD[DType.float64, MPSC_SIMD_LANES](0.0)
    var max_vec = SIMD[DType.float64, MPSC_SIMD_LANES](metrics_ptr[unsafe_offset=0])
    var min_seq_vec = SIMD[DType.uint64, MPSC_SIMD_LANES](seqs_ptr[unsafe_offset=0])
    var max_seq_vec = SIMD[DType.uint64, MPSC_SIMD_LANES](seqs_ptr[unsafe_offset=0])
    var max_ts_vec = SIMD[DType.uint64, MPSC_SIMD_LANES](timestamps_ns_ptr[unsafe_offset=0])
    var xor_vec = SIMD[DType.uint64, MPSC_SIMD_LANES](0)

    var ts_mix_vec = SIMD[DType.uint64, MPSC_SIMD_LANES](XOR_TS_MIX)
    var seq_mix_vec = SIMD[DType.uint64, MPSC_SIMD_LANES](XOR_SEQ_MIX)

    var i = 0
    while i + MPSC_SIMD_LANES <= count:
        var vm = metrics_ptr.unsafe_offset(i).unsafe_load[width=MPSC_SIMD_LANES]()
        var vt = timestamps_ns_ptr.unsafe_offset(i).unsafe_load[width=MPSC_SIMD_LANES]()
        var vs = seqs_ptr.unsafe_offset(i).unsafe_load[width=MPSC_SIMD_LANES]()

        sum_vec += vm
        max_vec = max(max_vec, vm)
        min_seq_vec = min(min_seq_vec, vs)
        max_seq_vec = max(max_seq_vec, vs)
        max_ts_vec = max(max_ts_vec, vt)

        var vm_bits = vm.to_bits().cast[DType.uint64]()
        xor_vec ^= vm_bits ^ (vt * ts_mix_vec) ^ (vs * seq_mix_vec)
        i += MPSC_SIMD_LANES

    var total_sum = sum_vec.reduce_add()
    var max_val = max_vec.reduce_max()
    var min_seq = min_seq_vec.reduce_min()
    var max_seq = max_seq_vec.reduce_max()
    var max_ts = max_ts_vec.reduce_max()
    var xor_checksum = xor_vec[0] ^ xor_vec[1] ^ xor_vec[2] ^ xor_vec[3]

    while i < count:
        var m = metrics_ptr[unsafe_offset=i]
        var t = timestamps_ns_ptr[unsafe_offset=i]
        var s = seqs_ptr[unsafe_offset=i]

        total_sum += m
        if m > max_val:
            max_val = m
        if s < min_seq:
            min_seq = s
        if s > max_seq:
            max_seq = s
        if t > max_ts:
            max_ts = t

        var m_bits = UInt64(SIMD[DType.float64, 1](m).to_bits())
        xor_checksum ^= m_bits ^ (t * XOR_TS_MIX) ^ (s * XOR_SEQ_MIX)
        i += 1

    # Detect intra-batch sequence gap or out-of-order/duplicate ticket in 4-wide SIMD
    var seq_gap = (max_seq - min_seq) != UInt64(count - 1)
    if not seq_gap and count > 1:
        var one_vec = SIMD[DType.uint64, MPSC_SIMD_LANES](1)
        var j = 1
        while j + MPSC_SIMD_LANES <= count:
            var s_cur = seqs_ptr.unsafe_offset(j).unsafe_load[width=MPSC_SIMD_LANES]()
            var s_prev = seqs_ptr.unsafe_offset(j - 1).unsafe_load[width=MPSC_SIMD_LANES]()
            var eq_mask = s_cur.eq(s_prev + one_vec)
            if not eq_mask.reduce_and():
                seq_gap = True
                break
            j += MPSC_SIMD_LANES
        while j < count and not seq_gap:
            if seqs_ptr[unsafe_offset=j] != seqs_ptr[unsafe_offset=j - 1] + 1:
                seq_gap = True
                break
            j += 1

    return _SimdMpscBatchStats(
        total_sum,
        max_val,
        min_seq,
        max_seq,
        max_ts,
        xor_checksum,
        seq_gap,
    )


@export("hgb_mojo_mpsc_simd_batch_reduce")
def hgb_mojo_mpsc_simd_batch_reduce(
    metrics_ptr: Pointer[Float64, ImmOrigin],
    timestamps_ns_ptr: Pointer[UInt64, ImmOrigin],
    seqs_ptr: Pointer[UInt64, ImmOrigin],
    count: Int,
    out_sum: Pointer[Float64, MutOrigin],
    out_max: Pointer[Float64, MutOrigin],
    out_min_seq: Pointer[UInt64, MutOrigin],
    out_max_seq: Pointer[UInt64, MutOrigin],
    out_xor_checksum: Pointer[UInt64, MutOrigin],
) abi("C") -> Int32:
    """Vectorized 4-wide SIMD telemetry batch reduction with scalar tail handling.

    Computes metric sum, maximum anomaly spike, monotonic min/max sequence bounds,
    and a 64-bit lane-reduced XOR integrity digest over metrics, timestamps, and sequences.
    """
    if count < 0:
        return -1
    if (
        Int(out_sum) == 0
        or Int(out_max) == 0
        or Int(out_min_seq) == 0
        or Int(out_max_seq) == 0
        or Int(out_xor_checksum) == 0
    ):
        return -2

    if count == 0:
        out_sum[unsafe_offset=0] = 0.0
        out_max[unsafe_offset=0] = 0.0
        out_min_seq[unsafe_offset=0] = 0
        out_max_seq[unsafe_offset=0] = 0
        out_xor_checksum[unsafe_offset=0] = 0
        return 0

    if Int(metrics_ptr) == 0 or Int(timestamps_ns_ptr) == 0 or Int(seqs_ptr) == 0:
        return -2

    var stats = _simd_mpsc_reduce_core(metrics_ptr, timestamps_ns_ptr, seqs_ptr, count)
    out_sum[unsafe_offset=0] = stats.total_sum
    out_max[unsafe_offset=0] = stats.max_metric
    out_min_seq[unsafe_offset=0] = stats.min_seq
    out_max_seq[unsafe_offset=0] = stats.max_seq
    out_xor_checksum[unsafe_offset=0] = stats.xor_checksum
    return Int32(count)


@export("hgb_mojo_mpsc_simd_pid_govern")
def hgb_mojo_mpsc_simd_pid_govern(
    metrics_ptr: Pointer[Float64, ImmOrigin],
    timestamps_ns_ptr: Pointer[UInt64, ImmOrigin],
    seqs_ptr: Pointer[UInt64, ImmOrigin],
    count: Int,
    alpha: Float64,
    beta: Float64,
    stall_timeout_ns: UInt64,
    prev_consumer_ts_ns: UInt64,
    out_ewma_level: Pointer[Float64, MutOrigin],
    out_trend: Pointer[Float64, MutOrigin],
    out_pid_output: Pointer[Float64, MutOrigin],
    out_circuit_state: Pointer[Int32, MutOrigin],
    out_stall_detected: Pointer[Int32, MutOrigin],
) abi("C") -> Int32:
    """Reduces an MPSC telemetry batch in 4-wide SIMD and executes Holt-EWMA predictive
    anti-windup PID control plus open-loop stall and sequence discontinuity guarding.
    """
    if count < 0:
        return -1
    if (
        Int(out_ewma_level) == 0
        or Int(out_trend) == 0
        or Int(out_pid_output) == 0
        or Int(out_circuit_state) == 0
        or Int(out_stall_detected) == 0
    ):
        return -2

    if count == 0:
        out_pid_output[unsafe_offset=0] = 0.0
        out_stall_detected[unsafe_offset=0] = 0
        return 0

    if Int(metrics_ptr) == 0 or Int(timestamps_ns_ptr) == 0 or Int(seqs_ptr) == 0:
        return -2

    var stats = _simd_mpsc_reduce_core(metrics_ptr, timestamps_ns_ptr, seqs_ptr, count)
    var latest_ts_ns = stats.max_ts_ns

    var time_stalled = False
    if prev_consumer_ts_ns > 0 and stall_timeout_ns > 0 and latest_ts_ns > prev_consumer_ts_ns:
        if (latest_ts_ns - prev_consumer_ts_ns) > stall_timeout_ns:
            time_stalled = True

    var stall_detected: Int32 = 1 if (time_stalled or stats.seq_gap) else 0

    var clamped_alpha = min(max(alpha, 0.001), 1.0)
    var clamped_beta = min(max(beta, 0.001), 1.0)
    var batch_mean = stats.total_sum / Float64(count)
    var batch_signal = 0.7 * batch_mean + 0.3 * stats.max_metric

    var prev_level = out_ewma_level[unsafe_offset=0]
    var prev_trend = out_trend[unsafe_offset=0]
    var prev_state = out_circuit_state[unsafe_offset=0]

    var level: Float64
    var trend: Float64
    if prev_consumer_ts_ns == 0 and prev_level == 0.0 and prev_trend == 0.0 and prev_state == 0:
        level = batch_signal
        trend = 0.0
    else:
        level = clamped_alpha * batch_signal + (1.0 - clamped_alpha) * (prev_level + prev_trend)
        trend = clamped_beta * (level - prev_level) + (1.0 - clamped_beta) * prev_trend

    var dt_s: Float64 = 0.01
    if prev_consumer_ts_ns > 0 and latest_ts_ns > prev_consumer_ts_ns:
        dt_s = min(max(Float64(latest_ts_ns - prev_consumer_ts_ns) * 1e-9, 0.001), 1.0)

    var p_term = DEFAULT_KP * level
    var integral_acc = (prev_level + level) * 0.5 * dt_s + prev_trend * dt_s
    integral_acc = min(max(integral_acc, INTEGRAL_MIN_CLAMP), INTEGRAL_MAX_CLAMP)
    var i_term = DEFAULT_KI * integral_acc
    var d_term = DEFAULT_KD * trend
    var pid_output = p_term + i_term + d_term

    if stall_detected != 0 and abs(pid_output) < 2.5:
        pid_output = 2.5 if pid_output >= 0.0 else -2.5

    var cur_state = prev_state
    var err_magnitude = abs(pid_output)
    if stall_detected != 0:
        cur_state = 2 # OPEN (Immediate trip on open-loop stall or sequence gap)
    else:
        if cur_state == 0: # CLOSED
            if err_magnitude >= 2.5:
                cur_state = 2
            elif err_magnitude >= 1.0:
                cur_state = 1
        elif cur_state == 1: # HALF_OPEN
            if err_magnitude >= 2.5:
                cur_state = 2
            elif err_magnitude < 0.5:
                cur_state = 0
        elif cur_state == 2: # OPEN
            if err_magnitude < 1.5:
                cur_state = 3 # RECOVERY
        elif cur_state == 3: # RECOVERY
            if err_magnitude < 0.5:
                cur_state = 0 # CLOSED
            elif err_magnitude >= 2.5:
                cur_state = 2 # OPEN
        else:
            cur_state = 0

    out_ewma_level[unsafe_offset=0] = level
    out_trend[unsafe_offset=0] = trend
    out_pid_output[unsafe_offset=0] = pid_output
    out_circuit_state[unsafe_offset=0] = cur_state
    out_stall_detected[unsafe_offset=0] = stall_detected
    return Int32(count)


# ==============================================================================
# 5. Embedded Predictive Sequence Neural Network (8-Unit GRU + 500ms Exhaustion Head)
# ==============================================================================

comptime NEURAL_FEATURE_DIM: Int = 6
comptime NEURAL_HIDDEN_DIM: Int = 8
comptime GOV_VERSION_LITERAL = "1.2.0-mojo-neural-pid\0"


@always_inline
def _clamp_f64(v: Float64, lo: Float64, hi: Float64) -> Float64:
    return min(max(v, lo), hi)


@always_inline
def _sigmoid_f64(v: Float64) -> Float64:
    var c = _clamp_f64(v, -40.0, 40.0)
    return 1.0 / (1.0 + exp(-c))


@always_inline
def _sigmoid_simd8(v: SIMD[DType.float64, 8]) -> SIMD[DType.float64, 8]:
    var out = SIMD[DType.float64, 8](0.0)
    for lane in range(8):
        out[lane] = _sigmoid_f64(v[lane])
    return out


@always_inline
def _tanh_simd8(v: SIMD[DType.float64, 8]) -> SIMD[DType.float64, 8]:
    var out = SIMD[DType.float64, 8](0.0)
    for lane in range(8):
        out[lane] = tanh(_clamp_f64(v[lane], -20.0, 20.0))
    return out


@always_inline
def _gru_project_input_h(
    x0: Float64,
    x1: Float64,
    x2: Float64,
    x3: Float64,
    x4: Float64,
    x5: Float64,
) -> SIMD[DType.float64, 8]:
    var b_h = SIMD[DType.float64, 8](-0.25, -0.25, -0.25, -0.25, -0.25, -0.25, -0.25, -0.25)
    var c0 = SIMD[DType.float64, 8](0.85, 0.65, 0.35, 0.20, 0.30, 0.15, 0.25, 0.10)
    var c1 = SIMD[DType.float64, 8](0.25, 0.45, 0.95, 0.80, 0.30, 0.35, 0.20, 0.25)
    var c2 = SIMD[DType.float64, 8](0.45, 0.35, 0.30, 0.40, 0.90, 0.70, 0.25, 0.35)
    var c3 = SIMD[DType.float64, 8](0.65, 0.50, 0.25, 0.30, 0.55, 0.65, 0.60, 0.45)
    var c4 = SIMD[DType.float64, 8](0.25, 0.30, 0.25, 0.35, 0.85, 0.90, 0.35, 0.55)
    var c5 = SIMD[DType.float64, 8](0.15, 0.15, 0.10, 0.15, 0.25, 0.30, 0.95, 0.85)
    var acc = b_h
    acc = fma(SIMD[DType.float64, 8](x0), c0, acc)
    acc = fma(SIMD[DType.float64, 8](x1), c1, acc)
    acc = fma(SIMD[DType.float64, 8](x2), c2, acc)
    acc = fma(SIMD[DType.float64, 8](x3), c3, acc)
    acc = fma(SIMD[DType.float64, 8](x4), c4, acc)
    acc = fma(SIMD[DType.float64, 8](x5), c5, acc)
    return acc


@always_inline
def _gru_project_input_z(
    x0: Float64,
    x1: Float64,
    x2: Float64,
    x3: Float64,
    x4: Float64,
    x5: Float64,
) -> SIMD[DType.float64, 8]:
    var b_z = SIMD[DType.float64, 8](-0.40, -0.35, -0.30, -0.35, -0.40, -0.30, -0.45, -0.35)
    var c0 = SIMD[DType.float64, 8](0.40, 0.30, 0.15, 0.10, 0.20, 0.15, 0.10, 0.10)
    var c1 = SIMD[DType.float64, 8](0.15, 0.20, 0.45, 0.35, 0.15, 0.20, 0.10, 0.15)
    var c2 = SIMD[DType.float64, 8](0.25, 0.20, 0.15, 0.20, 0.45, 0.35, 0.15, 0.20)
    var c3 = SIMD[DType.float64, 8](0.35, 0.25, 0.15, 0.15, 0.30, 0.35, 0.30, 0.25)
    var c4 = SIMD[DType.float64, 8](0.15, 0.15, 0.15, 0.20, 0.40, 0.45, 0.20, 0.30)
    var c5 = SIMD[DType.float64, 8](0.10, 0.10, 0.10, 0.10, 0.15, 0.20, 0.45, 0.40)
    var acc = b_z
    acc = fma(SIMD[DType.float64, 8](x0), c0, acc)
    acc = fma(SIMD[DType.float64, 8](x1), c1, acc)
    acc = fma(SIMD[DType.float64, 8](x2), c2, acc)
    acc = fma(SIMD[DType.float64, 8](x3), c3, acc)
    acc = fma(SIMD[DType.float64, 8](x4), c4, acc)
    acc = fma(SIMD[DType.float64, 8](x5), c5, acc)
    return acc


@always_inline
def _gru_project_recurrent(h: SIMD[DType.float64, 8]) -> SIMD[DType.float64, 8]:
    var u0 = SIMD[DType.float64, 8](0.35, 0.18, 0.08, 0.04, 0.12, 0.06, 0.08, 0.04)
    var u1 = SIMD[DType.float64, 8](0.15, 0.32, 0.14, 0.08, 0.10, 0.08, 0.06, 0.05)
    var u2 = SIMD[DType.float64, 8](0.08, 0.14, 0.36, 0.20, 0.10, 0.12, 0.05, 0.06)
    var u3 = SIMD[DType.float64, 8](0.06, 0.10, 0.18, 0.34, 0.12, 0.14, 0.06, 0.08)
    var u4 = SIMD[DType.float64, 8](0.12, 0.10, 0.10, 0.12, 0.38, 0.22, 0.10, 0.12)
    var u5 = SIMD[DType.float64, 8](0.08, 0.08, 0.10, 0.12, 0.20, 0.36, 0.12, 0.16)
    var u6 = SIMD[DType.float64, 8](0.08, 0.06, 0.05, 0.06, 0.12, 0.14, 0.38, 0.22)
    var u7 = SIMD[DType.float64, 8](0.05, 0.06, 0.06, 0.08, 0.14, 0.18, 0.20, 0.36)
    var acc = SIMD[DType.float64, 8](0.0)
    acc = fma(SIMD[DType.float64, 8](h[0]), u0, acc)
    acc = fma(SIMD[DType.float64, 8](h[1]), u1, acc)
    acc = fma(SIMD[DType.float64, 8](h[2]), u2, acc)
    acc = fma(SIMD[DType.float64, 8](h[3]), u3, acc)
    acc = fma(SIMD[DType.float64, 8](h[4]), u4, acc)
    acc = fma(SIMD[DType.float64, 8](h[5]), u5, acc)
    acc = fma(SIMD[DType.float64, 8](h[6]), u6, acc)
    acc = fma(SIMD[DType.float64, 8](h[7]), u7, acc)
    return acc


struct _NeuralForecastCore(TrivialRegisterPassable):
    var exhaustion_prob_500ms: Float64
    var pred_mem_mb_500ms: Float64
    var pred_p99_ms_500ms: Float64
    var proactive_gain: Float64
    var action_code: Int32
    var hidden_state: SIMD[DType.float64, 8]

    def __init__(
        out self,
        exhaustion_prob_500ms: Float64,
        pred_mem_mb_500ms: Float64,
        pred_p99_ms_500ms: Float64,
        proactive_gain: Float64,
        action_code: Int32,
        hidden_state: SIMD[DType.float64, 8],
    ):
        self.exhaustion_prob_500ms = exhaustion_prob_500ms
        self.pred_mem_mb_500ms = pred_mem_mb_500ms
        self.pred_p99_ms_500ms = pred_p99_ms_500ms
        self.proactive_gain = proactive_gain
        self.action_code = action_code
        self.hidden_state = hidden_state


def _run_gru_500ms_core(
    window_features_ptr: Pointer[Float64, ImmOrigin],
    timesteps: Int,
    current_mem_mb: Float64,
    mem_limit_mb: Float64,
) -> _NeuralForecastCore:
    var h = SIMD[DType.float64, 8](0.0)
    var first_energy: Float64 = 0.0
    var last_energy: Float64 = 0.0
    var last_mem_trend: Float64 = 0.0
    var last_queue: Float64 = 0.0
    var last_cpu_load: Float64 = 0.0
    var last_p99_ms: Float64 = 0.0
    var last_thermal_c: Float64 = 45.0

    var b_r = SIMD[DType.float64, 8](0.20, 0.25, 0.20, 0.25, 0.20, 0.20, 0.15, 0.20)
    var one_vec = SIMD[DType.float64, 8](1.0)

    for t in range(timesteps):
        var base = t * NEURAL_FEATURE_DIM
        var raw_ast = window_features_ptr[unsafe_offset=base + 0]
        var raw_mem = window_features_ptr[unsafe_offset=base + 1]
        var raw_q = window_features_ptr[unsafe_offset=base + 2]
        var raw_cpu = window_features_ptr[unsafe_offset=base + 3]
        var raw_p99 = window_features_ptr[unsafe_offset=base + 4]
        var raw_temp = window_features_ptr[unsafe_offset=base + 5]

        var x0 = _clamp_f64(raw_ast / 10000.0, 0.0, 4.0)
        var x1 = _clamp_f64(raw_mem / 256.0, -2.0, 4.0)
        var x2 = _clamp_f64(raw_q / 32.0, 0.0, 4.0)
        var x3 = _clamp_f64(raw_cpu, 0.0, 4.0)
        var x4 = _clamp_f64(raw_p99 / 200.0, 0.0, 5.0)
        var x5 = _clamp_f64((raw_temp - 45.0) / 45.0, -0.5, 2.0)

        var energy = (x0 + x1 + x2 + x3 + x4 + x5) / 6.0
        if t == 0:
            first_energy = energy
        last_energy = energy
        last_mem_trend = raw_mem
        last_queue = raw_q
        last_cpu_load = raw_cpu
        last_p99_ms = raw_p99
        last_thermal_c = raw_temp

        var wz_x = _gru_project_input_z(x0, x1, x2, x3, x4, x5)
        var wh_x = _gru_project_input_h(x0, x1, x2, x3, x4, x5)
        var u_h_full = _gru_project_recurrent(h)

        var z_t = _sigmoid_simd8(wz_x + (u_h_full * 0.5))
        var r_t = _sigmoid_simd8((wz_x * 0.6) + b_r + (u_h_full * 0.4))
        var gated_h = r_t * h
        var u_gated = _gru_project_recurrent(gated_h)
        var h_tilde = _tanh_simd8(wh_x + u_gated)
        h = (one_vec - z_t) * h + z_t * h_tilde

    var w_exh = SIMD[DType.float64, 8](0.55, 0.60, 0.75, 0.70, 0.70, 0.65, 0.60, 0.55)
    var safe_mem_limit = max(mem_limit_mb, 1.0)
    var mem_ratio = _clamp_f64(current_mem_mb / safe_mem_limit, 0.0, 1.5)
    var slope_boost = 0.45 * max(0.0, last_energy - first_energy)
    var logit = (w_exh * h).reduce_add() + 1.2 * mem_ratio + slope_boost - 2.8
    var exhaustion_prob = _sigmoid_f64(logit)

    var neural_mem_delta = 128.0 * (0.4 * h[2] + 0.4 * h[3] + 0.2 * h[0])
    var pred_mem_mb = max(
        0.0,
        current_mem_mb + 0.5 * last_mem_trend + max(0.0, neural_mem_delta),
    )

    var lat_accel = 0.45 * h[4] + 0.45 * h[5] + 0.10 * h[6]
    var pred_p99_ms = max(
        1.0,
        last_p99_ms * (1.0 + 0.45 * lat_accel) + 50.0 * max(0.0, exhaustion_prob - 0.40),
    )

    var pred_mem_ratio = pred_mem_mb / safe_mem_limit
    var action_code: Int32
    var proactive_gain: Float64

    if exhaustion_prob >= 0.78 or pred_mem_ratio >= 0.88 or last_thermal_c >= 82.0:
        action_code = 5 # PROACTIVE_THROTTLE
        proactive_gain = _clamp_f64(1.0 - 0.65 * exhaustion_prob, 0.25, 0.65)
    elif exhaustion_prob >= 0.45 or pred_p99_ms >= 180.0 or last_queue >= 10.0:
        action_code = 1 # BOOST_PERFORMANCE
        proactive_gain = _clamp_f64(1.0 + 0.85 * exhaustion_prob, 1.15, 2.0)
    elif exhaustion_prob < 0.20 and last_queue < 1.0 and pred_p99_ms < 50.0 and last_cpu_load < 0.30:
        action_code = 2 # SETTLE_POWERSAVE
        proactive_gain = 0.50
    else:
        action_code = 4 # BALANCED_NOMINAL
        proactive_gain = 1.0

    return _NeuralForecastCore(
        exhaustion_prob,
        pred_mem_mb,
        pred_p99_ms,
        proactive_gain,
        action_code,
        h,
    )


@export("hgb_mojo_governor_version")
def hgb_mojo_governor_version() abi("C") -> Pointer[c_char, ImmOrigin]:
    """Returns static version string for libhgb_mojo_governor.so."""
    return Pointer[c_char, ImmOrigin](unsafe_from_address=Int(GOV_VERSION_LITERAL.ptr()))


@export("hgb_mojo_neural_pid_predict_500ms")
def hgb_mojo_neural_pid_predict_500ms(
    window_features_ptr: Pointer[Float64, ImmOrigin],
    timesteps: Int,
    current_mem_mb: Float64,
    mem_limit_mb: Float64,
    out_exhaustion_prob_500ms: Pointer[Float64, MutOrigin],
    out_pred_mem_mb_500ms: Pointer[Float64, MutOrigin],
    out_pred_p99_ms_500ms: Pointer[Float64, MutOrigin],
    out_proactive_gain: Pointer[Float64, MutOrigin],
    out_hidden_state: Pointer[Float64, MutOrigin],
) abi("C") -> Int32:
    """Runs the compiled 8-unit GRU sequence model over [timesteps x 6] features
    to predict resource exhaustion, memory MB, P99 latency 500ms ahead, and proactive gain.
    """
    if timesteps <= 0:
        return -1
    if (
        Int(window_features_ptr) == 0
        or Int(out_exhaustion_prob_500ms) == 0
        or Int(out_pred_mem_mb_500ms) == 0
        or Int(out_pred_p99_ms_500ms) == 0
        or Int(out_proactive_gain) == 0
    ):
        return -2

    var core = _run_gru_500ms_core(
        window_features_ptr, timesteps, current_mem_mb, mem_limit_mb
    )
    out_exhaustion_prob_500ms[unsafe_offset=0] = core.exhaustion_prob_500ms
    out_pred_mem_mb_500ms[unsafe_offset=0] = core.pred_mem_mb_500ms
    out_pred_p99_ms_500ms[unsafe_offset=0] = core.pred_p99_ms_500ms
    out_proactive_gain[unsafe_offset=0] = core.proactive_gain

    if Int(out_hidden_state) != 0:
        for lane in range(8):
            out_hidden_state[unsafe_offset=lane] = core.hidden_state[lane]

    return core.action_code


@export("hgb_mojo_neural_pid_step")
def hgb_mojo_neural_pid_step(
    window_features_ptr: Pointer[Float64, ImmOrigin],
    timesteps: Int,
    current_mem_mb: Float64,
    mem_limit_mb: Float64,
    current_value: Float64,
    setpoint: Float64,
    kp: Float64,
    ki: Float64,
    kd: Float64,
    dt_s: Float64,
    in_out_integral: Pointer[Float64, MutOrigin],
    in_out_prev_err: Pointer[Float64, MutOrigin],
    out_fused_control: Pointer[Float64, MutOrigin],
    out_exhaustion_prob_500ms: Pointer[Float64, MutOrigin],
    out_pred_mem_mb_500ms: Pointer[Float64, MutOrigin],
    out_pred_p99_ms_500ms: Pointer[Float64, MutOrigin],
    out_proactive_gain: Pointer[Float64, MutOrigin],
    out_action_code: Pointer[Int32, MutOrigin],
) abi("C") -> Int32:
    """Executes fused ML-in-the-loop Neural+PID control combining classical anti-windup
    PID with 500ms GRU exhaustion feedforward and proactive throttling/boosting gain.
    """
    if timesteps <= 0:
        return -1
    if (
        Int(window_features_ptr) == 0
        or Int(in_out_integral) == 0
        or Int(in_out_prev_err) == 0
        or Int(out_fused_control) == 0
        or Int(out_exhaustion_prob_500ms) == 0
        or Int(out_pred_mem_mb_500ms) == 0
        or Int(out_pred_p99_ms_500ms) == 0
        or Int(out_proactive_gain) == 0
        or Int(out_action_code) == 0
    ):
        return -2

    var core = _run_gru_500ms_core(
        window_features_ptr, timesteps, current_mem_mb, mem_limit_mb
    )

    var dt = dt_s if dt_s > 0.0001 else 0.001
    var err = current_value - setpoint
    var integral = in_out_integral[unsafe_offset=0] + ki * err * dt
    integral = _clamp_f64(integral, INTEGRAL_MIN_CLAMP, INTEGRAL_MAX_CLAMP)
    var prev_err = in_out_prev_err[unsafe_offset=0]
    var d_term = kd * (err - prev_err) / dt
    var pid_u = (kp * err) + integral + d_term
    var neural_ff = 3.0 * (core.exhaustion_prob_500ms - 0.35)
    var fused = pid_u + neural_ff

    in_out_integral[unsafe_offset=0] = integral
    in_out_prev_err[unsafe_offset=0] = err
    out_fused_control[unsafe_offset=0] = fused
    out_exhaustion_prob_500ms[unsafe_offset=0] = core.exhaustion_prob_500ms
    out_pred_mem_mb_500ms[unsafe_offset=0] = core.pred_mem_mb_500ms
    out_pred_p99_ms_500ms[unsafe_offset=0] = core.pred_p99_ms_500ms
    out_proactive_gain[unsafe_offset=0] = core.proactive_gain
    out_action_code[unsafe_offset=0] = core.action_code
    return 0
