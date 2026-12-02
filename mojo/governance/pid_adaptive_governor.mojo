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
# ==============================================================================

from std.memory import Pointer
from std.ffi import c_char, external_call
from std.math import abs, min, max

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
