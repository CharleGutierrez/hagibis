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
#      - hgb_mojo_predictive_hysteresis_step
#      - hgb_mojo_governor_transformer_otel_step
#      - hgb_mojo_governor_ar_hysteresis_step
#      - hgb_mojo_neural_pid_rl_init_weights
#      - hgb_mojo_neural_pid_rl_step
#      - hgb_mojo_neural_pid_rl_train_step
#      - hgb_mojo_lookahead_temporal_init_weights
#      - hgb_mojo_lookahead_temporal_train_step
#      - hgb_mojo_lookahead_temporal_train_from_shm
#      - hgb_mojo_lookahead_temporal_infer_500ms
#      - hgb_mojo_lookahead_temporal_infer_from_shm
# ==============================================================================

from std.atomic import fence, Ordering
from std.memory import Pointer, stack_allocation
from std.ffi import c_char, external_call
from std.math import abs, min, max, exp, tanh, fma, sqrt, round

comptime ImmOrigin = ImmUntrackedOrigin
comptime MutOrigin = MutUntrackedOrigin
comptime MPSC_SIMD_LANES: Int = 4
comptime XOR_TS_MIX: UInt64 = 0x9E3779B97F4A7C15
comptime XOR_SEQ_MIX: UInt64 = 0xBF58476D1CE4E5B9

comptime PID_FILTER_MAGIC_HEADER: Float64 = 1346980914.0 # 'PID2' filter metadata initialized
comptime PID_MAGIC_HEADER: Float64 = 1346980913.0 # 0x50494431 'PID1'
comptime PID_SHM_BYTES: Int64 = 128 # Slots 0..15 Float64 (64B ABI-compatible + LPF/deadband slots)
comptime DEFAULT_KP: Float64 = 2.0
comptime DEFAULT_KI: Float64 = 0.5
comptime DEFAULT_KD: Float64 = 1.0
comptime DEFAULT_ERR_DEADBAND: Float64 = 0.01
comptime DEFAULT_DERIV_TAU_S: Float64 = 0.025
comptime DEFAULT_THERMAL_LPF_ALPHA: Float64 = 0.35
comptime DEFAULT_THERMAL_HYST_C: Float64 = 2.5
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

@always_inline
def _pid_init_state_slots(
    ptr: Pointer[Float64, MutOrigin],
    kp: Float64,
    ki: Float64,
    kd: Float64,
) -> None:
    var safe_kp = kp if ((kp - kp) == 0.0 and kp > 0.0) else DEFAULT_KP
    var safe_ki = ki if ((ki - ki) == 0.0 and ki >= 0.0) else DEFAULT_KI
    var safe_kd = kd if ((kd - kd) == 0.0 and kd >= 0.0) else DEFAULT_KD
    ptr[unsafe_offset=0] = PID_MAGIC_HEADER
    ptr[unsafe_offset=1] = safe_kp
    ptr[unsafe_offset=2] = safe_ki
    ptr[unsafe_offset=3] = safe_kd
    ptr[unsafe_offset=4] = 0.0 # integral accumulator
    ptr[unsafe_offset=5] = 0.0 # previous error
    ptr[unsafe_offset=6] = 0.0 # state (0=CLOSED)
    ptr[unsafe_offset=7] = DEFAULT_ERR_DEADBAND
    ptr[unsafe_offset=8] = DEFAULT_DERIV_TAU_S
    ptr[unsafe_offset=9] = 0.0 # filtered_deriv
    ptr[unsafe_offset=10] = 0.0 # filtered_err
    ptr[unsafe_offset=11] = 0.0 # filtered_peak_temp
    ptr[unsafe_offset=12] = 0.0 # thermal_prev_action
    ptr[unsafe_offset=13] = DEFAULT_THERMAL_HYST_C
    ptr[unsafe_offset=14] = PID_FILTER_MAGIC_HEADER


def _get_or_init_pid_state_shm_addr() -> Int:
    """Retrieves or initializes the PID governor shared memory control block address (0 on error)."""
    var path = String("/dev/shm/hgb_mojo_governor_pid.state")
    var span = path.as_c_string_span()
    # O_RDWR (2) | O_CREAT (64) = 66, permissions 0666 = 438
    var fd = external_call["open", Int32](span.ptr(), 66, 438)
    if fd < 0:
        # Fallback to /tmp if /dev/shm is unavailable or restricted
        var fb_path = String("/tmp/hgb_mojo_governor_pid.state")
        var fb_span = fb_path.as_c_string_span()
        fd = external_call["open", Int32](fb_span.ptr(), 66, 438)
    if fd < 0:
        return 0

    _ = external_call["ftruncate", Int32](fd, PID_SHM_BYTES)
    var addr = external_call["mmap", Int](0, Int(PID_SHM_BYTES), 3, 1, fd, 0) # PROT_READ|WRITE=3, MAP_SHARED=1
    _ = external_call["close", Int32](fd)
    if addr <= 0:
        return 0

    var ptr = Pointer[Float64, MutOrigin](unsafe_from_address=addr)
    # Check if header is already initialized with magic
    if ptr[unsafe_offset=0] != PID_MAGIC_HEADER:
        _pid_init_state_slots(ptr, DEFAULT_KP, DEFAULT_KI, DEFAULT_KD)
    elif ptr[unsafe_offset=14] != PID_FILTER_MAGIC_HEADER:
        ptr[unsafe_offset=7] = DEFAULT_ERR_DEADBAND
        ptr[unsafe_offset=8] = DEFAULT_DERIV_TAU_S
        ptr[unsafe_offset=9] = 0.0
        ptr[unsafe_offset=10] = 0.0
        ptr[unsafe_offset=11] = 0.0
        ptr[unsafe_offset=12] = 0.0
        ptr[unsafe_offset=13] = DEFAULT_THERMAL_HYST_C
        ptr[unsafe_offset=14] = PID_FILTER_MAGIC_HEADER
    return addr


@export("hgb_mojo_pid_bind_shm")
def hgb_mojo_pid_bind_shm() abi("C") -> Int:
    """Maps and initializes the PID SHM block once for zero-syscall hot-loop execution."""
    return _get_or_init_pid_state_shm_addr()


@export("hgb_mojo_pid_unbind_shm")
def hgb_mojo_pid_unbind_shm(state_addr: Int) abi("C") -> Int32:
    """Unmaps a PID SHM block previously bound with `hgb_mojo_pid_bind_shm`."""
    if state_addr == 0:
        return -1
    return external_call["munmap", Int32](state_addr, Int(PID_SHM_BYTES))


@export("hgb_mojo_pid_init_buffer")
def hgb_mojo_pid_init_buffer(
    state_addr: Int,
    kp: Float64,
    ki: Float64,
    kd: Float64,
) abi("C") -> Int32:
    """Initializes a caller-provided 16-Float64 buffer for zero-syscall PID governance."""
    if state_addr == 0 or (state_addr & 7) != 0:
        return -1
    var ptr = Pointer[Float64, MutOrigin](unsafe_from_address=state_addr)
    _pid_init_state_slots(ptr, kp, ki, kd)
    return 0


@always_inline
def _apply_err_deadband(err: Float64, deadband: Float64) -> Float64:
    if (deadband - deadband) != 0.0 or deadband <= 0.0:
        return err
    if abs(err) <= deadband:
        return 0.0
    if err > 0.0:
        return err - deadband
    return err + deadband


@always_inline
def _pid_hysteresis_step_at_addr(
    state_addr: Int,
    current_err: Float64,
    dt_s: Float64,
) -> Float64:
    if state_addr == 0 or (state_addr & 7) != 0:
        return 2.5
    var ptr = Pointer[Float64, MutOrigin](unsafe_from_address=state_addr)
    if (ptr[unsafe_offset=0] != PID_MAGIC_HEADER) or (ptr[unsafe_offset=14] != PID_FILTER_MAGIC_HEADER):
        _pid_init_state_slots(ptr, DEFAULT_KP, DEFAULT_KI, DEFAULT_KD)

    var kp = ptr[unsafe_offset=1]
    var ki = ptr[unsafe_offset=2]
    var kd = ptr[unsafe_offset=3]
    var integral = ptr[unsafe_offset=4]
    var prev_err = ptr[unsafe_offset=5]
    var cur_state = ptr[unsafe_offset=6]
    var deadband = ptr[unsafe_offset=7]
    var deriv_tau_s = ptr[unsafe_offset=8]
    var prev_fd = ptr[unsafe_offset=9]

    var dt = dt_s
    if (dt - dt) != 0.0 or dt <= 0.0001:
        dt = 0.01
    elif dt > 60.0:
        dt = 60.0

    if (current_err - current_err) != 0.0:
        ptr[unsafe_offset=6] = 2.0
        return 2.5

    var eff_err = _apply_err_deadband(current_err, deadband)
    var p_term = kp * eff_err

    var raw_deriv = (eff_err - prev_err) / dt
    if (raw_deriv - raw_deriv) != 0.0:
        raw_deriv = 0.0
    var alpha: Float64 = 1.0
    if (deriv_tau_s - deriv_tau_s) == 0.0 and deriv_tau_s > 0.0:
        alpha = dt / (deriv_tau_s + dt)
    if (prev_fd - prev_fd) != 0.0:
        prev_fd = 0.0
    var derivative = prev_fd + alpha * (raw_deriv - prev_fd)
    # Clamp derivative kick to prevent sudden NPU power/thermal spikes from oscillating control
    if derivative > 25.0:
        derivative = 25.0
    elif derivative < -25.0:
        derivative = -25.0
    var d_term = kd * derivative

    # Dynamic back-calculation integral anti-windup clamping
    if eff_err != 0.0:
        integral += eff_err * dt
        if integral > INTEGRAL_MAX_CLAMP:
            integral = INTEGRAL_MAX_CLAMP
        elif integral < INTEGRAL_MIN_CLAMP:
            integral = INTEGRAL_MIN_CLAMP
    var u_unsat = p_term + ki * integral + d_term
    var output = u_unsat
    if output > 10.0:
        output = 10.0
    elif output < -10.0:
        output = -10.0
    if u_unsat != output and ki > 0.0:
        # Back-calculate excess integral energy to recover instantly when NPU load drops
        integral += (output - u_unsat) * (0.25 / ki)
        if integral > INTEGRAL_MAX_CLAMP:
            integral = INTEGRAL_MAX_CLAMP
        elif integral < INTEGRAL_MIN_CLAMP:
            integral = INTEGRAL_MIN_CLAMP
    if (output - output) != 0.0:
        ptr[unsafe_offset=6] = 2.0
        return 2.5

    ptr[unsafe_offset=4] = integral
    ptr[unsafe_offset=5] = eff_err
    ptr[unsafe_offset=9] = derivative
    ptr[unsafe_offset=10] = eff_err

    var err_magnitude = abs(output)
    if cur_state == 0.0:
        if err_magnitude >= 2.5:
            cur_state = 2.0
        elif err_magnitude >= 1.0:
            cur_state = 1.0
    elif cur_state == 1.0:
        if err_magnitude >= 2.5:
            cur_state = 2.0
        elif err_magnitude < 0.5:
            cur_state = 0.0
    elif cur_state == 2.0:
        if err_magnitude < 1.5:
            cur_state = 3.0
    elif cur_state == 3.0:
        if err_magnitude < 0.5:
            cur_state = 0.0
        elif err_magnitude >= 2.5:
            cur_state = 2.0

    ptr[unsafe_offset=6] = cur_state
    return output


@export("hgb_mojo_pid_hysteresis_step_at_ptr")
def hgb_mojo_pid_hysteresis_step_at_ptr(
    state_addr: Int,
    current_err: Float64,
    dt_s: Float64,
) abi("C") -> Float64:
    """Zero-syscall PID hysteresis step operating directly on a bound SHM/RAM pointer."""
    return _pid_hysteresis_step_at_addr(state_addr, current_err, dt_s)


@export("hgb_mojo_pid_hysteresis_step")
def hgb_mojo_pid_hysteresis_step(current_err: Float64, dt_s: Float64) abi("C") -> Float64:
    """Executes a single PID telemetry control step with noise deadband, derivative LPF, anti-windup, and hysteresis."""
    var addr = _get_or_init_pid_state_shm_addr()
    var out = _pid_hysteresis_step_at_addr(addr, current_err, dt_s)
    if addr != 0:
        _ = external_call["munmap", Int32](addr, Int(PID_SHM_BYTES))
    return out

@export("hgb_mojo_pid_get_state")
def hgb_mojo_pid_get_state() abi("C") -> Int32:
    """Returns the current governor hysteresis state (0=CLOSED, 1=HALF_OPEN, 2=OPEN, 3=RECOVERY)."""
    var addr = _get_or_init_pid_state_shm_addr()
    if addr == 0:
        return 0
    var ptr = Pointer[Float64, MutOrigin](unsafe_from_address=addr)
    var s = Int32(ptr[unsafe_offset=6])
    _ = external_call["munmap", Int32](addr, Int(PID_SHM_BYTES))
    return s

@export("hgb_mojo_pid_reset")
def hgb_mojo_pid_reset(kp: Float64, ki: Float64, kd: Float64) abi("C") -> Int32:
    """Resets the governor PID parameters and resets accumulated integral state to zero."""
    var addr = _get_or_init_pid_state_shm_addr()
    if addr == 0:
        return -1
    var ptr = Pointer[Float64, MutOrigin](unsafe_from_address=addr)
    _pid_init_state_slots(ptr, kp, ki, kd)
    _ = external_call["munmap", Int32](addr, Int(PID_SHM_BYTES))
    return 0


@export("hgb_mojo_pid_set_filter")
def hgb_mojo_pid_set_filter(
    err_deadband: Float64,
    deriv_tau_s: Float64,
    thermal_hyst_c: Float64,
) abi("C") -> Int32:
    """Configures PID noise deadband, derivative LPF time constant (tau), and thermal hysteresis band."""
    if (
        (err_deadband - err_deadband) != 0.0
        or err_deadband < 0.0
        or (deriv_tau_s - deriv_tau_s) != 0.0
        or deriv_tau_s < 0.0
        or (thermal_hyst_c - thermal_hyst_c) != 0.0
        or thermal_hyst_c < 0.0
    ):
        return -1
    var addr = _get_or_init_pid_state_shm_addr()
    if addr == 0:
        return -1
    var ptr = Pointer[Float64, MutOrigin](unsafe_from_address=addr)
    ptr[unsafe_offset=7] = err_deadband
    ptr[unsafe_offset=8] = deriv_tau_s
    ptr[unsafe_offset=13] = thermal_hyst_c
    ptr[unsafe_offset=14] = PID_FILTER_MAGIC_HEADER
    _ = external_call["munmap", Int32](addr, Int(PID_SHM_BYTES))
    return 0

@export("hgb_mojo_spsc_ring_drain")
def hgb_mojo_spsc_ring_drain(shm_path: Pointer[c_char, ImmOrigin], max_records: Int) abi("C") -> Int32:
    """Drains telemetry records from a POSIX shared memory SPSC lock-free ring buffer.

    Verifies the binary ABI magic signature ("SPSCRING"), checks available elements
    between head and tail, consumes up to max_records, and updates the consumer tail index.
    """
    if Int(shm_path) == 0:
        return -1
    if max_records <= 0:
        return 0

    # Open target shared memory ring buffer with O_RDWR (2) | O_NOFOLLOW (131072 on x86_64 Linux)
    var fd = external_call["open", Int32](shm_path, 131074, 0)
    if fd < 0:
        return -1 # File not found, symlink rejected, or permission denied

    # Inspect file size and enforce upper 1 GiB bound
    var file_size = external_call["lseek", Int64](fd, 0, 2) # SEEK_END = 2
    if file_size < SPSC_CONTROL_HEADER_SIZE or file_size > Int64(1073741824):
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

    var slot_size_ptr = Pointer[UInt32, MutOrigin](unsafe_from_address=addr + OFFSET_SLOT_SIZE)
    var cap_ptr = Pointer[UInt32, MutOrigin](unsafe_from_address=addr + OFFSET_CAPACITY)
    var slot_size = Int(slot_size_ptr[])
    var capacity = Int(cap_ptr[])
    if capacity <= 0 or capacity > 16777216 or (capacity & (capacity - 1)) != 0:
        _ = external_call["munmap", Int32](addr, mmap_size)
        return -5 # Corrupted capacity
    if slot_size > 0 and (Int64(OFFSET_SLOTS) + Int64(capacity) * Int64(slot_size)) > file_size:
        _ = external_call["munmap", Int32](addr, mmap_size)
        return -5

    var head_ptr = Pointer[UInt64, MutOrigin](unsafe_from_address=addr + OFFSET_HEAD)
    var tail_ptr = Pointer[UInt64, MutOrigin](unsafe_from_address=addr + OFFSET_TAIL)

    fence[Ordering.ACQUIRE]()
    var head = head_ptr[]
    var tail = tail_ptr[]

    if head <= tail:
        _ = external_call["munmap", Int32](addr, mmap_size)
        return 0 # Ring is currently empty

    var diff_u64 = head - tail
    if diff_u64 > UInt64(capacity):
        _ = external_call["munmap", Int32](addr, mmap_size)
        return -6 # Corrupted producer cursor exceeding ring capacity

    var available = Int(diff_u64)
    var capped_max = min(max_records, 2147483647)
    var to_drain = min(available, capped_max)

    # Ingest records: update tail index to consume
    fence[Ordering.RELEASE]()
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
comptime GOV_VERSION_LITERAL = "1.2.0-mojo-neural-pid-v2\0"


@always_inline
def _clamp_f64(v: Float64, lo: Float64, hi: Float64) -> Float64:
    return min(max(v, lo), hi)


@always_inline
def _sigmoid_f64(v: Float64) -> Float64:
    var c = _clamp_f64(v, -40.0, 40.0)
    return 1.0 / (1.0 + exp(-c))


@always_inline
def _sigmoid_simd8(v: SIMD[DType.float64, 8]) -> SIMD[DType.float64, 8]:
    var lo = SIMD[DType.float64, 8](-40.0)
    var hi = SIMD[DType.float64, 8](40.0)
    var c = min(max(v, lo), hi)
    return 1.0 / (1.0 + exp(-c))


@always_inline
def _tanh_simd8(v: SIMD[DType.float64, 8]) -> SIMD[DType.float64, 8]:
    var lo = SIMD[DType.float64, 8](-20.0)
    var hi = SIMD[DType.float64, 8](20.0)
    return tanh(min(max(v, lo), hi))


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
        out_hidden_state.unsafe_store[width=8](core.hidden_state)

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


@export("hgb_mojo_predictive_hysteresis_step")
def hgb_mojo_predictive_hysteresis_step(
    measured_risk: Float64,
    setpoint: Float64,
    pred_fail_prob: Float64,
    pred_spike_prob: Float64,
    hyst_upper: Float64,
    hyst_lower: Float64,
    damping_gain: Float64,
    dt_secs: Float64,
    kp: Float64,
    ki: Float64,
    kd: Float64,
    current_state: Int32,
    dwell_elapsed_secs: Float64,
    min_dwell_secs: Float64,
    integral: Pointer[Float64, MutOrigin],
    prev_error: Pointer[Float64, MutOrigin],
    filtered_deriv: Pointer[Float64, MutOrigin],
    out_pid_u: Pointer[Float64, MutOrigin],
) abi("C") -> Int32:
    """Executes an asymmetric predictive hysteresis PID control step with derivative
    low-pass dampening, minimum dwell chatter guard, and preemptive HALF_OPEN/OPEN
    anticipation before reactive threshold breach.

    States:
        0 = CLOSED, 1 = HALF_OPEN, 2 = OPEN, 3 = RECOVERY
    """
    if (
        Int(integral) == 0
        or Int(prev_error) == 0
        or Int(filtered_deriv) == 0
        or Int(out_pid_u) == 0
    ):
        return -2

    var dt = dt_secs if dt_secs > 0.0001 else 0.001
    var safe_upper = _clamp_f64(hyst_upper, 0.45, 0.90)
    var safe_lower = _clamp_f64(hyst_lower, 0.10, safe_upper - 0.10)
    var safe_damping = max(damping_gain, 1.0)
    var min_dwell = max(min_dwell_secs, 0.0)
    var dwell = max(dwell_elapsed_secs, 0.0)

    var p_fail = _clamp_f64(pred_fail_prob, 0.0, 1.0)
    var p_spike = _clamp_f64(pred_spike_prob, 0.0, 1.0)
    var pred_risk = max(p_fail, p_spike)
    var meas = _clamp_f64(measured_risk, 0.0, 1.5)
    var sp = _clamp_f64(setpoint, 0.0, 1.0)

    var err = meas - sp
    var integ = integral[unsafe_offset=0]
    if err <= 0.0 and integ > 0.0:
        integ = max(0.0, integ + ki * err * dt)
    else:
        integ = _clamp_f64(integ + ki * err * dt, -2.0, 2.0)

    var tau = 0.25 * safe_damping
    var alpha_d = dt / (tau + dt)
    var raw_d = (err - prev_error[unsafe_offset=0]) / dt
    var filt_d = alpha_d * raw_d + (1.0 - alpha_d) * filtered_deriv[unsafe_offset=0]
    var kd_eff = kd / (0.5 + 0.5 * safe_damping)
    var pred_ff = 1.5 * max(0.0, pred_risk - 0.50)
    var pid_u = (kp * err) + integ + (kd_eff * filt_d) + pred_ff

    integral[unsafe_offset=0] = integ
    prev_error[unsafe_offset=0] = err
    filtered_deriv[unsafe_offset=0] = filt_d
    out_pid_u[unsafe_offset=0] = pid_u

    var half_open_preempt = max(safe_lower + 0.08, safe_upper - 0.14)
    var composite_risk = max(meas, 0.35 * meas + 0.65 * pred_risk)

    var next_state: Int32
    if current_state == 0: # CLOSED
        if (meas >= safe_upper and dwell >= min_dwell) or (
            pred_risk >= 0.82 and composite_risk >= safe_upper and dwell >= min_dwell
        ) or (meas >= 0.92 and pid_u >= 2.0 and dwell >= 0.5 * min_dwell):
            next_state = 2 # OPEN
        elif (
            composite_risk >= half_open_preempt
            and meas >= safe_lower
            and dwell >= 0.25 * min_dwell
        ) or (pred_risk >= safe_upper and dwell >= 0.25 * min_dwell):
            next_state = 1 # HALF_OPEN (preemptive anticipation)
        else:
            next_state = 0
    elif current_state == 1: # HALF_OPEN
        if (meas >= safe_upper or (pred_risk >= 0.80 and composite_risk >= safe_upper)) and (
            dwell >= min_dwell
        ):
            next_state = 2 # OPEN
        elif meas <= safe_lower and pred_risk <= (safe_lower + 0.08) and dwell >= min_dwell:
            next_state = 0 # CLOSED
        else:
            next_state = 1
    elif current_state == 2: # OPEN
        if dwell >= min_dwell and meas <= (safe_lower + 0.08) and pred_risk < safe_upper:
            next_state = 3 # RECOVERY
        else:
            next_state = 2
    elif current_state == 3: # RECOVERY
        if (meas >= safe_upper or (pred_risk >= 0.82 and composite_risk >= safe_upper)) and (
            dwell >= 0.5 * min_dwell
        ):
            next_state = 2 # OPEN
        elif meas <= safe_lower and pred_risk <= (safe_lower + 0.10) and dwell >= min_dwell:
            next_state = 0 # CLOSED
        else:
            next_state = 3
    else:
        next_state = 0

    return next_state


@export("hgb_mojo_security_anomaly_step")
def hgb_mojo_security_anomaly_step(
    error_rate: Float64,
    mem_growth_mb_s: Float64,
    syscall_anomaly_score: Float64,
    loop_cycle_score: Float64,
    dt_s: Float64,
    upper_thresh: Float64,
    lower_thresh: Float64,
    current_state: Int32,
    out_threat_score: Pointer[Float64, MutOrigin],
    out_pid_u: Pointer[Float64, MutOrigin],
) abi("C") -> Int32:
    """Fused Purple-Team anomaly & resource-exhaustion PID circuit breaker with hysteresis.

    Detects NaN/Inf telemetry poisoning, error bursts, memory leak spikes, syscall
    escape scores, and execution-loop oscillation; returns next CircuitState
    (0=CLOSED, 1=HALF_OPEN, 2=OPEN, 3=PERM_TRIPPED).
    """
    var any_nonfinite = (
        (error_rate - error_rate) != 0.0
        or (mem_growth_mb_s - mem_growth_mb_s) != 0.0
        or (syscall_anomaly_score - syscall_anomaly_score) != 0.0
        or (loop_cycle_score - loop_cycle_score) != 0.0
        or (dt_s - dt_s) != 0.0
    )
    if any_nonfinite:
        if Int(out_threat_score) != 0:
            out_threat_score[] = 1.0
        if Int(out_pid_u) != 0:
            out_pid_u[] = 4.0
        return 3

    var e_norm = _clamp_f64(error_rate, 0.0, 1.0)
    var m_norm = _clamp_f64(mem_growth_mb_s / 32.0, 0.0, 1.0)
    var s_norm = _clamp_f64(syscall_anomaly_score, 0.0, 1.0)
    var l_norm = _clamp_f64(loop_cycle_score, 0.0, 1.0)
    var threat = _clamp_f64(0.35 * e_norm + 0.25 * m_norm + 0.25 * s_norm + 0.15 * l_norm, 0.0, 1.0)

    var max_signal = max(max(e_norm, m_norm), max(s_norm, l_norm))
    if max_signal >= 0.92 and threat < 0.85:
        threat = 0.85

    var pid_u = hgb_mojo_pid_hysteresis_step(threat, dt_s if dt_s > 0.0 else 0.1)
    if Int(out_threat_score) != 0:
        out_threat_score[] = threat
    if Int(out_pid_u) != 0:
        out_pid_u[] = pid_u

    var hi = _clamp_f64(upper_thresh if (upper_thresh - upper_thresh) == 0.0 else 0.65, 0.35, 0.95)
    var lo = _clamp_f64(lower_thresh if (lower_thresh - lower_thresh) == 0.0 else 0.25, 0.05, hi - 0.10)

    if current_state == 3:
        return 3
    if s_norm >= 0.90 or threat >= 0.92:
        return 3 if current_state == 2 else 2
    if current_state == 0:
        if threat >= hi or pid_u >= 2.5:
            return 2
        if threat >= (lo + 0.15):
            return 1
        return 0
    elif current_state == 1:
        if threat >= hi or pid_u >= 2.2:
            return 2
        if threat <= lo:
            return 0
        return 1
    else:
        if threat <= lo and pid_u < 0.8:
            return 0
        return 2


# ==============================================================================
# 6. On-Device 2-Head Causal Transformer OTel Feedback & Circuit Predictor
# ==============================================================================

comptime TRANSFORMER_MAX_SEQ: Int = 8
comptime TRANSFORMER_DIM: Int = 8


@always_inline
def _ln_f64(x_in: Float64) -> Float64:
    """High-precision natural log via binary range reduction and Halley iterations."""
    var x = max(x_in, 1e-15)
    var k: Int = 0
    while x < 0.7071067811865475:
        x *= 2.0
        k -= 1
    while x > 1.4142135623730951:
        x *= 0.5
        k += 1
    var y = 2.0 * (x - 1.0) / (x + 1.0)
    for _ in range(3):
        var ey = exp(y)
        y = y + 2.0 * (x - ey) / (x + ey)
    return y + Float64(k) * 0.6931471805599453


@always_inline
def _gelu_simd8(v: SIMD[DType.float64, 8]) -> SIMD[DType.float64, 8]:
    var lo = SIMD[DType.float64, 8](-12.0)
    var hi = SIMD[DType.float64, 8](12.0)
    var c = min(max(v, lo), hi)
    var c3 = c * c * c
    var inner = SIMD[DType.float64, 8](0.7978845608028654) * fma(
        SIMD[DType.float64, 8](0.044715), c3, c
    )
    return 0.5 * c * (1.0 + tanh(inner))


@always_inline
def _layernorm_simd8(v: SIMD[DType.float64, 8]) -> SIMD[DType.float64, 8]:
    var mean = v.reduce_add() / 8.0
    var centered = v - SIMD[DType.float64, 8](mean)
    var var_val = (centered * centered).reduce_add() / 8.0
    var inv_std = 1.0 / sqrt(var_val + 1e-6)
    return centered * inv_std


@always_inline
def _tf_project_in(vec: SIMD[DType.float64, 8]) -> SIMD[DType.float64, 8]:
    var out = SIMD[DType.float64, 8](0.0)
    out[0] = (SIMD[DType.float64, 8](0.95, 0.15, 0.10, 0.05, 0.25, 0.05, 0.10, 0.05) * vec).reduce_add()
    out[1] = (SIMD[DType.float64, 8](0.20, 0.90, 0.15, 0.10, 0.15, 0.05, 0.05, 0.05) * vec).reduce_add()
    out[2] = (SIMD[DType.float64, 8](0.10, 0.20, 0.85, 0.20, 0.10, 0.20, 0.10, 0.10) * vec).reduce_add()
    out[3] = (SIMD[DType.float64, 8](0.05, 0.15, 0.20, 0.90, 0.10, 0.10, 0.05, 0.05) * vec).reduce_add()
    out[4] = (SIMD[DType.float64, 8](0.25, 0.15, 0.10, 0.05, 1.05, 0.10, 0.10, 0.10) * vec).reduce_add()
    out[5] = (SIMD[DType.float64, 8](0.10, 0.05, 0.20, 0.10, 0.15, 0.95, 0.10, 0.10) * vec).reduce_add()
    out[6] = (SIMD[DType.float64, 8](0.15, 0.05, 0.10, 0.05, 0.15, 0.10, 0.95, 0.30) * vec).reduce_add()
    out[7] = (SIMD[DType.float64, 8](0.10, 0.05, 0.10, 0.05, 0.15, 0.10, 0.30, 0.95) * vec).reduce_add()
    return out


@always_inline
def _tf_project_q(vec: SIMD[DType.float64, 8]) -> SIMD[DType.float64, 8]:
    var out = SIMD[DType.float64, 8](0.0)
    out[0] = (SIMD[DType.float64, 8](0.70, 0.25, 0.10, 0.05, 0.15, 0.05, 0.05, 0.00) * vec).reduce_add()
    out[1] = (SIMD[DType.float64, 8](0.20, 0.75, 0.15, 0.10, 0.10, 0.05, 0.00, 0.05) * vec).reduce_add()
    out[2] = (SIMD[DType.float64, 8](0.10, 0.20, 0.70, 0.20, 0.05, 0.15, 0.05, 0.05) * vec).reduce_add()
    out[3] = (SIMD[DType.float64, 8](0.05, 0.10, 0.20, 0.75, 0.05, 0.10, 0.05, 0.05) * vec).reduce_add()
    out[4] = (SIMD[DType.float64, 8](0.15, 0.05, 0.05, 0.00, 0.80, 0.20, 0.10, 0.10) * vec).reduce_add()
    out[5] = (SIMD[DType.float64, 8](0.05, 0.05, 0.15, 0.05, 0.20, 0.75, 0.15, 0.10) * vec).reduce_add()
    out[6] = (SIMD[DType.float64, 8](0.10, 0.00, 0.05, 0.05, 0.15, 0.10, 0.75, 0.25) * vec).reduce_add()
    out[7] = (SIMD[DType.float64, 8](0.05, 0.05, 0.05, 0.05, 0.15, 0.10, 0.25, 0.75) * vec).reduce_add()
    return out


@always_inline
def _tf_project_k(vec: SIMD[DType.float64, 8]) -> SIMD[DType.float64, 8]:
    var out = SIMD[DType.float64, 8](0.0)
    out[0] = (SIMD[DType.float64, 8](0.75, 0.20, 0.10, 0.05, 0.15, 0.05, 0.05, 0.05) * vec).reduce_add()
    out[1] = (SIMD[DType.float64, 8](0.20, 0.75, 0.15, 0.10, 0.10, 0.05, 0.05, 0.05) * vec).reduce_add()
    out[2] = (SIMD[DType.float64, 8](0.10, 0.15, 0.75, 0.15, 0.10, 0.15, 0.05, 0.05) * vec).reduce_add()
    out[3] = (SIMD[DType.float64, 8](0.05, 0.10, 0.15, 0.75, 0.05, 0.10, 0.05, 0.05) * vec).reduce_add()
    out[4] = (SIMD[DType.float64, 8](0.20, 0.10, 0.05, 0.05, 0.80, 0.15, 0.10, 0.10) * vec).reduce_add()
    out[5] = (SIMD[DType.float64, 8](0.05, 0.05, 0.15, 0.05, 0.15, 0.75, 0.10, 0.10) * vec).reduce_add()
    out[6] = (SIMD[DType.float64, 8](0.05, 0.05, 0.05, 0.05, 0.15, 0.10, 0.75, 0.20) * vec).reduce_add()
    out[7] = (SIMD[DType.float64, 8](0.05, 0.05, 0.05, 0.05, 0.15, 0.10, 0.20, 0.75) * vec).reduce_add()
    return out


@always_inline
def _tf_project_v(vec: SIMD[DType.float64, 8]) -> SIMD[DType.float64, 8]:
    var out = SIMD[DType.float64, 8](0.0)
    out[0] = (SIMD[DType.float64, 8](0.80, 0.15, 0.10, 0.05, 0.20, 0.05, 0.05, 0.05) * vec).reduce_add()
    out[1] = (SIMD[DType.float64, 8](0.15, 0.80, 0.15, 0.10, 0.10, 0.05, 0.05, 0.05) * vec).reduce_add()
    out[2] = (SIMD[DType.float64, 8](0.10, 0.15, 0.75, 0.15, 0.10, 0.15, 0.05, 0.05) * vec).reduce_add()
    out[3] = (SIMD[DType.float64, 8](0.05, 0.10, 0.15, 0.80, 0.05, 0.10, 0.05, 0.05) * vec).reduce_add()
    out[4] = (SIMD[DType.float64, 8](0.20, 0.10, 0.05, 0.05, 0.85, 0.15, 0.10, 0.10) * vec).reduce_add()
    out[5] = (SIMD[DType.float64, 8](0.05, 0.05, 0.15, 0.05, 0.15, 0.80, 0.10, 0.10) * vec).reduce_add()
    out[6] = (SIMD[DType.float64, 8](0.10, 0.05, 0.05, 0.05, 0.10, 0.10, 0.80, 0.20) * vec).reduce_add()
    out[7] = (SIMD[DType.float64, 8](0.05, 0.05, 0.05, 0.05, 0.10, 0.10, 0.20, 0.80) * vec).reduce_add()
    return out


@always_inline
def _tf_project_out(vec: SIMD[DType.float64, 8]) -> SIMD[DType.float64, 8]:
    var out = SIMD[DType.float64, 8](0.0)
    out[0] = (SIMD[DType.float64, 8](0.55, 0.10, 0.08, 0.05, 0.15, 0.05, 0.05, 0.03) * vec).reduce_add()
    out[1] = (SIMD[DType.float64, 8](0.10, 0.55, 0.10, 0.08, 0.10, 0.05, 0.03, 0.03) * vec).reduce_add()
    out[2] = (SIMD[DType.float64, 8](0.08, 0.10, 0.50, 0.10, 0.08, 0.10, 0.03, 0.03) * vec).reduce_add()
    out[3] = (SIMD[DType.float64, 8](0.05, 0.08, 0.10, 0.50, 0.05, 0.08, 0.03, 0.03) * vec).reduce_add()
    out[4] = (SIMD[DType.float64, 8](0.15, 0.10, 0.05, 0.05, 0.60, 0.10, 0.08, 0.08) * vec).reduce_add()
    out[5] = (SIMD[DType.float64, 8](0.05, 0.05, 0.10, 0.05, 0.10, 0.55, 0.08, 0.08) * vec).reduce_add()
    out[6] = (SIMD[DType.float64, 8](0.05, 0.03, 0.05, 0.03, 0.08, 0.08, 0.55, 0.15) * vec).reduce_add()
    out[7] = (SIMD[DType.float64, 8](0.03, 0.03, 0.05, 0.03, 0.08, 0.08, 0.15, 0.55) * vec).reduce_add()
    return out


@export("hgb_mojo_governor_transformer_otel_step")
def hgb_mojo_governor_transformer_otel_step(
    frames_ptr: Pointer[Float64, ImmOrigin],
    seq_len: Int32,
    setpoint: Float64,
    dt_secs: Float64,
    kp: Float64,
    ki: Float64,
    kd: Float64,
    current_state: Int32,
    dwell_elapsed_secs: Float64,
    min_dwell_secs: Float64,
    in_out_pid_state_ptr: Pointer[Float64, MutOrigin],
    out_metrics_ptr: Pointer[Float64, MutOrigin],
) abi("C") -> Int32:
    """2-head causal self-attention Transformer + LayerNorm + GELU FFN + PID state machine.

    frames_ptr (seq_len x 8 Float64):
        [p99_ms_norm, queue_norm, cpu_load, mem_trend_norm,
         err_rate, thermal_norm, icache_miss_norm, branch_mispredict_norm]
    in_out_pid_state_ptr (4 Float64):
        [integral, prev_error, filtered_deriv, residual_attn_ema]
    out_metrics_ptr (5 Float64):
        [degradation_prob, attention_entropy, predicted_lead_ms, transformer_pid_u, attn_peak_step]
    Returns next state code: 0=CLOSED, 1=HALF_OPEN, 2=OPEN, 3=RECOVERY.
    """
    if seq_len <= 0:
        return -1
    if (
        Int(frames_ptr) == 0
        or Int(in_out_pid_state_ptr) == 0
        or Int(out_metrics_ptr) == 0
    ):
        return -2

    var total_frames = Int(seq_len)
    var t_count = total_frames if total_frames <= TRANSFORMER_MAX_SEQ else TRANSFORMER_MAX_SEQ
    var start_frame = total_frames - t_count

    var x_seq = stack_allocation[64, Float64]()
    var q_buf = stack_allocation[64, Float64]()
    var k_buf = stack_allocation[64, Float64]()
    var v_buf = stack_allocation[64, Float64]()
    var sevs = stack_allocation[8, Float64]()
    var attn_last_avg = stack_allocation[8, Float64]()
    var score_buf = stack_allocation[8, Float64]()
    var prob_buf = stack_allocation[8, Float64]()

    var sev_weights = SIMD[DType.float64, 8](0.25, 0.20, 0.15, 0.10, 0.15, 0.08, 0.04, 0.03)
    var pos_pattern = SIMD[DType.float64, 8](1.0, -0.5, 1.0, -0.5, 1.0, -0.5, 1.0, -0.5)
    var lo_bounds = SIMD[DType.float64, 8](0.0, 0.0, 0.0, -2.0, 0.0, -0.5, 0.0, 0.0)
    var hi_bounds = SIMD[DType.float64, 8](4.0, 4.0, 4.0, 4.0, 4.0, 4.0, 4.0, 4.0)

    var max_sev: Float64 = 0.0
    for t in range(t_count):
        var raw_f = frames_ptr.unsafe_offset((start_frame + t) * TRANSFORMER_DIM).unsafe_load[width=8]()
        var cf = min(max(raw_f, lo_bounds), hi_bounds)
        var cf_pos = max(cf, SIMD[DType.float64, 8](0.0))
        var sev = (sev_weights * cf_pos).reduce_add()
        sevs[unsafe_offset=t] = sev
        if sev > max_sev:
            max_sev = sev

        var pos_bias = 0.04 * Float64(t + 1) / Float64(t_count)
        var x_t = _tf_project_in(cf) + pos_pattern * pos_bias
        x_seq.unsafe_offset(t * 8).unsafe_store[width=8](x_t)

        var ln1 = _layernorm_simd8(x_t)
        q_buf.unsafe_offset(t * 8).unsafe_store[width=8](_tf_project_q(ln1))
        k_buf.unsafe_offset(t * 8).unsafe_store[width=8](_tf_project_k(ln1))
        v_buf.unsafe_offset(t * 8).unsafe_store[width=8](_tf_project_v(ln1))
        attn_last_avg[unsafe_offset=t] = 0.0

    var last_t = t_count - 1
    var ctx_h0 = SIMD[DType.float64, 4](0.0)
    var ctx_h1 = SIMD[DType.float64, 4](0.0)

    for h in range(2):
        var head_off = h * 4
        var q_last = q_buf.unsafe_offset(last_t * 8 + head_off).unsafe_load[width=4]()
        var max_score: Float64 = -1e30
        for s in range(t_count):
            var k_s = k_buf.unsafe_offset(s * 8 + head_off).unsafe_load[width=4]()
            var dot_qk = (q_last * k_s).reduce_add()
            var sc = dot_qk * 0.5 - 0.12 * Float64(last_t - s) + 2.4 * sevs[unsafe_offset=s]
            score_buf[unsafe_offset=s] = sc
            if sc > max_score:
                max_score = sc

        var sum_w: Float64 = 0.0
        for s in range(t_count):
            var w = exp(score_buf[unsafe_offset=s] - max_score)
            prob_buf[unsafe_offset=s] = w
            sum_w += w

        var inv_sum_w = 1.0 / max(sum_w, 1e-15)
        for s in range(t_count):
            var p_s = prob_buf[unsafe_offset=s] * inv_sum_w
            attn_last_avg[unsafe_offset=s] = attn_last_avg[unsafe_offset=s] + 0.5 * p_s
            var v_s = v_buf.unsafe_offset(s * 8 + head_off).unsafe_load[width=4]()
            if h == 0:
                ctx_h0 += v_s * p_s
            else:
                ctx_h1 += v_s * p_s

    var ctx = SIMD[DType.float64, 8](
        ctx_h0[0], ctx_h0[1], ctx_h0[2], ctx_h0[3],
        ctx_h1[0], ctx_h1[1], ctx_h1[2], ctx_h1[3],
    )
    var x_last = x_seq.unsafe_offset(last_t * 8).unsafe_load[width=8]()
    var x_mid = x_last + _tf_project_out(ctx)
    var ln2 = _layernorm_simd8(x_mid)
    var ff_h = _gelu_simd8(_tf_project_in(ln2) + SIMD[DType.float64, 8](-0.15))
    var h_final = x_mid + _tf_project_out(ff_h)

    var entropy: Float64 = 0.0
    var peak_step: Int = 0
    var peak_attn: Float64 = -1.0
    for s in range(t_count):
        var p = attn_last_avg[unsafe_offset=s]
        entropy -= p * _ln_f64(max(p, 1e-12))
        if p > peak_attn:
            peak_attn = p
            peak_step = s

    var last_sev = sevs[unsafe_offset=last_t]
    var seq_trend: Float64 = (last_sev - sevs[unsafe_offset=0]) if t_count >= 2 else 0.0
    var prev_res = in_out_pid_state_ptr[unsafe_offset=3]

    var w_deg = SIMD[DType.float64, 8](0.42, 0.36, 0.26, 0.24, 0.52, 0.32, 0.20, 0.18)
    var logit = (
        (w_deg * h_final).reduce_add() * 0.14
        + 2.35 * last_sev
        + 0.40 * max_sev
        + 1.15 * max(0.0, seq_trend)
        + 0.45 * prev_res
        - 2.05
    )
    var deg_prob = _sigmoid_f64(logit)

    var norm_denom = _ln_f64(Float64(t_count if t_count >= 2 else 2))
    var attn_focus = _clamp_f64(1.0 - entropy / max(0.5, norm_denom), 0.0, 1.0)
    var inst_res = _clamp_f64(
        0.65 * deg_prob + 0.35 * attn_focus * max(last_sev, 0.5 * max_sev),
        0.0,
        1.5,
    )
    var new_res_ema = 0.25 * inst_res + 0.75 * prev_res

    var hazard = _clamp_f64(
        0.45 * max(0.0, seq_trend) + 0.95 * deg_prob + 0.25 * new_res_ema,
        0.0,
        1.4,
    )
    var predicted_lead_ms = _clamp_f64(1500.0 - 1050.0 * hazard, 80.0, 1500.0)

    var dt = dt_secs if dt_secs > 0.0001 else 0.001
    var measured_risk = _clamp_f64(max(last_sev, 0.45 * last_sev + 0.55 * deg_prob), 0.0, 2.0)
    var sp = _clamp_f64(setpoint, 0.0, 1.0)
    var err = measured_risk - sp

    var integ = in_out_pid_state_ptr[unsafe_offset=0]
    if err <= 0.0 and integ > 0.0:
        integ = max(0.0, integ + ki * err * dt)
    else:
        integ = _clamp_f64(integ + ki * err * dt, -2.0, 2.0)

    var prev_err = in_out_pid_state_ptr[unsafe_offset=1]
    var prev_filt_d = in_out_pid_state_ptr[unsafe_offset=2]
    var raw_d = (err - prev_err) / dt
    var alpha_d = dt / (0.25 + dt)
    var filt_d = alpha_d * raw_d + (1.0 - alpha_d) * prev_filt_d
    var transformer_ff = 2.2 * max(0.0, deg_prob - 0.38) + 0.5 * new_res_ema
    var transformer_pid_u = (kp * err) + integ + (kd * filt_d) + transformer_ff

    in_out_pid_state_ptr[unsafe_offset=0] = integ
    in_out_pid_state_ptr[unsafe_offset=1] = err
    in_out_pid_state_ptr[unsafe_offset=2] = filt_d
    in_out_pid_state_ptr[unsafe_offset=3] = new_res_ema

    var dwell = max(dwell_elapsed_secs, 0.0)
    var min_dwell = max(min_dwell_secs, 0.0)
    var next_state: Int32
    if current_state == 0: # CLOSED
        if (deg_prob >= 0.78 and dwell >= min_dwell) or (
            last_sev >= 0.90 and transformer_pid_u >= 1.8
        ):
            next_state = 2 # OPEN
        elif (
            deg_prob >= 0.48 or (new_res_ema >= 0.45 and seq_trend > 0.12)
        ) and dwell >= 0.25 * min_dwell:
            next_state = 1 # HALF_OPEN
        else:
            next_state = 0
    elif current_state == 1: # HALF_OPEN
        if (deg_prob >= 0.76 or last_sev >= 0.85) and dwell >= min_dwell:
            next_state = 2 # OPEN
        elif deg_prob <= 0.28 and last_sev <= 0.30 and dwell >= min_dwell:
            next_state = 0 # CLOSED
        else:
            next_state = 1
    elif current_state == 2: # OPEN
        if dwell >= min_dwell and deg_prob <= 0.42 and last_sev <= 0.40:
            next_state = 3 # RECOVERY
        else:
            next_state = 2
    elif current_state == 3: # RECOVERY
        if (deg_prob >= 0.72 or last_sev >= 0.80) and dwell >= 0.5 * min_dwell:
            next_state = 2 # OPEN
        elif deg_prob <= 0.25 and last_sev <= 0.25 and dwell >= min_dwell:
            next_state = 0 # CLOSED
        else:
            next_state = 3
    else:
        next_state = 0

    out_metrics_ptr[unsafe_offset=0] = deg_prob
    out_metrics_ptr[unsafe_offset=1] = entropy
    out_metrics_ptr[unsafe_offset=2] = predicted_lead_ms
    out_metrics_ptr[unsafe_offset=3] = transformer_pid_u
    out_metrics_ptr[unsafe_offset=4] = Float64(peak_step)
    return next_state


# ==============================================================================
# 7. Predictive PID Governor with Online Autoregressive AR(4) ML Hysteresis
# ==============================================================================

comptime AR_HYST_ORDER: Int = 4
comptime AR_HYST_DEFAULT_LR: Float64 = 0.55
comptime AR_HYST_LEAK: Float64 = 0.0005


@always_inline
def _ar_get_lag4(
    ptr: Pointer[Float64, ImmOrigin],
    idx: Int,
    denom: Float64,
) -> SIMD[DType.float64, 4]:
    var i0 = idx - 1 if idx >= 1 else 0
    var i1 = idx - 2 if idx >= 2 else 0
    var i2 = idx - 3 if idx >= 3 else 0
    var i3 = idx - 4 if idx >= 4 else 0
    return SIMD[DType.float64, 4](
        _clamp_f64(ptr[unsafe_offset=i0] / denom, 0.0, 2.5),
        _clamp_f64(ptr[unsafe_offset=i1] / denom, 0.0, 2.5),
        _clamp_f64(ptr[unsafe_offset=i2] / denom, 0.0, 2.5),
        _clamp_f64(ptr[unsafe_offset=i3] / denom, 0.0, 2.5),
    )


@always_inline
def _ar_nlms_channel_update(
    hist_ptr: Pointer[Float64, ImmOrigin],
    idx: Int,
    denom: Float64,
    lr: Float64,
    leak: Float64,
    ar_state_ptr: Pointer[Float64, MutOrigin],
    w_off: Int,
    b_off: Int,
) -> Float64:
    var lag = _ar_get_lag4(hist_ptr, idx, denom)
    var w = SIMD[DType.float64, 4](
        ar_state_ptr[unsafe_offset=w_off],
        ar_state_ptr[unsafe_offset=w_off + 1],
        ar_state_ptr[unsafe_offset=w_off + 2],
        ar_state_ptr[unsafe_offset=w_off + 3],
    )
    var bias = ar_state_ptr[unsafe_offset=b_off]
    var pred = (w * lag).reduce_add() + bias
    var actual = _clamp_f64(hist_ptr[unsafe_offset=idx] / denom, 0.0, 2.5)
    var err = actual - pred
    var norm = 1e-6 + 1.0 + (lag * lag).reduce_add()
    var step = lr * err / norm
    var w_lo = SIMD[DType.float64, 4](-2.5)
    var w_hi = SIMD[DType.float64, 4](2.5)
    var new_w = min(max(w * (1.0 - leak) + lag * step, w_lo), w_hi)
    var new_bias = _clamp_f64(bias * (1.0 - leak) + step, -1.5, 1.5)
    ar_state_ptr[unsafe_offset=w_off] = new_w[0]
    ar_state_ptr[unsafe_offset=w_off + 1] = new_w[1]
    ar_state_ptr[unsafe_offset=w_off + 2] = new_w[2]
    ar_state_ptr[unsafe_offset=w_off + 3] = new_w[3]
    ar_state_ptr[unsafe_offset=b_off] = new_bias
    return err


@always_inline
def _ar_forecast_step(
    buf: SIMD[DType.float64, 4],
    w: SIMD[DType.float64, 4],
    bias: Float64,
) -> Float64:
    return _clamp_f64((w * buf).reduce_add() + bias, 0.0, 2.5)


@export("hgb_mojo_governor_ar_hysteresis_step")
def hgb_mojo_governor_ar_hysteresis_step(
    thermal_history_ptr: Pointer[Float64, ImmOrigin],
    mem_pressure_history_ptr: Pointer[Float64, ImmOrigin],
    history_len: Int32,
    thermal_limit_c: Float64,
    mem_limit_pct: Float64,
    dt_secs: Float64,
    kp: Float64,
    ki: Float64,
    kd: Float64,
    current_state: Int32,
    dwell_elapsed_secs: Float64,
    min_dwell_secs: Float64,
    in_out_ar_state_ptr: Pointer[Float64, MutOrigin], # 16 Float64s: [0..3]=AR(4) thermal weights, [4..7]=AR(4) mem weights, [8]=thermal_bias, [9]=mem_bias, [10]=pid_integral, [11]=prev_err, [12]=filt_deriv, [13]=pred_ema, [14]=updates_count, [15]=learning_rate
    out_metrics_ptr: Pointer[Float64, MutOrigin],      # 6 Float64s: [0]=pred_thermal_next_c, [1]=pred_mem_next_pct, [2]=throttle_risk_prob, [3]=lead_time_ms, [4]=ar_pid_u, [5]=one_step_residual_mse
) abi("C") -> Int32:
    """Online AR(4) NLMS predictive PID governor with leaky L2 forgetting, 3-step horizon
    extrapolation (t+1, t+2, t+3), and proactive hysteresis state transitions.

    States:
        0 = CLOSED, 1 = HALF_OPEN, 2 = OPEN, 3 = RECOVERY
    """
    if history_len <= 0:
        return -1
    if (
        Int(thermal_history_ptr) == 0
        or Int(mem_pressure_history_ptr) == 0
        or Int(in_out_ar_state_ptr) == 0
        or Int(out_metrics_ptr) == 0
    ):
        return -2

    var n = Int(history_len)
    var t_lim = max(thermal_limit_c, 20.0)
    var m_lim = max(mem_limit_pct, 10.0)

    if in_out_ar_state_ptr[unsafe_offset=14] <= 0.0:
        in_out_ar_state_ptr[unsafe_offset=0] = 0.55
        in_out_ar_state_ptr[unsafe_offset=1] = 0.25
        in_out_ar_state_ptr[unsafe_offset=2] = 0.15
        in_out_ar_state_ptr[unsafe_offset=3] = 0.05
        in_out_ar_state_ptr[unsafe_offset=4] = 0.55
        in_out_ar_state_ptr[unsafe_offset=5] = 0.25
        in_out_ar_state_ptr[unsafe_offset=6] = 0.15
        in_out_ar_state_ptr[unsafe_offset=7] = 0.05
        in_out_ar_state_ptr[unsafe_offset=8] = 0.0
        in_out_ar_state_ptr[unsafe_offset=9] = 0.0
        in_out_ar_state_ptr[unsafe_offset=10] = 0.0
        in_out_ar_state_ptr[unsafe_offset=11] = 0.0
        in_out_ar_state_ptr[unsafe_offset=12] = 0.0
        in_out_ar_state_ptr[unsafe_offset=13] = 0.0
        in_out_ar_state_ptr[unsafe_offset=14] = 0.0
        if in_out_ar_state_ptr[unsafe_offset=15] <= 0.0:
            in_out_ar_state_ptr[unsafe_offset=15] = AR_HYST_DEFAULT_LR

    var lr = _clamp_f64(in_out_ar_state_ptr[unsafe_offset=15], 0.05, 1.2)
    in_out_ar_state_ptr[unsafe_offset=15] = lr

    var mse_acc: Float64 = 0.0
    if n >= 2:
        if in_out_ar_state_ptr[unsafe_offset=14] <= 0.0:
            var start_idx = 1 if n <= 17 else n - 16
            var last_mse: Float64 = 0.0
            for idx in range(start_idx, n):
                var et = _ar_nlms_channel_update(
                    thermal_history_ptr, idx, t_lim, lr, AR_HYST_LEAK, in_out_ar_state_ptr, 0, 8
                )
                var em = _ar_nlms_channel_update(
                    mem_pressure_history_ptr, idx, m_lim, lr, AR_HYST_LEAK, in_out_ar_state_ptr, 4, 9
                )
                last_mse = 0.5 * (et * et + em * em)
                in_out_ar_state_ptr[unsafe_offset=14] = in_out_ar_state_ptr[unsafe_offset=14] + 1.0
            mse_acc = last_mse
        else:
            var et = _ar_nlms_channel_update(
                thermal_history_ptr, n - 1, t_lim, lr, AR_HYST_LEAK, in_out_ar_state_ptr, 0, 8
            )
            var em = _ar_nlms_channel_update(
                mem_pressure_history_ptr, n - 1, m_lim, lr, AR_HYST_LEAK, in_out_ar_state_ptr, 4, 9
            )
            mse_acc = 0.5 * (et * et + em * em)
            in_out_ar_state_ptr[unsafe_offset=14] = in_out_ar_state_ptr[unsafe_offset=14] + 1.0
    else:
        in_out_ar_state_ptr[unsafe_offset=14] = in_out_ar_state_ptr[unsafe_offset=14] + 1.0

    var wt = SIMD[DType.float64, 4](
        in_out_ar_state_ptr[unsafe_offset=0],
        in_out_ar_state_ptr[unsafe_offset=1],
        in_out_ar_state_ptr[unsafe_offset=2],
        in_out_ar_state_ptr[unsafe_offset=3],
    )
    var wm = SIMD[DType.float64, 4](
        in_out_ar_state_ptr[unsafe_offset=4],
        in_out_ar_state_ptr[unsafe_offset=5],
        in_out_ar_state_ptr[unsafe_offset=6],
        in_out_ar_state_ptr[unsafe_offset=7],
    )
    var bt = in_out_ar_state_ptr[unsafe_offset=8]
    var bm = in_out_ar_state_ptr[unsafe_offset=9]

    var buf_t = _ar_get_lag4(thermal_history_ptr, n, t_lim)
    var pt1 = _ar_forecast_step(buf_t, wt, bt)
    var pt2 = _ar_forecast_step(SIMD[DType.float64, 4](pt1, buf_t[0], buf_t[1], buf_t[2]), wt, bt)
    var pt3 = _ar_forecast_step(SIMD[DType.float64, 4](pt2, pt1, buf_t[0], buf_t[1]), wt, bt)

    var buf_m = _ar_get_lag4(mem_pressure_history_ptr, n, m_lim)
    var pm1 = _ar_forecast_step(buf_m, wm, bm)
    var pm2 = _ar_forecast_step(SIMD[DType.float64, 4](pm1, buf_m[0], buf_m[1], buf_m[2]), wm, bm)
    var pm3 = _ar_forecast_step(SIMD[DType.float64, 4](pm2, pm1, buf_m[0], buf_m[1]), wm, bm)

    var pred_thermal_next_c = pt1 * t_lim
    var pred_mem_next_pct = pm1 * m_lim

    var curr_t = buf_t[0]
    var curr_m = buf_m[0]
    var curr_risk = max(curr_t, curr_m)
    var pred_t_peak = max(pt1, max(pt2, pt3))
    var pred_m_peak = max(pm1, max(pm2, pm3))
    var pred_peak = max(pred_t_peak, pred_m_peak)
    var slope_t = (pt3 - curr_t) / 3.0
    var slope_m = (pm3 - curr_m) / 3.0
    var max_slope = max(slope_t, max(slope_m, 0.0))

    var risk_raw = max(pred_peak, 0.40 * curr_risk + 0.60 * pred_peak)
    var logit = 8.5 * (risk_raw - 0.84) + 12.0 * max_slope - 0.35
    var inst_prob = _sigmoid_f64(logit)
    var prev_ema = in_out_ar_state_ptr[unsafe_offset=13]
    var pred_ema = (0.55 * inst_prob + 0.45 * prev_ema) if in_out_ar_state_ptr[unsafe_offset=14] > 1.0 else inst_prob
    in_out_ar_state_ptr[unsafe_offset=13] = pred_ema
    var throttle_risk_prob = _clamp_f64(max(inst_prob, 0.5 * inst_prob + 0.5 * pred_ema), 0.0, 1.0)

    var dt = dt_secs if dt_secs > 0.0001 else 0.001
    var lead_time_ms: Float64
    if curr_risk >= 1.0:
        lead_time_ms = 0.0
    elif max_slope > 1e-5:
        var steps_to_breach = max(0.0, (1.0 - curr_risk) / max_slope)
        lead_time_ms = _clamp_f64(steps_to_breach * dt * 1000.0, 50.0, 10000.0)
    else:
        lead_time_ms = _clamp_f64(10000.0 * (1.0 - 0.6 * throttle_risk_prob), 100.0, 10000.0)

    var sp: Float64 = 0.78
    var err = risk_raw - sp
    var integ = in_out_ar_state_ptr[unsafe_offset=10]
    if err <= 0.0 and integ > 0.0:
        integ = max(0.0, integ + ki * err * dt)
    else:
        integ = _clamp_f64(integ + ki * err * dt, -2.0, 2.0)

    var prev_err = in_out_ar_state_ptr[unsafe_offset=11]
    var prev_filt_d = in_out_ar_state_ptr[unsafe_offset=12]
    var raw_d = (err - prev_err) / dt
    var alpha_d = dt / (0.25 + dt)
    var filt_d = alpha_d * raw_d + (1.0 - alpha_d) * prev_filt_d
    var ar_ff = 2.0 * max(0.0, throttle_risk_prob - 0.45) + 3.5 * max_slope
    var ar_pid_u = (kp * err) + integ + (kd * filt_d) + ar_ff

    in_out_ar_state_ptr[unsafe_offset=10] = integ
    in_out_ar_state_ptr[unsafe_offset=11] = err
    in_out_ar_state_ptr[unsafe_offset=12] = filt_d

    var dwell = max(dwell_elapsed_secs, 0.0)
    var min_dwell = max(min_dwell_secs, 0.0)
    var next_state: Int32
    if current_state == 0: # CLOSED
        if (curr_risk >= 0.98 and dwell >= min_dwell) or (
            pred_peak >= 1.01 and throttle_risk_prob >= 0.78 and dwell >= min_dwell
        ):
            next_state = 2 # OPEN
        elif (throttle_risk_prob >= 0.48 or pred_peak >= 0.92) and dwell >= 0.25 * min_dwell:
            next_state = 1 # HALF_OPEN
        else:
            next_state = 0
    elif current_state == 1: # HALF_OPEN
        if (curr_risk >= 0.96 or (pred_peak >= 0.99 and throttle_risk_prob >= 0.72)) and (
            dwell >= min_dwell
        ):
            next_state = 2 # OPEN
        elif (
            curr_risk <= 0.75
            and pred_peak <= 0.78
            and throttle_risk_prob <= 0.25
            and dwell >= min_dwell
        ):
            next_state = 0 # CLOSED
        else:
            next_state = 1
    elif current_state == 2: # OPEN
        if dwell >= min_dwell and curr_risk <= 0.82 and pred_peak < 0.90 and throttle_risk_prob < 0.45:
            next_state = 3 # RECOVERY
        else:
            next_state = 2
    elif current_state == 3: # RECOVERY
        if (curr_risk >= 0.96 or pred_peak >= 0.99) and dwell >= 0.5 * min_dwell:
            next_state = 2 # OPEN
        elif (
            curr_risk <= 0.75
            and pred_peak <= 0.78
            and throttle_risk_prob <= 0.25
            and dwell >= min_dwell
        ):
            next_state = 0 # CLOSED
        else:
            next_state = 3
    else:
        next_state = 0

    out_metrics_ptr[unsafe_offset=0] = pred_thermal_next_c
    out_metrics_ptr[unsafe_offset=1] = pred_mem_next_pct
    out_metrics_ptr[unsafe_offset=2] = throttle_risk_prob
    out_metrics_ptr[unsafe_offset=3] = lead_time_ms
    out_metrics_ptr[unsafe_offset=4] = ar_pid_u
    out_metrics_ptr[unsafe_offset=5] = mse_acc
    return next_state


# ==============================================================================
# 8. Actor-Critic Reinforcement Learning Hybrid Neural-PID Governor
# ==============================================================================
# Weight buffer layout (RL_WEIGHTS_LEN = 256 Float64s, byte-exact across Mojo/Python/Rust):
#   [  0.. 64): W_actor_h (8x8 row-major)
#   [ 64.. 72): b_actor_h (8)
#   [ 72..112): W_actor_out (5x8 row-major -> kp_mod, ki_mod, kd_mod, npu_logit, prune_logit)
#   [112..117): b_actor_out (5)
#   [117..122): log_std (5)
#   [122..186): W_critic_h (8x8 row-major)
#   [186..194): b_critic_h (8)
#   [194..202): w_critic_v (8)
#   [202]     : b_critic_v (1)
#   [203..227): W_pred (3x8 row-major -> pred_dthermal_norm, pred_dmem_norm, risk_logit)
#   [227..230): b_pred (3)
#   [230..238): meta (running_reward_ema, updates_count, episode_steps,
#                     policy_grad_ema, critic_loss_ema, pred_mse_ema, actor_lr, critic_lr)
#   [238]     : RL_WEIGHTS_MAGIC (1380732493.0)
#   [239..256): reserved (17 floats)
#
# RL state buffer layout (RL_STATE_LEN = 16 Float64s):
#   [0]=pid_integral, [1]=pid_prev_error, [2]=pid_filtered_deriv, [3]=prev_u,
#   [4]=prev_npu_freq_scale, [5]=prev_context_prune_ratio, [6]=risk_ema,
#   [7]=step_count, [8]=last_reward, [9]=prev_state_value, [10]=last_action_regime,
#   [11..16)=reserved
#
# Output metrics buffer layout (RL_OUT_METRICS_LEN = 12 Float64s):
#   [0]=eff_kp, [1]=eff_ki, [2]=eff_kd, [3]=fused_u,
#   [4]=target_npu_freq_scale [0.25, 1.0], [5]=target_context_prune_ratio [0.0, 0.70],
#   [6]=pred_thermal_next_c, [7]=pred_mem_next_pct, [8]=throttle_risk_prob,
#   [9]=throttle_lead_ms, [10]=state_value V(s_t), [11]=action_regime (0..3)

comptime RL_WEIGHTS_LEN: Int = 256
comptime RL_STATE_LEN: Int = 16
comptime RL_OUT_METRICS_LEN: Int = 12
comptime RL_TRAIN_METRICS_LEN: Int = 6
comptime RL_WEIGHTS_MAGIC: Float64 = 1380732493.0

comptime RL_OFF_W_ACTOR_H: Int = 0
comptime RL_OFF_B_ACTOR_H: Int = 64
comptime RL_OFF_W_ACTOR_OUT: Int = 72
comptime RL_OFF_B_ACTOR_OUT: Int = 112
comptime RL_OFF_LOG_STD: Int = 117
comptime RL_OFF_W_CRITIC_H: Int = 122
comptime RL_OFF_B_CRITIC_H: Int = 186
comptime RL_OFF_W_CRITIC_V: Int = 194
comptime RL_OFF_B_CRITIC_V: Int = 202
comptime RL_OFF_W_PRED: Int = 203
comptime RL_OFF_B_PRED: Int = 227
comptime RL_OFF_META: Int = 230
comptime RL_OFF_MAGIC: Int = 238


def _rl_seed_prior_weights(weights_ptr: Pointer[Float64, MutOrigin]):
    """Seeds offline-RL-converged Actor-Critic + Forward Dynamics prior weights."""
    weights_ptr.unsafe_offset(0).unsafe_store[width=8](SIMD[DType.float64, 8](0.07876276, -0.02623028, 0.05885622, 0.1074986, 0.07001056, 0.05762259, 0.2909275, -0.22306891))
    weights_ptr.unsafe_offset(8).unsafe_store[width=8](SIMD[DType.float64, 8](0.23157446, -0.12752519, 0.23527517, -0.18170341, 0.52555435, -0.22130182, 0.32334171, 0.22018445))
    weights_ptr.unsafe_offset(16).unsafe_store[width=8](SIMD[DType.float64, 8](-1.06257358, -0.16448533, 0.12902372, 0.34298566, -0.28492115, 0.34103889, 0.13450359, 0.18933634))
    weights_ptr.unsafe_offset(24).unsafe_store[width=8](SIMD[DType.float64, 8](-0.10114052, -0.2117212, -0.00305405, -0.29924424, 0.3970224, 0.0731657, 0.5502356, -0.45572671))
    weights_ptr.unsafe_offset(32).unsafe_store[width=8](SIMD[DType.float64, 8](0.51763871, -0.0963603, -0.00486603, 0.12972287, 0.50364146, -0.52515474, 0.40390926, 0.01551982))
    weights_ptr.unsafe_offset(40).unsafe_store[width=8](SIMD[DType.float64, 8](-0.40815738, -0.56840695, -0.30603215, 0.41971922, -0.12741659, 0.509331, 0.01592206, 0.27873499))
    weights_ptr.unsafe_offset(48).unsafe_store[width=8](SIMD[DType.float64, 8](0.52719598, 0.61815663, 0.61229133, -0.18737087, 0.11846083, 0.10666409, -0.74193294, 0.20908797))
    weights_ptr.unsafe_offset(56).unsafe_store[width=8](SIMD[DType.float64, 8](-0.01955748, 0.57739927, 0.01109895, -0.16508731, 0.27610927, -0.02880764, 0.40861451, 0.80361793))
    weights_ptr.unsafe_offset(64).unsafe_store[width=8](SIMD[DType.float64, 8](0.00479027, -0.39556442, 0.31124454, -0.08611011, -0.36704288, 0.11161753, -0.16242465, -0.05890808))
    weights_ptr.unsafe_offset(72).unsafe_store[width=8](SIMD[DType.float64, 8](0.00143524, -0.12879158, 0.07191811, -0.02313638, -0.00275888, 0.00485544, -0.0719616, -0.0596823))
    weights_ptr.unsafe_offset(80).unsafe_store[width=8](SIMD[DType.float64, 8](0.09244499, 0.14733731, -0.11034063, -0.0033486, 0.03079101, -0.0814477, 0.16793346, 0.18869311))
    weights_ptr.unsafe_offset(88).unsafe_store[width=8](SIMD[DType.float64, 8](-0.0191476, 0.026643, -0.04658845, 0.00766022, 0.02848621, 0.07405715, 0.00095937, -0.04804081))
    weights_ptr.unsafe_offset(96).unsafe_store[width=8](SIMD[DType.float64, 8](-0.14841716, -0.72803437, 0.74753921, -0.21860235, -0.83164842, 0.49674025, -0.46095141, -0.32329102))
    weights_ptr.unsafe_offset(104).unsafe_store[width=8](SIMD[DType.float64, 8](0.1033302, 0.5768583, -0.43855284, 0.3041039, 0.5877962, -0.24111355, 0.20694498, 0.27898776))
    weights_ptr.unsafe_offset(112).unsafe_store[width=8](SIMD[DType.float64, 8](-0.16375349, 0.25280729, -0.01260453, 1.36443114, -1.52886948, -0.2, -0.2, -0.2))
    weights_ptr.unsafe_offset(120).unsafe_store[width=8](SIMD[DType.float64, 8](-0.2, -0.2, -0.81663793, 0.26483237, 0.45568603, -0.93173993, -1.02172832, 0.92071675))
    weights_ptr.unsafe_offset(128).unsafe_store[width=8](SIMD[DType.float64, 8](-0.36099915, -4.97659988, -1.17264193, -0.04104361, 0.14087271, 0.10076787, -1.10826583, 0.33061641))
    weights_ptr.unsafe_offset(136).unsafe_store[width=8](SIMD[DType.float64, 8](-1.58524513, -4.98854069, -2.92561218, 0.0578045, 0.64053143, -0.53648211, -0.9377366, -0.58047843))
    weights_ptr.unsafe_offset(144).unsafe_store[width=8](SIMD[DType.float64, 8](-0.04281024, -4.98825425, -2.49228134, 1.60760687, 0.37604394, -0.45589826, 0.03320534, -0.82509275))
    weights_ptr.unsafe_offset(152).unsafe_store[width=8](SIMD[DType.float64, 8](0.69546852, 2.96604687, -1.6796942, -0.47758695, -0.76504734, 1.5416465, -0.92212468, -1.27489911))
    weights_ptr.unsafe_offset(160).unsafe_store[width=8](SIMD[DType.float64, 8](-1.83883589, -1.95613064, 0.24709142, 0.49872638, 0.45383781, -0.23116283, -1.05484763, 0.80223147))
    weights_ptr.unsafe_offset(168).unsafe_store[width=8](SIMD[DType.float64, 8](-1.1813865, -4.56155926, 1.85045418, -0.3498057, -0.58793747, -0.1218139, 1.72712872, 0.57400608))
    weights_ptr.unsafe_offset(176).unsafe_store[width=8](SIMD[DType.float64, 8](1.77564597, 4.98927288, -0.77630107, 1.94655108, -0.11084961, 0.02804364, -0.4723925, -1.01894522))
    weights_ptr.unsafe_offset(184).unsafe_store[width=8](SIMD[DType.float64, 8](-0.46507531, -2.82722136, 3.73022742, 4.19187004, 4.23908847, -2.25979671, -0.18092012, 2.87135304))
    weights_ptr.unsafe_offset(192).unsafe_store[width=8](SIMD[DType.float64, 8](-4.99975182, -1.38343926, 5.0, 5.0, 5.0, -5.0, 2.58015268, 3.75541907))
    weights_ptr.unsafe_offset(200).unsafe_store[width=8](SIMD[DType.float64, 8](-5.0, 3.02524204, -11.91348658, 0.12317058, -0.02744547, 0.16305853, -0.11298571, 0.02725631))
    weights_ptr.unsafe_offset(208).unsafe_store[width=8](SIMD[DType.float64, 8](-0.10791848, 0.02839587, 0.07684437, 0.11307181, -0.01138922, 0.20369539, -0.23259483, 0.18323331))
    weights_ptr.unsafe_offset(216).unsafe_store[width=8](SIMD[DType.float64, 8](0.12459825, 0.01261102, 0.0458342, 0.24594572, 1.71818844, -1.53050052, -1.0451987, 3.83137101))
    weights_ptr.unsafe_offset(224).unsafe_store[width=8](SIMD[DType.float64, 8](-1.17620238, 0.55834315, 1.51147055, -0.00323625, 0.05515139, -2.52331167, 0.0, 1200.0))
    weights_ptr.unsafe_offset(232).unsafe_store[width=8](SIMD[DType.float64, 8](0.0, 0.0, 0.0, 0.0, 0.005, 0.02, 1380732493.0, 0.0))
    weights_ptr.unsafe_offset(240).unsafe_store[width=8](SIMD[DType.float64, 8](0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))
    weights_ptr.unsafe_offset(248).unsafe_store[width=8](SIMD[DType.float64, 8](0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))


@always_inline
def _rl_normalize_state(
    thermal_c: Float64,
    dthermal_dt: Float64,
    mem_psi_pct: Float64,
    dmem_dt: Float64,
    cpu_load_pct: Float64,
    npu_freq_scale: Float64,
    token_pressure_ratio: Float64,
    error_rate: Float64,
) -> SIMD[DType.float64, 8]:
    return SIMD[DType.float64, 8](
        _clamp_f64((thermal_c - 45.0) / 40.0, -0.5, 1.8),
        _clamp_f64(dthermal_dt / 6.0, -2.0, 2.0),
        _clamp_f64(mem_psi_pct / 85.0, 0.0, 1.5),
        _clamp_f64(dmem_dt / 12.0, -2.0, 2.0),
        _clamp_f64(cpu_load_pct / 100.0, 0.0, 1.5),
        _clamp_f64((npu_freq_scale - 0.25) / 0.75, 0.0, 1.2),
        _clamp_f64(token_pressure_ratio, 0.0, 2.0),
        _clamp_f64(error_rate / 0.25, 0.0, 2.0),
    )


@always_inline
def _rl_hidden_forward(
    x: SIMD[DType.float64, 8],
    weights_ptr: Pointer[Float64, MutOrigin],
    w_off: Int,
    b_off: Int,
) -> SIMD[DType.float64, 8]:
    var z = SIMD[DType.float64, 8](0.0)
    for r in range(8):
        var row = weights_ptr.unsafe_offset(w_off + r * 8).unsafe_load[width=8]()
        z[r] = weights_ptr[unsafe_offset=b_off + r] + (row * x).reduce_add()
    return _tanh_simd8(z)


@always_inline
def _rl_critic_value(
    hc: SIMD[DType.float64, 8],
    weights_ptr: Pointer[Float64, MutOrigin],
) -> Float64:
    var wv = weights_ptr.unsafe_offset(RL_OFF_W_CRITIC_V).unsafe_load[width=8]()
    return weights_ptr[unsafe_offset=RL_OFF_B_CRITIC_V] + (wv * hc).reduce_add()


@export("hgb_mojo_neural_pid_rl_init_weights")
def hgb_mojo_neural_pid_rl_init_weights(
    weights_ptr: Pointer[Float64, MutOrigin],
    weights_len: Int32,
) abi("C") -> Int32:
    """Initializes a 256-Float64 Actor-Critic RL weight buffer with offline-converged priors."""
    if Int(weights_len) < RL_WEIGHTS_LEN:
        return -1
    if Int(weights_ptr) == 0:
        return -2
    _rl_seed_prior_weights(weights_ptr)
    return 0


@export("hgb_mojo_neural_pid_rl_step")
def hgb_mojo_neural_pid_rl_step(
    thermal_c: Float64,
    dthermal_dt: Float64,
    mem_psi_pct: Float64,
    dmem_dt: Float64,
    cpu_load_pct: Float64,
    npu_freq_scale: Float64,
    token_pressure_ratio: Float64,
    error_rate: Float64,
    weights_ptr: Pointer[Float64, MutOrigin],
    weights_len: Int32,
    kp: Float64,
    ki: Float64,
    kd: Float64,
    setpoint: Float64,
    dt_secs: Float64,
    in_out_rl_state_ptr: Pointer[Float64, MutOrigin],
    out_metrics_ptr: Pointer[Float64, MutOrigin],
) abi("C") -> Int32:
    """Executes one Actor-Critic Hybrid Neural-PID step over 8 OTel telemetry inputs.

    Returns action regime:
        0 = NOMINAL
        1 = PREEMPTIVE_SCALE_AND_PRUNE
        2 = THERMAL_THROTTLE_GUARD
        3 = EMERGENCY_COOLDOWN
    """
    if Int(weights_len) < RL_WEIGHTS_LEN:
        return -1
    if (
        Int(weights_ptr) == 0
        or Int(in_out_rl_state_ptr) == 0
        or Int(out_metrics_ptr) == 0
    ):
        return -2

    if weights_ptr[unsafe_offset=RL_OFF_MAGIC] != RL_WEIGHTS_MAGIC:
        _rl_seed_prior_weights(weights_ptr)

    var x = _rl_normalize_state(
        thermal_c,
        dthermal_dt,
        mem_psi_pct,
        dmem_dt,
        cpu_load_pct,
        npu_freq_scale,
        token_pressure_ratio,
        error_rate,
    )

    var ha = _rl_hidden_forward(x, weights_ptr, RL_OFF_W_ACTOR_H, RL_OFF_B_ACTOR_H)
    var mu = stack_allocation[5, Float64]()
    for k in range(5):
        var w_row = weights_ptr.unsafe_offset(RL_OFF_W_ACTOR_OUT + k * 8).unsafe_load[width=8]()
        var raw_k = weights_ptr[unsafe_offset=RL_OFF_B_ACTOR_OUT + k] + (w_row * ha).reduce_add()
        mu[unsafe_offset=k] = 2.4 * tanh(_clamp_f64(raw_k / 2.4, -20.0, 20.0))

    var pred_out = stack_allocation[3, Float64]()
    for k in range(3):
        var wp_row = weights_ptr.unsafe_offset(RL_OFF_W_PRED + k * 8).unsafe_load[width=8]()
        pred_out[unsafe_offset=k] = weights_ptr[unsafe_offset=RL_OFF_B_PRED + k] + (wp_row * ha).reduce_add()

    var hc = _rl_hidden_forward(x, weights_ptr, RL_OFF_W_CRITIC_H, RL_OFF_B_CRITIC_H)
    var state_value = _rl_critic_value(hc, weights_ptr)

    var safe_kp = kp if kp > 0.01 else 2.0
    var safe_ki = ki if ki >= 0.0 else 0.5
    var safe_kd = kd if kd >= 0.0 else 1.0
    var eff_kp = max(0.05, safe_kp * _clamp_f64(1.0 + 0.75 * tanh(_clamp_f64(mu[unsafe_offset=0], -20.0, 20.0)), 0.25, 2.0))
    var eff_ki = max(0.0, safe_ki * _clamp_f64(1.0 + 0.65 * tanh(_clamp_f64(mu[unsafe_offset=1], -20.0, 20.0)), 0.25, 2.0))
    var eff_kd = max(0.0, safe_kd * _clamp_f64(1.0 + 0.85 * tanh(_clamp_f64(mu[unsafe_offset=2], -20.0, 20.0)), 0.25, 2.0))
    var target_npu_freq_scale = _clamp_f64(0.25 + 0.75 * _sigmoid_f64(mu[unsafe_offset=3]), 0.25, 1.0)
    var target_context_prune_ratio = _clamp_f64(0.70 * _sigmoid_f64(mu[unsafe_offset=4]), 0.0, 0.70)

    var pred_thermal_next_c = _clamp_f64(thermal_c + 10.0 * pred_out[unsafe_offset=0], 20.0, 130.0)
    var pred_mem_next_pct = _clamp_f64(mem_psi_pct + 15.0 * pred_out[unsafe_offset=1], 0.0, 100.0)
    var inst_risk_prob = _sigmoid_f64(pred_out[unsafe_offset=2])

    var step_count = in_out_rl_state_ptr[unsafe_offset=7]
    var prev_risk_ema = in_out_rl_state_ptr[unsafe_offset=6]
    var risk_ema = (0.65 * inst_risk_prob + 0.35 * prev_risk_ema) if step_count > 0.0 else inst_risk_prob
    var throttle_risk_prob = _clamp_f64(max(inst_risk_prob, 0.5 * inst_risk_prob + 0.5 * risk_ema), 0.0, 1.0)

    var dt = dt_secs if dt_secs > 0.0001 else 0.001
    var curr_norm = max(thermal_c / 82.0, mem_psi_pct / 85.0)
    var pred_t_slope = max(0.0, (pred_thermal_next_c - thermal_c) / 82.0)
    var pred_m_slope = max(0.0, (pred_mem_next_pct - mem_psi_pct) / 85.0)
    var kin_t_slope = max(0.0, dthermal_dt * dt / 82.0)
    var kin_m_slope = max(0.0, dmem_dt * dt / 85.0)
    var eff_slope = max(max(pred_t_slope, pred_m_slope), max(kin_t_slope, kin_m_slope))

    var throttle_lead_ms: Float64
    if curr_norm >= 1.0:
        throttle_lead_ms = 0.0
    elif eff_slope > 1e-5:
        var steps_to_breach = max(0.0, (1.0 - curr_norm) / eff_slope)
        throttle_lead_ms = _clamp_f64(steps_to_breach * dt * 1000.0, 25.0, 10000.0)
    else:
        throttle_lead_ms = _clamp_f64(10000.0 * (1.0 - 0.65 * throttle_risk_prob), 100.0, 10000.0)

    var measured_pressure = max(
        thermal_c / 82.0,
        max(
            mem_psi_pct / 85.0,
            0.45 * _clamp_f64(cpu_load_pct / 100.0, 0.0, 1.5)
            + 0.35 * _clamp_f64(token_pressure_ratio, 0.0, 2.0)
            + 0.20 * _clamp_f64(error_rate, 0.0, 1.0),
        ),
    )
    var pred_pressure = max(pred_thermal_next_c / 82.0, pred_mem_next_pct / 85.0)
    var proc_signal = max(measured_pressure, 0.40 * measured_pressure + 0.60 * pred_pressure)
    var sp = _clamp_f64(setpoint, 0.10, 0.95)
    var err = proc_signal - sp

    var integ = in_out_rl_state_ptr[unsafe_offset=0]
    if err <= 0.0 and integ > 0.0:
        integ = max(0.0, integ + eff_ki * err * dt)
    else:
        integ = _clamp_f64(integ + eff_ki * err * dt, -2.0, 2.0)

    var prev_err = in_out_rl_state_ptr[unsafe_offset=1]
    var prev_filt_d = in_out_rl_state_ptr[unsafe_offset=2]
    var raw_d = (err - prev_err) / dt
    var alpha_d = dt / (0.25 + dt)
    var filt_d = alpha_d * raw_d + (1.0 - alpha_d) * prev_filt_d
    var neural_ff = (
        1.8 * (1.0 - target_npu_freq_scale)
        + 2.2 * target_context_prune_ratio
        + 1.2 * max(0.0, throttle_risk_prob - 0.40)
    )
    var fused_u = (eff_kp * err) + integ + (eff_kd * filt_d) + neural_ff

    var regime: Int32
    if (
        thermal_c >= 85.0
        or mem_psi_pct >= 88.0
        or pred_thermal_next_c >= 86.0
        or pred_mem_next_pct >= 90.0
        or (throttle_risk_prob >= 0.90 and target_npu_freq_scale <= 0.35)
    ):
        regime = 3 # EMERGENCY_COOLDOWN
    elif (
        thermal_c >= 80.5
        or mem_psi_pct >= 83.0
        or pred_thermal_next_c >= 81.5
        or pred_mem_next_pct >= 84.5
        or throttle_risk_prob >= 0.78
    ):
        regime = 2 # THERMAL_THROTTLE_GUARD
    elif (
        target_npu_freq_scale <= 0.80
        or target_context_prune_ratio >= 0.15
        or throttle_risk_prob >= 0.42
    ):
        regime = 1 # PREEMPTIVE_SCALE_AND_PRUNE
    else:
        regime = 0 # NOMINAL

    in_out_rl_state_ptr[unsafe_offset=0] = integ
    in_out_rl_state_ptr[unsafe_offset=1] = err
    in_out_rl_state_ptr[unsafe_offset=2] = filt_d
    in_out_rl_state_ptr[unsafe_offset=3] = fused_u
    in_out_rl_state_ptr[unsafe_offset=4] = target_npu_freq_scale
    in_out_rl_state_ptr[unsafe_offset=5] = target_context_prune_ratio
    in_out_rl_state_ptr[unsafe_offset=6] = risk_ema
    in_out_rl_state_ptr[unsafe_offset=7] = step_count + 1.0
    in_out_rl_state_ptr[unsafe_offset=9] = state_value
    in_out_rl_state_ptr[unsafe_offset=10] = Float64(regime)

    out_metrics_ptr[unsafe_offset=0] = eff_kp
    out_metrics_ptr[unsafe_offset=1] = eff_ki
    out_metrics_ptr[unsafe_offset=2] = eff_kd
    out_metrics_ptr[unsafe_offset=3] = fused_u
    out_metrics_ptr[unsafe_offset=4] = target_npu_freq_scale
    out_metrics_ptr[unsafe_offset=5] = target_context_prune_ratio
    out_metrics_ptr[unsafe_offset=6] = pred_thermal_next_c
    out_metrics_ptr[unsafe_offset=7] = pred_mem_next_pct
    out_metrics_ptr[unsafe_offset=8] = throttle_risk_prob
    out_metrics_ptr[unsafe_offset=9] = throttle_lead_ms
    out_metrics_ptr[unsafe_offset=10] = state_value
    out_metrics_ptr[unsafe_offset=11] = Float64(regime)
    return regime


@export("hgb_mojo_neural_pid_rl_train_step")
def hgb_mojo_neural_pid_rl_train_step(
    state_ptr: Pointer[Float64, ImmOrigin],
    action_ptr: Pointer[Float64, ImmOrigin],
    reward: Float64,
    next_state_ptr: Pointer[Float64, ImmOrigin],
    done: Int32,
    gamma: Float64,
    actor_lr: Float64,
    critic_lr: Float64,
    l2_decay: Float64,
    grad_clip: Float64,
    weights_ptr: Pointer[Float64, MutOrigin],
    weights_len: Int32,
    out_train_metrics_ptr: Pointer[Float64, MutOrigin],
) abi("C") -> Int32:
    """Executes one online Advantage Actor-Critic (TD(0) critic + Gaussian policy gradient)
    weight update with L2 weight decay, global L2 gradient clipping, and online forward
    dynamics predictor SGD directly on `weights_ptr` [256 Float64s].
    """
    if Int(weights_len) < RL_WEIGHTS_LEN:
        return -1
    if (
        Int(state_ptr) == 0
        or Int(action_ptr) == 0
        or Int(next_state_ptr) == 0
        or Int(weights_ptr) == 0
    ):
        return -2

    if weights_ptr[unsafe_offset=RL_OFF_MAGIC] != RL_WEIGHTS_MAGIC:
        _rl_seed_prior_weights(weights_ptr)

    var s0 = state_ptr[unsafe_offset=0]
    var s1 = state_ptr[unsafe_offset=1]
    var s2 = state_ptr[unsafe_offset=2]
    var s3 = state_ptr[unsafe_offset=3]
    var s4 = state_ptr[unsafe_offset=4]
    var s5 = state_ptr[unsafe_offset=5]
    var s6 = state_ptr[unsafe_offset=6]
    var s7 = state_ptr[unsafe_offset=7]

    var ns0 = next_state_ptr[unsafe_offset=0]
    var ns1 = next_state_ptr[unsafe_offset=1]
    var ns2 = next_state_ptr[unsafe_offset=2]
    var ns3 = next_state_ptr[unsafe_offset=3]
    var ns4 = next_state_ptr[unsafe_offset=4]
    var ns5 = next_state_ptr[unsafe_offset=5]
    var ns6 = next_state_ptr[unsafe_offset=6]
    var ns7 = next_state_ptr[unsafe_offset=7]

    var x = _rl_normalize_state(s0, s1, s2, s3, s4, s5, s6, s7)
    var x_next = _rl_normalize_state(ns0, ns1, ns2, ns3, ns4, ns5, ns6, ns7)

    # 1. TD(0) Critic evaluation & gradient update
    var hc = _rl_hidden_forward(x, weights_ptr, RL_OFF_W_CRITIC_H, RL_OFF_B_CRITIC_H)
    var v_s = _rl_critic_value(hc, weights_ptr)
    var hc_next = _rl_hidden_forward(x_next, weights_ptr, RL_OFF_W_CRITIC_H, RL_OFF_B_CRITIC_H)
    var v_next = _rl_critic_value(hc_next, weights_ptr)

    var gamma_eff = 0.0 if done != 0 else _clamp_f64(gamma, 0.0, 0.999)
    var target_v = reward + gamma_eff * v_next
    var delta = target_v - v_s

    var safe_l2 = max(0.0, l2_decay)
    var safe_clip = grad_clip if grad_clip > 1e-6 else 1.5
    var safe_critic_lr = max(0.0, critic_lr)
    var safe_actor_lr = max(0.0, actor_lr)

    var g_wcv = stack_allocation[8, Float64]()
    var g_bch = stack_allocation[8, Float64]()
    var g_wch = stack_allocation[64, Float64]()
    var g_bcv = -delta
    var c_sq: Float64 = g_bcv * g_bcv

    for j in range(8):
        var gwv = -delta * hc[j] + safe_l2 * weights_ptr[unsafe_offset=RL_OFF_W_CRITIC_V + j]
        g_wcv[unsafe_offset=j] = gwv
        c_sq += gwv * gwv

        var d_hc = -delta * weights_ptr[unsafe_offset=RL_OFF_W_CRITIC_V + j]
        var d_zc = d_hc * (1.0 - hc[j] * hc[j])
        g_bch[unsafe_offset=j] = d_zc
        c_sq += d_zc * d_zc
        var row_off = j * 8
        for c in range(8):
            var gwh = d_zc * x[c] + safe_l2 * weights_ptr[unsafe_offset=RL_OFF_W_CRITIC_H + row_off + c]
            g_wch[unsafe_offset=row_off + c] = gwh
            c_sq += gwh * gwh

    var c_norm = sqrt(c_sq)
    var c_scale = min(1.0, safe_clip / max(c_norm, 1e-12))
    if safe_critic_lr > 0.0:
        weights_ptr[unsafe_offset=RL_OFF_B_CRITIC_V] = _clamp_f64(
            weights_ptr[unsafe_offset=RL_OFF_B_CRITIC_V] - safe_critic_lr * c_scale * g_bcv,
            -50.0,
            50.0,
        )
        for j in range(8):
            weights_ptr[unsafe_offset=RL_OFF_W_CRITIC_V + j] = _clamp_f64(
                weights_ptr[unsafe_offset=RL_OFF_W_CRITIC_V + j] - safe_critic_lr * c_scale * g_wcv[unsafe_offset=j],
                -5.0,
                5.0,
            )
            weights_ptr[unsafe_offset=RL_OFF_B_CRITIC_H + j] = _clamp_f64(
                weights_ptr[unsafe_offset=RL_OFF_B_CRITIC_H + j] - safe_critic_lr * c_scale * g_bch[unsafe_offset=j],
                -5.0,
                5.0,
            )
            var row_off = j * 8
            for c in range(8):
                weights_ptr[unsafe_offset=RL_OFF_W_CRITIC_H + row_off + c] = _clamp_f64(
                    weights_ptr[unsafe_offset=RL_OFF_W_CRITIC_H + row_off + c]
                    - safe_critic_lr * c_scale * g_wch[unsafe_offset=row_off + c],
                    -5.0,
                    5.0,
                )

    # 2. Actor Policy Gradient update (advantage A = delta)
    var ha = _rl_hidden_forward(x, weights_ptr, RL_OFF_W_ACTOR_H, RL_OFF_B_ACTOR_H)
    var mu = stack_allocation[5, Float64]()
    for k in range(5):
        var w_row = weights_ptr.unsafe_offset(RL_OFF_W_ACTOR_OUT + k * 8).unsafe_load[width=8]()
        var raw_k = weights_ptr[unsafe_offset=RL_OFF_B_ACTOR_OUT + k] + (w_row * ha).reduce_add()
        mu[unsafe_offset=k] = 2.4 * tanh(_clamp_f64(raw_k / 2.4, -20.0, 20.0))

    var adv = _clamp_f64(delta, -4.0, 4.0)
    var g_raw = stack_allocation[5, Float64]()
    var g_ls = stack_allocation[5, Float64]()
    var a_sq: Float64 = 0.0
    for k in range(5):
        var ls = _clamp_f64(weights_ptr[unsafe_offset=RL_OFF_LOG_STD + k], -1.8, -0.15)
        var std = exp(ls)
        var var_k = max(std * std, 0.02)
        var diff = action_ptr[unsafe_offset=k] - mu[unsafe_offset=k]
        var g_mu = adv * diff / var_k
        var ratio = mu[unsafe_offset=k] / 2.4
        var gr = g_mu * (1.0 - ratio * ratio)
        var gls = adv * ((diff * diff) / var_k - 1.0) + 0.002
        g_raw[unsafe_offset=k] = gr
        g_ls[unsafe_offset=k] = gls
        a_sq += gr * gr + gls * gls

    var g_wao = stack_allocation[40, Float64]()
    for k in range(5):
        var base = k * 8
        var gr = g_raw[unsafe_offset=k]
        for j in range(8):
            var gv = gr * ha[j] - safe_l2 * weights_ptr[unsafe_offset=RL_OFF_W_ACTOR_OUT + base + j]
            g_wao[unsafe_offset=base + j] = gv
            a_sq += gv * gv

    var g_bah = stack_allocation[8, Float64]()
    var g_wah = stack_allocation[64, Float64]()
    for r in range(8):
        var d_ha: Float64 = 0.0
        for k in range(5):
            d_ha += g_raw[unsafe_offset=k] * weights_ptr[unsafe_offset=RL_OFF_W_ACTOR_OUT + k * 8 + r]
        var d_za = d_ha * (1.0 - ha[r] * ha[r])
        g_bah[unsafe_offset=r] = d_za
        a_sq += d_za * d_za
        var row_off = r * 8
        for c in range(8):
            var gv = d_za * x[c] - safe_l2 * weights_ptr[unsafe_offset=RL_OFF_W_ACTOR_H + row_off + c]
            g_wah[unsafe_offset=row_off + c] = gv
            a_sq += gv * gv

    var actor_grad_norm = sqrt(a_sq)
    var a_scale = min(1.0, safe_clip / max(actor_grad_norm, 1e-12))
    if safe_actor_lr > 0.0:
        for k in range(5):
            weights_ptr[unsafe_offset=RL_OFF_B_ACTOR_OUT + k] = _clamp_f64(
                weights_ptr[unsafe_offset=RL_OFF_B_ACTOR_OUT + k] + safe_actor_lr * a_scale * g_raw[unsafe_offset=k],
                -4.0,
                4.0,
            )
            weights_ptr[unsafe_offset=RL_OFF_LOG_STD + k] = _clamp_f64(
                weights_ptr[unsafe_offset=RL_OFF_LOG_STD + k] + 0.1 * safe_actor_lr * a_scale * g_ls[unsafe_offset=k],
                -1.8,
                -0.15,
            )
            var base = k * 8
            for j in range(8):
                weights_ptr[unsafe_offset=RL_OFF_W_ACTOR_OUT + base + j] = _clamp_f64(
                    weights_ptr[unsafe_offset=RL_OFF_W_ACTOR_OUT + base + j]
                    + safe_actor_lr * a_scale * g_wao[unsafe_offset=base + j],
                    -4.0,
                    4.0,
                )
        for r in range(8):
            weights_ptr[unsafe_offset=RL_OFF_B_ACTOR_H + r] = _clamp_f64(
                weights_ptr[unsafe_offset=RL_OFF_B_ACTOR_H + r] + safe_actor_lr * a_scale * g_bah[unsafe_offset=r],
                -4.0,
                4.0,
            )
            var row_off = r * 8
            for c in range(8):
                weights_ptr[unsafe_offset=RL_OFF_W_ACTOR_H + row_off + c] = _clamp_f64(
                    weights_ptr[unsafe_offset=RL_OFF_W_ACTOR_H + row_off + c]
                    + safe_actor_lr * a_scale * g_wah[unsafe_offset=row_off + c],
                    -4.0,
                    4.0,
                )

    # 3. Online Forward Dynamics & Risk Predictor SGD (stop-grad into ha)
    var pred_out = stack_allocation[3, Float64]()
    for k in range(3):
        var wp_row = weights_ptr.unsafe_offset(RL_OFF_W_PRED + k * 8).unsafe_load[width=8]()
        pred_out[unsafe_offset=k] = weights_ptr[unsafe_offset=RL_OFF_B_PRED + k] + (wp_row * ha).reduce_add()

    var target_dt = _clamp_f64((ns0 - s0) / 10.0, -2.0, 2.0)
    var target_dm = _clamp_f64((ns2 - s2) / 15.0, -2.0, 2.0)
    var unmitigated_risk = (
        ns0 >= 75.0
        or ns2 >= 76.0
        or (s0 + 0.75 * s1 >= 76.0)
        or (s2 + 0.75 * s3 >= 78.0)
        or (s4 >= 78.0 and s6 >= 0.72)
    )
    var target_risk = 1.0 if unmitigated_risk else 0.0
    var errs = stack_allocation[3, Float64]()
    errs[unsafe_offset=0] = target_dt - pred_out[unsafe_offset=0]
    errs[unsafe_offset=1] = target_dm - pred_out[unsafe_offset=1]
    errs[unsafe_offset=2] = target_risk - _sigmoid_f64(pred_out[unsafe_offset=2])

    var pred_lr = min(0.05, max(0.005, safe_critic_lr * 1.5))
    for k in range(3):
        var ek = errs[unsafe_offset=k]
        weights_ptr[unsafe_offset=RL_OFF_B_PRED + k] = _clamp_f64(
            weights_ptr[unsafe_offset=RL_OFF_B_PRED + k] + pred_lr * ek,
            -5.0,
            5.0,
        )
        var base = RL_OFF_W_PRED + k * 8
        for j in range(8):
            weights_ptr[unsafe_offset=base + j] = _clamp_f64(
                weights_ptr[unsafe_offset=base + j]
                + pred_lr * ek * ha[j]
                - safe_l2 * weights_ptr[unsafe_offset=base + j],
                -5.0,
                5.0,
            )

    var pred_mse = (
        errs[unsafe_offset=0] * errs[unsafe_offset=0]
        + errs[unsafe_offset=1] * errs[unsafe_offset=1]
        + errs[unsafe_offset=2] * errs[unsafe_offset=2]
    ) / 3.0
    var critic_loss = 0.5 * delta * delta
    var prev_updates = weights_ptr[unsafe_offset=RL_OFF_META + 1]
    weights_ptr[unsafe_offset=RL_OFF_META + 0] = (
        (0.98 * weights_ptr[unsafe_offset=RL_OFF_META + 0] + 0.02 * reward)
        if prev_updates > 0.0
        else reward
    )
    weights_ptr[unsafe_offset=RL_OFF_META + 1] = prev_updates + 1.0
    weights_ptr[unsafe_offset=RL_OFF_META + 3] = 0.95 * weights_ptr[unsafe_offset=RL_OFF_META + 3] + 0.05 * actor_grad_norm
    weights_ptr[unsafe_offset=RL_OFF_META + 4] = 0.95 * weights_ptr[unsafe_offset=RL_OFF_META + 4] + 0.05 * critic_loss
    weights_ptr[unsafe_offset=RL_OFF_META + 5] = 0.95 * weights_ptr[unsafe_offset=RL_OFF_META + 5] + 0.05 * pred_mse

    if Int(out_train_metrics_ptr) != 0:
        out_train_metrics_ptr[unsafe_offset=0] = delta
        out_train_metrics_ptr[unsafe_offset=1] = v_s
        out_train_metrics_ptr[unsafe_offset=2] = v_next
        out_train_metrics_ptr[unsafe_offset=3] = actor_grad_norm
        out_train_metrics_ptr[unsafe_offset=4] = critic_loss
        out_train_metrics_ptr[unsafe_offset=5] = pred_mse

    return 0


# ==============================================================================
# 9. Quantized INT8 Temporal Lookahead Neural Governor (500ms Pre-Breach)
# ==============================================================================

comptime LOOKAHEAD_FEATURE_DIM: Int = 8
comptime LOOKAHEAD_HIDDEN_DIM: Int = 8
comptime LOOKAHEAD_OUT_DIM: Int = 3
comptime LOOKAHEAD_MAX_SEQ: Int = 16
comptime LOOKAHEAD_NUM_WEIGHTS: Int = 600
comptime LOOKAHEAD_NUM_SCALES: Int = 75
comptime LOOKAHEAD_NUM_BIASES: Int = 35
comptime LOOKAHEAD_NUM_PARAMS: Int = 635
comptime LOOKAHEAD_QWEIGHTS_LEN: Int = 640
comptime LOOKAHEAD_SCALES_LEN: Int = 128
comptime LOOKAHEAD_TRAIN_STATE_LEN: Int = 2048
comptime LOOKAHEAD_MAGIC: Float64 = 1280002888.0

# Weight matrix offsets in q_weights_ptr [0..600) and master train_state_ptr [0..600)
comptime LK_OFF_WC0: Int = 0
comptime LK_OFF_WC1: Int = 64
comptime LK_OFF_WC2: Int = 128
comptime LK_OFF_WZ: Int = 192
comptime LK_OFF_UZ: Int = 256
comptime LK_OFF_WR: Int = 320
comptime LK_OFF_UR: Int = 384
comptime LK_OFF_WH: Int = 448
comptime LK_OFF_UH: Int = 512
comptime LK_OFF_WOUT: Int = 576

# Per-channel INT8 symmetric dequant scale offsets in scales_ptr [0..75)
comptime LK_SC_WC0: Int = 0
comptime LK_SC_WC1: Int = 8
comptime LK_SC_WC2: Int = 16
comptime LK_SC_WZ: Int = 24
comptime LK_SC_UZ: Int = 32
comptime LK_SC_WR: Int = 40
comptime LK_SC_UR: Int = 48
comptime LK_SC_WH: Int = 56
comptime LK_SC_UH: Int = 64
comptime LK_SC_WOUT: Int = 72

# Biases and telemetry metadata in scales_ptr [75..128)
comptime LK_SC_BC: Int = 75
comptime LK_SC_BZ: Int = 83
comptime LK_SC_BR: Int = 91
comptime LK_SC_BH: Int = 99
comptime LK_SC_BOUT: Int = 107
comptime LK_SC_MAGIC: Int = 110
comptime LK_SC_UPDATES: Int = 111
comptime LK_SC_EMA_MSE: Int = 112
comptime LK_SC_LAST_MSE: Int = 113
comptime LK_SC_QERR_RMS: Int = 114

# Online Adam/SGD training state offsets in train_state_ptr [0..2048)
comptime LK_TR_MASTER_W: Int = 0
comptime LK_TR_MASTER_B: Int = 600
comptime LK_TR_ADAM_M: Int = 635
comptime LK_TR_ADAM_V: Int = 1270
comptime LK_TR_ADAM_T: Int = 1905
comptime LK_TR_LR: Int = 1906
comptime LK_TR_L2: Int = 1907
comptime LK_TR_CLIP: Int = 1908
comptime LK_TR_EMA_MSE: Int = 1909
comptime LK_TR_LAST_MSE: Int = 1910
comptime LK_TR_MAGIC: Int = 1911

# Sheddable non-critical agent task tier bitmask (UInt64)
comptime SHED_TIER_SPECULATIVE_INDEXING: UInt64 = 1
comptime SHED_TIER_DOC_HARVEST: UInt64 = 2
comptime SHED_TIER_BACKGROUND_DREAM: UInt64 = 4
comptime SHED_TIER_VERBOSE_TRACING: UInt64 = 8
comptime SHED_TIER_PREFETCH_WARMUP: UInt64 = 16
comptime SHED_TIER_LOW_PRIORITY_COMPACTION: UInt64 = 32

# SPSC Telemetry slot layout offsets (matching crates/hgb-core/src/spsc_ring_buffer.rs)
comptime SPSC_SLOT_BYTES: Int = 256
comptime SPSC_REC_START_NS: Int = 40
comptime SPSC_REC_DUR_NS: Int = 48
comptime SPSC_REC_STATUS: Int = 56
comptime SPSC_REC_QUEUE: Int = 60
comptime SPSC_REC_WORKERS: Int = 64
comptime SPSC_REC_TEMP_X100: Int = 68
comptime SPSC_REC_ERR_PPM: Int = 72
comptime SPSC_REC_CHECKSUM: Int = 176
comptime SPSC_REC_LKHD_MAGIC: Int = 180
comptime SPSC_REC_LKHD_MEM_MB: Int = 184
comptime SPSC_REC_LKHD_MEM_LIM_MB: Int = 188
comptime SPSC_REC_LKHD_MEM_TREND: Int = 192
comptime SPSC_REC_LKHD_CPU_LOAD: Int = 196
comptime SPSC_REC_LKHD_TOKEN_VEL: Int = 200
comptime SPSC_REC_LKHD_NPU_UTIL: Int = 204
comptime SPSC_REC_LKHD_P99_MS: Int = 208
comptime SPSC_LKHD_EXT_MAGIC: UInt32 = 0x4C4B4844


struct _LookaheadQuantVec8(TrivialRegisterPassable):
    var q: SIMD[DType.int8, 8]
    var scale: Float64

    def __init__(out self, q: SIMD[DType.int8, 8], scale: Float64):
        self.q = q
        self.scale = scale


struct _LookaheadExtractedSample(TrivialRegisterPassable):
    var f0_cpu: Float64
    var f1_mem_util: Float64
    var f2_mem_trend: Float64
    var f3_p99: Float64
    var f4_queue: Float64
    var f5_thermal: Float64
    var f6_tok_vel: Float64
    var f7_err_rate: Float64
    var raw_mem_mb: Float64
    var raw_p99_ms: Float64
    var raw_queue: Float64
    var raw_thermal_c: Float64
    var raw_err_rate: Float64

    def __init__(
        out self,
        f0_cpu: Float64,
        f1_mem_util: Float64,
        f2_mem_trend: Float64,
        f3_p99: Float64,
        f4_queue: Float64,
        f5_thermal: Float64,
        f6_tok_vel: Float64,
        f7_err_rate: Float64,
        raw_mem_mb: Float64,
        raw_p99_ms: Float64,
        raw_queue: Float64,
        raw_thermal_c: Float64,
        raw_err_rate: Float64,
    ):
        self.f0_cpu = f0_cpu
        self.f1_mem_util = f1_mem_util
        self.f2_mem_trend = f2_mem_trend
        self.f3_p99 = f3_p99
        self.f4_queue = f4_queue
        self.f5_thermal = f5_thermal
        self.f6_tok_vel = f6_tok_vel
        self.f7_err_rate = f7_err_rate
        self.raw_mem_mb = raw_mem_mb
        self.raw_p99_ms = raw_p99_ms
        self.raw_queue = raw_queue
        self.raw_thermal_c = raw_thermal_c
        self.raw_err_rate = raw_err_rate


struct _LookaheadStepMetrics(TrivialRegisterPassable):
    var pre_mse: Float64
    var post_mse: Float64
    var post_spike: Float64
    var pred_mem_mb: Float64
    var pred_p99_ms: Float64
    var grad_norm: Float64
    var qerr_rms: Float64

    def __init__(
        out self,
        pre_mse: Float64,
        post_mse: Float64,
        post_spike: Float64,
        pred_mem_mb: Float64,
        pred_p99_ms: Float64,
        grad_norm: Float64,
        qerr_rms: Float64,
    ):
        self.pre_mse = pre_mse
        self.post_mse = post_mse
        self.post_spike = post_spike
        self.pred_mem_mb = pred_mem_mb
        self.pred_p99_ms = pred_p99_ms
        self.grad_norm = grad_norm
        self.qerr_rms = qerr_rms


@always_inline
def _lk_splitmix_next(rng_ptr: Pointer[UInt64, MutOrigin]) -> UInt64:
    var s = rng_ptr[unsafe_offset=0] + UInt64(0x9E3779B97F4A7C15)
    rng_ptr[unsafe_offset=0] = s
    var z = s
    z = (z ^ (z >> 30)) * UInt64(0xBF58476D1CE4E5B9)
    z = (z ^ (z >> 27)) * UInt64(0x94D049BB133111EB)
    return z ^ (z >> 31)


@always_inline
def _lk_rand_sym(rng_ptr: Pointer[UInt64, MutOrigin], amp: Float64) -> Float64:
    var r = _lk_splitmix_next(rng_ptr)
    var u = Float64(r >> 11) / Float64(UInt64(1) << 53)
    return (2.0 * u - 1.0) * amp


@always_inline
def _lk_quantize_simd8_act(vec: SIMD[DType.float64, 8]) -> _LookaheadQuantVec8:
    """Symmetrically quantizes an 8-element Float64 activation vector into SIMD[DType.int8, 8]."""
    var max_abs = abs(vec).reduce_max()
    if max_abs < 1e-12:
        return _LookaheadQuantVec8(SIMD[DType.int8, 8](0), 0.0)
    var scale = max_abs / 127.0
    var scaled = min(
        max(vec / scale, SIMD[DType.float64, 8](-127.0)),
        SIMD[DType.float64, 8](127.0),
    )
    var q_i8 = round(scaled).cast[DType.int8]()
    return _LookaheadQuantVec8(q_i8, scale)


@always_inline
def _lk_int8_matvec8(
    q_weights_ptr: Pointer[Int8, ImmOrigin],
    w_off: Int,
    scales_ptr: Pointer[Float64, ImmOrigin],
    s_off: Int,
    act_q: _LookaheadQuantVec8,
) -> SIMD[DType.float64, 8]:
    """Performs 8-row INT8 SIMD matrix-vector projection with Int32 accumulation & per-channel dequant."""
    var out = SIMD[DType.float64, 8](0.0)
    if act_q.scale <= 0.0:
        return out
    var qa_i32 = act_q.q.cast[DType.int32]()
    for r in range(8):
        var w_row_i8 = q_weights_ptr.unsafe_offset(w_off + r * 8).unsafe_load[width=8]()
        var dot_i32 = (qa_i32 * w_row_i8.cast[DType.int32]()).reduce_add()
        out[r] = Float64(dot_i32) * act_q.scale * scales_ptr[unsafe_offset=s_off + r]
    return out


@always_inline
def _lk_int8_matvec8_mut(
    q_weights_ptr: Pointer[Int8, MutOrigin],
    w_off: Int,
    scales_ptr: Pointer[Float64, MutOrigin],
    s_off: Int,
    act_q: _LookaheadQuantVec8,
) -> SIMD[DType.float64, 8]:
    var out = SIMD[DType.float64, 8](0.0)
    if act_q.scale <= 0.0:
        return out
    var qa_i32 = act_q.q.cast[DType.int32]()
    for r in range(8):
        var w_row_i8 = q_weights_ptr.unsafe_offset(w_off + r * 8).unsafe_load[width=8]()
        var dot_i32 = (qa_i32 * w_row_i8.cast[DType.int32]()).reduce_add()
        out[r] = Float64(dot_i32) * act_q.scale * scales_ptr[unsafe_offset=s_off + r]
    return out


@always_inline
def _lk_int8_matvec3(
    q_weights_ptr: Pointer[Int8, ImmOrigin],
    w_off: Int,
    scales_ptr: Pointer[Float64, ImmOrigin],
    s_off: Int,
    act_q: _LookaheadQuantVec8,
) -> SIMD[DType.float64, 4]:
    """Performs 3-row INT8 SIMD matrix-vector projection for output heads."""
    var out = SIMD[DType.float64, 4](0.0)
    if act_q.scale <= 0.0:
        return out
    var qa_i32 = act_q.q.cast[DType.int32]()
    for r in range(3):
        var w_row_i8 = q_weights_ptr.unsafe_offset(w_off + r * 8).unsafe_load[width=8]()
        var dot_i32 = (qa_i32 * w_row_i8.cast[DType.int32]()).reduce_add()
        out[r] = Float64(dot_i32) * act_q.scale * scales_ptr[unsafe_offset=s_off + r]
    return out


@always_inline
def _lk_int8_matvec3_mut(
    q_weights_ptr: Pointer[Int8, MutOrigin],
    w_off: Int,
    scales_ptr: Pointer[Float64, MutOrigin],
    s_off: Int,
    act_q: _LookaheadQuantVec8,
) -> SIMD[DType.float64, 4]:
    var out = SIMD[DType.float64, 4](0.0)
    if act_q.scale <= 0.0:
        return out
    var qa_i32 = act_q.q.cast[DType.int32]()
    for r in range(3):
        var w_row_i8 = q_weights_ptr.unsafe_offset(w_off + r * 8).unsafe_load[width=8]()
        var dot_i32 = (qa_i32 * w_row_i8.cast[DType.int32]()).reduce_add()
        out[r] = Float64(dot_i32) * act_q.scale * scales_ptr[unsafe_offset=s_off + r]
    return out


def _lk_quantize_matrix_rows(
    master_ptr: Pointer[Float64, MutOrigin],
    w_off: Int,
    rows: Int,
    q_weights_ptr: Pointer[Int8, MutOrigin],
    scales_ptr: Pointer[Float64, MutOrigin],
    s_off: Int,
) -> Float64:
    """Symmetric per-channel INT8 quantization of [rows x 8] matrix; returns sum of squared quant error."""
    var sq_err_sum: Float64 = 0.0
    for r in range(rows):
        var row_off = w_off + r * 8
        var w_vec = master_ptr.unsafe_offset(row_off).unsafe_load[width=8]()
        var max_abs = abs(w_vec).reduce_max()
        var scale = max_abs / 127.0
        if scale < 1e-8:
            scale = 1e-8
        scales_ptr[unsafe_offset=s_off + r] = scale
        var scaled = min(
            max(w_vec / scale, SIMD[DType.float64, 8](-127.0)),
            SIMD[DType.float64, 8](127.0),
        )
        var q_i8 = round(scaled).cast[DType.int8]()
        q_weights_ptr.unsafe_offset(row_off).unsafe_store[width=8](q_i8)
        var deq = q_i8.cast[DType.float64]() * scale
        var diff = w_vec - deq
        sq_err_sum += (diff * diff).reduce_add()
    return sq_err_sum


def _lk_quantize_all_layers(
    master_ptr: Pointer[Float64, MutOrigin],
    q_weights_ptr: Pointer[Int8, MutOrigin],
    scales_ptr: Pointer[Float64, MutOrigin],
) -> Float64:
    """Quantizes all Conv1D, GRU, and output projection weights into per-channel INT8."""
    var sq_sum: Float64 = 0.0
    sq_sum += _lk_quantize_matrix_rows(master_ptr, LK_OFF_WC0, 8, q_weights_ptr, scales_ptr, LK_SC_WC0)
    sq_sum += _lk_quantize_matrix_rows(master_ptr, LK_OFF_WC1, 8, q_weights_ptr, scales_ptr, LK_SC_WC1)
    sq_sum += _lk_quantize_matrix_rows(master_ptr, LK_OFF_WC2, 8, q_weights_ptr, scales_ptr, LK_SC_WC2)
    sq_sum += _lk_quantize_matrix_rows(master_ptr, LK_OFF_WZ, 8, q_weights_ptr, scales_ptr, LK_SC_WZ)
    sq_sum += _lk_quantize_matrix_rows(master_ptr, LK_OFF_UZ, 8, q_weights_ptr, scales_ptr, LK_SC_UZ)
    sq_sum += _lk_quantize_matrix_rows(master_ptr, LK_OFF_WR, 8, q_weights_ptr, scales_ptr, LK_SC_WR)
    sq_sum += _lk_quantize_matrix_rows(master_ptr, LK_OFF_UR, 8, q_weights_ptr, scales_ptr, LK_SC_UR)
    sq_sum += _lk_quantize_matrix_rows(master_ptr, LK_OFF_WH, 8, q_weights_ptr, scales_ptr, LK_SC_WH)
    sq_sum += _lk_quantize_matrix_rows(master_ptr, LK_OFF_UH, 8, q_weights_ptr, scales_ptr, LK_SC_UH)
    sq_sum += _lk_quantize_matrix_rows(master_ptr, LK_OFF_WOUT, 3, q_weights_ptr, scales_ptr, LK_SC_WOUT)
    var qerr_rms = sqrt(sq_sum / Float64(LOOKAHEAD_NUM_WEIGHTS))
    scales_ptr[unsafe_offset=LK_SC_QERR_RMS] = qerr_rms
    return qerr_rms


@always_inline
def _lk_normalize_raw_features(
    raw_ptr: Pointer[Float64, ImmOrigin],
    t_idx: Int,
) -> SIMD[DType.float64, 8]:
    var v = raw_ptr.unsafe_offset(t_idx * LOOKAHEAD_FEATURE_DIM).unsafe_load[width=8]()
    var lo = SIMD[DType.float64, 8](0.0, 0.0, -2.0, 0.0, 0.0, -0.5, 0.0, 0.0)
    var hi = SIMD[DType.float64, 8](1.5, 1.5, 4.0, 5.0, 4.0, 2.0, 4.0, 2.0)
    return min(max(v, lo), hi)


@always_inline
def _lk_load_bias8(scales_ptr: Pointer[Float64, ImmOrigin], b_off: Int) -> SIMD[DType.float64, 8]:
    return scales_ptr.unsafe_offset(b_off).unsafe_load[width=8]()


@always_inline
def _lk_load_bias8_mut(scales_ptr: Pointer[Float64, MutOrigin], b_off: Int) -> SIMD[DType.float64, 8]:
    return scales_ptr.unsafe_offset(b_off).unsafe_load[width=8]()


@always_inline
def _lk_adler32_bytes(ptr: Pointer[UInt8, ImmOrigin], length: Int) -> UInt32:
    var a: UInt32 = 1
    var b: UInt32 = 0
    for i in range(length):
        a = (a + UInt32(ptr[unsafe_offset=i])) % 65521
        b = (b + a) % 65521
    return (b << 16) | a


def _lk_extract_spsc_slot(
    slot_addr: Int,
    default_mem_limit_mb: Float64,
    prev_mem_mb: Float64,
    prev_ts_ns: UInt64,
    has_prev: Bool,
) -> _LookaheadExtractedSample:
    var dur_ns = Pointer[UInt64, ImmOrigin](unsafe_from_address=slot_addr + SPSC_REC_DUR_NS)[]
    var start_ns = Pointer[UInt64, ImmOrigin](unsafe_from_address=slot_addr + SPSC_REC_START_NS)[]
    var status_code = Pointer[UInt8, ImmOrigin](unsafe_from_address=slot_addr + SPSC_REC_STATUS)[]
    var q_depth = Pointer[UInt32, ImmOrigin](unsafe_from_address=slot_addr + SPSC_REC_QUEUE)[]
    var workers = Pointer[UInt32, ImmOrigin](unsafe_from_address=slot_addr + SPSC_REC_WORKERS)[]
    var temp_x100 = Pointer[UInt32, ImmOrigin](unsafe_from_address=slot_addr + SPSC_REC_TEMP_X100)[]
    var err_ppm = Pointer[UInt32, ImmOrigin](unsafe_from_address=slot_addr + SPSC_REC_ERR_PPM)[]

    var p99_ms = Float64(dur_ns) / 1_000_000.0
    var q_f = Float64(q_depth)
    var workers_f = Float64(workers)
    var thermal_c = Float64(temp_x100) / 100.0
    if thermal_c < 15.0 or thermal_c > 130.0:
        thermal_c = 45.0
    var err_rate = Float64(err_ppm) / 1_000_000.0
    if status_code == 2 and err_rate < 0.05:
        err_rate = 0.05

    var safe_lim = max(default_mem_limit_mb, 1.0)
    var mem_mb: Float64
    var mem_lim_mb: Float64 = safe_lim
    var mem_trend: Float64 = 0.0
    var cpu_load_pct: Float64
    var tok_vel: Float64

    var lkhd_magic = Pointer[UInt32, ImmOrigin](unsafe_from_address=slot_addr + SPSC_REC_LKHD_MAGIC)[]
    if lkhd_magic == SPSC_LKHD_EXT_MAGIC:
        mem_mb = Float64(Pointer[Float32, ImmOrigin](unsafe_from_address=slot_addr + SPSC_REC_LKHD_MEM_MB)[])
        var rec_lim = Float64(Pointer[Float32, ImmOrigin](unsafe_from_address=slot_addr + SPSC_REC_LKHD_MEM_LIM_MB)[])
        if rec_lim > 1.0:
            mem_lim_mb = rec_lim
        mem_trend = Float64(Pointer[Float32, ImmOrigin](unsafe_from_address=slot_addr + SPSC_REC_LKHD_MEM_TREND)[])
        cpu_load_pct = Float64(Pointer[Float32, ImmOrigin](unsafe_from_address=slot_addr + SPSC_REC_LKHD_CPU_LOAD)[])
        tok_vel = Float64(Pointer[Float32, ImmOrigin](unsafe_from_address=slot_addr + SPSC_REC_LKHD_TOKEN_VEL)[])
        var p99_ovr = Float64(Pointer[Float32, ImmOrigin](unsafe_from_address=slot_addr + SPSC_REC_LKHD_P99_MS)[])
        if p99_ovr > 0.0:
            p99_ms = p99_ovr
    else:
        cpu_load_pct = _clamp_f64(15.0 + 7.5 * workers_f + 3.0 * q_f, 5.0, 120.0)
        var est_ratio = _clamp_f64(0.25 + 0.03 * q_f + 0.0022 * p99_ms, 0.15, 1.15)
        mem_mb = est_ratio * safe_lim
        if has_prev:
            var dt_s: Float64 = 0.1
            if start_ns > prev_ts_ns:
                dt_s = _clamp_f64(Float64(start_ns - prev_ts_ns) * 1e-9, 0.01, 5.0)
            mem_trend = (mem_mb - prev_mem_mb) / dt_s
        tok_vel = workers_f * 850.0 + q_f * 450.0

    var f0 = _clamp_f64(cpu_load_pct / 100.0, 0.0, 1.5)
    var f1 = _clamp_f64(mem_mb / max(mem_lim_mb, 1.0), 0.0, 1.5)
    var f2 = _clamp_f64(mem_trend / 256.0, -2.0, 4.0)
    var f3 = _clamp_f64(p99_ms / 200.0, 0.0, 5.0)
    var f4 = _clamp_f64(q_f / 32.0, 0.0, 4.0)
    var f5 = _clamp_f64((thermal_c - 45.0) / 45.0, -0.5, 2.0)
    var f6 = _clamp_f64(tok_vel / 10000.0, 0.0, 4.0)
    var f7 = _clamp_f64(err_rate / 0.25, 0.0, 2.0)

    return _LookaheadExtractedSample(
        f0, f1, f2, f3, f4, f5, f6, f7,
        mem_mb, p99_ms, q_f, thermal_c, err_rate,
    )


def _lk_forward_quantized_seq(
    x_seq_ptr: Pointer[Float64, MutOrigin],
    t_count: Int,
    q_weights_ptr: Pointer[Int8, ImmOrigin],
    scales_ptr: Pointer[Float64, ImmOrigin],
    c_seq: Pointer[Float64, MutOrigin],
    z_seq: Pointer[Float64, MutOrigin],
    r_seq: Pointer[Float64, MutOrigin],
    g_seq: Pointer[Float64, MutOrigin],
    ht_seq: Pointer[Float64, MutOrigin],
    h_seq: Pointer[Float64, MutOrigin],
) -> SIMD[DType.float64, 4]:
    """Runs quantized INT8 Causal Conv1D + GRU forward pass across t_count timesteps."""
    var b_c = _lk_load_bias8(scales_ptr, LK_SC_BC)
    var b_z = _lk_load_bias8(scales_ptr, LK_SC_BZ)
    var b_r = _lk_load_bias8(scales_ptr, LK_SC_BR)
    var b_h = _lk_load_bias8(scales_ptr, LK_SC_BH)
    var one_vec = SIMD[DType.float64, 8](1.0)
    var h_prev = SIMD[DType.float64, 8](0.0)

    for t in range(t_count):
        var t1 = t - 1 if t >= 1 else 0
        var t2 = t - 2 if t >= 2 else 0

        var x0 = x_seq_ptr.unsafe_offset(t * 8).unsafe_load[width=8]()
        var x1 = x_seq_ptr.unsafe_offset(t1 * 8).unsafe_load[width=8]()
        var x2 = x_seq_ptr.unsafe_offset(t2 * 8).unsafe_load[width=8]()

        var qx0 = _lk_quantize_simd8_act(x0)
        var qx1 = _lk_quantize_simd8_act(x1)
        var qx2 = _lk_quantize_simd8_act(x2)

        var conv_pre = (
            _lk_int8_matvec8(q_weights_ptr, LK_OFF_WC0, scales_ptr, LK_SC_WC0, qx0)
            + _lk_int8_matvec8(q_weights_ptr, LK_OFF_WC1, scales_ptr, LK_SC_WC1, qx1)
            + _lk_int8_matvec8(q_weights_ptr, LK_OFF_WC2, scales_ptr, LK_SC_WC2, qx2)
            + b_c
        )
        var c_t = _tanh_simd8(conv_pre)

        var qc = _lk_quantize_simd8_act(c_t)
        var qh = _lk_quantize_simd8_act(h_prev)

        var z_t = _sigmoid_simd8(
            _lk_int8_matvec8(q_weights_ptr, LK_OFF_WZ, scales_ptr, LK_SC_WZ, qc)
            + _lk_int8_matvec8(q_weights_ptr, LK_OFF_UZ, scales_ptr, LK_SC_UZ, qh)
            + b_z
        )
        var r_t = _sigmoid_simd8(
            _lk_int8_matvec8(q_weights_ptr, LK_OFF_WR, scales_ptr, LK_SC_WR, qc)
            + _lk_int8_matvec8(q_weights_ptr, LK_OFF_UR, scales_ptr, LK_SC_UR, qh)
            + b_r
        )
        var g_t = r_t * h_prev
        var qg = _lk_quantize_simd8_act(g_t)

        var ht_t = _tanh_simd8(
            _lk_int8_matvec8(q_weights_ptr, LK_OFF_WH, scales_ptr, LK_SC_WH, qc)
            + _lk_int8_matvec8(q_weights_ptr, LK_OFF_UH, scales_ptr, LK_SC_UH, qg)
            + b_h
        )
        var h_t = (one_vec - z_t) * h_prev + z_t * ht_t

        c_seq.unsafe_offset(t * 8).unsafe_store[width=8](c_t)
        z_seq.unsafe_offset(t * 8).unsafe_store[width=8](z_t)
        r_seq.unsafe_offset(t * 8).unsafe_store[width=8](r_t)
        g_seq.unsafe_offset(t * 8).unsafe_store[width=8](g_t)
        ht_seq.unsafe_offset(t * 8).unsafe_store[width=8](ht_t)
        h_seq.unsafe_offset(t * 8).unsafe_store[width=8](h_t)
        h_prev = h_t

    var qh_last = _lk_quantize_simd8_act(h_prev)
    var head_y = _lk_int8_matvec3(
        q_weights_ptr, LK_OFF_WOUT, scales_ptr, LK_SC_WOUT, qh_last
    )
    return SIMD[DType.float64, 4](
        head_y[0] + scales_ptr[unsafe_offset=LK_SC_BOUT + 0],
        head_y[1] + scales_ptr[unsafe_offset=LK_SC_BOUT + 1],
        head_y[2] + scales_ptr[unsafe_offset=LK_SC_BOUT + 2],
        0.0,
    )


def _lk_forward_quantized_seq_mut(
    x_seq_ptr: Pointer[Float64, MutOrigin],
    t_count: Int,
    q_weights_ptr: Pointer[Int8, MutOrigin],
    scales_ptr: Pointer[Float64, MutOrigin],
    c_seq: Pointer[Float64, MutOrigin],
    z_seq: Pointer[Float64, MutOrigin],
    r_seq: Pointer[Float64, MutOrigin],
    g_seq: Pointer[Float64, MutOrigin],
    ht_seq: Pointer[Float64, MutOrigin],
    h_seq: Pointer[Float64, MutOrigin],
) -> SIMD[DType.float64, 4]:
    var b_c = _lk_load_bias8_mut(scales_ptr, LK_SC_BC)
    var b_z = _lk_load_bias8_mut(scales_ptr, LK_SC_BZ)
    var b_r = _lk_load_bias8_mut(scales_ptr, LK_SC_BR)
    var b_h = _lk_load_bias8_mut(scales_ptr, LK_SC_BH)
    var one_vec = SIMD[DType.float64, 8](1.0)
    var h_prev = SIMD[DType.float64, 8](0.0)

    for t in range(t_count):
        var t1 = t - 1 if t >= 1 else 0
        var t2 = t - 2 if t >= 2 else 0

        var x0 = x_seq_ptr.unsafe_offset(t * 8).unsafe_load[width=8]()
        var x1 = x_seq_ptr.unsafe_offset(t1 * 8).unsafe_load[width=8]()
        var x2 = x_seq_ptr.unsafe_offset(t2 * 8).unsafe_load[width=8]()

        var qx0 = _lk_quantize_simd8_act(x0)
        var qx1 = _lk_quantize_simd8_act(x1)
        var qx2 = _lk_quantize_simd8_act(x2)

        var conv_pre = (
            _lk_int8_matvec8_mut(q_weights_ptr, LK_OFF_WC0, scales_ptr, LK_SC_WC0, qx0)
            + _lk_int8_matvec8_mut(q_weights_ptr, LK_OFF_WC1, scales_ptr, LK_SC_WC1, qx1)
            + _lk_int8_matvec8_mut(q_weights_ptr, LK_OFF_WC2, scales_ptr, LK_SC_WC2, qx2)
            + b_c
        )
        var c_t = _tanh_simd8(conv_pre)

        var qc = _lk_quantize_simd8_act(c_t)
        var qh = _lk_quantize_simd8_act(h_prev)

        var z_t = _sigmoid_simd8(
            _lk_int8_matvec8_mut(q_weights_ptr, LK_OFF_WZ, scales_ptr, LK_SC_WZ, qc)
            + _lk_int8_matvec8_mut(q_weights_ptr, LK_OFF_UZ, scales_ptr, LK_SC_UZ, qh)
            + b_z
        )
        var r_t = _sigmoid_simd8(
            _lk_int8_matvec8_mut(q_weights_ptr, LK_OFF_WR, scales_ptr, LK_SC_WR, qc)
            + _lk_int8_matvec8_mut(q_weights_ptr, LK_OFF_UR, scales_ptr, LK_SC_UR, qh)
            + b_r
        )
        var g_t = r_t * h_prev
        var qg = _lk_quantize_simd8_act(g_t)

        var ht_t = _tanh_simd8(
            _lk_int8_matvec8_mut(q_weights_ptr, LK_OFF_WH, scales_ptr, LK_SC_WH, qc)
            + _lk_int8_matvec8_mut(q_weights_ptr, LK_OFF_UH, scales_ptr, LK_SC_UH, qg)
            + b_h
        )
        var h_t = (one_vec - z_t) * h_prev + z_t * ht_t

        c_seq.unsafe_offset(t * 8).unsafe_store[width=8](c_t)
        z_seq.unsafe_offset(t * 8).unsafe_store[width=8](z_t)
        r_seq.unsafe_offset(t * 8).unsafe_store[width=8](r_t)
        g_seq.unsafe_offset(t * 8).unsafe_store[width=8](g_t)
        ht_seq.unsafe_offset(t * 8).unsafe_store[width=8](ht_t)
        h_seq.unsafe_offset(t * 8).unsafe_store[width=8](h_t)
        h_prev = h_t

    var qh_last = _lk_quantize_simd8_act(h_prev)
    var head_y = _lk_int8_matvec3_mut(
        q_weights_ptr, LK_OFF_WOUT, scales_ptr, LK_SC_WOUT, qh_last
    )
    return SIMD[DType.float64, 4](
        head_y[0] + scales_ptr[unsafe_offset=LK_SC_BOUT + 0],
        head_y[1] + scales_ptr[unsafe_offset=LK_SC_BOUT + 1],
        head_y[2] + scales_ptr[unsafe_offset=LK_SC_BOUT + 2],
        0.0,
    )


@always_inline
def _lk_accum_outer8(
    grads_ptr: Pointer[Float64, MutOrigin],
    w_off: Int,
    d_out: SIMD[DType.float64, 8],
    inp: SIMD[DType.float64, 8],
):
    for r in range(8):
        var row_off = w_off + r * 8
        var cur = grads_ptr.unsafe_offset(row_off).unsafe_load[width=8]()
        grads_ptr.unsafe_offset(row_off).unsafe_store[width=8](cur + inp * d_out[r])


@always_inline
def _lk_dequant_mat_t_vec(
    q_weights_ptr: Pointer[Int8, MutOrigin],
    w_off: Int,
    scales_ptr: Pointer[Float64, MutOrigin],
    s_off: Int,
    rows: Int,
    d_out: SIMD[DType.float64, 8],
) -> SIMD[DType.float64, 8]:
    """Computes W_dequant^T * d_out where W_dequant[r, c] = q[r, c] * scale[r]."""
    var acc = SIMD[DType.float64, 8](0.0)
    for r in range(rows):
        var w_row = (
            q_weights_ptr.unsafe_offset(w_off + r * 8)
            .unsafe_load[width=8]()
            .cast[DType.float64]()
            * scales_ptr[unsafe_offset=s_off + r]
        )
        acc += w_row * d_out[r]
    return acc


def _lk_compute_decision_actions(
    spike_prob: Float64,
    pred_mem_mb: Float64,
    pred_p99_ms: Float64,
    current_mem_mb: Float64,
    mem_limit_mb: Float64,
    current_thermal_c: Float64,
    out_npu_gate_pct: Pointer[Float64, MutOrigin],
    out_shed_mask: Pointer[UInt64, MutOrigin],
    out_action_code: Pointer[Int32, MutOrigin],
):
    var safe_lim = max(mem_limit_mb, 1.0)
    var pred_mem_ratio = pred_mem_mb / safe_lim
    var curr_mem_ratio = current_mem_mb / safe_lim
    var eff_mem_ratio = max(pred_mem_ratio, curr_mem_ratio)

    var action_code: Int32
    var shed_mask: UInt64
    var npu_gate_pct: Float64

    if (
        spike_prob >= 0.80
        or eff_mem_ratio >= 0.88
        or pred_p99_ms >= 220.0
        or current_thermal_c >= 82.0
    ):
        action_code = 3
        shed_mask = (
            SHED_TIER_SPECULATIVE_INDEXING
            | SHED_TIER_DOC_HARVEST
            | SHED_TIER_BACKGROUND_DREAM
            | SHED_TIER_VERBOSE_TRACING
            | SHED_TIER_PREFETCH_WARMUP
            | SHED_TIER_LOW_PRIORITY_COMPACTION
        )
        var sev = max(spike_prob, max(eff_mem_ratio, current_thermal_c / 90.0))
        npu_gate_pct = _clamp_f64(70.0 + 25.0 * sev, 70.0, 95.0)
    elif (
        spike_prob >= 0.55
        or eff_mem_ratio >= 0.78
        or pred_p99_ms >= 170.0
        or current_thermal_c >= 76.0
    ):
        action_code = 2
        shed_mask = (
            SHED_TIER_SPECULATIVE_INDEXING
            | SHED_TIER_DOC_HARVEST
            | SHED_TIER_BACKGROUND_DREAM
            | SHED_TIER_VERBOSE_TRACING
        )
        var sev = max(spike_prob, max(eff_mem_ratio, pred_p99_ms / 240.0))
        npu_gate_pct = _clamp_f64(40.0 + 40.0 * sev, 40.0, 75.0)
    elif (
        spike_prob >= 0.35
        or eff_mem_ratio >= 0.70
        or pred_p99_ms >= 130.0
        or current_thermal_c >= 72.0
    ):
        action_code = 1
        shed_mask = SHED_TIER_SPECULATIVE_INDEXING | SHED_TIER_DOC_HARVEST
        npu_gate_pct = _clamp_f64(15.0 + 35.0 * spike_prob, 15.0, 40.0)
    else:
        action_code = 0
        shed_mask = 0
        npu_gate_pct = 0.0

    out_npu_gate_pct[unsafe_offset=0] = npu_gate_pct
    out_shed_mask[unsafe_offset=0] = shed_mask
    out_action_code[unsafe_offset=0] = action_code


def _lk_train_window_core(
    x_seq_ptr: Pointer[Float64, MutOrigin],
    t_count: Int,
    target_spike_500ms: Float64,
    target_mem_mb_500ms: Float64,
    target_p99_ms_500ms: Float64,
    mem_limit_mb: Float64,
    learning_rate: Float64,
    q_weights_ptr: Pointer[Int8, MutOrigin],
    scales_ptr: Pointer[Float64, MutOrigin],
    train_state_ptr: Pointer[Float64, MutOrigin],
) -> _LookaheadStepMetrics:
    var c_seq = stack_allocation[128, Float64]()
    var z_seq = stack_allocation[128, Float64]()
    var r_seq = stack_allocation[128, Float64]()
    var g_seq = stack_allocation[128, Float64]()
    var ht_seq = stack_allocation[128, Float64]()
    var h_seq = stack_allocation[128, Float64]()

    var raw1 = _lk_forward_quantized_seq_mut(
        x_seq_ptr,
        t_count,
        q_weights_ptr,
        scales_ptr,
        c_seq,
        z_seq,
        r_seq,
        g_seq,
        ht_seq,
        h_seq,
    )

    var safe_lim = max(mem_limit_mb, 1.0)
    var y_spike = _clamp_f64(target_spike_500ms, 0.0, 1.0)
    var y_mem_norm = _clamp_f64(target_mem_mb_500ms / safe_lim, 0.0, 2.0)
    var y_p99_norm = _clamp_f64(target_p99_ms_500ms / 200.0, 0.0, 5.0)

    var p_spike = _sigmoid_f64(raw1[0])
    var p_mem_norm = raw1[1]
    var p_p99_norm = raw1[2]

    var e_spike = p_spike - y_spike
    var e_mem = p_mem_norm - y_mem_norm
    var e_p99 = p_p99_norm - y_p99_norm
    var pre_mse = (e_spike * e_spike + e_mem * e_mem + e_p99 * e_p99) / 3.0

    var grads = stack_allocation[LOOKAHEAD_NUM_PARAMS, Float64]()
    for i in range(LOOKAHEAD_NUM_PARAMS):
        grads[unsafe_offset=i] = 0.0

    var d_out = SIMD[DType.float64, 8](e_spike, e_mem, e_p99, 0.0, 0.0, 0.0, 0.0, 0.0)
    var last_t = t_count - 1
    var h_last = h_seq.unsafe_offset(last_t * 8).unsafe_load[width=8]()

    for r in range(3):
        var row_off = LK_OFF_WOUT + r * 8
        grads.unsafe_offset(row_off).unsafe_store[width=8](h_last * d_out[r])
        grads[unsafe_offset=LK_TR_MASTER_B + 32 + r] = d_out[r]

    var dh_next = _lk_dequant_mat_t_vec(q_weights_ptr, LK_OFF_WOUT, scales_ptr, LK_SC_WOUT, 3, d_out)
    var one_vec = SIMD[DType.float64, 8](1.0)

    var t = last_t
    while t >= 0:
        var c_t = c_seq.unsafe_offset(t * 8).unsafe_load[width=8]()
        var z_t = z_seq.unsafe_offset(t * 8).unsafe_load[width=8]()
        var r_t = r_seq.unsafe_offset(t * 8).unsafe_load[width=8]()
        var g_t = g_seq.unsafe_offset(t * 8).unsafe_load[width=8]()
        var ht_t = ht_seq.unsafe_offset(t * 8).unsafe_load[width=8]()
        var h_prev = (
            h_seq.unsafe_offset((t - 1) * 8).unsafe_load[width=8]()
            if t > 0
            else SIMD[DType.float64, 8](0.0)
        )

        var dh = dh_next
        var dz_raw = dh * (ht_t - h_prev) * z_t * (one_vec - z_t)
        var dht_raw = dh * z_t * (one_vec - ht_t * ht_t)
        var dg = _lk_dequant_mat_t_vec(q_weights_ptr, LK_OFF_UH, scales_ptr, LK_SC_UH, 8, dht_raw)
        var dr_raw = dg * h_prev * r_t * (one_vec - r_t)

        dh_next = (
            dh * (one_vec - z_t)
            + _lk_dequant_mat_t_vec(q_weights_ptr, LK_OFF_UZ, scales_ptr, LK_SC_UZ, 8, dz_raw)
            + _lk_dequant_mat_t_vec(q_weights_ptr, LK_OFF_UR, scales_ptr, LK_SC_UR, 8, dr_raw)
            + dg * r_t
        )

        _lk_accum_outer8(grads, LK_OFF_WZ, dz_raw, c_t)
        _lk_accum_outer8(grads, LK_OFF_UZ, dz_raw, h_prev)
        _lk_accum_outer8(grads, LK_OFF_WR, dr_raw, c_t)
        _lk_accum_outer8(grads, LK_OFF_UR, dr_raw, h_prev)
        _lk_accum_outer8(grads, LK_OFF_WH, dht_raw, c_t)
        _lk_accum_outer8(grads, LK_OFF_UH, dht_raw, g_t)

        var g_bz = grads.unsafe_offset(LK_TR_MASTER_B + 8).unsafe_load[width=8]()
        grads.unsafe_offset(LK_TR_MASTER_B + 8).unsafe_store[width=8](g_bz + dz_raw)
        var g_br = grads.unsafe_offset(LK_TR_MASTER_B + 16).unsafe_load[width=8]()
        grads.unsafe_offset(LK_TR_MASTER_B + 16).unsafe_store[width=8](g_br + dr_raw)
        var g_bh = grads.unsafe_offset(LK_TR_MASTER_B + 24).unsafe_load[width=8]()
        grads.unsafe_offset(LK_TR_MASTER_B + 24).unsafe_store[width=8](g_bh + dht_raw)

        var dc = (
            _lk_dequant_mat_t_vec(q_weights_ptr, LK_OFF_WZ, scales_ptr, LK_SC_WZ, 8, dz_raw)
            + _lk_dequant_mat_t_vec(q_weights_ptr, LK_OFF_WR, scales_ptr, LK_SC_WR, 8, dr_raw)
            + _lk_dequant_mat_t_vec(q_weights_ptr, LK_OFF_WH, scales_ptr, LK_SC_WH, 8, dht_raw)
        )
        var dc_raw = dc * (one_vec - c_t * c_t)

        var t1 = t - 1 if t >= 1 else 0
        var t2 = t - 2 if t >= 2 else 0
        var x0 = x_seq_ptr.unsafe_offset(t * 8).unsafe_load[width=8]()
        var x1 = x_seq_ptr.unsafe_offset(t1 * 8).unsafe_load[width=8]()
        var x2 = x_seq_ptr.unsafe_offset(t2 * 8).unsafe_load[width=8]()

        _lk_accum_outer8(grads, LK_OFF_WC0, dc_raw, x0)
        _lk_accum_outer8(grads, LK_OFF_WC1, dc_raw, x1)
        _lk_accum_outer8(grads, LK_OFF_WC2, dc_raw, x2)
        var g_bc = grads.unsafe_offset(LK_TR_MASTER_B + 0).unsafe_load[width=8]()
        grads.unsafe_offset(LK_TR_MASTER_B + 0).unsafe_store[width=8](g_bc + dc_raw)

        t -= 1

    var l2 = max(0.0, train_state_ptr[unsafe_offset=LK_TR_L2])
    var sq_norm: Float64 = 0.0
    for i in range(LOOKAHEAD_NUM_WEIGHTS):
        var gi = grads[unsafe_offset=i] + l2 * train_state_ptr[unsafe_offset=LK_TR_MASTER_W + i]
        grads[unsafe_offset=i] = gi
        sq_norm += gi * gi
    for i in range(LOOKAHEAD_NUM_WEIGHTS, LOOKAHEAD_NUM_PARAMS):
        var gi = grads[unsafe_offset=i]
        sq_norm += gi * gi

    var grad_norm = sqrt(sq_norm)
    var max_clip = train_state_ptr[unsafe_offset=LK_TR_CLIP]
    if max_clip <= 1e-6:
        max_clip = 2.0
    var clip_scale = min(1.0, max_clip / max(grad_norm, 1e-12))

    var lr = learning_rate if learning_rate > 0.0 else train_state_ptr[unsafe_offset=LK_TR_LR]
    if lr <= 0.0:
        lr = 0.015
    var step_t = train_state_ptr[unsafe_offset=LK_TR_ADAM_T] + 1.0
    train_state_ptr[unsafe_offset=LK_TR_ADAM_T] = step_t

    var beta1: Float64 = 0.9
    var beta2: Float64 = 0.999
    var b1_corr = 1.0 - exp(step_t * _ln_f64(beta1))
    var b2_corr = 1.0 - exp(step_t * _ln_f64(beta2))
    if b1_corr < 1e-6:
        b1_corr = 1.0
    if b2_corr < 1e-6:
        b2_corr = 1.0

    for i in range(LOOKAHEAD_NUM_PARAMS):
        var g = grads[unsafe_offset=i] * clip_scale
        var m = beta1 * train_state_ptr[unsafe_offset=LK_TR_ADAM_M + i] + (1.0 - beta1) * g
        var v = beta2 * train_state_ptr[unsafe_offset=LK_TR_ADAM_V + i] + (1.0 - beta2) * g * g
        train_state_ptr[unsafe_offset=LK_TR_ADAM_M + i] = m
        train_state_ptr[unsafe_offset=LK_TR_ADAM_V + i] = v
        var m_hat = m / b1_corr
        var v_hat = v / b2_corr
        var updated = train_state_ptr[unsafe_offset=LK_TR_MASTER_W + i] - lr * m_hat / (sqrt(v_hat) + 1e-8)
        train_state_ptr[unsafe_offset=LK_TR_MASTER_W + i] = _clamp_f64(updated, -6.0, 6.0)

    for b_idx in range(LOOKAHEAD_NUM_BIASES):
        scales_ptr[unsafe_offset=LK_SC_BC + b_idx] = train_state_ptr[unsafe_offset=LK_TR_MASTER_B + b_idx]

    var qerr_rms = _lk_quantize_all_layers(train_state_ptr, q_weights_ptr, scales_ptr)

    var raw2 = _lk_forward_quantized_seq_mut(
        x_seq_ptr,
        t_count,
        q_weights_ptr,
        scales_ptr,
        c_seq,
        z_seq,
        r_seq,
        g_seq,
        ht_seq,
        h_seq,
    )
    var post_spike = _sigmoid_f64(raw2[0])
    var post_mem = raw2[1]
    var post_p99 = raw2[2]
    var pe0 = post_spike - y_spike
    var pe1 = post_mem - y_mem_norm
    var pe2 = post_p99 - y_p99_norm
    var post_mse = (pe0 * pe0 + pe1 * pe1 + pe2 * pe2) / 3.0

    var prev_upd = scales_ptr[unsafe_offset=LK_SC_UPDATES]
    var ema_mse = (
        0.85 * scales_ptr[unsafe_offset=LK_SC_EMA_MSE] + 0.15 * post_mse
        if prev_upd > 0.0
        else post_mse
    )
    scales_ptr[unsafe_offset=LK_SC_UPDATES] = prev_upd + 1.0
    scales_ptr[unsafe_offset=LK_SC_EMA_MSE] = ema_mse
    scales_ptr[unsafe_offset=LK_SC_LAST_MSE] = post_mse
    train_state_ptr[unsafe_offset=LK_TR_EMA_MSE] = ema_mse
    train_state_ptr[unsafe_offset=LK_TR_LAST_MSE] = post_mse

    return _LookaheadStepMetrics(
        pre_mse,
        post_mse,
        post_spike,
        _clamp_f64(post_mem, 0.0, 2.0) * safe_lim,
        _clamp_f64(post_p99, 0.01, 6.0) * 200.0,
        grad_norm,
        qerr_rms,
    )


@export("hgb_mojo_lookahead_temporal_init_weights")
def hgb_mojo_lookahead_temporal_init_weights(
    q_weights_ptr: Pointer[Int8, MutOrigin],
    q_weights_len: Int32,
    scales_ptr: Pointer[Float64, MutOrigin],
    scales_len: Int32,
    train_state_ptr: Pointer[Float64, MutOrigin],
    train_state_len: Int32,
    seed: UInt64,
) abi("C") -> Int32:
    """Initializes quantized INT8 symmetric per-channel temporal Conv1D+GRU weights,
    dequantization scales, biases, and online Adam/SGD learning state.
    """
    if (
        Int(q_weights_len) < LOOKAHEAD_QWEIGHTS_LEN
        or Int(scales_len) < LOOKAHEAD_SCALES_LEN
        or Int(train_state_len) < LOOKAHEAD_TRAIN_STATE_LEN
    ):
        return -1
    if Int(q_weights_ptr) == 0 or Int(scales_ptr) == 0 or Int(train_state_ptr) == 0:
        return -2

    var rng = stack_allocation[1, UInt64]()
    rng[unsafe_offset=0] = seed ^ UInt64(0x517CC1B727220A95)

    for i in range(LOOKAHEAD_TRAIN_STATE_LEN):
        train_state_ptr[unsafe_offset=i] = 0.0
    for i in range(LOOKAHEAD_QWEIGHTS_LEN):
        q_weights_ptr[unsafe_offset=i] = Int8(0)
    for i in range(LOOKAHEAD_SCALES_LEN):
        scales_ptr[unsafe_offset=i] = 0.0

    for r in range(8):
        for c in range(8):
            var diag = 1.0 if r == c else 0.0
            train_state_ptr[unsafe_offset=LK_OFF_WC0 + r * 8 + c] = 0.55 * diag + _lk_rand_sym(rng, 0.10)
            train_state_ptr[unsafe_offset=LK_OFF_WC1 + r * 8 + c] = -0.25 * diag + _lk_rand_sym(rng, 0.08)
            train_state_ptr[unsafe_offset=LK_OFF_WC2 + r * 8 + c] = -0.10 * diag + _lk_rand_sym(rng, 0.06)

            train_state_ptr[unsafe_offset=LK_OFF_WZ + r * 8 + c] = 0.30 * diag + _lk_rand_sym(rng, 0.12)
            train_state_ptr[unsafe_offset=LK_OFF_UZ + r * 8 + c] = 0.25 * diag + _lk_rand_sym(rng, 0.10)
            train_state_ptr[unsafe_offset=LK_OFF_WR + r * 8 + c] = 0.30 * diag + _lk_rand_sym(rng, 0.12)
            train_state_ptr[unsafe_offset=LK_OFF_UR + r * 8 + c] = 0.25 * diag + _lk_rand_sym(rng, 0.10)
            train_state_ptr[unsafe_offset=LK_OFF_WH + r * 8 + c] = 0.65 * diag + _lk_rand_sym(rng, 0.12)
            train_state_ptr[unsafe_offset=LK_OFF_UH + r * 8 + c] = 0.25 * diag + _lk_rand_sym(rng, 0.10)

    for r in range(3):
        for c in range(8):
            var prior: Float64
            if r == 0:
                prior = 0.35 if (c == 1 or c == 2 or c == 3 or c == 5) else 0.20
            elif r == 1:
                prior = 0.55 if (c == 1 or c == 2) else 0.10
            else:
                prior = 0.55 if (c == 3 or c == 4) else 0.10
            train_state_ptr[unsafe_offset=LK_OFF_WOUT + r * 8 + c] = prior + _lk_rand_sym(rng, 0.08)

    for r in range(8):
        train_state_ptr[unsafe_offset=LK_TR_MASTER_B + 0 + r] = -0.15
        train_state_ptr[unsafe_offset=LK_TR_MASTER_B + 8 + r] = -0.35
        train_state_ptr[unsafe_offset=LK_TR_MASTER_B + 16 + r] = 0.20
        train_state_ptr[unsafe_offset=LK_TR_MASTER_B + 24 + r] = 0.0
    train_state_ptr[unsafe_offset=LK_TR_MASTER_B + 32 + 0] = -1.35
    train_state_ptr[unsafe_offset=LK_TR_MASTER_B + 32 + 1] = 0.28
    train_state_ptr[unsafe_offset=LK_TR_MASTER_B + 32 + 2] = 0.15

    for b_idx in range(LOOKAHEAD_NUM_BIASES):
        scales_ptr[unsafe_offset=LK_SC_BC + b_idx] = train_state_ptr[unsafe_offset=LK_TR_MASTER_B + b_idx]

    train_state_ptr[unsafe_offset=LK_TR_LR] = 0.015
    train_state_ptr[unsafe_offset=LK_TR_L2] = 0.0001
    train_state_ptr[unsafe_offset=LK_TR_CLIP] = 2.0
    train_state_ptr[unsafe_offset=LK_TR_MAGIC] = LOOKAHEAD_MAGIC

    scales_ptr[unsafe_offset=LK_SC_MAGIC] = LOOKAHEAD_MAGIC
    scales_ptr[unsafe_offset=LK_SC_UPDATES] = 0.0
    scales_ptr[unsafe_offset=LK_SC_EMA_MSE] = 0.0
    scales_ptr[unsafe_offset=LK_SC_LAST_MSE] = 0.0

    _ = _lk_quantize_all_layers(train_state_ptr, q_weights_ptr, scales_ptr)
    return 0


@export("hgb_mojo_lookahead_temporal_train_step")
def hgb_mojo_lookahead_temporal_train_step(
    window_features_ptr: Pointer[Float64, ImmOrigin],
    timesteps: Int32,
    target_spike_500ms: Float64,
    target_mem_mb_500ms: Float64,
    target_p99_ms_500ms: Float64,
    mem_limit_mb: Float64,
    learning_rate: Float64,
    q_weights_ptr: Pointer[Int8, MutOrigin],
    q_weights_len: Int32,
    scales_ptr: Pointer[Float64, MutOrigin],
    scales_len: Int32,
    train_state_ptr: Pointer[Float64, MutOrigin],
    train_state_len: Int32,
    out_metrics_ptr: Pointer[Float64, MutOrigin],
) abi("C") -> Int32:
    """Executes one online Quantization-Aware Training (QAT) BPTT + Adam + INT8
    re-quantization step over [timesteps x 8] normalized features against realized 500ms targets.
    """
    if Int(timesteps) <= 0:
        return -1
    if (
        Int(q_weights_len) < LOOKAHEAD_QWEIGHTS_LEN
        or Int(scales_len) < LOOKAHEAD_SCALES_LEN
        or Int(train_state_len) < LOOKAHEAD_TRAIN_STATE_LEN
    ):
        return -1
    if (
        Int(window_features_ptr) == 0
        or Int(q_weights_ptr) == 0
        or Int(scales_ptr) == 0
        or Int(train_state_ptr) == 0
    ):
        return -2

    if scales_ptr[unsafe_offset=LK_SC_MAGIC] != LOOKAHEAD_MAGIC or train_state_ptr[unsafe_offset=LK_TR_MAGIC] != LOOKAHEAD_MAGIC:
        _ = hgb_mojo_lookahead_temporal_init_weights(
            q_weights_ptr,
            q_weights_len,
            scales_ptr,
            scales_len,
            train_state_ptr,
            train_state_len,
            UInt64(42),
        )

    var total_t = Int(timesteps)
    var t_count = total_t if total_t <= LOOKAHEAD_MAX_SEQ else LOOKAHEAD_MAX_SEQ
    var start_t = total_t - t_count

    var x_seq = stack_allocation[128, Float64]()
    for t in range(t_count):
        var xn = _lk_normalize_raw_features(window_features_ptr, start_t + t)
        x_seq.unsafe_offset(t * 8).unsafe_store[width=8](xn)

    var m = _lk_train_window_core(
        x_seq,
        t_count,
        target_spike_500ms,
        target_mem_mb_500ms,
        target_p99_ms_500ms,
        mem_limit_mb,
        learning_rate,
        q_weights_ptr,
        scales_ptr,
        train_state_ptr,
    )
    if Int(out_metrics_ptr) != 0:
        out_metrics_ptr[unsafe_offset=0] = m.pre_mse
        out_metrics_ptr[unsafe_offset=1] = m.post_mse
        out_metrics_ptr[unsafe_offset=2] = m.post_spike
        out_metrics_ptr[unsafe_offset=3] = m.pred_mem_mb
        out_metrics_ptr[unsafe_offset=4] = m.pred_p99_ms
        out_metrics_ptr[unsafe_offset=5] = m.grad_norm
        out_metrics_ptr[unsafe_offset=6] = m.qerr_rms

    return 0


@export("hgb_mojo_lookahead_temporal_train_from_shm")
def hgb_mojo_lookahead_temporal_train_from_shm(
    shm_path: Pointer[c_char, ImmOrigin],
    window_len: Int32,
    lookahead_steps: Int32,
    mem_limit_mb: Float64,
    learning_rate: Float64,
    epochs: Int32,
    advance_tail: Int32,
    q_weights_ptr: Pointer[Int8, MutOrigin],
    q_weights_len: Int32,
    scales_ptr: Pointer[Float64, MutOrigin],
    scales_len: Int32,
    train_state_ptr: Pointer[Float64, MutOrigin],
    train_state_len: Int32,
    out_metrics_ptr: Pointer[Float64, MutOrigin],
) abi("C") -> Int32:
    """Reads telemetry frames directly from a POSIX Shared Memory SPSC ring buffer,
    constructs causal sliding windows paired with realized 500ms-ahead targets,
    and executes INT8 QAT BPTT training over `epochs` to reduce prediction MSE.
    """
    if (
        Int(shm_path) == 0
        or Int(q_weights_ptr) == 0
        or Int(scales_ptr) == 0
        or Int(train_state_ptr) == 0
    ):
        return -6
    if (
        Int(q_weights_len) < LOOKAHEAD_QWEIGHTS_LEN
        or Int(scales_len) < LOOKAHEAD_SCALES_LEN
        or Int(train_state_len) < LOOKAHEAD_TRAIN_STATE_LEN
        or Int(window_len) <= 0
        or Int(lookahead_steps) <= 0
        or Int(epochs) <= 0
    ):
        return -5

    if scales_ptr[unsafe_offset=LK_SC_MAGIC] != LOOKAHEAD_MAGIC or train_state_ptr[unsafe_offset=LK_TR_MAGIC] != LOOKAHEAD_MAGIC:
        _ = hgb_mojo_lookahead_temporal_init_weights(
            q_weights_ptr,
            q_weights_len,
            scales_ptr,
            scales_len,
            train_state_ptr,
            train_state_len,
            UInt64(42),
        )

    var open_flags: Int = 2 if advance_tail != 0 else 0
    var mmap_prot: Int = 3 if advance_tail != 0 else 1
    var fd = external_call["open", Int32](shm_path, open_flags, 0)
    if fd < 0:
        return -1

    var file_size = external_call["lseek", Int64](fd, 0, 2)
    if file_size < SPSC_CONTROL_HEADER_SIZE:
        _ = external_call["close", Int32](fd)
        return -2
    _ = external_call["lseek", Int64](fd, 0, 0)

    var mmap_size = Int(file_size)
    var addr = external_call["mmap", Int](0, mmap_size, mmap_prot, 1, fd, 0)
    _ = external_call["close", Int32](fd)
    if addr <= 0:
        return -3

    var magic = Pointer[UInt64, ImmOrigin](unsafe_from_address=addr + OFFSET_MAGIC)[]
    if magic != SPSC_RING_MAGIC:
        _ = external_call["munmap", Int32](addr, mmap_size)
        return -4

    var capacity = Int(Pointer[UInt32, ImmOrigin](unsafe_from_address=addr + OFFSET_CAPACITY)[])
    var slot_size = Int(Pointer[UInt32, ImmOrigin](unsafe_from_address=addr + OFFSET_SLOT_SIZE)[])
    if capacity <= 0 or slot_size < SPSC_SLOT_BYTES:
        _ = external_call["munmap", Int32](addr, mmap_size)
        return -5
    var required_bytes = Int(SPSC_CONTROL_HEADER_SIZE) + capacity * slot_size
    if mmap_size < required_bytes:
        _ = external_call["munmap", Int32](addr, mmap_size)
        return -2

    var head = Pointer[UInt64, ImmOrigin](unsafe_from_address=addr + OFFSET_HEAD)[]
    var tail_ptr = Pointer[UInt64, MutOrigin](unsafe_from_address=addr + OFFSET_TAIL)
    var tail = tail_ptr[]
    var mask = UInt64(capacity - 1)

    if head <= tail:
        _ = external_call["munmap", Int32](addr, mmap_size)
        if Int(out_metrics_ptr) != 0:
            for k in range(6):
                out_metrics_ptr[unsafe_offset=k] = 0.0
        return 0

    var avail = Int(head - tail)
    if avail > capacity:
        avail = capacity
        tail = head - UInt64(capacity)

    var win_len = Int(window_len)
    if win_len > LOOKAHEAD_MAX_SEQ:
        win_len = LOOKAHEAD_MAX_SEQ
    var la_steps = Int(lookahead_steps)

    if avail <= la_steps:
        _ = external_call["munmap", Int32](addr, mmap_size)
        if Int(out_metrics_ptr) != 0:
            out_metrics_ptr[unsafe_offset=0] = Float64(avail)
            for k in range(1, 6):
                out_metrics_ptr[unsafe_offset=k] = 0.0
        return 0

    var safe_lim = max(mem_limit_mb, 1.0)
    var base_lr = learning_rate if learning_rate > 0.0 else train_state_ptr[unsafe_offset=LK_TR_LR]
    if base_lr <= 0.0:
        base_lr = 0.015

    var total_windows: Int = 0
    var initial_epoch_mse: Float64 = 0.0
    var final_epoch_mse: Float64 = 0.0
    var last_qerr: Float64 = scales_ptr[unsafe_offset=LK_SC_QERR_RMS]

    var x_seq = stack_allocation[128, Float64]()

    var n_epochs = Int(epochs)
    for ep in range(n_epochs):
        var ep_lr = base_lr / (1.0 + 0.06 * Float64(ep))
        var ep_mse_sum: Float64 = 0.0
        var ep_cnt: Int = 0
        var end_idx = avail - la_steps
        for idx in range(end_idx):
            var w_start = idx - win_len + 1
            if w_start < 0:
                w_start = 0
            var t_count = idx - w_start + 1

            var prev_mem_mb: Float64 = 0.0
            var prev_ts_ns: UInt64 = 0
            var has_prev = False
            var valid_win = True

            for step in range(t_count):
                var seq = tail + UInt64(w_start + step)
                var slot_idx = Int(seq & mask)
                var slot_addr = addr + OFFSET_SLOTS + slot_idx * slot_size
                var rec_bytes = Pointer[UInt8, ImmOrigin](unsafe_from_address=slot_addr)
                var stored_ck = Pointer[UInt32, ImmOrigin](unsafe_from_address=slot_addr + SPSC_REC_CHECKSUM)[]
                if _lk_adler32_bytes(rec_bytes, 176) != stored_ck:
                    valid_win = False
                    break
                var ext = _lk_extract_spsc_slot(slot_addr, safe_lim, prev_mem_mb, prev_ts_ns, has_prev)
                prev_mem_mb = ext.raw_mem_mb
                prev_ts_ns = Pointer[UInt64, ImmOrigin](unsafe_from_address=slot_addr + SPSC_REC_START_NS)[]
                has_prev = True
                x_seq.unsafe_offset(step * 8).unsafe_store[width=8](
                    SIMD[DType.float64, 8](
                        ext.f0_cpu,
                        ext.f1_mem_util,
                        ext.f2_mem_trend,
                        ext.f3_p99,
                        ext.f4_queue,
                        ext.f5_thermal,
                        ext.f6_tok_vel,
                        ext.f7_err_rate,
                    )
                )

            if not valid_win:
                continue

            var fut_seq = tail + UInt64(idx + la_steps)
            var fut_slot_addr = addr + OFFSET_SLOTS + Int(fut_seq & mask) * slot_size
            var fut_bytes = Pointer[UInt8, ImmOrigin](unsafe_from_address=fut_slot_addr)
            var fut_ck = Pointer[UInt32, ImmOrigin](unsafe_from_address=fut_slot_addr + SPSC_REC_CHECKSUM)[]
            if _lk_adler32_bytes(fut_bytes, 176) != fut_ck:
                continue

            var fut_ext = _lk_extract_spsc_slot(fut_slot_addr, safe_lim, prev_mem_mb, prev_ts_ns, has_prev)
            var fut_mem_ratio = fut_ext.raw_mem_mb / safe_lim
            var is_spike = (
                fut_mem_ratio >= 0.80
                or fut_ext.raw_p99_ms >= 180.0
                or fut_ext.raw_thermal_c >= 80.0
                or fut_ext.raw_queue >= 10.0
                or fut_ext.raw_err_rate >= 0.05
            )
            var target_spike: Float64 = 1.0 if is_spike else 0.0

            var step_res = _lk_train_window_core(
                x_seq,
                t_count,
                target_spike,
                fut_ext.raw_mem_mb,
                fut_ext.raw_p99_ms,
                safe_lim,
                ep_lr,
                q_weights_ptr,
                scales_ptr,
                train_state_ptr,
            )
            ep_mse_sum += step_res.pre_mse
            ep_cnt += 1
            total_windows += 1
            last_qerr = step_res.qerr_rms

        if ep_cnt > 0:
            var mean_ep = ep_mse_sum / Float64(ep_cnt)
            if ep == 0:
                initial_epoch_mse = mean_ep
            final_epoch_mse = mean_ep

    if advance_tail != 0:
        tail_ptr[] = head

    _ = external_call["munmap", Int32](addr, mmap_size)

    if Int(out_metrics_ptr) != 0:
        out_metrics_ptr[unsafe_offset=0] = Float64(avail)
        out_metrics_ptr[unsafe_offset=1] = Float64(total_windows)
        out_metrics_ptr[unsafe_offset=2] = initial_epoch_mse
        out_metrics_ptr[unsafe_offset=3] = final_epoch_mse
        out_metrics_ptr[unsafe_offset=4] = last_qerr
        out_metrics_ptr[unsafe_offset=5] = scales_ptr[unsafe_offset=LK_SC_UPDATES]

    return Int32(total_windows)


@export("hgb_mojo_lookahead_temporal_infer_500ms")
def hgb_mojo_lookahead_temporal_infer_500ms(
    window_features_ptr: Pointer[Float64, ImmOrigin],
    timesteps: Int32,
    current_mem_mb: Float64,
    mem_limit_mb: Float64,
    current_thermal_c: Float64,
    q_weights_ptr: Pointer[Int8, ImmOrigin],
    q_weights_len: Int32,
    scales_ptr: Pointer[Float64, ImmOrigin],
    scales_len: Int32,
    out_spike_prob_500ms: Pointer[Float64, MutOrigin],
    out_pred_mem_mb_500ms: Pointer[Float64, MutOrigin],
    out_pred_p99_ms_500ms: Pointer[Float64, MutOrigin],
    out_npu_clock_gate_pct: Pointer[Float64, MutOrigin],
    out_shed_task_mask: Pointer[UInt64, MutOrigin],
    out_action_code: Pointer[Int32, MutOrigin],
) abi("C") -> Int32:
    """Runs the quantized INT8 temporal Conv1D+GRU model on [timesteps x 8] normalized
    telemetry features and computes 500ms spike forecast, NPU clock gating [0..100],
    and non-critical agent task shedding bitmask (UInt64).
    """
    if Int(timesteps) <= 0:
        return -1
    if Int(q_weights_len) < LOOKAHEAD_QWEIGHTS_LEN or Int(scales_len) < LOOKAHEAD_SCALES_LEN:
        return -1
    if (
        Int(window_features_ptr) == 0
        or Int(q_weights_ptr) == 0
        or Int(scales_ptr) == 0
        or Int(out_spike_prob_500ms) == 0
        or Int(out_pred_mem_mb_500ms) == 0
        or Int(out_pred_p99_ms_500ms) == 0
        or Int(out_npu_clock_gate_pct) == 0
        or Int(out_shed_task_mask) == 0
        or Int(out_action_code) == 0
    ):
        return -2
    if scales_ptr[unsafe_offset=LK_SC_MAGIC] != LOOKAHEAD_MAGIC:
        return -3

    var total_t = Int(timesteps)
    var t_count = total_t if total_t <= LOOKAHEAD_MAX_SEQ else LOOKAHEAD_MAX_SEQ
    var start_t = total_t - t_count

    var x_seq = stack_allocation[128, Float64]()
    for t in range(t_count):
        x_seq.unsafe_offset(t * 8).unsafe_store[width=8](
            _lk_normalize_raw_features(window_features_ptr, start_t + t)
        )

    var c_seq = stack_allocation[128, Float64]()
    var z_seq = stack_allocation[128, Float64]()
    var r_seq = stack_allocation[128, Float64]()
    var g_seq = stack_allocation[128, Float64]()
    var ht_seq = stack_allocation[128, Float64]()
    var h_seq = stack_allocation[128, Float64]()

    var raw_out = _lk_forward_quantized_seq(
        x_seq,
        t_count,
        q_weights_ptr,
        scales_ptr,
        c_seq,
        z_seq,
        r_seq,
        g_seq,
        ht_seq,
        h_seq,
    )

    var safe_lim = max(mem_limit_mb, 1.0)
    var spike_prob = _sigmoid_f64(raw_out[0])
    var pred_mem_mb = _clamp_f64(raw_out[1], 0.0, 2.0) * safe_lim
    var pred_p99_ms = _clamp_f64(raw_out[2], 0.01, 6.0) * 200.0

    out_spike_prob_500ms[unsafe_offset=0] = spike_prob
    out_pred_mem_mb_500ms[unsafe_offset=0] = pred_mem_mb
    out_pred_p99_ms_500ms[unsafe_offset=0] = pred_p99_ms

    _lk_compute_decision_actions(
        spike_prob,
        pred_mem_mb,
        pred_p99_ms,
        current_mem_mb,
        safe_lim,
        current_thermal_c,
        out_npu_clock_gate_pct,
        out_shed_task_mask,
        out_action_code,
    )
    return 0


@export("hgb_mojo_lookahead_temporal_infer_from_shm")
def hgb_mojo_lookahead_temporal_infer_from_shm(
    shm_path: Pointer[c_char, ImmOrigin],
    window_len: Int32,
    mem_limit_mb: Float64,
    q_weights_ptr: Pointer[Int8, ImmOrigin],
    q_weights_len: Int32,
    scales_ptr: Pointer[Float64, ImmOrigin],
    scales_len: Int32,
    out_spike_prob_500ms: Pointer[Float64, MutOrigin],
    out_pred_mem_mb_500ms: Pointer[Float64, MutOrigin],
    out_pred_p99_ms_500ms: Pointer[Float64, MutOrigin],
    out_npu_clock_gate_pct: Pointer[Float64, MutOrigin],
    out_shed_task_mask: Pointer[UInt64, MutOrigin],
    out_action_code: Pointer[Int32, MutOrigin],
) abi("C") -> Int32:
    """Runs quantized INT8 temporal lookahead inference directly over the trailing
    valid telemetry window in a POSIX Shared Memory SPSC ring buffer.
    """
    if (
        Int(shm_path) == 0
        or Int(q_weights_ptr) == 0
        or Int(scales_ptr) == 0
        or Int(out_spike_prob_500ms) == 0
        or Int(out_pred_mem_mb_500ms) == 0
        or Int(out_pred_p99_ms_500ms) == 0
        or Int(out_npu_clock_gate_pct) == 0
        or Int(out_shed_task_mask) == 0
        or Int(out_action_code) == 0
    ):
        return -6
    if Int(q_weights_len) < LOOKAHEAD_QWEIGHTS_LEN or Int(scales_len) < LOOKAHEAD_SCALES_LEN or Int(window_len) <= 0:
        return -5
    if scales_ptr[unsafe_offset=LK_SC_MAGIC] != LOOKAHEAD_MAGIC:
        return -7

    var fd = external_call["open", Int32](shm_path, 0, 0)
    if fd < 0:
        return -1

    var file_size = external_call["lseek", Int64](fd, 0, 2)
    if file_size < SPSC_CONTROL_HEADER_SIZE:
        _ = external_call["close", Int32](fd)
        return -2
    _ = external_call["lseek", Int64](fd, 0, 0)

    var mmap_size = Int(file_size)
    var addr = external_call["mmap", Int](0, mmap_size, 1, 1, fd, 0)
    _ = external_call["close", Int32](fd)
    if addr <= 0:
        return -3

    var magic = Pointer[UInt64, ImmOrigin](unsafe_from_address=addr + OFFSET_MAGIC)[]
    if magic != SPSC_RING_MAGIC:
        _ = external_call["munmap", Int32](addr, mmap_size)
        return -4

    var capacity = Int(Pointer[UInt32, ImmOrigin](unsafe_from_address=addr + OFFSET_CAPACITY)[])
    var slot_size = Int(Pointer[UInt32, ImmOrigin](unsafe_from_address=addr + OFFSET_SLOT_SIZE)[])
    if capacity <= 0 or slot_size < SPSC_SLOT_BYTES:
        _ = external_call["munmap", Int32](addr, mmap_size)
        return -5
    var required_bytes = Int(SPSC_CONTROL_HEADER_SIZE) + capacity * slot_size
    if mmap_size < required_bytes:
        _ = external_call["munmap", Int32](addr, mmap_size)
        return -2

    var head = Pointer[UInt64, ImmOrigin](unsafe_from_address=addr + OFFSET_HEAD)[]
    var tail = Pointer[UInt64, ImmOrigin](unsafe_from_address=addr + OFFSET_TAIL)[]
    if head == 0:
        _ = external_call["munmap", Int32](addr, mmap_size)
        return -8

    var win_len = Int(window_len)
    if win_len > LOOKAHEAD_MAX_SEQ:
        win_len = LOOKAHEAD_MAX_SEQ
    var span = Int(head - tail) if head > tail else Int(head)
    if span > capacity:
        span = capacity
    var t_count = span if span <= win_len else win_len
    if t_count <= 0:
        _ = external_call["munmap", Int32](addr, mmap_size)
        return -8

    var start_seq = head - UInt64(t_count)
    var mask = UInt64(capacity - 1)
    var safe_lim = max(mem_limit_mb, 1.0)

    var x_seq = stack_allocation[128, Float64]()
    var prev_mem_mb: Float64 = 0.0
    var prev_ts_ns: UInt64 = 0
    var has_prev = False
    var last_mem_mb: Float64 = 0.0
    var last_thermal_c: Float64 = 45.0
    var valid_count: Int = 0

    for step in range(t_count):
        var seq = start_seq + UInt64(step)
        var slot_addr = addr + OFFSET_SLOTS + Int(seq & mask) * slot_size
        var rec_bytes = Pointer[UInt8, ImmOrigin](unsafe_from_address=slot_addr)
        var stored_ck = Pointer[UInt32, ImmOrigin](unsafe_from_address=slot_addr + SPSC_REC_CHECKSUM)[]
        if _lk_adler32_bytes(rec_bytes, 176) != stored_ck:
            continue
        var ext = _lk_extract_spsc_slot(slot_addr, safe_lim, prev_mem_mb, prev_ts_ns, has_prev)
        prev_mem_mb = ext.raw_mem_mb
        prev_ts_ns = Pointer[UInt64, ImmOrigin](unsafe_from_address=slot_addr + SPSC_REC_START_NS)[]
        has_prev = True
        last_mem_mb = ext.raw_mem_mb
        last_thermal_c = ext.raw_thermal_c
        x_seq.unsafe_offset(valid_count * 8).unsafe_store[width=8](
            SIMD[DType.float64, 8](
                ext.f0_cpu,
                ext.f1_mem_util,
                ext.f2_mem_trend,
                ext.f3_p99,
                ext.f4_queue,
                ext.f5_thermal,
                ext.f6_tok_vel,
                ext.f7_err_rate,
            )
        )
        valid_count += 1

    _ = external_call["munmap", Int32](addr, mmap_size)
    if valid_count <= 0:
        return -8

    var c_seq = stack_allocation[128, Float64]()
    var z_seq = stack_allocation[128, Float64]()
    var r_seq = stack_allocation[128, Float64]()
    var g_seq = stack_allocation[128, Float64]()
    var ht_seq = stack_allocation[128, Float64]()
    var h_seq = stack_allocation[128, Float64]()

    var raw_out = _lk_forward_quantized_seq(
        x_seq,
        valid_count,
        q_weights_ptr,
        scales_ptr,
        c_seq,
        z_seq,
        r_seq,
        g_seq,
        ht_seq,
        h_seq,
    )

    var spike_prob = _sigmoid_f64(raw_out[0])
    var pred_mem_mb = _clamp_f64(raw_out[1], 0.0, 2.0) * safe_lim
    var pred_p99_ms = _clamp_f64(raw_out[2], 0.01, 6.0) * 200.0

    out_spike_prob_500ms[unsafe_offset=0] = spike_prob
    out_pred_mem_mb_500ms[unsafe_offset=0] = pred_mem_mb
    out_pred_p99_ms_500ms[unsafe_offset=0] = pred_p99_ms

    _lk_compute_decision_actions(
        spike_prob,
        pred_mem_mb,
        pred_p99_ms,
        last_mem_mb,
        safe_lim,
        last_thermal_c,
        out_npu_clock_gate_pct,
        out_shed_task_mask,
        out_action_code,
    )
    return Int32(valid_count)


@export("hgb_mojo_balance_heterogeneous_tensor")
def hgb_mojo_balance_heterogeneous_tensor(
    batch_tokens: Int32,
    vector_dim: Int32,
    cpu_temp_c: Float64,
    cpu_util_pct: Float64,
    npu_queue_depth: Int32,
    npu_available: Int32,
    gpu_vram_free_mb: Float64,
    gpu_temp_c: Float64,
    cpu_power_w: Float64,
    npu_power_w: Float64,
    gpu_power_w: Float64,
    out_cpu_share: Pointer[Float64, MutOrigin],
    out_npu_share: Pointer[Float64, MutOrigin],
    out_gpu_share: Pointer[Float64, MutOrigin],
    out_est_mw_per_inf: Pointer[Float64, MutOrigin],
) abi("C") -> Int32:
    """Balances tensor execution shares across CPU/NPU/GPU to minimize Watts-per-inference.

    Returns primary routing mode:
      1 = CPU_AVX2, 2 = NPU_IVPU, 3 = GPU, 4 = HYBRID_CPU_NPU, 5 = HYBRID_NPU_GPU_CPU
    """
    var tokens = Float64(batch_tokens) if batch_tokens > 0 else 1.0
    var dim = Float64(vector_dim) if vector_dim > 0 else 128.0
    var ops = tokens * dim

    var c_pw = cpu_power_w if cpu_power_w > 0.5 else 15.0
    var n_pw = npu_power_w if npu_power_w > 0.2 else 4.5
    var g_pw = gpu_power_w if gpu_power_w > 5.0 else 180.0

    var cpu_therm = _clamp_f64((85.0 - cpu_temp_c) / 40.0, 0.05, 1.0)
    var cpu_headroom = _clamp_f64((100.0 - cpu_util_pct) / 100.0, 0.1, 1.0)
    var gpu_therm = _clamp_f64((85.0 - gpu_temp_c) / 40.0, 0.05, 1.0)
    var npu_q_penalty = _clamp_f64(1.0 / (1.0 + Float64(max(npu_queue_depth, Int32(0))) * 0.04), 0.15, 1.0)

    # Efficiency per watt weighting (low-watt NPU dominates edge/medium inference)
    var cpu_score = (cpu_therm * cpu_headroom) / c_pw
    var npu_score = ((2.8 * npu_q_penalty) / n_pw) if npu_available != 0 else 0.0
    var gpu_has_mem = gpu_vram_free_mb >= 512.0
    var gpu_ops_gain = _clamp_f64(ops / 131072.0, 0.02, 4.0) if gpu_has_mem else 0.0
    var gpu_score = ((gpu_therm * gpu_ops_gain * 18.0) / g_pw) if gpu_has_mem else 0.0

    # Heavy discrete GPU penalty for small/medium edge batches where idle/boost power wastes watts
    if ops <= 65536.0:
        gpu_score *= 0.05
        if npu_available != 0:
            npu_score *= 1.5

    var total = cpu_score + npu_score + gpu_score
    if total <= 1e-12:
        total = 1.0
        cpu_score = 1.0

    var s_cpu = cpu_score / total
    var s_npu = npu_score / total
    var s_gpu = gpu_score / total

    var blended_watts = s_cpu * c_pw + s_npu * n_pw + s_gpu * g_pw
    # Estimated milliwatts per normalized inference vector
    var mw_per_inf = (blended_watts * 1000.0) / max(tokens, 1.0)

    if Int(out_cpu_share) != 0:
        out_cpu_share[unsafe_offset=0] = s_cpu
    if Int(out_npu_share) != 0:
        out_npu_share[unsafe_offset=0] = s_npu
    if Int(out_gpu_share) != 0:
        out_gpu_share[unsafe_offset=0] = s_gpu
    if Int(out_est_mw_per_inf) != 0:
        out_est_mw_per_inf[unsafe_offset=0] = mw_per_inf

    if s_npu >= 0.65 and s_gpu < 0.10:
        return 2
    if s_gpu >= 0.60:
        return 3
    if s_npu > 0.15 and s_gpu > 0.15:
        return 5
    if s_npu > 0.15:
        return 4
    return 1


comptime MODEL_SWAP_MAGIC: Float64 = 1297040460.0 # 'MODL'


def _get_or_init_model_swap_shm() -> Pointer[Float64, MutOrigin]:
    """Retrieves or initializes the persistent PID state for model hot-swapping."""
    var path = String("/dev/shm/hgb_mojo_model_hotswap.state")
    var span = path.as_c_string_span()
    var fd = external_call["open", Int32](span.ptr(), 66, 438)
    if fd < 0:
        var fb_path = String("/tmp/hgb_mojo_model_hotswap.state")
        var fb_span = fb_path.as_c_string_span()
        fd = external_call["open", Int32](fb_span.ptr(), 66, 438)

    _ = external_call["ftruncate", Int32](fd, 32)
    var addr = external_call["mmap", Int](0, 32, 3, 1, fd, 0)
    _ = external_call["close", Int32](fd)

    var ptr = Pointer[Float64, MutOrigin](unsafe_from_address=addr)
    if ptr[unsafe_offset=0] != MODEL_SWAP_MAGIC:
        ptr[unsafe_offset=0] = MODEL_SWAP_MAGIC
        ptr[unsafe_offset=1] = 0.0 # integral accumulator
        ptr[unsafe_offset=2] = 0.0 # previous pressure error
        ptr[unsafe_offset=3] = 0.0 # thermal lockout hysteresis flag (0=NORMAL, 1=LOCKED)
    return ptr


@export("hgb_mojo_model_hotswap_governor_step")
def hgb_mojo_model_hotswap_governor_step(
    mem_used_pct: Float64,
    mem_available_mb: Float64,
    candidate_size_mb: Float64,
    headroom_margin_mb: Float64,
    thermal_c: Float64,
    thermal_limit_c: Float64,
    active_model_count: Int32,
    max_active_models: Int32,
    out_decision: Pointer[Int32, MutOrigin],
    out_pid_pressure: Pointer[Float64, MutOrigin],
    out_recommended_evict_mb: Pointer[Float64, MutOrigin],
) abi("C") -> Int32:
    """Evaluates safe async model load/evict/swap under PID memory & thermal governance.

    Decision codes:
      0 = ALLOW_LOAD
      1 = EVICT_LRU_THEN_LOAD
      2 = SWAP_ACTIVE
      3 = DENY_THERMAL_PRESSURE
      4 = DENY_OOM
    """
    if (
        (mem_used_pct - mem_used_pct) != 0.0
        or (mem_available_mb - mem_available_mb) != 0.0
        or (candidate_size_mb - candidate_size_mb) != 0.0
        or (headroom_margin_mb - headroom_margin_mb) != 0.0
        or (thermal_c - thermal_c) != 0.0
        or (thermal_limit_c - thermal_limit_c) != 0.0
        or candidate_size_mb < 0.0
        or mem_available_mb < 0.0
    ):
        if Int(out_decision) != 0:
            out_decision[unsafe_offset=0] = 3
        if Int(out_pid_pressure) != 0:
            out_pid_pressure[unsafe_offset=0] = 10.0
        if Int(out_recommended_evict_mb) != 0:
            out_recommended_evict_mb[unsafe_offset=0] = 0.0
        return -1

    var state_ptr = _get_or_init_model_swap_shm()
    var integral = state_ptr[unsafe_offset=1]
    var prev_err = state_ptr[unsafe_offset=2]
    var thermal_locked = state_ptr[unsafe_offset=3]

    var safe_therm_lim = thermal_limit_c if thermal_limit_c > 20.0 else 82.0
    var hysteresis_reset_c = safe_therm_lim - 3.0
    if thermal_c >= safe_therm_lim:
        thermal_locked = 1.0
    elif thermal_c <= hysteresis_reset_c:
        thermal_locked = 0.0

    var safe_headroom = headroom_margin_mb if headroom_margin_mb >= 0.0 else 256.0
    var required_mb = candidate_size_mb + safe_headroom
    var deficit_mb = max(0.0, required_mb - mem_available_mb)

    var thermal_ratio = _clamp_f64((thermal_c - (safe_therm_lim - 15.0)) / 15.0, 0.0, 2.0)
    var mem_ratio = _clamp_f64(mem_used_pct / 100.0, 0.0, 1.5)
    var deficit_ratio = _clamp_f64(deficit_mb / max(safe_headroom, 64.0), 0.0, 2.0)
    var err = max(0.0, 0.50 * thermal_ratio + 0.35 * mem_ratio + 0.65 * deficit_ratio - 0.35)

    var dt = 0.1
    integral = _clamp_f64(integral + err * dt, -4.0, 4.0)
    var deriv = (err - prev_err) / dt
    var pid_u = _clamp_f64(1.8 * err + 0.4 * integral + 0.25 * deriv, 0.0, 10.0)

    state_ptr[unsafe_offset=1] = integral
    state_ptr[unsafe_offset=2] = err
    state_ptr[unsafe_offset=3] = thermal_locked

    var decision: Int32
    var evict_mb: Float64
    var max_slots = max_active_models if max_active_models > 0 else Int32(1)

    if thermal_locked >= 0.5:
        decision = 3
        evict_mb = candidate_size_mb if active_model_count > 0 else 0.0
    elif deficit_mb > 0.0:
        if active_model_count > 0:
            evict_mb = deficit_mb
            decision = 2 if active_model_count == 1 else 1
        else:
            decision = 4
            evict_mb = deficit_mb
    elif active_model_count >= max_slots:
        decision = 2 if max_slots == 1 else 1
        evict_mb = candidate_size_mb
    else:
        decision = 0
        evict_mb = 0.0

    if Int(out_decision) != 0:
        out_decision[unsafe_offset=0] = decision
    if Int(out_pid_pressure) != 0:
        out_pid_pressure[unsafe_offset=0] = pid_u
    if Int(out_recommended_evict_mb) != 0:
        out_recommended_evict_mb[unsafe_offset=0] = evict_mb

    return decision


@export("hgb_mojo_deadlock_watchdog_step")
def hgb_mojo_deadlock_watchdog_step(
    progress_delta: Int64,
    repeated_state_runs: Int32,
    fuel_burned: Int64,
    fuel_budget: Int64,
    stall_duration_ms: Float64,
    max_stall_ms: Float64,
    thermal_c: Float64,
    out_anomaly_score: Pointer[Float64, MutOrigin],
    out_freeze_recommend: Pointer[Int32, MutOrigin],
) abi("C") -> Int32:
    """Evaluates hardware-assisted deadlock/infinite-loop progress telemetry.

    Returns status code:
      0 = HEALTHY
      1 = STALL_WARNING
      2 = DEADLOCK_FREEZE_AND_ROLLBACK
    """
    if (stall_duration_ms - stall_duration_ms) != 0.0 or (max_stall_ms - max_stall_ms) != 0.0 or (thermal_c - thermal_c) != 0.0:
        if Int(out_anomaly_score) != 0:
            out_anomaly_score[unsafe_offset=0] = 10.0
        if Int(out_freeze_recommend) != 0:
            out_freeze_recommend[unsafe_offset=0] = 1
        return 2

    var safe_max_stall = max_stall_ms if max_stall_ms > 5.0 else 500.0
    var stall_ratio = _clamp_f64(stall_duration_ms / safe_max_stall, 0.0, 4.0)
    var fuel_ratio = _clamp_f64(
        Float64(max(fuel_burned, Int64(0))) / Float64(max(fuel_budget, Int64(1))),
        0.0,
        2.0,
    )
    var loop_ratio = _clamp_f64(Float64(max(repeated_state_runs, Int32(0))) / 3.0, 0.0, 4.0)
    var progress_penalty: Float64 = 1.0 if progress_delta <= 0 else 0.0
    var thermal_factor = _clamp_f64((thermal_c - 65.0) / 25.0, 0.0, 1.5)

    var score = _clamp_f64(
        1.8 * loop_ratio + 1.5 * stall_ratio + 0.9 * progress_penalty * fuel_ratio + 0.6 * thermal_factor,
        0.0,
        10.0,
    )

    var status: Int32 = 0
    var freeze: Int32 = 0
    if repeated_state_runs >= 3 or (progress_delta <= 0 and stall_duration_ms >= safe_max_stall) or score >= 3.2:
        status = 2
        freeze = 1
    elif repeated_state_runs >= 2 or stall_ratio >= 0.65 or score >= 1.5:
        status = 1
        freeze = 0

    if Int(out_anomaly_score) != 0:
        out_anomaly_score[unsafe_offset=0] = score
    if Int(out_freeze_recommend) != 0:
        out_freeze_recommend[unsafe_offset=0] = freeze
    return status


@always_inline
def _thermal_protection_step_at_addr(
    state_addr: Int,
    cpu_temp_c: Float64,
    gpu_temp_c: Float64,
    mem_used_pct: Float64,
    thermal_warn_c: Float64,
    thermal_crit_c: Float64,
    current_workers: Int32,
    out_action: Pointer[Int32, MutOrigin],
    out_max_freq_pct: Pointer[Int32, MutOrigin],
    out_target_workers: Pointer[Int32, MutOrigin],
) -> Int32:
    var base_workers = current_workers if current_workers > 0 else Int32(1)
    if (
        (cpu_temp_c - cpu_temp_c) != 0.0
        or (gpu_temp_c - gpu_temp_c) != 0.0
        or (mem_used_pct - mem_used_pct) != 0.0
        or (thermal_warn_c - thermal_warn_c) != 0.0
        or (thermal_crit_c - thermal_crit_c) != 0.0
        or state_addr == 0
        or (state_addr & 7) != 0
    ):
        if Int(out_action) != 0:
            out_action[unsafe_offset=0] = 2
        if Int(out_max_freq_pct) != 0:
            out_max_freq_pct[unsafe_offset=0] = 50
        if Int(out_target_workers) != 0:
            out_target_workers[unsafe_offset=0] = 1
        return 2

    var ptr = Pointer[Float64, MutOrigin](unsafe_from_address=state_addr)
    if (ptr[unsafe_offset=0] != PID_MAGIC_HEADER) or (ptr[unsafe_offset=14] != PID_FILTER_MAGIC_HEADER):
        _pid_init_state_slots(ptr, DEFAULT_KP, DEFAULT_KI, DEFAULT_KD)

    var warn_c = thermal_warn_c if thermal_warn_c >= 40.0 else 75.0
    var crit_c = thermal_crit_c if thermal_crit_c > warn_c + 2.0 else max(warn_c + 5.0, 84.0)
    var peak_temp = max(cpu_temp_c, gpu_temp_c)

    var prev_filtered = ptr[unsafe_offset=11]
    var filtered_temp = peak_temp
    if (prev_filtered - prev_filtered) == 0.0 and prev_filtered > 0.0:
        var t_alpha = 0.75 if peak_temp >= (crit_c + 2.0) else DEFAULT_THERMAL_LPF_ALPHA
        filtered_temp = prev_filtered + t_alpha * (peak_temp - prev_filtered)
    ptr[unsafe_offset=11] = filtered_temp

    var prev_action = Int32(ptr[unsafe_offset=12])
    var hyst_c = ptr[unsafe_offset=13]
    if (hyst_c - hyst_c) != 0.0 or hyst_c < 0.0:
        hyst_c = DEFAULT_THERMAL_HYST_C

    var action: Int32 = 0
    var max_freq_pct: Int32 = 100
    var target_workers: Int32 = base_workers

    if (
        filtered_temp >= crit_c
        or mem_used_pct >= 92.0
        or (prev_action == 2 and (filtered_temp >= (crit_c - hyst_c) or mem_used_pct >= 90.0))
    ):
        action = 2
        max_freq_pct = 50
        target_workers = 1
    elif (
        filtered_temp >= warn_c
        or mem_used_pct >= 85.0
        or (prev_action >= 1 and (filtered_temp >= (warn_c - hyst_c) or mem_used_pct >= 82.0))
    ):
        action = 1
        max_freq_pct = 75
        target_workers = max(Int32(1), base_workers // Int32(2))

    ptr[unsafe_offset=12] = Float64(action)

    if Int(out_action) != 0:
        out_action[unsafe_offset=0] = action
    if Int(out_max_freq_pct) != 0:
        out_max_freq_pct[unsafe_offset=0] = max_freq_pct
    if Int(out_target_workers) != 0:
        out_target_workers[unsafe_offset=0] = target_workers
    return action


@export("hgb_mojo_thermal_protection_step_at_ptr")
def hgb_mojo_thermal_protection_step_at_ptr(
    state_addr: Int,
    cpu_temp_c: Float64,
    gpu_temp_c: Float64,
    mem_used_pct: Float64,
    thermal_warn_c: Float64,
    thermal_crit_c: Float64,
    current_workers: Int32,
    out_action: Pointer[Int32, MutOrigin],
    out_max_freq_pct: Pointer[Int32, MutOrigin],
    out_target_workers: Pointer[Int32, MutOrigin],
) abi("C") -> Int32:
    """Zero-syscall thermal protection evaluation over a bound SHM/RAM state pointer."""
    return _thermal_protection_step_at_addr(
        state_addr,
        cpu_temp_c,
        gpu_temp_c,
        mem_used_pct,
        thermal_warn_c,
        thermal_crit_c,
        current_workers,
        out_action,
        out_max_freq_pct,
        out_target_workers,
    )


@export("hgb_mojo_thermal_protection_step")
def hgb_mojo_thermal_protection_step(
    cpu_temp_c: Float64,
    gpu_temp_c: Float64,
    mem_used_pct: Float64,
    thermal_warn_c: Float64,
    thermal_crit_c: Float64,
    current_workers: Int32,
    out_action: Pointer[Int32, MutOrigin],
    out_max_freq_pct: Pointer[Int32, MutOrigin],
    out_target_workers: Pointer[Int32, MutOrigin],
) abi("C") -> Int32:
    """Computes dynamic downclocking (`out_max_freq_pct`) and worker shedding during thermal/RAM stress."""
    var addr = _get_or_init_pid_state_shm_addr()
    var action = _thermal_protection_step_at_addr(
        addr,
        cpu_temp_c,
        gpu_temp_c,
        mem_used_pct,
        thermal_warn_c,
        thermal_crit_c,
        current_workers,
        out_action,
        out_max_freq_pct,
        out_target_workers,
    )
    if addr != 0:
        _ = external_call["munmap", Int32](addr, Int(PID_SHM_BYTES))
    return action


# ==============================================================================
# Phase 1 (v3.0): Neural-Causal Homeostatic Governor (100ms Kernel Horizon)
# ==============================================================================
# Predicts OS-boundary resource contention, memory PSI friction, and security
# syscall anomalies 100ms ahead via online NLMS/Granger causal coupling weights,
# while continuously self-optimizing PID gains under Lyapunov stability bounds.
# ==============================================================================

comptime HOMEOSTATIC_MAGIC_HEADER: Float64 = 1313032243.0  # 'NCH3'
comptime HOMEOSTATIC_STATE_LEN: Int = 24
comptime HOMEOSTATIC_HORIZON_S: Float64 = 0.100  # 100ms predictive kernel lead


@always_inline
def _init_homeostatic_state_slots(state_ptr: Pointer[Float64, MutOrigin]) -> None:
    state_ptr[unsafe_offset=0] = HOMEOSTATIC_MAGIC_HEADER
    state_ptr[unsafe_offset=1] = 2.20   # eff_kp
    state_ptr[unsafe_offset=2] = 0.55   # eff_ki
    state_ptr[unsafe_offset=3] = 1.15   # eff_kd
    state_ptr[unsafe_offset=4] = 0.0    # integral
    state_ptr[unsafe_offset=5] = 0.0    # prev_err
    state_ptr[unsafe_offset=6] = 0.0    # filtered_deriv
    state_ptr[unsafe_offset=7] = 0.35   # allostatic_setpoint
    state_ptr[unsafe_offset=8] = 0.32   # w_ipc_to_cpu
    state_ptr[unsafe_offset=9] = 0.24   # w_sys_to_cpu
    state_ptr[unsafe_offset=10] = 0.45  # w_alloc_to_mem
    state_ptr[unsafe_offset=11] = 0.18  # w_sys_to_mem
    state_ptr[unsafe_offset=12] = 0.68  # w_anom_to_sec
    state_ptr[unsafe_offset=13] = 0.22  # w_mem_to_sec
    for idx in range(14, 22):
        state_ptr[unsafe_offset=idx] = 0.0
    state_ptr[unsafe_offset=22] = 0.04  # causal online learning rate
    state_ptr[unsafe_offset=23] = 0.0   # current regime


@export("hgb_mojo_neural_causal_homeostatic_init")
def hgb_mojo_neural_causal_homeostatic_init(
    state_ptr: Pointer[Float64, MutOrigin],
    state_len: Int32,
) abi("C") -> Int32:
    """Initializes the 24-Float64 Neural-Causal Homeostatic Governor state block."""
    if Int(state_ptr) == 0 or (Int(state_ptr) & 7) != 0 or Int(state_len) < HOMEOSTATIC_STATE_LEN:
        return -1
    _init_homeostatic_state_slots(state_ptr)
    return 0


@export("hgb_mojo_neural_causal_homeostatic_step")
def hgb_mojo_neural_causal_homeostatic_step(
    cpu_load_pct: Float64,
    mem_psi_pct: Float64,
    dmem_mb_s: Float64,
    syscall_rate_khz: Float64,
    syscall_anomaly_ratio: Float64,
    ipc_contention_ns: Float64,
    thermal_c: Float64,
    dt_s: Float64,
    in_out_state_ptr: Pointer[Float64, MutOrigin],
    state_len: Int32,
    out_metrics_ptr: Pointer[Float64, MutOrigin],
) abi("C") -> Int32:
    """Executes one real-time 100ms predictive Neural-Causal Homeostatic Governance step."""
    if (
        Int(in_out_state_ptr) == 0
        or Int(out_metrics_ptr) == 0
        or (Int(in_out_state_ptr) & 7) != 0
        or (Int(out_metrics_ptr) & 7) != 0
        or Int(state_len) < HOMEOSTATIC_STATE_LEN
    ):
        return -1

    if in_out_state_ptr[unsafe_offset=0] != HOMEOSTATIC_MAGIC_HEADER:
        _init_homeostatic_state_slots(in_out_state_ptr)

    # Fail-closed quarantine if non-finite telemetry is injected
    if (
        (cpu_load_pct - cpu_load_pct) != 0.0
        or (mem_psi_pct - mem_psi_pct) != 0.0
        or (dmem_mb_s - dmem_mb_s) != 0.0
        or (syscall_rate_khz - syscall_rate_khz) != 0.0
        or (syscall_anomaly_ratio - syscall_anomaly_ratio) != 0.0
        or (ipc_contention_ns - ipc_contention_ns) != 0.0
        or (thermal_c - thermal_c) != 0.0
    ):
        in_out_state_ptr[unsafe_offset=23] = 3.0
        out_metrics_ptr[unsafe_offset=0] = 1.0
        out_metrics_ptr[unsafe_offset=1] = 1.0
        out_metrics_ptr[unsafe_offset=2] = 1.0
        out_metrics_ptr[unsafe_offset=3] = 10.0
        out_metrics_ptr[unsafe_offset=4] = in_out_state_ptr[unsafe_offset=1]
        out_metrics_ptr[unsafe_offset=5] = in_out_state_ptr[unsafe_offset=2]
        out_metrics_ptr[unsafe_offset=6] = in_out_state_ptr[unsafe_offset=3]
        out_metrics_ptr[unsafe_offset=7] = 100.0
        out_metrics_ptr[unsafe_offset=8] = in_out_state_ptr[unsafe_offset=20]
        out_metrics_ptr[unsafe_offset=9] = 3.0
        out_metrics_ptr[unsafe_offset=10] = 0.25
        out_metrics_ptr[unsafe_offset=11] = 0.15
        return 3

    var dt = 0.01
    if (dt_s - dt_s) == 0.0:
        dt = _clamp_f64(dt_s, 0.001, 1.0)

    var cpu_norm = _clamp_f64(cpu_load_pct / 100.0, 0.0, 1.5)
    var mem_norm = _clamp_f64(mem_psi_pct / 100.0, 0.0, 1.5)
    var alloc_norm = _clamp_f64(dmem_mb_s / 256.0, -1.0, 2.0)
    var sys_norm = _clamp_f64(syscall_rate_khz / 150.0, 0.0, 2.0)
    var anom_norm = _clamp_f64(syscall_anomaly_ratio, 0.0, 1.5)
    var ipc_norm = _clamp_f64(ipc_contention_ns / 5000.0, 0.0, 2.0)
    var therm_norm = _clamp_f64((thermal_c - 65.0) / 25.0, 0.0, 1.5)

    var kp = in_out_state_ptr[unsafe_offset=1]
    var ki = in_out_state_ptr[unsafe_offset=2]
    var kd = in_out_state_ptr[unsafe_offset=3]
    var integral = in_out_state_ptr[unsafe_offset=4]
    var prev_err = in_out_state_ptr[unsafe_offset=5]
    var prev_fd = in_out_state_ptr[unsafe_offset=6]
    var w_ipc_cpu = in_out_state_ptr[unsafe_offset=8]
    var w_sys_cpu = in_out_state_ptr[unsafe_offset=9]
    var w_alloc_mem = in_out_state_ptr[unsafe_offset=10]
    var w_sys_mem = in_out_state_ptr[unsafe_offset=11]
    var w_anom_sec = in_out_state_ptr[unsafe_offset=12]
    var w_mem_sec = in_out_state_ptr[unsafe_offset=13]
    var prev_cpu = in_out_state_ptr[unsafe_offset=14]
    var prev_mem = in_out_state_ptr[unsafe_offset=15]
    var prev_sys = in_out_state_ptr[unsafe_offset=16]
    var prev_p_cont = in_out_state_ptr[unsafe_offset=17]
    var prev_p_mem = in_out_state_ptr[unsafe_offset=18]
    var prev_p_sec = in_out_state_ptr[unsafe_offset=19]
    var mse_ema = in_out_state_ptr[unsafe_offset=20]
    var steps = in_out_state_ptr[unsafe_offset=21]
    var lr = _clamp_f64(in_out_state_ptr[unsafe_offset=22], 0.005, 0.20)

    var pos_alloc = max(alloc_norm, 0.0)
    if steps >= 1.0:
        var actual_cont = _clamp_f64(0.65 * cpu_norm + 0.35 * ipc_norm, 0.0, 1.0)
        var actual_mem = _clamp_f64(0.70 * mem_norm + 0.30 * pos_alloc, 0.0, 1.0)
        var actual_sec = _clamp_f64(0.80 * anom_norm + 0.20 * max(sys_norm - 0.8, 0.0), 0.0, 1.0)

        var e_cont = actual_cont - prev_p_cont
        var e_mem = actual_mem - prev_p_mem
        var e_sec = actual_sec - prev_p_sec
        var step_mse = (e_cont * e_cont + e_mem * e_mem + e_sec * e_sec) / 3.0
        if steps < 1.5:
            mse_ema = step_mse
        else:
            mse_ema = 0.85 * mse_ema + 0.15 * step_mse

        w_ipc_cpu = _clamp_f64(w_ipc_cpu + lr * e_cont * ipc_norm, 0.05, 1.25)
        w_sys_cpu = _clamp_f64(w_sys_cpu + lr * e_cont * prev_sys, 0.05, 1.25)
        w_alloc_mem = _clamp_f64(w_alloc_mem + lr * e_mem * pos_alloc, 0.05, 1.25)
        w_sys_mem = _clamp_f64(w_sys_mem + lr * e_mem * prev_sys, 0.02, 1.00)
        w_anom_sec = _clamp_f64(w_anom_sec + lr * e_sec * anom_norm, 0.10, 1.50)
        w_mem_sec = _clamp_f64(w_mem_sec + lr * e_sec * prev_mem, 0.02, 1.00)

    var d_cpu: Float64 = 0.0
    var d_mem: Float64 = 0.0
    var d_sys: Float64 = 0.0
    if steps >= 1.0:
        d_cpu = _clamp_f64((cpu_norm - prev_cpu) / dt, -5.0, 5.0)
        d_mem = _clamp_f64((mem_norm - prev_mem) / dt, -5.0, 5.0)
        d_sys = _clamp_f64((sys_norm - prev_sys) / dt, -8.0, 8.0)

    var z_cont = 3.4 * (
        cpu_norm
        + HOMEOSTATIC_HORIZON_S * d_cpu
        + w_ipc_cpu * ipc_norm
        + w_sys_cpu * sys_norm
        + 0.15 * therm_norm
        - 0.55
    )
    var pred_cont_100ms = _sigmoid_f64(z_cont)

    var z_mem = 3.6 * (
        mem_norm
        + HOMEOSTATIC_HORIZON_S * d_mem
        + w_alloc_mem * pos_alloc
        + w_sys_mem * sys_norm
        - 0.50
    )
    var pred_mem_100ms = _sigmoid_f64(z_mem)

    var z_sec = 4.2 * (
        w_anom_sec * anom_norm
        + HOMEOSTATIC_HORIZON_S * max(d_sys, 0.0)
        + w_mem_sec * max(pred_mem_100ms - 0.4, 0.0)
        + 0.25 * max(sys_norm - 0.6, 0.0)
        - 0.42
    )
    var pred_sec_100ms = _sigmoid_f64(z_sec)

    var composite_load = 0.38 * pred_cont_100ms + 0.34 * pred_mem_100ms + 0.28 * pred_sec_100ms
    var allostatic_sp = _clamp_f64(0.35 - 0.10 * therm_norm - 0.12 * pred_sec_100ms, 0.15, 0.45)
    var err = composite_load - allostatic_sp

    var alpha = dt / (0.025 + dt)
    var raw_d = (err - prev_err) / dt
    var filt_d = prev_fd + alpha * (raw_d - prev_fd)
    integral = _clamp_f64(integral + err * dt, -6.0, 6.0)

    var gain_lr = 0.08 * dt
    kp = _clamp_f64(kp + gain_lr * err * abs(err) - 0.01 * dt * (kp - 2.20), 0.50, 6.50)
    ki = _clamp_f64(ki + 0.5 * gain_lr * err * integral - 0.01 * dt * (ki - 0.55), 0.10, 2.50)
    kd = _clamp_f64(kd + 0.4 * gain_lr * abs(filt_d) * abs(err) - 0.01 * dt * (kd - 1.15), 0.20, 3.50)

    var control_u = _clamp_f64(kp * err + ki * integral + kd * filt_d, -10.0, 10.0)

    var preempt_level: Int32 = 0
    if pred_sec_100ms >= 0.78 or composite_load >= 0.85:
        preempt_level = 3
    elif (
        pred_cont_100ms >= 0.68
        or pred_mem_100ms >= 0.68
        or pred_sec_100ms >= 0.55
        or control_u >= 1.20
    ):
        preempt_level = 2
    elif composite_load >= 0.45 or control_u >= 0.45:
        preempt_level = 1

    var worker_scale = _clamp_f64(1.25 - 0.35 * control_u, 0.25, 2.0)

    in_out_state_ptr[unsafe_offset=1] = kp
    in_out_state_ptr[unsafe_offset=2] = ki
    in_out_state_ptr[unsafe_offset=3] = kd
    in_out_state_ptr[unsafe_offset=4] = integral
    in_out_state_ptr[unsafe_offset=5] = err
    in_out_state_ptr[unsafe_offset=6] = filt_d
    in_out_state_ptr[unsafe_offset=7] = allostatic_sp
    in_out_state_ptr[unsafe_offset=8] = w_ipc_cpu
    in_out_state_ptr[unsafe_offset=9] = w_sys_cpu
    in_out_state_ptr[unsafe_offset=10] = w_alloc_mem
    in_out_state_ptr[unsafe_offset=11] = w_sys_mem
    in_out_state_ptr[unsafe_offset=12] = w_anom_sec
    in_out_state_ptr[unsafe_offset=13] = w_mem_sec
    in_out_state_ptr[unsafe_offset=14] = cpu_norm
    in_out_state_ptr[unsafe_offset=15] = mem_norm
    in_out_state_ptr[unsafe_offset=16] = sys_norm
    in_out_state_ptr[unsafe_offset=17] = pred_cont_100ms
    in_out_state_ptr[unsafe_offset=18] = pred_mem_100ms
    in_out_state_ptr[unsafe_offset=19] = pred_sec_100ms
    in_out_state_ptr[unsafe_offset=20] = mse_ema
    in_out_state_ptr[unsafe_offset=21] = steps + 1.0
    in_out_state_ptr[unsafe_offset=22] = lr
    in_out_state_ptr[unsafe_offset=23] = Float64(preempt_level)

    out_metrics_ptr[unsafe_offset=0] = pred_cont_100ms
    out_metrics_ptr[unsafe_offset=1] = pred_mem_100ms
    out_metrics_ptr[unsafe_offset=2] = pred_sec_100ms
    out_metrics_ptr[unsafe_offset=3] = control_u
    out_metrics_ptr[unsafe_offset=4] = kp
    out_metrics_ptr[unsafe_offset=5] = ki
    out_metrics_ptr[unsafe_offset=6] = kd
    out_metrics_ptr[unsafe_offset=7] = 100.0
    out_metrics_ptr[unsafe_offset=8] = mse_ema
    out_metrics_ptr[unsafe_offset=9] = Float64(preempt_level)
    out_metrics_ptr[unsafe_offset=10] = worker_scale
    out_metrics_ptr[unsafe_offset=11] = allostatic_sp
    return preempt_level


# ------------------------------------------------------------------------------
# Zero-I/O Telemetry Ring Staging Helper (Decouples Control Loop from Disk/OTel)
# ------------------------------------------------------------------------------
@export("hgb_mojo_pid_stage_telemetry_sample")
def hgb_mojo_pid_stage_telemetry_sample(
    ring_doubles_ptr: Pointer[Float64, MutOrigin],
    capacity_slots: Int32,
    write_seq: Int64,
    timestamp_ns: Float64,
    err: Float64,
    control_u: Float64,
    thermal_c: Float64,
    mem_psi_pct: Float64,
    action_code: Float64,
) abi("C") -> Int32:
    """Stages a 6-double telemetry sample into a caller-owned ring buffer with zero I/O."""
    if (
        Int(ring_doubles_ptr) == 0
        or (Int(ring_doubles_ptr) & 7) != 0
        or capacity_slots <= 0
        or write_seq < 0
    ):
        return -1
    var slot: Int = Int(write_seq % Int64(capacity_slots))
    var base: Int = slot * 6
    ring_doubles_ptr[unsafe_offset=base + 0] = timestamp_ns
    ring_doubles_ptr[unsafe_offset=base + 1] = err
    ring_doubles_ptr[unsafe_offset=base + 2] = control_u
    ring_doubles_ptr[unsafe_offset=base + 3] = thermal_c
    ring_doubles_ptr[unsafe_offset=base + 4] = mem_psi_pct
    ring_doubles_ptr[unsafe_offset=base + 5] = action_code
    return Int32(slot)
