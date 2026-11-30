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
#   4. Clean C-ABI exports:
#      - hgb_mojo_pid_hysteresis_step
#      - hgb_mojo_spsc_ring_drain
#      - hgb_mojo_pid_get_state
#      - hgb_mojo_pid_reset
# ==============================================================================

from std.memory import Pointer
from std.ffi import c_char, external_call
from std.math import abs, min, max

comptime ImmOrigin = ImmUntrackedOrigin
comptime MutOrigin = MutUntrackedOrigin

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
