//! # Cross-Language Rust <-> Mojo Zero-Copy ABI Property Tests (`hgb-npu-router`)
//!
//! Zero-dependency, deterministic property-based verification engine featuring:
//! - Seeded `SplitMix64` PRNG + `PropertyRunner` with greedy counterexample shrinking
//! - Prusti-style `prusti_requires!` / `prusti_ensures!` pre/post invariant checks
//!
//! Covers:
//! 1. Property 1: Cross-language `#[repr(C)]` ABI layout proof (`size_of`, `align_of`,
//!    `offset_of!`) for `ShmRingControlBlock`, `ShmTelemetryRecord`, and `ShmNpuRouteSlot`
//!    matching `mojo/kernels/npu_tensor_router.mojo` (`hgb_mojo_npu_shm_spsc_consume_and_route`)
//!    byte-for-byte, plus live memory-mapped struct-write -> Mojo-consume validation.
//! 2. Property 2: 1,024+ randomized Rust <-> Mojo (`libhgb_mojo_npu.so`) zero-lock SPSC
//!    ring buffer traces across dims `[4, 8, 16, 32]`, power-of-2 capacities `[4, 8, 16, 32]`,
//!    arbitrary batch sizes, wraparound boundaries, backpressure overflow, and bit-exact
//!    FNV-1a checksum parity without locks (both sequential trace fuzzing & lock-free
//!    two-thread `/dev/shm` producer/consumer execution).

use std::mem::{align_of, offset_of, size_of};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

use tempfile::TempDir;

use hgb_core::spsc_ring_buffer::{
    SpscTelemetryRecord as ShmTelemetryRecord, OFFSET_HEAD, OFFSET_MAGIC, OFFSET_SLOTS,
    OFFSET_TAIL, SPSC_CONTROL_HEADER_SIZE, SPSC_TELEMETRY_SLOT_SIZE,
};
use hgb_npu_router::shm_spsc_mojo_ffi::{
    align_up_64, global_shm_mojo_ffi_bridge, ShmMojoFfiBridge, ShmMojoSpscChannel,
    METRIC_KIND_COSINE, METRIC_KIND_DOT, SHM_SPSC_READ_IDX_OFFSET, SHM_SPSC_SLOTS_OFFSET,
    SHM_SPSC_SLOT_HEADER_SIZE, SHM_SPSC_WRITE_IDX_OFFSET,
};
use hgb_npu_router::NpuRouterError;
use hgb_wasm_kernel::{HgbCanonicalTensorView, SpscRingElementHeader};

const DEFAULT_PROPERTY_CASES: usize = 1024;
const DEFAULT_MOJO_SEED: u64 = 0x4D4F_4A4F_5348_4D31;
const FNV1A_OFFSET_BASIS: u64 = 0xCBF2_9CE4_8422_2325;
const FNV1A_PRIME: u64 = 0x0100_0000_01B3;

// ============================================================================
// SELF-CONTAINED PROPERTY-BASED TESTING ENGINE (SplitMix64 + Shrinking + Prusti)
// ============================================================================

#[derive(Clone, Debug)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_usize(&mut self, lo: usize, hi_inclusive: usize) -> usize {
        debug_assert!(lo <= hi_inclusive);
        if lo == hi_inclusive {
            return lo;
        }
        let span = (hi_inclusive - lo) as u64 + 1;
        lo + (self.next_u64() % span) as usize
    }

    fn gen_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    fn choose<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        let idx = self.gen_usize(0, items.len() - 1);
        &items[idx]
    }

    fn gen_f32_range(&mut self, lo: f32, hi: f32) -> f32 {
        let unit = ((self.next_u64() >> 40) as f32) / ((1u64 << 24) as f32);
        lo + unit * (hi - lo)
    }
}

macro_rules! prusti_requires {
    ($cond:expr, $($arg:tt)+) => {
        if !$cond {
            return Err(format!("Prusti PRE-condition violated: {}", format_args!($($arg)+)));
        }
    };
}

macro_rules! prusti_ensures {
    ($cond:expr, $($arg:tt)+) => {
        if !$cond {
            return Err(format!("Prusti POST-condition violated: {}", format_args!($($arg)+)));
        }
    };
}

struct PropertyRunner {
    seed_base: u64,
    cases: usize,
    max_shrink_steps: usize,
}

impl PropertyRunner {
    fn new(seed_base: u64, cases: usize) -> Self {
        Self {
            seed_base,
            cases,
            max_shrink_steps: 256,
        }
    }

    fn assert_holds<C, G, S, P>(
        &self,
        property_name: &'static str,
        gen: G,
        shrink: S,
        prop: P,
    ) where
        C: Clone + std::fmt::Debug,
        G: Fn(&mut SplitMix64) -> C,
        S: Fn(&C) -> Vec<C>,
        P: Fn(&C) -> Result<(), String>,
    {
        for case_index in 0..self.cases {
            let seed = self
                .seed_base
                .wrapping_add((case_index as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let mut rng = SplitMix64::new(seed);
            let original_case = gen(&mut rng);

            if let Err(initial_err) = prop(&original_case) {
                let mut current = original_case.clone();
                let mut current_err = initial_err;
                let mut shrink_steps = 0usize;

                while shrink_steps < self.max_shrink_steps {
                    let mut improved = false;
                    for candidate in shrink(&current) {
                        if let Err(err) = prop(&candidate) {
                            current = candidate;
                            current_err = err;
                            shrink_steps += 1;
                            improved = true;
                            break;
                        }
                    }
                    if !improved {
                        break;
                    }
                }

                panic!(
                    "Property '{}' FAILED at case #{} (seed=0x{:016x}) after {} shrink step(s):\n  reason: {}\n  minimal_counterexample: {:?}\n  original_case: {:?}",
                    property_name,
                    case_index,
                    seed,
                    shrink_steps,
                    current_err,
                    current,
                    original_case
                );
            }
        }
    }
}

// ============================================================================
// PROPERTY 1: Cross-Language #[repr(C)] ABI Layout Proof vs Mojo Kernel Offsets
// ============================================================================

/// Exact `#[repr(C, align(64))]` SHM SPSC ring control block matching Mojo
/// `hgb_mojo_npu_shm_spsc_consume_and_route` (+0: `write_idx`, +64: `read_idx`, +128: slots).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ShmRingControlBlock {
    pub write_idx: u64,
    pub _pad_write: [u8; 56],
    pub read_idx: u64,
    pub _pad_read: [u8; 56],
}

/// Exact `#[repr(C, align(64))]` SHM SPSC NPU route slot matching Mojo
/// `slot_addr + 0..24` header and `+24..` `Float32` payload (`align_up_64(24 + D * 4)`).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq)]
struct ShmNpuRouteSlot<const D: usize> {
    pub seq: u64,
    pub metric_kind: u32,
    pub len_f32: u32,
    pub reserved: u64,
    pub payload: [f32; D],
}

#[test]
fn prop_01_cross_language_repr_c_abi_layout_proof_matching_mojo() {
    // 1. ShmRingControlBlock <-> Mojo header offsets (+0 write_idx, +64 read_idx, +128 slots)
    assert_eq!(size_of::<ShmRingControlBlock>(), 128);
    assert_eq!(align_of::<ShmRingControlBlock>(), 64);
    assert_eq!(
        offset_of!(ShmRingControlBlock, write_idx),
        SHM_SPSC_WRITE_IDX_OFFSET
    );
    assert_eq!(SHM_SPSC_WRITE_IDX_OFFSET, 0);
    assert_eq!(
        offset_of!(ShmRingControlBlock, read_idx),
        SHM_SPSC_READ_IDX_OFFSET
    );
    assert_eq!(SHM_SPSC_READ_IDX_OFFSET, 64);
    assert_eq!(size_of::<ShmRingControlBlock>(), SHM_SPSC_SLOTS_OFFSET);
    assert_eq!(SHM_SPSC_SLOTS_OFFSET, 128);

    // 2. ShmTelemetryRecord (hgb_core::spsc_ring_buffer::SpscTelemetryRecord) exact 256B layout
    assert_eq!(size_of::<ShmTelemetryRecord>(), SPSC_TELEMETRY_SLOT_SIZE);
    assert_eq!(size_of::<ShmTelemetryRecord>(), 256);
    assert_eq!(align_of::<ShmTelemetryRecord>(), 64);
    assert_eq!(offset_of!(ShmTelemetryRecord, sequence_number), 0);
    assert_eq!(offset_of!(ShmTelemetryRecord, trace_id), 8);
    assert_eq!(offset_of!(ShmTelemetryRecord, span_id), 24);
    assert_eq!(offset_of!(ShmTelemetryRecord, parent_span_id), 32);
    assert_eq!(offset_of!(ShmTelemetryRecord, start_time_unix_nano), 40);
    assert_eq!(offset_of!(ShmTelemetryRecord, duration_ns), 48);
    assert_eq!(offset_of!(ShmTelemetryRecord, status_code), 56);
    assert_eq!(offset_of!(ShmTelemetryRecord, span_kind), 57);
    assert_eq!(offset_of!(ShmTelemetryRecord, execution_role), 58);
    assert_eq!(offset_of!(ShmTelemetryRecord, flags), 59);
    assert_eq!(offset_of!(ShmTelemetryRecord, queue_depth), 60);
    assert_eq!(offset_of!(ShmTelemetryRecord, active_workers), 64);
    assert_eq!(offset_of!(ShmTelemetryRecord, cpu_temp_c_x100), 68);
    assert_eq!(offset_of!(ShmTelemetryRecord, error_rate_ppm), 72);
    assert_eq!(offset_of!(ShmTelemetryRecord, name), 76);
    assert_eq!(offset_of!(ShmTelemetryRecord, service_name), 140);
    assert_eq!(offset_of!(ShmTelemetryRecord, attributes_count), 172);
    assert_eq!(offset_of!(ShmTelemetryRecord, checksum), 176);
    assert_eq!(offset_of!(ShmTelemetryRecord, _padding), 180);

    // Verify SPSC control constants & canonical ABI descriptors align on cachelines
    assert_eq!(OFFSET_MAGIC, 0);
    assert_eq!(OFFSET_HEAD, 64);
    assert_eq!(OFFSET_TAIL, 128);
    assert_eq!(OFFSET_SLOTS, SPSC_CONTROL_HEADER_SIZE);
    assert_eq!(size_of::<SpscRingElementHeader>(), 32);
    assert_eq!(align_of::<SpscRingElementHeader>(), 8);
    assert_eq!(size_of::<HgbCanonicalTensorView>(), 128);
    assert_eq!(align_of::<HgbCanonicalTensorView>(), 64);
    assert_eq!(offset_of!(HgbCanonicalTensorView, magic), 0);
    assert_eq!(offset_of!(HgbCanonicalTensorView, version), 8);
    assert_eq!(offset_of!(HgbCanonicalTensorView, flags), 12);
    assert_eq!(offset_of!(HgbCanonicalTensorView, ptr), 16);
    assert_eq!(offset_of!(HgbCanonicalTensorView, mut_ptr), 24);
    assert_eq!(offset_of!(HgbCanonicalTensorView, rows), 32);
    assert_eq!(offset_of!(HgbCanonicalTensorView, dim), 40);
    assert_eq!(offset_of!(HgbCanonicalTensorView, byte_len), 48);
    assert_eq!(offset_of!(HgbCanonicalTensorView, generation), 56);
    assert_eq!(offset_of!(HgbCanonicalTensorView, blake3_prefix), 64);

    // 3. ShmNpuRouteSlot<D> exact offset_of! and size_of parity with Mojo slot stride
    macro_rules! verify_slot_layout {
        ($dim:expr) => {
            assert_eq!(align_of::<ShmNpuRouteSlot<$dim>>(), 64);
            assert_eq!(
                size_of::<ShmNpuRouteSlot<$dim>>(),
                align_up_64(SHM_SPSC_SLOT_HEADER_SIZE + $dim * size_of::<f32>())
            );
            assert_eq!(offset_of!(ShmNpuRouteSlot<$dim>, seq), 0);
            assert_eq!(offset_of!(ShmNpuRouteSlot<$dim>, metric_kind), 8);
            assert_eq!(offset_of!(ShmNpuRouteSlot<$dim>, len_f32), 12);
            assert_eq!(offset_of!(ShmNpuRouteSlot<$dim>, reserved), 16);
            assert_eq!(
                offset_of!(ShmNpuRouteSlot<$dim>, payload),
                SHM_SPSC_SLOT_HEADER_SIZE
            );
            assert_eq!(SHM_SPSC_SLOT_HEADER_SIZE, 24);
        };
    }
    verify_slot_layout!(4);
    verify_slot_layout!(8);
    verify_slot_layout!(16);
    verify_slot_layout!(32);

    // 4. Live byte-offset proof: construct slot via ShmNpuRouteSlot<16> layout and
    //    verify Mojo's hgb_mojo_npu_shm_spsc_consume_and_route reads exact bytes.
    let tmp = TempDir::new().expect("tempdir");
    let path_mojo = tmp.path().join("layout_proof_mojo.shm");
    let path_fb = tmp.path().join("layout_proof_fb.shm");
    let mut ch_mojo = ShmMojoSpscChannel::open_at_path(
        &path_mojo,
        4,
        16,
        true,
        true,
        ShmMojoFfiBridge::discover(),
    )
    .expect("open mojo channel");
    let mut ch_fb = ShmMojoSpscChannel::open_at_path(
        &path_fb,
        4,
        16,
        true,
        true,
        ShmMojoFfiBridge::fallback_only(),
    )
    .expect("open fallback channel");

    assert_eq!(ch_mojo.slot_stride(), size_of::<ShmNpuRouteSlot<16>>());
    assert_eq!(ch_mojo.mmap_ptr_addr() % 64, 0);

    let mut payload = [0.0f32; 16];
    for (i, v) in payload.iter_mut().enumerate() {
        *v = if i == 3 { 4.0 } else { (i as f32) * 0.05 };
    }
    let expected_seq = ch_mojo
        .push_vector_frame(METRIC_KIND_COSINE, &payload, 0xCAFE_1234)
        .expect("push frame");
    ch_fb
        .push_vector_frame(METRIC_KIND_COSINE, &payload, 0xCAFE_1234)
        .expect("push fb frame");
    assert_eq!(expected_seq, 0);

    // Inspect raw mmap bytes directly via ShmRingControlBlock & ShmNpuRouteSlot<16>
    unsafe {
        let ctrl = &*(ch_mojo.mmap_ptr_addr() as *const ShmRingControlBlock);
        assert_eq!(ctrl.write_idx, 1);
        assert_eq!(ctrl.read_idx, 0);

        let slot0 = &*((ch_mojo.mmap_ptr_addr() + SHM_SPSC_SLOTS_OFFSET)
            as *const ShmNpuRouteSlot<16>);
        assert_eq!(slot0.seq, 0);
        assert_eq!(slot0.metric_kind, METRIC_KIND_COSINE);
        assert_eq!(slot0.len_f32, 16);
        assert_eq!(slot0.reserved, 0xCAFE_1234);
        assert_eq!(slot0.payload, payload);
    }

    let mut protos = vec![0.0f32; 4 * 16];
    for p in 0..4 {
        protos[p * 16 + p] = 1.0;
    }

    let rcpt_m = ch_mojo
        .consume_and_route_mojo(&protos, 4, 16)
        .expect("mojo consume");
    let rcpt_f = ch_fb
        .consume_and_route_mojo(&protos, 4, 16)
        .expect("fb consume");

    if ch_mojo.bridge().has_shm_spsc_mojo() {
        assert!(rcpt_m.executed_with_mojo);
    }
    assert_eq!(rcpt_m.processed_frames, 1);
    assert_eq!(rcpt_m.best_proto_index, 3);
    assert_eq!(rcpt_m.checksum, rcpt_f.checksum);
    assert!((rcpt_m.best_score - rcpt_f.best_score).abs() < 1e-5);

    unsafe {
        let ctrl = &*(ch_mojo.mmap_ptr_addr() as *const ShmRingControlBlock);
        assert_eq!(ctrl.write_idx, 1);
        assert_eq!(ctrl.read_idx, 1);
    }
}

// ============================================================================
// PROPERTY 2: Randomized Rust <-> Mojo Zero-Lock SPSC Ring Parity Traces
// ============================================================================

#[inline(always)]
fn fnv1a_byte(h: u64, b: u8) -> u64 {
    (h ^ (b as u64)).wrapping_mul(FNV1A_PRIME)
}

#[inline(always)]
fn fnv1a_u32_le(h: u64, v: u32) -> u64 {
    let mut acc = fnv1a_byte(h, (v & 0xFF) as u8);
    acc = fnv1a_byte(acc, ((v >> 8) & 0xFF) as u8);
    acc = fnv1a_byte(acc, ((v >> 16) & 0xFF) as u8);
    fnv1a_byte(acc, ((v >> 24) & 0xFF) as u8)
}

#[inline(always)]
fn fnv1a_u64_le(h: u64, v: u64) -> u64 {
    let acc = fnv1a_u32_le(h, (v & 0xFFFF_FFFF) as u32);
    fnv1a_u32_le(acc, ((v >> 32) & 0xFFFF_FFFF) as u32)
}

fn reference_batch_fnv1a(frames: &[(u64, u32, u64, Vec<f32>)]) -> u64 {
    if frames.is_empty() {
        return 0;
    }
    let mut h = FNV1A_OFFSET_BASIS;
    for (seq, metric_kind, reserved, vec) in frames {
        h = fnv1a_u64_le(h, *seq);
        h = fnv1a_u32_le(h, *metric_kind);
        h = fnv1a_u32_le(h, vec.len() as u32);
        h = fnv1a_u64_le(h, *reserved);
        for &val in vec {
            h = fnv1a_u32_le(h, val.to_bits());
        }
    }
    h
}

#[derive(Clone, Debug)]
struct SpscBatchFrameSpec {
    metric_kind: u32,
    reserved: u64,
    vec: Vec<f32>,
}

#[derive(Clone, Debug)]
struct MojoSpscTraceCase {
    dim: usize,
    capacity: usize,
    num_protos: usize,
    proto_matrix: Vec<f32>,
    batches: Vec<Vec<SpscBatchFrameSpec>>,
}

fn shrink_mojo_spsc_case(c: &MojoSpscTraceCase) -> Vec<MojoSpscTraceCase> {
    let mut out = Vec::new();
    if c.batches.len() > 1 {
        let mut fewer = c.clone();
        fewer.batches.pop();
        out.push(fewer);
    }
    if let Some(first) = c.batches.first() {
        if first.len() > 1 {
            let mut shorter = c.clone();
            shorter.batches[0].pop();
            out.push(shorter);
        }
    }
    out
}

fn top_two_score_margin(
    frames: &[SpscBatchFrameSpec],
    protos: &[f32],
    num_protos: usize,
    dim: usize,
) -> f32 {
    if frames.is_empty() || num_protos <= 1 {
        return f32::INFINITY;
    }
    let mut best = f32::NEG_INFINITY;
    let mut second = f32::NEG_INFINITY;
    for f in frames {
        for p in 0..num_protos {
            let prow = &protos[p * dim..(p + 1) * dim];
            let s = if f.metric_kind == METRIC_KIND_DOT {
                f.vec.iter().zip(prow).map(|(x, y)| x * y).sum::<f32>()
            } else {
                let mut dot = 0.0f32;
                let mut na = 0.0f32;
                let mut nb = 0.0f32;
                for (&x, &y) in f.vec.iter().zip(prow) {
                    dot += x * y;
                    na += x * x;
                    nb += y * y;
                }
                let d = na.sqrt() * nb.sqrt();
                if d <= 1e-12 {
                    0.0
                } else {
                    (dot / d).clamp(-1.0, 1.0)
                }
            };
            if s > best {
                second = best;
                best = s;
            } else if s > second {
                second = s;
            }
        }
    }
    best - second
}

#[test]
fn prop_02_randomized_rust_mojo_shm_spsc_parity_across_1024_traces() {
    let bridge = global_shm_mojo_ffi_bridge().clone();
    if Path::new("/var/tmp/hagibis-target/release/libhgb_mojo_npu.so").exists() {
        assert!(
            bridge.has_shm_spsc_mojo(),
            "Expected live libhgb_mojo_npu.so symbol hgb_mojo_npu_shm_spsc_consume_and_route"
        );
    }

    let tmp_dir = TempDir::new().expect("tempdir for SHM property suite");
    let dims = [4usize, 8, 16, 32];
    let capacities = [4usize, 8, 16, 32];
    let runner = PropertyRunner::new(DEFAULT_MOJO_SEED ^ 0x5EED_1024, DEFAULT_PROPERTY_CASES);

    runner.assert_holds(
        "rust_mojo_shm_spsc_consume_and_route_parity",
        |rng| {
            let dim = *rng.choose(&dims);
            let capacity = *rng.choose(&capacities);
            let num_protos = rng.gen_usize(1, 5);

            // Generate well-conditioned prototype matrix (distinct dominant anchor + noise)
            let mut proto_matrix = vec![0.0f32; num_protos * dim];
            for p in 0..num_protos {
                for j in 0..dim {
                    let base = rng.gen_f32_range(-0.4, 0.4);
                    proto_matrix[p * dim + j] = if j % num_protos == p {
                        base + 1.5
                    } else {
                        base
                    };
                }
            }

            // 3..4 batches guaranteeing total frames > capacity (wraparound across epochs!)
            let num_batches = rng.gen_usize(3, 4);
            let mut batches = Vec::with_capacity(num_batches);
            for b in 0..num_batches {
                let batch_len = if b == 0 && rng.gen_bool() {
                    0 // explicitly test empty consume every ~50% traces
                } else {
                    rng.gen_usize(1, capacity + 2) // includes full & overflow cases
                };
                let mut frames = Vec::with_capacity(batch_len);
                let target_proto = rng.gen_usize(0, num_protos - 1);
                for _ in 0..batch_len {
                    let metric_kind = if rng.gen_bool() {
                        METRIC_KIND_COSINE
                    } else {
                        METRIC_KIND_DOT
                    };
                    let mut vec = vec![0.0f32; dim];
                    for j in 0..dim {
                        vec[j] = if j % num_protos == target_proto {
                            rng.gen_f32_range(0.8, 1.8)
                        } else {
                            rng.gen_f32_range(-0.3, 0.3)
                        };
                    }
                    frames.push(SpscBatchFrameSpec {
                        metric_kind,
                        reserved: rng.next_u64(),
                        vec,
                    });
                }
                batches.push(frames);
            }

            MojoSpscTraceCase {
                dim,
                capacity,
                num_protos,
                proto_matrix,
                batches,
            }
        },
        shrink_mojo_spsc_case,
        |c| {
            let mojo_path = tmp_dir
                .path()
                .join(format!("prop_mojo_c{}_d{}.shm", c.capacity, c.dim));
            let fb_path = tmp_dir
                .path()
                .join(format!("prop_fb_c{}_d{}.shm", c.capacity, c.dim));

            let mut ch_mojo = ShmMojoSpscChannel::open_at_path(
                &mojo_path,
                c.capacity,
                c.dim,
                true,
                false,
                bridge.clone(),
            )
            .map_err(|e| format!("open mojo channel failed: {:?}", e))?;
            let mut ch_fb = ShmMojoSpscChannel::open_at_path(
                &fb_path,
                c.capacity,
                c.dim,
                true,
                false,
                ShmMojoFfiBridge::fallback_only(),
            )
            .map_err(|e| format!("open fb channel failed: {:?}", e))?;

            prusti_requires!(
                ch_mojo.slot_stride() % 64 == 0,
                "slot_stride must be 64-byte aligned"
            );
            prusti_requires!(
                ch_mojo.write_index() == 0 && ch_mojo.read_index() == 0,
                "fresh indices must start at 0"
            );

            let mut expected_seq = 0u64;
            for (batch_idx, batch) in c.batches.iter().enumerate() {
                let mut accepted_frames = Vec::new();
                let mut accepted_ref_inputs = Vec::new();

                for frame in batch {
                    let unread_before = ch_mojo.unread_count();
                    let m_res = ch_mojo.push_vector_frame(
                        frame.metric_kind,
                        &frame.vec,
                        frame.reserved,
                    );
                    let f_res = ch_fb.push_vector_frame(
                        frame.metric_kind,
                        &frame.vec,
                        frame.reserved,
                    );

                    if unread_before >= c.capacity as u64 {
                        prusti_ensures!(
                            matches!(m_res, Err(NpuRouterError::ExecutionFailed(_))),
                            "batch {}: expected ring-full ExecutionFailed, got {:?}",
                            batch_idx,
                            m_res
                        );
                        prusti_ensures!(
                            matches!(f_res, Err(NpuRouterError::ExecutionFailed(_))),
                            "batch {}: fallback expected ring-full ExecutionFailed",
                            batch_idx
                        );
                    } else {
                        let m_seq = m_res.map_err(|e| format!("mojo push failed: {:?}", e))?;
                        let f_seq = f_res.map_err(|e| format!("fb push failed: {:?}", e))?;
                        prusti_ensures!(
                            m_seq == expected_seq && f_seq == expected_seq,
                            "seq mismatch: mojo={} fb={} expected={}",
                            m_seq,
                            f_seq,
                            expected_seq
                        );
                        accepted_ref_inputs.push((
                            expected_seq,
                            frame.metric_kind,
                            frame.reserved,
                            frame.vec.clone(),
                        ));
                        accepted_frames.push(frame.clone());
                        expected_seq += 1;
                    }
                }

                let rcpt_mojo = ch_mojo
                    .consume_and_route_mojo(&c.proto_matrix, c.num_protos, c.dim)
                    .map_err(|e| format!("batch {}: mojo consume failed: {:?}", batch_idx, e))?;
                let rcpt_fb = ch_fb
                    .consume_and_route_mojo(&c.proto_matrix, c.num_protos, c.dim)
                    .map_err(|e| format!("batch {}: fb consume failed: {:?}", batch_idx, e))?;

                if bridge.has_shm_spsc_mojo() {
                    prusti_ensures!(
                        rcpt_mojo.executed_with_mojo,
                        "expected executed_with_mojo = true"
                    );
                }
                prusti_ensures!(!rcpt_fb.executed_with_mojo, "fallback flag must be false");

                let expected_count = accepted_frames.len() as u64;
                prusti_ensures!(
                    rcpt_mojo.processed_frames == expected_count
                        && rcpt_fb.processed_frames == expected_count,
                    "processed_frames mismatch: mojo={} fb={} expected={}",
                    rcpt_mojo.processed_frames,
                    rcpt_fb.processed_frames,
                    expected_count
                );

                // Bit-exact FNV-1a checksum parity across Rust fallback, reference model & Mojo SIMD
                let ref_checksum = reference_batch_fnv1a(&accepted_ref_inputs);
                prusti_ensures!(
                    rcpt_mojo.checksum == rcpt_fb.checksum && rcpt_mojo.checksum == ref_checksum,
                    "FNV-1a checksum mismatch at batch {} (dim={}, cap={}): mojo=0x{:016x} fb=0x{:016x} ref=0x{:016x}",
                    batch_idx,
                    c.dim,
                    c.capacity,
                    rcpt_mojo.checksum,
                    rcpt_fb.checksum,
                    ref_checksum
                );

                prusti_ensures!(
                    (rcpt_mojo.best_score - rcpt_fb.best_score).abs() < 1e-4,
                    "score parity mismatch: mojo={} vs fb={}",
                    rcpt_mojo.best_score,
                    rcpt_fb.best_score
                );

                let margin = top_two_score_margin(
                    &accepted_frames,
                    &c.proto_matrix,
                    c.num_protos,
                    c.dim,
                );
                if margin > 1e-4 || accepted_frames.is_empty() {
                    prusti_ensures!(
                        rcpt_mojo.best_proto_index == rcpt_fb.best_proto_index,
                        "best_proto_index mismatch: mojo={} fb={} (margin={})",
                        rcpt_mojo.best_proto_index,
                        rcpt_fb.best_proto_index,
                        margin
                    );
                }

                prusti_ensures!(
                    ch_mojo.write_index() == expected_seq
                        && ch_mojo.read_index() == expected_seq
                        && ch_mojo.unread_count() == 0,
                    "ring indices not conserved after consume"
                );
            }

            Ok(())
        },
    );
}

#[test]
fn prop_02b_lock_free_concurrent_rust_producer_mojo_consumer_spsc_conservation() {
    let bridge = global_shm_mojo_ffi_bridge().clone();
    for &dim in &[4usize, 8, 16, 32] {
        let capacity = 8usize;
        let total_frames = 256usize;
        let fname = format!(
            "hgb_prop_mt_{}_d{}.shm",
            std::process::id(),
            dim
        );
        let shm_path = ShmMojoSpscChannel::resolve_shm_path(&fname);

        // Pre-generate deterministic randomized frame stream
        let mut rng = SplitMix64::new(DEFAULT_MOJO_SEED ^ (dim as u64));
        let mut stream: Vec<(u32, u64, Vec<f32>)> = Vec::with_capacity(total_frames);
        for seq in 0..total_frames {
            let metric_kind = if (seq & 1) == 0 {
                METRIC_KIND_COSINE
            } else {
                METRIC_KIND_DOT
            };
            let reserved = rng.next_u64();
            let mut vec = vec![0.0f32; dim];
            for (j, slot) in vec.iter_mut().enumerate() {
                *slot = if j == (seq % dim) {
                    1.25
                } else {
                    rng.gen_f32_range(-0.2, 0.2)
                };
            }
            stream.push((metric_kind, reserved, vec));
        }

        let mut protos = vec![0.0f32; 4 * dim];
        for p in 0..4 {
            protos[p * dim + (p % dim)] = 1.0;
        }

        // Open independent producer & consumer memory mappings over the same POSIX SHM file (zero locks)
        let mut producer = ShmMojoSpscChannel::open_at_path(
            &shm_path,
            capacity,
            dim,
            true,
            false,
            ShmMojoFfiBridge::fallback_only(),
        )
        .expect("producer open shm");
        let mut consumer = ShmMojoSpscChannel::open_at_path(
            &shm_path,
            capacity,
            dim,
            false,
            true,
            bridge.clone(),
        )
        .expect("consumer open shm");

        let done = Arc::new(AtomicBool::new(false));
        let prod_done = Arc::clone(&done);
        let stream_for_prod = stream.clone();

        let prod_handle = thread::spawn(move || {
            for (idx, (metric_kind, reserved, vec)) in stream_for_prod.iter().enumerate() {
                loop {
                    match producer.push_vector_frame(*metric_kind, vec, *reserved) {
                        Ok(seq) => {
                            assert_eq!(seq, idx as u64);
                            break;
                        }
                        Err(NpuRouterError::ExecutionFailed(_)) => {
                            // Ring full under backpressure -> yield without mutexes
                            thread::yield_now();
                        }
                        Err(e) => panic!("unexpected producer error: {:?}", e),
                    }
                }
            }
            prod_done.store(true, Ordering::Release);
        });

        let mut consumed_total = 0usize;
        while consumed_total < total_frames {
            let r0 = consumer.read_index() as usize;
            let rcpt = consumer
                .consume_and_route_mojo(&protos, 4, dim)
                .expect("consumer route");
            if rcpt.processed_frames == 0 {
                if done.load(Ordering::Acquire) && consumer.unread_count() == 0 {
                    break;
                }
                thread::yield_now();
                continue;
            }
            if bridge.has_shm_spsc_mojo() {
                assert!(rcpt.executed_with_mojo);
            }
            let r1 = r0 + rcpt.processed_frames as usize;
            assert_eq!(consumer.read_index() as usize, r1);
            assert!(rcpt.processed_frames <= capacity as u64);

            // Verify exact FNV-1a checksum over the exact consumed sequence window [r0..r1]
            let expected_slice: Vec<(u64, u32, u64, Vec<f32>)> = (r0..r1)
                .map(|s| {
                    let (mk, res, ref v) = stream[s];
                    (s as u64, mk, res, v.clone())
                })
                .collect();
            let expected_cksum = reference_batch_fnv1a(&expected_slice);
            assert_eq!(
                rcpt.checksum, expected_cksum,
                "concurrent zero-lock SPSC FNV-1a checksum mismatch at window [{}..{}]",
                r0, r1
            );
            consumed_total += rcpt.processed_frames as usize;
        }

        prod_handle.join().expect("producer join");
        assert_eq!(consumed_total, total_frames);
        assert_eq!(consumer.read_index(), total_frames as u64);
        assert_eq!(consumer.unread_count(), 0);
    }
}
