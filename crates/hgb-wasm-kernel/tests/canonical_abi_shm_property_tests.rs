//! # Cross-Language Zero-Copy Property-Based Verification (`hgb-wasm-kernel`)
//!
//! Zero-dependency, deterministic property-based testing engine featuring:
//! - Deterministic seeded `SplitMix64` pseudo-random generator
//! - `PropertyRunner` with iterative minimal-counterexample shrinking & reporting
//! - Prusti-style `prusti_requires!` / `prusti_ensures!` pre/post invariant contract checks
//!
//! Verifies 1,000+ randomized execution traces across all four core zero-copy properties:
//! 1. Alignment & bounds safety of `CanonicalAbiShmView` / `CanonicalAbiShmViewMut`,
//!    `CanonicalInvocationHeader`, and `verify_alignment`.
//! 2. Aliasing freedom & borrow-ledger conservation in `CanonicalMemoryLender`.
//! 3. Lock-free `SpscRingBuffer` FIFO conservation, wraparound across power-of-2 capacities
//!    (`4..=64`), epoch boundary traversal, and Adler-32 checksum tamper rejection.
//! 4. `WitComponentMediator` guarded arena redzone canary invariants (randomized valid
//!    allocations/reads/writes and deterministic 1-byte redzone corruption detection).

use std::collections::{BTreeMap, VecDeque};

use hgb_wasm_kernel::canonical_abi_shm_views::{
    verify_alignment, AbiError, CanonicalAbiShmView, CanonicalAbiShmViewMut,
    CanonicalInvocationHeader, CanonicalMemoryLender, MemoryAccessMode, ACTION_NPU_ROUTE,
    ACTION_PING, ACTION_TOOL_INVOKE, ACTION_VECTOR_COMPUTE, CANONICAL_ABI_HEADER_MAGIC,
    CANONICAL_ALIGNMENT_DEFAULT, CANONICAL_HEADER_SIZE, PROTOCOL_VERSION_1,
};
use hgb_wasm_kernel::canonical_abi_wit_component_mediator::{
    CanaryRegion, MemoryAccessMode as MediatorAccessMode, WitBoundaryError, WitBoundaryPolicy,
    WitBoundaryViolationKind, WitComponentMediator, WitInterfaceContract, GUARDED_REDZONE_BYTES,
};
use hgb_wasm_kernel::spsc_ring_buffer::{
    calculate_adler32, SpscRingBuffer, SpscRingElementHeader,
};

const DEFAULT_PROPERTY_CASES: usize = 1024;
const DEFAULT_SHM_SEED: u64 = 0x4847_425F_5052_4F50;

// ============================================================================
// SELF-CONTAINED PROPERTY-BASED TESTING ENGINE (SplitMix64 + Shrinking + Prusti)
// ============================================================================

/// Deterministic SplitMix64 generator for reproducible property traces.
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

    fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    fn gen_usize(&mut self, lo: usize, hi_inclusive: usize) -> usize {
        debug_assert!(lo <= hi_inclusive);
        if lo == hi_inclusive {
            return lo;
        }
        let span = (hi_inclusive - lo) as u64 + 1;
        lo + (self.next_u64() % span) as usize
    }

    fn gen_u32(&mut self, lo: u32, hi_inclusive: u32) -> u32 {
        self.gen_usize(lo as usize, hi_inclusive as usize) as u32
    }

    fn gen_u8(&mut self, lo: u8, hi_inclusive: u8) -> u8 {
        self.gen_usize(lo as usize, hi_inclusive as usize) as u8
    }

    fn gen_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    fn choose<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        let idx = self.gen_usize(0, items.len() - 1);
        &items[idx]
    }

    fn gen_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut i = 0;
        while i < len {
            let chunk = self.next_u64().to_le_bytes();
            let take = (len - i).min(8);
            out.extend_from_slice(&chunk[..take]);
            i += take;
        }
        out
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

#[derive(Debug)]
struct PropertyFailure<C> {
    property_name: &'static str,
    seed: u64,
    case_index: usize,
    shrink_steps: usize,
    original_case: C,
    minimal_counterexample: C,
    reason: String,
}

/// Deterministic property test runner with iterative greedy counterexample shrinking.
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

    fn check<C, G, S, P>(
        &self,
        property_name: &'static str,
        gen: G,
        shrink: S,
        prop: P,
    ) -> Result<(), PropertyFailure<C>>
    where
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

                return Err(PropertyFailure {
                    property_name,
                    seed,
                    case_index,
                    shrink_steps,
                    original_case,
                    minimal_counterexample: current,
                    reason: current_err,
                });
            }
        }
        Ok(())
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
        if let Err(fail) = self.check(property_name, gen, shrink, prop) {
            panic!(
                "Property '{}' FAILED at case #{} (seed=0x{:016x}) after {} shrink step(s):\n  reason: {}\n  minimal_counterexample: {:?}\n  original_case: {:?}",
                fail.property_name,
                fail.case_index,
                fail.seed,
                fail.shrink_steps,
                fail.reason,
                fail.minimal_counterexample,
                fail.original_case
            );
        }
    }
}

#[repr(C, align(64))]
struct AlignedPage<const N: usize>([u8; N]);

#[test]
fn meta_property_runner_shrinks_counterexample_to_minimal_form() {
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct PairCase {
        a: usize,
        b: usize,
    }

    let runner = PropertyRunner::new(0x1234_5678, 200);
    let err = runner
        .check(
            "meta_shrinking_check",
            |rng| PairCase {
                a: rng.gen_usize(10, 500),
                b: rng.gen_usize(10, 500),
            },
            |c| {
                let mut out = Vec::new();
                if c.a > 0 {
                    out.push(PairCase { a: c.a / 2, b: c.b });
                    out.push(PairCase { a: c.a - 1, b: c.b });
                }
                if c.b > 0 {
                    out.push(PairCase { a: c.a, b: c.b / 2 });
                    out.push(PairCase { a: c.a, b: c.b - 1 });
                }
                out
            },
            |c| {
                if c.a + c.b >= 15 {
                    Err(format!("sum {} >= 15", c.a + c.b))
                } else {
                    Ok(())
                }
            },
        )
        .expect_err("synthetic predicate must fail and shrink");

    assert!(err.shrink_steps > 0);
    assert_eq!(
        err.minimal_counterexample.a + err.minimal_counterexample.b,
        15
    );
}

// ============================================================================
// PROPERTY 1: Alignment & Bounds Safety of CanonicalAbiShmView / ViewMut / Header
// ============================================================================

#[derive(Clone, Debug)]
struct ViewFuzzCase {
    offset: usize,
    len: usize,
    alignment: usize,
    sub_offset: usize,
    sub_len: usize,
    sub_align: usize,
    access_mode: MemoryAccessMode,
    action_code: u32,
    correlation_id: u64,
    magic_corrupt_byte: usize,
    magic_xor: u8,
}

fn shrink_view_case(c: &ViewFuzzCase) -> Vec<ViewFuzzCase> {
    let mut out = Vec::new();
    if c.offset > 0 && c.offset < usize::MAX - 1024 {
        let mut s = c.clone();
        s.offset /= 2;
        out.push(s);
    }
    if c.len > 1 {
        let mut s = c.clone();
        s.len /= 2;
        out.push(s);
    }
    if c.sub_len > 0 {
        let mut s = c.clone();
        s.sub_len /= 2;
        out.push(s);
    }
    out
}

#[test]
fn prop_01_alignment_and_bounds_safety_of_canonical_views_and_headers() {
    assert_eq!(std::mem::size_of::<CanonicalInvocationHeader>(), CANONICAL_HEADER_SIZE);
    assert_eq!(std::mem::align_of::<CanonicalInvocationHeader>(), CANONICAL_ALIGNMENT_DEFAULT);

    let runner = PropertyRunner::new(DEFAULT_SHM_SEED ^ 0xA116_0001, DEFAULT_PROPERTY_CASES);
    let alignments_valid = [1usize, 2, 4, 8, 16, 32, 64];
    let alignments_invalid = [0usize, 3, 5, 6, 7, 12, 15, 31, 63, 65];
    let modes = [
        MemoryAccessMode::ReadOnly,
        MemoryAccessMode::ReadWrite,
        MemoryAccessMode::ExclusiveWrite,
    ];
    let actions = [
        ACTION_PING,
        ACTION_TOOL_INVOKE,
        ACTION_VECTOR_COMPUTE,
        ACTION_NPU_ROUTE,
    ];

    runner.assert_holds(
        "canonical_abi_view_bounds_and_alignment",
        |rng| {
            let pick_overflow = (rng.next_u64() % 12) == 0;
            let offset = if pick_overflow {
                usize::MAX - rng.gen_usize(0, 128)
            } else if rng.gen_bool() {
                rng.gen_usize(0, 64) * 64
            } else {
                rng.gen_usize(0, 4600)
            };

            let len = if pick_overflow {
                rng.gen_usize(64, 512)
            } else if rng.gen_bool() {
                rng.gen_usize(0, 32) * 16
            } else {
                rng.gen_usize(0, 1024)
            };

            let alignment = if (rng.next_u64() % 7) == 0 {
                *rng.choose(&alignments_invalid)
            } else {
                *rng.choose(&alignments_valid)
            };

            ViewFuzzCase {
                offset,
                len,
                alignment,
                sub_offset: rng.gen_usize(0, 256),
                sub_len: rng.gen_usize(0, 256),
                sub_align: *rng.choose(&alignments_valid),
                access_mode: *rng.choose(&modes),
                action_code: *rng.choose(&actions),
                correlation_id: rng.next_u64(),
                magic_corrupt_byte: rng.gen_usize(0, 7),
                magic_xor: rng.gen_u8(1, 255),
            }
        },
        shrink_view_case,
        |c| {
            const CAP: usize = 4096;
            let mut page = Box::new(AlignedPage([0u8; CAP]));
            let base_ptr = page.0.as_ptr() as usize;
            prusti_requires!(base_ptr % 64 == 0, "backing page must be 64B aligned");

            // Seed deterministic pattern
            for (idx, b) in page.0.iter_mut().enumerate() {
                *b = (idx.wrapping_mul(17) ^ 0x5A) as u8;
            }

            let align_ok = c.alignment.is_power_of_two()
                && c.alignment <= 64
                && c.offset % c.alignment == 0;
            let bounds_ok = c.offset.checked_add(c.len).is_some_and(|end| end <= CAP);
            let expected_ok = align_ok && bounds_ok;

            // Check `verify_alignment` directly against mathematical specification
            let va_res = verify_alignment(c.offset, c.alignment);
            prusti_ensures!(
                va_res.is_ok() == (c.alignment.is_power_of_two() && c.offset % c.alignment == 0),
                "verify_alignment mismatch for offset={} align={}: {:?}",
                c.offset,
                c.alignment,
                va_res
            );

            // Check ReadOnly view construction
            let view_res = CanonicalAbiShmView::new(
                1,
                &page.0,
                c.offset,
                c.len,
                c.alignment,
                c.access_mode,
            );
            prusti_ensures!(
                view_res.is_ok() == expected_ok,
                "CanonicalAbiShmView::new expected_ok={} (align_ok={}, bounds_ok={}) got {:?}",
                expected_ok,
                align_ok,
                bounds_ok,
                view_res.as_ref().err()
            );

            if let Ok(view) = view_res {
                prusti_ensures!(view.offset() == c.offset, "offset mismatch");
                prusti_ensures!(view.len() == c.len, "len mismatch");
                prusti_ensures!(
                    view.as_slice().as_ptr() as usize == base_ptr + c.offset,
                    "zero-copy pointer provenance mismatch"
                );

                // Typed slice invariants for f32 and u64
                let f32_res = view.as_f32_slice();
                let f32_expected = (c.len % 4 == 0) && ((base_ptr + c.offset) % 4 == 0);
                prusti_ensures!(
                    f32_res.is_ok() == f32_expected,
                    "as_f32_slice invariant mismatch at offset={} len={}",
                    c.offset,
                    c.len
                );

                let u64_res = view.as_u64_slice();
                let u64_expected = (c.len % 8 == 0) && ((base_ptr + c.offset) % 8 == 0);
                prusti_ensures!(
                    u64_res.is_ok() == u64_expected,
                    "as_u64_slice invariant mismatch at offset={} len={}",
                    c.offset,
                    c.len
                );

                // Subview bounds + absolute alignment invariant
                let sub_bounds = c
                    .sub_offset
                    .checked_add(c.sub_len)
                    .is_some_and(|e| e <= c.len);
                let abs_off = c.offset.wrapping_add(c.sub_offset);
                let sub_align_ok = c.sub_align.is_power_of_two()
                    && c.sub_align <= 64
                    && abs_off % c.sub_align == 0;
                let sub_res = view.subview(c.sub_offset, c.sub_len, c.sub_align);
                prusti_ensures!(
                    sub_res.is_ok() == (sub_bounds && sub_align_ok),
                    "subview expected={} got {:?}",
                    sub_bounds && sub_align_ok,
                    sub_res.as_ref().err()
                );
            }

            // Check Mutable view construction + in-place mutation + atomics
            let mut_res = CanonicalAbiShmViewMut::new(
                2,
                &mut page.0,
                c.offset,
                c.len,
                c.alignment,
                MemoryAccessMode::ReadWrite,
            );
            prusti_ensures!(
                mut_res.is_ok() == expected_ok,
                "CanonicalAbiShmViewMut::new expected_ok={} got {:?}",
                expected_ok,
                mut_res.as_ref().err()
            );

            if let Ok(mut view_mut) = mut_res {
                if c.len >= CANONICAL_HEADER_SIZE && (base_ptr + c.offset) % 8 == 0 {
                    let hdr = CanonicalInvocationHeader::new(
                        c.action_code,
                        c.correlation_id,
                        c.offset as u32,
                        c.len as u32,
                        0,
                        0,
                    );
                    hdr.write_to_slice(view_mut.as_slice_mut())
                        .map_err(|e| format!("write_to_slice failed: {:?}", e))?;
                    let decoded = CanonicalInvocationHeader::from_bytes(view_mut.as_slice())
                        .map_err(|e| format!("from_bytes failed: {:?}", e))?;
                    prusti_ensures!(decoded == hdr, "CanonicalInvocationHeader roundtrip mismatch");
                    prusti_ensures!(
                        decoded.magic == CANONICAL_ABI_HEADER_MAGIC
                            && decoded.protocol_version == PROTOCOL_VERSION_1,
                        "header magic/version mismatch"
                    );

                    // Corrupting any byte of magic must fail deterministically
                    let mut raw = decoded.to_bytes();
                    raw[c.magic_corrupt_byte] ^= c.magic_xor;
                    let bad = CanonicalInvocationHeader::from_bytes(&raw);
                    prusti_ensures!(
                        matches!(bad, Err(AbiError::InvalidMagic { .. })),
                        "corrupted magic byte {} must yield InvalidMagic, got {:?}",
                        c.magic_corrupt_byte,
                        bad
                    );

                    // Atomic CAS & load/store check at aligned offset 0
                    view_mut
                        .atomic_store_u64(0, c.correlation_id)
                        .map_err(|e| format!("atomic_store_u64 failed: {:?}", e))?;
                    let loaded = view_mut
                        .atomic_load_u64(0)
                        .map_err(|e| format!("atomic_load_u64 failed: {:?}", e))?;
                    prusti_ensures!(loaded == c.correlation_id, "atomic_load_u64 mismatch");

                    let cas_ok = view_mut
                        .atomic_cas_u64(0, c.correlation_id, c.correlation_id.wrapping_add(1))
                        .map_err(|e| format!("atomic_cas_u64 failed: {:?}", e))?;
                    prusti_ensures!(cas_ok.is_success(), "atomic_cas_u64 expected success");
                } else if c.len < CANONICAL_HEADER_SIZE {
                    let hdr = CanonicalInvocationHeader::default();
                    let w = hdr.write_to_slice(view_mut.as_slice_mut());
                    prusti_ensures!(
                        matches!(w, Err(AbiError::BufferOverflow { .. })),
                        "short slice write_to_slice must fail with BufferOverflow"
                    );
                }
            }

            Ok(())
        },
    );
}

// ============================================================================
// PROPERTY 2: Aliasing Freedom & Borrow-Ledger Conservation in CanonicalMemoryLender
// ============================================================================

#[derive(Clone, Debug)]
enum LenderOp {
    Lend {
        offset: usize,
        len: usize,
        alignment: usize,
        mode: MemoryAccessMode,
    },
    ReclaimNth(usize),
    ReclaimInvalid(u64),
}

#[derive(Clone, Debug)]
struct LenderTraceCase {
    capacity: usize,
    ops: Vec<LenderOp>,
}

fn shrink_lender_case(c: &LenderTraceCase) -> Vec<LenderTraceCase> {
    let mut out = Vec::new();
    if c.ops.len() > 1 {
        let mid = c.ops.len() / 2;
        out.push(LenderTraceCase {
            capacity: c.capacity,
            ops: c.ops[..mid].to_vec(),
        });
        let mut popped = c.ops.clone();
        popped.pop();
        out.push(LenderTraceCase {
            capacity: c.capacity,
            ops: popped,
        });
    }
    out
}

#[derive(Clone, Copy, Debug)]
struct ShadowLease {
    offset: usize,
    len: usize,
    mode: MemoryAccessMode,
}

fn ranges_intersect(a_off: usize, a_len: usize, b_off: usize, b_len: usize) -> bool {
    let a_end = a_off.saturating_add(a_len);
    let b_end = b_off.saturating_add(b_len);
    a_off < b_end && b_off < a_end
}

#[test]
fn prop_02_aliasing_freedom_and_borrow_ledger_conservation() {
    let runner = PropertyRunner::new(DEFAULT_SHM_SEED ^ 0xB0BB_0002, DEFAULT_PROPERTY_CASES);
    let alignments = [1usize, 2, 4, 8, 16, 32, 64];
    let modes = [
        MemoryAccessMode::ReadOnly,
        MemoryAccessMode::ReadWrite,
        MemoryAccessMode::ExclusiveWrite,
    ];

    runner.assert_holds(
        "canonical_memory_lender_aliasing_freedom",
        |rng| {
            let capacity = *rng.choose(&[256usize, 512, 1024, 4096]);
            let num_ops = rng.gen_usize(12, 36);
            let mut ops = Vec::with_capacity(num_ops);
            for _ in 0..num_ops {
                match rng.gen_usize(0, 9) {
                    0..=6 => {
                        let alignment = if (rng.next_u64() % 10) == 0 {
                            3
                        } else {
                            *rng.choose(&alignments)
                        };
                        let offset = if rng.gen_bool() {
                            rng.gen_usize(0, capacity / 64) * 64
                        } else {
                            rng.gen_usize(0, capacity + 64)
                        };
                        let len = if (rng.next_u64() % 12) == 0 {
                            0
                        } else {
                            rng.gen_usize(1, (capacity / 2).max(1))
                        };
                        ops.push(LenderOp::Lend {
                            offset,
                            len,
                            alignment,
                            mode: *rng.choose(&modes),
                        });
                    }
                    7..=8 => ops.push(LenderOp::ReclaimNth(rng.gen_usize(0, 16))),
                    _ => ops.push(LenderOp::ReclaimInvalid(1_000_000 + rng.gen_usize(0, 99) as u64)),
                }
            }
            LenderTraceCase { capacity, ops }
        },
        shrink_lender_case,
        |c| {
            let mut lender = CanonicalMemoryLender::new(c.capacity);
            let mut shadow: BTreeMap<u64, ShadowLease> = BTreeMap::new();

            for (step, op) in c.ops.iter().enumerate() {
                match *op {
                    LenderOp::Lend {
                        offset,
                        len,
                        alignment,
                        mode,
                    } => {
                        let align_ok = alignment.is_power_of_two() && offset % alignment == 0;
                        let bounds_ok = offset.checked_add(len).is_some_and(|e| e <= c.capacity);
                        let conflict = shadow.values().any(|active| {
                            ranges_intersect(offset, len, active.offset, active.len)
                                && (mode != MemoryAccessMode::ReadOnly
                                    || active.mode != MemoryAccessMode::ReadOnly)
                        });
                        let expected_ok = align_ok && bounds_ok && !conflict;
                        let count_before = lender.active_borrows_count();

                        let res = lender.lend(offset, len, alignment, mode, format!("step_{}", step));
                        prusti_ensures!(
                            res.is_ok() == expected_ok,
                            "step {}: lend(off={}, len={}, align={}, mode={:?}) expected_ok={} got {:?}",
                            step,
                            offset,
                            len,
                            alignment,
                            mode,
                            expected_ok,
                            res.as_ref().err()
                        );

                        match res {
                            Ok(desc) => {
                                prusti_ensures!(
                                    !shadow.contains_key(&desc.view_id),
                                    "duplicate view_id {} issued",
                                    desc.view_id
                                );
                                prusti_ensures!(
                                    lender.is_lent(desc.view_id),
                                    "newly lent view_id {} not marked active",
                                    desc.view_id
                                );
                                shadow.insert(
                                    desc.view_id,
                                    ShadowLease {
                                        offset,
                                        len,
                                        mode,
                                    },
                                );
                                prusti_ensures!(
                                    lender.active_borrows_count() == count_before + 1,
                                    "active_borrows_count must increment on Ok"
                                );
                            }
                            Err(_) => {
                                prusti_ensures!(
                                    lender.active_borrows_count() == count_before,
                                    "active_borrows_count mutated on failed lend"
                                );
                            }
                        }
                    }
                    LenderOp::ReclaimNth(nth) => {
                        if shadow.is_empty() {
                            continue;
                        }
                        let keys: Vec<u64> = shadow.keys().copied().collect();
                        let target_id = keys[nth % keys.len()];
                        let reclaimed_lease = shadow.remove(&target_id).unwrap();

                        lender
                            .reclaim(target_id)
                            .map_err(|e| format!("step {}: valid reclaim({}) failed: {:?}", step, target_id, e))?;
                        prusti_ensures!(
                            !lender.is_lent(target_id),
                            "view_id {} still marked lent after reclaim",
                            target_id
                        );

                        // Double-reclaim must return ViewNotFound
                        let double = lender.reclaim(target_id);
                        prusti_ensures!(
                            matches!(double, Err(AbiError::ViewNotFound { view_id }) if view_id == target_id),
                            "double reclaim must return ViewNotFound, got {:?}",
                            double
                        );

                        // If no remaining lease overlaps the reclaimed region, ExclusiveWrite re-lend must succeed when aligned
                        let still_overlapped = shadow.values().any(|active| {
                            ranges_intersect(
                                reclaimed_lease.offset,
                                reclaimed_lease.len,
                                active.offset,
                                active.len,
                            )
                        });
                        if !still_overlapped && reclaimed_lease.offset % 64 == 0 {
                            let probe = lender
                                .lend(
                                    reclaimed_lease.offset,
                                    reclaimed_lease.len,
                                    1,
                                    MemoryAccessMode::ExclusiveWrite,
                                    "reclaim_reacquire_probe",
                                )
                                .map_err(|e| {
                                    format!("step {}: re-lend after reclaim failed: {:?}", step, e)
                                })?;
                            lender
                                .reclaim(probe.view_id)
                                .map_err(|e| format!("probe reclaim failed: {:?}", e))?;
                        }
                    }
                    LenderOp::ReclaimInvalid(bogus_id) => {
                        if !shadow.contains_key(&bogus_id) {
                            let res = lender.reclaim(bogus_id);
                            prusti_ensures!(
                                matches!(res, Err(AbiError::ViewNotFound { view_id }) if view_id == bogus_id),
                                "reclaiming unknown id {} must fail with ViewNotFound",
                                bogus_id
                            );
                        }
                    }
                }

                // Prusti Post-Invariant after EVERY step:
                // 1) Ledger size conservation
                prusti_ensures!(
                    lender.active_borrows_count() == shadow.len(),
                    "ledger count mismatch: {} != {}",
                    lender.active_borrows_count(),
                    shadow.len()
                );
                // 2) Aliasing freedom: no two active leases intersect unless both are ReadOnly
                let active: Vec<(&u64, &ShadowLease)> = shadow.iter().collect();
                for i in 0..active.len() {
                    prusti_ensures!(
                        lender.is_lent(*active[i].0),
                        "active id {} missing from lender",
                        active[i].0
                    );
                    for j in (i + 1)..active.len() {
                        let a = active[i].1;
                        let b = active[j].1;
                        if ranges_intersect(a.offset, a.len, b.offset, b.len) {
                            prusti_ensures!(
                                a.mode == MemoryAccessMode::ReadOnly
                                    && b.mode == MemoryAccessMode::ReadOnly,
                                "ALIASING VIOLATION: intersecting active leases {:?} and {:?}",
                                a,
                                b
                            );
                        }
                    }
                }
            }

            // Clean drain of all remaining leases
            let remaining: Vec<u64> = shadow.keys().copied().collect();
            for id in remaining {
                lender
                    .reclaim(id)
                    .map_err(|e| format!("final reclaim({}) failed: {:?}", id, e))?;
            }
            prusti_ensures!(
                lender.active_borrows_count() == 0,
                "active_borrows_count must be 0 after draining all leases"
            );

            Ok(())
        },
    );
}

// ============================================================================
// PROPERTY 3: Lock-Free SPSC Ring Conservation, Wraparound & Adler-32 Tamper
// ============================================================================

#[derive(Clone, Debug)]
struct SpscBurstStep {
    is_push: bool,
    count: usize,
    payload: Vec<u8>,
    flags: u32,
    timestamp_ns: u64,
}

#[derive(Clone, Debug)]
struct SpscTraceCase {
    capacity: u32,
    element_size: u32,
    steps: Vec<SpscBurstStep>,
}

fn shrink_spsc_case(c: &SpscTraceCase) -> Vec<SpscTraceCase> {
    let mut out = Vec::new();
    if c.steps.len() > 1 {
        out.push(SpscTraceCase {
            capacity: c.capacity,
            element_size: c.element_size,
            steps: c.steps[..c.steps.len() / 2].to_vec(),
        });
        let mut shorter = c.steps.clone();
        shorter.pop();
        out.push(SpscTraceCase {
            capacity: c.capacity,
            element_size: c.element_size,
            steps: shorter,
        });
    }
    out
}

#[test]
fn prop_03_spsc_ring_conservation_wraparound_and_adler32_tamper_rejection() {
    // Verify invalid non-power-of-two capacity & memory cap enforcement
    for bad_cap in [0u32, 3, 5, 6, 7, 12, 17, 63] {
        let err = SpscRingBuffer::new(bad_cap, 32, 1, 1024 * 1024);
        assert!(
            matches!(err, Err(AbiError::InvalidCapacity { .. })),
            "capacity {} must be rejected",
            bad_cap
        );
    }
    assert!(matches!(
        SpscRingBuffer::new(8, 64, 1, 128),
        Err(AbiError::LinearMemoryCapExceeded { .. })
    ));

    let capacities = [4u32, 8, 16, 32, 64];
    let elem_sizes = [8u32, 16, 32, 64, 128];

    // 3A. Randomized burst push/pop schedules crossing epoch & wraparound boundaries
    let runner = PropertyRunner::new(DEFAULT_SHM_SEED ^ 0x5B5C_0003, DEFAULT_PROPERTY_CASES);
    runner.assert_holds(
        "spsc_ring_fifo_conservation_and_wraparound",
        |rng| {
            let capacity = *rng.choose(&capacities);
            let element_size = *rng.choose(&elem_sizes);
            // Generate enough bursts so head/tail cross multiple wraparounds (3x..6x capacity)
            let num_steps = rng.gen_usize(12, 28);
            let mut steps = Vec::with_capacity(num_steps);
            for s in 0..num_steps {
                let is_push = if s == 0 { true } else { rng.gen_bool() };
                let max_burst = (capacity as usize) + 3;
                let count = rng.gen_usize(1, max_burst);
                let payload_len = rng.gen_usize(0, element_size as usize);
                steps.push(SpscBurstStep {
                    is_push,
                    count,
                    payload: rng.gen_bytes(payload_len),
                    flags: rng.next_u32(),
                    timestamp_ns: rng.next_u64(),
                });
            }
            SpscTraceCase {
                capacity,
                element_size,
                steps,
            }
        },
        shrink_spsc_case,
        |c| {
            let cap_bytes = 256 * 1024u64;
            let ring = SpscRingBuffer::new(c.capacity, c.element_size, 99, cap_bytes)
                .map_err(|e| format!("SpscRingBuffer::new failed: {:?}", e))?;
            let mut model: VecDeque<(u64, u32, u64, Vec<u8>)> = VecDeque::new();
            let mut next_seq: u64 = 0;

            for (step_idx, step) in c.steps.iter().enumerate() {
                if step.is_push {
                    for b in 0..step.count {
                        let mut payload = step.payload.clone();
                        if !payload.is_empty() {
                            payload[0] ^= (b & 0xFF) as u8;
                        }
                        let ts = step.timestamp_ns.wrapping_add(b as u64);
                        let hdr = SpscRingElementHeader::new(
                            0,
                            payload.len() as u32,
                            step.flags,
                            ts,
                            0,
                        );
                        let head_before = ring.ring_head();
                        let res = ring.try_push(hdr, &payload);
                        if model.len() == c.capacity as usize {
                            prusti_ensures!(
                                matches!(res, Err(AbiError::RingFull { capacity }) if capacity == c.capacity as usize),
                                "step {}: expected RingFull at capacity {}, got {:?}",
                                step_idx,
                                c.capacity,
                                res
                            );
                            prusti_ensures!(
                                ring.ring_head() == head_before,
                                "head advanced on RingFull"
                            );
                        } else {
                            let seq = res.map_err(|e| {
                                format!("step {}: unexpected try_push error: {:?}", step_idx, e)
                            })?;
                            prusti_ensures!(
                                seq == next_seq,
                                "sequence number conservation failed: got {} expected {}",
                                seq,
                                next_seq
                            );
                            model.push_back((seq, step.flags, ts, payload));
                            next_seq = next_seq.wrapping_add(1);
                        }
                    }
                } else {
                    for _ in 0..step.count {
                        let tail_before = ring.ring_tail();
                        let res = ring.try_pop();
                        if model.is_empty() {
                            prusti_ensures!(
                                matches!(res, Err(AbiError::RingEmpty)),
                                "step {}: expected RingEmpty, got {:?}",
                                step_idx,
                                res
                            );
                            prusti_ensures!(
                                ring.ring_tail() == tail_before,
                                "tail advanced on RingEmpty"
                            );
                        } else {
                            let (pop_hdr, pop_bytes) = res.map_err(|e| {
                                format!("step {}: unexpected try_pop error: {:?}", step_idx, e)
                            })?;
                            let (exp_seq, exp_flags, exp_ts, exp_payload) =
                                model.pop_front().unwrap();
                            prusti_ensures!(
                                pop_hdr.sequence_number == exp_seq,
                                "FIFO sequence mismatch: got {} expected {}",
                                pop_hdr.sequence_number,
                                exp_seq
                            );
                            prusti_ensures!(pop_hdr.flags == exp_flags, "flags mismatch");
                            prusti_ensures!(pop_hdr.timestamp_ns == exp_ts, "timestamp mismatch");
                            prusti_ensures!(
                                pop_bytes == exp_payload,
                                "payload byte conservation violated at seq {}",
                                exp_seq
                            );
                            prusti_ensures!(
                                pop_hdr.checksum == calculate_adler32(&pop_bytes),
                                "Adler-32 header checksum mismatch"
                            );
                        }
                    }
                }

                // Prusti invariants after each burst
                prusti_ensures!(
                    ring.ring_available() as usize == model.len(),
                    "ring_available mismatch"
                );
                prusti_ensures!(
                    ring.ring_remaining_capacity() as usize == (c.capacity as usize) - model.len(),
                    "remaining_capacity mismatch"
                );
                prusti_ensures!(
                    ring.ring_head().wrapping_sub(ring.ring_tail()) == model.len() as u64,
                    "head - tail != model.len()"
                );
                prusti_ensures!(ring.is_empty() == model.is_empty(), "is_empty mismatch");
                prusti_ensures!(
                    ring.is_full() == (model.len() == c.capacity as usize),
                    "is_full mismatch"
                );
            }

            // Drain remaining items and verify exact FIFO order
            while let Some((exp_seq, _, exp_ts, exp_payload)) = model.pop_front() {
                let (hdr, bytes) = ring
                    .try_pop()
                    .map_err(|e| format!("final drain failed: {:?}", e))?;
                prusti_ensures!(hdr.sequence_number == exp_seq, "drain seq mismatch");
                prusti_ensures!(hdr.timestamp_ns == exp_ts, "drain ts mismatch");
                prusti_ensures!(bytes == exp_payload, "drain payload mismatch");
            }
            prusti_ensures!(ring.is_empty(), "ring must be empty after full drain");
            Ok(())
        },
    );

    // 3B. Adler-32 checksum tamper rejection across 1,024 wrapped linear-memory cases
    #[derive(Clone, Debug)]
    struct TamperCase {
        capacity: u32,
        element_size: u32,
        pre_wrap_cycles: usize,
        payload: Vec<u8>,
        corrupt_index: usize,
        xor_mask: u8,
    }

    let tamper_runner = PropertyRunner::new(DEFAULT_SHM_SEED ^ 0xAD1E_3203, DEFAULT_PROPERTY_CASES);
    tamper_runner.assert_holds(
        "spsc_adler32_tamper_rejection",
        |rng| {
            let capacity = *rng.choose(&capacities);
            let element_size = *rng.choose(&elem_sizes);
            let payload_len = rng.gen_usize(1, element_size as usize);
            TamperCase {
                capacity,
                element_size,
                pre_wrap_cycles: rng.gen_usize(0, (capacity as usize) * 3),
                payload: rng.gen_bytes(payload_len),
                corrupt_index: rng.gen_usize(0, payload_len - 1),
                xor_mask: rng.gen_u8(1, 255),
            }
        },
        |c| {
            let mut out = Vec::new();
            if c.pre_wrap_cycles > 0 {
                let mut s = c.clone();
                s.pre_wrap_cycles /= 2;
                out.push(s);
            }
            if c.payload.len() > 1 {
                let mut s = c.clone();
                s.payload.pop();
                s.corrupt_index %= s.payload.len();
                out.push(s);
            }
            out
        },
        |c| {
            prusti_requires!(!c.payload.is_empty(), "payload must be non-empty");
            prusti_requires!(c.xor_mask != 0, "xor_mask must flip at least 1 bit");

            const LINEAR_MEM_SIZE: usize = 32 * 1024;
            const RING_OFFSET: usize = 64;
            let mut mem = Box::new(AlignedPage([0u8; LINEAR_MEM_SIZE]));
            let ring = SpscRingBuffer::from_linear_memory(
                &mut mem.0,
                RING_OFFSET,
                c.capacity,
                c.element_size,
                77,
                LINEAR_MEM_SIZE as u64,
            )
            .map_err(|e| format!("from_linear_memory failed: {:?}", e))?;

            // Advance head & tail past wraparound boundaries
            for step in 0..c.pre_wrap_cycles {
                let byte = [(step & 0xFF) as u8];
                let hdr = SpscRingElementHeader::new(0, 1, 0, step as u64, 0);
                ring.try_push(hdr, &byte)
                    .map_err(|e| format!("warmup push failed: {:?}", e))?;
                ring.try_pop()
                    .map_err(|e| format!("warmup pop failed: {:?}", e))?;
            }

            let target_hdr = SpscRingElementHeader::new(
                0,
                c.payload.len() as u32,
                0xA5,
                0xDEAD_BEEF,
                0,
            );
            let seq = ring
                .try_push(target_hdr, &c.payload)
                .map_err(|e| format!("target push failed: {:?}", e))?;

            let slot_idx = (seq & (ring.descriptor().mask as u64)) as usize;
            let payload_abs_offset =
                RING_OFFSET + ring.descriptor().slot_offset(slot_idx) + SpscRingElementHeader::SIZE;
            mem.0[payload_abs_offset + c.corrupt_index] ^= c.xor_mask;

            let tail_before = ring.ring_tail();
            let pop_res = ring.try_pop();
            prusti_ensures!(
                matches!(pop_res, Err(AbiError::CryptographicValidationFailed { .. })),
                "tampered slot seq={} byte={} mask=0x{:02x} was NOT rejected: {:?}",
                seq,
                c.corrupt_index,
                c.xor_mask,
                pop_res
            );
            prusti_ensures!(
                ring.ring_tail() == tail_before,
                "tail must not advance when checksum fails"
            );
            Ok(())
        },
    );
}

// ============================================================================
// PROPERTY 4: WitComponentMediator Guarded Arena Redzone Canary Invariants
// ============================================================================

#[derive(Clone, Debug)]
struct MediatorTraceCase {
    alloc_sizes: Vec<usize>,
    payloads: Vec<Vec<u8>>,
    corrupt_target_idx: usize,
    corrupt_post_redzone: bool,
    corrupt_byte_idx: usize,
    xor_mask: u8,
}

fn shrink_mediator_case(c: &MediatorTraceCase) -> Vec<MediatorTraceCase> {
    let mut out = Vec::new();
    if c.alloc_sizes.len() > 1 {
        let new_len = c.alloc_sizes.len() - 1;
        out.push(MediatorTraceCase {
            alloc_sizes: c.alloc_sizes[..new_len].to_vec(),
            payloads: c.payloads[..new_len].to_vec(),
            corrupt_target_idx: c.corrupt_target_idx % new_len,
            corrupt_post_redzone: c.corrupt_post_redzone,
            corrupt_byte_idx: c.corrupt_byte_idx,
            xor_mask: c.xor_mask,
        });
    }
    if c.alloc_sizes[0] > 1 {
        let mut s = c.clone();
        s.alloc_sizes[0] /= 2;
        if s.payloads[0].len() > s.alloc_sizes[0] {
            s.payloads[0].truncate(s.alloc_sizes[0]);
        }
        out.push(s);
    }
    out
}

#[test]
fn prop_04_wit_component_mediator_redzone_canary_invariants() {
    const HOST_SECRET: [u8; 32] = *b"hagibis_prop_wit_boundary_key_32";
    const WIT_IFACE: &str = "hagibis:wasm-kernel/canonical-abi-shm";
    const WIT_METHOD: &str = "npu_tensor_route";

    let runner = PropertyRunner::new(DEFAULT_SHM_SEED ^ 0xCA4A_7104, DEFAULT_PROPERTY_CASES);
    runner.assert_holds(
        "wit_component_mediator_redzone_canaries",
        |rng| {
            let num_allocs = rng.gen_usize(1, 8);
            let mut alloc_sizes = Vec::with_capacity(num_allocs);
            let mut payloads = Vec::with_capacity(num_allocs);
            for _ in 0..num_allocs {
                let sz = rng.gen_usize(1, 512);
                let write_len = rng.gen_usize(1, sz);
                alloc_sizes.push(sz);
                payloads.push(rng.gen_bytes(write_len));
            }
            MediatorTraceCase {
                alloc_sizes,
                payloads,
                corrupt_target_idx: rng.gen_usize(0, num_allocs - 1),
                corrupt_post_redzone: rng.gen_bool(),
                corrupt_byte_idx: rng.gen_usize(0, GUARDED_REDZONE_BYTES - 1),
                xor_mask: rng.gen_u8(1, 255),
            }
        },
        shrink_mediator_case,
        |c| {
            prusti_requires!(!c.alloc_sizes.is_empty(), "need at least 1 allocation");
            prusti_requires!(c.xor_mask != 0, "xor_mask must be non-zero");

            let policy = WitBoundaryPolicy {
                max_violations: 1,
                max_contract_violations: 1,
            };
            let mediator = WitComponentMediator::with_policy(64 * 1024, HOST_SECRET, policy)
                .map_err(|e| format!("WitComponentMediator::with_policy failed: {:?}", e))?;

            let victim = "comp-victim";
            let bystander = "comp-bystander";

            mediator.register_contract(WitInterfaceContract::new(
                victim,
                vec![WIT_IFACE.to_string()],
                vec![WIT_METHOD.to_string()],
                1024,
                c.alloc_sizes.len() + 2,
                MediatorAccessMode::ReadWrite,
            ));
            mediator.register_contract(WitInterfaceContract::new(
                bystander,
                vec![WIT_IFACE.to_string()],
                vec![WIT_METHOD.to_string()],
                1024,
                2,
                MediatorAccessMode::ReadWrite,
            ));

            let bystander_alloc = mediator
                .allocate_guarded(bystander, 64, MediatorAccessMode::ReadWrite)
                .map_err(|e| format!("bystander alloc failed: {:?}", e))?;
            mediator
                .write_validated_guest_slice(
                    bystander,
                    WIT_IFACE,
                    WIT_METHOD,
                    bystander_alloc.payload_offset,
                    b"BYSTANDER_OK",
                )
                .map_err(|e| format!("bystander write failed: {:?}", e))?;

            // Allocate, write, verify, and read back all victim slices
            let mut victim_allocs = Vec::with_capacity(c.alloc_sizes.len());
            for (idx, (&sz, payload)) in c.alloc_sizes.iter().zip(c.payloads.iter()).enumerate() {
                let rec = mediator
                    .allocate_guarded(victim, sz, MediatorAccessMode::ReadWrite)
                    .map_err(|e| format!("victim alloc #{} (sz={}) failed: {:?}", idx, sz, e))?;
                prusti_ensures!(
                    rec.payload_offset % 64 == 0,
                    "guarded payload_offset {} not 64B aligned",
                    rec.payload_offset
                );
                prusti_ensures!(
                    rec.pre_redzone_offset + GUARDED_REDZONE_BYTES == rec.payload_offset,
                    "pre-redzone adjacency invariant broken"
                );
                prusti_ensures!(
                    rec.post_redzone_offset == rec.payload_offset + sz,
                    "post-redzone adjacency invariant broken"
                );

                let verdict = mediator
                    .write_validated_guest_slice(
                        victim,
                        WIT_IFACE,
                        WIT_METHOD,
                        rec.payload_offset,
                        payload,
                    )
                    .map_err(|e| format!("victim write #{} failed: {:?}", idx, e))?;
                prusti_ensures!(
                    verdict.allowed && !verdict.quarantined,
                    "valid write verdict must be allowed & unquarantined"
                );

                let read_back = mediator
                    .read_validated_guest_slice(
                        victim,
                        WIT_IFACE,
                        WIT_METHOD,
                        rec.payload_offset,
                        payload.len(),
                    )
                    .map_err(|e| format!("victim read #{} failed: {:?}", idx, e))?;
                prusti_ensures!(
                    &read_back == payload,
                    "read_validated_guest_slice data mismatch at alloc #{}",
                    idx
                );
                victim_allocs.push(rec);
            }

            // All live canaries must pass cleanly before corruption
            let live_ok = mediator
                .verify_all_live_canaries()
                .map_err(|e| format!("verify_all_live_canaries before corruption failed: {:?}", e))?;
            prusti_ensures!(
                live_ok == victim_allocs.len() + 1,
                "expected {} live canaries verified, got {}",
                victim_allocs.len() + 1,
                live_ok
            );
            prusti_ensures!(!mediator.is_component_quarantined(victim), "victim prematurely quarantined");
            prusti_ensures!(!mediator.is_component_quarantined(bystander), "bystander prematurely quarantined");

            // Deterministically corrupt 1 single byte in either pre-redzone or post-redzone canary
            let target = &victim_allocs[c.corrupt_target_idx % victim_allocs.len()];
            let expected_region = if c.corrupt_post_redzone {
                CanaryRegion::PostRedzone
            } else {
                CanaryRegion::PreRedzone
            };
            let corrupt_addr = if c.corrupt_post_redzone {
                target.post_redzone_offset + c.corrupt_byte_idx
            } else {
                target.pre_redzone_offset + c.corrupt_byte_idx
            };

            let orig_byte = mediator
                .arena()
                .raw_linear_memory_read(corrupt_addr, 1)
                .map_err(|e| format!("raw_linear_memory_read failed: {:?}", e))?[0];
            mediator
                .arena()
                .raw_linear_memory_write(corrupt_addr, &[orig_byte ^ c.xor_mask])
                .map_err(|e| format!("raw_linear_memory_write failed: {:?}", e))?;

            // Both live scan and transition validation must deterministically catch the 1-byte canary corruption
            let scan_res = mediator.verify_all_live_canaries();
            match scan_res {
                Err(WitBoundaryError::CanaryOverrun {
                    component_id,
                    offset,
                    region,
                    corrupted_byte_index,
                }) => {
                    prusti_ensures!(component_id == victim, "wrong component flagged: {}", component_id);
                    prusti_ensures!(offset == target.payload_offset, "wrong offset flagged");
                    prusti_ensures!(region == expected_region, "wrong canary region flagged: {:?}", region);
                    prusti_ensures!(
                        corrupted_byte_index == c.corrupt_byte_idx,
                        "wrong byte index flagged: {} vs {}",
                        corrupted_byte_index,
                        c.corrupt_byte_idx
                    );
                }
                other => {
                    return Err(format!(
                        "Expected CanaryOverrun({:?}, idx={}) on 1-byte corruption, got {:?}",
                        expected_region, c.corrupt_byte_idx, other
                    ));
                }
            }

            prusti_ensures!(
                mediator.is_component_quarantined(victim),
                "victim must be quarantined after 1-byte canary corruption"
            );
            prusti_ensures!(
                !mediator.is_component_quarantined(bystander),
                "healthy bystander must remain unquarantined"
            );

            let audits = mediator.inspect_boundary_audit(Some(victim));
            prusti_ensures!(
                !audits.is_empty()
                    && audits
                        .iter()
                        .any(|inc| inc.violation_kind == WitBoundaryViolationKind::CanaryOverrun && inc.quarantined),
                "boundary audit incident missing CanaryOverrun quarantine record"
            );

            // Subsequent transition by quarantined victim must fail with ComponentQuarantined
            let follow_up = mediator.validate_guest_host_transition(
                victim,
                WIT_IFACE,
                WIT_METHOD,
                target.payload_offset,
                1,
                MediatorAccessMode::ReadOnly,
            );
            prusti_ensures!(
                matches!(follow_up, Err(WitBoundaryError::ComponentQuarantined { .. })),
                "quarantined component follow-up was not blocked: {:?}",
                follow_up
            );

            // Bystander continues operating and releases cleanly
            let by_read = mediator
                .read_validated_guest_slice(
                    bystander,
                    WIT_IFACE,
                    WIT_METHOD,
                    bystander_alloc.payload_offset,
                    12,
                )
                .map_err(|e| format!("bystander read after victim quarantine failed: {:?}", e))?;
            prusti_ensures!(by_read == b"BYSTANDER_OK", "bystander data corrupted");
            mediator
                .release_guarded(bystander, bystander_alloc.payload_offset)
                .map_err(|e| format!("bystander clean release failed: {:?}", e))?;

            Ok(())
        },
    );
}
