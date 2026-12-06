//! # POSIX Shared-Memory SPSC Ring Buffer & Canonical ABI Integration Tests
//!
//! End-to-end verification (100% real execution, zero mocks):
//! 1. Cache-line-aligned 256-byte `CabiPosixShmRingHeader` (`"SPSCCABI"`, `head` @ 64, `tail` @ 128)
//!    and exact 64-byte `CabiTensorDescriptorSlot` binary layout parity + `/dev/shm` backing.
//! 2. Lock-free SPSC wrap-around, `RingFull` / `RingEmpty` backpressure, and concurrent
//!    multi-threaded producer/consumer over independent `MAP_SHARED` `mmap` views.
//! 3. Live `WasmZeroCopyShmDispatcher` (Wasmtime WAT/WASM guest) reading and accumulating
//!    `f32` tensor slices directly from the shared POSIX `mmap` arena via `(slot_offset, arena_offset, len)`
//!    and `shm_ring_consume_f32_dot` / `shm_ring_pop_descriptor` without payload serialization.
//! 4. Adler-32 payload integrity verification and tamper/OOB fault detection.
//! 5. Real cross-process Python <-> Rust POSIX `mmap` parity check using `PosixShmTensorBridge`.
//! 6. Throughput & latency benchmark vs `serde_json` serialization/copy baseline.

use std::path::PathBuf;
use std::process::Command;
use std::thread;
use std::time::Instant;

use hgb_wasm_kernel::{
    calculate_adler32, default_posix_shm_dir, AbiError, CabiPosixShmRingHeader,
    CabiPosixShmSpscRing, CabiSlice, CabiTensorDescriptorSlot, PosixShmTensorBridge,
    WasmZeroCopyShmDispatcher, CABI_ABI_VERSION, CABI_ARENA_DATA_START, CABI_ARENA_MAGIC,
    CABI_OP_DOT_PRODUCT, CABI_SHM_ACTIVE_FLAGS_OFFSET, CABI_SHM_DTYPE_F32, CABI_SHM_DTYPE_I8,
    CABI_SHM_FLAG_ACTIVE, CABI_SHM_FLAG_PAIRED_ARENA, CABI_SHM_HEAD_OFFSET,
    CABI_SHM_OP_RAW_TENSOR, CABI_SHM_SPSC_HEADER_SIZE, CABI_SHM_SPSC_MAGIC,
    CABI_SHM_SPSC_SLOT_SIZE, CABI_SHM_SPSC_VERSION, CABI_SHM_TAIL_OFFSET,
    CABI_SLOT_FLAG_HAS_ADLER32,
};
use serde::{Deserialize, Serialize};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .canonicalize()
        .expect("resolve repository root")
}

#[derive(Serialize, Deserialize)]
struct JsonTensorMessage {
    seq: u64,
    dim0: u32,
    dim1: u32,
    data: Vec<f32>,
}

#[test]
fn test_01_cache_aligned_header_and_slot_binary_layout_parity() {
    assert_eq!(std::mem::size_of::<CabiPosixShmRingHeader>(), 256);
    assert_eq!(std::mem::align_of::<CabiPosixShmRingHeader>(), 64);
    assert_eq!(std::mem::offset_of!(CabiPosixShmRingHeader, magic), 0);
    assert_eq!(std::mem::offset_of!(CabiPosixShmRingHeader, version), 8);
    assert_eq!(std::mem::offset_of!(CabiPosixShmRingHeader, capacity_slots), 12);
    assert_eq!(std::mem::offset_of!(CabiPosixShmRingHeader, slot_size), 16);
    assert_eq!(std::mem::offset_of!(CabiPosixShmRingHeader, mask), 20);
    assert_eq!(std::mem::offset_of!(CabiPosixShmRingHeader, slots_offset), 24);
    assert_eq!(std::mem::offset_of!(CabiPosixShmRingHeader, flags), 28);
    assert_eq!(std::mem::offset_of!(CabiPosixShmRingHeader, arena_shm_size), 32);
    assert_eq!(std::mem::offset_of!(CabiPosixShmRingHeader, ring_shm_size), 40);
    assert_eq!(std::mem::offset_of!(CabiPosixShmRingHeader, arena_magic), 48);
    assert_eq!(std::mem::offset_of!(CabiPosixShmRingHeader, head), 64);
    assert_eq!(std::mem::offset_of!(CabiPosixShmRingHeader, tail), 128);
    assert_eq!(std::mem::offset_of!(CabiPosixShmRingHeader, active_flags), 192);

    assert_eq!(std::mem::size_of::<CabiTensorDescriptorSlot>(), 64);
    assert_eq!(std::mem::align_of::<CabiTensorDescriptorSlot>(), 64);
    assert_eq!(CABI_SHM_SPSC_MAGIC, 0x5350_5343_4341_4249);
    assert_eq!(CABI_SHM_SPSC_MAGIC.to_be_bytes(), *b"SPSCCABI");

    let shm_dir = default_posix_shm_dir();
    let ring_path = shm_dir.join(format!("hgb_test01_ring_{}.shm", std::process::id()));
    let arena_path = shm_dir.join(format!("hgb_test01_arena_{}.shm", std::process::id()));
    let _ = std::fs::remove_file(&ring_path);
    let _ = std::fs::remove_file(&arena_path);

    {
        let bridge =
            PosixShmTensorBridge::create_shared_files(&ring_path, &arena_path, 32, 128 * 1024, true)
                .expect("create paired POSIX shm ring and arena");

        let base = bridge.ring.as_ptr() as usize;
        let head_addr = bridge.ring.head_ptr() as usize;
        let tail_addr = bridge.ring.tail_ptr() as usize;
        assert_eq!(base % 4096, 0, "mmap base must be page-aligned");
        assert_eq!(head_addr - base, CABI_SHM_HEAD_OFFSET);
        assert_eq!(tail_addr - base, CABI_SHM_TAIL_OFFSET);
        assert_eq!(head_addr % 64, 0);
        assert_eq!(tail_addr % 64, 0);

        let snap = bridge.ring.header_snapshot();
        assert_eq!(snap.magic, CABI_SHM_SPSC_MAGIC);
        assert_eq!(snap.version, CABI_SHM_SPSC_VERSION);
        assert_eq!(snap.capacity_slots, 32);
        assert_eq!(snap.slot_size, CABI_SHM_SPSC_SLOT_SIZE);
        assert_eq!(snap.mask, 31);
        assert_eq!(snap.slots_offset as usize, CABI_SHM_SPSC_HEADER_SIZE);
        assert_eq!(snap.arena_magic, CABI_ARENA_MAGIC);
        assert_eq!(snap.arena_version, CABI_ABI_VERSION);
        assert_eq!(snap.arena_shm_size, bridge.arena.capacity() as u64);
        assert_eq!(snap.ring_shm_size, 256 + 32 * 64);
        assert_ne!(snap.active_flags & CABI_SHM_FLAG_ACTIVE, 0);
        assert_ne!(snap.active_flags & CABI_SHM_FLAG_PAIRED_ARENA, 0);

        let arena_hdr = bridge.arena.header().expect("arena header");
        assert_eq!(arena_hdr.magic, CABI_ARENA_MAGIC);
        assert_eq!(arena_hdr.bump_cursor, CABI_ARENA_DATA_START);

        let slot = CabiTensorDescriptorSlot::new(
            7,
            4096,
            16,
            4,
            CABI_SHM_DTYPE_F32,
            CABI_OP_DOT_PRODUCT,
            CABI_SLOT_FLAG_HAS_ADLER32,
            123_456_789,
            0xAABB_CCDD,
            4,
            4,
            0x1122_3344_5566_7788,
        );
        let raw = slot.to_le_bytes();
        assert_eq!(raw.len(), 64);
        assert_eq!(CabiTensorDescriptorSlot::from_le_bytes(&raw).unwrap(), slot);

        assert!(matches!(
            CabiPosixShmSpscRing::required_bytes(12),
            Err(AbiError::InvalidCapacity { .. })
        ));
    }

    assert!(!ring_path.exists(), "ring_path must be unlinked on drop");
    assert!(!arena_path.exists(), "arena_path must be unlinked on drop");
}

#[test]
fn test_02_lock_free_spsc_wraparound_and_multithreaded_mmap() {
    let tmp_dir = std::env::temp_dir();
    let ring_path = tmp_dir.join(format!("hgb_test02_ring_{}.shm", std::process::id()));
    let arena_path = tmp_dir.join(format!("hgb_test02_arena_{}.shm", std::process::id()));
    let _ = std::fs::remove_file(&ring_path);
    let _ = std::fs::remove_file(&arena_path);

    // Part A: Sequential wrap-around & backpressure on 4-slot ring
    {
        let mut bridge =
            PosixShmTensorBridge::create_shared_files(&ring_path, &arena_path, 4, 256 * 1024, true)
                .expect("create small ring");
        assert!(bridge.ring.is_empty());

        for round in 0..25u64 {
            for k in 0..4u64 {
                let seq_expected = round * 4 + k;
                let vals = [seq_expected as f32, (seq_expected as f32) + 0.5, -1.25, 3.75];
                let slot = bridge
                    .enqueue_f32_tensor(&vals, 1, 4, CABI_SHM_OP_RAW_TENSOR, seq_expected, true)
                    .expect("enqueue within capacity");
                assert_eq!(slot.seq, seq_expected);
            }
            assert!(bridge.ring.is_full());
            assert_eq!(bridge.ring.available(), 4);
            assert_eq!(bridge.ring.remaining_capacity(), 0);

            let overflow = bridge.enqueue_f32_tensor(&[0.0; 4], 1, 4, 0, 0, false);
            assert!(matches!(overflow, Err(AbiError::RingFull { capacity: 4 })));

            for k in 0..4u64 {
                let seq_expected = round * 4 + k;
                let got_meta = bridge
                    .consume_f32_zero_copy(true, |slot, view| {
                        assert_eq!(slot.seq, seq_expected);
                        assert_eq!(slot.meta, seq_expected);
                        assert_eq!(view.len(), 4);
                        assert!((view[0] - (seq_expected as f32)).abs() < 1e-6);
                        assert!((view[1] - ((seq_expected as f32) + 0.5)).abs() < 1e-6);
                        Ok(slot.meta)
                    })
                    .expect("consume_f32_zero_copy");
                assert_eq!(got_meta, seq_expected);
            }
            assert!(bridge.ring.is_empty());
            assert!(matches!(bridge.ring.try_dequeue_slot(), Err(AbiError::RingEmpty)));

            bridge.arena.reset().expect("reset arena between rounds");
        }
    }

    // Part B: Concurrent multi-threaded 1-producer / 1-consumer across two MAP_SHARED views
    let total_frames = 2000u64;
    let ring_cap = 32u32;
    let mut producer =
        PosixShmTensorBridge::create_shared_files(&ring_path, &arena_path, ring_cap, 2 * 1024 * 1024, true)
            .expect("create MT producer bridge");
    let consumer = producer.attach_peer_view().expect("attach MT consumer view");

    let mut f32_slices = Vec::with_capacity(ring_cap as usize);
    let mut i8_slices = Vec::with_capacity(ring_cap as usize);
    for _ in 0..ring_cap {
        f32_slices.push(producer.arena.reserve_f32_slice(8, 64).expect("reserve f32"));
        let ptr = producer.arena.cabi_realloc(0, 0, 64, 8).expect("reserve i8");
        i8_slices.push(CabiSlice::new(ptr, 8));
    }

    let prod_handle = thread::spawn(move || {
        for seq in 0..total_frames {
            while producer.ring.remaining_capacity() == 0 {
                thread::yield_now();
            }
            let slot_idx = (seq as usize) & ((ring_cap - 1) as usize);
            if seq % 2 == 0 {
                let sl = f32_slices[slot_idx];
                {
                    let view = producer.arena.lift_f32_slice_mut(sl).expect("mut f32 view");
                    for j in 0..8 {
                        view[j] = (seq as f32) * 0.25 + (j as f32);
                    }
                }
                loop {
                    match producer.enqueue_existing_slice(
                        sl,
                        4,
                        CABI_SHM_DTYPE_F32,
                        CABI_SHM_OP_RAW_TENSOR,
                        1,
                        8,
                        seq,
                        true,
                    ) {
                        Ok(_) => break,
                        Err(AbiError::RingFull { .. }) => thread::yield_now(),
                        Err(e) => panic!("Producer enqueue error: {:?}", e),
                    }
                }
            } else {
                let sl = i8_slices[slot_idx];
                {
                    let start = sl.ptr as usize;
                    let mem = producer.arena.as_mut_slice();
                    for j in 0..8usize {
                        let v = (((seq + j as u64) % 120) as i8).wrapping_sub(60);
                        mem[start + j] = v as u8;
                    }
                }
                loop {
                    match producer.enqueue_existing_slice(
                        sl,
                        1,
                        CABI_SHM_DTYPE_I8,
                        CABI_SHM_OP_RAW_TENSOR,
                        1,
                        8,
                        seq,
                        true,
                    ) {
                        Ok(_) => break,
                        Err(AbiError::RingFull { .. }) => thread::yield_now(),
                        Err(e) => panic!("Producer i8 enqueue error: {:?}", e),
                    }
                }
            }
        }
        producer
    });

    let cons_handle = thread::spawn(move || {
        let mut received = 0u64;
        while received < total_frames {
            let (_off, slot) = match consumer.ring.peek_slot() {
                Ok(pair) => pair,
                Err(AbiError::RingEmpty) => {
                    thread::yield_now();
                    continue;
                }
                Err(e) => panic!("Consumer peek error: {:?}", e),
            };
            consumer.verify_slot_adler32(&slot).expect("Adler-32 valid");
            assert_eq!(slot.seq, received);
            assert_eq!(slot.meta, received);

            if received % 2 == 0 {
                let view = consumer.borrow_slot_f32(&slot).expect("borrow f32");
                assert_eq!(view.len(), 8);
                assert!((view[3] - ((received as f32) * 0.25 + 3.0)).abs() < 1e-5);
            } else {
                let view = consumer.borrow_slot_i8(&slot).expect("borrow i8");
                assert_eq!(view.len(), 8);
                let expected_4 = (((received + 4) % 120) as i8).wrapping_sub(60);
                assert_eq!(view[4], expected_4);
            }
            consumer.ring.commit_consume();
            received += 1;
        }
        received
    });

    let producer = prod_handle.join().expect("producer join");
    let received = cons_handle.join().expect("consumer join");
    assert_eq!(received, total_frames);
    assert!(producer.ring.is_empty());
    assert_eq!(producer.ring.load_head(), total_frames);
    assert_eq!(producer.ring.load_tail(), total_frames);
}

#[test]
fn test_03_adler32_integrity_and_bounds_validation() {
    let mut bridge = PosixShmTensorBridge::create_anonymous(16, 128 * 1024).expect("anonymous bridge");

    let f32_slot = bridge
        .enqueue_f32_tensor(&[1.0, -2.5, 4.25, 8.5], 2, 2, CABI_SHM_OP_RAW_TENSOR, 42, true)
        .expect("enqueue f32");
    assert_ne!(f32_slot.payload_adler32, 0);
    assert_ne!(f32_slot.flags & CABI_SLOT_FLAG_HAS_ADLER32, 0);
    let raw_bytes = bridge.borrow_slot_bytes(&f32_slot).expect("borrow bytes");
    assert_eq!(calculate_adler32(raw_bytes), f32_slot.payload_adler32);

    let sum = bridge
        .consume_f32_zero_copy(true, |slot, slice| {
            assert_eq!(slot.dim0, 2);
            assert_eq!(slot.dim1, 2);
            Ok(slice.iter().sum::<f32>())
        })
        .expect("valid Adler-32 consume");
    assert!((sum - 11.25).abs() < 1e-5);

    // Enqueue i8 quantized tensor and tamper one byte inside shared arena mmap
    let i8_slot = bridge
        .enqueue_i8_tensor(&[-120, -10, 0, 15, 127], 1, 5, CABI_SHM_OP_RAW_TENSOR, 99, true)
        .expect("enqueue i8");
    let tamper_off = i8_slot.arena_offset as usize + 2;
    bridge.arena.as_mut_slice()[tamper_off] ^= 0x5A;

    let err = bridge.consume_i8_zero_copy(true, |_slot, _slice| Ok(()));
    assert!(
        matches!(err, Err(AbiError::CryptographicValidationFailed { .. })),
        "Tampered mmap payload must fail Adler-32 check, got {:?}",
        err
    );
    let _ = bridge.ring.try_dequeue_slot().expect("dequeue corrupted slot");

    let oob_slot = CabiTensorDescriptorSlot::new(
        0,
        (bridge.arena.capacity() - 4) as u32,
        16,
        4,
        CABI_SHM_DTYPE_F32,
        0,
        0,
        1,
        0,
        0,
        0,
        0,
    );
    assert!(matches!(
        bridge.validate_slot_arena_range(&oob_slot),
        Err(AbiError::OutOfBounds { .. })
    ));

    let unaligned_slot = CabiTensorDescriptorSlot::new(
        0,
        CABI_ARENA_DATA_START + 1,
        4,
        4,
        CABI_SHM_DTYPE_F32,
        0,
        0,
        1,
        0,
        0,
        0,
        0,
    );
    assert!(matches!(
        bridge.validate_slot_arena_range(&unaligned_slot),
        Err(AbiError::AlignmentFault { required_alignment: 4, .. })
    ));
}

#[test]
fn test_04_wasmtime_zero_copy_shm_dispatcher() {
    let mut bridge = PosixShmTensorBridge::create_anonymous(16, 256 * 1024).expect("bridge");
    let mut wasm = WasmZeroCopyShmDispatcher::new(10_000_000).expect("instantiate WasmZeroCopyShmDispatcher");

    let a = [1.0f32, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0];
    let b = [0.5f32, 1.5, 2.5, 3.5, 4.5, 5.5, 6.5, 7.5];
    let expected_dot: f32 = a.iter().zip(b.iter()).map(|(x, y)| x * y).sum();
    let expected_energy: f32 = a.iter().map(|x| x * x).sum();
    let expected_sum_a: f32 = a.iter().sum();

    let a_slice = bridge.arena.lower_f32_slice(&a, 64).expect("lower a");
    let b_slice = bridge.arena.lower_f32_slice(&b, 64).expect("lower b");

    let wasm_sum = wasm
        .accumulate_arena_f32_via_wasm(&bridge.ring, &bridge.arena, a_slice.ptr, a_slice.len)
        .expect("accumulate_arena_f32_via_wasm");
    assert!((wasm_sum - expected_sum_a).abs() < 1e-4);

    let wasm_dot = wasm
        .dot_pair_via_wasm(&bridge.ring, &bridge.arena, a_slice.ptr, b_slice.ptr, a_slice.len)
        .expect("dot_pair_via_wasm");
    assert!((wasm_dot - expected_dot).abs() < 1e-4);

    let slot_pair = bridge
        .enqueue_existing_slice(
            a_slice,
            4,
            CABI_SHM_DTYPE_F32,
            CABI_OP_DOT_PRODUCT,
            1,
            8,
            b_slice.ptr as u64,
            true,
        )
        .expect("enqueue dot pair slot");
    let slot_pair_offset = bridge.ring.slot_byte_offset(slot_pair.seq) as u32;

    let direct_slot_dot = wasm
        .dispatch_slot_f32_dot(
            &bridge.ring,
            &bridge.arena,
            slot_pair_offset,
            slot_pair.arena_offset,
            slot_pair.elem_count,
        )
        .expect("dispatch_slot_f32_dot");
    assert!((direct_slot_dot - expected_dot).abs() < 1e-4);

    let _slot_energy = bridge
        .enqueue_f32_tensor(&a, 1, 8, CABI_SHM_OP_RAW_TENSOR, 0, true)
        .expect("enqueue energy slot");

    let (drained_count, drained_total) = wasm
        .drain_ring_f32_dot_via_wasm(&bridge.ring, &bridge.arena, 16)
        .expect("drain_ring_f32_dot_via_wasm");
    assert_eq!(drained_count, 2);
    assert!(
        (drained_total - (expected_dot + expected_energy)).abs() < 1e-3,
        "expected {}, got {}",
        expected_dot + expected_energy,
        drained_total
    );
    assert!(bridge.ring.is_empty());

    let (last_off, last_len, total_consumed) = wasm.last_dispatched_slice().expect("last slice");
    assert_eq!(last_len, 8);
    assert!(last_off >= CABI_ARENA_DATA_START);
    assert_eq!(total_consumed, 3);

    // Tampered arena payload must trap inside Wasmtime Adler-32 check
    let bad_slot = bridge
        .enqueue_f32_tensor(&[1.0, 2.0, 3.0, 4.0], 1, 4, CABI_SHM_OP_RAW_TENSOR, 0, true)
        .expect("enqueue bad_slot");
    bridge.arena.as_mut_slice()[bad_slot.arena_offset as usize] ^= 0xFF;
    let trap_err = wasm.drain_ring_f32_dot_via_wasm(&bridge.ring, &bridge.arena, 4);
    assert!(
        matches!(trap_err, Err(AbiError::ExecutionTrapped { .. })),
        "Expected Wasmtime trap on Adler-32 mismatch, got {:?}",
        trap_err
    );

    assert!(matches!(
        wasm.dispatch_slot_f32_dot(&bridge.ring, &bridge.arena, 0, bridge.arena.capacity() as u32, 4),
        Err(AbiError::ExecutionTrapped { .. })
    ));
    let mut low_fuel = WasmZeroCopyShmDispatcher::new(15).expect("low fuel");
    assert!(matches!(
        low_fuel.accumulate_arena_f32_via_wasm(&bridge.ring, &bridge.arena, a_slice.ptr, 8),
        Err(AbiError::ExecutionTrapped { .. })
    ));
}

#[test]
fn test_05_cross_process_rust_python_shm_parity() {
    let tmp_dir = std::env::temp_dir();
    let ring_path = tmp_dir.join(format!("hgb_cross_ring_{}.shm", std::process::id()));
    let arena_path = tmp_dir.join(format!("hgb_cross_arena_{}.shm", std::process::id()));
    let _ = std::fs::remove_file(&ring_path);
    let _ = std::fs::remove_file(&arena_path);

    let mut bridge =
        PosixShmTensorBridge::create_shared_files(&ring_path, &arena_path, 16, 256 * 1024, true)
            .expect("create shared files");

    let f32_input = [1.25f32, -3.5, 7.75, 0.5, 42.0, -9.0];
    let i8_input = [-127i8, -42, 0, 19, 126];
    let s0 = bridge
        .enqueue_f32_tensor(&f32_input, 2, 3, CABI_SHM_OP_RAW_TENSOR, 0xCAFE_0001, true)
        .expect("enqueue rust f32");
    let s1 = bridge
        .enqueue_i8_tensor(&i8_input, 1, 5, CABI_SHM_OP_RAW_TENSOR, 0xCAFE_0002, true)
        .expect("enqueue rust i8");

    let py_dir = repo_root().join("skills").join("observability-otel");
    let py_script = format!(
        r#"
import sys
sys.path.insert(0, {py_dir:?})
from component_model_cabi import (
    CABI_ARENA_MAGIC,
    CABI_SHM_DTYPE_F32,
    CABI_SHM_DTYPE_I8,
    CABI_SHM_SPSC_MAGIC,
    PosixShmTensorBridge,
)

with PosixShmTensorBridge({ring_path:?}, {arena_path:?}, attach=True) as py_bridge:
    hdr = py_bridge.ring.read_header()
    assert hdr.magic == CABI_SHM_SPSC_MAGIC
    assert hdr.arena_magic == CABI_ARENA_MAGIC
    assert hdr.head == 0 and hdr.tail == 2

    with py_bridge.consume_tensor_view(verify_adler32=True) as item0:
        assert item0 is not None
        slot0, mv0 = item0
        assert slot0.seq == 0 and slot0.arena_offset == {s0_off}
        assert slot0.dtype_tag == CABI_SHM_DTYPE_F32 and mv0.format == "f"
        vals0 = list(mv0)
        assert abs(vals0[0] - 1.25) < 1e-6 and abs(vals0[4] - 42.0) < 1e-6

    with py_bridge.consume_tensor_view(verify_adler32=True) as item1:
        assert item1 is not None
        slot1, mv1 = item1
        assert slot1.seq == 1 and slot1.arena_offset == {s1_off}
        assert slot1.dtype_tag == CABI_SHM_DTYPE_I8 and mv1.format == "b"
        assert list(mv1) == [-127, -42, 0, 19, 126]

    py_bridge.enqueue_f32_tensor([9.5, -4.25, 11.0, 2.5], dim0=1, dim1=4, meta=0xBEEF0003)
    py_bridge.enqueue_i8_tensor([-64, 0, 17, 127], dim0=1, dim1=4, meta=0xBEEF0004)
"#,
        py_dir = py_dir.to_string_lossy(),
        ring_path = ring_path.to_string_lossy(),
        arena_path = arena_path.to_string_lossy(),
        s0_off = s0.arena_offset,
        s1_off = s1.arena_offset,
    );

    let out = Command::new("python3")
        .arg("-c")
        .arg(&py_script)
        .output()
        .expect("spawn python3 for POSIX shm parity check");
    assert!(
        out.status.success(),
        "Python shm parity process failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    assert_eq!(bridge.ring.load_head(), 2);
    assert_eq!(bridge.ring.load_tail(), 4);

    let py_f32 = bridge
        .consume_f32_zero_copy(true, |slot, view| {
            assert_eq!(slot.seq, 2);
            assert_eq!(slot.meta, 0xBEEF_0003);
            Ok(view.to_vec())
        })
        .expect("Rust consume Python f32 slot");
    assert_eq!(py_f32, vec![9.5f32, -4.25, 11.0, 2.5]);

    let py_i8 = bridge
        .consume_i8_zero_copy(true, |slot, view| {
            assert_eq!(slot.seq, 3);
            assert_eq!(slot.meta, 0xBEEF_0004);
            Ok(view.to_vec())
        })
        .expect("Rust consume Python i8 slot");
    assert_eq!(py_i8, vec![-64i8, 0, 17, 127]);
    assert!(bridge.ring.is_empty());
    assert!(matches!(bridge.ring.try_dequeue_slot(), Err(AbiError::RingEmpty)));
}

#[test]
fn test_06_throughput_benchmark_zerocopy_shm_spsc_vs_json_copy() {
    let dim = 128usize;
    let iterations = 2000u64;
    let payload: Vec<f32> = (0..dim).map(|i| ((i as f32) * 0.03).sin()).collect();

    let t0 = Instant::now();
    let mut json_acc = 0.0f64;
    for seq in 0..iterations {
        let msg = JsonTensorMessage {
            seq,
            dim0: 1,
            dim1: dim as u32,
            data: payload.clone(),
        };
        let encoded = serde_json::to_vec(&msg).expect("json encode");
        let decoded: JsonTensorMessage = serde_json::from_slice(&encoded).expect("json decode");
        json_acc += decoded.data[0] as f64 + decoded.data[dim - 1] as f64;
    }
    let json_elapsed = t0.elapsed();

    let mut bridge = PosixShmTensorBridge::create_anonymous(64, 512 * 1024).expect("bench bridge");
    let pre_slice = bridge.arena.lower_f32_slice(&payload, 64).expect("pre_slice");

    let t1 = Instant::now();
    let mut shm_acc = 0.0f64;
    for seq in 0..iterations {
        {
            let mut_view = bridge.arena.lift_f32_slice_mut(pre_slice).expect("mut view");
            mut_view[0] = payload[0];
        }
        bridge
            .enqueue_existing_slice(
                pre_slice,
                4,
                CABI_SHM_DTYPE_F32,
                CABI_SHM_OP_RAW_TENSOR,
                1,
                dim as u32,
                seq,
                false,
            )
            .expect("enqueue");
        shm_acc += bridge
            .consume_f32_zero_copy(false, |_slot, slice| {
                Ok(slice[0] as f64 + slice[dim - 1] as f64)
            })
            .expect("consume");
    }
    let shm_elapsed = t1.elapsed();

    assert!((json_acc - shm_acc).abs() < 1e-3);
    let json_us = (json_elapsed.as_secs_f64() / iterations as f64) * 1e6;
    let shm_us = (shm_elapsed.as_secs_f64() / iterations as f64) * 1e6;
    let speedup = json_us / shm_us.max(1e-9);
    println!(
        "\n[RUST-SHM-BENCH] JSON+Copy: {:.2} us/op | POSIX SHM SPSC Zero-Copy: {:.2} us/op (speedup: {:.2}x)",
        json_us, shm_us, speedup
    );
    assert!(
        shm_elapsed < json_elapsed,
        "Zero-copy POSIX SHM SPSC ({:?}) must beat JSON copy ({:?})",
        shm_elapsed,
        json_elapsed
    );
}

#[test]
fn test_07_rust_python_env_shm_interop() {
    let ring_env = std::env::var_os("HGB_SHM_VERIFY_RING_PATH");
    let arena_env = std::env::var_os("HGB_SHM_VERIFY_ARENA_PATH");

    println!(
        "RUST_LAYOUT:header={},slot={},head={},tail={},active={}",
        std::mem::size_of::<CabiPosixShmRingHeader>(),
        std::mem::size_of::<CabiTensorDescriptorSlot>(),
        CABI_SHM_HEAD_OFFSET,
        CABI_SHM_TAIL_OFFSET,
        CABI_SHM_ACTIVE_FLAGS_OFFSET
    );

    if let (Some(ring_path), Some(arena_path)) = (ring_env, arena_env) {
        let mut bridge = PosixShmTensorBridge::attach_shared_files(&ring_path, &arena_path)
            .expect("Rust attach to Python-created POSIX shm files");
        let snap = bridge.ring.header_snapshot();
        assert_eq!(snap.magic, CABI_SHM_SPSC_MAGIC);
        assert_eq!(snap.version, CABI_SHM_SPSC_VERSION);
        assert_eq!(snap.slot_size, 64);

        let mut drained = 0u32;
        while let Ok((_off, slot)) = bridge.ring.peek_slot() {
            bridge.verify_slot_adler32(&slot).expect("Adler-32 parity");
            if slot.dtype_tag == CABI_SHM_DTYPE_F32 {
                let s = bridge.borrow_slot_f32(&slot).expect("borrow f32");
                assert!(!s.is_empty());
            } else if slot.dtype_tag == CABI_SHM_DTYPE_I8 {
                let s = bridge.borrow_slot_i8(&slot).expect("borrow i8");
                assert!(!s.is_empty());
            }
            bridge.ring.commit_consume();
            drained += 1;
        }
        assert!(drained >= 1, "Expected Python to enqueue >= 1 slot");

        let r_f32 = bridge
            .enqueue_f32_tensor(
                &[3.14159f32, -2.71828, 1.41421, 99.5],
                2,
                2,
                CABI_SHM_OP_RAW_TENSOR,
                0xABCD_0001,
                true,
            )
            .expect("enqueue rust f32 response");
        let r_i8 = bridge
            .enqueue_i8_tensor(
                &[-100i8, -1, 0, 64, 125],
                1,
                5,
                CABI_SHM_OP_RAW_TENSOR,
                0xABCD_0002,
                true,
            )
            .expect("enqueue rust i8 response");
        println!(
            "RUST_ENQUEUED:drained={},f32_seq={},f32_off={},i8_seq={},i8_off={}",
            drained, r_f32.seq, r_f32.arena_offset, r_i8.seq, r_i8.arena_offset
        );
    } else {
        let tmp_dir = std::env::temp_dir();
        let rp = tmp_dir.join(format!("hgb_test07_ring_{}.shm", std::process::id()));
        let ap = tmp_dir.join(format!("hgb_test07_arena_{}.shm", std::process::id()));
        let _ = std::fs::remove_file(&rp);
        let _ = std::fs::remove_file(&ap);

        let mut creator =
            PosixShmTensorBridge::create_shared_files(&rp, &ap, 8, 64 * 1024, true).expect("create");
        let attached = PosixShmTensorBridge::attach_shared_files(&rp, &ap).expect("attach");
        creator
            .enqueue_f32_tensor(&[1.0, 2.0, 3.0], 1, 3, CABI_SHM_OP_RAW_TENSOR, 77, true)
            .expect("enqueue");
        let got = attached
            .consume_f32_zero_copy(true, |s, v| Ok((s.meta, v.to_vec())))
            .expect("consume");
        assert_eq!(got, (77, vec![1.0, 2.0, 3.0]));
    }
}
