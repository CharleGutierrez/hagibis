//! # Integration Test: Zero-Copy Canonical ABI <-> Mojo Tensor FFI Buffers
//!
//! Pillar 3 end-to-end verification (100% real execution, zero mocks/fakes):
//! 1. Live dynamic binding of `hgb_mojo_canonical_abi_cosine_zero_copy`,
//!    `hgb_mojo_canonical_abi_batch_dot_zero_copy`, and
//!    `hgb_mojo_canonical_abi_eval_i8_zero_copy` from `libhgb_mojo_npu.so`.
//! 2. WASM linear memory `ZeroCopyFfiTensorSlab` -> `HgbCanonicalTensorView` borrow/release
//!    with 64-byte pointer alignment, atomic generation fencing, and zero byte copies
//!    (pointer address equality across WASM buffer -> View -> Mojo SIMD execution receipt).
//! 3. Invalid magic, unaligned pointer, and borrow conflict rejection (`AbiError` / `NpuRouterError`
//!    + raw Mojo C-ABI negative error codes).
//! 4. End-to-end WASM Canonical ABI INT8 weight compilation & Top-1 evaluation parity.
//! 5. Sub-microsecond zero-copy Mojo SIMD cosine similarity latency verification.

use std::ffi::CString;
use std::time::Instant;

use hgb_npu_router::{
    MojoNpuAcceleratorBridge, NpuRouterError,
};
use hgb_wasm_kernel::{
    AbiError, HgbCanonicalInt8TensorView, HgbCanonicalTensorView, ZeroCopyFfiInt8Slab,
    ZeroCopyFfiTensorSlab, CANONICAL_ABI_HEADER_MAGIC, CANONICAL_ALIGNMENT_DEFAULT,
    CANONICAL_TENSOR_FLAG_ALIGNED_64,
};

#[repr(align(64))]
struct AlignedWasmLinearMemory<const N: usize>([u8; N]);

#[inline(always)]
fn align_up_64(n: usize) -> usize {
    (n + 63) & !63
}

#[test]
fn test_live_mojo_canonical_abi_ffi_symbols_bound() {
    let bridge = MojoNpuAcceleratorBridge::discover();
    assert!(
        bridge.is_accelerated(),
        "Expected live libhgb_mojo_npu.so to be discovered and loaded"
    );
    assert!(
        bridge.has_zero_copy_canonical_ffi(),
        "Expected zero-copy Canonical ABI FFI symbols to be bound from {:?}",
        bridge.loaded_path()
    );
    println!(
        "✔ [MOJO-CANONICAL-FFI] Loaded {:?} (version={})",
        bridge.loaded_path(),
        bridge.version()
    );
}

#[test]
fn test_zero_copy_wasm_linear_memory_to_mojo_cosine_provenance() {
    let bridge = MojoNpuAcceleratorBridge::discover();
    let fallback = MojoNpuAcceleratorBridge::fallback_only();
    assert!(bridge.has_zero_copy_canonical_ffi());

    for &dim in &[128usize, 512, 1536] {
        // Single 64-byte aligned WASM linear memory page slab containing both vectors
        let mut wasm_linear_mem = AlignedWasmLinearMemory([0u8; 32768]);
        let base_addr = wasm_linear_mem.0.as_ptr() as usize;
        assert_eq!(base_addr % 64, 0);

        let offset_a = 64usize;
        let offset_b = align_up_64(offset_a + dim * 4 + 64);

        let ptr_a_expected = unsafe { wasm_linear_mem.0.as_ptr().add(offset_a) as usize };
        let ptr_b_expected = unsafe { wasm_linear_mem.0.as_ptr().add(offset_b) as usize };

        let slab_a = ZeroCopyFfiTensorSlab::from_wasm_linear_slice(
            &mut wasm_linear_mem.0,
            offset_a,
            1,
            dim,
        )
        .expect("map slab_a in wasm linear memory");

        let slab_b = ZeroCopyFfiTensorSlab::from_wasm_linear_slice(
            &mut wasm_linear_mem.0,
            offset_b,
            1,
            dim,
        )
        .expect("map slab_b in wasm linear memory");

        assert_eq!(slab_a.ptr() as usize, ptr_a_expected);
        assert_eq!(slab_b.ptr() as usize, ptr_b_expected);
        assert_eq!((slab_a.ptr() as usize) % CANONICAL_ALIGNMENT_DEFAULT, 0);
        assert_eq!((slab_b.ptr() as usize) % CANONICAL_ALIGNMENT_DEFAULT, 0);

        // In-place WASM memory write via pin_view_mut + borrow conflict guard + release fence
        {
            let mut guard_a = slab_a.pin_view_mut().expect("pin slab_a mut");
            assert!(matches!(slab_a.as_f32_view(), Err(AbiError::BorrowConflict { .. })));
            for (i, slot) in guard_a.as_mut_slice().iter_mut().enumerate() {
                *slot = ((i as f32) * 0.13 + 0.5).sin();
            }
            let gen_a = slab_a.release(guard_a);
            assert_eq!(gen_a, 2);

            let mut guard_b = slab_b.borrow_mut().expect("borrow slab_b mut");
            for (i, slot) in guard_b.as_mut_slice().iter_mut().enumerate() {
                *slot = ((i as f32) * 0.13 + 0.65).sin();
            }
            let gen_b = slab_b.release(guard_b);
            assert_eq!(gen_b, 2);
        }

        let view_a: HgbCanonicalTensorView = slab_a.as_f32_view().expect("borrow view_a");
        let view_b: HgbCanonicalTensorView = slab_b.as_f32_view().expect("borrow view_b");
        assert_eq!(view_a.ptr as usize, ptr_a_expected);
        assert_eq!(view_b.ptr as usize, ptr_b_expected);
        assert_eq!(view_a.generation, 2);
        assert_eq!(view_b.generation, 2);
        assert!(unsafe { view_a.verify_blake3_prefix().unwrap() });
        assert!(unsafe { view_b.verify_blake3_prefix().unwrap() });

        let receipt = bridge
            .cosine_canonical_zero_copy(&view_a, &view_b)
            .expect("Mojo zero-copy cosine");
        let fallback_receipt = fallback
            .cosine_canonical_zero_copy(&view_a, &view_b)
            .expect("Rust fallback zero-copy cosine");

        assert!(receipt.executed_with_mojo);
        assert!(!fallback_receipt.executed_with_mojo);
        assert_eq!(receipt.intermediate_heap_copies, 0);
        assert!(receipt.alignment_verified_64b);
        assert_eq!(receipt.magic_validated, CANONICAL_ABI_HEADER_MAGIC);
        assert_eq!(receipt.a_ptr_addr, ptr_a_expected);
        assert_eq!(receipt.b_ptr_addr, ptr_b_expected);
        assert_eq!(receipt.a_generation, 2);
        assert_eq!(receipt.b_generation, 2);
        assert_eq!(receipt.a_blake3_prefix, view_a.blake3_prefix);
        assert_eq!(receipt.b_blake3_prefix, view_b.blake3_prefix);
        assert!(
            (receipt.score - fallback_receipt.score).abs() < 1e-5,
            "Mojo vs fallback score mismatch at dim={}: {} vs {}",
            dim,
            receipt.score,
            fallback_receipt.score
        );
    }
}

#[test]
fn test_zero_copy_canonical_batch_dot_in_place_output() {
    let bridge = MojoNpuAcceleratorBridge::discover();
    let fallback = MojoNpuAcceleratorBridge::fallback_only();
    assert!(bridge.has_zero_copy_canonical_ffi());

    let rows = 16usize;
    let dim = 128usize;

    let mut q_slab = ZeroCopyFfiTensorSlab::alloc_aligned_f32(1, dim).unwrap();
    let mut m_slab = ZeroCopyFfiTensorSlab::alloc_aligned_f32(rows, dim).unwrap();
    let mut out_slab = ZeroCopyFfiTensorSlab::alloc_aligned_f32(rows, 1).unwrap();

    let q_data: Vec<f32> = (0..dim).map(|j| ((j as f32) * 0.05).cos()).collect();
    let m_data: Vec<f32> = (0..rows * dim)
        .map(|idx| (((idx / dim) as f32) * 0.2 + ((idx % dim) as f32) * 0.03).sin())
        .collect();
    q_slab.write_f32_in_place(&q_data).unwrap();
    m_slab.write_f32_in_place(&m_data).unwrap();

    let q_view = q_slab.as_f32_view().unwrap();
    let m_view = m_slab.as_f32_view().unwrap();
    let mut out_view = out_slab.as_mut_f32_view().unwrap();
    let out_addr_expected = out_slab.ptr() as usize;

    let receipt = bridge
        .batch_dot_canonical_zero_copy(&q_view, &m_view, &mut out_view)
        .expect("Mojo batch_dot_canonical_zero_copy");

    assert!(receipt.executed_with_mojo);
    assert_eq!(receipt.intermediate_heap_copies, 0);
    assert!(receipt.alignment_verified_64b);
    assert_eq!(receipt.rows, rows);
    assert_eq!(receipt.dim, dim);
    assert_eq!(receipt.query_ptr_addr, q_slab.ptr() as usize);
    assert_eq!(receipt.matrix_ptr_addr, m_slab.ptr() as usize);
    assert_eq!(receipt.out_dots_ptr_addr, out_addr_expected);

    let mojo_dots = out_slab.as_slice().unwrap().to_vec();

    // Compare against fallback writing into an independent aligned slab
    let mut out_fb_slab = ZeroCopyFfiTensorSlab::alloc_aligned_f32(rows, 1).unwrap();
    let mut out_fb_view = out_fb_slab.as_mut_f32_view().unwrap();
    let fb_receipt = fallback
        .batch_dot_canonical_zero_copy(&q_view, &m_view, &mut out_fb_view)
        .expect("Fallback batch_dot");
    assert!(!fb_receipt.executed_with_mojo);
    let fb_dots = out_fb_slab.as_slice().unwrap();

    for r in 0..rows {
        assert!(
            (mojo_dots[r] - fb_dots[r]).abs() < 1e-4,
            "Batch dot row {} mismatch: {} vs {}",
            r,
            mojo_dots[r],
            fb_dots[r]
        );
    }
}

#[test]
fn test_zero_copy_canonical_invalid_magic_and_alignment_rejection() {
    let bridge = MojoNpuAcceleratorBridge::discover();
    assert!(bridge.has_zero_copy_canonical_ffi());

    let mut wasm_mem = AlignedWasmLinearMemory([0u8; 4096]);
    // Unaligned offset (4 bytes instead of 64)
    let unaligned_slab_err = ZeroCopyFfiTensorSlab::from_wasm_linear_slice(
        &mut wasm_mem.0,
        4,
        1,
        64,
    );
    assert!(matches!(
        unaligned_slab_err,
        Err(AbiError::AlignmentFault {
            required_alignment: 64,
            ..
        })
    ));

    let slab_a = ZeroCopyFfiTensorSlab::alloc_aligned_f32(1, 64).unwrap();
    let slab_b = ZeroCopyFfiTensorSlab::alloc_aligned_f32(1, 64).unwrap();

    // 1. Corrupt Canonical ABI magic
    let mut bad_magic_a = slab_a.as_f32_view().unwrap();
    let good_b = slab_b.as_f32_view().unwrap();
    bad_magic_a.magic = 0xDEAD_BEEF_0000_0001;
    assert!(matches!(
        bad_magic_a.validate(),
        Err(AbiError::InvalidMagic { .. })
    ));
    let err = bridge.cosine_canonical_zero_copy(&bad_magic_a, &good_b);
    assert!(
        matches!(err, Err(NpuRouterError::InvalidPayload(ref msg)) if msg.contains("magic")),
        "Expected invalid magic rejection, got: {:?}",
        err
    );

    // 2. Corrupt alignment on view pointer
    let mut unaligned_view = slab_a.as_f32_view().unwrap();
    unaligned_view.ptr = unsafe { unaligned_view.ptr.add(1) };
    let align_err = bridge.cosine_canonical_zero_copy(&unaligned_view, &good_b);
    assert!(
        matches!(align_err, Err(NpuRouterError::InvalidPayload(ref msg)) if msg.contains("alignment")),
        "Expected alignment rejection, got: {:?}",
        align_err
    );

    // 3. Direct C-ABI verification against live libhgb_mojo_npu.so negative error codes
    let lib_path = bridge.loaded_path().expect("mojo lib path");
    let c_path = CString::new(lib_path.to_string_lossy().as_ref()).unwrap();
    unsafe {
        let handle = libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
        assert!(!handle.is_null());

        type CosineFn =
            unsafe extern "C" fn(u64, *const f32, *const f32, usize, *mut f32) -> libc::c_int;
        type EvalI8Fn = unsafe extern "C" fn(
            u64,
            *const f32,
            *const i8,
            *const f32,
            usize,
            usize,
            *mut i32,
            *mut f32,
        ) -> libc::c_int;

        let cos_sym = libc::dlsym(
            handle,
            b"hgb_mojo_canonical_abi_cosine_zero_copy\0".as_ptr() as *const libc::c_char,
        );
        assert!(!cos_sym.is_null());
        let cos_fn: CosineFn = std::mem::transmute(cos_sym);

        let mut out_score = 0.0f32;
        // Bad magic -> -1
        assert_eq!(cos_fn(0xBAD_BAD, slab_a.ptr(), slab_b.ptr(), 64, &mut out_score), -1);
        // Null ptr -> -2
        assert_eq!(
            cos_fn(CANONICAL_ABI_HEADER_MAGIC, std::ptr::null(), slab_b.ptr(), 64, &mut out_score),
            -2
        );
        // Invalid dim -> -3
        assert_eq!(
            cos_fn(CANONICAL_ABI_HEADER_MAGIC, slab_a.ptr(), slab_b.ptr(), 0, &mut out_score),
            -3
        );
        // Unaligned ptr -> -4
        assert_eq!(
            cos_fn(CANONICAL_ABI_HEADER_MAGIC, slab_a.ptr().add(1), slab_b.ptr(), 64, &mut out_score),
            -4
        );

        let eval_sym = libc::dlsym(
            handle,
            b"hgb_mojo_canonical_abi_eval_i8_zero_copy\0".as_ptr() as *const libc::c_char,
        );
        assert!(!eval_sym.is_null());
        let eval_fn: EvalI8Fn = std::mem::transmute(eval_sym);

        let i8_slab = ZeroCopyFfiInt8Slab::alloc_aligned_i8(4, 64).unwrap();
        let mut best_idx = -1i32;
        let mut best_score = 0.0f32;
        assert_eq!(
            eval_fn(
                0xBAD_0001,
                slab_a.ptr(),
                i8_slab.weights_ptr(),
                i8_slab.scales_ptr(),
                4,
                64,
                &mut best_idx,
                &mut best_score
            ),
            -1
        );
        assert_eq!(
            eval_fn(
                CANONICAL_ABI_HEADER_MAGIC,
                slab_a.ptr(),
                i8_slab.weights_ptr().add(1),
                i8_slab.scales_ptr(),
                4,
                64,
                &mut best_idx,
                &mut best_score
            ),
            -4
        );
        libc::dlclose(handle);
    }

    // 4. Invalid INT8 view magic rejected before FFI
    let i8_slab = ZeroCopyFfiInt8Slab::alloc_aligned_i8(2, 64).unwrap();
    let mut bad_i8_view: HgbCanonicalInt8TensorView = i8_slab.as_i8_view().unwrap();
    bad_i8_view.magic = 0x1234_5678;
    let ids = vec!["p0".to_string(), "p1".to_string()];
    let i8_err = bridge.eval_i8_canonical_zero_copy(&good_b, &bad_i8_view, &ids);
    assert!(matches!(i8_err, Err(NpuRouterError::InvalidPayload(_))));
}

#[test]
fn test_zero_copy_wasm_int8_canonical_eval_top1_and_large_dim() {
    let bridge = MojoNpuAcceleratorBridge::discover();
    let fallback = MojoNpuAcceleratorBridge::fallback_only();
    assert!(bridge.has_zero_copy_canonical_ffi());

    for &(num_patterns, dim) in &[(256usize, 128usize), (16usize, 2560usize)] {
        let emb_bytes = align_up_64(num_patterns * dim * 4);
        let q_bytes = align_up_64(dim * 4);
        let w_bytes = align_up_64(num_patterns * dim);
        let s_bytes = align_up_64(num_patterns * 4);

        let total_mem_bytes = 64 + emb_bytes + 64 + q_bytes + 64 + w_bytes + 64 + s_bytes + 64;
        let mut mem = vec![0u8; total_mem_bytes + 64];
        let raw_base = mem.as_ptr() as usize;
        let aligned_start = (64 - (raw_base % 64)) % 64;

        let emb_off = aligned_start;
        let q_off = emb_off + emb_bytes + 64;
        let w_off = q_off + q_bytes + 64;
        let s_off = w_off + w_bytes + 64;

        let emb_slab = ZeroCopyFfiTensorSlab::from_wasm_linear_slice(
            &mut mem,
            emb_off,
            num_patterns,
            dim,
        )
        .expect("emb_slab");
        let q_slab = ZeroCopyFfiTensorSlab::from_wasm_linear_slice(
            &mut mem,
            q_off,
            1,
            dim,
        )
        .expect("q_slab");
        let i8_slab = ZeroCopyFfiInt8Slab::from_wasm_linear_slice(
            &mut mem,
            w_off,
            s_off,
            num_patterns,
            dim,
        )
        .expect("i8_slab");

        let pattern_ids: Vec<String> = (0..num_patterns)
            .map(|r| format!("wasm_canonical_pat::{:04}", r))
            .collect();

        // Populate embeddings directly into WASM linear memory
        {
            let mut emb_guard = emb_slab.pin_view_mut().unwrap();
            let dst = emb_guard.as_mut_slice();
            for r in 0..num_patterns {
                for j in 0..dim {
                    dst[r * dim + j] =
                        ((r as f32 + 1.0) * 0.21 + (j as f32) * 0.073).sin()
                            + 0.3 * (((r * 3 + j) as f32) * 0.11).cos();
                }
            }
            let _ = emb_slab.release(emb_guard);
        }

        let target_idx = if num_patterns > 100 { 137 } else { 11 };
        {
            let emb_ro = emb_slab.as_slice().unwrap();
            let mut q_guard = q_slab.pin_view_mut().unwrap();
            let q_dst = q_guard.as_mut_slice();
            for j in 0..dim {
                q_dst[j] = emb_ro[target_idx * dim + j] + ((j as f32) * 0.31).sin() * 0.015;
            }
            let _ = q_slab.release(q_guard);
        }

        let emb_view = emb_slab.as_f32_view().unwrap();
        let compiled_gen = bridge
            .compile_ast_weights_into_canonical_slab(&emb_view, &i8_slab)
            .expect("compile directly into WASM INT8 slab");
        assert_eq!(compiled_gen, 2);

        let q_view = q_slab.as_f32_view().unwrap();
        let i8_view = i8_slab.as_i8_view().unwrap();
        assert!((i8_view.flags & CANONICAL_TENSOR_FLAG_ALIGNED_64) != 0);

        let mojo_eval = bridge
            .eval_i8_canonical_zero_copy(&q_view, &i8_view, &pattern_ids)
            .expect("Mojo eval_i8_canonical_zero_copy");
        let rust_eval = fallback
            .eval_i8_canonical_zero_copy(&q_view, &i8_view, &pattern_ids)
            .expect("Fallback eval_i8_canonical_zero_copy");

        assert!(mojo_eval.executed_with_mojo);
        assert!(!rust_eval.executed_with_mojo);
        assert_eq!(mojo_eval.intermediate_heap_copies, 0);
        assert_eq!(mojo_eval.best_index, target_idx);
        assert_eq!(mojo_eval.best_pattern_id, pattern_ids[target_idx]);
        assert_eq!(mojo_eval.best_index, rust_eval.best_index);
        assert_eq!(mojo_eval.best_score.to_bits(), rust_eval.best_score.to_bits());
        assert_eq!(mojo_eval.query_ptr_addr, q_slab.ptr() as usize);
        assert_eq!(mojo_eval.weights_i8_ptr_addr, i8_slab.weights_ptr() as usize);
        assert_eq!(mojo_eval.scales_ptr_addr, i8_slab.scales_ptr() as usize);

        println!(
            "✔ [INT8-CANONICAL-EVAL] {}x{}-D top-1={} (idx={}, score={:.6}, mojo_latency={} ns)",
            num_patterns,
            dim,
            mojo_eval.best_pattern_id,
            mojo_eval.best_index,
            mojo_eval.best_score,
            mojo_eval.latency_ns
        );
    }
}

#[test]
fn test_zero_copy_canonical_mojo_sub_microsecond_latency_benchmark() {
    let bridge = MojoNpuAcceleratorBridge::discover();
    assert!(bridge.has_zero_copy_canonical_ffi());

    let dim = 512usize;
    let mut slab_a = ZeroCopyFfiTensorSlab::alloc_aligned_f32(1, dim).unwrap();
    let mut slab_b = ZeroCopyFfiTensorSlab::alloc_aligned_f32(1, dim).unwrap();

    let vec_a: Vec<f32> = (0..dim).map(|i| ((i as f32) * 0.031 + 0.1).sin()).collect();
    let vec_b: Vec<f32> = (0..dim).map(|i| ((i as f32) * 0.031 + 0.2).sin()).collect();
    slab_a.write_f32_in_place(&vec_a).unwrap();
    slab_b.write_f32_in_place(&vec_b).unwrap();

    let view_a = slab_a.as_f32_view().unwrap();
    let view_b = slab_b.as_f32_view().unwrap();

    // Warmup
    for _ in 0..500 {
        let r = bridge.cosine_canonical_zero_copy(&view_a, &view_b).unwrap();
        std::hint::black_box(r.score);
    }

    let iters = 20_000usize;
    let start = Instant::now();
    let mut acc_score = 0.0f32;
    for _ in 0..iters {
        let r = bridge.cosine_canonical_zero_copy(&view_a, &view_b).unwrap();
        acc_score += r.score;
    }
    let elapsed_ns = start.elapsed().as_nanos() as f64;
    let avg_ns = elapsed_ns / (iters as f64);
    std::hint::black_box(acc_score);

    println!(
        "⚡ [BENCH-ZERO-COPY-MOJO] 512-D Canonical ABI Cosine FFI: {:.1} ns/call ({:.3} µs, {} iters)",
        avg_ns,
        avg_ns / 1000.0,
        iters
    );
    assert!(
        avg_ns < 1000.0,
        "Expected sub-microsecond (< 1,000 ns) Canonical ABI zero-copy cosine latency, got {:.1} ns",
        avg_ns
    );
}
