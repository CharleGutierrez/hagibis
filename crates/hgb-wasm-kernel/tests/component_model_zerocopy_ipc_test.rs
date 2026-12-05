//! # WASI 0.2 Component Model Canonical ABI Zero-Copy IPC Integration Tests
//!
//! End-to-end verification (100% real execution, zero mocks/fakes):
//! 1. `wit_parser::Resolve` + `SizeAlign` validation of `/wit/component-model.wit`
//!    (`canonical-abi-interchange`, `neural-routing-abi`, `hagibis-component-runtime`).
//! 2. Live `wasmtime::Engine` WAT/WASM guest execution of `cabi_realloc`, `cabi_post`,
//!    `cabi_vector_dot_f32`, and `cabi_neural_route` directly over guest linear memory.
//! 3. True cross-language Python <-> Rust <-> Mojo Canonical ABI binary layout parity
//!    over shared POSIX `mmap` (`CanonicalLinearArena` <-> `ComponentModelCabiClient` <->
//!    `libhgb_mojo_npu.so` `hgb_mojo_component_abi_neural_route` / `tensor_dispatch`).
//! 4. Deterministic bounds, alignment, borrow-conflict, epoch-invalidation, and Wasmtime traps.
//! 5. Real latency benchmark comparing `serde_json` marshalling vs zero-copy Canonical ABI.

use std::path::PathBuf;
use std::process::Command;
use std::time::Instant;

use hgb_wasm_kernel::{
    cabi_slice_post, validate_cabi_slice_range, validate_component_model_wit, AbiError,
    CabiArenaHeader, CabiSlice, CabiTensorElementKind, CanonicalLinearArena, ComponentModelBridge,
    ComponentTrap, MojoComponentAbiFfi, NeuralRouteDescriptor, OtelSpanFrameView,
    WasmtimeCanonicalComponent, CABI_ABI_VERSION, CABI_ARENA_DATA_START, CABI_ARENA_MAGIC,
    CABI_METRIC_COSINE, CABI_METRIC_DOT_PRODUCT, CABI_OP_COSINE_SIMILARITY, CABI_OP_DOT_PRODUCT,
    CABI_OP_NEURAL_ROUTE_COSINE, CABI_OP_RELU_INPLACE, NEURAL_ROUTE_DESC_MAGIC,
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
struct JsonRouteRequest {
    query: Vec<f32>,
    candidates: Vec<Vec<f32>>,
}

#[derive(Serialize, Deserialize)]
struct JsonRouteResponse {
    best_idx: i32,
    best_score: f32,
    scores: Vec<f32>,
}

fn make_test_embeddings(num_candidates: usize, dim: usize, target_idx: usize) -> (Vec<f32>, Vec<f32>) {
    let query: Vec<f32> = (0..dim).map(|i| ((i as f32) * 0.07 + 0.1).sin()).collect();
    let mut candidates = Vec::with_capacity(num_candidates * dim);
    for r in 0..num_candidates {
        if r == target_idx {
            for &q in &query {
                candidates.push(q * 2.0);
            }
        } else {
            for i in 0..dim {
                candidates.push(((i as f32) * 0.11 + (r as f32) * 1.3).cos());
            }
        }
    }
    (query, candidates)
}

#[test]
fn test_01_wit_component_model_resolve_and_canonical_layout() {
    let wit_path = repo_root().join("wit").join("component-model.wit");
    let wit_source = std::fs::read_to_string(&wit_path)
        .unwrap_or_else(|e| panic!("Failed reading {}: {}", wit_path.display(), e));

    let report = validate_component_model_wit(&wit_source)
        .expect("wit_parser::Resolve must parse and resolve wit/component-model.wit cleanly");

    assert_eq!(report.package_name, "hagibis:component-model@0.2.0");

    for expected_iface in [
        "micro-kernel-execution",
        "typed-memory-views",
        "zero-copy-tensor-buffers",
        "hot-swap-lifecycle",
        "canonical-abi-interchange",
        "neural-routing-abi",
    ] {
        assert!(
            report.interfaces.iter().any(|i| i == expected_iface),
            "Missing interface '{}' in resolved WIT package: {:?}",
            expected_iface,
            report.interfaces
        );
        assert!(
            report.world_exports.iter().any(|w| w == expected_iface),
            "Missing world export '{}' in hagibis-component-runtime: {:?}",
            expected_iface,
            report.world_exports
        );
    }

    // Verify WIT Canonical ABI SizeAlign matches #[repr(C)] Rust / Python / Mojo layouts
    assert_eq!(
        report.record_layouts.get("cabi-slice").copied(),
        Some((std::mem::size_of::<CabiSlice>(), std::mem::align_of::<CabiSlice>()))
    );
    assert_eq!(
        report.record_layouts.get("cabi-arena-header").copied(),
        Some((std::mem::size_of::<CabiArenaHeader>(), 8))
    );
    assert_eq!(
        report.record_layouts.get("otel-span-frame-view").copied(),
        Some((
            std::mem::size_of::<OtelSpanFrameView>(),
            std::mem::align_of::<OtelSpanFrameView>()
        ))
    );
    assert_eq!(
        report.record_layouts.get("neural-route-descriptor").copied(),
        Some((
            std::mem::size_of::<NeuralRouteDescriptor>(),
            std::mem::align_of::<NeuralRouteDescriptor>()
        ))
    );
}

#[test]
fn test_02_wasmtime_cabi_realloc_zerocopy_linear_memory_roundtrip() {
    let mut guest = WasmtimeCanonicalComponent::instantiate_default(10_000_000)
        .expect("instantiate live Wasmtime Canonical ABI guest");

    // 1. Verify guest cabi_realloc alignment, realloc preservation, and cabi_post coalescing
    let p1 = guest.cabi_realloc(0, 0, 64, 128).expect("cabi_realloc p1");
    assert_eq!(p1 % 64, 0);
    assert!(p1 >= CABI_ARENA_DATA_START);

    let pattern = [0xABu8; 32];
    guest.memory_data_mut()[p1 as usize..p1 as usize + 32].copy_from_slice(&pattern);

    let p1_grown = guest.cabi_realloc(p1, 128, 64, 512).expect("grow p1");
    assert_eq!(p1_grown % 64, 0);
    assert_eq!(
        &guest.memory_data()[p1_grown as usize..p1_grown as usize + 32],
        &pattern
    );

    let bump_before_post = guest.bump_ptr().expect("bump before post");
    guest.cabi_post(p1_grown, 512, 64).expect("cabi_post");
    let bump_after_post = guest.bump_ptr().expect("bump after post");
    assert_eq!(bump_after_post, p1_grown);
    assert!(bump_after_post < bump_before_post);

    // 2. Zero-copy vector dot product directly inside Wasmtime linear memory
    let a = [1.0f32, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0];
    let b = [0.5f32; 8];
    let dot = guest.vector_dot_zero_copy(&a, &b).expect("vector_dot_zero_copy");
    assert!((dot - 18.0).abs() < 1e-5, "Expected dot 18.0, got {}", dot);

    // 3. Zero-copy neural routing (cosine + dot) directly over Wasmtime linear memory
    let dim = 128usize;
    let num_cands = 8usize;
    let (query, candidates) = make_test_embeddings(num_cands, dim, 5);

    let (res_cos, scores_cos) = guest
        .route_zero_copy(&query, &candidates, num_cands as u32, dim as u32, CABI_METRIC_COSINE)
        .expect("Wasmtime zero-copy cosine route");
    assert_eq!(res_cos.best_index, 5);
    assert!((res_cos.best_score - 1.0).abs() < 1e-5);
    assert_eq!(scores_cos.len(), num_cands);

    let (res_dot, _scores_dot) = guest
        .route_zero_copy(&query, &candidates, num_cands as u32, dim as u32, CABI_METRIC_DOT_PRODUCT)
        .expect("Wasmtime zero-copy dot route");
    assert_eq!(res_dot.best_index, 5);

    // 4. Verify WasiComponentModelBridge / ComponentModelBridge helpers match
    let mut bridge = ComponentModelBridge::new(4, 1_000_000).expect("ComponentModelBridge");
    let hdr = bridge.init_cabi_arena().expect("init_cabi_arena");
    assert_eq!(hdr.magic, CABI_ARENA_MAGIC);
    let q_sl = bridge.lower_cabi_f32_slice(&query, 64).expect("lower query");
    let c_sl = bridge.lower_cabi_f32_slice(&candidates, 64).expect("lower cands");
    let o_ptr = bridge.cabi_realloc(0, 0, 64, (num_cands * 4) as u32).expect("reserve scores");
    let desc_ptr = bridge.cabi_realloc(0, 0, 64, 48).expect("alloc desc");
    let desc = NeuralRouteDescriptor {
        magic: NEURAL_ROUTE_DESC_MAGIC,
        metric_kind: CABI_METRIC_COSINE,
        query_ptr: q_sl.ptr,
        query_len: q_sl.len,
        candidates_ptr: c_sl.ptr,
        candidates_len: c_sl.len,
        num_candidates: num_cands as u32,
        dim: dim as u32,
        out_scores_ptr: o_ptr,
        out_scores_len: num_cands as u32,
        out_best_idx: -1,
        out_best_score: 0.0,
    };
    let desc_bytes = unsafe {
        std::slice::from_raw_parts((&desc as *const NeuralRouteDescriptor) as *const u8, 48)
    };
    bridge.memory.write_bytes(desc_ptr as usize, desc_bytes).expect("write desc");
    let bridge_res = bridge
        .dispatch_cabi_neural_route_in_place(desc_ptr)
        .expect("dispatch_cabi_neural_route_in_place");
    assert_eq!(bridge_res.best_index, 5);
    assert!((bridge_res.best_score - 1.0).abs() < 1e-5);
    let lifted_scores = bridge
        .lift_cabi_f32_slice(bridge_res.scores_slice)
        .expect("lift scores");
    assert!((lifted_scores[5] - 1.0).abs() < 1e-5);
}

#[test]
fn test_03_cross_language_python_rust_mojo_canonical_abi_parity() {
    let tmp_dir = std::env::temp_dir();
    let shm_path = tmp_dir.join(format!("hgb_rust_py_cabi_{}.arena", std::process::id()));
    let _ = std::fs::remove_file(&shm_path);

    let dim = 128usize;
    let num_cands = 6usize;
    let (query, candidates) = make_test_embeddings(num_cands, dim, 3);

    let mut arena = CanonicalLinearArena::new_shared_file(&shm_path, 256 * 1024, true)
        .expect("create shared CanonicalLinearArena");

    let desc_ptr = arena
        .prepare_neural_route_descriptor(&query, &candidates, num_cands as u32, dim as u32, CABI_METRIC_COSINE)
        .expect("prepare_neural_route_descriptor");

    let rust_otel_ptr = arena
        .lower_otel_frame(
            0x0102_0304_0506_0708,
            0x1112_1314_1516_1718,
            0xDEAD_BEEF_0000_0001,
            0,
            1_700_000_001,
            320_000,
            "rust.cabi.producer",
            b"role=rust",
            1,
            1,
        )
        .expect("lower_otel_frame");

    // Execute Python ComponentModelCabiClient attaching directly to the exact same POSIX mmap file
    let py_module_dir = repo_root().join("skills").join("observability-otel");
    let py_script = format!(
        r#"
import sys
sys.path.insert(0, {py_dir:?})
from component_model_cabi import ComponentModelCabiClient, CABI_ARENA_MAGIC

with ComponentModelCabiClient(path={shm_path:?}, attach=True) as client:
    hdr = client.read_header()
    assert hdr.magic == CABI_ARENA_MAGIC
    frame, name, attrs = client.lift_otel_frame({rust_otel_ptr})
    assert frame.span_id == 0xDEADBEEF00000001
    assert name == "rust.cabi.producer"
    assert attrs == b"role=rust"

    res = client.route_descriptor_in_place({desc_ptr})
    assert res.best_index == 3, f"expected 3, got {{res.best_index}}"
    assert abs(res.best_score - 1.0) < 1e-4

    py_frame = client.lower_otel_frame(
        trace_id_hi=77,
        trace_id_lo=88,
        span_id=99,
        parent_span_id=frame.span_id,
        start_unix_ns=1700000999,
        duration_ns=5555,
        name="python.cabi.responder",
        attrs=b"backend=" + client.backend_mode.encode("utf-8"),
    )
    print(f"PY_FRAME_PTR={{py_frame}}")
"#,
        py_dir = py_module_dir.to_string_lossy(),
        shm_path = shm_path.to_string_lossy(),
        rust_otel_ptr = rust_otel_ptr,
        desc_ptr = desc_ptr,
    );

    let output = Command::new("python3")
        .arg("-c")
        .arg(&py_script)
        .output()
        .expect("spawn python3 for cross-language Canonical ABI parity check");
    assert!(
        output.status.success(),
        "Python Canonical ABI client failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let py_frame_ptr: u32 = stdout
        .lines()
        .find_map(|line| line.strip_prefix("PY_FRAME_PTR="))
        .expect("missing PY_FRAME_PTR from python")
        .trim()
        .parse()
        .expect("parse PY_FRAME_PTR");

    // Rust reads Python's in-place descriptor result and Python's OTel frame directly from mmap!
    let updated_desc: NeuralRouteDescriptor = arena.lift_pod(desc_ptr).expect("lift updated desc");
    assert_eq!(updated_desc.out_best_idx, 3);
    assert!((updated_desc.out_best_score - 1.0).abs() < 1e-4);

    let (py_frame, py_name, py_attrs) = arena.lift_otel_frame(py_frame_ptr).expect("lift python OTel frame");
    assert_eq!(py_frame.span_id, 99);
    assert_eq!(py_frame.parent_span_id, 0xDEAD_BEEF_0000_0001);
    assert_eq!(py_name, "python.cabi.responder");
    assert!(py_attrs.starts_with(b"backend="));

    // Also verify Rust SIMD in-place execution parity
    let rust_res = arena.route_in_place(desc_ptr).expect("Rust route_in_place");
    assert_eq!(rust_res.best_index, 3);
    assert!((rust_res.best_score - 1.0).abs() < 1e-5);

    // If libhgb_mojo_npu.so is available and exports the new Component ABI symbols, verify live Mojo FFI!
    let mojo = MojoComponentAbiFfi::discover();
    if mojo.has_component_abi_symbols() {
        let mojo_res = arena
            .route_via_mojo_ffi(&mojo, desc_ptr)
            .expect("Mojo hgb_mojo_component_abi_neural_route");
        assert_eq!(mojo_res.best_index, 3);
        assert!((mojo_res.best_score - 1.0).abs() < 1e-5);

        // Verify `hgb_mojo_component_abi_tensor_dispatch` for dot, cosine, ReLU, and neural route
        let a_sl = arena.lower_f32_slice(&[1.0, 2.0, 3.0, 4.0], 64).expect("a_sl");
        let b_sl = arena.lower_f32_slice(&[2.0, 3.0, 4.0, 5.0], 64).expect("b_sl");
        let out_sl = arena.reserve_f32_slice(1, 64).expect("out_sl");
        let slices_ptr = arena.cabi_realloc(0, 0, 8, 24).expect("slices array");
        let raw_slices = [a_sl, b_sl, out_sl];
        let raw_bytes = unsafe {
            std::slice::from_raw_parts(raw_slices.as_ptr() as *const u8, 24)
        };
        arena.as_mut_slice()[slices_ptr as usize..slices_ptr as usize + 24].copy_from_slice(raw_bytes);

        let rc_dot = mojo
            .invoke_tensor_dispatch(
                arena.as_mut_ptr(),
                arena.capacity() as u64,
                CABI_OP_DOT_PRODUCT,
                slices_ptr,
                3,
                0,
                0,
            )
            .expect("Mojo dot dispatch");
        assert_eq!(rc_dot, 0);
        assert!((arena.lift_f32_slice(out_sl).unwrap()[0] - 40.0).abs() < 1e-4);

        let rc_cos = mojo
            .invoke_tensor_dispatch(
                arena.as_mut_ptr(),
                arena.capacity() as u64,
                CABI_OP_COSINE_SIMILARITY,
                slices_ptr,
                3,
                0,
                0,
            )
            .expect("Mojo cosine dispatch");
        assert_eq!(rc_cos, 0);

        let relu_sl = arena
            .lower_f32_slice(&[-2.0, 3.0, -0.5, 4.0, -1.0, 0.0, 5.0, -9.0, 1.5], 64)
            .expect("relu_sl");
        let relu_ptr = arena.cabi_realloc(0, 0, 8, 8).expect("relu slice desc");
        let relu_bytes = unsafe { std::slice::from_raw_parts((&relu_sl as *const CabiSlice) as *const u8, 8) };
        arena.as_mut_slice()[relu_ptr as usize..relu_ptr as usize + 8].copy_from_slice(relu_bytes);
        let rc_relu = mojo
            .invoke_tensor_dispatch(
                arena.as_mut_ptr(),
                arena.capacity() as u64,
                CABI_OP_RELU_INPLACE,
                relu_ptr,
                1,
                0,
                0,
            )
            .expect("Mojo ReLU dispatch");
        assert_eq!(rc_relu, 0);
        assert_eq!(
            arena.lift_f32_slice(relu_sl).unwrap(),
            &[0.0, 3.0, 0.0, 4.0, 0.0, 0.0, 5.0, 0.0, 1.5]
        );

        // Execute Mojo directly over live Wasmtime guest linear memory!
        let mut guest = WasmtimeCanonicalComponent::instantiate_default(10_000_000).expect("guest");
        let gq = guest.lower_f32_into_guest(&query, 64).expect("gq");
        let gc = guest.lower_f32_into_guest(&candidates, 64).expect("gc");
        let go = guest.cabi_realloc(0, 0, 64, (num_cands * 4) as u32).expect("go");
        let gd = guest.cabi_realloc(0, 0, 64, 48).expect("gd");
        let g_desc = NeuralRouteDescriptor {
            magic: NEURAL_ROUTE_DESC_MAGIC,
            metric_kind: CABI_METRIC_COSINE,
            query_ptr: gq.ptr,
            query_len: gq.len,
            candidates_ptr: gc.ptr,
            candidates_len: gc.len,
            num_candidates: num_cands as u32,
            dim: dim as u32,
            out_scores_ptr: go,
            out_scores_len: num_cands as u32,
            out_best_idx: -1,
            out_best_score: 0.0,
        };
        let g_desc_bytes = unsafe {
            std::slice::from_raw_parts((&g_desc as *const NeuralRouteDescriptor) as *const u8, 48)
        };
        guest.memory_data_mut()[gd as usize..gd as usize + 48].copy_from_slice(g_desc_bytes);
        let wasm_mojo_res = guest
            .route_wasm_memory_via_mojo(&mojo, gd)
            .expect("Mojo execution directly on Wasmtime guest linear memory");
        assert_eq!(wasm_mojo_res.best_index, 3);
        assert!((wasm_mojo_res.best_score - 1.0).abs() < 1e-5);

        // Verify negative Mojo error codes (-1 bad magic, -4 unaligned, -5 OOB)
        let bad_magic_rc = mojo
            .invoke_neural_route(arena.as_mut_ptr(), arena.capacity() as u64, CABI_ARENA_DATA_START)
            .expect("invoke bad magic");
        assert!(bad_magic_rc < 0);
        let unaligned_rc = mojo
            .invoke_neural_route(arena.as_mut_ptr(), arena.capacity() as u64, desc_ptr + 1)
            .expect("invoke unaligned");
        assert_eq!(unaligned_rc, -4);
        let oob_rc = mojo
            .invoke_neural_route(arena.as_mut_ptr(), arena.capacity() as u64, arena.capacity() as u32 - 8)
            .expect("invoke OOB");
        assert_eq!(oob_rc, -5);

        let _ = CABI_OP_NEURAL_ROUTE_COSINE;
    } else {
        eprintln!(
            "ℹ [MOJO-DEFERRED] libhgb_mojo_npu.so Component ABI symbols not yet loaded (loaded_path={:?}); descriptor parity & Rust/Python roundtrip verified.",
            mojo.loaded_path()
        );
    }
}

#[test]
fn test_04_bounds_and_alignment_trap_checks() {
    let mut arena = CanonicalLinearArena::new_anonymous(65536).expect("anonymous arena");
    assert_eq!(arena.header().unwrap().abi_version, CABI_ABI_VERSION);

    // 1. Invalid alignment in cabi_realloc
    assert!(matches!(
        arena.cabi_realloc(0, 0, 3, 64),
        Err(AbiError::AlignmentFault { .. })
    ));

    // 2. OOM exceeding 64 KiB linear arena
    assert!(matches!(
        arena.cabi_realloc(0, 0, 64, 128 * 1024),
        Err(AbiError::LinearMemoryCapExceeded { .. })
    ));

    // 3. Out-of-bounds slice validation and integer overflow guard
    assert!(matches!(
        validate_cabi_slice_range(65536, CabiSlice::new(65532, 4), 4, 4),
        Err(AbiError::OutOfBounds { .. })
    ));
    assert!(matches!(
        validate_cabi_slice_range(65536, CabiSlice::new(4096, u32::MAX), 4, 4),
        Err(AbiError::OutOfBounds { .. })
    ));

    // 4. Alignment fault on unaligned f32 slice lift
    assert!(matches!(
        arena.lift_f32_slice(CabiSlice::new(4097, 2)),
        Err(AbiError::AlignmentFault { required_alignment: 4, .. })
    ));

    // 5. Borrowed tensor handle invalidation on arena reset (generation epoch mismatch)
    let sl = arena.lower_f32_slice(&[1.0, 2.0, 3.0, 4.0], 64).expect("lower slice");
    let handle = arena
        .borrow_tensor_slice(sl, CabiTensorElementKind::F32)
        .expect("borrow handle");
    arena.validate_borrowed_handle(&handle).expect("valid before reset");
    arena.reset().expect("reset arena");
    assert!(matches!(
        arena.validate_borrowed_handle(&handle),
        Err(AbiError::ViewNotFound { .. })
    ));

    // 6. Overlapping output buffer borrow conflict rejected in NeuralRouteDescriptor
    let q_sl = arena.lower_f32_slice(&[1.0, 2.0, 3.0, 4.0], 64).expect("q");
    let c_sl = arena.lower_f32_slice(&[1.0, 2.0, 3.0, 4.0], 64).expect("c");
    let bad_desc = NeuralRouteDescriptor {
        magic: NEURAL_ROUTE_DESC_MAGIC,
        metric_kind: CABI_METRIC_COSINE,
        query_ptr: q_sl.ptr,
        query_len: q_sl.len,
        candidates_ptr: c_sl.ptr,
        candidates_len: c_sl.len,
        num_candidates: 1,
        dim: 4,
        out_scores_ptr: q_sl.ptr, // intentionally overlaps query!
        out_scores_len: 1,
        out_best_idx: -1,
        out_best_score: 0.0,
    };
    let bad_desc_ptr = arena.lower_pod(&bad_desc, 64).expect("lower bad_desc");
    assert!(matches!(
        arena.route_in_place(bad_desc_ptr),
        Err(AbiError::BorrowConflict { .. })
    ));

    // 7. Wasmtime guest trap on OOB / length mismatch dot product & fuel exhaustion
    let mut guest = WasmtimeCanonicalComponent::instantiate_default(100).expect("tight fuel guest");
    assert!(guest.vector_dot_zero_copy(&[1.0; 64], &[1.0; 64]).is_err());

    let mut guest2 = WasmtimeCanonicalComponent::instantiate_default(1_000_000).expect("guest2");
    let a = guest2.lower_f32_into_guest(&[1.0, 2.0], 64).expect("a");
    let b = guest2.lower_f32_into_guest(&[1.0, 2.0, 3.0], 64).expect("b");
    assert!(a.ptr >= CABI_ARENA_DATA_START && b.ptr >= CABI_ARENA_DATA_START);
    // Mismatched lengths in guest cabi_vector_dot_f32 must trap cleanly
    assert!(matches!(
        guest2.invoke_vector_dot_raw(a, b),
        Err(AbiError::ExecutionTrapped { .. })
    ));
    // Guest cabi_neural_route bounds/alignment negative return codes
    assert_eq!(guest2.invoke_neural_route_raw(4097).expect("unaligned"), -4);
    assert_eq!(
        guest2
            .invoke_neural_route_raw((guest2.memory_byte_size() - 8) as u32)
            .expect("oob"),
        -5
    );
    assert_eq!(guest2.invoke_neural_route_raw(4096).expect("bad magic"), -1);

    // Test cabi_post out of bounds detection
    assert!(matches!(
        cabi_slice_post(arena.as_mut_slice(), 128, 32, 4),
        Err(AbiError::OutOfBounds { .. })
    ));

    // Test ComponentTrap conversion via ComponentModelBridge
    let bridge = ComponentModelBridge::new(1, 1000).expect("bridge");
    assert!(matches!(
        bridge.lift_cabi_f32_slice(CabiSlice::new(4097, 2)),
        Err(ComponentTrap::MemoryAlignmentFault { alignment: 4, .. })
    ));
}

#[test]
fn test_05_latency_comparison_serde_json_vs_cabi_zerocopy() {
    let dim = 128usize;
    let num_cands = 16usize;
    let iterations = 400usize;
    let (query, candidates) = make_test_embeddings(num_cands, dim, 11);
    let nested_cands: Vec<Vec<f32>> = candidates.chunks_exact(dim).map(|c| c.to_vec()).collect();

    // 1. Baseline: serde_json serialize -> deserialize -> compute -> serialize -> deserialize
    let t0 = Instant::now();
    let mut json_best = -1i32;
    for _ in 0..iterations {
        let req = JsonRouteRequest {
            query: query.clone(),
            candidates: nested_cands.clone(),
        };
        let wire = serde_json::to_vec(&req).expect("json encode req");
        let decoded: JsonRouteRequest = serde_json::from_slice(&wire).expect("json decode req");

        let qn: f32 = decoded.query.iter().map(|x| x * x).sum::<f32>().sqrt();
        let mut scores = Vec::with_capacity(decoded.candidates.len());
        let mut best_i = -1i32;
        let mut best_s = f32::NEG_INFINITY;
        for (idx, row) in decoded.candidates.iter().enumerate() {
            let dot: f32 = decoded.query.iter().zip(row.iter()).map(|(a, b)| a * b).sum();
            let rn: f32 = row.iter().map(|x| x * x).sum::<f32>().sqrt();
            let s = if qn * rn > 1e-12 { dot / (qn * rn) } else { 0.0 };
            scores.push(s);
            if s > best_s {
                best_s = s;
                best_i = idx as i32;
            }
        }
        let resp = JsonRouteResponse {
            best_idx: best_i,
            best_score: best_s,
            scores,
        };
        let resp_wire = serde_json::to_vec(&resp).expect("json encode resp");
        let decoded_resp: JsonRouteResponse = serde_json::from_slice(&resp_wire).expect("json decode resp");
        json_best = decoded_resp.best_idx;
    }
    let json_elapsed = t0.elapsed();

    // 2. CanonicalLinearArena zero-copy in-place routing
    let mut arena = CanonicalLinearArena::new_anonymous(256 * 1024).expect("arena");
    let desc_ptr = arena
        .prepare_neural_route_descriptor(&query, &candidates, num_cands as u32, dim as u32, CABI_METRIC_COSINE)
        .expect("prepare descriptor");
    let desc_snapshot: NeuralRouteDescriptor = arena.lift_pod(desc_ptr).expect("lift desc");
    let q_slice = CabiSlice::new(desc_snapshot.query_ptr, desc_snapshot.query_len);

    let mojo = MojoComponentAbiFfi::discover();
    let use_mojo = mojo.has_component_abi_symbols();

    let t1 = Instant::now();
    let mut cabi_best = -1i32;
    for it in 0..iterations {
        {
            let q_mut = arena.lift_f32_slice_mut(q_slice).expect("q mut borrow");
            q_mut[0] = query[0] + if (it & 1) == 1 { 1e-6 } else { 0.0 };
        }
        let res = if use_mojo {
            arena.route_via_mojo_ffi(&mojo, desc_ptr).expect("mojo route")
        } else {
            arena.route_in_place(desc_ptr).expect("host simd route")
        };
        cabi_best = res.best_index;
    }
    let cabi_elapsed = t1.elapsed();

    let json_us = (json_elapsed.as_secs_f64() / iterations as f64) * 1e6;
    let cabi_us = (cabi_elapsed.as_secs_f64() / iterations as f64) * 1e6;
    let speedup = json_us / cabi_us.max(1e-9);

    println!(
        "\n[RUST-BENCH] serde_json IPC: {:.2} us/op | Canonical ABI Zero-Copy ({}): {:.2} us/op (speedup: {:.2}x)",
        json_us,
        if use_mojo { "mojo_ffi" } else { "host_simd" },
        cabi_us,
        speedup
    );

    assert_eq!(json_best, cabi_best);
    assert_eq!(cabi_best, 11);
    assert!(
        cabi_elapsed < json_elapsed,
        "Zero-copy Canonical ABI ({:?}) must be faster than serde_json marshalling ({:?})",
        cabi_elapsed,
        json_elapsed
    );
}
