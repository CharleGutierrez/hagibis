//! Zero-mock cross-language integration tests for Apache Arrow C Data Interface,
//! Apache Arrow IPC encapsulated streams, FlatBuffers ("HGBF"), Mojo FFI, Python `ctypes`/mmap,
//! and Wasmtime linear-memory zero-copy bridges.

use std::process::Command;
use tempfile::tempdir;

use hgb_core::arrow_flatbuffers_ipc::{
    build_arrow_ipc_stream, build_ast_vector_envelope, build_ast_vector_envelope_negative_soffset,
    build_telemetry_frame, build_tensor_weight_frame, parse_arrow_ipc_stream_metadata,
    verify_and_read_ast_vector_envelope, verify_and_read_telemetry_frame,
    verify_and_read_tensor_weight_frame, ArrowArray, ArrowIpcColumnData, ArrowIpcFieldKind,
    ArrowIpcFieldSpec, ArrowSchema, ArrowWasmIpcBridge, AstVectorEnvelope, MojoArrowIpcFfi,
    PosixMmapArrowIpcRegion, TelemetryFrame, TensorWeightFrame, UnifiedCognitiveShmFabric,
    ARROW_IPC_EOS_MARKER, COGNITIVE_SOURCE_OTEL_HARDWARE, HGB_COGNITIVE_FABRIC_MAGIC,
    HGB_FLATBUF_FILE_IDENTIFIER, HGB_FRAME_KIND_AST_VECTOR,
};

#[test]
fn test_arrow_c_data_abi_layout_and_mojo_zero_copy_kernels() {
    assert_eq!(std::mem::size_of::<ArrowSchema>(), 72);
    assert_eq!(std::mem::size_of::<ArrowArray>(), 80);

    let mojo = MojoArrowIpcFfi::discover().expect("libhgb_mojo_arrow_ipc.so should exist");
    let (s_sz, a_sz) = mojo.abi_sizes().expect("abi_sizes");
    assert_eq!(s_sz, 72);
    assert_eq!(a_sz, 80);

    let q = ArrowArray::from_f32_vec(vec![1.0, 2.0, 3.0, 4.0], 0);
    let keys_child = ArrowArray::from_f32_vec(
        vec![
            1.0, 2.0, 3.0, 4.0, // exact match => 1.0
            -1.0, -2.0, -3.0, -4.0, // opposite => -1.0
            0.0, 0.0, 0.0, 1.0, // orthogonal-ish
        ],
        0,
    );
    let keys = ArrowArray::from_fixed_size_list_child(3, keys_child, 0);
    let scores = mojo.arrow_cosine_batch(&q, &keys, 3, 4).expect("cosine_batch");
    assert!((scores[0] - 1.0).abs() < 1e-5);
    assert!((scores[1] + 1.0).abs() < 1e-5);
    assert!(scores[2] > 0.7 && scores[2] < 0.76);

    // INT8 dequantized dot product via ArrowArray + Mojo SIMD
    let weights_child = ArrowArray::from_i8_vec(vec![10, -20, 30, -40, 5, 5, 5, 5], 0);
    let weights = ArrowArray::from_fixed_size_list_child(2, weights_child, 0);
    let scales = [0.5f32, 0.25f32];
    let inputs = [1.0f32, 1.0, 1.0, 1.0, 2.0, 2.0, 2.0, 2.0];
    let dot = mojo
        .arrow_int8_dequant_dot(&weights, &scales, &inputs, 8)
        .expect("int8_dequant_dot");
    // row0: (10 - 20 + 30 - 40) * 0.5 = -20 * 0.5 = -10.0
    // row1: (10 + 10 + 10 + 10) * 0.25 = 40 * 0.25 = 10.0 => total = 0.0
    assert!(dot.abs() < 1e-5, "expected 0.0 got {}", dot);

    let child_schema = ArrowSchema::new_primitive("f", Some("item"), false).unwrap();
    let list_schema = ArrowSchema::new_fixed_size_list(Some("emb"), 4, child_schema, false).unwrap();
    assert_eq!(list_schema.format_str(), Some("+w:4"));
}

#[test]
fn test_flatbuffers_hgbf_verification_negative_soffset_and_tamper_rejection() {
    let mojo = MojoArrowIpcFfi::discover().expect("libhgb_mojo_arrow_ipc.so");
    let vec: Vec<f32> = (0..17).map(|i| i as f32 * 0.5 - 1.5).collect();
    let expected_sum: f64 = vec.iter().map(|&x| x as f64).sum();
    let env = AstVectorEnvelope {
        symbol_name: "hgb_core::AstNodeEx".to_string(),
        file_path: "crates/hgb-core/src/arrow_flatbuffers_ipc.rs".to_string(),
        dim: 17,
        num_vectors: 1,
        vectors: vec.clone(),
        flags: 0xDEAD_BEEF,
        timestamp_ns: 1_700_000_000_123,
        frame_kind: HGB_FRAME_KIND_AST_VECTOR,
    };
    let fb = build_ast_vector_envelope(&env).unwrap();
    assert_eq!(&fb[4..8], &HGB_FLATBUF_FILE_IDENTIFIER);

    let (parsed, zero_copy_slice) = verify_and_read_ast_vector_envelope(&fb).unwrap();
    assert_eq!(parsed.symbol_name, env.symbol_name);
    assert_eq!(parsed.dim, 17);
    assert_eq!(zero_copy_slice.as_ref(), vec.as_slice());

    let (cnt, msum) = mojo.flatbuf_verify_and_sum_f32(&fb).unwrap();
    assert_eq!(cnt, 17);
    assert!((msum - expected_sum).abs() < 1e-4);

    // Negative soffset FlatBuffer parity
    let fb_neg = build_ast_vector_envelope_negative_soffset(&env).unwrap();
    let (parsed_neg, _) = verify_and_read_ast_vector_envelope(&fb_neg).unwrap();
    assert_eq!(parsed_neg.symbol_name, env.symbol_name);
    let (cnt_neg, sum_neg) = mojo.flatbuf_verify_and_sum_f32(&fb_neg).unwrap();
    assert_eq!(cnt_neg, 17);
    assert!((sum_neg - expected_sum).abs() < 1e-4);

    // TensorWeightFrame & TelemetryFrame roundtrip
    let tw = TensorWeightFrame {
        layer_name: "npu.router.w0".to_string(),
        rows: 2,
        cols: 4,
        weights_i8: vec![-5, 10, 20, -1, 4, 8, -2, 1],
        scales_f32: vec![0.25, 0.75],
        checksum: 0xAABB_CCDD_EEFF_0011,
        quant_mode: 2,
    };
    let fb_tw = build_tensor_weight_frame(&tw).unwrap();
    let got_tw = verify_and_read_tensor_weight_frame(&fb_tw).unwrap();
    assert_eq!(got_tw, tw);

    let tf = TelemetryFrame {
        span_name: "pgo.predictive.eval".to_string(),
        trace_id_hi: 42,
        trace_id_lo: 99,
        timestamp_ns: 123_456_789,
        metrics_f32: vec![55.0, 0.35, 1.25],
        status_code: 0,
        service_name: "hgb-daemon".to_string(),
    };
    let fb_tf = build_telemetry_frame(&tf).unwrap();
    let got_tf = verify_and_read_telemetry_frame(&fb_tf).unwrap();
    assert_eq!(got_tf, tf);

    // Corruption/truncation rejection in Rust & Mojo
    assert!(verify_and_read_ast_vector_envelope(&fb[..fb.len() - 1]).is_err());
    assert!(mojo.flatbuf_verify_and_sum_f32(&fb[..fb.len() - 1]).is_err());
    let mut bad_id = fb.clone();
    bad_id[4..8].copy_from_slice(b"BAD!");
    assert!(verify_and_read_ast_vector_envelope(&bad_id).is_err());
    assert!(mojo.flatbuf_verify_and_sum_f32(&bad_id).is_err());
}

#[test]
fn test_rust_mmap_python_subprocess_and_wasmtime_bridge_parity() {
    let dir = tempdir().unwrap();
    let shm_path = dir.path().join("rust_py_arrow_fb.shm");
    let mojo = MojoArrowIpcFfi::discover().expect("libhgb_mojo_arrow_ipc.so");

    let dim = 4usize;
    let num_rows = 3usize;
    let embs = vec![
        1.0f32, 0.0, 0.0, 0.0, // row 0
        0.8, 0.6, 0.0, 0.0, // row 1
        0.0, 1.0, 0.0, 0.0, // row 2
    ];
    let fields = vec![
        ArrowIpcFieldSpec::new("emb", ArrowIpcFieldKind::FixedSizeListF32(dim as i32), false),
        ArrowIpcFieldSpec::new("id", ArrowIpcFieldKind::U32, false),
    ];
    let ids = vec![101u32, 102, 103];
    let ipc_bytes = build_arrow_ipc_stream(
        &fields,
        &[
            ArrowIpcColumnData::FixedSizeListF32(&embs),
            ArrowIpcColumnData::U32(&ids),
        ],
        num_rows,
    )
    .unwrap();
    assert!(ipc_bytes.ends_with(&ARROW_IPC_EOS_MARKER));

    let env = AstVectorEnvelope {
        symbol_name: "cross_lang_symEx".to_string(),
        file_path: "bridge.rs".to_string(),
        dim: dim as u32,
        num_vectors: num_rows as u32,
        vectors: embs.clone(),
        flags: 7,
        timestamp_ns: 777,
        frame_kind: HGB_FRAME_KIND_AST_VECTOR,
    };
    let fb_bytes = build_ast_vector_envelope(&env).unwrap();
    let fb_offset = (ipc_bytes.len() + 63) & !63;

    let mut reg =
        PosixMmapArrowIpcRegion::create(&shm_path, fb_offset + fb_bytes.len() + 64, true).unwrap();
    reg.write_bytes_at(0, &ipc_bytes).unwrap();
    reg.write_bytes_at(fb_offset, &fb_bytes).unwrap();

    // Parse & verify in Rust + Mojo directly over mmap
    let (dec_fields, dec_batches) =
        parse_arrow_ipc_stream_metadata(&reg.as_slice()[..ipc_bytes.len()]).unwrap();
    assert_eq!(dec_fields.len(), 2);
    assert_eq!(dec_batches.len(), 1);
    assert_eq!(dec_batches[0].num_rows, 3);
    assert_eq!(dec_batches[0].body_offset % 64, 0);

    let keys_mmap = reg.export_arrow_column_from_batch(&dec_batches[0], 0).unwrap();
    let q = ArrowArray::from_f32_vec(vec![1.0, 0.0, 0.0, 0.0], 0);
    let r_scores = mojo.arrow_cosine_batch(&q, &keys_mmap, 3, 4).unwrap();
    assert!((r_scores[0] - 1.0).abs() < 1e-5);
    assert!((r_scores[1] - 0.8).abs() < 1e-5);
    assert!(r_scores[2].abs() < 1e-5);
    drop(keys_mmap);

    // Wasmtime linear-memory & host zero-copy Arrow/FlatBuffers checks
    let mut wasm_bridge = ArrowWasmIpcBridge::new(1_000_000).unwrap();
    let wasm_sum = wasm_bridge.sum_arrow_f32_column_zero_copy(&embs).unwrap();
    assert!((wasm_sum - 3.4).abs() < 1e-5);
    let fb_sum = wasm_bridge
        .verify_and_sum_flatbuffer_host_mmap(&reg.as_slice()[fb_offset..fb_offset + fb_bytes.len()])
        .unwrap();
    assert!((fb_sum - 3.4).abs() < 1e-5);
    let wasm_dot = wasm_bridge
        .dot_f32_linear_memory(&[1.0, 2.0, 3.0, 4.0], &[0.5, 0.5, 0.5, 0.5])
        .unwrap();
    assert!((wasm_dot - 5.0).abs() < 1e-5);

    // Cross-language parity: Python attaches via mmap to Rust-written POSIX file, parses Arrow IPC & FlatBuffer!
    let py_script = format!(
        r#"
import sys
sys.path.insert(0, '/home/toshiba/hagibis/skills/observability-otel')
from arrow_flatbuffers_ipc import (
    PosixMmapArrowIpcRegion, MojoArrowIpcBridge, parse_arrow_ipc_stream_metadata,
    make_arrow_f32_array_from_values, release_arrow_array, verify_and_read_ast_vector_envelope
)
with PosixMmapArrowIpcRegion({path:?}, create=False) as reg:
    flds, bs = parse_arrow_ipc_stream_metadata(reg.mm[:{ipc_len}])
    assert len(flds) == 2 and bs[0].num_rows == 3
    keys = reg.export_arrow_f32_column_from_batch(bs[0], 0)
    q = make_arrow_f32_array_from_values([1.0, 0.0, 0.0, 0.0])
    mojo = MojoArrowIpcBridge()
    sc = mojo.arrow_cosine_batch(q, keys, 3, 4)
    env, mv = verify_and_read_ast_vector_envelope(reg.mm[{fb_off}:{fb_off}+{fb_len}])
    cnt, fb_s = mojo.flatbuf_verify_and_sum_f32_mmap(reg.mm, {fb_off}, {fb_len})
    mv.release()
    release_arrow_array(q)
    release_arrow_array(keys)
    assert env.symbol_name == "cross_lang_symEx"
    print(f"PY_PARITY_OK:{{sc[0]:.4f}},{{sc[1]:.4f}},{{cnt}},{{fb_s:.4f}}")
"#,
        path = shm_path.to_string_lossy(),
        ipc_len = ipc_bytes.len(),
        fb_off = fb_offset,
        fb_len = fb_bytes.len(),
    );
    let out = Command::new("python3")
        .arg("-c")
        .arg(&py_script)
        .env("HGB_MOJO_ARROW_LIB", mojo.lib_path())
        .output()
        .expect("spawn python3");
    assert!(
        out.status.success(),
        "Python parity failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("PY_PARITY_OK:1.0000,0.8000,12,3.4000"), "{}", stdout);
}

#[test]
fn test_mojo_multimodal_video_audio_zero_copy_rust_ffi() {
    let dir = tempfile::tempdir().unwrap();
    let shm_path = dir.path().join("rust_mm_arrow.shm");
    let mut region = PosixMmapArrowIpcRegion::create(&shm_path, 4096, true).unwrap();
    let mojo = MojoArrowIpcFfi::discover().expect("discover libhgb_mojo_arrow_ipc.so");

    let out_dim = 16usize;
    let init_bytes = mojo
        .multimodal_ring_init(&mut region, 4, out_dim as i32)
        .expect("init multimodal SHM ring");
    assert!(init_bytes > 128);

    // 4x4 RGB video frame (48 bytes) + 64-sample Float32 audio buffer
    let rgb_pixels: Vec<u8> = (0..(4 * 4 * 3)).map(|i| ((i * 7 + 40) % 255) as u8).collect();
    let pcm_audio: Vec<f32> = (0..64).map(|i| 0.35 * ((i as f32) * 0.25).sin()).collect();
    let video_arr = ArrowArray::from_u8_vec(rgb_pixels, 0);
    let audio_arr = ArrowArray::from_f32_vec(pcm_audio, 0);

    let proto0 = vec![1.0f32 / (out_dim as f32).sqrt(); out_dim];
    let proto1: Vec<f32> = (0..out_dim)
        .map(|i| if i % 2 == 0 { 0.1 } else { -0.1 })
        .collect();
    let mut flat_protos = Vec::with_capacity(out_dim * 2);
    flat_protos.extend(proto0);
    flat_protos.extend(proto1);
    let child_protos = ArrowArray::from_f32_vec(flat_protos, 0);
    let proto_arr = ArrowArray::from_fixed_size_list_child(2, child_protos, 0);

    mojo.multimodal_push_video_u8(&mut region, &video_arr, 4, 4, 3, 701)
        .expect("push video frame zero-copy");
    mojo.multimodal_push_audio_f32(&mut region, &audio_arr, 64, 1, 702)
        .expect("push audio buffer zero-copy");

    let routed = mojo
        .multimodal_pop_npu_batch(&mut region, &proto_arr, 2, 8)
        .expect("pop and NPU route multimodal batch");
    assert_eq!(routed.len(), 2);
    assert_eq!(routed[0].0, 701);
    assert_eq!(routed[0].1, 1); // VIDEO RGB U8
    assert_eq!(routed[0].3, 0); // aligns cleanly with proto0
    assert!(routed[0].2 > 0.5);

    assert_eq!(routed[1].0, 702);
    assert_eq!(routed[1].1, 3); // AUDIO PCM F32
    assert!((-1.0..=1.0).contains(&routed[1].2));
}

#[test]
fn test_mojo_arrow_flatbuffers_boundary_and_alignment_safety() {
    use std::ffi::CString;
    let mojo = MojoArrowIpcFfi::discover().expect("discover libhgb_mojo_arrow_ipc.so");
    let lib_cstr = CString::new(mojo.lib_path().to_string_lossy().as_ref()).unwrap();
    let handle = unsafe { libc::dlopen(lib_cstr.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    assert!(!handle.is_null());

    type FlatbufSumFn = unsafe extern "C" fn(*const u8, i32, *mut f64) -> i32;
    type DequantDotFn =
        unsafe extern "C" fn(*const ArrowArray, *const f32, *const f32, *mut f64, i32) -> i32;
    type RingPushFn = unsafe extern "C" fn(*mut u8, *const ArrowArray, u64) -> i32;

    let sym_fb: FlatbufSumFn = unsafe {
        let p = libc::dlsym(handle, c"hgb_mojo_flatbuf_verify_and_sum_f32".as_ptr());
        assert!(!p.is_null());
        std::mem::transmute_copy(&p)
    };
    let sym_dot: DequantDotFn = unsafe {
        let p = libc::dlsym(handle, c"hgb_mojo_arrow_int8_dequant_dot".as_ptr());
        assert!(!p.is_null());
        std::mem::transmute_copy(&p)
    };
    let sym_push: RingPushFn = unsafe {
        let p = libc::dlsym(handle, c"hgb_mojo_arrow_ring_push_f32".as_ptr());
        assert!(!p.is_null());
        std::mem::transmute_copy(&p)
    };

    let env = AstVectorEnvelope {
        symbol_name: "align_test".to_string(),
        file_path: "ffi.rs".to_string(),
        dim: 4,
        num_vectors: 1,
        vectors: vec![1.0, 2.0, 3.0, 4.0],
        flags: 1,
        timestamp_ns: 99,
        frame_kind: HGB_FRAME_KIND_AST_VECTOR,
    };
    let fb = build_ast_vector_envelope(&env).unwrap();

    // Unaligned out_sum pointer (+1 byte offset) must return -14 safely
    let mut raw_f64_buf = [0u8; 32];
    let aligned_addr = (raw_f64_buf.as_mut_ptr() as usize + 7) & !7;
    let misaligned_out = (aligned_addr + 1) as *mut f64;
    let rc_fb = unsafe { sym_fb(fb.as_ptr(), fb.len() as i32, misaligned_out) };
    assert_eq!(rc_fb, -14, "misaligned out_sum must be rejected with -14");

    // Misaligned scales pointer (+1 byte offset) must return -14 safely
    let weights = ArrowArray::from_i8_vec(vec![1, 2, 3, 4], 0);
    let mut raw_scales = [0u8; 64];
    let scales_aligned = (raw_scales.as_mut_ptr() as usize + 15) & !15;
    let scales_misaligned = (scales_aligned + 1) as *const f32;
    let inputs = [1.0f32; 4];
    let mut out_dot = 0.0f64;
    let rc_dot = unsafe { sym_dot(&weights, scales_misaligned, inputs.as_ptr(), &mut out_dot, 4) };
    assert_eq!(rc_dot, -14, "misaligned scales pointer must be rejected with -14");

    // NaN audio buffer in multimodal push must reject without mutating ring head
    let dir = tempfile::tempdir().unwrap();
    let shm_path = dir.path().join("rust_mm_nan.shm");
    let mut region = PosixMmapArrowIpcRegion::create(&shm_path, 4096, true).unwrap();
    mojo.multimodal_ring_init(&mut region, 4, 8).unwrap();
    let bad_pcm = ArrowArray::from_f32_vec(vec![0.1, f32::NAN, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7], 0);
    assert!(mojo.multimodal_push_audio_f32(&mut region, &bad_pcm, 8, 1, 1).is_err());

    // Corrupted ring cursor (head < tail) must return -12 on push_f32
    let mut aligned_ring = vec![0u8; 4096 + 64];
    let ring_off = (64 - (aligned_ring.as_ptr() as usize & 63)) & 63;
    let ring_ptr = unsafe { aligned_ring.as_mut_ptr().add(ring_off) };
    // Initialize standard ring using Mojo symbol
    type RingInitFn = unsafe extern "C" fn(*mut u8, i64, i32, i32) -> i32;
    let sym_init: RingInitFn = unsafe {
        let p = libc::dlsym(handle, c"hgb_mojo_arrow_ring_init".as_ptr());
        assert!(!p.is_null());
        std::mem::transmute_copy(&p)
    };
    assert!(unsafe { sym_init(ring_ptr, 4096, 4, 4) } > 0);
    // Corrupt tail = 5 while head = 0
    unsafe {
        std::ptr::write_unaligned(ring_ptr.add(96) as *mut u64, 5);
    }
    let src_arr = ArrowArray::from_f32_vec(vec![1.0, 2.0, 3.0, 4.0], 0);
    let rc_push = unsafe { sym_push(ring_ptr, &src_arr, 1) };
    assert_eq!(rc_push, -12, "corrupted head < tail cursor must return -12");

    unsafe { libc::dlclose(handle) };
}

#[test]
fn test_unified_cognitive_shm_fabric_zero_copy_python_otel_mojo_npu_and_rust_arrow() {
    let dir = tempdir().unwrap();
    let shm_path = dir.path().join("unified_cognitive_v3.shm");

    let mut fabric =
        UnifiedCognitiveShmFabric::create(&shm_path, 16, 16, false).expect("create fabric");
    assert_eq!(
        u64::from_le_bytes(std::fs::read(&shm_path).unwrap()[0..8].try_into().unwrap()),
        HGB_COGNITIVE_FABRIC_MAGIC
    );

    // 1. Ingest OTel telemetry vector directly from Rust (zero-copy slot 0)
    let otel_vec: Vec<f32> = (0..16).map(|i| if i == 0 { 1.0 } else { 0.05 }).collect();
    let slot0 = fabric
        .ingest_otel_metrics_zero_copy(&otel_vec, COGNITIVE_SOURCE_OTEL_HARDWARE, 101, 1_000_000)
        .expect("ingest slot 0");
    assert_eq!(slot0, 0);

    // Verify 64-byte alignment and zero-copy ArrowArray buffer pointer identity
    let (arrow_view, raw_slot_addr) = fabric.borrow_slot_arrow_array(0).expect("borrow slot 0");
    assert_eq!(raw_slot_addr & 63, 0, "Cognitive tensor SHM buffer must be 64-byte aligned");
    let arrow_data_ptr = unsafe { *arrow_view.buffers.add(1) as usize };
    assert_eq!(
        arrow_data_ptr, raw_slot_addr,
        "ArrowArray buffers[1] must point directly into MAP_SHARED mmap without copying"
    );
    drop(arrow_view);

    // 2. Spawn Python `OtelSinkDaemon` streaming a live hardware telemetry sample straight into the same SHM fabric
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let py_status = Command::new("python3")
        .current_dir(repo_root)
        .arg("-c")
        .arg(format!(
            "from pathlib import Path\n\
             from integrations.otel_sink_daemon import OtelSinkDaemon, OtelSinkDaemonConfig\n\
             d = OtelSinkDaemon(OtelSinkDaemonConfig(spool_dir=Path({:?}), cognitive_shm_path=Path({:?}), cognitive_tensor_dim=16, cognitive_capacity_slots=16))\n\
             rep = d.run_once(flush_batch=False, replay_spool=False)\n\
             assert rep['cognitive_fabric_slot'] == 1, rep\n\
             d.close()",
            dir.path().join("spool"),
            shm_path
        ))
        .status()
        .expect("python3 OtelSinkDaemon SHM stream");
    assert!(py_status.success(), "Python OtelSinkDaemon failed to stream into cognitive SHM fabric");

    let (head, tail) = fabric.cursors();
    assert_eq!(head, 2);
    assert_eq!(tail, 0);

    // 3. Route both Rust & Python cognitive tensors zero-copy through NPU prototype matrix
    let mut protos = vec![0.0f32; 3 * 16];
    protos[0] = 1.0; // prototype 0 aligns with slot 0
    for j in 0..16 {
        protos[16 + j] = 0.25; // prototype 1 aligns with positive hardware metrics
        protos[32 + j] = -1.0; // prototype 2 anti-aligned
    }
    let routed = fabric
        .route_pending_npu_zero_copy(&protos, 3, 58.0, true, 1024.0, 8)
        .expect("route NPU zero-copy");
    assert_eq!(routed.len(), 2);
    assert_eq!(routed[0].seq, 101);
    assert_eq!(routed[0].best_prototype_idx, 0);
    assert!(routed[0].cosine_similarity > 0.95);
    assert_eq!(routed[1].selected_backend, 1); // NPU_IVPU watts-optimal route
    assert_eq!(fabric.cursors(), (2, 2));
}
