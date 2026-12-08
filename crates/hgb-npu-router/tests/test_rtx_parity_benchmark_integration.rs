//! Integration test wiring `scripts/bench-rtx-parity.py` directly into Cargo test execution.

use std::path::{Path, PathBuf};
use std::process::Command;

use hgb_npu_router::shm_spsc_mojo_ffi::{ShmMojoFfiBridge, HGB_BACKEND_AVX2};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("crates/hgb-npu-router parent")
        .to_path_buf()
}

#[test]
fn test_rtx_parity_benchmark_integration() {
    let root = workspace_root();
    let script = root.join("scripts/bench-rtx-parity.py");
    assert!(script.is_file(), "missing scripts/bench-rtx-parity.py");

    let bridge = ShmMojoFfiBridge::discover();
    let inv = bridge.probe_c_accelerator_backends();
    assert!(inv.online_cpus >= 1);

    let a: Vec<f32> = (0..128).map(|i| ((i as f32) * 0.05).sin()).collect();
    let b: Vec<f32> = (0..128).map(|i| ((i as f32) * 0.05).cos()).collect();
    let dispatch = bridge
        .dispatch_arrow_shm_tensor(&a, &b, HGB_BACKEND_AVX2)
        .expect("dispatch_arrow_shm_tensor");
    assert!(dispatch.similarity.is_finite());

    let out = Command::new("python3")
        .arg(&script)
        .current_dir(&root)
        .output()
        .expect("execute scripts/bench-rtx-parity.py");
    assert!(
        out.status.success(),
        "bench-rtx-parity.py failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let report: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON from bench-rtx-parity.py");
    let edge_ratio = report["heterogeneous_scheduler_vs_rtx220w"]["edge_burst_32x128"]
        ["watts_efficiency_ratio_vs_220w_gpu"]
        .as_f64()
        .unwrap_or(0.0);
    assert!(edge_ratio > 10.0, "unexpectedly low edge efficiency ratio: {edge_ratio}");

    let speedup_x = report["ast_weights_hgwt2_startup"]["warm_startup_speedup_x"]
        .as_f64()
        .unwrap_or(0.0);
    assert!(speedup_x > 20.0, "unexpectedly low warm mmap speedup: {speedup_x}");

    assert_eq!(
        report["security_isolation"]["bpf_elf_valid"].as_bool(),
        Some(true)
    );
}
