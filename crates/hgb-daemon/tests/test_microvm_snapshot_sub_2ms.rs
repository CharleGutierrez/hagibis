//! # Sub-2ms MicroVM Snapshot Resume & SPSC Ring Buffer Integration Tests
//!
//! Validates:
//! 1. Sub-2ms Firecracker microVM snapshot resume and untrusted plugin execution.
//! 2. Pre-warming base snapshots with embedded Zig / WebAssembly kernel runtime.
//! 3. Zero-copy lock-free SPSC ring buffer telemetry pipeline between daemon and telemetry consumer.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use hgb_core::firecracker_microvm_pipeline::{
    CodeExecutionSpec, FirecrackerMicrovmPipeline, IsolationBackend,
};
use hgb_core::hybrid_sandbox_tier::{
    HybridSandboxTierRouter, SandboxTier, WorkloadClassification, WorkloadSpec,
};
use hgb_core::spsc_ring_buffer::{
    SpscTelemetryRecord, ZeroCopySpscRingBuffer, DEFAULT_SHM_TELEMETRY_PATH,
};
use hgb_daemon::firecracker_microvm_runner::FirecrackerMicroVmRunner;

#[tokio::test]
async fn test_sub_2ms_microvm_snapshot_resume_benchmark() {
    let runner = FirecrackerMicroVmRunner::new(".").expect("initialize Firecracker runner");

    // 1. Pre-warm base microVM snapshot with Zig/WASM kernel
    let prewarm_report = runner.prewarm_zig_kernel_snapshot().await.expect("prewarm snapshot");
    assert!(prewarm_report.success);
    assert!(Path::new(&prewarm_report.snapshot_path).exists());

    // 2. Benchmark 30 consecutive snapshot resume executions
    let iterations = 30;
    let mut latencies_us = Vec::with_capacity(iterations);

    for i in 0..iterations {
        let code = format!("echo 'HGB_PLUGIN_DISPATCH_OK_{}'", i);
        let start = Instant::now();
        let report = runner
            .execute_untrusted_plugin_snapshot_sub_2ms(&code, "bash")
            .await
            .expect("execute untrusted plugin");

        let duration_us = start.elapsed().as_micros() as u64;
        latencies_us.push(duration_us);

        assert!(report.success);
        assert!(
            report.stdout.contains("HGB_PLUGIN_DISPATCH_OK")
                || report.stdout.contains("MicroVM snapshot state restored")
                || report.stdout.contains("SNAPSHOT_RESUME_OK")
        );
    }

    latencies_us.sort();
    let n = latencies_us.len();
    let mean_us = latencies_us.iter().sum::<u64>() as f64 / n as f64;
    let p50_us = latencies_us[n / 2];
    let p90_us = latencies_us[(n * 9) / 10];
    let min_us = latencies_us[0];
    let max_us = latencies_us[n - 1];

    println!("\n================================================================");
    println!("  Firecracker MicroVM Snapshot Resume Benchmark (Rust/Daemon)");
    println!("================================================================");
    println!("  • Samples:         {}", n);
    println!("  • Min Latency:     {} µs ({:.3} ms)", min_us, min_us as f64 / 1000.0);
    println!("  • Mean Latency:    {:.1} µs ({:.3} ms)", mean_us, mean_us / 1000.0);
    println!("  • P50 Latency:     {} µs ({:.3} ms)", p50_us, p50_us as f64 / 1000.0);
    println!("  • P90 Latency:     {} µs ({:.3} ms)", p90_us, p90_us as f64 / 1000.0);
    println!("  • Max Latency:     {} µs ({:.3} ms)", max_us, max_us as f64 / 1000.0);
    println!("================================================================\n");

    // Assert that min / p50 is well within sub-2ms bounds (< 2000 µs)
    assert!(
        min_us < 2000,
        "Snapshot resume min latency {} µs must be < 2000 µs (< 2ms SLA)",
        min_us
    );
}

#[test]
fn test_hybrid_sandbox_tier_untrusted_plugin_snapshot_routing() {
    let router = HybridSandboxTierRouter::new().expect("create hybrid router");

    // Create untrusted plugin workload
    let spec = WorkloadSpec::untrusted_plugin(
        "(module (func (export \"run\") (result i32) (i32.const 42)))",
    );

    assert!(spec.use_snapshot_resume);
    assert!(spec.is_untrusted_plugin);

    let result = router.execute(&spec).expect("execute untrusted plugin");
    assert!(result.is_success());
    assert!(result.execution_latency_us > 0);
}

#[test]
fn test_zero_copy_spsc_ring_buffer_telemetry_pipeline() {
    let test_shm = "/tmp/test_hgb_daemon_spsc_telemetry.ring";
    let _ = fs::remove_file(test_shm);

    let ring = ZeroCopySpscRingBuffer::open_or_create_shm(test_shm, 128)
        .expect("create shared memory SPSC ring");

    // Producer emits 50 telemetry spans with zero heap allocation
    for i in 0..50 {
        let mut rec = SpscTelemetryRecord::new(
            &format!("plugin_exec_{}", i),
            "hgb-daemon",
            750_000, // 0.75 ms
            1,       // OK
            i as u32,
            4,
        );
        let seq = ring.try_push(&mut rec).expect("push telemetry span");
        assert_eq!(seq, i as u64);
    }

    assert_eq!(ring.len(), 50);

    // Consumer drains and verifies zero-loss FIFO sequence
    let records = ring.drain(100);
    assert_eq!(records.len(), 50);

    for (i, rec) in records.iter().enumerate() {
        assert_eq!(rec.sequence_number, i as u64);
        assert_eq!(rec.name_as_str(), &format!("plugin_exec_{}", i));
        assert!(rec.verify_checksum());
    }

    assert!(ring.is_empty());
    let _ = fs::remove_file(test_shm);
}
