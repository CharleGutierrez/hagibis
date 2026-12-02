//! Integration Tests for Lock-Free MPSC Ring Buffers Backed by Mojo Vectorized SIMD Operations
//!
//! Verifies:
//! 1. 4 concurrent producers x 250,000 events = 1,000,000 events zero-drop telemetry pipeline
//!    backed by Mojo SIMD batch reduction and Holt-EWMA PID governance (`>= 1M+ events/sec` in `--release`).
//! 2. Open-loop stall watchdog detection, sequence gap detection, chaos overload throttling, and recovery.
//! 3. Dynamic `libhgb_mojo_governor.so` symbol loading and scalar-vs-Mojo-SIMD numerical parity (`< 1e-6`).

use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Instant;

use hgb_wasm_kernel::mpsc_ring_buffer::{
    benchmark_mojo_simd_mpsc_1m_events, scalar_reference_batch_reduce,
    scalar_reference_pid_govern, GovernorCircuitState, LockFreeMpscRingBuffer,
    MojoGovernorSimdBridge, MojoSimdMpscTelemetryPipeline, OpenLoopThrottleState,
    FLAG_CHECKSUM_ADLER32,
};

// ============================================================================
// TEST 1: 4 PRODUCERS x 250,000 = 1,000,000 EVENTS ZERO-DROP & MOJO SIMD
// ============================================================================

#[test]
fn test_mojo_simd_mpsc_1m_events_zero_drop_multi_producer() {
    const NUM_PRODUCERS: usize = 4;
    const EVENTS_PER_PRODUCER: usize = 250_000;
    const TOTAL_EVENTS: usize = NUM_PRODUCERS * EVENTS_PER_PRODUCER;

    // 1A. Direct LockFreeMpscRingBuffer + MojoSimdMpscTelemetryPipeline 1,000,000-event run
    let ring = Arc::new(
        LockFreeMpscRingBuffer::new(8192, 16, 0x1000_0001)
            .expect("create LockFreeMpscRingBuffer"),
    );
    let mut pipeline = MojoSimdMpscTelemetryPipeline::with_ring(
        Arc::clone(&ring),
        512,
        0.30,
        0.10,
        10_000_000_000, // 10s guard so busy debug CI doesn't false-trip
    )
    .expect("create MojoSimdMpscTelemetryPipeline");

    assert!(
        pipeline.executed_with_mojo(),
        "libhgb_mojo_governor.so must be loaded and active"
    );
    assert!(
        pipeline.are_scratch_buffers_64_byte_aligned(),
        "reusable SIMD scratch buffers must be 64-byte aligned"
    );

    let start_barrier = Arc::new(Barrier::new(NUM_PRODUCERS + 1));
    let mut producer_handles = Vec::with_capacity(NUM_PRODUCERS);

    let mut expected_total_sum = 0.0f64;
    for prod_id in 0..NUM_PRODUCERS {
        for idx in 0..EVENTS_PER_PRODUCER {
            expected_total_sum += 0.05 + (((prod_id + idx) & 7) as f64) * 0.01;
        }
    }

    for prod_id in 0..NUM_PRODUCERS {
        let producer = pipeline.producer_handle();
        let barrier = Arc::clone(&start_barrier);
        producer_handles.push(thread::spawn(move || {
            const CHUNK: usize = 64;
            let mut metrics_buf = [0.0f64; CHUNK];
            let mut ts_buf = [0u64; CHUNK];
            let base_ts = 1_700_000_000_000_000_000u64 + (prod_id as u64) * 100;

            barrier.wait();

            let mut pushed = 0usize;
            while pushed < EVENTS_PER_PRODUCER {
                let n = (EVENTS_PER_PRODUCER - pushed).min(CHUNK);
                for k in 0..n {
                    let idx = pushed + k;
                    metrics_buf[k] = 0.05 + (((prod_id + idx) & 7) as f64) * 0.01;
                    ts_buf[k] = base_ts + (idx as u64);
                }
                let committed = producer
                    .enqueue_telemetry_batch_zero_drop(prod_id as u64, &metrics_buf[..n], &ts_buf[..n])
                    .expect("zero-drop batch enqueue must succeed");
                assert_eq!(committed, n);
                pushed += n;
            }
        }));
    }

    start_barrier.wait();
    let t0 = Instant::now();

    let mut drained_total = 0usize;
    let mut observed_sum = 0.0f64;
    let mut observed_min_seq = u64::MAX;
    let mut observed_max_seq = 0u64;
    let mut any_seq_gap = false;
    let mut all_mojo = true;

    while drained_total < TOTAL_EVENTS {
        let rep = pipeline
            .drain_and_govern_batch()
            .expect("drain_and_govern_batch must succeed");
        if rep.batch_count > 0 {
            drained_total += rep.batch_count;
            observed_sum += rep.sum_metric;
            observed_min_seq = observed_min_seq.min(rep.min_seq);
            observed_max_seq = observed_max_seq.max(rep.max_seq);
            any_seq_gap |= rep.sequence_gap_detected;
            all_mojo &= rep.executed_with_mojo;
        } else {
            std::hint::spin_loop();
        }
    }

    for h in producer_handles {
        h.join().expect("producer thread must not panic");
    }

    let elapsed = t0.elapsed();
    let throughput = (TOTAL_EVENTS as f64) / elapsed.as_secs_f64();

    assert_eq!(drained_total, TOTAL_EVENTS);
    assert_eq!(pipeline.total_drained(), TOTAL_EVENTS as u64);
    assert_eq!(pipeline.total_dropped(), 0);
    assert!(ring.is_empty());
    assert!(all_mojo, "every batch must execute via Mojo SIMD");
    assert!(!any_seq_gap, "monotonic ring tickets must have zero gaps");
    assert_eq!(observed_min_seq, 0);
    assert_eq!(observed_max_seq, (TOTAL_EVENTS - 1) as u64);
    assert!(
        (observed_sum - expected_total_sum).abs() < 1e-3,
        "sum mismatch: observed={}, expected={}",
        observed_sum,
        expected_total_sum
    );

    // 1B. Run integrated benchmark_mojo_simd_mpsc_1m_events helper (4 x 250,000 = 1,000,000)
    let report = benchmark_mojo_simd_mpsc_1m_events(NUM_PRODUCERS, EVENTS_PER_PRODUCER)
        .expect("benchmark_mojo_simd_mpsc_1m_events must succeed");

    println!(
        "\n[MOJO-SIMD-MPSC-1M] pipeline_throughput={:.0} events/s ({:.2} ms) | bench_throughput={:.0} events/s ({:.2} ms) | dropped={} | waits={} | mojo={}",
        throughput,
        elapsed.as_secs_f64() * 1000.0,
        report.throughput_events_per_sec,
        report.duration_nanos as f64 / 1_000_000.0,
        report.total_dropped,
        report.overflow_backpressure_waits,
        report.executed_with_mojo
    );

    assert_eq!(report.total_events, TOTAL_EVENTS);
    assert_eq!(report.total_dropped, 0);
    assert!(report.executed_with_mojo);
    assert_eq!(report.min_seq, 0);
    assert_eq!(report.max_seq, (TOTAL_EVENTS - 1) as u64);

    // 1C. Verify single-event enqueue_telemetry_zero_drop under tight ring backpressure (capacity=16)
    let mut small_pipeline = MojoSimdMpscTelemetryPipeline::new(16, 8, 0.3, 0.1, 10_000_000_000)
        .expect("create small pipeline")
        .with_checksum_flags(FLAG_CHECKSUM_ADLER32);
    let small_prod = small_pipeline.producer_handle();
    let mut small_handles = Vec::new();
    for tid in 0..4u64 {
        let p = small_prod.clone();
        small_handles.push(thread::spawn(move || {
            for i in 0..500u64 {
                p.enqueue_telemetry_zero_drop(tid, 0.08, 2_000_000 + i)
                    .expect("single-event zero-drop enqueue");
            }
        }));
    }
    let mut small_drained = 0usize;
    while small_drained < 2_000 {
        let rep = small_pipeline.drain_and_govern_batch().unwrap();
        small_drained += rep.batch_count;
        if rep.batch_count == 0 {
            thread::yield_now();
        }
    }
    for h in small_handles {
        h.join().unwrap();
    }
    assert_eq!(small_drained, 2_000);
    assert_eq!(small_pipeline.total_dropped(), 0);
    assert!(
        small_pipeline.overflow_backpressure_waits() > 0,
        "tight ring must exercise adaptive backpressure without dropping"
    );

    #[cfg(not(debug_assertions))]
    {
        assert!(
            throughput >= 1_000_000.0,
            "Release pipeline throughput must be >= 1,000,000 events/sec, got {:.1}",
            throughput
        );
        assert!(
            report.throughput_events_per_sec >= 1_000_000.0,
            "Release benchmark_mojo_simd_mpsc_1m_events must be >= 1,000,000 events/sec, got {:.1}",
            report.throughput_events_per_sec
        );
    }
}

// ============================================================================
// TEST 2: OPEN-LOOP STALL WATCHDOG DETECTION & RECOVERY
// ============================================================================

#[test]
fn test_open_loop_stall_watchdog_detection_and_recovery() {
    let stall_timeout_ns = 10_000_000u64; // 10 ms stall threshold
    let mut pipeline =
        MojoSimdMpscTelemetryPipeline::new(64, 16, 0.4, 0.2, stall_timeout_ns)
            .expect("create pipeline");
    assert!(pipeline.executed_with_mojo());

    // 1. Healthy baseline batch
    let base_ts = 1_000_000_000u64;
    for i in 0..8u64 {
        pipeline
            .enqueue_telemetry_zero_drop(1, 0.08, base_ts + i * 1_000)
            .unwrap();
    }
    let b1 = pipeline.drain_and_govern_batch().unwrap();
    assert_eq!(b1.batch_count, 8);
    assert!(b1.executed_with_mojo);
    assert!(!b1.stall_detected);
    assert_eq!(b1.circuit_state, GovernorCircuitState::Closed);

    let h1 = pipeline.evaluate_open_loop_health(base_ts + 20_000);
    assert_eq!(h1.state, OpenLoopThrottleState::Nominal);
    assert_eq!(h1.throttle_backoff_us, 0);
    assert!(!h1.stall_detected);

    // 2. Simulate consumer stall: producers push events while consumer freezes > stall_timeout_ns
    let stalled_ts = base_ts + 50_000_000; // +50 ms (> 10 ms timeout)
    for i in 0..8u64 {
        pipeline
            .enqueue_telemetry_zero_drop(2, 0.09, stalled_ts + i * 1_000)
            .unwrap();
    }

    // Watchdog observes pending items sitting beyond stall_timeout_ns
    let h_stalled = pipeline.evaluate_open_loop_health(stalled_ts + 5_000_000);
    assert!(h_stalled.stall_detected);
    assert!(h_stalled.stalled_duration_ns > stall_timeout_ns);
    assert_eq!(h_stalled.circuit_state, GovernorCircuitState::Open);
    assert!(
        matches!(
            h_stalled.state,
            OpenLoopThrottleState::StallMitigated | OpenLoopThrottleState::CircuitBreakerTripped
        ),
        "expected StallMitigated or CircuitBreakerTripped, got {:?}",
        h_stalled.state
    );
    assert!(h_stalled.throttle_backoff_us > 0);

    // Draining the delayed batch also triggers Mojo SIMD stall detection
    let b2 = pipeline.drain_and_govern_batch().unwrap();
    assert!(b2.executed_with_mojo);
    assert!(b2.stall_detected);
    assert_eq!(b2.circuit_state, GovernorCircuitState::Open);

    // 3. Recovery: subsequent healthy batches within stall_timeout_ns step OPEN -> RECOVERY -> CLOSED
    let rec1_ts = stalled_ts + 500_000; // +0.5 ms (< 10 ms)
    for i in 0..8u64 {
        pipeline
            .enqueue_telemetry_zero_drop(1, 0.05, rec1_ts + i * 1_000)
            .unwrap();
    }
    let b3 = pipeline.drain_and_govern_batch().unwrap();
    assert!(!b3.stall_detected);
    assert_eq!(b3.circuit_state, GovernorCircuitState::Recovery);
    let h_rec1 = pipeline.evaluate_open_loop_health(rec1_ts + 100_000);
    assert_eq!(h_rec1.state, OpenLoopThrottleState::CoolingRecovery);

    let rec2_ts = rec1_ts + 500_000;
    for i in 0..8u64 {
        pipeline
            .enqueue_telemetry_zero_drop(1, 0.05, rec2_ts + i * 1_000)
            .unwrap();
    }
    let b4 = pipeline.drain_and_govern_batch().unwrap();
    assert!(!b4.stall_detected);
    assert_eq!(b4.circuit_state, GovernorCircuitState::Closed);
    let h_rec2 = pipeline.evaluate_open_loop_health(rec2_ts + 100_000);
    assert_eq!(h_rec2.state, OpenLoopThrottleState::Nominal);
    assert_eq!(h_rec2.throttle_backoff_us, 0);

    // 4. Chaos overload: fill >= 90% of ring capacity -> CircuitBreakerTripped
    for i in 0..60u64 {
        pipeline
            .enqueue_telemetry_zero_drop(3, 0.1, rec2_ts + 200_000 + i)
            .unwrap();
    }
    let h_overload = pipeline.evaluate_open_loop_health(rec2_ts + 201_000);
    assert!(h_overload.chaos_overload);
    assert_eq!(h_overload.state, OpenLoopThrottleState::CircuitBreakerTripped);
    assert_eq!(h_overload.circuit_state, GovernorCircuitState::Open);
    assert!(h_overload.throttle_backoff_us >= 2_000);

    // 5. Sequence discontinuity detection inside Mojo SIMD pid_govern
    let bridge = MojoGovernorSimdBridge::global().expect("load Mojo bridge");
    let metrics = [0.05, 0.05, 0.05, 0.05, 0.05, 0.05];
    let ts_seq = [10_000u64, 11_000, 12_000, 13_000, 14_000, 15_000];
    let gap_seqs = [10u64, 11, 12, 15, 16, 17]; // Gap between 12 and 15
    let mut ewma = 0.0;
    let mut trend = 0.0;
    let mut cstate = 0i32;
    let gap_res = bridge
        .simd_pid_govern(
            &metrics,
            &ts_seq,
            &gap_seqs,
            0.3,
            0.1,
            10_000_000,
            9_000,
            &mut ewma,
            &mut trend,
            &mut cstate,
        )
        .expect("simd_pid_govern on sequence gap");
    assert!(gap_res.executed_with_mojo);
    assert!(gap_res.stall_detected);
    assert_eq!(gap_res.circuit_state, GovernorCircuitState::Open);
}

// ============================================================================
// TEST 3: MOJO SYMBOL LOADING & SCALAR-VS-MOJO-SIMD NUMERICAL PARITY
// ============================================================================

#[test]
fn test_mojo_governor_dynamic_symbols_and_simd_scalar_parity() {
    let bridge = MojoGovernorSimdBridge::discover()
        .expect("libhgb_mojo_governor.so must be discovered dynamically");
    assert!(bridge.verify_symbols_loaded());
    assert!(
        bridge.loaded_path().contains("libhgb_mojo_governor.so"),
        "unexpected library path: {}",
        bridge.loaded_path()
    );

    // Cover unaligned SIMD lengths, exact 4-wide multiples, odd remainders, negative values, and spikes
    for &len in &[1usize, 2, 3, 4, 5, 7, 8, 13, 63, 257, 1025] {
        let mut metrics = Vec::with_capacity(len);
        let mut timestamps = Vec::with_capacity(len);
        let mut seqs = Vec::with_capacity(len);

        for i in 0..len {
            let val = if i % 11 == 0 {
                -0.25 + (i as f64) * 0.001
            } else {
                0.07 * ((i % 9) as f64) + 0.015 * ((i % 5) as f64)
            };
            metrics.push(val);
            timestamps.push(1_700_000_000_000_000_000u64 + (i as u64) * 1_500);
            seqs.push(500 + (i as u64));
        }

        let mojo_red = bridge
            .simd_batch_reduce(&metrics, &timestamps, &seqs)
            .expect("mojo simd_batch_reduce");
        let ref_red = scalar_reference_batch_reduce(&metrics, &timestamps, &seqs)
            .expect("scalar reference batch reduce");

        assert!(mojo_red.executed_with_mojo);
        assert_eq!(mojo_red.count, ref_red.count);
        assert!(
            (mojo_red.sum - ref_red.sum).abs() < 1e-6,
            "sum parity failed at len={}: mojo={}, ref={}",
            len,
            mojo_red.sum,
            ref_red.sum
        );
        assert!(
            (mojo_red.max - ref_red.max).abs() < 1e-6,
            "max parity failed at len={}: mojo={}, ref={}",
            len,
            mojo_red.max,
            ref_red.max
        );
        assert_eq!(mojo_red.min_seq, ref_red.min_seq);
        assert_eq!(mojo_red.max_seq, ref_red.max_seq);
        assert_eq!(
            mojo_red.xor_checksum, ref_red.xor_checksum,
            "XOR digest parity failed at len={}",
            len
        );

        // Compare multi-step PID govern state parity between Mojo SIMD and scalar reference
        let mut m_ewma = 0.0;
        let mut m_trend = 0.0;
        let mut m_state = 0i32;

        let mut r_ewma = 0.0;
        let mut r_trend = 0.0;
        let mut r_state = 0i32;

        let mojo_pid = bridge
            .simd_pid_govern(
                &metrics,
                &timestamps,
                &seqs,
                0.35,
                0.15,
                100_000_000,
                0,
                &mut m_ewma,
                &mut m_trend,
                &mut m_state,
            )
            .expect("mojo simd_pid_govern");
        let ref_pid = scalar_reference_pid_govern(
            &metrics,
            &timestamps,
            &seqs,
            0.35,
            0.15,
            100_000_000,
            0,
            &mut r_ewma,
            &mut r_trend,
            &mut r_state,
        )
        .expect("scalar reference pid govern");

        assert!(mojo_pid.executed_with_mojo);
        assert!((mojo_pid.ewma_level - ref_pid.ewma_level).abs() < 1e-6);
        assert!((mojo_pid.ewma_trend - ref_pid.ewma_trend).abs() < 1e-6);
        assert!((mojo_pid.pid_output - ref_pid.pid_output).abs() < 1e-6);
        assert_eq!(mojo_pid.circuit_state, ref_pid.circuit_state);
        assert_eq!(mojo_pid.stall_detected, ref_pid.stall_detected);
    }
}
