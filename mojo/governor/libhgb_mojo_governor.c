/*
 * Hagibis Mojo High-Performance Dynamic Governor & PID Kernel C-ABI
 * libhgb_mojo_governor.so
 */

#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#include <stdint.h>

#define HGB_EXPORT __attribute__((visibility("default")))

HGB_EXPORT const char* hgb_mojo_governor_version(void) {
    return "1.0.0-mojo-governor";
}

HGB_EXPORT int hgb_mojo_governor_status(void) {
    return 1;
}

// Adaptive PID Step calculation with clamped anti-windup
HGB_EXPORT double hgb_mojo_pid_step(
    double current_value,
    double setpoint,
    double kp,
    double ki,
    double kd,
    double dt,
    double integral_in,
    double prev_error,
    double* integral_out
) {
    if (dt <= 0.0001) {
        dt = 0.001;
    }

    double error = current_value - setpoint;
    double p_term = kp * error;

    // Clamped anti-windup integration in [-2.0, 2.0]
    double integral = integral_in + ki * error * dt;
    if (integral > 2.0) integral = 2.0;
    if (integral < -2.0) integral = -2.0;

    if (integral_out) {
        *integral_out = integral;
    }

    double d_term = kd * (error - prev_error) / dt;
    return p_term + integral + d_term;
}

// Autonomous Telemetry Governor Decision Evaluator
// Actions:
// 1 = BOOST_PERFORMANCE (P99 > 200ms or queue > 10) -> workers=8, vcpus=4, mem=1024
// 2 = SETTLE_POWERSAVE (queue == 0 && p99 < 50ms for >= 15s) -> workers=2, vcpus=1, mem=256
// 3 = SETTLING (within 15s settle window) -> workers=nominal(4), vcpus=nominal(2), mem=nominal(512)
// 4 = BALANCED_NOMINAL -> workers=4, vcpus=2, mem=512
HGB_EXPORT int hgb_mojo_governor_evaluate(
    double p99_latency_ms,
    int64_t queue_depth,
    double elapsed_settle_s,
    int* out_action,
    int* out_workers,
    int* out_vcpus,
    int* out_mem_mb
) {
    int action = 4;
    int workers = 4;
    int vcpus = 2;
    int mem_mb = 512;

    if (p99_latency_ms > 200.0 || queue_depth > 10) {
        action = 1; // BOOST_PERFORMANCE
        workers = 8;
        vcpus = 4;
        mem_mb = 1024;
    } else if (queue_depth == 0 && p99_latency_ms < 50.0) {
        if (elapsed_settle_s >= 15.0) {
            action = 2; // SETTLE_POWERSAVE
            workers = 2;
            vcpus = 1;
            mem_mb = 256;
        } else {
            action = 3; // SETTLING
            workers = 4;
            vcpus = 2;
            mem_mb = 512;
        }
    } else {
        action = 4; // BALANCED_NOMINAL
        workers = 4;
        vcpus = 2;
        mem_mb = 512;
    }

    if (out_action) *out_action = action;
    if (out_workers) *out_workers = workers;
    if (out_vcpus) *out_vcpus = vcpus;
    if (out_mem_mb) *out_mem_mb = mem_mb;

    return 0;
}
