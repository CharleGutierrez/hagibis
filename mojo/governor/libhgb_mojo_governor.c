/*
 * Hagibis Mojo High-Performance Dynamic Governor & PID Kernel C-ABI (v2.0.0)
 * libhgb_mojo_governor.c
 */

#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../include/hagibis_mojo_ffi.h"

static _Atomic double g_kp = 2.0;
static _Atomic double g_ki = 0.5;
static _Atomic double g_kd = 1.0;
static _Atomic double g_integral = 0.0;
static _Atomic double g_prev_err = 0.0;
static _Atomic int32_t g_hyst_state = 0;
static _Atomic double g_err_deadband = 0.01;
static _Atomic double g_deriv_tau_s = 0.025;
static _Atomic double g_filtered_deriv = 0.0;
static _Atomic double g_filtered_err = 0.0;
static _Atomic double g_filtered_peak_temp = 0.0;
static _Atomic int32_t g_thermal_prev_action = 0;
static _Atomic double g_thermal_hyst_c = 2.5;

static inline double hgb_apply_deadband(double err, double deadband) {
    if (!isfinite(deadband) || deadband <= 0.0) {
        return err;
    }
    if (fabs(err) <= deadband) {
        return 0.0;
    }
    return (err > 0.0) ? (err - deadband) : (err + deadband);
}

static inline double hgb_deriv_lpf_alpha(double dt_s, double tau_s) {
    if (!isfinite(tau_s) || tau_s <= 0.0) {
        return 1.0;
    }
    return dt_s / (tau_s + dt_s);
}

HGB_EXPORT const char* hgb_mojo_governor_version(void) {
    return "2.0.0-mojo-governor-cffi";
}

HGB_EXPORT int hgb_mojo_governor_status(void) {
    return 1;
}

#if defined(__x86_64__) || defined(_M_X64)
#include <cpuid.h>
#endif

static void hgb_detect_simd_flags(int32_t* out_avx2, int32_t* out_avx512f) {
    *out_avx2 = 0;
    *out_avx512f = 0;
#if defined(__x86_64__) || defined(_M_X64)
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    if (__get_cpuid_max(0, NULL) >= 7 && __get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx)) {
        *out_avx2 = (ebx & bit_AVX2) ? 1 : 0;
        *out_avx512f = (ebx & bit_AVX512F) ? 1 : 0;
    }
#endif
}

HGB_EXPORT int hgb_mojo_governor_hw_probe(HgbMojoHwCapabilities* out_caps) {
    if (!out_caps) {
        return -1;
    }
    memset(out_caps, 0, sizeof(*out_caps));
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    out_caps->online_cpus = (ncpu > 0) ? (int32_t)ncpu : 1;
    hgb_detect_simd_flags(&out_caps->has_avx2, &out_caps->has_avx512f);
    out_caps->has_intel_npu = (access("/dev/accel/accel0", F_OK) == 0) ? 1 : 0;
    out_caps->has_drm_render = (access("/dev/dri/renderD128", F_OK) == 0) ? 1 : 0;

    double max_temp = 0.0;
    for (int z = 0; z < 16; ++z) {
        char path[64];
        snprintf(path, sizeof(path), "/sys/class/thermal/thermal_zone%d/temp", z);
        FILE* fp = fopen(path, "r");
        if (!fp) {
            continue;
        }
        long milli_c = 0;
        if (fscanf(fp, "%ld", &milli_c) == 1) {
            double c = (double)milli_c / 1000.0;
            if (c > max_temp && c < 150.0) {
                max_temp = c;
            }
        }
        fclose(fp);
    }
    out_caps->cpu_pkg_temp_c = max_temp;
    return 0;
}

HGB_EXPORT double hgb_mojo_pid_hysteresis_step(double current_err, double dt_s) {
    if (!isfinite(current_err)) {
        /* Reject non-finite telemetry injection: isolate/open governor safely without poisoning state */
        atomic_store(&g_hyst_state, 2);
        return 2.5;
    }
    if (!isfinite(dt_s) || dt_s <= 0.0001) {
        dt_s = 0.001;
    } else if (dt_s > 60.0) {
        dt_s = 60.0;
    }
    double deadband = atomic_load(&g_err_deadband);
    double tau_s = atomic_load(&g_deriv_tau_s);
    double eff_err = hgb_apply_deadband(current_err, deadband);

    double kp = atomic_load(&g_kp);
    double ki = atomic_load(&g_ki);
    double kd = atomic_load(&g_kd);
    double integral = atomic_load(&g_integral);
    double prev_err = atomic_load(&g_prev_err);
    double prev_fd = atomic_load(&g_filtered_deriv);
    int32_t cur_state = atomic_load(&g_hyst_state);

    if (!isfinite(integral)) integral = 0.0;
    if (!isfinite(prev_err)) prev_err = 0.0;
    if (!isfinite(prev_fd)) prev_fd = 0.0;

    if (eff_err != 0.0) {
        integral += eff_err * dt_s;
        if (!isfinite(integral)) integral = 0.0;
        if (integral > 10.0) integral = 10.0;
        if (integral < -10.0) integral = -10.0;
    }

    double raw_deriv = (eff_err - prev_err) / dt_s;
    double alpha = hgb_deriv_lpf_alpha(dt_s, tau_s);
    double deriv = prev_fd + alpha * (raw_deriv - prev_fd);
    double output = kp * eff_err + ki * integral + kd * deriv;
    if (!isfinite(output)) {
        atomic_store(&g_hyst_state, 2);
        return 2.5;
    }

    atomic_store(&g_integral, integral);
    atomic_store(&g_prev_err, eff_err);
    atomic_store(&g_filtered_err, eff_err);
    atomic_store(&g_filtered_deriv, deriv);

    double mag = fabs(output);
    if (cur_state == 0) {
        if (mag >= 2.5) cur_state = 2;
        else if (mag >= 1.0) cur_state = 1;
    } else if (cur_state == 1) {
        if (mag >= 2.5) cur_state = 2;
        else if (mag < 0.5) cur_state = 0;
    } else if (cur_state == 2) {
        if (mag < 1.5) cur_state = 3;
    } else {
        if (mag < 0.5) cur_state = 0;
        else if (mag >= 2.5) cur_state = 2;
    }
    atomic_store(&g_hyst_state, cur_state);
    return output;
}

HGB_EXPORT int32_t hgb_mojo_pid_get_state(void) {
    return atomic_load(&g_hyst_state);
}

HGB_EXPORT int32_t hgb_mojo_pid_reset(double kp, double ki, double kd) {
    atomic_store(&g_kp, (isfinite(kp) && kp > 0.0) ? kp : 2.0);
    atomic_store(&g_ki, (isfinite(ki) && ki >= 0.0) ? ki : 0.5);
    atomic_store(&g_kd, (isfinite(kd) && kd >= 0.0) ? kd : 1.0);
    atomic_store(&g_integral, 0.0);
    atomic_store(&g_prev_err, 0.0);
    atomic_store(&g_hyst_state, 0);
    atomic_store(&g_err_deadband, 0.01);
    atomic_store(&g_deriv_tau_s, 0.025);
    atomic_store(&g_filtered_deriv, 0.0);
    atomic_store(&g_filtered_err, 0.0);
    atomic_store(&g_filtered_peak_temp, 0.0);
    atomic_store(&g_thermal_prev_action, 0);
    atomic_store(&g_thermal_hyst_c, 2.5);
    return 0;
}

HGB_EXPORT int32_t hgb_mojo_pid_set_filter(
    double err_deadband,
    double deriv_tau_s,
    double thermal_hyst_c
) {
    if (!isfinite(err_deadband) || err_deadband < 0.0 ||
        !isfinite(deriv_tau_s) || deriv_tau_s < 0.0 ||
        !isfinite(thermal_hyst_c) || thermal_hyst_c < 0.0) {
        return -1;
    }
    atomic_store(&g_err_deadband, err_deadband);
    atomic_store(&g_deriv_tau_s, deriv_tau_s);
    atomic_store(&g_thermal_hyst_c, thermal_hyst_c);
    return 0;
}

HGB_EXPORT int32_t hgb_mojo_spsc_ring_drain(const char* shm_path, intptr_t max_records) {
    if (!shm_path || max_records <= 0) {
        return max_records <= 0 ? 0 : -1;
    }
    int fd = open(shm_path, O_RDWR | O_NOFOLLOW);
    if (fd < 0) {
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 256 ||
        (uint64_t)st.st_size > (UINT64_C(1) << 30)) {
        close(fd);
        return -2;
    }
    size_t map_sz = (size_t)st.st_size;
    void* addr = mmap(NULL, map_sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (addr == MAP_FAILED) {
        return -3;
    }
    uint64_t magic = *(const uint64_t*)((const uint8_t*)addr + 0);
    if (magic != UINT64_C(0x5350534352494E47)) { /* "SPSCRING" */
        munmap(addr, map_sz);
        return -4;
    }
    uint32_t slot_sz = *(const uint32_t*)((const uint8_t*)addr + 12);
    uint32_t cap = *(const uint32_t*)((const uint8_t*)addr + 16);
    if (cap == 0 || cap > (UINT32_C(1) << 24) || (cap & (cap - 1)) != 0) {
        munmap(addr, map_sz);
        return -5;
    }
    if (slot_sz > 0) {
        uint64_t need = UINT64_C(256) + (uint64_t)cap * (uint64_t)slot_sz;
        if (need > (uint64_t)map_sz) {
            munmap(addr, map_sz);
            return -5;
        }
    }
    _Atomic uint64_t* head_ptr = (_Atomic uint64_t*)((uint8_t*)addr + 64);
    _Atomic uint64_t* tail_ptr = (_Atomic uint64_t*)((uint8_t*)addr + 128);
    uint64_t head = atomic_load_explicit(head_ptr, memory_order_acquire);
    uint64_t tail = atomic_load_explicit(tail_ptr, memory_order_relaxed);
    if (head <= tail) {
        munmap(addr, map_sz);
        return 0;
    }
    uint64_t avail = head - tail;
    if (avail > (uint64_t)cap) {
        munmap(addr, map_sz);
        return -6;
    }
    uint64_t capped_max = ((uint64_t)max_records < (uint64_t)INT32_MAX)
                              ? (uint64_t)max_records
                              : (uint64_t)INT32_MAX;
    uint64_t to_drain = (avail < capped_max) ? avail : capped_max;
    atomic_store_explicit(tail_ptr, tail + to_drain, memory_order_release);
    munmap(addr, map_sz);
    return (int32_t)to_drain;
}

// Adaptive PID Step calculation with clamped anti-windup in [-10.0, 10.0]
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
    if (!isfinite(current_value) || !isfinite(setpoint) || !isfinite(kp) ||
        !isfinite(ki) || !isfinite(kd) || !isfinite(integral_in) || !isfinite(prev_error)) {
        if (integral_out) {
            *integral_out = 0.0;
        }
        return 0.0;
    }
    if (!isfinite(dt) || dt <= 0.0001) {
        dt = 0.001;
    }

    double raw_error = current_value - setpoint;
    double deadband = atomic_load(&g_err_deadband);
    double tau_s = atomic_load(&g_deriv_tau_s);
    double eff_error = hgb_apply_deadband(raw_error, deadband);
    double prev_eff = hgb_apply_deadband(prev_error, deadband);
    double p_term = kp * eff_error;

    double integral = integral_in;
    if (eff_error != 0.0) {
        integral = integral_in + ki * eff_error * dt;
        if (!isfinite(integral)) integral = 0.0;
        if (integral > 10.0) integral = 10.0;
        if (integral < -10.0) integral = -10.0;
    }

    if (integral_out) {
        *integral_out = integral;
    }

    double alpha = hgb_deriv_lpf_alpha(dt, tau_s);
    double d_term = kd * alpha * ((eff_error - prev_eff) / dt);
    double out = p_term + integral + d_term;
    return isfinite(out) ? out : 0.0;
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

    if (!isfinite(p99_latency_ms) || !isfinite(elapsed_settle_s)) {
        action = 4;
        workers = 4;
        vcpus = 2;
        mem_mb = 512;
    } else if (p99_latency_ms > 200.0 || queue_depth > 10) {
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

HGB_EXPORT int32_t hgb_mojo_thermal_protection_step(
    double cpu_temp_c,
    double gpu_temp_c,
    double mem_used_pct,
    double thermal_warn_c,
    double thermal_crit_c,
    int32_t current_workers,
    int32_t* out_action,
    int32_t* out_max_freq_pct,
    int32_t* out_target_workers
) {
    int32_t base_workers = (current_workers > 0) ? current_workers : 1;
    if (!isfinite(cpu_temp_c) || !isfinite(gpu_temp_c) || !isfinite(mem_used_pct) ||
        !isfinite(thermal_warn_c) || !isfinite(thermal_crit_c)) {
        if (out_action) *out_action = 2;
        if (out_max_freq_pct) *out_max_freq_pct = 50;
        if (out_target_workers) *out_target_workers = 1;
        return 2;
    }

    double warn_c = (thermal_warn_c >= 40.0) ? thermal_warn_c : 75.0;
    double crit_c = (thermal_crit_c > warn_c + 2.0)
                        ? thermal_crit_c
                        : ((warn_c + 5.0 > 84.0) ? (warn_c + 5.0) : 84.0);
    double peak_temp = (cpu_temp_c > gpu_temp_c) ? cpu_temp_c : gpu_temp_c;
    double prev_filtered = atomic_load(&g_filtered_peak_temp);
    double filtered_temp = peak_temp;
    if (isfinite(prev_filtered) && prev_filtered > 0.0) {
        double t_alpha = (peak_temp >= crit_c + 2.0) ? 0.75 : 0.35;
        filtered_temp = prev_filtered + t_alpha * (peak_temp - prev_filtered);
    }
    atomic_store(&g_filtered_peak_temp, filtered_temp);

    int32_t prev_action = atomic_load(&g_thermal_prev_action);
    double hyst_c = atomic_load(&g_thermal_hyst_c);
    if (!isfinite(hyst_c) || hyst_c < 0.0) hyst_c = 2.5;

    int32_t action = 0;
    int32_t max_freq_pct = 100;
    int32_t target_workers = base_workers;

    if (filtered_temp >= crit_c || mem_used_pct >= 92.0 ||
        (prev_action == 2 && (filtered_temp >= (crit_c - hyst_c) || mem_used_pct >= 90.0))) {
        action = 2;
        max_freq_pct = 50;
        target_workers = 1;
    } else if (filtered_temp >= warn_c || mem_used_pct >= 85.0 ||
               (prev_action >= 1 && (filtered_temp >= (warn_c - hyst_c) || mem_used_pct >= 82.0))) {
        action = 1;
        max_freq_pct = 75;
        target_workers = (base_workers / 2 > 1) ? (base_workers / 2) : 1;
    }
    atomic_store(&g_thermal_prev_action, action);

    if (out_action) *out_action = action;
    if (out_max_freq_pct) *out_max_freq_pct = max_freq_pct;
    if (out_target_workers) *out_target_workers = target_workers;
    return action;
}
