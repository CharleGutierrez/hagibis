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
static double g_bound_state_block[16] = {
    1346980913.0, 2.0, 0.5, 1.0, 0.0, 0.0, 0.0, 0.01, 0.025, 0.0, 0.0, 0.0, 0.0, 2.5, 1346980914.0, 0.0
};

HGB_EXPORT int32_t hgb_mojo_pid_init_buffer(double* state_ptr, double kp, double ki, double kd) {
    if (!state_ptr || (((uintptr_t)state_ptr) & 7u) != 0) {
        return -1;
    }
    state_ptr[0] = 1346980913.0;
    state_ptr[1] = (isfinite(kp) && kp > 0.0) ? kp : 2.0;
    state_ptr[2] = (isfinite(ki) && ki >= 0.0) ? ki : 0.5;
    state_ptr[3] = (isfinite(kd) && kd >= 0.0) ? kd : 1.0;
    for (int i = 4; i <= 12; ++i) {
        state_ptr[i] = 0.0;
    }
    state_ptr[7] = 0.01;
    state_ptr[8] = 0.025;
    state_ptr[13] = 2.5;
    state_ptr[14] = 1346980914.0;
    state_ptr[15] = 0.0;
    return 0;
}

HGB_EXPORT double* hgb_mojo_pid_bind_shm(void) {
    if (g_bound_state_block[14] != 1346980914.0) {
        hgb_mojo_pid_init_buffer(g_bound_state_block, 2.0, 0.5, 1.0);
    }
    return g_bound_state_block;
}

HGB_EXPORT int32_t hgb_mojo_pid_unbind_shm(double* state_ptr) {
    return state_ptr ? 0 : -1;
}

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

/* Safe, bounds-checked, alignment-independent readers eliminating raw pointer casts */
static inline int32_t hgb_safe_read_u32_le(const uint8_t* base, size_t total_len, size_t offset, uint32_t* out) {
    if (!base || !out || offset > total_len || (total_len - offset) < sizeof(uint32_t)) {
        return -1;
    }
    memcpy(out, base + offset, sizeof(uint32_t));
    return 0;
}

static inline int32_t hgb_safe_read_u64_le(const uint8_t* base, size_t total_len, size_t offset, uint64_t* out) {
    if (!base || !out || offset > total_len || (total_len - offset) < sizeof(uint64_t)) {
        return -1;
    }
    memcpy(out, base + offset, sizeof(uint64_t));
    return 0;
}

static _Atomic uint64_t g_tracked_view_generation = 1;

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
    const uint8_t* bytes = (const uint8_t*)addr;
    uint64_t magic = 0;
    uint32_t slot_sz = 0;
    uint32_t cap = 0;
    if (hgb_safe_read_u64_le(bytes, map_sz, 0, &magic) != 0 ||
        magic != UINT64_C(0x5350534352494E47)) { /* "SPSCRING" */
        munmap(addr, map_sz);
        return -4;
    }
    if (hgb_safe_read_u32_le(bytes, map_sz, 12, &slot_sz) != 0 ||
        hgb_safe_read_u32_le(bytes, map_sz, 16, &cap) != 0 ||
        cap == 0 || cap > (UINT32_C(1) << 24) || (cap & (cap - 1)) != 0) {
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
    if (map_sz < 136u) {
        munmap(addr, map_sz);
        return -5;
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

HGB_EXPORT double hgb_mojo_pid_hysteresis_step_at_ptr(
    double* state_ptr,
    double current_err,
    double dt_s
) {
    if (!state_ptr || (((uintptr_t)state_ptr) & 7u) != 0) {
        return 2.5;
    }
    if (state_ptr[0] != 1346980913.0 || state_ptr[14] != 1346980914.0) {
        hgb_mojo_pid_init_buffer(state_ptr, 2.0, 0.5, 1.0);
    }
    if (!isfinite(current_err)) {
        state_ptr[6] = 2.0;
        return 2.5;
    }
    if (!isfinite(dt_s) || dt_s <= 0.0001) dt_s = 0.01;
    else if (dt_s > 60.0) dt_s = 60.0;

    double kp = state_ptr[1];
    double ki = state_ptr[2];
    double kd = state_ptr[3];
    double integral = state_ptr[4];
    double prev_err = state_ptr[5];
    double cur_state = state_ptr[6];
    double deadband = state_ptr[7];
    double tau_s = state_ptr[8];
    double prev_fd = state_ptr[9];

    double eff_err = hgb_apply_deadband(current_err, deadband);
    double raw_deriv = (eff_err - prev_err) / dt_s;
    if (!isfinite(raw_deriv)) raw_deriv = 0.0;
    double alpha = hgb_deriv_lpf_alpha(dt_s, tau_s);
    double deriv = prev_fd + alpha * (raw_deriv - prev_fd);
    if (deriv > 25.0) deriv = 25.0;
    else if (deriv < -25.0) deriv = -25.0;

    if (eff_err != 0.0) {
        integral += eff_err * dt_s;
        if (!isfinite(integral)) integral = 0.0;
        if (integral > 10.0) integral = 10.0;
        if (integral < -10.0) integral = -10.0;
    }
    double u_unsat = kp * eff_err + ki * integral + kd * deriv;
    double output = u_unsat;
    if (output > 10.0) output = 10.0;
    else if (output < -10.0) output = -10.0;
    if (u_unsat != output && ki > 0.0) {
        /* Dynamic back-calculation anti-windup clamping for peak NPU load recovery */
        integral += (output - u_unsat) * (0.25 / ki);
        if (integral > 10.0) integral = 10.0;
        if (integral < -10.0) integral = -10.0;
    }
    if (!isfinite(output)) {
        state_ptr[6] = 2.0;
        return 2.5;
    }
    state_ptr[4] = integral;
    state_ptr[5] = eff_err;
    state_ptr[9] = deriv;
    state_ptr[10] = eff_err;

    double mag = fabs(output);
    int32_t next_s = (int32_t)cur_state;
    if (next_s == 0) {
        if (mag >= 2.5) next_s = 2;
        else if (mag >= 1.0) next_s = 1;
    } else if (next_s == 1) {
        if (mag >= 2.5) next_s = 2;
        else if (mag < 0.5) next_s = 0;
    } else if (next_s == 2) {
        if (mag < 1.5) next_s = 3;
    } else {
        if (mag < 0.5) next_s = 0;
        else if (mag >= 2.5) next_s = 2;
    }
    state_ptr[6] = (double)next_s;
    return output;
}

HGB_EXPORT int32_t hgb_mojo_thermal_protection_step_at_ptr(
    double* state_ptr,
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
    if (!state_ptr || (((uintptr_t)state_ptr) & 7u) != 0 ||
        !isfinite(cpu_temp_c) || !isfinite(gpu_temp_c) || !isfinite(mem_used_pct) ||
        !isfinite(thermal_warn_c) || !isfinite(thermal_crit_c)) {
        if (out_action) *out_action = 2;
        if (out_max_freq_pct) *out_max_freq_pct = 50;
        if (out_target_workers) *out_target_workers = 1;
        return 2;
    }
    if (state_ptr[0] != 1346980913.0 || state_ptr[14] != 1346980914.0) {
        hgb_mojo_pid_init_buffer(state_ptr, 2.0, 0.5, 1.0);
    }

    double warn_c = (thermal_warn_c >= 40.0) ? thermal_warn_c : 75.0;
    double crit_c = (thermal_crit_c > warn_c + 2.0)
                        ? thermal_crit_c
                        : ((warn_c + 5.0 > 84.0) ? (warn_c + 5.0) : 84.0);
    double peak_temp = (cpu_temp_c > gpu_temp_c) ? cpu_temp_c : gpu_temp_c;
    double prev_filtered = state_ptr[11];
    double filtered_temp = peak_temp;
    if (isfinite(prev_filtered) && prev_filtered > 0.0) {
        double t_alpha = (peak_temp >= crit_c + 2.0) ? 0.75 : 0.35;
        filtered_temp = prev_filtered + t_alpha * (peak_temp - prev_filtered);
    }
    state_ptr[11] = filtered_temp;

    int32_t prev_action = (int32_t)state_ptr[12];
    double hyst_c = state_ptr[13];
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
    state_ptr[12] = (double)action;

    if (out_action) *out_action = action;
    if (out_max_freq_pct) *out_max_freq_pct = max_freq_pct;
    if (out_target_workers) *out_target_workers = target_workers;
    return action;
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

static inline double hgb_clamp_f64(double v, double lo, double hi) {
    return (v < lo) ? lo : ((v > hi) ? hi : v);
}

static inline double hgb_sigmoid_f64(double v) {
    double c = hgb_clamp_f64(v, -40.0, 40.0);
    return 1.0 / (1.0 + exp(-c));
}

HGB_EXPORT int32_t hgb_mojo_neural_causal_homeostatic_init(
    double* state_ptr,
    int32_t state_len
) {
    if (!state_ptr || (((uintptr_t)state_ptr) & 7u) != 0 || state_len < 24) {
        return -1;
    }
    state_ptr[0] = 1313032243.0;
    state_ptr[1] = 2.20;
    state_ptr[2] = 0.55;
    state_ptr[3] = 1.15;
    state_ptr[4] = 0.0;
    state_ptr[5] = 0.0;
    state_ptr[6] = 0.0;
    state_ptr[7] = 0.35;
    state_ptr[8] = 0.32;
    state_ptr[9] = 0.24;
    state_ptr[10] = 0.45;
    state_ptr[11] = 0.18;
    state_ptr[12] = 0.68;
    state_ptr[13] = 0.22;
    for (int i = 14; i < 22; ++i) {
        state_ptr[i] = 0.0;
    }
    state_ptr[22] = 0.04;
    state_ptr[23] = 0.0;
    return 0;
}

HGB_EXPORT int32_t hgb_mojo_neural_causal_homeostatic_step(
    double cpu_load_pct,
    double mem_psi_pct,
    double dmem_mb_s,
    double syscall_rate_khz,
    double syscall_anomaly_ratio,
    double ipc_contention_ns,
    double thermal_c,
    double dt_s,
    double* in_out_state_ptr,
    int32_t state_len,
    double* out_metrics_ptr
) {
    if (!in_out_state_ptr || !out_metrics_ptr ||
        (((uintptr_t)in_out_state_ptr) & 7u) != 0 ||
        (((uintptr_t)out_metrics_ptr) & 7u) != 0 ||
        state_len < 24) {
        return -1;
    }
    if (in_out_state_ptr[0] != 1313032243.0) {
        hgb_mojo_neural_causal_homeostatic_init(in_out_state_ptr, state_len);
    }
    if (!isfinite(cpu_load_pct) || !isfinite(mem_psi_pct) || !isfinite(dmem_mb_s) ||
        !isfinite(syscall_rate_khz) || !isfinite(syscall_anomaly_ratio) ||
        !isfinite(ipc_contention_ns) || !isfinite(thermal_c)) {
        in_out_state_ptr[23] = 3.0;
        out_metrics_ptr[0] = 1.0;
        out_metrics_ptr[1] = 1.0;
        out_metrics_ptr[2] = 1.0;
        out_metrics_ptr[3] = 10.0;
        out_metrics_ptr[4] = in_out_state_ptr[1];
        out_metrics_ptr[5] = in_out_state_ptr[2];
        out_metrics_ptr[6] = in_out_state_ptr[3];
        out_metrics_ptr[7] = 100.0;
        out_metrics_ptr[8] = in_out_state_ptr[20];
        out_metrics_ptr[9] = 3.0;
        out_metrics_ptr[10] = 0.25;
        out_metrics_ptr[11] = 0.15;
        return 3;
    }

    double dt = isfinite(dt_s) ? hgb_clamp_f64(dt_s, 0.001, 1.0) : 0.01;
    double cpu_norm = hgb_clamp_f64(cpu_load_pct / 100.0, 0.0, 1.5);
    double mem_norm = hgb_clamp_f64(mem_psi_pct / 100.0, 0.0, 1.5);
    double alloc_norm = hgb_clamp_f64(dmem_mb_s / 256.0, -1.0, 2.0);
    double sys_norm = hgb_clamp_f64(syscall_rate_khz / 150.0, 0.0, 2.0);
    double anom_norm = hgb_clamp_f64(syscall_anomaly_ratio, 0.0, 1.5);
    double ipc_norm = hgb_clamp_f64(ipc_contention_ns / 5000.0, 0.0, 2.0);
    double therm_norm = hgb_clamp_f64((thermal_c - 65.0) / 25.0, 0.0, 1.5);

    double kp = in_out_state_ptr[1];
    double ki = in_out_state_ptr[2];
    double kd = in_out_state_ptr[3];
    double integral = in_out_state_ptr[4];
    double prev_err = in_out_state_ptr[5];
    double prev_fd = in_out_state_ptr[6];
    double w_ipc_cpu = in_out_state_ptr[8];
    double w_sys_cpu = in_out_state_ptr[9];
    double w_alloc_mem = in_out_state_ptr[10];
    double w_sys_mem = in_out_state_ptr[11];
    double w_anom_sec = in_out_state_ptr[12];
    double w_mem_sec = in_out_state_ptr[13];
    double prev_cpu = in_out_state_ptr[14];
    double prev_mem = in_out_state_ptr[15];
    double prev_sys = in_out_state_ptr[16];
    double prev_p_cont = in_out_state_ptr[17];
    double prev_p_mem = in_out_state_ptr[18];
    double prev_p_sec = in_out_state_ptr[19];
    double mse_ema = in_out_state_ptr[20];
    double steps = in_out_state_ptr[21];
    double lr = hgb_clamp_f64(in_out_state_ptr[22], 0.005, 0.20);

    double pos_alloc = alloc_norm > 0.0 ? alloc_norm : 0.0;
    if (steps >= 1.0) {
        double actual_cont = hgb_clamp_f64(0.65 * cpu_norm + 0.35 * ipc_norm, 0.0, 1.0);
        double actual_mem = hgb_clamp_f64(0.70 * mem_norm + 0.30 * pos_alloc, 0.0, 1.0);
        double sys_excess = (sys_norm - 0.8 > 0.0) ? (sys_norm - 0.8) : 0.0;
        double actual_sec = hgb_clamp_f64(0.80 * anom_norm + 0.20 * sys_excess, 0.0, 1.0);

        double e_cont = actual_cont - prev_p_cont;
        double e_mem = actual_mem - prev_p_mem;
        double e_sec = actual_sec - prev_p_sec;
        double step_mse = (e_cont * e_cont + e_mem * e_mem + e_sec * e_sec) / 3.0;
        mse_ema = (steps < 1.5) ? step_mse : (0.85 * mse_ema + 0.15 * step_mse);

        w_ipc_cpu = hgb_clamp_f64(w_ipc_cpu + lr * e_cont * ipc_norm, 0.05, 1.25);
        w_sys_cpu = hgb_clamp_f64(w_sys_cpu + lr * e_cont * prev_sys, 0.05, 1.25);
        w_alloc_mem = hgb_clamp_f64(w_alloc_mem + lr * e_mem * pos_alloc, 0.05, 1.25);
        w_sys_mem = hgb_clamp_f64(w_sys_mem + lr * e_mem * prev_sys, 0.02, 1.00);
        w_anom_sec = hgb_clamp_f64(w_anom_sec + lr * e_sec * anom_norm, 0.10, 1.50);
        w_mem_sec = hgb_clamp_f64(w_mem_sec + lr * e_sec * prev_mem, 0.02, 1.00);
    }

    double d_cpu = 0.0;
    double d_mem = 0.0;
    double d_sys = 0.0;
    if (steps >= 1.0) {
        d_cpu = hgb_clamp_f64((cpu_norm - prev_cpu) / dt, -5.0, 5.0);
        d_mem = hgb_clamp_f64((mem_norm - prev_mem) / dt, -5.0, 5.0);
        d_sys = hgb_clamp_f64((sys_norm - prev_sys) / dt, -8.0, 8.0);
    }

    double z_cont = 3.4 * (cpu_norm + 0.100 * d_cpu + w_ipc_cpu * ipc_norm + w_sys_cpu * sys_norm + 0.15 * therm_norm - 0.55);
    double pred_cont_100ms = hgb_sigmoid_f64(z_cont);

    double z_mem = 3.6 * (mem_norm + 0.100 * d_mem + w_alloc_mem * pos_alloc + w_sys_mem * sys_norm - 0.50);
    double pred_mem_100ms = hgb_sigmoid_f64(z_mem);

    double pos_d_sys = d_sys > 0.0 ? d_sys : 0.0;
    double mem_excess = (pred_mem_100ms - 0.4 > 0.0) ? (pred_mem_100ms - 0.4) : 0.0;
    double sys_mid_ex = (sys_norm - 0.6 > 0.0) ? (sys_norm - 0.6) : 0.0;
    double z_sec = 4.2 * (w_anom_sec * anom_norm + 0.100 * pos_d_sys + w_mem_sec * mem_excess + 0.25 * sys_mid_ex - 0.42);
    double pred_sec_100ms = hgb_sigmoid_f64(z_sec);

    double composite_load = 0.38 * pred_cont_100ms + 0.34 * pred_mem_100ms + 0.28 * pred_sec_100ms;
    double allostatic_sp = hgb_clamp_f64(0.35 - 0.10 * therm_norm - 0.12 * pred_sec_100ms, 0.15, 0.45);
    double err = composite_load - allostatic_sp;

    double alpha = dt / (0.025 + dt);
    double raw_d = (err - prev_err) / dt;
    double filt_d = prev_fd + alpha * (raw_d - prev_fd);
    integral = hgb_clamp_f64(integral + err * dt, -6.0, 6.0);

    double gain_lr = 0.08 * dt;
    kp = hgb_clamp_f64(kp + gain_lr * err * fabs(err) - 0.01 * dt * (kp - 2.20), 0.50, 6.50);
    ki = hgb_clamp_f64(ki + 0.5 * gain_lr * err * integral - 0.01 * dt * (ki - 0.55), 0.10, 2.50);
    kd = hgb_clamp_f64(kd + 0.4 * gain_lr * fabs(filt_d) * fabs(err) - 0.01 * dt * (kd - 1.15), 0.20, 3.50);

    double control_u = hgb_clamp_f64(kp * err + ki * integral + kd * filt_d, -10.0, 10.0);

    int32_t preempt_level = 0;
    if (pred_sec_100ms >= 0.78 || composite_load >= 0.85) {
        preempt_level = 3;
    } else if (pred_cont_100ms >= 0.68 || pred_mem_100ms >= 0.68 || pred_sec_100ms >= 0.55 || control_u >= 1.20) {
        preempt_level = 2;
    } else if (composite_load >= 0.45 || control_u >= 0.45) {
        preempt_level = 1;
    }

    double worker_scale = hgb_clamp_f64(1.25 - 0.35 * control_u, 0.25, 2.0);

    in_out_state_ptr[1] = kp;
    in_out_state_ptr[2] = ki;
    in_out_state_ptr[3] = kd;
    in_out_state_ptr[4] = integral;
    in_out_state_ptr[5] = err;
    in_out_state_ptr[6] = filt_d;
    in_out_state_ptr[7] = allostatic_sp;
    in_out_state_ptr[8] = w_ipc_cpu;
    in_out_state_ptr[9] = w_sys_cpu;
    in_out_state_ptr[10] = w_alloc_mem;
    in_out_state_ptr[11] = w_sys_mem;
    in_out_state_ptr[12] = w_anom_sec;
    in_out_state_ptr[13] = w_mem_sec;
    in_out_state_ptr[14] = cpu_norm;
    in_out_state_ptr[15] = mem_norm;
    in_out_state_ptr[16] = sys_norm;
    in_out_state_ptr[17] = pred_cont_100ms;
    in_out_state_ptr[18] = pred_mem_100ms;
    in_out_state_ptr[19] = pred_sec_100ms;
    in_out_state_ptr[20] = mse_ema;
    in_out_state_ptr[21] = steps + 1.0;
    in_out_state_ptr[22] = lr;
    in_out_state_ptr[23] = (double)preempt_level;

    out_metrics_ptr[0] = pred_cont_100ms;
    out_metrics_ptr[1] = pred_mem_100ms;
    out_metrics_ptr[2] = pred_sec_100ms;
    out_metrics_ptr[3] = control_u;
    out_metrics_ptr[4] = kp;
    out_metrics_ptr[5] = ki;
    out_metrics_ptr[6] = kd;
    out_metrics_ptr[7] = 100.0;
    out_metrics_ptr[8] = mse_ema;
    out_metrics_ptr[9] = (double)preempt_level;
    out_metrics_ptr[10] = worker_scale;
    out_metrics_ptr[11] = allostatic_sp;
    return preempt_level;
}

/* ============================================================================
 * Bounded FFI View Validators & Ownership-Safe Wrappers (v2.1 Hardened)
 * ============================================================================ */

static inline int32_t hgb_is_power_of_two_u32(uint32_t v) {
    return v != 0u && (v & (v - 1u)) == 0u;
}

static inline int32_t hgb_check_span_common(
    const void* ptr,
    size_t len,
    uint32_t declared_align,
    uint32_t ownership,
    size_t min_len,
    uint32_t required_align,
    int32_t require_mutable
) {
    if (!ptr || len < min_len || len > (size_t)HGB_FFI_MAX_VIEW_BYTES) {
        return -1;
    }
    if (ownership > (uint32_t)HGB_FFI_OWNERSHIP_STATIC_PIN) {
        return -2;
    }
    if (require_mutable && ownership == (uint32_t)HGB_FFI_OWNERSHIP_BORROWED_IMM) {
        return -3;
    }
    uint32_t eff_align = required_align > declared_align ? required_align : declared_align;
    if (eff_align > 0u) {
        if (!hgb_is_power_of_two_u32(eff_align)) {
            return -4;
        }
        if ((((uintptr_t)ptr) & ((uintptr_t)eff_align - 1u)) != 0u) {
            return -5;
        }
    }
    return 0;
}

HGB_EXPORT int32_t hgb_mojo_validate_byte_span(
    const HgbByteSpan* span,
    size_t min_len,
    uint32_t required_align
) {
    if (!span) {
        return -1;
    }
    return hgb_check_span_common(
        span->ptr, span->len, span->alignment, span->ownership, min_len, required_align, 0
    );
}

HGB_EXPORT int32_t hgb_mojo_validate_mut_byte_span(
    const HgbMutByteSpan* span,
    size_t min_len,
    uint32_t required_align
) {
    if (!span) {
        return -1;
    }
    return hgb_check_span_common(
        span->ptr, span->len, span->alignment, span->ownership, min_len, required_align, 1
    );
}

HGB_EXPORT int32_t hgb_mojo_validate_flatbuf_view(
    const HgbFlatBufView* view,
    uint32_t* out_elem_count
) {
    if (!view) {
        return -1;
    }
    int32_t rc = hgb_mojo_validate_byte_span(&view->bytes, 16u, 4u);
    if (rc != 0) {
        return rc;
    }
    const uint8_t* buf = view->bytes.ptr;
    size_t len = view->bytes.len;
    uint32_t root_off = 0u, ident = 0u;
    memcpy(&root_off, buf, sizeof(uint32_t));
    memcpy(&ident, buf + 4u, sizeof(uint32_t));
    if (view->expected_magic_le != 0u && ident != view->expected_magic_le) {
        return -10;
    }
    if (root_off < 8u || (size_t)root_off + 8u > len) {
        return -11;
    }
    int32_t vtable_rel = 0;
    memcpy(&vtable_rel, buf + root_off, sizeof(int32_t));
    int64_t vtable_pos = (int64_t)root_off - (int64_t)vtable_rel;
    if (vtable_pos < 8 || (uint64_t)vtable_pos + 4u > (uint64_t)len) {
        return -12;
    }
    uint16_t vtable_len = 0u;
    memcpy(&vtable_len, buf + vtable_pos, sizeof(uint16_t));
    if (vtable_len < 6u || (uint64_t)vtable_pos + vtable_len > (uint64_t)len) {
        return -13;
    }
    uint16_t field_off = 0u;
    if (vtable_len >= 6u) {
        memcpy(&field_off, buf + vtable_pos + 4u, sizeof(uint16_t));
    }
    if (field_off == 0u || (size_t)root_off + field_off + 4u > len) {
        return -14;
    }
    uint32_t vec_rel = 0u;
    memcpy(&vec_rel, buf + root_off + field_off, sizeof(uint32_t));
    size_t vec_pos = (size_t)root_off + (size_t)field_off + (size_t)vec_rel;
    if (vec_pos < (size_t)root_off || vec_pos + 4u > len) {
        return -15;
    }
    uint32_t elem_count = 0u;
    memcpy(&elem_count, buf + vec_pos, sizeof(uint32_t));
    if (elem_count < view->min_elements || (view->max_elements > 0u && elem_count > view->max_elements)) {
        return -16;
    }
    if (view->element_size > 0u) {
        uint64_t data_bytes = (uint64_t)elem_count * (uint64_t)view->element_size;
        if (data_bytes > (uint64_t)(len - (vec_pos + 4u))) {
            return -17;
        }
    }
    if (out_elem_count) {
        *out_elem_count = elem_count;
    }
    return 0;
}

HGB_EXPORT int32_t hgb_mojo_pid_bind_shm_bounded(HgbMutByteSpan* out_view) {
    if (!out_view) {
        return -1;
    }
    double* ptr = hgb_mojo_pid_bind_shm();
    if (!ptr) {
        return -2;
    }
    out_view->ptr = (uint8_t*)ptr;
    out_view->len = sizeof(double) * HGB_FFI_PID_STATE_LEN;
    out_view->alignment = (uint32_t)_Alignof(double);
    out_view->ownership = (uint32_t)HGB_FFI_OWNERSHIP_STATIC_PIN;
    return 0;
}

HGB_EXPORT int32_t hgb_mojo_pid_init_buffer_bounded(
    HgbMutByteSpan* state_view,
    double kp,
    double ki,
    double kd
) {
    int32_t rc = hgb_mojo_validate_mut_byte_span(
        state_view,
        sizeof(double) * HGB_FFI_PID_STATE_LEN,
        (uint32_t)_Alignof(double)
    );
    if (rc != 0) {
        return rc;
    }
    return hgb_mojo_pid_init_buffer((double*)state_view->ptr, kp, ki, kd);
}

HGB_EXPORT int32_t hgb_mojo_pid_hysteresis_step_bounded(
    HgbMutByteSpan* state_view,
    double current_err,
    double dt_s,
    double* out_control_u
) {
    if (!out_control_u) {
        return -1;
    }
    int32_t rc = hgb_mojo_validate_mut_byte_span(
        state_view,
        sizeof(double) * HGB_FFI_PID_STATE_LEN,
        (uint32_t)_Alignof(double)
    );
    if (rc != 0) {
        *out_control_u = 2.5;
        return rc;
    }
    double u = hgb_mojo_pid_hysteresis_step_at_ptr((double*)state_view->ptr, current_err, dt_s);
    if (!isfinite(u)) {
        *out_control_u = 2.5;
        return -6;
    }
    *out_control_u = u;
    return 0;
}

HGB_EXPORT int32_t hgb_mojo_neural_causal_homeostatic_step_bounded(
    double cpu_load_pct,
    double mem_psi_pct,
    double dmem_mb_s,
    double syscall_rate_khz,
    double syscall_anomaly_ratio,
    double ipc_contention_ns,
    double thermal_c,
    double dt_s,
    HgbMutByteSpan* state_view,
    HgbMutByteSpan* out_metrics_view,
    int32_t* out_preempt_level
) {
    int32_t rc = hgb_mojo_validate_mut_byte_span(
        state_view,
        sizeof(double) * HGB_FFI_HOMEOSTATIC_STATE_LEN,
        (uint32_t)_Alignof(double)
    );
    if (rc != 0) {
        return rc;
    }
    rc = hgb_mojo_validate_mut_byte_span(
        out_metrics_view,
        sizeof(double) * HGB_FFI_HOMEOSTATIC_METRICS_LEN,
        (uint32_t)_Alignof(double)
    );
    if (rc != 0) {
        return rc;
    }
    int32_t lvl = hgb_mojo_neural_causal_homeostatic_step(
        cpu_load_pct,
        mem_psi_pct,
        dmem_mb_s,
        syscall_rate_khz,
        syscall_anomaly_ratio,
        ipc_contention_ns,
        thermal_c,
        dt_s,
        (double*)state_view->ptr,
        (int32_t)(state_view->len / sizeof(double)),
        (double*)out_metrics_view->ptr
    );
    if (out_preempt_level) {
        *out_preempt_level = lvl;
    }
    return lvl >= 0 ? 0 : lvl;
}

HGB_EXPORT int32_t hgb_mojo_acquire_tracked_pid_view(HgbTrackedView* out_view) {
    if (!out_view) {
        return -1;
    }
    int32_t rc = hgb_mojo_pid_bind_shm_bounded(&out_view->span);
    if (rc != 0) {
        out_view->active = 0u;
        out_view->generation = 0u;
        return rc;
    }
    out_view->generation = atomic_fetch_add_explicit(&g_tracked_view_generation, 1u, memory_order_acq_rel);
    out_view->active = 1u;
    out_view->reserved = 0u;
    return 0;
}

HGB_EXPORT int32_t hgb_mojo_validate_tracked_view(const HgbTrackedView* view, size_t min_len) {
    if (!view || view->active != 1u || view->generation == 0u) {
        return -30;
    }
    if (view->generation >= atomic_load_explicit(&g_tracked_view_generation, memory_order_acquire)) {
        return -31;
    }
    return hgb_mojo_validate_mut_byte_span(&view->span, min_len, (uint32_t)_Alignof(double));
}

HGB_EXPORT int32_t hgb_mojo_release_tracked_view(HgbTrackedView* view) {
    if (!view || view->active != 1u) {
        return -30;
    }
    view->span.ptr = NULL;
    view->span.len = 0u;
    view->active = 0u;
    view->generation = 0u;
    return 0;
}

/* ============================================================================
 * Unified Result-Code & Thread-Local Error-Message Contract (v2.2 Hardened)
 * ============================================================================ */

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(HgbFfiError) == 136u, "HgbFfiError ABI size mismatch");
_Static_assert(sizeof(HgbByteSpan) == 24u, "HgbByteSpan ABI size mismatch");
_Static_assert(sizeof(HgbTrackedView) == 40u, "HgbTrackedView ABI size mismatch");
#endif

static _Thread_local char g_hgb_last_error[HGB_FFI_ERR_MSG_CAP];
static _Thread_local int32_t g_hgb_last_error_code = 0;

static void hgb_set_error(HgbFfiError* out_err, int32_t code, const char* msg) {
    const char* safe_msg = msg ? msg : hgb_mojo_status_name(code);
    size_t n = strnlen(safe_msg, HGB_FFI_ERR_MSG_CAP - 1u);
    g_hgb_last_error_code = code;
    memcpy(g_hgb_last_error, safe_msg, n);
    g_hgb_last_error[n] = '\0';
    if (out_err) {
        out_err->code = code;
        out_err->reserved = 0u;
        memcpy(out_err->message, safe_msg, n);
        out_err->message[n] = '\0';
    }
}

HGB_EXPORT const char* hgb_mojo_status_name(int32_t code) {
    switch (code) {
        case HGB_FFI_OK:                    return "OK";
        case HGB_FFI_ERR_NULL_PTR:          return "NULL_PTR_OR_INVALID_LEN";
        case HGB_FFI_ERR_BAD_OWNERSHIP:     return "BAD_OWNERSHIP_TAG";
        case HGB_FFI_ERR_MUT_REQUIRED:      return "MUTABLE_OWNERSHIP_REQUIRED";
        case HGB_FFI_ERR_BAD_ALIGN:         return "ALIGNMENT_NOT_POWER_OF_TWO";
        case HGB_FFI_ERR_MISALIGNED:        return "POINTER_MISALIGNED";
        case HGB_FFI_ERR_NON_FINITE:        return "NON_FINITE_FLOAT_RESULT";
        case HGB_FFI_ERR_FLATBUF_BAD_MAGIC: return "FLATBUF_BAD_MAGIC";
        case HGB_FFI_ERR_USE_AFTER_RELEASE: return "VIEW_USE_AFTER_RELEASE";
        case HGB_FFI_ERR_STALE_GENERATION:  return "VIEW_STALE_GENERATION";
        case HGB_FFI_ERR_PANIC_CAUGHT:      return "FFI_PANIC_CAUGHT";
        case HGB_FFI_ERR_BUF_TOO_SMALL:     return "OUTPUT_BUFFER_TOO_SMALL";
        default:                            return "UNKNOWN_FFI_ERROR";
    }
}

HGB_EXPORT void hgb_mojo_last_error_clear(void) {
    g_hgb_last_error_code = 0;
    g_hgb_last_error[0] = '\0';
}

HGB_EXPORT int32_t hgb_mojo_last_error_copy(char* out_buf, size_t out_cap) {
    if (!out_buf || out_cap == 0u) {
        return HGB_FFI_ERR_BUF_TOO_SMALL;
    }
    size_t n = strnlen(g_hgb_last_error, HGB_FFI_ERR_MSG_CAP - 1u);
    if (n >= out_cap) {
        n = out_cap - 1u;
    }
    memcpy(out_buf, g_hgb_last_error, n);
    out_buf[n] = '\0';
    return g_hgb_last_error_code;
}

HGB_EXPORT int32_t hgb_mojo_pid_hysteresis_step_result(
    HgbMutByteSpan* state_view,
    double current_err,
    double dt_s,
    double* out_control_u,
    HgbFfiError* out_err
) {
    if (!isfinite(current_err) || !isfinite(dt_s) || dt_s <= 0.0) {
        if (out_control_u) {
            *out_control_u = 2.5;
        }
        hgb_set_error(out_err, HGB_FFI_ERR_NON_FINITE, "current_err/dt_s must be finite with dt_s > 0");
        return HGB_FFI_ERR_NON_FINITE;
    }
    int32_t rc = hgb_mojo_pid_hysteresis_step_bounded(state_view, current_err, dt_s, out_control_u);
    if (rc != 0) {
        hgb_set_error(out_err, rc, hgb_mojo_status_name(rc));
        return rc;
    }
    hgb_set_error(out_err, HGB_FFI_OK, "OK");
    return HGB_FFI_OK;
}

HGB_EXPORT int32_t hgb_mojo_validate_flatbuf_view_result(
    const HgbFlatBufView* view,
    uint32_t* out_elem_count,
    HgbFfiError* out_err
) {
    int32_t rc = hgb_mojo_validate_flatbuf_view(view, out_elem_count);
    if (rc != 0) {
        hgb_set_error(out_err, rc, hgb_mojo_status_name(rc));
        return rc;
    }
    hgb_set_error(out_err, HGB_FFI_OK, "OK");
    return HGB_FFI_OK;
}

/* ============================================================================
 * Guarded Reference-Counted Zero-Copy Arrow/FlatBuffers Views (v2.3 Hardened)
 * ============================================================================ */

HGB_EXPORT int32_t hgb_mojo_arrow_view_init_ref(
    HgbRefCountedView* view,
    const uint8_t* ptr,
    size_t len,
    uint32_t alignment,
    uint32_t seal_immutable
) {
    if (!view) {
        return HGB_FFI_ERR_NULL_PTR;
    }
    int32_t rc = hgb_check_span_common(
        ptr, len, alignment, (uint32_t)HGB_FFI_OWNERSHIP_BORROWED_IMM, 1u, alignment, 0
    );
    if (rc != 0) {
        memset(view, 0, sizeof(*view));
        return rc;
    }
    view->span.ptr = ptr;
    view->span.len = len;
    view->span.alignment = alignment;
    view->span.ownership = (uint32_t)HGB_FFI_OWNERSHIP_BORROWED_IMM;
    view->ref_count = 1u;
    view->imm_borrows = 0u;
    view->mut_locked = 0u;
    view->sealed_immutable = seal_immutable ? 1u : 0u;
    return HGB_FFI_OK;
}

HGB_EXPORT int32_t hgb_mojo_arrow_view_acquire_ref(HgbRefCountedView* view, uint32_t* out_refs) {
    if (!view || !view->span.ptr || view->ref_count == 0u) {
        return HGB_FFI_ERR_USE_AFTER_RELEASE;
    }
    uint32_t prev = __atomic_load_n(&view->ref_count, __ATOMIC_ACQUIRE);
    while (prev > 0u && prev < UINT32_MAX) {
        if (__atomic_compare_exchange_n(
                &view->ref_count, &prev, prev + 1u, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            if (out_refs) {
                *out_refs = prev + 1u;
            }
            return HGB_FFI_OK;
        }
    }
    return HGB_FFI_ERR_USE_AFTER_RELEASE;
}

HGB_EXPORT int32_t hgb_mojo_arrow_view_release_ref(HgbRefCountedView* view, uint32_t* out_refs) {
    if (!view) {
        return HGB_FFI_ERR_NULL_PTR;
    }
    uint32_t prev = __atomic_load_n(&view->ref_count, __ATOMIC_ACQUIRE);
    if (prev == 0u) {
        return HGB_FFI_ERR_USE_AFTER_RELEASE;
    }
    uint32_t next = __atomic_sub_fetch(&view->ref_count, 1u, __ATOMIC_ACQ_REL);
    if (next == 0u) {
        view->span.ptr = NULL;
        view->span.len = 0u;
        view->imm_borrows = 0u;
        view->mut_locked = 0u;
    }
    if (out_refs) {
        *out_refs = next;
    }
    return HGB_FFI_OK;
}

HGB_EXPORT int32_t hgb_mojo_arrow_view_borrow_imm(
    HgbRefCountedView* view,
    size_t min_len,
    HgbByteSpan* out_span,
    HgbFfiError* out_err
) {
    if (!view || !out_span) {
        hgb_set_error(out_err, HGB_FFI_ERR_NULL_PTR, "view/out_span is null");
        return HGB_FFI_ERR_NULL_PTR;
    }
    if (__atomic_load_n(&view->ref_count, __ATOMIC_ACQUIRE) == 0u || !view->span.ptr) {
        hgb_set_error(out_err, HGB_FFI_ERR_USE_AFTER_RELEASE, "arrow view already released");
        return HGB_FFI_ERR_USE_AFTER_RELEASE;
    }
    if (__atomic_load_n(&view->mut_locked, __ATOMIC_ACQUIRE) != 0u) {
        hgb_set_error(out_err, HGB_FFI_ERR_MUT_REQUIRED, "arrow view exclusively locked for mutation");
        return HGB_FFI_ERR_MUT_REQUIRED;
    }
    int32_t rc = hgb_mojo_validate_byte_span(&view->span, min_len, view->span.alignment);
    if (rc != 0) {
        hgb_set_error(out_err, rc, hgb_mojo_status_name(rc));
        return rc;
    }
    __atomic_add_fetch(&view->imm_borrows, 1u, __ATOMIC_ACQ_REL);
    *out_span = view->span;
    hgb_set_error(out_err, HGB_FFI_OK, "OK");
    return HGB_FFI_OK;
}

HGB_EXPORT int32_t hgb_mojo_arrow_view_borrow_mut_check(
    const HgbRefCountedView* view,
    HgbFfiError* out_err
) {
    if (!view || __atomic_load_n(&view->ref_count, __ATOMIC_ACQUIRE) == 0u || !view->span.ptr) {
        hgb_set_error(out_err, HGB_FFI_ERR_USE_AFTER_RELEASE, "arrow view inactive or released");
        return HGB_FFI_ERR_USE_AFTER_RELEASE;
    }
    if (view->sealed_immutable != 0u) {
        hgb_set_error(out_err, HGB_FFI_ERR_MUT_REQUIRED, "arrow view is sealed immutable");
        return HGB_FFI_ERR_MUT_REQUIRED;
    }
    if (__atomic_load_n(&view->ref_count, __ATOMIC_ACQUIRE) > 1u ||
        __atomic_load_n(&view->imm_borrows, __ATOMIC_ACQUIRE) > 0u) {
        hgb_set_error(out_err, HGB_FFI_ERR_MUT_REQUIRED, "cannot mutate view with active shared borrows");
        return HGB_FFI_ERR_MUT_REQUIRED;
    }
    hgb_set_error(out_err, HGB_FFI_OK, "OK");
    return HGB_FFI_OK;
}
