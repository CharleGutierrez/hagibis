/*
 * Hagibis Mojo High-Performance Dynamic Governor & PID Kernel C-ABI (v2.0.0)
 * libhgb_mojo_governor.c
 */

#include <fcntl.h>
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
    if (dt_s <= 0.0001) {
        dt_s = 0.001;
    }
    double kp = atomic_load(&g_kp);
    double ki = atomic_load(&g_ki);
    double kd = atomic_load(&g_kd);
    double integral = atomic_load(&g_integral);
    double prev_err = atomic_load(&g_prev_err);
    int32_t cur_state = atomic_load(&g_hyst_state);

    integral += current_err * dt_s;
    if (integral > 10.0) integral = 10.0;
    if (integral < -10.0) integral = -10.0;

    double deriv = (current_err - prev_err) / dt_s;
    double output = kp * current_err + ki * integral + kd * deriv;

    atomic_store(&g_integral, integral);
    atomic_store(&g_prev_err, current_err);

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
    atomic_store(&g_kp, kp > 0.0 ? kp : 2.0);
    atomic_store(&g_ki, ki >= 0.0 ? ki : 0.5);
    atomic_store(&g_kd, kd >= 0.0 ? kd : 1.0);
    atomic_store(&g_integral, 0.0);
    atomic_store(&g_prev_err, 0.0);
    atomic_store(&g_hyst_state, 0);
    return 0;
}

HGB_EXPORT int32_t hgb_mojo_spsc_ring_drain(const char* shm_path, intptr_t max_records) {
    if (!shm_path || max_records <= 0) {
        return max_records <= 0 ? 0 : -1;
    }
    int fd = open(shm_path, O_RDWR);
    if (fd < 0) {
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 256) {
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
    uint32_t cap = *(const uint32_t*)((const uint8_t*)addr + 16);
    if (cap == 0) {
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
    uint64_t to_drain = (avail < (uint64_t)max_records) ? avail : (uint64_t)max_records;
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
    if (dt <= 0.0001) {
        dt = 0.001;
    }

    double error = current_value - setpoint;
    double p_term = kp * error;

    double integral = integral_in + ki * error * dt;
    if (integral > 10.0) integral = 10.0;
    if (integral < -10.0) integral = -10.0;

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
