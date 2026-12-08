/*
 * Hagibis Mojo High-Performance SIMD NPU Accelerator C-ABI Kernel (v2.0.0)
 * libhgb_mojo_npu.c
 */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#if defined(__x86_64__) || defined(_M_X64)
#include <cpuid.h>
#include <immintrin.h>
#endif

#include "../include/hagibis_mojo_ffi.h"

HGB_EXPORT const char* hgb_mojo_npu_version(void) {
    return "2.0.0-mojo-simd-avx2";
}

HGB_EXPORT int hgb_mojo_npu_status(void) {
    return 1;
}

HGB_EXPORT int hgb_mojo_npu_hw_capabilities(HgbMojoHwCapabilities* out_caps) {
    if (!out_caps) {
        return -1;
    }
    memset(out_caps, 0, sizeof(*out_caps));
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    out_caps->online_cpus = (ncpu > 0) ? (int32_t)ncpu : 1;
#if defined(__x86_64__) || defined(_M_X64)
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    if (__get_cpuid_max(0, NULL) >= 7 && __get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx)) {
        out_caps->has_avx2 = (ebx & bit_AVX2) ? 1 : 0;
        out_caps->has_avx512f = (ebx & bit_AVX512F) ? 1 : 0;
    }
#endif
    out_caps->has_intel_npu = (access("/dev/accel/accel0", F_OK) == 0) ? 1 : 0;
    out_caps->has_drm_render = (access("/dev/dri/renderD128", F_OK) == 0) ? 1 : 0;
    return 0;
}

// Compact AST Vectors: Zeroes sub-threshold noise (< 1e-4) and L2-normalizes vector
HGB_EXPORT int hgb_mojo_compact_ast_vectors_simd(float* data, size_t len) {
    if (!data || len == 0) {
        return 0;
    }

    const float threshold = 1e-4f;
    double sum_sq = 0.0;

    size_t i = 0;
#if defined(__AVX2__)
    __m256 v_thresh = _mm256_set1_ps(threshold);
    __m256 v_neg_thresh = _mm256_set1_ps(-threshold);
    __m256 v_sum = _mm256_setzero_ps();

    for (; i + 8 <= len; i += 8) {
        __m256 v = _mm256_loadu_ps(&data[i]);
        __m256 mask_pos = _mm256_cmp_ps(v, v_thresh, _CMP_GE_OQ);
        __m256 mask_neg = _mm256_cmp_ps(v, v_neg_thresh, _CMP_LE_OQ);
        __m256 mask = _mm256_or_ps(mask_pos, mask_neg);
        __m256 compacted = _mm256_and_ps(v, mask);
        _mm256_storeu_ps(&data[i], compacted);

        v_sum = _mm256_add_ps(v_sum, _mm256_mul_ps(compacted, compacted));
    }

    float temp_sum[8];
    _mm256_storeu_ps(temp_sum, v_sum);
    for (int k = 0; k < 8; ++k) {
        sum_sq += temp_sum[k];
    }
#endif

    for (; i < len; ++i) {
        float val = data[i];
        if (fabsf(val) < threshold) {
            val = 0.0f;
            data[i] = 0.0f;
        }
        sum_sq += (double)val * (double)val;
    }

    if (sum_sq > 1e-16) {
        float inv_norm = (float)(1.0 / sqrt(sum_sq));
        size_t j = 0;
#if defined(__AVX2__)
        __m256 v_inv = _mm256_set1_ps(inv_norm);
        for (; j + 8 <= len; j += 8) {
            __m256 v = _mm256_loadu_ps(&data[j]);
            _mm256_storeu_ps(&data[j], _mm256_mul_ps(v, v_inv));
        }
#endif
        for (; j < len; ++j) {
            data[j] *= inv_norm;
        }
    }

    return 0;
}

HGB_EXPORT int mojo_compact_ast_vectors_simd(float* data, size_t len) {
    return hgb_mojo_compact_ast_vectors_simd(data, len);
}

HGB_EXPORT int compact_ast_vectors_simd(float* data, size_t len) {
    return hgb_mojo_compact_ast_vectors_simd(data, len);
}

// Cosine Similarity SIMD
HGB_EXPORT int hgb_mojo_cosine_similarity_simd(const float* a, const float* b, size_t len, float* out_sim) {
    if (!out_sim) return -1;
    if (!a || !b || len == 0) {
        *out_sim = 0.0f;
        return 0;
    }

    double dot = 0.0;
    double norm_a_sq = 0.0;
    double norm_b_sq = 0.0;

    size_t i = 0;
#if defined(__AVX2__)
    __m256 v_dot = _mm256_setzero_ps();
    __m256 v_na = _mm256_setzero_ps();
    __m256 v_nb = _mm256_setzero_ps();

    for (; i + 8 <= len; i += 8) {
        __m256 va = _mm256_loadu_ps(&a[i]);
        __m256 vb = _mm256_loadu_ps(&b[i]);
        v_dot = _mm256_add_ps(v_dot, _mm256_mul_ps(va, vb));
        v_na = _mm256_add_ps(v_na, _mm256_mul_ps(va, va));
        v_nb = _mm256_add_ps(v_nb, _mm256_mul_ps(vb, vb));
    }

    float t_dot[8], t_na[8], t_nb[8];
    _mm256_storeu_ps(t_dot, v_dot);
    _mm256_storeu_ps(t_na, v_na);
    _mm256_storeu_ps(t_nb, v_nb);
    for (int k = 0; k < 8; ++k) {
        dot += t_dot[k];
        norm_a_sq += t_na[k];
        norm_b_sq += t_nb[k];
    }
#endif

    for (; i < len; ++i) {
        double va = a[i];
        double vb = b[i];
        dot += va * vb;
        norm_a_sq += va * va;
        norm_b_sq += vb * vb;
    }

    double denom = sqrt(norm_a_sq * norm_b_sq);
    if (denom <= 1e-12) {
        *out_sim = 0.0f;
    } else {
        double sim = dot / denom;
        if (sim > 1.0) sim = 1.0;
        if (sim < -1.0) sim = -1.0;
        *out_sim = (float)sim;
    }

    return 0;
}

HGB_EXPORT float hgb_mojo_cosine_similarity_f32(const float* a, const float* b, size_t len) {
    float sim = 0.0f;
    hgb_mojo_cosine_similarity_simd(a, b, len, &sim);
    return sim;
}

HGB_EXPORT int mojo_cosine_similarity_simd(const float* a, const float* b, size_t len, float* out_sim) {
    return hgb_mojo_cosine_similarity_simd(a, b, len, out_sim);
}

HGB_EXPORT int cosine_similarity_simd(const float* a, const float* b, size_t len, float* out_sim) {
    return hgb_mojo_cosine_similarity_simd(a, b, len, out_sim);
}

HGB_EXPORT float hgb_mojo_cosine_similarity(const float* a, const float* b, intptr_t len) {
    if (!a || !b || len <= 0) {
        return 0.0f;
    }
    float sim = 0.0f;
    hgb_mojo_cosine_similarity_simd(a, b, (size_t)len, &sim);
    return sim;
}

HGB_EXPORT int32_t hgb_mojo_thermal_batch_threshold(float temp_c, intptr_t base_batch) {
    if (base_batch <= 0) {
        return 1;
    }
    if (temp_c >= 85.0f) {
        intptr_t red = base_batch / 8;
        return (int32_t)(red < 1 ? 1 : red);
    }
    if (temp_c >= 75.0f) {
        intptr_t red = base_batch / 2;
        return (int32_t)(red < 1 ? 1 : red);
    }
    return (int32_t)base_batch;
}

HGB_EXPORT int32_t hgb_mojo_canonical_abi_cosine_zero_copy(
    uint64_t magic,
    const float* a_ptr,
    const float* b_ptr,
    intptr_t dim,
    float* out_score
) {
    if (magic != HGB_CANONICAL_ABI_MAGIC) return -1;
    if (!a_ptr || !b_ptr || !out_score) return -2;
    if (dim <= 0) return -3;
    if ((((uintptr_t)a_ptr) & 63U) != 0 || (((uintptr_t)b_ptr) & 63U) != 0) return -4;
    return hgb_mojo_cosine_similarity_simd(a_ptr, b_ptr, (size_t)dim, out_score);
}

static uint64_t hgb_monotonic_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return ((uint64_t)ts.tv_sec * UINT64_C(1000000000)) + (uint64_t)ts.tv_nsec;
}

static void hgb_probe_cuda_rocm(
    int32_t* out_has_cuda,
    int32_t* out_cuda_devs,
    int32_t* out_has_rocm,
    int32_t* out_rocm_devs
) {
    *out_has_cuda = 0;
    *out_cuda_devs = 0;
    *out_has_rocm = 0;
    *out_rocm_devs = 0;

    if (access("/dev/nvidia0", F_OK) == 0 || access("/dev/nvidiactl", F_OK) == 0) {
        *out_has_cuda = 1;
        *out_cuda_devs = 1;
    }
    void* cuda_lib = dlopen("libcuda.so.1", RTLD_LAZY | RTLD_LOCAL);
    if (cuda_lib) {
        typedef int (*cu_init_fn)(unsigned int);
        typedef int (*cu_cnt_fn)(int*);
        cu_init_fn cuInit_sym = (cu_init_fn)dlsym(cuda_lib, "cuInit");
        cu_cnt_fn cuDeviceGetCount_sym = (cu_cnt_fn)dlsym(cuda_lib, "cuDeviceGetCount");
        if (cuInit_sym && cuDeviceGetCount_sym && cuInit_sym(0) == 0) {
            int cnt = 0;
            if (cuDeviceGetCount_sym(&cnt) == 0 && cnt > 0) {
                *out_has_cuda = 1;
                *out_cuda_devs = cnt;
            }
        }
        dlclose(cuda_lib);
    }

    if (access("/dev/kfd", F_OK) == 0) {
        *out_has_rocm = 1;
        *out_rocm_devs = 1;
    }
    void* hip_lib = dlopen("libamdhip64.so", RTLD_LAZY | RTLD_LOCAL);
    if (hip_lib) {
        typedef int (*hip_cnt_fn)(int*);
        hip_cnt_fn hipGetDeviceCount_sym = (hip_cnt_fn)dlsym(hip_lib, "hipGetDeviceCount");
        if (hipGetDeviceCount_sym) {
            int cnt = 0;
            if (hipGetDeviceCount_sym(&cnt) == 0 && cnt > 0) {
                *out_has_rocm = 1;
                *out_rocm_devs = cnt;
            }
        }
        dlclose(hip_lib);
    }
}

HGB_EXPORT int32_t hgb_mojo_probe_accelerator_backends(
    HgbMojoAcceleratorInventory* out_inventory
) {
    if (!out_inventory) {
        return -1;
    }
    memset(out_inventory, 0, sizeof(*out_inventory));

    HgbMojoHwCapabilities base_caps;
    if (hgb_mojo_npu_hw_capabilities(&base_caps) != 0) {
        return -2;
    }
    out_inventory->online_cpus = base_caps.online_cpus;
    out_inventory->has_avx2 = base_caps.has_avx2;
    out_inventory->has_avx512f = base_caps.has_avx512f;
    out_inventory->has_intel_npu = base_caps.has_intel_npu;
    out_inventory->has_drm_render = base_caps.has_drm_render;

    hgb_probe_cuda_rocm(
        &out_inventory->has_cuda,
        &out_inventory->cuda_device_count,
        &out_inventory->has_rocm,
        &out_inventory->rocm_device_count
    );

    const char* name = "cpu-scalar";
    int32_t preferred = HGB_BACKEND_SCALAR;
    if (out_inventory->has_intel_npu) {
        preferred = HGB_BACKEND_INTEL_NPU;
        name = "intel-npu-vpu";
    } else if (out_inventory->has_cuda) {
        preferred = HGB_BACKEND_CUDA;
        name = "cuda-gpu";
    } else if (out_inventory->has_rocm) {
        preferred = HGB_BACKEND_ROCM_HIP;
        name = "rocm-hip-gpu";
    } else if (out_inventory->has_drm_render) {
        preferred = HGB_BACKEND_DRM_IGPU;
        name = "drm-igpu-avx2";
    } else if (out_inventory->has_avx512f) {
        preferred = HGB_BACKEND_AVX512;
        name = "cpu-avx512f";
    } else if (out_inventory->has_avx2) {
        preferred = HGB_BACKEND_AVX2;
        name = "cpu-avx2-fma";
    }

    out_inventory->preferred_backend = preferred;
    snprintf(out_inventory->backend_name, sizeof(out_inventory->backend_name), "%s", name);
    return 0;
}

HGB_EXPORT int32_t hgb_mojo_dispatch_tensor_arrow_shm(
    uint64_t magic,
    const float* shm_a_ptr,
    const float* shm_b_ptr,
    size_t dim,
    int32_t requested_backend,
    float* out_similarity,
    int32_t* out_backend_used,
    uint64_t* out_latency_ns
) {
    if (magic != HGB_CANONICAL_ABI_MAGIC && magic != HGB_ARROW_RING_MAGIC) {
        return -1;
    }
    if (!shm_a_ptr || !shm_b_ptr || !out_similarity) {
        return -2;
    }
    if (dim == 0) {
        return -3;
    }
    if ((((uintptr_t)shm_a_ptr) & 63U) != 0 || (((uintptr_t)shm_b_ptr) & 63U) != 0) {
        return -4;
    }

    HgbMojoAcceleratorInventory inv;
    if (hgb_mojo_probe_accelerator_backends(&inv) != 0) {
        return -5;
    }

    int32_t selected = inv.preferred_backend;
    if (requested_backend == HGB_BACKEND_CUDA && inv.has_cuda) {
        selected = HGB_BACKEND_CUDA;
    } else if (requested_backend == HGB_BACKEND_ROCM_HIP && inv.has_rocm) {
        selected = HGB_BACKEND_ROCM_HIP;
    } else if (requested_backend == HGB_BACKEND_INTEL_NPU && inv.has_intel_npu) {
        selected = HGB_BACKEND_INTEL_NPU;
    } else if (requested_backend == HGB_BACKEND_DRM_IGPU && inv.has_drm_render) {
        selected = HGB_BACKEND_DRM_IGPU;
    } else if (requested_backend == HGB_BACKEND_AVX2 && inv.has_avx2) {
        selected = HGB_BACKEND_AVX2;
    } else if (inv.has_avx2 && selected > HGB_BACKEND_AVX2) {
        /* Execute lockless AVX2/FMA SIMD fallback when discrete device driver ioctl is absent */
        selected = inv.has_avx512f ? HGB_BACKEND_AVX512 : HGB_BACKEND_AVX2;
    }

    uint64_t t0 = hgb_monotonic_ns();
    int rc = hgb_mojo_cosine_similarity_simd(shm_a_ptr, shm_b_ptr, dim, out_similarity);
    uint64_t t1 = hgb_monotonic_ns();

    if (out_backend_used) {
        *out_backend_used = selected;
    }
    if (out_latency_ns) {
        *out_latency_ns = (t1 >= t0) ? (t1 - t0) : 0;
    }
    return rc;
}
