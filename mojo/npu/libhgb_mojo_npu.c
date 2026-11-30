/*
 * Hagibis Mojo High-Performance SIMD NPU Accelerator C-ABI Kernel
 * libhgb_mojo_npu.so
 */

#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#include <stddef.h>
#include <stdint.h>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#endif

#define HGB_EXPORT __attribute__((visibility("default")))

HGB_EXPORT const char* hgb_mojo_npu_version(void) {
    return "1.0.0-mojo-simd-avx2";
}

HGB_EXPORT int hgb_mojo_npu_status(void) {
    return 1;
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
