#ifndef HAGIBIS_MOJO_FFI_H
#define HAGIBIS_MOJO_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef HGB_EXPORT
#define HGB_EXPORT __attribute__((visibility("default")))
#endif

#define HGB_ARROW_RING_MAGIC UINT64_C(0x4847424152494E47) /* "HGBARING" */
#define HGB_ARROW_RING_HEADER_BYTES 128U
#define HGB_CANONICAL_ABI_MAGIC UINT64_C(0x4847424142493031) /* "HGBABI01" */

/* Official Apache Arrow C Data Interface ABI structs */
typedef struct HgbArrowSchema {
    const char* format;
    const char* name;
    const char* metadata;
    int64_t flags;
    int64_t n_children;
    struct HgbArrowSchema** children;
    struct HgbArrowSchema* dictionary;
    void (*release)(struct HgbArrowSchema*);
    void* private_data;
} HgbArrowSchema;

typedef struct HgbArrowArray {
    int64_t length;
    int64_t null_count;
    int64_t offset;
    int64_t n_buffers;
    int64_t n_children;
    const void** buffers;
    struct HgbArrowArray** children;
    struct HgbArrowArray* dictionary;
    void (*release)(struct HgbArrowArray*);
    void* private_data;
} HgbArrowArray;

/* Cache-line padded 128-byte Apache Arrow IPC SPSC Ring Header */
typedef struct __attribute__((aligned(64))) HgbArrowRingControlHeader {
    uint64_t magic;
    uint32_t version;
    uint32_t capacity_slots;
    uint32_t slot_bytes;
    uint32_t element_dim;
    uint64_t reserved0[5];
    /* offset 64: producer cacheline */
    uint64_t head;
    uint64_t dropped_count;
    uint64_t reserved1[2];
    /* offset 96: consumer cacheline */
    uint64_t tail;
    uint64_t consumed_count;
    uint64_t reserved2[2];
} HgbArrowRingControlHeader;

/* Hardware acceleration & governance probe summary */
typedef struct HgbMojoHwCapabilities {
    int32_t online_cpus;
    int32_t has_avx2;
    int32_t has_avx512f;
    int32_t has_intel_npu;
    int32_t has_drm_render;
    double cpu_pkg_temp_c;
} HgbMojoHwCapabilities;

typedef enum HgbMojoAcceleratorBackend {
    HGB_BACKEND_SCALAR = 0,
    HGB_BACKEND_AVX2 = 1,
    HGB_BACKEND_AVX512 = 2,
    HGB_BACKEND_INTEL_NPU = 3,
    HGB_BACKEND_DRM_IGPU = 4,
    HGB_BACKEND_ROCM_HIP = 5,
    HGB_BACKEND_CUDA = 6
} HgbMojoAcceleratorBackend;

typedef struct HgbMojoAcceleratorInventory {
    int32_t online_cpus;
    int32_t has_avx2;
    int32_t has_avx512f;
    int32_t has_intel_npu;
    int32_t has_drm_render;
    int32_t has_cuda;
    int32_t has_rocm;
    int32_t cuda_device_count;
    int32_t rocm_device_count;
    int32_t preferred_backend;
    char backend_name[32];
} HgbMojoAcceleratorInventory;

/* ---------------- Governor Exports (`libhgb_mojo_governor.so`) ---------------- */
HGB_EXPORT const char* hgb_mojo_governor_version(void);
HGB_EXPORT int hgb_mojo_governor_status(void);
HGB_EXPORT int hgb_mojo_governor_hw_probe(HgbMojoHwCapabilities* out_caps);
HGB_EXPORT double hgb_mojo_pid_hysteresis_step(double current_err, double dt_s);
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
);
HGB_EXPORT int32_t hgb_mojo_pid_get_state(void);
HGB_EXPORT int32_t hgb_mojo_pid_reset(double kp, double ki, double kd);
HGB_EXPORT int hgb_mojo_governor_evaluate(
    double p99_latency_ms,
    int64_t queue_depth,
    double elapsed_settle_s,
    int* out_action,
    int* out_workers,
    int* out_vcpus,
    int* out_mem_mb
);
HGB_EXPORT int32_t hgb_mojo_spsc_ring_drain(const char* shm_path, intptr_t max_records);
HGB_EXPORT int32_t hgb_mojo_balance_heterogeneous_tensor(
    int32_t batch_tokens,
    int32_t vector_dim,
    double cpu_temp_c,
    double cpu_util_pct,
    int32_t npu_queue_depth,
    int32_t npu_available,
    double gpu_vram_free_mb,
    double gpu_temp_c,
    double cpu_power_w,
    double npu_power_w,
    double gpu_power_w,
    double* out_cpu_share,
    double* out_npu_share,
    double* out_gpu_share,
    double* out_est_mw_per_inf
);

/* ------------------- NPU Exports (`libhgb_mojo_npu.so`) -------------------- */
HGB_EXPORT const char* hgb_mojo_npu_version(void);
HGB_EXPORT int hgb_mojo_npu_status(void);
HGB_EXPORT int hgb_mojo_npu_hw_capabilities(HgbMojoHwCapabilities* out_caps);
HGB_EXPORT float hgb_mojo_cosine_similarity(const float* a, const float* b, intptr_t len);
HGB_EXPORT int hgb_mojo_cosine_similarity_simd(const float* a, const float* b, size_t len, float* out_sim);
HGB_EXPORT int hgb_mojo_compact_ast_vectors_simd(float* data, size_t len);
HGB_EXPORT int32_t hgb_mojo_thermal_batch_threshold(float temp_c, intptr_t base_batch);
HGB_EXPORT int32_t hgb_mojo_route_tensor_watts_optimal(
    const float* queries,
    const float* targets,
    float* results,
    int32_t count,
    int32_t dim,
    float cpu_temp_c,
    int32_t npu_available,
    float gpu_vram_free_mb,
    float cpu_power_w,
    float npu_power_w,
    float gpu_power_w,
    int32_t* out_selected_backend,
    float* out_est_watts_per_minf
);
HGB_EXPORT int64_t hgb_mojo_ast_weights_compile_mmap_v2(
    const float* embeddings,
    int32_t num_patterns,
    int32_t dim,
    uint8_t* slab_ptr,
    int64_t slab_cap_bytes,
    uint64_t* out_checksum
);
HGB_EXPORT int32_t hgb_mojo_ast_weights_attach_mmap_v2(
    const uint8_t* slab_ptr,
    int64_t slab_bytes,
    int32_t verify_checksum,
    int32_t* out_num_patterns,
    int32_t* out_dim,
    uint64_t* out_weights_off,
    uint64_t* out_scales_off,
    uint64_t* out_checksum
);
HGB_EXPORT int64_t hgb_mojo_ast_weights_compile_int4_packed(
    const float* embeddings,
    int32_t num_patterns,
    int32_t dim,
    uint8_t* out_packed_u8,
    float* out_scales,
    uint64_t* out_checksum
);
HGB_EXPORT int32_t hgb_mojo_eval_int4_packed_cosine(
    const float* query,
    const uint8_t* packed_u8,
    const float* scales,
    int32_t num_patterns,
    int32_t dim,
    int32_t* out_best_idx,
    float* out_best_score
);
HGB_EXPORT int32_t hgb_mojo_canonical_abi_cosine_zero_copy(
    uint64_t magic,
    const float* a_ptr,
    const float* b_ptr,
    intptr_t dim,
    float* out_score
);

/* ------------- Arrow IPC Ring Exports (`libhgb_mojo_arrow_ipc.so`) ------------- */
HGB_EXPORT int32_t hgb_mojo_arrow_abi_sizes(int32_t* out_schema_bytes, int32_t* out_array_bytes);
HGB_EXPORT int32_t hgb_mojo_arrow_cosine_batch(
    HgbArrowArray* query_array,
    HgbArrowArray* keys_array,
    int32_t num_rows,
    int32_t dim,
    float* out_scores
);
HGB_EXPORT int32_t hgb_mojo_arrow_int8_dequant_dot(
    HgbArrowArray* weights_array,
    float* scales_ptr,
    float* input_ptr,
    double* out_val,
    int32_t len
);
HGB_EXPORT int32_t hgb_mojo_flatbuf_verify_and_sum_f32(
    uint8_t* buf,
    int32_t buf_len,
    double* out_sum
);
HGB_EXPORT int32_t hgb_mojo_arrow_ring_init(
    uint8_t* ring_base,
    int64_t total_bytes,
    int32_t capacity_slots,
    int32_t element_dim
);
HGB_EXPORT int32_t hgb_mojo_arrow_ring_push_f32(
    uint8_t* ring_base,
    HgbArrowArray* src_array,
    uint64_t seq
);
HGB_EXPORT int32_t hgb_mojo_arrow_ring_pop_cosine(
    uint8_t* ring_base,
    HgbArrowArray* query_array,
    float* out_scores,
    uint64_t* out_seqs,
    int32_t max_items
);

/* ------------ C-ABI Hardware Backend Probe & Arrow SHM Dispatch ---------- */
HGB_EXPORT int32_t hgb_mojo_probe_accelerator_backends(
    HgbMojoAcceleratorInventory* out_inventory
);
HGB_EXPORT int32_t hgb_mojo_dispatch_tensor_arrow_shm(
    uint64_t magic,
    const float* shm_a_ptr,
    const float* shm_b_ptr,
    size_t dim,
    int32_t requested_backend,
    float* out_similarity,
    int32_t* out_backend_used,
    uint64_t* out_latency_ns
);
HGB_EXPORT int32_t hgb_mojo_stream_storage_shm_cosine(
    const uint8_t* shm_base,
    const float* query,
    int32_t* out_best_slot,
    float* out_best_score,
    float* out_scores
);

#ifdef __cplusplus
}
#endif

#endif /* HAGIBIS_MOJO_FFI_H */
