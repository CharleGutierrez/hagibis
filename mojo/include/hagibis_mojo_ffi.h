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
#define HGB_ARROW_MM_RING_MAGIC UINT64_C(0x4847424D4D524E47) /* "HGBMMRNG" */
#define HGB_COGNITIVE_FABRIC_MAGIC UINT64_C(0x484742434F473033) /* "HGBCOG03" */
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
HGB_EXPORT double* hgb_mojo_pid_bind_shm(void);
HGB_EXPORT int32_t hgb_mojo_pid_unbind_shm(double* state_ptr);
HGB_EXPORT int32_t hgb_mojo_pid_init_buffer(double* state_ptr, double kp, double ki, double kd);
HGB_EXPORT double hgb_mojo_pid_hysteresis_step_at_ptr(double* state_ptr, double current_err, double dt_s);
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
HGB_EXPORT int32_t hgb_mojo_pid_set_filter(
    double err_deadband,
    double deriv_tau_s,
    double thermal_hyst_c
);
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
HGB_EXPORT int32_t hgb_mojo_model_hotswap_governor_step(
    double mem_used_pct,
    double mem_available_mb,
    double candidate_size_mb,
    double headroom_margin_mb,
    double thermal_c,
    double thermal_limit_c,
    int32_t active_model_count,
    int32_t max_active_models,
    int32_t* out_decision,
    double* out_pid_pressure,
    double* out_recommended_evict_mb
);
HGB_EXPORT int32_t hgb_mojo_deadlock_watchdog_step(
    int64_t progress_delta,
    int32_t repeated_state_runs,
    int64_t fuel_burned,
    int64_t fuel_budget,
    double stall_duration_ms,
    double max_stall_ms,
    double thermal_c,
    double* out_anomaly_score,
    int32_t* out_freeze_recommend
);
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
);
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
);
HGB_EXPORT int32_t hgb_mojo_neural_causal_homeostatic_init(
    double* state_ptr,
    int32_t state_len
);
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
HGB_EXPORT int32_t hgb_mojo_autopoietic_profile_to_ast_mutation(
    const float* profile_features_ptr,
    int32_t feature_len,
    int32_t* out_mutation_strategy,
    int32_t* out_unroll_factor,
    int32_t* out_simd_lanes,
    int32_t* out_target_tier,
    float* out_confidence_score
);
HGB_EXPORT int32_t hgb_mojo_ast_weights_mutate_online(
    int8_t* quantized_weights,
    float* scales,
    int32_t num_patterns,
    int32_t dim,
    int32_t target_pattern_idx,
    const float* feedback_embedding,
    float reward_signal,
    float learning_rate,
    uint64_t* out_new_checksum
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
    float* out_scores,
    int32_t num_rows,
    int32_t dim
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
HGB_EXPORT int32_t hgb_mojo_arrow_multimodal_ring_init(
    uint8_t* ring_base,
    int64_t total_bytes,
    int32_t capacity_slots,
    int32_t output_dim
);
HGB_EXPORT int32_t hgb_mojo_arrow_multimodal_push_video_u8(
    uint8_t* ring_base,
    HgbArrowArray* pixel_array,
    int32_t width,
    int32_t height,
    int32_t channels,
    uint64_t seq
);
HGB_EXPORT int32_t hgb_mojo_arrow_multimodal_push_audio_f32(
    uint8_t* ring_base,
    HgbArrowArray* pcm_array,
    int32_t num_samples,
    int32_t channels,
    uint64_t seq
);
HGB_EXPORT int32_t hgb_mojo_arrow_multimodal_pop_npu_batch(
    uint8_t* ring_base,
    HgbArrowArray* proto_array,
    int32_t proto_count,
    int32_t* out_best_protos,
    float* out_best_scores,
    uint32_t* out_modalities,
    uint64_t* out_seqs,
    int32_t max_items
);
HGB_EXPORT int32_t hgb_mojo_cognitive_fabric_init(
    uint8_t* ring_base,
    int64_t total_bytes,
    int32_t capacity_slots,
    int32_t tensor_dim
);
HGB_EXPORT int32_t hgb_mojo_cognitive_fabric_ingest_otel_f32(
    uint8_t* ring_base,
    HgbArrowArray* raw_metrics_array,
    int32_t raw_count,
    uint32_t source_kind,
    uint64_t seq,
    uint64_t timestamp_ns
);
HGB_EXPORT int32_t hgb_mojo_cognitive_fabric_bind_slot_arrow(
    uint8_t* ring_base,
    uint64_t slot_cursor,
    HgbArrowArray* out_arrow_array,
    uintptr_t* out_buffers_pair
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
HGB_EXPORT int32_t hgb_mojo_npu_route_cognitive_fabric_zero_copy(
    uint8_t* ring_base,
    const float* proto_matrix_ptr,
    int32_t proto_count,
    float cpu_temp_c,
    int32_t npu_available,
    float gpu_vram_free_mb,
    int32_t* out_best_protos,
    float* out_best_scores,
    int32_t* out_backends,
    uint64_t* out_seqs,
    int32_t max_items
);

/* ------------ Hyper-Dimensional Vector (HDV) Exports (`libhgb_mojo_hdv.so`) -- */
HGB_EXPORT int32_t hgb_mojo_hdv_xor_bind(
    const uint64_t* a_words,
    const uint64_t* b_words,
    uint64_t* out_words,
    int32_t n_words
);
HGB_EXPORT int32_t hgb_mojo_hdv_permute_shift(
    const uint64_t* in_words,
    uint64_t* out_words,
    int32_t n_words,
    int32_t shift_bits
);
HGB_EXPORT int32_t hgb_mojo_hdv_bundle_majority(
    const uint64_t* vectors_flat,
    int32_t n_vecs,
    int32_t n_words,
    uint64_t* out_words
);
HGB_EXPORT int32_t hgb_mojo_hdv_associative_lookup(
    const uint64_t* query_words,
    const uint64_t* codebook_words,
    int32_t n_entries,
    int32_t n_words,
    int32_t* out_best_idx,
    float* out_best_sim,
    float* out_sims
);
HGB_EXPORT int32_t hgb_mojo_hdv_holographic_triple_bind(
    const uint64_t* subj_words,
    const uint64_t* rel_words,
    const uint64_t* obj_words,
    uint64_t* out_words,
    int32_t n_words
);
HGB_EXPORT int32_t hgb_mojo_hdv_holographic_unbind_object(
    const uint64_t* trace_words,
    const uint64_t* subj_words,
    const uint64_t* rel_words,
    uint64_t* out_obj_words,
    int32_t n_words
);
HGB_EXPORT int32_t hgb_mojo_hdv_zeroslop_semantic_prune(
    const uint64_t* codebook_words,
    int32_t n_entries,
    int32_t n_words,
    float redundancy_sim_threshold,
    uint8_t* out_keep_mask,
    int32_t* out_representative_idx
);

/* ------------ Extended Governor, Predictive PID & Lookahead Exports -------- */
HGB_EXPORT int32_t hgb_mojo_mpsc_simd_batch_reduce(
    const double* metrics_ptr,
    const uint64_t* timestamps_ns_ptr,
    const uint64_t* seqs_ptr,
    intptr_t count,
    double* out_sum,
    double* out_max,
    uint64_t* out_min_seq,
    uint64_t* out_max_seq,
    uint64_t* out_xor_checksum
);
HGB_EXPORT int32_t hgb_mojo_mpsc_simd_pid_govern(
    const double* metrics_ptr,
    const uint64_t* timestamps_ns_ptr,
    const uint64_t* seqs_ptr,
    intptr_t count,
    double alpha,
    double beta,
    uint64_t stall_timeout_ns,
    uint64_t prev_consumer_ts_ns,
    double* out_ewma_level,
    double* out_trend,
    double* out_pid_output,
    int32_t* out_circuit_state,
    int32_t* out_stall_detected
);
HGB_EXPORT int32_t hgb_mojo_neural_pid_predict_500ms(
    const double* window_features_ptr,
    intptr_t timesteps,
    double current_mem_mb,
    double mem_limit_mb,
    double* out_exhaustion_prob_500ms,
    double* out_pred_mem_mb_500ms,
    double* out_pred_p99_ms_500ms,
    double* out_proactive_gain,
    double* out_hidden_state
);
HGB_EXPORT int32_t hgb_mojo_neural_pid_step(
    const double* window_features_ptr,
    intptr_t timesteps,
    double current_mem_mb,
    double mem_limit_mb,
    double current_value,
    double setpoint,
    double kp,
    double ki,
    double kd,
    double dt_s,
    double* in_out_integral,
    double* in_out_prev_err,
    double* out_fused_control,
    double* out_exhaustion_prob_500ms,
    double* out_pred_mem_mb_500ms,
    double* out_pred_p99_ms_500ms,
    double* out_proactive_gain,
    int32_t* out_action_code
);
HGB_EXPORT int32_t hgb_mojo_predictive_hysteresis_step(
    double measured_risk,
    double setpoint,
    double pred_fail_prob,
    double pred_spike_prob,
    double hyst_upper,
    double hyst_lower,
    double damping_gain,
    double dt_secs,
    double kp,
    double ki,
    double kd,
    int32_t current_state,
    double dwell_elapsed_secs,
    double min_dwell_secs,
    double* integral,
    double* prev_error,
    double* filtered_deriv,
    double* out_pid_u
);
HGB_EXPORT int32_t hgb_mojo_security_anomaly_step(
    double error_rate,
    double mem_growth_mb_s,
    double syscall_anomaly_score,
    double loop_cycle_score,
    double dt_s,
    double upper_thresh,
    double lower_thresh,
    int32_t current_state,
    double* out_threat_score,
    double* out_pid_u
);
HGB_EXPORT int32_t hgb_mojo_governor_transformer_otel_step(
    const double* frames_ptr,
    int32_t seq_len,
    double setpoint,
    double dt_secs,
    double kp,
    double ki,
    double kd,
    int32_t current_state,
    double dwell_elapsed_secs,
    double min_dwell_secs,
    double* in_out_pid_state_ptr,
    double* out_metrics_ptr
);
HGB_EXPORT int32_t hgb_mojo_governor_ar_hysteresis_step(
    const double* thermal_history_ptr,
    const double* mem_pressure_history_ptr,
    int32_t history_len,
    double thermal_limit_c,
    double mem_limit_pct,
    double dt_secs,
    double kp,
    double ki,
    double kd,
    int32_t current_state,
    double dwell_elapsed_secs,
    double min_dwell_secs,
    double* in_out_ar_state_ptr,
    double* out_metrics_ptr
);
HGB_EXPORT int32_t hgb_mojo_neural_pid_rl_init_weights(
    double* weights_ptr,
    int32_t weights_len
);
HGB_EXPORT int32_t hgb_mojo_neural_pid_rl_step(
    double thermal_c,
    double dthermal_dt,
    double mem_psi_pct,
    double dmem_dt,
    double cpu_load_pct,
    double npu_freq_scale,
    double token_pressure_ratio,
    double error_rate,
    double* weights_ptr,
    int32_t weights_len,
    double kp,
    double ki,
    double kd,
    double setpoint,
    double dt_secs,
    double* in_out_rl_state_ptr,
    double* out_metrics_ptr
);
HGB_EXPORT int32_t hgb_mojo_neural_pid_rl_train_step(
    const double* state_ptr,
    const double* action_ptr,
    double reward,
    const double* next_state_ptr,
    int32_t done,
    double gamma,
    double actor_lr,
    double critic_lr,
    double l2_decay,
    double grad_clip,
    double* weights_ptr,
    int32_t weights_len,
    double* out_train_metrics_ptr
);
HGB_EXPORT int32_t hgb_mojo_lookahead_temporal_init_weights(
    int8_t* q_weights_ptr,
    int32_t q_weights_len,
    double* scales_ptr,
    int32_t scales_len,
    double* train_state_ptr,
    int32_t train_state_len,
    uint64_t seed
);
HGB_EXPORT int32_t hgb_mojo_lookahead_temporal_train_step(
    const double* window_features_ptr,
    int32_t timesteps,
    double target_spike_500ms,
    double target_mem_mb_500ms,
    double target_p99_ms_500ms,
    double mem_limit_mb,
    double learning_rate,
    int8_t* q_weights_ptr,
    int32_t q_weights_len,
    double* scales_ptr,
    int32_t scales_len,
    double* train_state_ptr,
    int32_t train_state_len,
    double* out_metrics_ptr
);
HGB_EXPORT int32_t hgb_mojo_lookahead_temporal_train_from_shm(
    const char* shm_path,
    int32_t window_len,
    int32_t lookahead_steps,
    double mem_limit_mb,
    double learning_rate,
    int32_t epochs,
    int32_t advance_tail,
    int8_t* q_weights_ptr,
    int32_t q_weights_len,
    double* scales_ptr,
    int32_t scales_len,
    double* train_state_ptr,
    int32_t train_state_len,
    double* out_metrics_ptr
);
HGB_EXPORT int32_t hgb_mojo_lookahead_temporal_infer_500ms(
    const double* window_features_ptr,
    int32_t timesteps,
    double current_mem_mb,
    double mem_limit_mb,
    double current_thermal_c,
    const int8_t* q_weights_ptr,
    int32_t q_weights_len,
    const double* scales_ptr,
    int32_t scales_len,
    double* out_spike_prob_500ms,
    double* out_pred_mem_mb_500ms,
    double* out_pred_p99_ms_500ms,
    double* out_npu_clock_gate_pct,
    uint64_t* out_shed_task_mask,
    int32_t* out_action_code
);
HGB_EXPORT int32_t hgb_mojo_lookahead_temporal_infer_from_shm(
    const char* shm_path,
    int32_t window_len,
    double mem_limit_mb,
    const int8_t* q_weights_ptr,
    int32_t q_weights_len,
    const double* scales_ptr,
    int32_t scales_len,
    double* out_spike_prob_500ms,
    double* out_pred_mem_mb_500ms,
    double* out_pred_p99_ms_500ms,
    double* out_npu_clock_gate_pct,
    uint64_t* out_shed_task_mask,
    int32_t* out_action_code
);

/* ------------- Extended NPU, AST Weight, PGO & Component ABI Exports ------- */
HGB_EXPORT int32_t hgb_mojo_compact_ast_vectors(
    float* ptr,
    intptr_t size,
    intptr_t width,
    float factor
);
HGB_EXPORT int32_t hgb_mojo_compile_ast_weights(
    const float* embeddings,
    intptr_t num_patterns,
    intptr_t dim,
    int8_t* out_quantized_i8,
    float* out_scales,
    uint64_t* out_checksum
);
HGB_EXPORT int32_t hgb_mojo_eval_weight_tensor_healing(
    const float* query,
    const int8_t* quantized_weights,
    const float* scales,
    intptr_t num_patterns,
    intptr_t dim,
    float* out_scores,
    int32_t* out_best_idx,
    float* out_best_score
);
HGB_EXPORT int32_t hgb_mojo_quantized_match_top_k(
    const float* query,
    const int8_t* quantized_weights,
    const float* scales,
    intptr_t num_patterns,
    intptr_t dim,
    intptr_t top_k,
    int32_t* out_indices,
    float* out_scores
);
HGB_EXPORT int32_t hgb_mojo_canonical_abi_eval_i8_zero_copy(
    uint64_t magic,
    const float* query_ptr,
    const int8_t* weights_i8_ptr,
    const float* scales_ptr,
    intptr_t num_patterns,
    intptr_t dim,
    int32_t* out_best_idx,
    float* out_best_score
);
HGB_EXPORT int32_t hgb_mojo_ast_weights_verify_checksum(
    const int8_t* quantized_weights,
    const float* scales,
    intptr_t num_patterns,
    intptr_t dim,
    uint64_t expected_checksum,
    uint64_t* out_computed_checksum
);
HGB_EXPORT int32_t hgb_mojo_route_tensor_batch(
    const float* queries,
    const float* targets,
    float* results,
    intptr_t count,
    intptr_t dim,
    float temp_c
);
HGB_EXPORT int32_t hgb_mojo_canonical_abi_batch_dot_zero_copy(
    uint64_t magic,
    uint32_t flags,
    const float* query_ptr,
    const float* matrix_ptr,
    intptr_t rows,
    intptr_t dim,
    float* out_dots_ptr
);
HGB_EXPORT int32_t hgb_mojo_eval_pmu_pgo_policy(
    const float* pmu_metrics_ptr,
    intptr_t metric_count,
    int32_t has_merged_profdata,
    int32_t has_bolt_tool,
    int32_t* out_action,
    float* out_urgency_score,
    int32_t* out_unroll_factor,
    int32_t* out_tile_size
);
HGB_EXPORT int32_t hgb_mojo_npu_online_predict_and_learn(
    const double* features_ptr,
    double actual_fail_flag,
    double actual_spike_severity,
    double learning_rate,
    double l2_decay,
    double* weights_ptr,
    double* out_ptr
);
HGB_EXPORT int32_t hgb_mojo_npu_shm_spsc_consume_and_route(
    uint8_t* ring_base_ptr,
    uint64_t capacity_slots,
    uint64_t slot_stride,
    const float* proto_matrix_ptr,
    int32_t num_protos,
    int32_t dim,
    uint64_t* out_processed,
    int32_t* out_best_proto,
    float* out_best_score,
    uint64_t* out_checksum
);
HGB_EXPORT int32_t hgb_mojo_npu_omniroute_pareto_score(
    const double* candidates_ptr,
    int32_t num_candidates,
    const double* workload_weights_ptr,
    int32_t has_secrets,
    double thermal_c,
    double* out_scores_ptr
);
HGB_EXPORT int32_t hgb_mojo_component_abi_neural_route(
    uint8_t* mem_base,
    uint64_t mem_cap,
    uint32_t desc_offset
);
HGB_EXPORT int32_t hgb_mojo_component_abi_tensor_dispatch(
    uint8_t* mem_base,
    uint64_t mem_cap,
    uint32_t op_code,
    uint32_t slices_ptr,
    uint32_t slices_len,
    uint32_t param_rows,
    uint32_t param_dim
);

/* ---------- Bounded FFI View & Ownership Contract Types (v2.1 Hardened) --- */
#define HGB_FFI_PID_STATE_LEN 16U
#define HGB_FFI_HOMEOSTATIC_STATE_LEN 24U
#define HGB_FFI_HOMEOSTATIC_METRICS_LEN 12U
#define HGB_FFI_MAX_VIEW_BYTES (UINT64_C(1) << 28) /* 256 MiB hard FFI cap */
#define HGB_FLATBUF_IDENT_HGBF UINT32_C(0x46424748) /* "HGBF" little-endian */

typedef enum HgbFfiOwnership {
    HGB_FFI_OWNERSHIP_BORROWED_IMM = 0, /* Caller retains ownership; read-only for call duration */
    HGB_FFI_OWNERSHIP_BORROWED_MUT = 1, /* Caller retains ownership; exclusive mutable access for call */
    HGB_FFI_OWNERSHIP_STATIC_PIN   = 2  /* Callee-owned static arena; caller MUST NOT free() */
} HgbFfiOwnership;

typedef struct HgbByteSpan {
    const uint8_t* ptr;
    size_t len;
    uint32_t alignment;
    uint32_t ownership; /* HgbFfiOwnership */
} HgbByteSpan;

typedef struct HgbMutByteSpan {
    uint8_t* ptr;
    size_t len;
    uint32_t alignment;
    uint32_t ownership; /* HgbFfiOwnership */
} HgbMutByteSpan;

typedef struct HgbFlatBufView {
    HgbByteSpan bytes;
    uint32_t expected_magic_le; /* e.g. HGB_FLATBUF_IDENT_HGBF */
    uint32_t element_size;      /* e.g. 4 for float32 */
    uint32_t min_elements;
    uint32_t max_elements;
} HgbFlatBufView;

/* Bounded C-ABI wrappers with explicit capacity, alignment, and ownership assertions */
HGB_EXPORT int32_t hgb_mojo_validate_byte_span(const HgbByteSpan* span, size_t min_len, uint32_t required_align);
HGB_EXPORT int32_t hgb_mojo_validate_mut_byte_span(const HgbMutByteSpan* span, size_t min_len, uint32_t required_align);
HGB_EXPORT int32_t hgb_mojo_validate_flatbuf_view(const HgbFlatBufView* view, uint32_t* out_elem_count);
HGB_EXPORT int32_t hgb_mojo_pid_bind_shm_bounded(HgbMutByteSpan* out_view);
HGB_EXPORT int32_t hgb_mojo_pid_init_buffer_bounded(HgbMutByteSpan* state_view, double kp, double ki, double kd);
HGB_EXPORT int32_t hgb_mojo_pid_hysteresis_step_bounded(
    HgbMutByteSpan* state_view,
    double current_err,
    double dt_s,
    double* out_control_u
);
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
);

/* Lifetime-tracked bounded view preventing use-after-release across C/Rust/Mojo borders */
typedef struct HgbTrackedView {
    HgbMutByteSpan span;
    uint64_t generation;
    uint32_t active;
    uint32_t reserved;
} HgbTrackedView;

HGB_EXPORT int32_t hgb_mojo_acquire_tracked_pid_view(HgbTrackedView* out_view);
HGB_EXPORT int32_t hgb_mojo_validate_tracked_view(const HgbTrackedView* view, size_t min_len);
HGB_EXPORT int32_t hgb_mojo_release_tracked_view(HgbTrackedView* view);

/* Unified result-code & error-message contract across C, Rust, Mojo, and Python FFI (v2.2) */
#define HGB_FFI_ERR_MSG_CAP 128U

typedef enum HgbFfiStatus {
    HGB_FFI_OK                    = 0,
    HGB_FFI_ERR_NULL_PTR          = -1,
    HGB_FFI_ERR_BAD_OWNERSHIP     = -2,
    HGB_FFI_ERR_MUT_REQUIRED      = -3,
    HGB_FFI_ERR_BAD_ALIGN         = -4,
    HGB_FFI_ERR_MISALIGNED        = -5,
    HGB_FFI_ERR_NON_FINITE        = -6,
    HGB_FFI_ERR_FLATBUF_BAD_MAGIC = -10,
    HGB_FFI_ERR_USE_AFTER_RELEASE = -30,
    HGB_FFI_ERR_STALE_GENERATION  = -31,
    HGB_FFI_ERR_PANIC_CAUGHT      = -40,
    HGB_FFI_ERR_BUF_TOO_SMALL     = -41
} HgbFfiStatus;

typedef struct HgbFfiError {
    int32_t code;
    uint32_t reserved;
    char message[HGB_FFI_ERR_MSG_CAP];
} HgbFfiError;

HGB_EXPORT const char* hgb_mojo_status_name(int32_t code);
HGB_EXPORT void hgb_mojo_last_error_clear(void);
HGB_EXPORT int32_t hgb_mojo_last_error_copy(char* out_buf, size_t out_cap);
HGB_EXPORT int32_t hgb_mojo_pid_hysteresis_step_result(
    HgbMutByteSpan* state_view,
    double current_err,
    double dt_s,
    double* out_control_u,
    HgbFfiError* out_err
);
HGB_EXPORT int32_t hgb_mojo_validate_flatbuf_view_result(
    const HgbFlatBufView* view,
    uint32_t* out_elem_count,
    HgbFfiError* out_err
);
HGB_EXPORT int32_t hgb_mojo_pid_stage_telemetry_sample(
    double* ring_doubles_ptr,
    int32_t capacity_slots,
    int64_t write_seq,
    double timestamp_ns,
    double err,
    double control_u,
    double thermal_c,
    double mem_psi_pct,
    double action_code
);

/* Guarded reference-counted zero-copy Arrow/FlatBuffers view (v2.3 Hardened) */
typedef struct HgbRefCountedView {
    HgbByteSpan span;
    uint32_t ref_count;
    uint32_t imm_borrows;
    uint32_t mut_locked;
    uint32_t sealed_immutable;
} HgbRefCountedView;

HGB_EXPORT int32_t hgb_mojo_arrow_view_init_ref(
    HgbRefCountedView* view,
    const uint8_t* ptr,
    size_t len,
    uint32_t alignment,
    uint32_t seal_immutable
);
HGB_EXPORT int32_t hgb_mojo_arrow_view_acquire_ref(HgbRefCountedView* view, uint32_t* out_refs);
HGB_EXPORT int32_t hgb_mojo_arrow_view_release_ref(HgbRefCountedView* view, uint32_t* out_refs);
HGB_EXPORT int32_t hgb_mojo_arrow_view_borrow_imm(
    HgbRefCountedView* view,
    size_t min_len,
    HgbByteSpan* out_span,
    HgbFfiError* out_err
);
HGB_EXPORT int32_t hgb_mojo_arrow_view_borrow_mut_check(
    const HgbRefCountedView* view,
    HgbFfiError* out_err
);

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(HgbArrowRingControlHeader) == 128u, "HgbArrowRingControlHeader must be 128 bytes");
_Static_assert(_Alignof(HgbArrowRingControlHeader) == 64u, "HgbArrowRingControlHeader must be 64-byte aligned");
_Static_assert(sizeof(HgbRefCountedView) == 40u, "HgbRefCountedView ABI size mismatch");
#endif

/* ---------- Power Automate & Oracle APEX Bridge (`libhgb_mojo_power_apex.so`) */
HGB_EXPORT double hgb_mojo_apex_fibonacci_backoff_ms(
    int32_t attempt,
    double base_ms,
    double max_ms,
    double jitter_unit
);
HGB_EXPORT int32_t hgb_mojo_apex_batch_latency_stats(
    double* latencies_ptr,
    int32_t count,
    double* out_mean,
    double* out_p95,
    double* out_max
);
HGB_EXPORT int32_t hgb_mojo_apex_partition_health_score(
    double apex_fail_rate,
    double cloud_fail_rate,
    double temp_c,
    double mem_pct
);

#ifdef __cplusplus
}
#endif

#endif /* HAGIBIS_MOJO_FFI_H */
