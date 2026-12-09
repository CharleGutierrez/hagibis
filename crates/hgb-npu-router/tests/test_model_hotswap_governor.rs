use std::fs;
use std::sync::Arc;
use tempfile::tempdir;

use hgb_npu_router::{
    HotSwapConfig, HotSwapDecision, HotSwapTelemetryInput, ModelHotSwapManager,
};
use hgb_storage::model_registry::{
    build_synthetic_gguf_artifact, build_synthetic_mojo_ast_weights_v2,
    build_synthetic_onnx_artifact, DynamicModelRegistry, ModelFormat,
};

#[tokio::test]
async fn test_async_hotswap_lru_eviction_pin_safety_and_thermal_lockout() {
    let tmp = tempdir().unwrap();
    let models_dir = tmp.path().join("models");
    fs::create_dir_all(&models_dir).unwrap();

    fs::write(
        models_dir.join("model_alpha_q4_k_m.gguf"),
        build_synthetic_gguf_artifact(16, 4096),
    )
    .unwrap();
    fs::write(
        models_dir.join("model_beta_fp16.onnx"),
        build_synthetic_onnx_artifact(9, "hagibis", 64),
    )
    .unwrap();
    fs::write(
        models_dir.join("model_gamma_int4.hgwt"),
        build_synthetic_mojo_ast_weights_v2(32, 128, true),
    )
    .unwrap();

    let registry = Arc::new(DynamicModelRegistry::in_memory());
    let scan = registry.scan_directories(&[models_dir]);
    assert_eq!(scan.registered_count, 3);

    // Allow max 2 concurrent active models so loading the 3rd triggers PID-governed LRU eviction
    let manager = ModelHotSwapManager::new(
        registry.clone(),
        HotSwapConfig {
            max_active_models: 2,
            verify_digest_before_swap: true,
            max_resident_budget_mb: 128.0,
        },
    );

    let healthy = HotSwapTelemetryInput {
        mem_used_pct: 40.0,
        mem_available_mb: 4096.0,
        thermal_c: 55.0,
        thermal_limit_c: 82.0,
        headroom_margin_mb: 256.0,
    };

    let r1 = manager
        .load_or_swap("model_alpha_q4_k_m", &healthy)
        .await
        .expect("load alpha");
    assert!(!r1.cache_hit);
    assert_eq!(r1.decision, HotSwapDecision::AllowLoad);
    assert_eq!(r1.format, ModelFormat::Gguf);

    let r1_hit = manager
        .load_or_swap("model_alpha_q4_k_m", &healthy)
        .await
        .expect("alpha cache hit");
    assert!(r1_hit.cache_hit);

    let _r2 = manager
        .load_or_swap("model_beta_fp16", &healthy)
        .await
        .expect("load beta");

    // Pin alpha so LRU eviction must evict beta instead of alpha when gamma arrives
    let pinned_alpha = manager.acquire_pinned("model_alpha_q4_k_m").expect("pin alpha");
    assert_eq!(&pinned_alpha.bytes()[0..4], b"GGUF");

    let r3 = manager
        .load_or_swap("model_gamma_int4", &healthy)
        .await
        .expect("swap gamma in via LRU eviction");
    assert_eq!(r3.evicted_model_ids, vec!["model_beta_fp16".to_string()]);
    assert!(manager.active_model_ids().contains(&"model_alpha_q4_k_m".to_string()));
    assert!(manager.active_model_ids().contains(&"model_gamma_int4".to_string()));
    drop(pinned_alpha);

    // Unload gamma cleanly, verify thermal lockout & hysteresis reset back below 79C
    assert!(manager.unload("model_gamma_int4").await.unwrap());
    let overheated = HotSwapTelemetryInput {
        thermal_c: 86.0,
        thermal_limit_c: 82.0,
        ..healthy
    };
    let thermal_err = manager
        .load_or_swap("model_beta_fp16", &overheated)
        .await
        .expect_err("must deny swap above thermal threshold");
    assert!(thermal_err.to_string().contains("thermal governor"));

    // Within 3C hysteresis band (80.5C > 79.0C) governor stays thermally locked
    let warm_hysteresis = HotSwapTelemetryInput {
        thermal_c: 80.5,
        thermal_limit_c: 82.0,
        ..healthy
    };
    assert!(manager
        .load_or_swap("model_beta_fp16", &warm_hysteresis)
        .await
        .is_err());

    // Cool down below reset point (<= 79.0C) unlocks hot-swapping cleanly
    let cooled = HotSwapTelemetryInput {
        thermal_c: 55.0,
        thermal_limit_c: 82.0,
        ..healthy
    };
    let r_reloaded = manager
        .load_or_swap("model_beta_fp16", &cooled)
        .await
        .expect("cooled down reload succeeds");
    assert_eq!(r_reloaded.format, ModelFormat::Onnx);

    let m = manager.metrics();
    assert_eq!(m.cache_hits, 1);
    assert_eq!(m.evictions, 1);
    assert_eq!(m.thermal_denials, 2);
}
