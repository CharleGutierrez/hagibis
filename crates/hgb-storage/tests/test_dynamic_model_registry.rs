use std::fs;
use tempfile::tempdir;

use hgb_storage::model_registry::{
    build_synthetic_gguf_artifact, build_synthetic_mojo_ast_weights_v2,
    build_synthetic_onnx_artifact, DynamicModelRegistry, ModelFormat, QuantizationScheme,
};

#[test]
fn test_registry_scans_persists_and_revalidates_multiformat_artifacts() {
    let tmp = tempdir().unwrap();
    let models_dir = tmp.path().join("models");
    let nested_dir = models_dir.join("mojo_weights");
    fs::create_dir_all(&nested_dir).unwrap();
    let db_path = tmp.path().join("model_registry.db");

    fs::write(
        models_dir.join("qwen2.5-1.5b-q4_k_m.gguf"),
        build_synthetic_gguf_artifact(64, 512),
    )
    .unwrap();
    fs::write(
        models_dir.join("nomic-embed-fp16.onnx"),
        build_synthetic_onnx_artifact(9, "hagibis-onnx", 32),
    )
    .unwrap();
    fs::write(
        nested_dir.join("healing_ast.hgwt"),
        build_synthetic_mojo_ast_weights_v2(16, 256, true),
    )
    .unwrap();
    // Invalid ONNX noise should be rejected while valid ones succeed
    fs::write(models_dir.join("corrupted.onnx"), b"\x7fELF\x00not_onnx").unwrap();
    // Unrelated txt file should be skipped quietly
    fs::write(models_dir.join("README.txt"), b"notes").unwrap();

    let registry = DynamicModelRegistry::open(&db_path).expect("open registry DB");
    let scan = registry.scan_directories(&[models_dir]);

    assert_eq!(scan.scanned_files, 4);
    assert_eq!(scan.registered_count, 3);
    assert_eq!(scan.skipped_count, 1);
    assert_eq!(scan.rejected_files.len(), 1);

    let listed = registry.list();
    assert_eq!(listed.len(), 3);
    assert_eq!(registry.list_by_format(ModelFormat::Gguf).len(), 1);
    assert_eq!(registry.list_by_format(ModelFormat::Onnx).len(), 1);
    assert_eq!(registry.list_by_format(ModelFormat::MojoAstWeightsV2).len(), 1);

    // Reopen SQLite DB cleanly and verify cold-boot persistence + digest revalidation
    drop(registry);
    let reopened = DynamicModelRegistry::open(&db_path).expect("reopen registry DB");
    let hgwt = reopened.get("healing_ast").expect("persisted healing_ast");
    assert_eq!(hgwt.quantization, QuantizationScheme::Int4Packed);
    assert_eq!(hgwt.dim, 256);
    assert!(reopened.revalidate_model("healing_ast").unwrap().valid);

    assert!(reopened.remove("healing_ast").unwrap());
    assert!(reopened.get("healing_ast").is_none());
}
