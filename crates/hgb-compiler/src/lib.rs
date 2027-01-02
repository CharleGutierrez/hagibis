//! # Hagibis JIT WebAssembly-to-Native SIMD Pipeline (`hgb-compiler`)
//!
//! Sub-microsecond WebAssembly execution pipeline powered by Cranelift and Wasmtime:
//! - **Hot Execution Trace Profiler**: Tracks call frequency, fuel consumption, and loop iterations to trigger tiered compilation.
//! - **Cranelift SIMD Optimization Engine**: Detects host CPU vector extensions (AVX-512, AVX2, ARM Neon, SIMD128, Relaxed SIMD) and applies aggressive native code generation.
//! - **Near-Zero Latency Execution Cache**: Multi-tiered caching featuring in-memory pre-warmed modules (<1µs) and persistent memory-mapped (`Mmap`) artifacts with SHA-256 cryptographic verification.
//! - **SIMD Benchmark Suite**: High-throughput routines for vector dot-product, cosine distance, matrix multiply, and AST token scanning.

pub mod hot_trace_profiler;
pub mod simd_vectorizer;
pub mod native_cache;
pub mod jit_pipeline;
pub mod binary_decompilation_transpiler;
pub mod pgo_bolt_feedback;
pub mod formal_verification;
pub mod blood_toolchain;
pub mod neural_symbolic_verifier;
pub mod ast_neural_rewriter;
pub mod intent_to_wit_compiler;
pub mod agent_graph_compiler;
pub mod unslop_sanitizer;
pub mod zeroslop_mutation_cache;
pub mod autopoietic_self_compiler;
pub mod unsloth_gguf_ingestor;
pub mod sarif_sbom_exporter;
pub mod contract_synthesizer;
pub mod pcc_bundle;

// Re-exports
pub use unsloth_gguf_ingestor::{
    GgufHeaderMetadata, UnslothExportManifest, UnslothGgufIngestor, UnslothIngestError,
    WasmEdgeExecutionRoute, WasmEdgeWeightDescriptor, DEFAULT_WASM_MAX_FUEL,
    DEFAULT_WASM_MAX_LINEAR_MEM_BYTES, GGUF_MAGIC, THERMAL_DOWNQUANT_C,
    UNSLOTH_EXPORT_MANIFEST_NAME, WASM_PAGE_BYTES,
};
pub use formal_verification::*;
pub use sarif_sbom_exporter::{
    export_blood_check_to_sarif, export_contracts_to_sarif, export_workspace_sbom,
    merge_sarif_runs, CycloneDxBom, CycloneDxComponent, CycloneDxHash, CycloneDxMetadata,
    CycloneDxProperty, CycloneDxTool, SarifArtifactLocation, SarifDriver, SarifLocation, SarifLog,
    SarifMessage, SarifPhysicalLocation, SarifRegion, SarifResult, SarifRule, SarifRuleConfig,
    SarifRun, SarifTool, WasmPluginAttestationInput, CYCLONEDX_BOM_FORMAT, CYCLONEDX_SPEC_VERSION,
    RULE_BLOOD_DIAG_ID, RULE_BLOOD_EFF_ID, RULE_CONTRACT_ID, SARIF_SCHEMA_URL, SARIF_VERSION,
    SBOM_MAX_CARGO_TOML_BYTES,
};
pub use contract_synthesizer::{
    ContractSynthesisRequest, ContractSynthesizer, SynthesizedContractBundle,
    MAX_SYNTHESIS_SOURCE_BYTES,
};
pub use pcc_bundle::{
    compute_merkle_root_blake3, compute_pcc_audit_entry_hash, PccAuditEntry, PccCapabilityDelta,
    PccFileDelta, PccVerificationReport, ProofCarryingPatchBundle, ProofCarryingPatchVerifier,
    PCC_SCHEMA_VERSION_V3,
};
pub use blood_toolchain::{
    check_blood_version_compatibility, discover_blood_package_root, extract_replay_token,
    is_valid_replay_token, merge_authoritative_effects, parse_blood_check_json,
    parse_blood_diagnostics, parse_blood_lint_json, parse_blood_map_json, parse_blood_test_output,
    read_bounded_bytes, BloodCheckResult, BloodDiagnostic, BloodDiagnosticSeverity,
    BloodSignatureEntry, BloodSignatureMapResult, BloodTestResult, BloodToolchain,
    BloodToolchainStatus, BloodUpgradeCheckResult, BloodVersionCompatibility, BloodWasmBuildResult,
    CliBloodToolchain, MockBloodToolchain, ShrunkCounterexample, BLOOD_BUILD_TIMEOUT,
    BLOOD_CHECK_TIMEOUT, BLOOD_DEFAULT_JOBS, BLOOD_DETECT_TIMEOUT, BLOOD_LINT_TIMEOUT,
    BLOOD_MAP_TIMEOUT, BLOOD_MAX_FUZZ_SECS, BLOOD_MAX_OUTPUT_BYTES, BLOOD_MAX_SHRINK_PROBES,
    BLOOD_MIN_FUZZ_SECS, BLOOD_MIN_SHRINK_PROBES, BLOOD_TEST_TIMEOUT, BLOOD_UPGRADE_TIMEOUT,
    MIN_SUPPORTED_BLOOD_VERSION,
};
pub use hgb_wasm_kernel::blood_effects::{
    authorize_blood_report_wasm_module, authorize_blood_wasm_module, build_wasi_cap_strings,
    evaluate_blood_effect_policy, extract_blood_effects,
    extract_blood_effects_from_compiler_output, BloodEffect, BloodEffectManifest,
    BloodEffectPolicyDecision, BloodEffectReport, BloodEffectRiskTier,
    BloodFunctionEffectSignature, BloodWasmCapabilityGrant,
};
pub use unslop_sanitizer::{UnslopMode, UnslopReport, UnslopSanitizer};
pub use zeroslop_mutation_cache::{
    compute_zeroslop_ast_vector, PythonUnslopBridge, PythonUnslopResult,
    ZeroSlopCacheHitKind, ZeroSlopCacheTelemetry, ZeroSlopCompilerIngestPipeline,
    ZeroSlopIngestResult, ZeroSlopMutationCache, ZeroSlopMutationRecord,
    DEFAULT_SIMILARITY_THRESHOLD, ZEROSLOP_LANCE_PARTITION, ZEROSLOP_VECTOR_DIM,
};
pub use autopoietic_self_compiler::{
    AstWeightMutationReceipt, AutopoieticCycleReceipt, AutopoieticExecutionProfile,
    AutopoieticMutationPlan, AutopoieticMutationStrategy, AutopoieticSelfCompiler,
    HotSwappedGeneration,
};
pub use intent_to_wit_compiler::{
    locate_mojo_binary, locate_zig_binary, verify_wit_source, CompiledIntentArtifact,
    IntentCompileBackend, IntentCompileRequest, IntentDomainKind, IntentFunctionSpec,
    IntentParamSpec, IntentRecordField, IntentRecordSpec, IntentToWitCompiler,
    IntentToWitConfig, IntentWasmVal, MojoBuildStatus, ParsedIntentSpec,
    WitVerificationSummary, WitVerifiedFunctionSummary, WitValueType,
};
pub use agent_graph_compiler::{
    AgentCapabilityClass, AgentDagEdge, AgentDagNodeSpec, AgentGraphCompileRequest,
    AgentGraphCompiler, CompiledAgentGraph, CompiledAgentNodeArtifact,
};
pub use neural_symbolic_verifier::*;
pub use ast_neural_rewriter::{
    AnomalyKind, AstFeatureExtractor, AstRefactoringResult, AutonomousNeuralAstRewriter,
    AutonomousNeuralRewriter, CodebaseAstCrawler, PrecompiledHealingTensorCache,
    SubMsHealingMatch, TelemetryIncident,
};
pub use hot_trace_profiler::{
    ExecutionTier, FunctionTrace, HotTraceProfiler, HotTraceSnapshot, PromotionPolicy,
    TierTransition,
};
pub use simd_vectorizer::{
    scalar_ast_token_scan, scalar_cosine_similarity_f32, scalar_dot_product_f32,
    scalar_matrix_multiply_f32, vector_ast_token_scan, vector_cosine_similarity_f32,
    vector_dot_product_f32, vector_matrix_multiply_f32, CpuFeatureReport, SimdVectorizer,
};
pub use native_cache::{
    ArtifactHeader, CacheError, CacheStats, NativeExecutionCache, PrewarmedModule,
    ARTIFACT_MAGIC, ARTIFACT_VERSION, DEFAULT_MAX_MEMORY_MODULES,
};
pub use jit_pipeline::{
    BenchmarkItemResult, ExecutionOutcome, JitError, JitPipeline, JitPipelineConfig,
    SimdBenchmarkSuiteReport,
};
pub use binary_decompilation_transpiler::{
    compute_shannon_entropy, BasicBlockNode, BinaryArch, BinaryFormat, BranchCondition, CfgBuilder,
    CfgEdge, ControlFlowGraph, DecompilationRequest, DecompilationResult, DefaultTranspilerEngine,
    ElfParser, FunctionParameter, MachOParser, PeParser, ReconstructedFunction,
    ReconstructedInterface, RustWrapperGenerator, SectionDescriptor, StringLiteralExtractor,
    SymbolDescriptor, SymbolKind, TranspilerEngine, TranspilerError, WasmParser, WitSynthesisEngine,
};
pub use pgo_bolt_feedback::{
    BenchmarkScore, ClassifiedHotPath, CompileFeedbackTelemetryPacket, CompileFeedbackTopFunction,
    CompilerPassProfileRecord, ContinuousPgoCompilerFeedbackBridge, HotPathDetector,
    HotPathThresholds, NightlyBenchmarkConfig, NightlyBenchmarkRunner, OptimizationAction,
    OptimizationPassSynthesizer, PerformanceDelta, PgoFeedbackError, PgoOptimizationManifest,
    ProfiledFunctionMetric, SynthesizedCompilerConfig, WorkloadMetricParser,
    WorkloadProfileMetrics, DEFAULT_PGO_BRIDGE_JSON,
};

/// Returns the crate version string.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_crate_exports() {
        let cpu = CpuFeatureReport::detect();
        assert!(!cpu.target_arch.is_empty());

        let profiler = HotTraceProfiler::default();
        let res = profiler.record_call(1, Some("test"), 10, 1);
        assert_eq!(res, TierTransition::Unchanged(ExecutionTier::Tier0Interpreted));
    }
}
