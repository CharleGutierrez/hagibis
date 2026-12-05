//! Integration tests for HagibisHumanizer (Plugin 4: Natural Tone & Cognitive Nuance Engine).

use hgb_cli::humanizer::{HagibisHumanizer, HumanToneProfile, HumanizerConfig};

#[test]
fn test_strip_ai_cliches_preserves_inline_and_fenced_code_verbatim() {
    let humanizer = HagibisHumanizer::default();

    let raw = concat!(
        "Certainly! As an AI language model, it is important to note that you should ",
        "delve into `utilize_cache_in_order_to_sync()` in order to prevent stale reads.\n\n",
        "```rust\n",
        "// As an AI language model: In conclusion, utilize() inside code stays verbatim!\n",
        "fn utilize_cache_in_order_to_sync() {\n",
        "    let leverage = \"It is important to note that\";\n",
        "    println!(\"{}\", leverage);\n",
        "}\n",
        "```\n\n",
        "In conclusion, I hope this helps! Feel free to ask if you have any more questions."
    );

    let cleaned = humanizer.strip_ai_cliches(raw);

    assert!(!cleaned.contains("As an AI language model,"));
    assert!(!cleaned.contains("Certainly!"));
    assert!(!cleaned.contains("It is important to note that you"));
    assert!(!cleaned.contains("I hope this helps"));
    assert!(!cleaned.contains("Feel free to ask"));

    // Inline identifier & fenced code block MUST remain 100% intact
    assert!(cleaned.contains("`utilize_cache_in_order_to_sync()`"));
    assert!(cleaned.contains("// As an AI language model: In conclusion, utilize() inside code stays verbatim!"));
    assert!(cleaned.contains("let leverage = \"It is important to note that\";"));
    assert!(cleaned.contains("prevents") || cleaned.contains("prevent stale reads"));
}

#[test]
fn test_humanize_compiler_diagnostic_json_and_text_codes() {
    let humanizer = HagibisHumanizer::default();

    // 1. Cargo JSON diagnostic for E0382 (borrow of moved value)
    let json_e0382 = serde_json::json!({
        "reason": "compiler-message",
        "message": {
            "code": { "code": "E0382" },
            "level": "error",
            "message": "borrow of moved value: `router_cfg`",
            "spans": [{
                "file_name": "crates/hgb-daemon/src/main.rs",
                "line_start": 148,
                "column_start": 21,
                "is_primary": true,
                "label": "value borrowed here after move",
                "suggested_replacement": "router_cfg.clone()"
            }],
            "children": [{
                "message": "consider cloning the value if the performance cost is acceptable"
            }]
        }
    })
    .to_string();

    let out_e0382 = humanizer.humanize_compiler_diagnostic(&json_e0382);
    assert!(out_e0382.contains("E0382"));
    assert!(out_e0382.contains("`router_cfg`"));
    assert!(out_e0382.contains("crates/hgb-daemon/src/main.rs:148:21"));
    assert!(out_e0382.contains(".clone()"));

    // 2. Plain rustc diagnostics for E0599, E0308, E0499, E0433
    let text_e0599 = concat!(
        "error[E0599]: no method named `dispatch_pareto` found for struct `OmnirouteRouter` in the current scope\n",
        "  --> crates/hgb-cli/src/main.rs:91:12\n",
        "help: items from traits can only be used if the trait is in scope\n"
    );
    let out_e0599 = humanizer.humanize_compiler_diagnostic(text_e0599);
    assert!(out_e0599.contains("E0599"));
    assert!(out_e0599.contains("`dispatch_pareto`"));
    assert!(out_e0599.contains("`OmnirouteRouter`"));
    assert!(out_e0599.contains("crates/hgb-cli/src/main.rs:91:12"));

    let text_e0308 = concat!(
        "error[E0308]: mismatched types: expected `u64`, found `&str`\n",
        "  --> crates/hgb-core/src/config.rs:33:19\n"
    );
    let out_e0308 = humanizer.humanize_compiler_diagnostic(text_e0308);
    assert!(out_e0308.contains("E0308"));
    assert!(out_e0308.contains("crates/hgb-core/src/config.rs:33:19"));
    assert!(out_e0308.contains("Type mismatch"));

    let text_e0499 = concat!(
        "error[E0499]: cannot borrow `ring_buf` as mutable more than once at a time\n",
        "  --> crates/hgb-storage/src/shm.rs:77:5\n"
    );
    let out_e0499 = humanizer.humanize_compiler_diagnostic(text_e0499);
    assert!(out_e0499.contains("E0499"));
    assert!(out_e0499.contains("`ring_buf`"));
    assert!(out_e0499.contains("crates/hgb-storage/src/shm.rs:77:5"));

    let text_e0433 = concat!(
        "error[E0433]: failed to resolve: use of undeclared crate or module `omniroute_router`\n",
        "  --> crates/hgb-cli/src/lib.rs:4:5\n"
    );
    let out_e0433 = humanizer.humanize_compiler_diagnostic(text_e0433);
    assert!(out_e0433.contains("E0433"));
    assert!(out_e0433.contains("`omniroute_router`"));
    assert!(out_e0433.contains("crates/hgb-cli/src/lib.rs:4:5"));
}

#[test]
fn test_humanize_telemetry_summary_json_and_key_value() {
    let humanizer = HagibisHumanizer::default();

    let json_telemetry = serde_json::json!({
        "predicted_oom_ms": 500,
        "mem_alloc_trend_mb_s": 184.5,
        "hyst_lower_deadband": 0.28,
        "hyst_upper_deadband": 0.72,
        "damping_gain": 2.4,
        "cpu_pkg_temp_c": 85.4,
        "prev_governor": "performance",
        "governor_profile": "powersave",
        "chaos_faults": 4,
        "resilience_score_pct": 100.0
    })
    .to_string();

    let summary = humanizer.humanize_telemetry_summary(&json_telemetry);
    assert!(summary.contains("500ms"));
    assert!(summary.contains("184.5 MB/s"));
    assert!(summary.contains("Deadband dampening"));
    assert!(summary.contains("[0.28, 0.72]"));
    assert!(summary.contains("2.40x damping gain"));
    assert!(summary.contains("85.4°C"));
    assert!(summary.contains("performance to powersave"));
    assert!(summary.contains("4 chaos faults"));

    let kv_telemetry = "cpu_temp_c=78.0C oom_eta_ms=950 deadband=[0.30,0.70] damping_gain=1.80 governor=balanced p99_latency_ms=41.5";
    let kv_summary = humanizer.humanize_telemetry_summary(kv_telemetry);
    assert!(kv_summary.contains("950ms"));
    assert!(kv_summary.contains("[0.30,0.70]"));
    assert!(kv_summary.contains("78.0°C"));
    assert!(kv_summary.contains("balanced"));
    assert!(kv_summary.contains("41.5ms"));
}

#[test]
fn test_humanize_response_profiles_preserve_fences_and_shape_tone() {
    let humanizer = HagibisHumanizer::new(HumanizerConfig {
        max_concise_sentences: 2,
        ..HumanizerConfig::default()
    });

    let input = concat!(
        "Of course! Here is a comprehensive explanation of the lock change:\n",
        "It is important to note that we do not want lock contention in `hgbd_dispatch()`. ",
        "Furthermore, we should utilize `RwLock` for read-heavy paths. ",
        "Additionally, the telemetry counter can be sampled lock-free. ",
        "Consequently, p99 latency drops sharply.\n\n",
        "```rust\n",
        "fn hgbd_dispatch() {\n",
        "    // do not alter comments inside fenced code\n",
        "    let _ = \"Furthermore, utilize\";\n",
        "}\n",
        "```\n\n",
        "I hope this helps!"
    );

    let concise = humanizer.humanize_response(input, HumanToneProfile::Concise);
    assert_eq!(concise.profile, HumanToneProfile::Concise);
    assert!(concise.preserved_code_blocks >= 2);
    assert!(!concise.cliches_removed.is_empty());
    assert!(concise.humanized_text.contains("```rust\nfn hgbd_dispatch()"));
    assert!(concise.humanized_text.contains("// do not alter comments inside fenced code"));
    assert!(concise.compression_ratio < 1.0);

    let conversational = humanizer.humanize_response(input, HumanToneProfile::Conversational);
    assert!(conversational.humanized_text.contains("don't"));
    assert!(conversational.humanized_text.contains("`hgbd_dispatch()`"));
    assert!(conversational.humanized_text.contains("// do not alter comments inside fenced code"));

    let executive = humanizer.humanize_response(input, HumanToneProfile::Executive);
    assert!(executive.humanized_text.starts_with("Executive Summary:"));
    assert!(executive.humanized_text.contains("```rust\nfn hgbd_dispatch()"));
}
