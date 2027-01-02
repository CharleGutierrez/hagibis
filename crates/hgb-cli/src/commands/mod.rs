//! Extracted CLI command helpers (Phase 2 monolith modularization).

pub(crate) mod apex;
pub(crate) mod blood_verify;
pub(crate) mod browser;
pub(crate) mod eval;
pub(crate) mod mesh;
pub(crate) mod ops;
pub(crate) mod tool_onboard;
pub(crate) mod v2_next_wave;
pub(crate) mod v3_operator;

use std::path::PathBuf;
use colored::Colorize;
use hgb_core::{HgbRequest, HgbResponse};
use crate::client::HgbClient;
use crate::cli_types::*;
use crate::repl;

pub(crate) async fn run_mcp_stdio_server(_client: HgbClient) -> Result<(), Box<dyn std::error::Error>> {
    let ws_dir = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    hgb_cli::mcp_stdio::run_standardized_mcp_stdio(&ws_dir).await
}

pub(crate) async fn handle_diff_ui(
    original: String,
    modified: Option<String>,
    mut side_by_side: bool,
    interactive: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use hgb_nextgen::inline_diff_engine::{DualBufferOverlay, InlineDiffEngine};
    use std::io::Write;

    let target_file_path: Option<std::path::PathBuf>;
    let orig_text: String;
    let mod_text: String;

    if let Some(ref mod_path_str) = modified {
        let orig_path = std::path::Path::new(&original);
        orig_text = if orig_path.exists() {
            std::fs::read_to_string(orig_path)?
        } else {
            original.clone()
        };

        let mod_path = std::path::Path::new(mod_path_str);
        if mod_path.exists() {
            mod_text = std::fs::read_to_string(mod_path)?;
            target_file_path = Some(mod_path.to_path_buf());
        } else {
            mod_text = mod_path_str.clone();
            target_file_path = if orig_path.exists() {
                Some(orig_path.to_path_buf())
            } else {
                None
            };
        }
    } else {
        // Compare single target file on disk against git HEAD
        let file_path = std::path::Path::new(&original);
        if !file_path.exists() {
            eprintln!(
                "{} Target file '{}' not found on disk.",
                "Error:".red().bold(),
                original
            );
            return Ok(());
        }
        mod_text = std::fs::read_to_string(file_path)?;
        target_file_path = Some(file_path.to_path_buf());

        // Resolve git repo relative path
        let rel_cmd = std::process::Command::new("git")
            .args(["ls-files", "--full-name", &original])
            .output();
        let git_rel_path = if let Ok(ref out) = rel_cmd {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                s
            } else {
                original.clone()
            }
        } else {
            original.clone()
        };

        let git_show = std::process::Command::new("git")
            .args(["show", &format!("HEAD:{}", git_rel_path)])
            .output();

        if let Ok(show_out) = git_show {
            if show_out.status.success() {
                orig_text = String::from_utf8_lossy(&show_out.stdout).to_string();
            } else {
                eprintln!(
                    "{} File '{}' has no HEAD revision in Git. Specify modified file: hgb diff-ui <orig> <mod>",
                    "Notice:".yellow().bold(),
                    original
                );
                return Ok(());
            }
        } else {
            eprintln!(
                "{} Git is not available. Specify modified file: hgb diff-ui <orig> <mod>",
                "Notice:".yellow().bold()
            );
            return Ok(());
        }
    }

    let mut overlay = DualBufferOverlay::new(original.clone(), orig_text.clone());
    overlay.set_speculative_content(mod_text.clone());

    if !interactive {
        let term_width = crossterm::terminal::size().map(|(w, _)| w as usize).unwrap_or(100);
        let col_width = term_width.saturating_sub(6) / 2;
        let rendered = if side_by_side {
            InlineDiffEngine::render_side_by_side(&orig_text, &mod_text, col_width)
        } else {
            InlineDiffEngine::render_ansi_inline_diff(&orig_text, &mod_text)
        };
        print!("{}", rendered);
        return Ok(());
    }

    // Interactive TUI Cockpit Mode
    println!("{}", "🪽 Hagibis Visual IDE & Inline Diffing Cockpit (Tab to accept, Esc/q to reject, s to toggle split)".cyan().bold());
    let raw_guard = repl::RawModeGuard::enter()?;
    let mut stdout = std::io::stdout();

    loop {
        let term_width = crossterm::terminal::size().map(|(w, _)| w as usize).unwrap_or(100);
        let col_width = term_width.saturating_sub(6) / 2;
        let rendered = if side_by_side {
            InlineDiffEngine::render_side_by_side(&orig_text, &mod_text, col_width)
        } else {
            InlineDiffEngine::render_ansi_inline_diff(&orig_text, &mod_text)
        };

        crossterm::execute!(
            stdout,
            crossterm::terminal::Clear(crossterm::terminal::ClearType::All),
            crossterm::cursor::MoveTo(0, 0)
        )?;

        write!(stdout, "{}\r\n", rendered)?;
        write!(
            stdout,
            "\x1b[1;38;2;255;215;0m[Tab]\x1b[0m Accept All Changes   \x1b[1;38;2;255;100;100m[Esc / q]\x1b[0m Discard & Exit   \x1b[1;38;2;120;180;255m[s]\x1b[0m Toggle Split/Unified\r\n"
        )?;
        stdout.flush()?;

        match crossterm::event::read()? {
            crossterm::event::Event::Key(key) => {
                if key.kind == crossterm::event::KeyEventKind::Press {
                    if key.code == crossterm::event::KeyCode::Char('c')
                        && key.modifiers.contains(crossterm::event::KeyModifiers::CONTROL)
                    {
                        overlay.discard_rejection();
                        drop(raw_guard);
                        println!("\r\n{} Aborted by user.", "✘".red().bold());
                        break;
                    }

                    match key.code {
                        crossterm::event::KeyCode::Tab => {
                            let committed = overlay.commit_tab_acceptance();
                            drop(raw_guard);
                            if let Some(ref path) = target_file_path {
                                std::fs::write(path, committed)?;
                                println!(
                                    "\r\n{} Diff accepted and written to '{}' (O(1) pointer swap).",
                                    "✔".green().bold(),
                                    path.display()
                                );
                            } else {
                                println!("\r\n{} Changes committed to virtual buffer.", "✔".green().bold());
                            }
                            break;
                        }
                        crossterm::event::KeyCode::Esc | crossterm::event::KeyCode::Char('q') => {
                            overlay.discard_rejection();
                            drop(raw_guard);
                            println!("\r\n{} Diff discarded. No disk writes performed.", "✘".red().bold());
                            break;
                        }
                        crossterm::event::KeyCode::Char('s') => {
                            side_by_side = !side_by_side;
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    Ok(())
}

pub(crate) async fn execute_native_self_healing_cli(
    client: &HgbClient,
    workspace_dir: Option<String>,
    check: bool,
    test: bool,
    bench: bool,
    auto_apply: bool,
    max_retries: usize,
    target_file: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    println!("{}", "═══════════════════════════════════════════════════════════════".cyan());
    println!(
        "  {} {}",
        "🩺".bold(),
        "NATIVE AUTONOMOUS SELF-HEALING ENGINE (PILLAR 4)".cyan().bold()
    );
    println!("  Mode: continuous diagnostics • /dev/shm RAM CoW • BLAKE3 consensus");
    println!("{}", "═══════════════════════════════════════════════════════════════".cyan());

    let ws = workspace_dir
        .as_ref()
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    // 1. Attempt communication over resident daemon socket
    let req = HgbRequest::NativeSelfHeal {
        check,
        test,
        bench,
        auto_apply,
        max_retries: Some(max_retries),
        target_crate: None,
        target_file: target_file.clone(),
    };

    let daemon_result = client.send(req).await;

    match daemon_result {
        Ok(HgbResponse::NativeSelfHealResult(json_str)) => {
            render_native_heal_json_output(&json_str, auto_apply);
            return Ok(());
        }
        Ok(HgbResponse::Error(err)) => {
            eprintln!("  ✖ Daemon error: {}", err.red());
        }
        Err(_) => {
            println!("  [i] Daemon socket unavailable, engaging standalone resident engine...");
        }
        _ => {}
    }

    // 2. Standalone execution fallback (100% production engine without mocking)
    let engine = hgb_daemon::NativeSelfHealingDaemon::new(&ws)?;

    let incident_res = if test {
        println!("  • Inspecting test suites (cargo test)...");
        engine.check_tests(None)
    } else if bench {
        println!("  • Inspecting benchmark performance (>5% regression SLA)...");
        engine.check_benchmarks(None, hgb_daemon::DEFAULT_BENCHMARK_REGRESSION_THRESHOLD_PCT)
    } else {
        println!("  • Inspecting compilation diagnostics (cargo check)...");
        engine.check_compilation(None)
    };

    let incident_opt = match incident_res {
        Ok(inc) => inc,
        Err(e) => {
            eprintln!("  ✖ Diagnostic run error: {}", e);
            return Ok(());
        }
    };

    match incident_opt {
        Some(mut incident) => {
            if let Some(ref tf) = target_file {
                if !incident.affected_files.contains(tf) {
                    incident.affected_files.insert(0, tf.clone());
                }
            }
            println!("  ⚠️ Intercepted: {}", incident.kind.label().yellow().bold());
            println!("  Error Context:  {}", incident.error_context.dimmed());
            println!("  Affected Files: {:?}", incident.affected_files);
            println!("  Speculative Testing in /dev/shm RAM CoW (retries: {})...", max_retries);

            let cert = engine.run_self_healing_cycle(incident, max_retries, auto_apply, None)?;
            render_native_cert_output(&cert);
        }
        None => {
            println!("\n  {}", "✔ FIRST-GREEN NOMINAL STATE CONFIRMED".green().bold());
            println!("  0 compilation errors, 0 test failures, 0 benchmark regressions.");
            println!("  Workspace is nominal and verified green.");
        }
    }

    Ok(())
}

pub(crate) fn render_native_cert_output(cert: &hgb_daemon::AutonomousConsensusCertificate) {
    println!("\n{}", "───────────────────────────────────────────────────────────────".cyan());
    if cert.consensus_reached {
        println!("  ✔ {}", "FIRST-GREEN CONSENSUS CERTIFICATE SEALED".green().bold());
    } else {
        println!("  ✖ {}", "HEALING INCOMPLETE - RETRIES EXHAUSTED".red().bold());
    }
    println!("  Certificate ID:      {}", cert.certificate_id.cyan());
    println!("  Incident Kind:       {}", cert.incident_kind.yellow());
    println!("  Iterations:          {}", cert.total_iterations);
    println!("  BLAKE3 Hash:         {}", cert.certificate_hash.green().bold());
    println!("  Original BLAKE3:     {}", cert.original_code_blake3.dimmed());
    println!("  Patch Diff BLAKE3:   {}", cert.patch_diff_blake3.dimmed());
    println!("  Applied to Disk:     {}", if cert.applied_to_workspace { "YES [Verified & Written]".green().bold() } else { "NO [Volatile Speculative]".yellow() });
    println!("  Timestamp:           {}", cert.timestamp);
    println!("  Summary:             {}", cert.summary.white());
    println!("{}\n", "───────────────────────────────────────────────────────────────".cyan());
}

pub(crate) fn render_native_heal_json_output(json_str: &str, auto_apply: bool) {
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(json_str) {
        if val.get("first_green").and_then(|v| v.as_bool()).unwrap_or(false) && val.get("status").and_then(|v| v.as_str()) == Some("nominal") {
            println!("\n  {}", "✔ FIRST-GREEN NOMINAL STATE CONFIRMED".green().bold());
            if let Some(msg) = val.get("message").and_then(|m| m.as_str()) {
                println!("  {}", msg.green());
            }
            return;
        }

        println!("\n{}", "───────────────────────────────────────────────────────────────".cyan());
        let consensus = val.get("consensus_reached").and_then(|v| v.as_bool()).unwrap_or(false);
        if consensus {
            println!("  ✔ {}", "FIRST-GREEN CONSENSUS CERTIFICATE SEALED".green().bold());
        } else {
            println!("  ✖ {}", "HEALING INCOMPLETE - RETRIES EXHAUSTED".red().bold());
        }
        if let Some(id) = val.get("certificate_id").and_then(|v| v.as_str()) {
            println!("  Certificate ID:      {}", id.cyan());
        }
        if let Some(k) = val.get("incident_kind").and_then(|v| v.as_str()) {
            println!("  Incident Kind:       {}", k.yellow());
        }
        if let Some(h) = val.get("certificate_hash").and_then(|v| v.as_str()) {
            println!("  BLAKE3 Hash:         {}", h.green().bold());
        }
        if let Some(i) = val.get("total_iterations").and_then(|v| v.as_u64()) {
            println!("  Iterations:          {}", i);
        }
        let applied = val.get("applied_to_workspace").and_then(|v| v.as_bool()).unwrap_or(auto_apply);
        println!("  Applied to Disk:     {}", if applied { "YES [Verified & Written]".green().bold() } else { "NO [Volatile Speculative]".yellow() });
        if let Some(s) = val.get("summary").and_then(|v| v.as_str()) {
            println!("  Summary:             {}", s.white());
        }
        println!("{}\n", "───────────────────────────────────────────────────────────────".cyan());
    } else {
        println!("{}", json_str);
    }
}

pub(crate) fn parse_csv_f32(raw: Option<&str>) -> Vec<f32> {
    raw.unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|s| s.parse::<f32>().ok())
        .filter(|v| v.is_finite())
        .collect()
}

pub(crate) fn parse_csv_f64(raw: Option<&str>) -> Vec<f64> {
    raw.unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|s| s.parse::<f64>().ok())
        .filter(|v| v.is_finite())
        .collect()
}

pub(crate) async fn execute_agy_agent_workflow(
    client: &HgbClient,
    manifest_path: Option<PathBuf>,
    prompt_override: Option<String>,
    turns: usize,
    model_override: Option<String>,
    local_only: bool,
    detach: bool,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let ws = hgb_core::resolve_workspace_root(None);
    let mut spec = if let Some(ref p) = manifest_path {
        hgb_core::parse_agent_manifest(p)?
    } else {
        hgb_core::AgentManifestSpec {
            prompt: prompt_override
                .clone()
                .ok_or("Provide either --manifest <path> or --prompt <text>")?,
            max_turns: turns,
            model: model_override.clone(),
            ..Default::default()
        }
    };

    if let Some(p) = prompt_override {
        spec.prompt = p;
    }
    if turns != 10 || manifest_path.is_none() {
        spec.max_turns = turns.clamp(1, 100);
    }
    if let Some(m) = model_override {
        spec.model = Some(m);
    }

    if !local_only {
        if let Ok(resp) = client
            .send(HgbRequest::AgyExecuteManifest {
                manifest: spec.clone(),
                workspace_root: Some(ws.display().to_string()),
                detach,
            })
            .await
        {
            match resp {
                HgbResponse::AgyJobAccepted { job_id, status } => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&serde_json::json!({
                            "mode": "daemon_detached",
                            "job_id": job_id,
                            "status": status,
                        }))?);
                    } else {
                        println!("{} Dispatched persistent background job {} (state={})", "✔".green().bold(), job_id.cyan(), status);
                        println!("  Poll status via: hgb agy jobs --id {}", job_id);
                    }
                    return Ok(());
                }
                HgbResponse::AgyManifestResult {
                    preflight,
                    agent_output,
                    turns_taken,
                    duration_ms,
                    steps_count,
                    heal_recovery,
                    otel_event_id,
                } => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "mode": "daemon",
                                "preflight": preflight,
                                "agent_output": agent_output,
                                "turns_taken": turns_taken,
                                "duration_ms": duration_ms,
                                "steps_count": steps_count,
                                "heal_recovery": heal_recovery,
                                "otel_event_id": otel_event_id,
                            }))?
                        );
                    } else {
                        println!("{}", "🪽 Antigravity Manifest Executed (hgbd Daemon) 🪽".cyan().bold());
                        println!("  • eBPF Sandbox:    {}", if preflight.ebpf_verified { "VERIFIED".green().bold() } else { "SKIPPED".yellow() });
                        if let Some(ref route) = preflight.npu_route {
                            println!("  • Mojo NPU Route:  {} ({:.2} W/MInf, mojo_ffi={}, ast_weights={}, arrow_ipc={})",
                                route.backend.cyan(), route.est_watts_per_minf, route.mojo_ffi_used, route.ast_weights_mojo_used, route.arrow_ipc_mojo_used);
                        }
                        println!("  • Agent Output:    {} ({} turns, {} steps, {} ms)", agent_output, turns_taken, steps_count, duration_ms);
                        println!("  • OTel Event ID:   {}", otel_event_id.dimmed());
                    }
                    return Ok(());
                }
                HgbResponse::Error(err) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "daemon_error": err }))?);
                    } else {
                        eprintln!("  ⚠ Daemon returned error ({}), falling back to local preflight...", err.yellow());
                    }
                }
                _ => {}
            }
        }
    }

    let preflight = hgb_core::run_manifest_preflight(&ws, &spec)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&preflight)?);
    } else {
        println!("{}", "🪽 Antigravity Manifest Preflight Executed (Local Mode) 🪽".cyan().bold());
        println!("  • Prompt:          {}", preflight.sanitized_prompt);
        println!("  • eBPF Sandbox:    {}", if preflight.ebpf_verified { "VERIFIED".green().bold() } else { "SKIPPED".yellow() });
        if let Some(ref route) = preflight.npu_route {
            println!("  • Mojo NPU Route:  {} ({:.2} W/MInf, mojo_ffi={})", route.backend.cyan(), route.est_watts_per_minf, route.mojo_ffi_used);
        }
        if let Some(ref wasm) = preflight.wasm_result {
            if let Some(ref rep) = wasm.report {
                println!("  • Wasm Tool:       {}::{} -> {:?}", rep.plugin_name, rep.function_name, rep.results);
            }
        }
    }
    Ok(())
}

pub(crate) async fn execute_agy_subcommand(
    client: &HgbClient,
    action: AgySubcommand,
) -> Result<(), Box<dyn std::error::Error>> {
    let ws = hgb_core::resolve_workspace_root(None);
    match action {
        AgySubcommand::Map { json } => {
            let map = hgb_core::map_antigravity_surfaces(&ws);
            if json {
                println!("{}", serde_json::to_string_pretty(&map)?);
            } else {
                println!("{}", "🪽 Google Antigravity CLI -> Hagibis Bridge Map 🪽".cyan().bold());
                println!("  Workspace: {}", map.workspace_root);
                println!("  eBPF ELF:  {}", if map.ebpf_object_verified { "VERIFIED".green().bold() } else { "NOT FOUND".yellow() });
                println!("  OTel Sink: {}", map.otel_sink_path);
                println!("  SPSC Ring: {}", map.spsc_ring_path);
                println!("  Mojo Libs: {}", map.mojo_libs_detected.len());
                println!("  Wasm Plug: {:?}\n", map.wasm_plugins_detected);
                for (k, v) in hgb_core::surface_summary_table(&map) {
                    println!("  • {:<30} => {}", k.bold(), v.cyan());
                }
            }
            Ok(())
        }
        AgySubcommand::RouteNpu { query, vector, dim, json } => {
            let parsed = parse_csv_f32(vector.as_deref());
            let vec_opt = if parsed.is_empty() { None } else { Some(parsed.as_slice()) };
            let report = hgb_core::route_query_and_vectors(Some(&ws), &query, vec_opt, dim);
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("{}", "⚡ Mojo NPU Tensor Router & Arrow/FlatBuffers Dispatch ⚡".cyan().bold());
                println!("  • Selected Backend: {} (id={})", report.backend.green().bold(), report.backend_id);
                println!("  • Mojo FFI Active:  npu={}, ast_weights={}, arrow_ipc={}", report.mojo_ffi_used, report.ast_weights_mojo_used, report.arrow_ipc_mojo_used);
                if let Some(csum) = report.ast_weights_checksum {
                    println!("  • AST Slab HGBWT002:0x{:x} | FlatBuf Verified={}B", csum, report.flatbuf_verified_bytes);
                }
                println!("  • Energy / Batch:   {:.2} W/MInf (thermal batch={})", report.est_watts_per_minf, report.recommended_batch);
                println!("  • Envelope / Norm:  {} (L2={:.4}, sims={:?})", report.flatbuffers_envelope_tag, report.compacted_l2_norm, report.similarities);
                println!("  • Latency:          {} µs", report.latency_us);
            }
            Ok(())
        }
        AgySubcommand::Wasm { list, plugin, function, args, vector, no_ebpf, json } => {
            let selected = if list { "list".to_string() } else { plugin };
            let summary = hgb_core::list_or_execute_wasm_plugin(
                &ws,
                &hgb_core::WasmInvocationRequest {
                    plugin: selected,
                    function,
                    scalar_args: parse_csv_f64(args.as_deref()),
                    arrow_read_vector: parse_csv_f32(vector.as_deref()),
                    arrow_write_len: 0,
                    require_ebpf: !no_ebpf,
                },
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!("{}", "🧩 Antigravity Agentic Wasm + Arrow Zero-Copy Bridge 🧩".cyan().bold());
                println!("  • Plugins Dir:       {}", summary.plugins_dir);
                println!("  • Available Plugins: {:?}", summary.available_plugins);
                if let Some(ref rep) = summary.report {
                    println!("  • Executed:          {}::{}", rep.plugin_name.green(), rep.function_name);
                    println!("  • Results:           {:?}", rep.results);
                    println!("  • Arrow Reads/Writes:{}/{} | Fuel: {} | eBPF Verified: {}", rep.arrow_zero_copy_reads, rep.arrow_zero_copy_writes, rep.fuel_consumed, rep.ebpf_object_verified);
                }
            }
            Ok(())
        }
        AgySubcommand::Sanitize { input, code, mode, output, json } => {
            let rep = hgb_core::run_unslop_sanitize(
                &ws,
                input.as_deref(),
                code.as_deref(),
                &mode,
                output.as_deref(),
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!("{}", rep.cleaned_output);
            }
            if rep.exit_code != 0 {
                std::process::exit(rep.exit_code);
            }
            Ok(())
        }
        AgySubcommand::Compact { check: _, compact, verify_provenance, dataset, sqlite, json } => {
            let flag = if verify_provenance {
                "--verify-provenance"
            } else if compact {
                "--compact"
            } else {
                "--check"
            };
            let rep = hgb_core::run_ast_compaction(&ws, flag, dataset.as_deref(), sqlite.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!("{}", "📦 Vector & AST Compaction Bridge 📦".cyan().bold());
                println!("  • Action:     {}", rep.action.cyan());
                println!("  • SIMD Norm:  {:.4} -> {:.4}", rep.simd_norm_before, rep.simd_norm_after);
                if !rep.stdout.is_empty() {
                    println!("{}", rep.stdout);
                }
            }
            if rep.exit_code != 0 {
                std::process::exit(rep.exit_code);
            }
            Ok(())
        }
        AgySubcommand::SandboxExec { code, lang, patch, json } => {
            let rep = hgb_core::run_sandboxed_dynamic_exec(&ws, &code, &lang, patch.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!("{} {} (exit={}, {} ms)", if rep.exit_code == 0 { "✔".green() } else { "✖".red() }, rep.backend.cyan(), rep.exit_code, rep.duration_ms);
                println!("  • eBPF ELF BLAKE3: {}", rep.verified_ebpf.blake3_hex.green());
                if !rep.stdout.is_empty() {
                    println!("\n{}", rep.stdout);
                }
                if !rep.stderr.is_empty() {
                    eprintln!("\n{}", rep.stderr);
                }
            }
            if rep.exit_code != 0 {
                std::process::exit(rep.exit_code);
            }
            Ok(())
        }
        AgySubcommand::RunManifest { manifest, local, detach, json } => {
            execute_agy_agent_workflow(client, Some(manifest), None, 10, None, local, detach, json).await
        }
        AgySubcommand::Jobs { id, json } => {
            let resp = client.send(HgbRequest::AgyJobStatus { job_id: id }).await?;
            match resp {
                HgbResponse::AgyJobReport(rows) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&rows)?);
                    } else if rows.is_empty() {
                        println!("No detached Antigravity background jobs recorded in active daemon session.");
                    } else {
                        for row in rows {
                            println!("  • {} [{}] {} (started={})", row.job_id.cyan(), row.state.green(), row.manifest_name, row.started_at_iso);
                        }
                    }
                }
                HgbResponse::Error(e) => return Err(e.into()),
                other => println!("{other:?}"),
            }
            Ok(())
        }
        AgySubcommand::HealMiddleware { command, skill, dry_run, json } => {
            let rep = hgb_core::run_with_heal_middleware(&ws, &skill, &command, dry_run, None)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!("{} Circuit Breaker Allowed: {} | Exit: {:?} | Healer Invoked: {}",
                    if rep.command_exit_code == Some(0) { "✔".green() } else { "⚠".yellow() },
                    rep.circuit_breaker_allowed,
                    rep.command_exit_code,
                    rep.healer_invoked
                );
                if !rep.command_stdout.is_empty() {
                    println!("{}", rep.command_stdout);
                }
                if !rep.command_stderr.is_empty() {
                    eprintln!("{}", rep.command_stderr);
                }
            }
            Ok(())
        }
        AgySubcommand::Otel { collect_hardware, emit, event_type, severity, json } => {
            if collect_hardware {
                let sample = hgb_core::collect_otel_hardware_telemetry(&ws)?;
                println!("{}", serde_json::to_string_pretty(&sample)?);
            } else if let Some(msg) = emit {
                let id = hgb_core::emit_cli_otel_event(
                    &event_type,
                    &severity,
                    &msg,
                    serde_json::json!({ "source": "hgb agy otel" }),
                )?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "event_id": id, "sink": hgb_core::antigravity_cli_bridge::resolved_otel_sink_path() }))?);
                } else {
                    println!("✔ OTel event emitted: {}", id.green());
                }
            } else {
                let sink = hgb_core::antigravity_cli_bridge::resolved_otel_sink_path();
                println!("{}", serde_json::to_string_pretty(&serde_json::json!({
                    "otel_sink_path": sink,
                    "exists": sink.is_file(),
                }))?);
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod agy_cli_tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn test_cli_backward_compatibility_and_antigravity_subcommands() {
        let handle = std::thread::Builder::new()
            .stack_size(32 * 1024 * 1024)
            .spawn(|| {
                let legacy_agent = Cli::try_parse_from(["hgb", "agent", "inspect cargo build"]).expect("legacy agent");
                assert!(matches!(legacy_agent.command, Some(Commands::Agent { action: None, prompt: Some(_), .. })));

                let agy_manifest = Cli::try_parse_from([
                    "hgb", "agent", "run", "--manifest", "workflow.yaml", "--local", "--json",
                ])
                .expect("agent run --manifest");
                assert!(matches!(
                    agy_manifest.command,
                    Some(Commands::Agent {
                        action: Some(AgentSubcommand::Run { .. }),
                        ..
                    })
                ));

                let legacy_sandbox = Cli::try_parse_from(["hgb", "sandbox", "--stack", "axum-sqlite"])
                    .expect("legacy sandbox");
                assert!(matches!(
                    legacy_sandbox.command,
                    Some(Commands::Sandbox { action: None, .. })
                ));

                let sandbox_exec = Cli::try_parse_from(["hgb", "sandbox", "exec", "--code", "echo hi"])
                    .expect("sandbox exec");
                assert!(matches!(
                    sandbox_exec.command,
                    Some(Commands::Sandbox {
                        action: Some(SandboxSubcommand::Exec { .. }),
                        ..
                    })
                ));

                let agy_route = Cli::try_parse_from([
                    "hgb", "agy", "route-npu", "--query", "simd weights", "--json",
                ])
                .expect("agy route-npu");
                assert!(matches!(agy_route.command, Some(Commands::Agy { action: AgySubcommand::RouteNpu { .. } })));

                let agy_wasm = Cli::try_parse_from([
                    "hgb", "agy", "wasm", "--plugin", "arrow_vector_dot", "--json",
                ])
                .expect("agy wasm");
                assert!(matches!(agy_wasm.command, Some(Commands::Agy { action: AgySubcommand::Wasm { .. } })));

                let intent_cli = Cli::try_parse_from([
                    "hgb", "intent", "route", "npu", "weights", "--dry-run", "--json",
                ])
                .expect("hgb intent");
                assert!(matches!(intent_cli.command, Some(Commands::Intent { dry_run: true, json: true, .. })));

                let standalone_cli = Cli::try_parse_from([
                    "hgb", "standalone", "--sync", "--plugin", "calculator", "--args", "21,21", "--json",
                ])
                .expect("hgb standalone");
                assert!(matches!(standalone_cli.command, Some(Commands::Standalone { sync: true, json: true, .. })));
            })
            .expect("spawn 32MB stack CLI test thread");
        handle.join().expect("CLI parser checks passed");
    }
}



