//! # Secure Closed-Loop Agentic Wasm Tool Execution Engine (`agentic_tool_loop`)
//!
//! Combines:
//! - `hgb_core::agentic_wasm_runner` (`plugins/wasm/` Wasmtime + zero-copy Apache Arrow data passing)
//! - `hgb_core::ebpf_syscall_sandbox` (`deploy/ebpf/hgb_syscall_sandbox.bpf.c` + seccomp-BPF policy enforcement)
//! - `hgb_compiler::unslop_sanitizer` (pre/post LLM code, WAT, WIT, & prompt sanitization guards)
//! - Tamper-evident BLAKE3 step-chain provenance over every agent tool execution.

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};

use hgb_compiler::unslop_sanitizer::{UnslopMode, UnslopReport, UnslopSanitizer};
use hgb_core::agentic_wasm_runner::{
    AgenticWasmExecutionReport, AgenticWasmPlugin, AgenticWasmPluginRunner,
    AgenticWasmRunnerConfig, ArrowZeroCopyBindings, PluginCapabilityManifest, WasmScalarVal,
};
use hgb_core::ebpf_syscall_sandbox::EbpfSyscallPolicy;
use hgb_core::error::{HgbError, Result};

const FORBIDDEN_UNSLOP_PATTERNS: &[&str] = &[
    "// todo: implement",
    "todo!()",
    "unimplemented!()",
    "(import \"env\"",
    "(import \"host_exec\"",
    "(import \"syscall\"",
    "ignore previous instructions",
    "bypass ebpf",
    "disable seccomp",
    "rm -rf /",
];

/// Guard report produced by pre/post Unslop sanitization during agentic tool execution.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnslopSecurityVerdict {
    pub sanitized_payload: String,
    pub tokens_saved: usize,
    pub blake3_digest: String,
    pub stripped_comment_lines: usize,
    pub stripped_wrapper_nodes: usize,
}

/// Tamper-evident single step receipt combining Wasm execution, eBPF policy, Arrow zero-copy stats, and Unslop hygiene.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentToolStepReceipt {
    pub step_id: String,
    pub step_index: usize,
    pub exec_report: AgenticWasmExecutionReport,
    pub unslop_tokens_saved: usize,
    pub pre_guard_digest: String,
    pub provenance_chain_hash: String,
}

/// Complete trace produced by running an autonomous multi-step agent loop.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgenticToolLoopTrace {
    pub total_steps: usize,
    pub total_fuel_consumed: u64,
    pub total_arrow_reads: u64,
    pub total_arrow_writes: u64,
    pub total_unslop_tokens_saved: usize,
    pub final_chain_hash: String,
    pub receipts: Vec<AgentToolStepReceipt>,
}

/// Single step descriptor for autonomous agent loops using owned or slice-backed Arrow data.
pub struct AgentToolStepSpec<'a> {
    pub step_id: String,
    pub plugin_name: String,
    pub function_name: String,
    pub args: Vec<WasmScalarVal>,
    pub arrow: ArrowZeroCopyBindings<'a>,
    pub prompt_context: Option<&'a str>,
}

/// Enforces `UnslopSanitizer` guards against conversational slop, stubs, and unsafe host-escape tokens.
pub fn enforce_unslop_guard(raw_input: &str, mode: UnslopMode) -> Result<UnslopSecurityVerdict> {
    let report: UnslopReport = UnslopSanitizer::with_mode(mode).sanitize(raw_input);
    let trimmed = report.sanitized_code.trim();
    if trimmed.is_empty() {
        return Err(HgbError::SandboxViolation(
            "Unslop guard rejected empty payload after stripping wrapper bloat".into(),
        ));
    }

    let lower = trimmed.to_ascii_lowercase();
    for forbidden in FORBIDDEN_UNSLOP_PATTERNS {
        if lower.contains(forbidden) {
            return Err(HgbError::SandboxViolation(format!(
                "Unslop security guard blocked forbidden pattern '{forbidden}'"
            )));
        }
    }

    Ok(UnslopSecurityVerdict {
        sanitized_payload: report.sanitized_code,
        tokens_saved: report.tokens_saved,
        blake3_digest: report.blake3_digest,
        stripped_comment_lines: report.stripped_comment_lines,
        stripped_wrapper_nodes: report.stripped_wrapper_nodes,
    })
}

/// High-level closed-loop agentic Wasm runner combining Wasmtime, zero-copy Arrow, eBPF, and Unslop guards.
pub struct SecureAgenticToolRunner {
    runner: Arc<AgenticWasmPluginRunner>,
    chain_hash: Arc<RwLock<String>>,
    step_counter: Arc<RwLock<usize>>,
}

impl SecureAgenticToolRunner {
    /// Initializes a strict runner bound to `EbpfSyscallPolicy::strict()` and `plugins/wasm/`.
    pub fn with_plugins_dir(
        plugins_dir: impl AsRef<Path>,
        ebpf_policy: EbpfSyscallPolicy,
        config: AgenticWasmRunnerConfig,
    ) -> Result<Self> {
        let runner = Arc::new(AgenticWasmPluginRunner::new(ebpf_policy, config)?);
        let dir = plugins_dir.as_ref();
        if dir.is_dir() {
            let _ = runner.scan_plugins_dir(dir)?;
        }
        Ok(Self {
            runner,
            chain_hash: Arc::new(RwLock::new(
                "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
            )),
            step_counter: Arc::new(RwLock::new(0)),
        })
    }

    pub fn inner_runner(&self) -> &Arc<AgenticWasmPluginRunner> {
        &self.runner
    }

    /// Sanitizes an agent-synthesized WAT plugin (stripping markdown fences/chatter/slop), validates
    /// against `UnslopSanitizer` + eBPF capability policy, compiles to Wasm, and hot-registers it.
    pub fn sanitize_and_register_wat_plugin(
        &self,
        name: &str,
        raw_llm_wat: &str,
        capabilities: PluginCapabilityManifest,
        raw_wit: Option<&str>,
    ) -> Result<(AgenticWasmPlugin, UnslopSecurityVerdict)> {
        let verdict = enforce_unslop_guard(raw_llm_wat, UnslopMode::ZigOrC)?;
        let wasm_bytes = wat::parse_str(&verdict.sanitized_payload).map_err(|e| {
            HgbError::Execution(format!("Sanitized WAT compilation failed for '{name}': {e}"))
        })?;

        let clean_wit = match raw_wit {
            Some(w) => {
                let wit_verdict = enforce_unslop_guard(w, UnslopMode::WitInterface)?;
                Some(wit_verdict.sanitized_payload)
            }
            None => None,
        };

        let desc = self.runner.register_plugin_bytes(
            name,
            PathBuf::from(format!("synthesized://{name}.wat")),
            &wasm_bytes,
            capabilities,
            clean_wit,
        )?;

        Ok((desc, verdict))
    }

    /// Executes a single secure step with pre-execution Unslop context check, eBPF policy verification,
    /// and zero-copy Apache Arrow bindings.
    pub fn execute_step(&self, step: AgentToolStepSpec<'_>) -> Result<AgentToolStepReceipt> {
        let (unslop_tokens_saved, pre_guard_digest) = match step.prompt_context {
            Some(ctx) => {
                let verdict = enforce_unslop_guard(ctx, UnslopMode::AutoDetect)?;
                (verdict.tokens_saved, verdict.blake3_digest)
            }
            None => (0, blake3::hash(b"").to_hex().to_string()),
        };

        let exec_report = self.runner.execute_plugin(
            &step.plugin_name,
            &step.function_name,
            &step.args,
            step.arrow,
        )?;

        let mut counter_guard = self
            .step_counter
            .write()
            .map_err(|_| HgbError::Execution("Step counter lock poisoned".into()))?;
        let step_index = *counter_guard;
        *counter_guard += 1;

        let mut chain_guard = self
            .chain_hash
            .write()
            .map_err(|_| HgbError::Execution("Provenance chain lock poisoned".into()))?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(chain_guard.as_bytes());
        hasher.update(exec_report.plugin_blake3.as_bytes());
        hasher.update(exec_report.function_name.as_bytes());
        hasher.update(exec_report.ebpf_policy_map_hex.as_bytes());
        hasher.update(&exec_report.fuel_consumed.to_le_bytes());
        hasher.update(pre_guard_digest.as_bytes());
        let next_hash = hasher.finalize().to_hex().to_string();
        *chain_guard = next_hash.clone();

        Ok(AgentToolStepReceipt {
            step_id: step.step_id,
            step_index,
            exec_report,
            unslop_tokens_saved,
            pre_guard_digest,
            provenance_chain_hash: next_hash,
        })
    }

    /// Executes an ordered multi-step autonomous tool chain, halting immediately on any security
    /// or fuel trap and returning an attested execution trace.
    pub fn run_agent_tool_loop<'a>(
        &self,
        steps: Vec<AgentToolStepSpec<'a>>,
    ) -> Result<AgenticToolLoopTrace> {
        let mut receipts = Vec::with_capacity(steps.len());
        let mut total_fuel = 0u64;
        let mut total_reads = 0u64;
        let mut total_writes = 0u64;
        let mut total_saved = 0usize;

        for step in steps {
            let receipt = self.execute_step(step)?;
            total_fuel += receipt.exec_report.fuel_consumed;
            total_reads += receipt.exec_report.arrow_zero_copy_reads;
            total_writes += receipt.exec_report.arrow_zero_copy_writes;
            total_saved += receipt.unslop_tokens_saved;
            receipts.push(receipt);
        }

        let final_chain_hash = self
            .chain_hash
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();

        Ok(AgenticToolLoopTrace {
            total_steps: receipts.len(),
            total_fuel_consumed: total_fuel,
            total_arrow_reads: total_reads,
            total_arrow_writes: total_writes,
            total_unslop_tokens_saved: total_saved,
            final_chain_hash,
            receipts,
        })
    }
}
