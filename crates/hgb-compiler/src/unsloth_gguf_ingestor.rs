//! # Unsloth GGUF Artifact Ingestion & WASM/Edge Weight Router (`hgb-compiler`)
//!
//! Validates Unsloth-exported GGUF v2/v3 quantized artifacts and routes them into
//! Hagibis's sandboxed WebAssembly kernels (`hgb-wasm-kernel`) or zero-copy NPU
//! shared-memory pipelines while enforcing `deploy/policy/unified_sandbox_policy.toml`.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use blake3::Hasher as Blake3Hasher;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Canonical GGUF binary magic bytes (`"GGUF"` in little-endian).
pub const GGUF_MAGIC: &[u8; 4] = b"GGUF";
/// Default manifest filename emitted by `integrations/unsloth_hagibis_bridge.py`.
pub const UNSLOTH_EXPORT_MANIFEST_NAME: &str = "unsloth_export_manifest.json";
/// Default fuel ceiling matching `deploy/policy/unified_sandbox_policy.toml`.
pub const DEFAULT_WASM_MAX_FUEL: u64 = 10_000_000;
/// Default WASM linear memory cap (256 MiB) matching `deploy/policy/unified_sandbox_policy.toml`.
pub const DEFAULT_WASM_MAX_LINEAR_MEM_BYTES: u64 = 268_435_456;
/// Standard WebAssembly linear memory page size (64 KiB).
pub const WASM_PAGE_BYTES: u64 = 65_536;
/// Thermal threshold (°C) triggering downquantization fallback on 8 GB / dual-core hosts.
pub const THERMAL_DOWNQUANT_C: f32 = 78.0;
/// Streaming read chunk size so large GGUF files are never buffered wholly in RAM.
const HASH_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Debug, Error)]
pub enum UnslothIngestError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("Manifest parse error: {0}")]
    ManifestParse(#[from] serde_json::Error),
    #[error("Security violation: {0}")]
    Security(String),
    #[error("Invalid GGUF artifact: {0}")]
    InvalidGguf(String),
    #[error("Integrity mismatch: {0}")]
    IntegrityMismatch(String),
    #[error("Policy violation: {0}")]
    PolicyViolation(String),
}

/// Verified binary header and streaming cryptographic digests of a GGUF v2/v3 file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GgufHeaderMetadata {
    pub version: u32,
    pub tensor_count: u64,
    pub metadata_kv_count: u64,
    pub file_size_bytes: u64,
    pub blake3_hex: String,
    pub sha256_hex: String,
}

/// JSON export manifest emitted by `integrations/unsloth_hagibis_bridge.py`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnslothExportManifest {
    pub schema_version: String,
    pub base_model: String,
    pub quantization_method: String,
    pub gguf_filename: String,
    pub blake3_hex: String,
    pub sha256_hex: String,
    pub dataset_samples: u64,
    pub lora_r: u32,
    pub ebpf_policy_profile: String,
    pub wasm_linear_mem_limit_bytes: u64,
}

/// Target offline execution path selected by `UnslothGgufIngestor`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum WasmEdgeExecutionRoute {
    /// Fits cleanly inside `hgb-wasm-kernel` linear memory under policy limits.
    WasmKernelInline,
    /// Exceeds inline WASM memory ceiling; stream via pinned POSIX SHM into NPU/native runner.
    NpuZeroCopyShm,
    /// Host CPU temperature or available RAM requires downquantized fallback (`Q2_K` / `Q4_K_M`).
    ThermalFallbackDownquant,
}

/// Verified deployment descriptor handed to `hgb-wasm-kernel` / `hgb-npu-router`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WasmEdgeWeightDescriptor {
    pub route: WasmEdgeExecutionRoute,
    pub base_model: String,
    pub quantization_method: String,
    pub gguf_path: PathBuf,
    pub file_size_bytes: u64,
    pub wasm_linear_memory_pages: u32,
    pub fuel_budget: u64,
    pub allow_wx_pages: bool,
    pub ebpf_enforce_mode: String,
    pub blake3_hex: String,
    pub sha256_hex: String,
    pub tensor_count: u64,
    pub metadata_kv_count: u64,
}

/// Streaming GGUF validator and WASM/Edge weight routing engine.
pub struct UnslothGgufIngestor;

impl UnslothGgufIngestor {
    /// Validate a GGUF v2/v3 binary on disk without loading the full tensor payload into RAM.
    pub fn parse_and_verify_gguf(
        path: &Path,
        max_bytes: u64,
    ) -> Result<GgufHeaderMetadata, UnslothIngestError> {
        let sym_meta = fs::symlink_metadata(path)?;
        if sym_meta.file_type().is_symlink() {
            return Err(UnslothIngestError::Security(format!(
                "Refusing symlinked GGUF artifact: {}",
                path.display()
            )));
        }
        if !sym_meta.file_type().is_file() {
            return Err(UnslothIngestError::InvalidGguf(format!(
                "GGUF path is not a regular file: {}",
                path.display()
            )));
        }

        let file_size_bytes = sym_meta.len();
        if file_size_bytes < 24 {
            return Err(UnslothIngestError::InvalidGguf(format!(
                "GGUF file too small ({} bytes; minimum header is 24 bytes)",
                file_size_bytes
            )));
        }
        if file_size_bytes > max_bytes {
            return Err(UnslothIngestError::PolicyViolation(format!(
                "GGUF file size {} exceeds allowed max {} bytes",
                file_size_bytes, max_bytes
            )));
        }

        let mut file = File::open(path)?;
        let mut header = [0u8; 24];
        file.read_exact(&mut header)?;

        if &header[0..4] != GGUF_MAGIC {
            return Err(UnslothIngestError::InvalidGguf(
                "Invalid GGUF magic bytes (expected 'GGUF')".to_string(),
            ));
        }

        let version = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
        if !(2..=3).contains(&version) {
            return Err(UnslothIngestError::InvalidGguf(format!(
                "Unsupported GGUF version {} (expected 2 or 3)",
                version
            )));
        }
        let tensor_count = u64::from_le_bytes([
            header[8], header[9], header[10], header[11], header[12], header[13], header[14],
            header[15],
        ]);
        let metadata_kv_count = u64::from_le_bytes([
            header[16], header[17], header[18], header[19], header[20], header[21], header[22],
            header[23],
        ]);

        let mut b3 = Blake3Hasher::new();
        let mut sha = Sha256::new();
        b3.update(&header);
        sha.update(header);

        let mut buf = vec![0u8; HASH_CHUNK_BYTES];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            b3.update(&buf[..n]);
            sha.update(&buf[..n]);
        }

        Ok(GgufHeaderMetadata {
            version,
            tensor_count,
            metadata_kv_count,
            file_size_bytes,
            blake3_hex: b3.finalize().to_hex().to_string(),
            sha256_hex: format!("{:x}", sha.finalize()),
        })
    }

    /// Verify containment, manifest digests, and unified sandbox limits, then emit a routing descriptor.
    pub fn ingest_export_dir(
        export_dir: &Path,
        policy_max_wasm_bytes: u64,
        cpu_temp_c: f32,
        avail_ram_mb: u64,
    ) -> Result<WasmEdgeWeightDescriptor, UnslothIngestError> {
        if policy_max_wasm_bytes == 0 {
            return Err(UnslothIngestError::PolicyViolation(
                "policy_max_wasm_bytes must be > 0".to_string(),
            ));
        }
        let canon_dir = fs::canonicalize(export_dir)?;
        let manifest_path = canon_dir.join(UNSLOTH_EXPORT_MANIFEST_NAME);
        let manifest_meta = fs::symlink_metadata(&manifest_path)?;
        if manifest_meta.file_type().is_symlink() {
            return Err(UnslothIngestError::Security(
                "Refusing symlinked Unsloth export manifest".to_string(),
            ));
        }

        let manifest_raw = fs::read_to_string(&manifest_path)?;
        let manifest: UnslothExportManifest = serde_json::from_str(&manifest_raw)?;

        // Reject traversal or absolute paths in manifest.gguf_filename
        let rel_name = Path::new(&manifest.gguf_filename);
        if manifest.gguf_filename.trim().is_empty()
            || rel_name.is_absolute()
            || rel_name
                .components()
                .any(|c| !matches!(c, std::path::Component::Normal(_)))
        {
            return Err(UnslothIngestError::Security(format!(
                "Invalid gguf_filename in manifest: {}",
                manifest.gguf_filename
            )));
        }

        let gguf_path = canon_dir.join(rel_name);
        // Hard upper bound for streaming scan (16 GiB) so policy checks still route oversized
        // models to NpuZeroCopyShm rather than rejecting them before header verification.
        let hard_scan_cap = policy_max_wasm_bytes.max(16 * 1024 * 1024 * 1024);
        let header = Self::parse_and_verify_gguf(&gguf_path, hard_scan_cap)?;

        if !header
            .blake3_hex
            .eq_ignore_ascii_case(manifest.blake3_hex.trim())
        {
            return Err(UnslothIngestError::IntegrityMismatch(format!(
                "BLAKE3 mismatch: manifest={} actual={}",
                manifest.blake3_hex, header.blake3_hex
            )));
        }
        if !header
            .sha256_hex
            .eq_ignore_ascii_case(manifest.sha256_hex.trim())
        {
            return Err(UnslothIngestError::IntegrityMismatch(format!(
                "SHA-256 mismatch: manifest={} actual={}",
                manifest.sha256_hex, header.sha256_hex
            )));
        }

        let eff_wasm_cap = if manifest.wasm_linear_mem_limit_bytes > 0 {
            policy_max_wasm_bytes.min(manifest.wasm_linear_mem_limit_bytes)
        } else {
            policy_max_wasm_bytes
        };

        let pages_u64 = header.file_size_bytes.div_ceil(WASM_PAGE_BYTES).max(1);
        let wasm_linear_memory_pages = pages_u64.min(u32::MAX as u64) as u32;

        let route = if cpu_temp_c >= THERMAL_DOWNQUANT_C || avail_ram_mb < 1500 {
            WasmEdgeExecutionRoute::ThermalFallbackDownquant
        } else if header.file_size_bytes <= eff_wasm_cap {
            WasmEdgeExecutionRoute::WasmKernelInline
        } else {
            WasmEdgeExecutionRoute::NpuZeroCopyShm
        };

        let fuel_budget = if route == WasmEdgeExecutionRoute::ThermalFallbackDownquant {
            DEFAULT_WASM_MAX_FUEL / 2
        } else {
            DEFAULT_WASM_MAX_FUEL
        };

        Ok(WasmEdgeWeightDescriptor {
            route,
            base_model: manifest.base_model,
            quantization_method: manifest.quantization_method,
            gguf_path,
            file_size_bytes: header.file_size_bytes,
            wasm_linear_memory_pages,
            fuel_budget,
            allow_wx_pages: false,
            ebpf_enforce_mode: "ENFORCE_KILL".to_string(),
            blake3_hex: header.blake3_hex,
            sha256_hex: header.sha256_hex,
            tensor_count: header.tensor_count,
            metadata_kv_count: header.metadata_kv_count,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_fake_gguf(dir: &Path, filename: &str, version: u32, payload: &[u8]) -> (PathBuf, GgufHeaderMetadata) {
        let p = dir.join(filename);
        let mut bytes = Vec::with_capacity(24 + payload.len());
        bytes.extend_from_slice(GGUF_MAGIC);
        bytes.extend_from_slice(&version.to_le_bytes());
        bytes.extend_from_slice(&4u64.to_le_bytes()); // tensor_count
        bytes.extend_from_slice(&2u64.to_le_bytes()); // metadata_kv_count
        bytes.extend_from_slice(payload);
        fs::write(&p, &bytes).expect("write fake gguf");
        let meta = UnslothGgufIngestor::parse_and_verify_gguf(&p, DEFAULT_WASM_MAX_LINEAR_MEM_BYTES)
            .expect("parse valid gguf");
        (p, meta)
    }

    fn write_manifest(dir: &Path, filename: &str, meta: &GgufHeaderMetadata, wasm_cap: u64) {
        let manifest = UnslothExportManifest {
            schema_version: "1.0.0".to_string(),
            base_model: "unsloth/Llama-3.2-1B-Instruct-bnb-4bit".to_string(),
            quantization_method: "q4_k_m".to_string(),
            gguf_filename: filename.to_string(),
            blake3_hex: meta.blake3_hex.clone(),
            sha256_hex: meta.sha256_hex.clone(),
            dataset_samples: 6,
            lora_r: 8,
            ebpf_policy_profile: "sovereign-fail-closed".to_string(),
            wasm_linear_mem_limit_bytes: wasm_cap,
        };
        let json = serde_json::to_string_pretty(&manifest).expect("serialize manifest");
        fs::write(dir.join(UNSLOTH_EXPORT_MANIFEST_NAME), json).expect("write manifest");
    }

    #[test]
    fn test_valid_gguf_v3_routes_inline() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (_, meta) = write_fake_gguf(tmp.path(), "model-q4_k_m.gguf", 3, &[0xAB; 4096]);
        write_manifest(tmp.path(), "model-q4_k_m.gguf", &meta, DEFAULT_WASM_MAX_LINEAR_MEM_BYTES);

        let desc = UnslothGgufIngestor::ingest_export_dir(
            tmp.path(),
            DEFAULT_WASM_MAX_LINEAR_MEM_BYTES,
            52.0,
            4096,
        )
        .expect("ingest valid export");

        assert_eq!(desc.route, WasmEdgeExecutionRoute::WasmKernelInline);
        assert_eq!(desc.ebpf_enforce_mode, "ENFORCE_KILL");
        assert!(!desc.allow_wx_pages);
        assert_eq!(desc.fuel_budget, DEFAULT_WASM_MAX_FUEL);
        assert_eq!(desc.tensor_count, 4);
        assert_eq!(desc.metadata_kv_count, 2);
    }

    #[test]
    fn test_rejects_invalid_magic() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let p = tmp.path().join("bad.gguf");
        fs::write(&p, b"NOPE\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00").unwrap();
        let err = UnslothGgufIngestor::parse_and_verify_gguf(&p, 1024 * 1024).unwrap_err();
        assert!(matches!(err, UnslothIngestError::InvalidGguf(_)));
    }

    #[test]
    fn test_rejects_blake3_tampering() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (p, meta) = write_fake_gguf(tmp.path(), "model.gguf", 3, &[1u8; 256]);
        write_manifest(tmp.path(), "model.gguf", &meta, DEFAULT_WASM_MAX_LINEAR_MEM_BYTES);
        let mut tampered = fs::read(&p).unwrap();
        *tampered.last_mut().unwrap() ^= 0xFF;
        fs::write(&p, tampered).unwrap();

        let err = UnslothGgufIngestor::ingest_export_dir(
            tmp.path(),
            DEFAULT_WASM_MAX_LINEAR_MEM_BYTES,
            50.0,
            4096,
        )
        .unwrap_err();
        assert!(matches!(err, UnslothIngestError::IntegrityMismatch(_)));
    }

    #[test]
    fn test_oversized_routes_to_npu_shm_and_thermal_downgrades() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (_, meta) = write_fake_gguf(tmp.path(), "big.gguf", 3, &[0x42; 4096]);
        write_manifest(tmp.path(), "big.gguf", &meta, 1024);

        let desc_shm = UnslothGgufIngestor::ingest_export_dir(tmp.path(), 1024, 52.0, 4096)
            .expect("oversized routes to shm");
        assert_eq!(desc_shm.route, WasmEdgeExecutionRoute::NpuZeroCopyShm);

        let desc_hot = UnslothGgufIngestor::ingest_export_dir(
            tmp.path(),
            DEFAULT_WASM_MAX_LINEAR_MEM_BYTES,
            82.5,
            4096,
        )
        .expect("thermal fallback");
        assert_eq!(desc_hot.route, WasmEdgeExecutionRoute::ThermalFallbackDownquant);
        assert_eq!(desc_hot.fuel_budget, DEFAULT_WASM_MAX_FUEL / 2);
    }
}
