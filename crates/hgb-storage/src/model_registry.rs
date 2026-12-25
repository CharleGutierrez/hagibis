//! # Dynamic Quantized Model Registry & Artifact Validator (`model_registry`)
//!
//! Scans, validates, and indexes local quantized AI model artifacts across:
//! - **GGUF** (`v2`/`v3` binary header, tensor count, KV count, filename/quantization inference)
//! - **ONNX** (`ModelProto` protobuf wire validation of `ir_version`, `graph`, and field lengths)
//! - **Mojo Compiled AST Weights** (`HGBWT002` v2 64-byte mmap slab with FNV-1a checksum, and `HGWT` INT8/INT4 slabs)
//!
//! Persists validated entries into an ACID SQLite WAL catalog for instant cold-boot recovery
//! and hot-swap lookup by `hgb-npu-router`.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};

use hgb_core::error::{HgbError, Result};

/// GGUF little-endian magic `"GGUF"`.
pub const GGUF_MAGIC_LE: [u8; 4] = *b"GGUF";
/// Mojo AST Weights v2 magic `"HGBWT002"` (`0x3230305457424748`).
pub const HGBWT_V2_MAGIC: u64 = 0x3230_3054_5742_4748;
/// Mojo AST Weights v1 magic `"HGWT"`.
pub const HGBWT_V1_MAGIC: [u8; 4] = *b"HGWT";
/// Fixed header size for `HGBWT002` slabs.
pub const HGBWT_V2_HEADER_BYTES: usize = 64;
/// Hard ceiling on SafeTensors JSON header size to prevent OOM bombs.
pub const MAX_SAFETENSORS_HEADER_BYTES: u64 = 10 * 1024 * 1024;
const ALLOWED_SAFETENSORS_DTYPES: &[&str] = &[
    "F16", "BF16", "F32", "I8", "U8", "I16", "I32", "F8_E4M3", "F8_E5M2",
];

const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x1000_0000_01b3;

/// Supported local model artifact binary formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ModelFormat {
    Gguf,
    Onnx,
    MojoAstWeightsV2,
    MojoAstWeightsV1,
    SafeTensorsLora,
    Unknown,
}

impl ModelFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Gguf => "gguf",
            Self::Onnx => "onnx",
            Self::MojoAstWeightsV2 => "mojo_ast_weights_v2",
            Self::MojoAstWeightsV1 => "mojo_ast_weights_v1",
            Self::SafeTensorsLora => "safetensors_lora",
            Self::Unknown => "unknown",
        }
    }

    pub fn from_str_id(s: &str) -> Self {
        match s {
            "gguf" => Self::Gguf,
            "onnx" => Self::Onnx,
            "mojo_ast_weights_v2" => Self::MojoAstWeightsV2,
            "mojo_ast_weights_v1" => Self::MojoAstWeightsV1,
            "safetensors_lora" => Self::SafeTensorsLora,
            _ => Self::Unknown,
        }
    }
}

/// Detected weight quantization scheme for capacity/RAM planning.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum QuantizationScheme {
    Fp32,
    Fp16,
    Int8,
    Int4Packed,
    Q4KM,
    Q4_0,
    Q5KM,
    Q8_0,
    Custom(String),
}

impl QuantizationScheme {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Fp32 => "f32",
            Self::Fp16 => "f16",
            Self::Int8 => "int8",
            Self::Int4Packed => "int4_packed",
            Self::Q4KM => "q4_k_m",
            Self::Q4_0 => "q4_0",
            Self::Q5KM => "q5_k_m",
            Self::Q8_0 => "q8_0",
            Self::Custom(s) => s.as_str(),
        }
    }

    pub fn from_str_loose(s: &str) -> Self {
        let lower = s.trim().to_ascii_lowercase();
        if lower == "f32" || lower == "fp32" {
            Self::Fp32
        } else if lower == "f16" || lower == "fp16" {
            Self::Fp16
        } else if lower == "int8" || lower == "i8" {
            Self::Int8
        } else if lower.contains("int4") || lower == "i4" {
            Self::Int4Packed
        } else if lower.contains("q4_k_m") || lower.contains("q4-k-m") {
            Self::Q4KM
        } else if lower.contains("q4_0") || lower.contains("q4-0") {
            Self::Q4_0
        } else if lower.contains("q5_k_m") || lower.contains("q5-k-m") {
            Self::Q5KM
        } else if lower.contains("q8_0") || lower.contains("q8-0") {
            Self::Q8_0
        } else {
            Self::Custom(s.to_string())
        }
    }
}

/// Result of header, structure, and cryptographic validation on a model file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelValidationReport {
    pub valid: bool,
    pub format: ModelFormat,
    pub quantization: QuantizationScheme,
    pub blake3_digest: String,
    pub size_bytes: u64,
    pub estimated_ram_mb: f64,
    pub tensor_count: u64,
    pub dim: u32,
    pub num_patterns: u32,
    pub error: Option<String>,
}

/// Indexed local model artifact stored in `DynamicModelRegistry`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelArtifactEntry {
    pub model_id: String,
    pub name: String,
    pub version: String,
    pub format: ModelFormat,
    pub quantization: QuantizationScheme,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub estimated_ram_mb: f64,
    pub blake3_digest: String,
    pub tensor_count: u64,
    pub dim: u32,
    pub num_patterns: u32,
    pub validated_at_epoch_ms: u64,
    pub tags: BTreeMap<String, String>,
}

/// Summary returned after scanning one or more local directories for model artifacts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelScanReport {
    pub scanned_files: usize,
    pub registered_count: usize,
    pub skipped_count: usize,
    pub rejected_files: Vec<(PathBuf, String)>,
    pub registered_ids: Vec<String>,
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[inline]
fn fnv1a_byte(h: u64, b: u8) -> u64 {
    (h ^ (b as u64)).wrapping_mul(FNV1A_PRIME)
}

#[inline]
fn fnv1a_u32_le(h: u64, v: u32) -> u64 {
    let b = v.to_le_bytes();
    let mut acc = h;
    for byte in b {
        acc = fnv1a_byte(acc, byte);
    }
    acc
}

fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32> {
    let slice = bytes
        .get(off..off + 4)
        .ok_or_else(|| HgbError::InvalidInput(format!("Unexpected EOF at offset {off}")))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(bytes: &[u8], off: usize) -> Result<u64> {
    let slice = bytes
        .get(off..off + 8)
        .ok_or_else(|| HgbError::InvalidInput(format!("Unexpected EOF at offset {off}")))?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn decode_varint(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result: u64 = 0;
    let mut shift = 0u32;
    while *pos < bytes.len() && shift <= 63 {
        let b = bytes[*pos];
        *pos += 1;
        result |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
    }
    None
}

fn infer_quant_from_filename(path: &Path, fallback: QuantizationScheme) -> QuantizationScheme {
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if fname.contains("q4_k_m") || fname.contains("q4-k-m") {
        QuantizationScheme::Q4KM
    } else if fname.contains("q4_0") || fname.contains("q4-0") {
        QuantizationScheme::Q4_0
    } else if fname.contains("q5_k_m") || fname.contains("q5-k-m") {
        QuantizationScheme::Q5KM
    } else if fname.contains("q8_0") || fname.contains("q8-0") {
        QuantizationScheme::Q8_0
    } else if fname.contains("int4") {
        QuantizationScheme::Int4Packed
    } else if fname.contains("int8") || fname.contains("_i8") {
        QuantizationScheme::Int8
    } else if fname.contains("fp16") || fname.contains("f16") {
        QuantizationScheme::Fp16
    } else if fname.contains("fp32") || fname.contains("f32") {
        QuantizationScheme::Fp32
    } else {
        fallback
    }
}

fn validate_gguf_bytes(bytes: &[u8], path: &Path) -> std::result::Result<(u64, QuantizationScheme), String> {
    if bytes.len() < 24 {
        return Err("GGUF file smaller than 24-byte header".to_string());
    }
    if bytes[0..4] != GGUF_MAGIC_LE {
        return Err("Invalid GGUF magic bytes".to_string());
    }
    let version = read_u32_le(bytes, 4).map_err(|e| e.to_string())?;
    if version != 2 && version != 3 {
        return Err(format!("Unsupported GGUF version: {version}"));
    }
    let tensor_count = read_u64_le(bytes, 8).map_err(|e| e.to_string())?;
    let kv_count = read_u64_le(bytes, 16).map_err(|e| e.to_string())?;
    if tensor_count > 1_000_000 || kv_count > 1_000_000 {
        return Err(format!(
            "Implausible GGUF header counts (tensors={tensor_count}, kv={kv_count})"
        ));
    }
    Ok((tensor_count, infer_quant_from_filename(path, QuantizationScheme::Q4KM)))
}

fn validate_mojo_v2_bytes(
    bytes: &[u8],
    path: &Path,
) -> std::result::Result<(u32, u32, QuantizationScheme), String> {
    if bytes.len() < HGBWT_V2_HEADER_BYTES {
        return Err("Mojo HGBWT002 file smaller than 64-byte header".to_string());
    }
    let magic = read_u64_le(bytes, 0).map_err(|e| e.to_string())?;
    if magic != HGBWT_V2_MAGIC {
        return Err("Invalid HGBWT002 magic".to_string());
    }
    let version = read_u32_le(bytes, 8).map_err(|e| e.to_string())?;
    let quant_flags = read_u32_le(bytes, 12).map_err(|e| e.to_string())?;
    let num_patterns = read_u32_le(bytes, 16).map_err(|e| e.to_string())?;
    let dim = read_u32_le(bytes, 20).map_err(|e| e.to_string())?;
    let weights_off = read_u64_le(bytes, 24).map_err(|e| e.to_string())? as usize;
    let scales_off = read_u64_le(bytes, 32).map_err(|e| e.to_string())? as usize;
    let total_bytes = read_u64_le(bytes, 40).map_err(|e| e.to_string())? as usize;
    let stored_checksum = read_u64_le(bytes, 48).map_err(|e| e.to_string())?;

    if version < 2 || num_patterns == 0 || dim == 0 {
        return Err(format!(
            "Invalid HGBWT002 geometry (version={version}, patterns={num_patterns}, dim={dim})"
        ));
    }
    if total_bytes > bytes.len() || weights_off < HGBWT_V2_HEADER_BYTES || scales_off <= weights_off {
        return Err("HGBWT002 offsets exceed file bounds".to_string());
    }

    let is_int4 = (quant_flags & 1) != 0;
    let row_bytes = if is_int4 {
        (dim as usize)
            .checked_add(1)
            .ok_or_else(|| "HGBWT002 dim overflow".to_string())?
            / 2
    } else {
        dim as usize
    };
    let expected_weight_bytes = (num_patterns as usize)
        .checked_mul(row_bytes)
        .ok_or_else(|| "HGBWT002 weight size overflow".to_string())?;
    let expected_scale_bytes = (num_patterns as usize)
        .checked_mul(4)
        .ok_or_else(|| "HGBWT002 scale size overflow".to_string())?;
    let weights_end = weights_off
        .checked_add(expected_weight_bytes)
        .ok_or_else(|| "HGBWT002 weights end overflow".to_string())?;
    let scales_end = scales_off
        .checked_add(expected_scale_bytes)
        .ok_or_else(|| "HGBWT002 scales end overflow".to_string())?;
    if weights_end > scales_off || scales_end > bytes.len() {
        return Err("HGBWT002 tensor/scale slices out of file bounds".to_string());
    }

    let mut h = FNV1A_OFFSET_BASIS;
    h = fnv1a_u32_le(h, 0x4847_5754);
    h = fnv1a_u32_le(h, num_patterns);
    h = fnv1a_u32_le(h, dim);
    for &b in &bytes[weights_off..weights_off + expected_weight_bytes] {
        h = fnv1a_byte(h, b);
    }
    for &b in &bytes[scales_off..scales_off + expected_scale_bytes] {
        h = fnv1a_byte(h, b);
    }
    if h != stored_checksum {
        return Err(format!(
            "HGBWT002 checksum mismatch (expected={stored_checksum:#x}, actual={h:#x})"
        ));
    }

    let default_quant = if is_int4 {
        QuantizationScheme::Int4Packed
    } else {
        QuantizationScheme::Int8
    };
    Ok((
        num_patterns,
        dim,
        infer_quant_from_filename(path, default_quant),
    ))
}

fn validate_mojo_v1_bytes(bytes: &[u8], path: &Path) -> std::result::Result<(u32, u32, QuantizationScheme), String> {
    if bytes.len() < 16 || bytes[0..4] != HGBWT_V1_MAGIC {
        return Err("Invalid HGWT header".to_string());
    }
    let num_patterns = read_u32_le(bytes, 4).map_err(|e| e.to_string())?;
    let dim = read_u32_le(bytes, 8).map_err(|e| e.to_string())?;
    if num_patterns == 0 || dim == 0 {
        return Err("Invalid HGWT zero patterns or dim".to_string());
    }
    Ok((
        num_patterns,
        dim,
        infer_quant_from_filename(path, QuantizationScheme::Int8),
    ))
}

/// Structural protobuf validation for ONNX `ModelProto` payloads without loading full tensor data twice.
fn validate_onnx_protobuf(bytes: &[u8], path: &Path) -> std::result::Result<(u64, QuantizationScheme), String> {
    if bytes.len() < 4 {
        return Err("ONNX payload too short".to_string());
    }
    if bytes.starts_with(&GGUF_MAGIC_LE)
        || bytes.starts_with(&HGBWT_V1_MAGIC)
        || bytes.starts_with(b"\x7fELF")
        || bytes.starts_with(b"\x00asm")
        || bytes.starts_with(b"MZ")
    {
        return Err("File magic belongs to non-ONNX binary format".to_string());
    }

    let mut pos = 0usize;
    let mut saw_ir_or_graph = false;
    let mut estimated_tensors = 0u64;
    let scan_limit = bytes.len();

    while pos < scan_limit {
        let Some(tag) = decode_varint(bytes, &mut pos) else {
            return Err("Truncated protobuf field tag in ONNX ModelProto".to_string());
        };
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        if field_num == 0 || field_num > 32 {
            return Err(format!("Unexpected ONNX ModelProto field number: {field_num}"));
        }
        match wire_type {
            0 => {
                if decode_varint(bytes, &mut pos).is_none() {
                    return Err("Truncated ONNX varint field".to_string());
                }
                if field_num == 1 || field_num == 5 {
                    saw_ir_or_graph = true;
                }
            }
            1 => {
                if pos + 8 > scan_limit {
                    return Err("Truncated ONNX 64-bit field".to_string());
                }
                pos += 8;
            }
            2 => {
                let Some(len) = decode_varint(bytes, &mut pos) else {
                    return Err("Truncated ONNX length-delimited size".to_string());
                };
                let len_usize = usize::try_from(len).map_err(|_| "ONNX length overflow".to_string())?;
                if pos + len_usize > scan_limit {
                    return Err("ONNX length-delimited field exceeds EOF".to_string());
                }
                if field_num == 7 {
                    saw_ir_or_graph = true;
                    estimated_tensors = estimated_tensors.max(1);
                }
                pos += len_usize;
            }
            5 => {
                if pos + 4 > scan_limit {
                    return Err("Truncated ONNX 32-bit field".to_string());
                }
                pos += 4;
            }
            _ => return Err(format!("Unsupported protobuf wire type {wire_type} in ONNX")),
        }
    }

    if !saw_ir_or_graph {
        return Err("Protobuf stream missing ONNX ModelProto ir_version or graph field".to_string());
    }

    Ok((
        estimated_tensors.max(1),
        infer_quant_from_filename(path, QuantizationScheme::Fp16),
    ))
}

fn safetensors_dtype_bytes(dtype: &str) -> Option<u64> {
    match dtype {
        "F32" | "I32" => Some(4),
        "F16" | "BF16" | "I16" => Some(2),
        "I8" | "U8" | "F8_E4M3" | "F8_E5M2" => Some(1),
        _ => None,
    }
}

/// Validates a SafeTensors LoRA adapter header, dtypes, exact tensor byte spans, and non-overlap.
fn validate_safetensors_bytes(
    bytes: &[u8],
    path: &Path,
) -> std::result::Result<(u64, QuantizationScheme), String> {
    if bytes.len() < 16 {
        return Err("SafeTensors file smaller than minimum 16 bytes".to_string());
    }
    let header_len = read_u64_le(bytes, 0).map_err(|e| e.to_string())?;
    if header_len == 0 || header_len > MAX_SAFETENSORS_HEADER_BYTES {
        return Err(format!(
            "Invalid SafeTensors header_len={header_len} (allowed 1..={MAX_SAFETENSORS_HEADER_BYTES})"
        ));
    }
    let header_end = 8usize
        .checked_add(header_len as usize)
        .ok_or_else(|| "SafeTensors header length overflow".to_string())?;
    if header_end > bytes.len() {
        return Err(format!(
            "SafeTensors header_len={header_len} exceeds file size={}",
            bytes.len()
        ));
    }
    validate_safetensors_header_json(&bytes[8..header_end], (bytes.len() - header_end) as u64, path)
}

fn validate_safetensors_header_json(
    header_json: &[u8],
    data_region_len: u64,
    path: &Path,
) -> std::result::Result<(u64, QuantizationScheme), String> {
    let header_val: serde_json::Value = serde_json::from_slice(header_json)
        .map_err(|e| format!("Invalid SafeTensors JSON header: {e}"))?;
    let Some(header_obj) = header_val.as_object() else {
        return Err("SafeTensors header must be a JSON object".to_string());
    };

    let mut tensor_count = 0u64;
    let mut intervals: Vec<(u64, u64)> = Vec::with_capacity(header_obj.len());
    for (name, meta) in header_obj {
        if name == "__metadata__" {
            continue;
        }
        let Some(meta_obj) = meta.as_object() else {
            return Err(format!("SafeTensors tensor entry '{name}' must be an object"));
        };
        let dtype = meta_obj
            .get("dtype")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !ALLOWED_SAFETENSORS_DTYPES.contains(&dtype) {
            return Err(format!("Disallowed SafeTensors dtype '{dtype}' for tensor '{name}'"));
        }
        let Some(elem_bytes) = safetensors_dtype_bytes(dtype) else {
            return Err(format!("Unknown byte width for SafeTensors dtype '{dtype}'"));
        };
        let Some(offsets) = meta_obj.get("data_offsets").and_then(|v| v.as_array()) else {
            return Err(format!("Missing SafeTensors data_offsets for tensor '{name}'"));
        };
        if offsets.len() != 2 {
            return Err(format!("Invalid SafeTensors data_offsets length for tensor '{name}'"));
        }
        let (Some(start), Some(end)) = (offsets[0].as_u64(), offsets[1].as_u64()) else {
            return Err(format!("Non-integer SafeTensors data_offsets for tensor '{name}'"));
        };
        if start > end || end > data_region_len {
            return Err(format!(
                "Out-of-bounds SafeTensors data_offsets [{start}, {end}] for tensor '{name}' (data_region={data_region_len})"
            ));
        }
        if let Some(shape_arr) = meta_obj.get("shape").and_then(|v| v.as_array()) {
            let mut elems = 1u64;
            for dim_val in shape_arr {
                let Some(d) = dim_val.as_u64() else {
                    return Err(format!("Invalid shape dimension for tensor '{name}'"));
                };
                elems = elems
                    .checked_mul(d)
                    .ok_or_else(|| format!("Shape element overflow for tensor '{name}'"))?;
            }
            let expected_bytes = elems
                .checked_mul(elem_bytes)
                .ok_or_else(|| format!("Byte size overflow for tensor '{name}'"))?;
            if (end - start) != expected_bytes {
                return Err(format!(
                    "SafeTensors tensor '{name}' span {} != shape*dtype {}",
                    end - start,
                    expected_bytes
                ));
            }
        }
        intervals.push((start, end));
        tensor_count += 1;
    }

    if tensor_count == 0 {
        return Err("SafeTensors adapter contains zero tensors".to_string());
    }
    intervals.sort_unstable();
    for pair in intervals.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(format!(
                "Overlapping SafeTensors tensor intervals [{}, {}] and [{}, {}]",
                pair[0].0, pair[0].1, pair[1].0, pair[1].1
            ));
        }
    }

    Ok((
        tensor_count,
        infer_quant_from_filename(path, QuantizationScheme::Fp16),
    ))
}

fn is_candidate_extension(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|s| s.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "gguf" | "onnx" | "hgwt" | "hgbwt" | "weights" | "safetensors"
    )
}

fn sanitize_model_id(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "model-artifact".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Validates a model artifact on disk and computes its BLAKE3 digest and header metadata.
pub fn validate_model_artifact(path: &Path) -> ModelValidationReport {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return ModelValidationReport {
            valid: false,
            format: ModelFormat::Unknown,
            quantization: QuantizationScheme::Custom("unknown".to_string()),
            blake3_digest: String::new(),
            size_bytes: 0,
            estimated_ram_mb: 0.0,
            tensor_count: 0,
            dim: 0,
            num_patterns: 0,
            error: Some(format!("Model artifact not found: {}", path.display())),
        };
    };

    if meta.file_type().is_symlink() {
        return ModelValidationReport {
            valid: false,
            format: ModelFormat::Unknown,
            quantization: QuantizationScheme::Custom("unknown".to_string()),
            blake3_digest: String::new(),
            size_bytes: 0,
            estimated_ram_mb: 0.0,
            tensor_count: 0,
            dim: 0,
            num_patterns: 0,
            error: Some(format!("Refusing symlinked model artifact: {}", path.display())),
        };
    }

    if !meta.is_file() {
        return ModelValidationReport {
            valid: false,
            format: ModelFormat::Unknown,
            quantization: QuantizationScheme::Custom("unknown".to_string()),
            blake3_digest: String::new(),
            size_bytes: 0,
            estimated_ram_mb: 0.0,
            tensor_count: 0,
            dim: 0,
            num_patterns: 0,
            error: Some(format!("Path is not a regular file: {}", path.display())),
        };
    }

    let size_bytes = meta.len();
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            return ModelValidationReport {
                valid: false,
                format: ModelFormat::Unknown,
                quantization: QuantizationScheme::Custom("unknown".to_string()),
                blake3_digest: String::new(),
                size_bytes,
                estimated_ram_mb: 0.0,
                tensor_count: 0,
                dim: 0,
                num_patterns: 0,
                error: Some(format!("Failed to open artifact: {e}")),
            }
        }
    };

    // Stream BLAKE3 in 64 KiB chunks so multi-GB GGUF/ONNX/SafeTensors artifacts never OOM an 8 GB host.
    const HASH_CHUNK_BYTES: usize = 64 * 1024;
    const MAX_FULL_PARSE_BYTES: u64 = 64 * 1024 * 1024;
    let mut prefix = Vec::with_capacity(size_bytes.min(64) as usize);
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; HASH_CHUNK_BYTES];
    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                return ModelValidationReport {
                    valid: false,
                    format: ModelFormat::Unknown,
                    quantization: QuantizationScheme::Custom("unknown".to_string()),
                    blake3_digest: String::new(),
                    size_bytes,
                    estimated_ram_mb: 0.0,
                    tensor_count: 0,
                    dim: 0,
                    num_patterns: 0,
                    error: Some(format!("Failed to read artifact: {e}")),
                }
            }
        };
        if prefix.len() < 64 {
            let need = (64 - prefix.len()).min(n);
            prefix.extend_from_slice(&buf[..need]);
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize().to_hex().to_string();
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let (format, res_detail): (ModelFormat, std::result::Result<(u64, u32, u32, QuantizationScheme), String>) =
        if prefix.starts_with(&GGUF_MAGIC_LE) || ext == "gguf" {
            match validate_gguf_bytes(&prefix, path) {
                Ok((tc, q)) => (ModelFormat::Gguf, Ok((tc, 0, 0, q))),
                Err(e) => (ModelFormat::Gguf, Err(e)),
            }
        } else if ext == "safetensors" {
            if size_bytes < 16 {
                (ModelFormat::SafeTensorsLora, Err("SafeTensors file smaller than minimum 16 bytes".to_string()))
            } else {
                let header_len = read_u64_le(&prefix, 0).unwrap_or(0);
                if header_len == 0 || header_len > MAX_SAFETENSORS_HEADER_BYTES {
                    (
                        ModelFormat::SafeTensorsLora,
                        Err(format!("Invalid SafeTensors header_len={header_len} (allowed 1..={MAX_SAFETENSORS_HEADER_BYTES})")),
                    )
                } else if 8u64.saturating_add(header_len) > size_bytes {
                    (
                        ModelFormat::SafeTensorsLora,
                        Err(format!("SafeTensors header_len={header_len} exceeds file size={size_bytes}")),
                    )
                } else {
                    let mut hdr_buf = vec![0u8; header_len as usize];
                    let hdr_res = (|| -> std::result::Result<(u64, QuantizationScheme), String> {
                        use std::io::{Seek, SeekFrom};
                        let mut f2 = File::open(path).map_err(|e| e.to_string())?;
                        f2.seek(SeekFrom::Start(8)).map_err(|e| e.to_string())?;
                        f2.read_exact(&mut hdr_buf).map_err(|e| e.to_string())?;
                        let data_region_len = size_bytes - (8 + header_len);
                        validate_safetensors_header_json(&hdr_buf, data_region_len, path)
                    })();
                    match hdr_res {
                        Ok((tc, q)) => (ModelFormat::SafeTensorsLora, Ok((tc, 0, 0, q))),
                        Err(e) => (ModelFormat::SafeTensorsLora, Err(e)),
                    }
                }
            }
        } else if prefix.len() >= 8 && read_u64_le(&prefix, 0).ok() == Some(HGBWT_V2_MAGIC) {
            if size_bytes > MAX_FULL_PARSE_BYTES {
                (ModelFormat::MojoAstWeightsV2, Err("HGBWT002 artifact exceeds safe 64 MiB validation ceiling".to_string()))
            } else if let Ok(bytes) = fs::read(path) {
                match validate_mojo_v2_bytes(&bytes, path) {
                    Ok((pats, dim, q)) => (ModelFormat::MojoAstWeightsV2, Ok((1, dim, pats, q))),
                    Err(e) => (ModelFormat::MojoAstWeightsV2, Err(e)),
                }
            } else {
                (ModelFormat::MojoAstWeightsV2, Err("Failed to read HGBWT002 artifact".to_string()))
            }
        } else if prefix.starts_with(&HGBWT_V1_MAGIC) {
            match validate_mojo_v1_bytes(&prefix, path) {
                Ok((pats, dim, q)) => (ModelFormat::MojoAstWeightsV1, Ok((1, dim, pats, q))),
                Err(e) => (ModelFormat::MojoAstWeightsV1, Err(e)),
            }
        } else if ext == "onnx" {
            if size_bytes > MAX_FULL_PARSE_BYTES {
                if prefix.len() >= 4
                    && !prefix.starts_with(&GGUF_MAGIC_LE)
                    && !prefix.starts_with(&HGBWT_V1_MAGIC)
                    && !prefix.starts_with(b"\x7fELF")
                    && !prefix.starts_with(b"\x00asm")
                    && !prefix.starts_with(b"MZ")
                {
                    (ModelFormat::Onnx, Ok((1, 0, 0, infer_quant_from_filename(path, QuantizationScheme::Fp16))))
                } else {
                    (ModelFormat::Onnx, Err("Large ONNX artifact rejected: invalid header magic".to_string()))
                }
            } else if let Ok(bytes) = fs::read(path) {
                match validate_onnx_protobuf(&bytes, path) {
                    Ok((tc, q)) => (ModelFormat::Onnx, Ok((tc, 0, 0, q))),
                    Err(e) => (ModelFormat::Onnx, Err(e)),
                }
            } else {
                (ModelFormat::Onnx, Err("Failed to read ONNX artifact".to_string()))
            }
        } else {
            (
                ModelFormat::Unknown,
                Err("Unrecognized model magic header or extension".to_string()),
            )
        };

    // Estimate resident runtime memory footprint with 15% KV/workspace overhead, minimum 1 MB for non-empty files.
    let estimated_ram_mb = ((size_bytes as f64) / (1024.0 * 1024.0) * 1.15).max(1.0);

    match res_detail {
        Ok((tensor_count, dim, num_patterns, quantization)) => ModelValidationReport {
            valid: true,
            format,
            quantization,
            blake3_digest: digest,
            size_bytes,
            estimated_ram_mb,
            tensor_count,
            dim,
            num_patterns,
            error: None,
        },
        Err(err) => ModelValidationReport {
            valid: false,
            format,
            quantization: infer_quant_from_filename(path, QuantizationScheme::Custom("unknown".to_string())),
            blake3_digest: digest,
            size_bytes,
            estimated_ram_mb,
            tensor_count: 0,
            dim: 0,
            num_patterns: 0,
            error: Some(err),
        },
    }
}

/// Persistent + in-memory registry for scanning, validating, and querying local AI model artifacts.
pub struct DynamicModelRegistry {
    entries: Arc<RwLock<HashMap<String, ModelArtifactEntry>>>,
    db: Option<Arc<Mutex<Connection>>>,
}

impl DynamicModelRegistry {
    /// Creates an in-memory `DynamicModelRegistry` without SQLite persistence.
    pub fn in_memory() -> Self {
        Self {
            entries: Arc::new(RwLock::new(HashMap::new())),
            db: None,
        }
    }

    /// Opens or initializes a SQLite WAL-backed `DynamicModelRegistry` and hydrates existing entries.
    pub fn open(db_path: impl AsRef<Path>) -> Result<Self> {
        let db_path = db_path.as_ref();
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| HgbError::Storage(format!("Failed to create registry parent dir: {e}")))?;
        }
        let conn = Connection::open(db_path)
            .map_err(|e| HgbError::Storage(format!("Failed to open model registry DB: {e}")))?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| HgbError::Storage(e.to_string()))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS model_registry_entries (
                model_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                version TEXT NOT NULL,
                format TEXT NOT NULL,
                quantization TEXT NOT NULL,
                path TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                estimated_ram_mb REAL NOT NULL,
                blake3_digest TEXT NOT NULL,
                tensor_count INTEGER NOT NULL,
                dim INTEGER NOT NULL,
                num_patterns INTEGER NOT NULL,
                validated_at_epoch_ms INTEGER NOT NULL,
                tags_json TEXT NOT NULL
            );",
        )
        .map_err(|e| HgbError::Storage(format!("Failed to create model registry table: {e}")))?;

        let mut hydrated = HashMap::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT model_id, name, version, format, quantization, path, size_bytes,
                            estimated_ram_mb, blake3_digest, tensor_count, dim, num_patterns,
                            validated_at_epoch_ms, tags_json
                     FROM model_registry_entries",
                )
                .map_err(|e| HgbError::Storage(e.to_string()))?;
            let rows = stmt
                .query_map([], |row| {
                    let format_str: String = row.get(3)?;
                    let quant_str: String = row.get(4)?;
                    let path_str: String = row.get(5)?;
                    let tags_str: String = row.get(13)?;
                    let tags: BTreeMap<String, String> =
                        serde_json::from_str(&tags_str).unwrap_or_default();
                    Ok(ModelArtifactEntry {
                        model_id: row.get(0)?,
                        name: row.get(1)?,
                        version: row.get(2)?,
                        format: ModelFormat::from_str_id(&format_str),
                        quantization: QuantizationScheme::from_str_loose(&quant_str),
                        path: PathBuf::from(path_str),
                        size_bytes: row.get::<_, i64>(6)?.max(0) as u64,
                        estimated_ram_mb: row.get(7)?,
                        blake3_digest: row.get(8)?,
                        tensor_count: row.get::<_, i64>(9)?.max(0) as u64,
                        dim: row.get::<_, i64>(10)?.max(0) as u32,
                        num_patterns: row.get::<_, i64>(11)?.max(0) as u32,
                        validated_at_epoch_ms: row.get::<_, i64>(12)?.max(0) as u64,
                        tags,
                    })
                })
                .map_err(|e| HgbError::Storage(e.to_string()))?;

            for entry in rows.flatten() {
                hydrated.insert(entry.model_id.clone(), entry);
            }
        }

        Ok(Self {
            entries: Arc::new(RwLock::new(hydrated)),
            db: Some(Arc::new(Mutex::new(conn))),
        })
    }

    fn persist_entry(&self, entry: &ModelArtifactEntry) -> Result<()> {
        if let Some(db) = &self.db {
            let conn = db
                .lock()
                .map_err(|_| HgbError::Storage("Model registry DB mutex poisoned".into()))?;
            let tags_json = serde_json::to_string(&entry.tags).unwrap_or_else(|_| "{}".into());
            conn.execute(
                "INSERT INTO model_registry_entries (
                    model_id, name, version, format, quantization, path, size_bytes,
                    estimated_ram_mb, blake3_digest, tensor_count, dim, num_patterns,
                    validated_at_epoch_ms, tags_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
                 ON CONFLICT(model_id) DO UPDATE SET
                    name=excluded.name,
                    version=excluded.version,
                    format=excluded.format,
                    quantization=excluded.quantization,
                    path=excluded.path,
                    size_bytes=excluded.size_bytes,
                    estimated_ram_mb=excluded.estimated_ram_mb,
                    blake3_digest=excluded.blake3_digest,
                    tensor_count=excluded.tensor_count,
                    dim=excluded.dim,
                    num_patterns=excluded.num_patterns,
                    validated_at_epoch_ms=excluded.validated_at_epoch_ms,
                    tags_json=excluded.tags_json",
                params![
                    entry.model_id,
                    entry.name,
                    entry.version,
                    entry.format.as_str(),
                    entry.quantization.as_str(),
                    entry.path.to_string_lossy().as_ref(),
                    entry.size_bytes as i64,
                    entry.estimated_ram_mb,
                    entry.blake3_digest,
                    entry.tensor_count as i64,
                    entry.dim as i64,
                    entry.num_patterns as i64,
                    entry.validated_at_epoch_ms as i64,
                    tags_json,
                ],
            )
            .map_err(|e| HgbError::Storage(format!("Failed to persist model entry: {e}")))?;
        }
        Ok(())
    }

    /// Validates and registers a single local model artifact file.
    pub fn register_file(
        &self,
        path: impl AsRef<Path>,
        custom_id: Option<&str>,
        tags: Option<BTreeMap<String, String>>,
    ) -> Result<ModelArtifactEntry> {
        self.register_verified_file(path, custom_id, None, tags)
    }

    /// Validates, enforces non-symlink and optional BLAKE3 pinning, and registers a model artifact.
    pub fn register_verified_file(
        &self,
        path: impl AsRef<Path>,
        custom_id: Option<&str>,
        expected_blake3: Option<&str>,
        tags: Option<BTreeMap<String, String>>,
    ) -> Result<ModelArtifactEntry> {
        let path = path.as_ref();
        let sym_meta = fs::symlink_metadata(path).map_err(|e| {
            HgbError::InvalidInput(format!("Failed to stat model artifact '{}': {e}", path.display()))
        })?;
        if sym_meta.file_type().is_symlink() {
            return Err(HgbError::InvalidInput(format!(
                "Refusing symlinked model artifact: {}",
                path.display()
            )));
        }
        let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let report = validate_model_artifact(&canonical);
        if !report.valid {
            return Err(HgbError::InvalidInput(format!(
                "Model validation failed for '{}': {}",
                canonical.display(),
                report.error.unwrap_or_else(|| "unknown validation error".into())
            )));
        }
        if let Some(exp) = expected_blake3.map(str::trim).filter(|s| !s.is_empty()) {
            if !report.blake3_digest.eq_ignore_ascii_case(exp) {
                return Err(HgbError::InvalidInput(format!(
                    "BLAKE3 digest mismatch for '{}': expected {exp}, got {}",
                    canonical.display(),
                    report.blake3_digest
                )));
            }
        }

        let stem = canonical
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("model");
        let model_id = custom_id
            .map(sanitize_model_id)
            .unwrap_or_else(|| sanitize_model_id(stem));

        let entry = ModelArtifactEntry {
            model_id: model_id.clone(),
            name: stem.to_string(),
            version: report.blake3_digest.chars().take(12).collect(),
            format: report.format,
            quantization: report.quantization,
            path: canonical,
            size_bytes: report.size_bytes,
            estimated_ram_mb: report.estimated_ram_mb,
            blake3_digest: report.blake3_digest,
            tensor_count: report.tensor_count,
            dim: report.dim,
            num_patterns: report.num_patterns,
            validated_at_epoch_ms: now_epoch_ms(),
            tags: tags.unwrap_or_default(),
        };

        self.persist_entry(&entry)?;
        let mut guard = self
            .entries
            .write()
            .map_err(|_| HgbError::Storage("Model registry RwLock poisoned".into()))?;
        guard.insert(model_id, entry.clone());
        Ok(entry)
    }

    /// Recursively scans directories for `.gguf`, `.onnx`, and Mojo AST weight files.
    pub fn scan_directories(&self, roots: &[PathBuf]) -> ModelScanReport {
        let mut report = ModelScanReport::default();
        for root in roots {
            self.scan_dir_recursive(root, 0, &mut report);
        }
        report
    }

    fn scan_dir_recursive(&self, dir: &Path, depth: usize, report: &mut ModelScanReport) {
        if depth > 8 || !dir.is_dir() {
            return;
        }
        let Ok(read_dir) = fs::read_dir(dir) else {
            return;
        };
        let mut paths: Vec<PathBuf> = read_dir.flatten().map(|e| e.path()).collect();
        paths.sort();

        for path in paths {
            let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if fname.starts_with('.') {
                continue;
            }
            let Ok(sym_meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if sym_meta.file_type().is_symlink() {
                report.skipped_count += 1;
                continue;
            }
            if sym_meta.is_dir() {
                self.scan_dir_recursive(&path, depth + 1, report);
                continue;
            }
            if !is_candidate_extension(&path) {
                report.skipped_count += 1;
                continue;
            }
            report.scanned_files += 1;
            match self.register_file(&path, None, None) {
                Ok(entry) => {
                    report.registered_count += 1;
                    report.registered_ids.push(entry.model_id);
                }
                Err(e) => {
                    report.rejected_files.push((path, e.to_string()));
                }
            }
        }
    }

    /// Re-validates a registered model artifact on disk against its stored BLAKE3 digest.
    pub fn revalidate_model(&self, model_id: &str) -> Result<ModelValidationReport> {
        let entry = self
            .get(model_id)
            .ok_or_else(|| HgbError::NotFound(format!("Model '{model_id}' not registered")))?;
        let mut report = validate_model_artifact(&entry.path);
        if report.valid && report.blake3_digest != entry.blake3_digest {
            report.valid = false;
            report.error = Some(format!(
                "Digest drift detected: expected {}, got {}",
                entry.blake3_digest, report.blake3_digest
            ));
        }
        Ok(report)
    }

    /// Retrieves a registered model entry by ID.
    pub fn get(&self, model_id: &str) -> Option<ModelArtifactEntry> {
        self.entries.read().ok()?.get(model_id).cloned()
    }

    /// Lists all registered model entries sorted deterministically by `model_id`.
    pub fn list(&self) -> Vec<ModelArtifactEntry> {
        let Ok(guard) = self.entries.read() else {
            return Vec::new();
        };
        let mut out: Vec<ModelArtifactEntry> = guard.values().cloned().collect();
        out.sort_by(|a, b| a.model_id.cmp(&b.model_id));
        out
    }

    /// Filters registered entries by binary format.
    pub fn list_by_format(&self, format: ModelFormat) -> Vec<ModelArtifactEntry> {
        self.list()
            .into_iter()
            .filter(|e| e.format == format)
            .collect()
    }

    /// Removes a model entry from the registry and SQLite catalog.
    pub fn remove(&self, model_id: &str) -> Result<bool> {
        let existed = {
            let mut guard = self
                .entries
                .write()
                .map_err(|_| HgbError::Storage("Model registry RwLock poisoned".into()))?;
            guard.remove(model_id).is_some()
        };
        if let Some(db) = &self.db {
            let conn = db
                .lock()
                .map_err(|_| HgbError::Storage("Model registry DB mutex poisoned".into()))?;
            conn.execute(
                "DELETE FROM model_registry_entries WHERE model_id = ?1",
                params![model_id],
            )
            .map_err(|e| HgbError::Storage(format!("Failed to delete model entry: {e}")))?;
        }
        Ok(existed)
    }
}

/// Builds a minimal valid GGUF v3 header buffer for synthetic validation and testing.
pub fn build_synthetic_gguf_artifact(tensor_count: u64, payload_pad_bytes: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + payload_pad_bytes);
    out.extend_from_slice(&GGUF_MAGIC_LE);
    out.extend_from_slice(&3u32.to_le_bytes());
    out.extend_from_slice(&tensor_count.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes());
    out.resize(24 + payload_pad_bytes, 0xA5);
    out
}

/// Builds a minimal valid protobuf `ModelProto` buffer (`ir_version=9`, `producer_name="hagibis"`, empty `graph`)
/// for ONNX structural validation tests.
pub fn build_synthetic_onnx_artifact(ir_version: u64, producer: &str, pad_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    // field 1 (ir_version), wire 0
    out.push(0x08);
    out.push((ir_version & 0x7F) as u8);
    // field 2 (producer_name), wire 2
    let p_bytes = producer.as_bytes();
    out.push(0x12);
    out.push((p_bytes.len() & 0x7F) as u8);
    out.extend_from_slice(p_bytes);
    // field 7 (graph), wire 2
    out.push(0x3a);
    let mut graph_payload = Vec::new();
    if pad_bytes > 0 {
        // doc_string inside GraphProto: field 10 (0x52)
        graph_payload.push(0x52);
        let capped = pad_bytes.min(120);
        graph_payload.push(capped as u8);
        graph_payload.extend(std::iter::repeat_n(b'w', capped));
    }
    out.push(graph_payload.len() as u8);
    out.extend_from_slice(&graph_payload);
    out
}

/// Builds a deterministic `HGBWT002` binary AST weight slab matching `ast_weight_compiler.mojo`.
pub fn build_synthetic_mojo_ast_weights_v2(num_patterns: u32, dim: u32, int4_packed: bool) -> Vec<u8> {
    let weights_off = HGBWT_V2_HEADER_BYTES;
    let weight_bytes = if int4_packed {
        (num_patterns as usize) * (((dim as usize) + 1) / 2)
    } else {
        (num_patterns as usize) * (dim as usize)
    };
    let scales_off = weights_off + weight_bytes;
    let scale_bytes = (num_patterns as usize) * 4;
    let total_bytes = scales_off + scale_bytes;
    let mut buf = vec![0u8; total_bytes];

    buf[0..8].copy_from_slice(&HGBWT_V2_MAGIC.to_le_bytes());
    buf[8..12].copy_from_slice(&2u32.to_le_bytes());
    buf[12..16].copy_from_slice(&(if int4_packed { 1u32 } else { 0u32 }).to_le_bytes());
    buf[16..20].copy_from_slice(&num_patterns.to_le_bytes());
    buf[20..24].copy_from_slice(&dim.to_le_bytes());
    buf[24..32].copy_from_slice(&(weights_off as u64).to_le_bytes());
    buf[32..40].copy_from_slice(&(scales_off as u64).to_le_bytes());
    buf[40..48].copy_from_slice(&(total_bytes as u64).to_le_bytes());

    for (i, b) in buf[weights_off..scales_off].iter_mut().enumerate() {
        *b = ((i * 17 + 31) & 0x7F) as u8;
    }
    for p in 0..(num_patterns as usize) {
        let s_bytes = (1.0f32 / ((p + 1) as f32)).to_le_bytes();
        buf[scales_off + p * 4..scales_off + (p + 1) * 4].copy_from_slice(&s_bytes);
    }

    let mut h = FNV1A_OFFSET_BASIS;
    h = fnv1a_u32_le(h, 0x4847_5754);
    h = fnv1a_u32_le(h, num_patterns);
    h = fnv1a_u32_le(h, dim);
    for &b in &buf[weights_off..total_bytes] {
        h = fnv1a_byte(h, b);
    }
    buf[48..56].copy_from_slice(&h.to_le_bytes());
    buf
}

/// Builds a minimal valid SafeTensors LoRA adapter buffer for validation and testing.
pub fn build_synthetic_safetensors_lora_artifact(tensor_count: usize, lora_r: usize) -> Vec<u8> {
    let mut header = serde_json::Map::new();
    let mut meta = serde_json::Map::new();
    meta.insert("format".to_string(), serde_json::json!("pt"));
    meta.insert("producer".to_string(), serde_json::json!("unsloth_synthetic"));
    header.insert("__metadata__".to_string(), serde_json::Value::Object(meta));

    let elems = lora_r.max(1) * 4;
    let tensor_bytes = elems * 2; // F16
    let mut offset = 0usize;
    for i in 0..tensor_count.max(1) {
        let name = format!("base_model.model.layers.{i}.self_attn.q_proj.lora_A.weight");
        let end = offset + tensor_bytes;
        header.insert(
            name,
            serde_json::json!({
                "dtype": "F16",
                "shape": [lora_r.max(1), 4],
                "data_offsets": [offset, end],
            }),
        );
        offset = end;
    }

    let header_bytes = serde_json::to_vec(&serde_json::Value::Object(header)).unwrap_or_default();
    let mut out = Vec::with_capacity(8 + header_bytes.len() + offset);
    out.extend_from_slice(&(header_bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(&header_bytes);
    out.resize(8 + header_bytes.len() + offset, 0x3C);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_validate_formats_and_reject_corrupt() {
        let tmp = tempdir().unwrap();

        let gguf = tmp.path().join("qwen2.5-coder-q4_k_m.gguf");
        fs::write(&gguf, build_synthetic_gguf_artifact(32, 128)).unwrap();
        let r_gguf = validate_model_artifact(&gguf);
        assert!(r_gguf.valid);
        assert_eq!(r_gguf.format, ModelFormat::Gguf);
        assert_eq!(r_gguf.quantization, QuantizationScheme::Q4KM);
        assert_eq!(r_gguf.tensor_count, 32);

        let onnx = tmp.path().join("embed-fp16.onnx");
        fs::write(&onnx, build_synthetic_onnx_artifact(9, "hagibis", 16)).unwrap();
        let r_onnx = validate_model_artifact(&onnx);
        assert!(r_onnx.valid);
        assert_eq!(r_onnx.format, ModelFormat::Onnx);
        assert_eq!(r_onnx.quantization, QuantizationScheme::Fp16);

        let hgwt = tmp.path().join("ast_patterns.hgwt");
        let mut hgwt_bytes = build_synthetic_mojo_ast_weights_v2(8, 128, true);
        fs::write(&hgwt, &hgwt_bytes).unwrap();
        let r_hgwt = validate_model_artifact(&hgwt);
        assert!(r_hgwt.valid);
        assert_eq!(r_hgwt.format, ModelFormat::MojoAstWeightsV2);
        assert_eq!(r_hgwt.quantization, QuantizationScheme::Int4Packed);
        assert_eq!(r_hgwt.num_patterns, 8);
        assert_eq!(r_hgwt.dim, 128);

        // Corrupt checksum byte and confirm validator detects corruption
        hgwt_bytes[65] ^= 0xFF;
        fs::write(&hgwt, &hgwt_bytes).unwrap();
        let r_corrupt = validate_model_artifact(&hgwt);
        assert!(!r_corrupt.valid);
        assert!(r_corrupt.error.unwrap_or_default().contains("checksum mismatch"));
    }

    #[test]
    fn test_safetensors_lora_validation_and_digest_pinning() {
        let tmp = tempdir().unwrap();
        let st_path = tmp.path().join("adapter_model.safetensors");
        let valid_bytes = build_synthetic_safetensors_lora_artifact(2, 8);
        fs::write(&st_path, &valid_bytes).unwrap();

        let report = validate_model_artifact(&st_path);
        assert!(report.valid, "expected valid safetensors: {:?}", report.error);
        assert_eq!(report.format, ModelFormat::SafeTensorsLora);
        assert_eq!(report.tensor_count, 2);

        let reg = DynamicModelRegistry::in_memory();
        let entry = reg
            .register_verified_file(&st_path, Some("unsloth-lora"), Some(&report.blake3_digest), None)
            .expect("verified registration");
        assert_eq!(entry.format, ModelFormat::SafeTensorsLora);

        // Digest mismatch must fail closed
        let err = reg
            .register_verified_file(&st_path, Some("unsloth-lora-bad"), Some("0000deadbeef"), None)
            .unwrap_err();
        assert!(err.to_string().contains("BLAKE3 digest mismatch"));

        // OOB tensor offset must be rejected
        let oob_header = serde_json::json!({
            "t0": {"dtype": "F16", "shape": [4], "data_offsets": [0, 9999]}
        })
        .to_string();
        let mut oob = Vec::new();
        oob.extend_from_slice(&(oob_header.len() as u64).to_le_bytes());
        oob.extend_from_slice(oob_header.as_bytes());
        oob.extend_from_slice(&[0u8; 16]);
        let oob_path = tmp.path().join("oob.safetensors");
        fs::write(&oob_path, &oob).unwrap();
        let r_oob = validate_model_artifact(&oob_path);
        assert!(!r_oob.valid);
        assert!(r_oob.error.unwrap_or_default().contains("Out-of-bounds"));

        // Oversized header must be rejected
        let mut huge = Vec::new();
        huge.extend_from_slice(&(MAX_SAFETENSORS_HEADER_BYTES + 1).to_le_bytes());
        huge.resize(32, 0);
        let huge_path = tmp.path().join("huge.safetensors");
        fs::write(&huge_path, &huge).unwrap();
        let r_huge = validate_model_artifact(&huge_path);
        assert!(!r_huge.valid);
        assert!(r_huge.error.unwrap_or_default().contains("header_len"));

        // Zero-tensor header must be rejected
        let zero_hdr = serde_json::json!({"__metadata__": {"k": "v"}}).to_string();
        let mut zero_buf = Vec::new();
        zero_buf.extend_from_slice(&(zero_hdr.len() as u64).to_le_bytes());
        zero_buf.extend_from_slice(zero_hdr.as_bytes());
        zero_buf.extend_from_slice(&[0u8; 8]);
        let zero_path = tmp.path().join("zero.safetensors");
        fs::write(&zero_path, &zero_buf).unwrap();
        let r_zero = validate_model_artifact(&zero_path);
        assert!(!r_zero.valid);
        assert!(r_zero.error.unwrap_or_default().contains("zero tensors"));
    }
}
