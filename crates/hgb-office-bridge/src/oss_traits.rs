//! Universal Rust traits, domain types, and Arrow/FlatBuffers streaming encoders
//! for the Top 10 Open Source Office Productivity Softwares.

use std::collections::HashMap;

use blake3;
use hgb_core::arrow_flatbuffers_ipc::{
    build_arrow_ipc_stream, build_ast_vector_envelope, ArrowIpcColumnData, ArrowIpcFieldKind,
    ArrowIpcFieldSpec, AstVectorEnvelope, HGB_FRAME_KIND_AST_VECTOR,
};
use hgb_storage::native_simd_mmap_rag::compute_deterministic_embedding;
use serde::{Deserialize, Serialize};

use crate::types::{CircuitBreakerState, OfficeBridgeError, OfficeResult};

/// Canonical WIT contract for Top 10 OSS Office parsers, Arrow IPC, and sandbox governance.
pub const OSS_OFFICE_WIT_SOURCE: &str = include_str!("../wit/oss-office-parsers.wit");

/// Supported Top 10 Open Source Office Productivity Softwares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OssOfficeSoftware {
    #[serde(alias = "libreoffice")]
    LibreOffice,
    #[serde(alias = "onlyoffice")]
    OnlyOffice,
    #[serde(alias = "cryptpad")]
    CryptPad,
    Etherpad,
    Joplin,
    Logseq,
    Calligra,
    #[serde(alias = "collabora", alias = "nextcloud_office", alias = "collabora_online")]
    CollaboraNextcloud,
    #[serde(alias = "ethercalc")]
    EtherCalc,
    Pandoc,
}

impl OssOfficeSoftware {
    /// Complete ordered list of all Top 10 integrated Open Source Office softwares.
    pub const ALL: [Self; 10] = [
        Self::LibreOffice,
        Self::OnlyOffice,
        Self::CryptPad,
        Self::Etherpad,
        Self::Joplin,
        Self::Logseq,
        Self::Calligra,
        Self::CollaboraNextcloud,
        Self::EtherCalc,
        Self::Pandoc,
    ];

    /// Maps each OSS Office software cleanly to one of the 3 unified driver categories.
    pub fn category(self) -> DriverCategory {
        match self {
            Self::LibreOffice | Self::Calligra | Self::Pandoc => DriverCategory::HeadlessCliUno,
            Self::OnlyOffice
            | Self::CryptPad
            | Self::Etherpad
            | Self::CollaboraNextcloud
            | Self::EtherCalc => DriverCategory::WebWasmContainer,
            Self::Joplin | Self::Logseq => DriverCategory::StructuredJsonMarkdown,
        }
    }

    pub fn canonical_id(self) -> &'static str {
        match self {
            Self::LibreOffice => "libreoffice",
            Self::OnlyOffice => "onlyoffice",
            Self::CryptPad => "cryptpad",
            Self::Etherpad => "etherpad",
            Self::Joplin => "joplin",
            Self::Logseq => "logseq",
            Self::Calligra => "calligra",
            Self::CollaboraNextcloud => "collabora_nextcloud",
            Self::EtherCalc => "ethercalc",
            Self::Pandoc => "pandoc",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::LibreOffice => "LibreOffice",
            Self::OnlyOffice => "ONLYOFFICE",
            Self::CryptPad => "CryptPad",
            Self::Etherpad => "Etherpad",
            Self::Joplin => "Joplin",
            Self::Logseq => "Logseq",
            Self::Calligra => "Calligra Suite",
            Self::CollaboraNextcloud => "Collabora Online / Nextcloud Office",
            Self::EtherCalc => "EtherCalc",
            Self::Pandoc => "Pandoc",
        }
    }

    pub fn default_format(self) -> OssFormat {
        match self {
            Self::LibreOffice | Self::Calligra => OssFormat::Odt,
            Self::OnlyOffice | Self::CollaboraNextcloud => OssFormat::Docx,
            Self::CryptPad => OssFormat::JsonBlocks,
            Self::Etherpad => OssFormat::Html,
            Self::Joplin | Self::Logseq | Self::Pandoc => OssFormat::Markdown,
            Self::EtherCalc => OssFormat::SocialCalc,
        }
    }
}

/// Three unified driver categories specified by the Hagibis OSS Office architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriverCategory {
    HeadlessCliUno,
    WebWasmContainer,
    StructuredJsonMarkdown,
}

impl DriverCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HeadlessCliUno => "headless_cli_uno",
            Self::WebWasmContainer => "web_wasm_container",
            Self::StructuredJsonMarkdown => "structured_json_markdown",
        }
    }
}

/// Supported document interchange formats across OSS productivity tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OssFormat {
    Odt,
    Ods,
    Odp,
    Docx,
    Xlsx,
    Pptx,
    Markdown,
    JsonBlocks,
    Csv,
    Html,
    #[serde(alias = "socialcalc")]
    SocialCalc,
    Latex,
}

impl OssFormat {
    pub fn extension(self) -> &'static str {
        match self {
            Self::Odt => "odt",
            Self::Ods => "ods",
            Self::Odp => "odp",
            Self::Docx => "docx",
            Self::Xlsx => "xlsx",
            Self::Pptx => "pptx",
            Self::Markdown => "md",
            Self::JsonBlocks => "json",
            Self::Csv => "csv",
            Self::Html => "html",
            Self::SocialCalc => "sc",
            Self::Latex => "tex",
        }
    }
}

/// Request passed to any `OssDocumentLoader`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OssLoadRequest {
    pub document_id: String,
    pub software: OssOfficeSoftware,
    pub filename: String,
    pub source_format: Option<OssFormat>,
    pub raw_bytes: Vec<u8>,
    #[serde(default)]
    pub source_url_or_path: Option<String>,
    #[serde(default)]
    pub execute_real_subprocess: bool,
    #[serde(default)]
    pub run_wasm_parser: bool,
    #[serde(default)]
    pub metadata: HashMap<String, String>,
}

/// Normalized document representation produced by any OSS Office driver.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OssDocument {
    pub document_id: String,
    pub software: OssOfficeSoftware,
    pub category: DriverCategory,
    pub source_format: OssFormat,
    pub title: String,
    pub markdown_body: String,
    pub sections: Vec<String>,
    pub tabular_rows: Vec<Vec<String>>,
    pub metadata: HashMap<String, String>,
    pub sandbox_tier: String,
    pub blake3_digest: String,
}

/// Encapsulated Arrow IPC + `"HGBF"` FlatBuffers chunk produced by `OssDocumentStreamer`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OssStreamFrame {
    pub document_id: String,
    pub software: OssOfficeSoftware,
    pub chunk_index: u32,
    pub total_chunks: u32,
    pub row_count: u32,
    pub col_count: u32,
    pub schema_fields: Vec<String>,
    pub arrow_ipc_bytes: Vec<u8>,
    pub flatbuf_hgbf_bytes: Vec<u8>,
    pub blake3_checksum: String,
}

/// Exported output artifact emitted by `OssDocumentExporter`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OssExportArtifact {
    pub document_id: String,
    pub software: OssOfficeSoftware,
    pub target_format: OssFormat,
    pub bytes: Vec<u8>,
    pub mime_type: String,
    pub sandbox_tier: String,
    pub blake3_digest: String,
}

/// Static capability descriptor exposed to `hgb-daemon` & Cockpit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OssDriverCapabilities {
    pub software: OssOfficeSoftware,
    pub display_name: String,
    pub category: DriverCategory,
    pub cli_or_endpoint: String,
    pub supported_formats: Vec<OssFormat>,
    pub requires_microvm_sandbox: bool,
    pub wasm_parser_capable: bool,
    pub arrow_tabular_capable: bool,
}

/// Runtime telemetry snapshot per OSS Office driver.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OssDriverTelemetry {
    pub software: OssOfficeSoftware,
    pub category: DriverCategory,
    pub load_count: u64,
    pub stream_count: u64,
    pub export_count: u64,
    pub sandbox_executions: u64,
    pub throttle_shed_count: u64,
    pub last_latency_ms: f64,
    pub circuit_state: CircuitBreakerState,
    pub mojo_pid_output: f64,
}

/// PID adaptive resource governance decision before invoking OSS workloads.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OssResourceBudgetDecision {
    pub allow_execution: bool,
    pub circuit_state: CircuitBreakerState,
    pub pid_output: f64,
    pub recommended_mem_mb: u32,
    pub sandbox_tier: String,
    pub mojo_accelerated: bool,
    pub reason: String,
}

/// Validation report emitted when parsing `wit/oss-office-parsers.wit`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OssWitValidationReport {
    pub package_name: String,
    pub world_name: String,
    pub interfaces: Vec<String>,
    pub exported_functions: usize,
}

/// Loads raw documents into normalized `OssDocument` structures.
pub trait OssDocumentLoader {
    fn load_document(&self, req: &OssLoadRequest) -> OfficeResult<OssDocument>;
}

/// Streams `OssDocument` rows & textual blocks into Arrow IPC + `"HGBF"` FlatBuffers frames.
pub trait OssDocumentStreamer {
    fn stream_chunks(&self, doc: &OssDocument, chunk_rows: usize) -> OfficeResult<Vec<OssStreamFrame>>;
}

/// Exports normalized `OssDocument` payloads into target office interchange formats.
pub trait OssDocumentExporter {
    fn export_document(
        &self,
        doc: &OssDocument,
        target_format: OssFormat,
    ) -> OfficeResult<OssExportArtifact>;
}

/// Reports identity, driver category, capabilities, and live telemetry metrics.
pub trait OssTelemetryEmitter {
    fn software(&self) -> OssOfficeSoftware;
    fn category(&self) -> DriverCategory;
    fn capabilities(&self) -> OssDriverCapabilities;
    fn telemetry_snapshot(&self) -> OssDriverTelemetry;
}

/// Unified super-trait implemented by all 3 OSS Office driver architectures.
pub trait OssOfficeDriver:
    OssDocumentLoader + OssDocumentStreamer + OssDocumentExporter + OssTelemetryEmitter + Send + Sync
{
}

impl<T> OssOfficeDriver for T where
    T: OssDocumentLoader
        + OssDocumentStreamer
        + OssDocumentExporter
        + OssTelemetryEmitter
        + Send
        + Sync
{
}

/// Shared zero-copy Arrow IPC + `"HGBF"` FlatBuffers serializer reused across all 10 OSS softwares.
pub fn encode_oss_document_arrow_frames(
    doc: &OssDocument,
    chunk_rows: usize,
) -> OfficeResult<Vec<OssStreamFrame>> {
    let batch_size = chunk_rows.max(1);
    let mut rows_text: Vec<String> = if !doc.tabular_rows.is_empty() {
        doc.tabular_rows.iter().map(|r| r.join("\t")).collect()
    } else if !doc.sections.is_empty() {
        doc.sections.clone()
    } else {
        vec![doc.markdown_body.clone()]
    };
    if rows_text.is_empty() {
        rows_text.push(String::new());
    }

    let col_count = doc
        .tabular_rows
        .first()
        .map(|r| r.len() as u32)
        .unwrap_or(1)
        .max(1);

    let chunks: Vec<&[String]> = rows_text.chunks(batch_size).collect();
    let total_chunks = chunks.len() as u32;
    let mut out = Vec::with_capacity(chunks.len());

    const EMBED_DIM: usize = 16;
    let fields = vec![
        ArrowIpcFieldSpec::new("row_index", ArrowIpcFieldKind::U32, false),
        ArrowIpcFieldSpec::new("text_cell", ArrowIpcFieldKind::Utf8, false),
        ArrowIpcFieldSpec::new("embedding_f32", ArrowIpcFieldKind::FixedSizeListF32(EMBED_DIM as i32), false),
    ];
    let schema_fields = vec![
        "row_index:u32".to_string(),
        "text_cell:utf8".to_string(),
        "embedding_f32:fixed_size_list<f32,16>".to_string(),
    ];

    for (chunk_idx, slice) in chunks.iter().enumerate() {
        let mut row_indices = Vec::with_capacity(slice.len());
        let mut refs: Vec<&str> = Vec::with_capacity(slice.len());
        let mut flat_embeds = Vec::with_capacity(slice.len() * EMBED_DIM);

        for (i, text) in slice.iter().enumerate() {
            let global_idx = (chunk_idx * batch_size + i) as u32;
            row_indices.push(global_idx);
            refs.push(text.as_str());
            let emb = compute_deterministic_embedding(text, EMBED_DIM);
            flat_embeds.extend_from_slice(&emb);
        }

        let columns = vec![
            ArrowIpcColumnData::U32(&row_indices),
            ArrowIpcColumnData::Utf8(&refs),
            ArrowIpcColumnData::FixedSizeListF32(&flat_embeds),
        ];

        let arrow_ipc_bytes = build_arrow_ipc_stream(&fields, &columns, slice.len()).map_err(|e| {
            OfficeBridgeError::Storage(format!("Arrow IPC stream encode failed: {}", e))
        })?;

        let env = AstVectorEnvelope {
            symbol_name: format!("oss_office:{}", doc.software.canonical_id()),
            file_path: doc.document_id.clone(),
            dim: EMBED_DIM as u32,
            num_vectors: slice.len() as u32,
            vectors: flat_embeds,
            flags: 0,
            timestamp_ns: 0,
            frame_kind: HGB_FRAME_KIND_AST_VECTOR,
        };
        let flatbuf_hgbf_bytes = build_ast_vector_envelope(&env).map_err(|e| {
            OfficeBridgeError::Storage(format!("HGBF FlatBuffer encode failed: {}", e))
        })?;

        let mut hasher = blake3::Hasher::new();
        hasher.update(&arrow_ipc_bytes);
        hasher.update(&flatbuf_hgbf_bytes);
        let blake3_checksum = hasher.finalize().to_hex().to_string();

        out.push(OssStreamFrame {
            document_id: doc.document_id.clone(),
            software: doc.software,
            chunk_index: chunk_idx as u32,
            total_chunks,
            row_count: slice.len() as u32,
            col_count,
            schema_fields: schema_fields.clone(),
            arrow_ipc_bytes,
            flatbuf_hgbf_bytes,
            blake3_checksum,
        });
    }

    Ok(out)
}
