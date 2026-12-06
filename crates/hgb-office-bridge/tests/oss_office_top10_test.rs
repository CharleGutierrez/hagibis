//! Comprehensive Integration Tests for Top 10 Open Source Office Softwares,
//! 3 Unified Driver Categories, WIT/Wasm Parsers, Firecracker/Landlock Sandboxes,
//! Apache Arrow IPC + HGBF FlatBuffers Streaming, and Mojo PID Adaptive Governance.

use std::collections::HashMap;

use hgb_core::arrow_flatbuffers_ipc::{
    parse_arrow_ipc_stream_metadata, verify_and_read_ast_vector_envelope,
};
use hgb_office_bridge::graph_client::OfficeGraphConfig;
use hgb_office_bridge::{
    validate_oss_office_wit_contract, CircuitBreakerState, DriverCategory, OfficeBridgeEngine,
    OssFormat, OssLoadRequest, OssOfficeSoftware,
};
use tempfile::TempDir;

#[test]
fn test_oss_office_wit_contract_and_top10_category_mapping() {
    let wit = validate_oss_office_wit_contract().expect("OSS WIT schema validates cleanly");
    assert_eq!(wit.package_name, "hagibis:oss-office@0.2.0");
    assert!(wit.interfaces.contains(&"oss-format-parser".to_string()));
    assert!(wit.interfaces.contains(&"oss-stream-ipc".to_string()));
    assert!(wit.interfaces.contains(&"oss-sandbox-governor".to_string()));

    let tmp = TempDir::new().unwrap();
    let engine = OfficeBridgeEngine::open(tmp.path(), OfficeGraphConfig::default()).unwrap();
    let catalog = engine.oss_catalog();
    assert_eq!(catalog.len(), 10, "Must expose all Top 10 OSS Office suites");

    assert_eq!(OssOfficeSoftware::LibreOffice.category(), DriverCategory::HeadlessCliUno);
    assert_eq!(OssOfficeSoftware::Calligra.category(), DriverCategory::HeadlessCliUno);
    assert_eq!(OssOfficeSoftware::Pandoc.category(), DriverCategory::HeadlessCliUno);

    assert_eq!(OssOfficeSoftware::OnlyOffice.category(), DriverCategory::WebWasmContainer);
    assert_eq!(OssOfficeSoftware::CollaboraNextcloud.category(), DriverCategory::WebWasmContainer);
    assert_eq!(OssOfficeSoftware::CryptPad.category(), DriverCategory::WebWasmContainer);
    assert_eq!(OssOfficeSoftware::Etherpad.category(), DriverCategory::WebWasmContainer);
    assert_eq!(OssOfficeSoftware::EtherCalc.category(), DriverCategory::WebWasmContainer);

    assert_eq!(OssOfficeSoftware::Joplin.category(), DriverCategory::StructuredJsonMarkdown);
    assert_eq!(OssOfficeSoftware::Logseq.category(), DriverCategory::StructuredJsonMarkdown);
}

#[test]
fn test_top10_unified_load_arrow_flatbuffers_export_sandbox_and_mojo_governor() {
    let tmp = TempDir::new().unwrap();
    let engine = OfficeBridgeEngine::open(tmp.path(), OfficeGraphConfig::default()).unwrap();

    // Verify lightweight Wasm token parser executes inside MultiTenantComponentSandbox
    let wasm_words = engine
        .oss_registry()
        .governor()
        .run_wasm_token_parser(b"Hagibis Open Source Office WASI Sandbox Check")
        .expect("Wasmtime token parser runs cleanly");
    assert_eq!(wasm_words, 7);

    // Exercise every single one of the Top 10 Open Source Office softwares uniformly
    let samples: Vec<(OssOfficeSoftware, &str, OssFormat, &[u8], OssFormat)> = vec![
        (
            OssOfficeSoftware::LibreOffice,
            "arch.odt",
            OssFormat::Odt,
            b"<office:document><text:p>LibreOffice UNO ODF section</text:p></office:document>",
            OssFormat::Markdown,
        ),
        (
            OssOfficeSoftware::OnlyOffice,
            "budget.xlsx",
            OssFormat::Xlsx,
            b"Region,Q4Revenue\nEMEA,128400\nAPAC,99200",
            OssFormat::Csv,
        ),
        (
            OssOfficeSoftware::CryptPad,
            "zero_knowledge.json",
            OssFormat::JsonBlocks,
            br#"{"sections":["CryptPad encrypted block 1","Zero-knowledge share"]}"#,
            OssFormat::Markdown,
        ),
        (
            OssOfficeSoftware::Etherpad,
            "pad_notes.html",
            OssFormat::Html,
            b"<html><body><p>Etherpad realtime collaborative line</p></body></html>",
            OssFormat::Markdown,
        ),
        (
            OssOfficeSoftware::Joplin,
            "note.md",
            OssFormat::Markdown,
            b"---\ntitle: Joplin Runbook\ntags: ops,otel\n---\nCheck vector index headroom",
            OssFormat::Html,
        ),
        (
            OssOfficeSoftware::Logseq,
            "journal.md",
            OssFormat::Markdown,
            b"owner:: lead-eng\n- Verify Arrow IPC ring buffer\n- Audit circuit breaker",
            OssFormat::Markdown,
        ),
        (
            OssOfficeSoftware::Calligra,
            "report.odt",
            OssFormat::Odt,
            b"<text>Calligra Suite ODF section</text>",
            OssFormat::Latex,
        ),
        (
            OssOfficeSoftware::CollaboraNextcloud,
            "wopi_doc.docx",
            OssFormat::Docx,
            b"Collabora Nextcloud WOPI collaborative draft",
            OssFormat::Html,
        ),
        (
            OssOfficeSoftware::EtherCalc,
            "metrics.sc",
            OssFormat::SocialCalc,
            b"version:1.5\ncell:A1:t:Service\ncell:B1:t:LatencyMs\ncell:A2:t:hgbd\ncell:B2:v:3.8",
            OssFormat::Csv,
        ),
        (
            OssOfficeSoftware::Pandoc,
            "whitepaper.md",
            OssFormat::Markdown,
            b"# Hagibis Pandoc Spec\nUniversal document pipeline",
            OssFormat::Latex,
        ),
    ];

    for (idx, (software, filename, fmt, payload, export_fmt)) in samples.into_iter().enumerate() {
        let mut meta = HashMap::new();
        meta.insert("test_idx".to_string(), idx.to_string());

        let req = OssLoadRequest {
            document_id: format!("oss-doc-{}", software.canonical_id()),
            software,
            filename: filename.to_string(),
            source_format: Some(fmt),
            raw_bytes: payload.to_vec(),
            source_url_or_path: None,
            execute_real_subprocess: software == OssOfficeSoftware::LibreOffice,
            run_wasm_parser: software.category() == DriverCategory::WebWasmContainer,
            metadata: meta,
        };

        let (doc, span) = engine.load_oss_document(&req).expect("load_oss_document succeeds");
        assert_eq!(doc.software, software);
        assert!(span.status_ok);
        assert!(span.traceparent.starts_with("00-"));

        if software.category() == DriverCategory::WebWasmContainer {
            assert!(
                doc.metadata.contains_key("wasm_token_count"),
                "Wasm parser metadata missing for {:?}",
                software
            );
        }
        if software == OssOfficeSoftware::LibreOffice {
            assert!(
                doc.metadata.get("sandbox_exec_ok").map(|s| s.as_str()) == Some("true"),
                "Firecracker/Landlock sandboxed CLI probe failed: {:?}",
                doc.metadata
            );
        }

        // Stream chunks as genuine Apache Arrow IPC + HGBF FlatBuffers binary frames
        let frames = engine
            .stream_oss_arrow(&doc, 2)
            .expect("Arrow IPC + HGBF streaming succeeds");
        assert!(!frames.is_empty());
        for frame in &frames {
            let (fields, batches) = parse_arrow_ipc_stream_metadata(&frame.arrow_ipc_bytes)
                .expect("Arrow IPC stream metadata parses cleanly");
            assert_eq!(fields.len(), 3);
            assert_eq!(batches.len(), 1);
            assert_eq!(batches[0].num_rows as u32, frame.row_count);

            let (env, vecs) = verify_and_read_ast_vector_envelope(&frame.flatbuf_hgbf_bytes)
                .expect("HGBF FlatBuffer envelope verifies cleanly");
            assert_eq!(env.dim, 16);
            assert_eq!(vecs.len(), (frame.row_count as usize) * 16);
        }

        // Export to requested target format
        let artifact = engine
            .export_document_artifact(&doc, export_fmt)
            .unwrap_or_else(|e| panic!("export {:?} failed: {}", software, e));
        assert!(!artifact.bytes.is_empty());
    }

    assert_eq!(engine.storage().lance_record_count(), 10);

    // Verify Mojo PID adaptive governor protects heavy runtimes against runaway RAM/CPU load
    let nominal = engine.check_oss_resource_budget(OssOfficeSoftware::LibreOffice, 42.0, 25.0, 4096);
    assert!(nominal.allow_execution);
    assert_eq!(nominal.circuit_state, CircuitBreakerState::Closed);

    let runaway = engine.check_oss_resource_budget(
        OssOfficeSoftware::LibreOffice,
        94.5,
        98.0,
        32 * 1024 * 1024,
    );
    assert!(!runaway.allow_execution);
    assert_eq!(runaway.circuit_state, CircuitBreakerState::Open);
    assert!(runaway.reason.contains("circuit breaker tripped"));
}

trait ExportCompat {
    fn export_document_artifact(
        &self,
        doc: &hgb_office_bridge::OssDocument,
        fmt: OssFormat,
    ) -> hgb_office_bridge::OfficeResult<hgb_office_bridge::OssExportArtifact>;
}

impl ExportCompat for OfficeBridgeEngine {
    fn export_document_artifact(
        &self,
        doc: &hgb_office_bridge::OssDocument,
        fmt: OssFormat,
    ) -> hgb_office_bridge::OfficeResult<hgb_office_bridge::OssExportArtifact> {
        self.export_oss_document(doc, fmt)
    }
}
