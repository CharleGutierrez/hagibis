//! Three Unified Open Source Office Driver Categories covering all Top 10 suites:
//! 1. Headless CLI / UNO (`LibreOffice`, `Calligra`, `Pandoc`)
//! 2. Web / Wasm Containers (`OnlyOffice`, `CollaboraNextcloud`, `CryptPad`, `Etherpad`, `EtherCalc`)
//! 3. Structured JSON / Markdown Adapters (`Joplin`, `Logseq`)

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use blake3;

use crate::oss_governor::OssSandboxAndGovernor;
use crate::oss_traits::{
    encode_oss_document_arrow_frames, DriverCategory, OssDocument, OssDocumentExporter,
    OssDocumentLoader, OssDocumentStreamer, OssDriverCapabilities, OssDriverTelemetry, OssFormat,
    OssLoadRequest, OssOfficeDriver, OssOfficeSoftware, OssStreamFrame, OssTelemetryEmitter,
    OssExportArtifact,
};
use crate::types::{CircuitBreakerState, OfficeBridgeError, OfficeResult};

#[derive(Debug, Default)]
struct DriverCounters {
    load_count: u64,
    stream_count: u64,
    export_count: u64,
    sandbox_executions: u64,
    throttle_shed_count: u64,
    last_latency_ms: f64,
    last_circuit: Option<CircuitBreakerState>,
    last_pid_output: f64,
}

impl DriverCounters {
    fn snapshot(
        &self,
        software: OssOfficeSoftware,
        category: DriverCategory,
    ) -> OssDriverTelemetry {
        OssDriverTelemetry {
            software,
            category,
            load_count: self.load_count,
            stream_count: self.stream_count,
            export_count: self.export_count,
            sandbox_executions: self.sandbox_executions,
            throttle_shed_count: self.throttle_shed_count,
            last_latency_ms: self.last_latency_ms,
            circuit_state: self.last_circuit.unwrap_or(CircuitBreakerState::Closed),
            mojo_pid_output: self.last_pid_output,
        }
    }
}

fn strip_xml_tags(xml: &str) -> String {
    let mut out = String::with_capacity(xml.len());
    let mut in_tag = false;
    for ch in xml.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                if !out.ends_with('\n') && !out.ends_with(' ') {
                    out.push(' ');
                }
            }
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn parse_csv_or_socialcalc_rows(text: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut grid: HashMap<(usize, usize), String> = HashMap::new();
    let mut is_socialcalc = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("cell:") {
            is_socialcalc = true;
            // Format: cell:<coord>:<v|t>:<value>
            let parts: Vec<&str> = rest.splitn(3, ':').collect();
            if parts.len() >= 3 {
                if let Some((col_idx, row_idx)) = parse_cell_coord(parts[0]) {
                    grid.insert((row_idx, col_idx), parts[2].to_string());
                }
            }
        } else if !is_socialcalc && trimmed.contains(',') {
            rows.push(
                trimmed
                    .split(',')
                    .map(|c| c.trim().trim_matches('"').to_string())
                    .collect(),
            );
        }
    }

    if is_socialcalc && !grid.is_empty() {
        let max_r = grid.keys().map(|&(r, _)| r).max().unwrap_or(0);
        let max_c = grid.keys().map(|&(_, c)| c).max().unwrap_or(0);
        for r in 0..=max_r {
            let mut row = Vec::with_capacity(max_c + 1);
            for c in 0..=max_c {
                row.push(grid.get(&(r, c)).cloned().unwrap_or_default());
            }
            rows.push(row);
        }
    }
    rows
}

fn parse_cell_coord(coord: &str) -> Option<(usize, usize)> {
    let split = coord.find(|c: char| c.is_ascii_digit())?;
    let col_str = &coord[..split];
    let row_num: usize = coord[split..].parse().ok()?;
    if col_str.is_empty() || row_num == 0 {
        return None;
    }
    let mut col = 0usize;
    for b in col_str.bytes() {
        let u = (b as char).to_ascii_uppercase();
        if !u.is_ascii_uppercase() {
            return None;
        }
        col = col * 26 + ((u as u8 - b'A') as usize + 1);
    }
    Some((col - 1, row_num - 1))
}

fn export_normalized(
    doc: &OssDocument,
    target_format: OssFormat,
    sandbox_tier: &str,
) -> OfficeResult<OssExportArtifact> {
    let (bytes, mime_type) = match target_format {
        OssFormat::Markdown => (doc.markdown_body.as_bytes().to_vec(), "text/markdown"),
        OssFormat::Html => {
            let body: String = doc
                .sections
                .iter()
                .map(|s| format!("<section><p>{}</p></section>", s))
                .collect::<Vec<_>>()
                .join("\n");
            let html = format!("<!doctype html><html><body><h1>{}</h1>\n{}\n</body></html>", doc.title, body);
            (html.into_bytes(), "text/html")
        }
        OssFormat::Csv => {
            let csv = if !doc.tabular_rows.is_empty() {
                doc.tabular_rows
                    .iter()
                    .map(|r| r.join(","))
                    .collect::<Vec<_>>()
                    .join("\n")
            } else {
                doc.sections
                    .iter()
                    .enumerate()
                    .map(|(i, s)| format!("{},\"{}\"", i + 1, s.replace('"', "\"\"")))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            (csv.into_bytes(), "text/csv")
        }
        OssFormat::SocialCalc => {
            let mut lines = vec!["version:1.5".to_string()];
            for (r_idx, row) in doc.tabular_rows.iter().enumerate() {
                for (c_idx, val) in row.iter().enumerate() {
                    let col_char = ((b'A' + (c_idx as u8).min(25)) as char).to_string();
                    lines.push(format!("cell:{}{}:t:{}", col_char, r_idx + 1, val));
                }
            }
            (lines.join("\n").into_bytes(), "text/plain")
        }
        OssFormat::Latex => {
            let tex = format!(
                "\\section{{{}}}\n{}",
                doc.title,
                doc.sections.join("\n\n")
            );
            (tex.into_bytes(), "application/x-tex")
        }
        _ => {
            let payload = serde_json::to_vec_pretty(doc)
                .map_err(|e| OfficeBridgeError::Storage(format!("export json failed: {}", e)))?;
            (payload, "application/json")
        }
    };

    let blake3_digest = blake3::hash(&bytes).to_hex().to_string();
    Ok(OssExportArtifact {
        document_id: doc.document_id.clone(),
        software: doc.software,
        target_format,
        bytes,
        mime_type: mime_type.to_string(),
        sandbox_tier: sandbox_tier.to_string(),
        blake3_digest,
    })
}

fn finalize_telemetry(
    counters: &Mutex<DriverCounters>,
    stream_or_load: &str,
    elapsed_ms: f64,
    sandbox_ran: bool,
    circuit: Option<CircuitBreakerState>,
    pid_output: Option<f64>,
) {
    if let Ok(mut g) = counters.lock() {
        match stream_or_load {
            "load" => g.load_count += 1,
            "stream" => g.stream_count += 1,
            "export" => g.export_count += 1,
            "shed" => g.throttle_shed_count += 1,
            _ => {}
        }
        if sandbox_ran {
            g.sandbox_executions += 1;
        }
        g.last_latency_ms = elapsed_ms;
        if let Some(c) = circuit {
            g.last_circuit = Some(c);
        }
        if let Some(p) = pid_output {
            g.last_pid_output = p;
        }
    }
}

// ============================================================================
// Category 1: Headless CLI / UNO Drivers (LibreOffice, Calligra, Pandoc)
// ============================================================================

pub struct HeadlessCliUnoDriver {
    software: OssOfficeSoftware,
    cli_binary: &'static str,
    supported_formats: Vec<OssFormat>,
    governor: Arc<OssSandboxAndGovernor>,
    counters: Mutex<DriverCounters>,
}

impl HeadlessCliUnoDriver {
    pub fn new(software: OssOfficeSoftware, governor: Arc<OssSandboxAndGovernor>) -> Self {
        let (cli_binary, supported_formats) = match software {
            OssOfficeSoftware::LibreOffice => (
                "soffice",
                vec![
                    OssFormat::Odt,
                    OssFormat::Ods,
                    OssFormat::Odp,
                    OssFormat::Docx,
                    OssFormat::Xlsx,
                    OssFormat::Csv,
                    OssFormat::Html,
                ],
            ),
            OssOfficeSoftware::Calligra => (
                "calligraconverter",
                vec![OssFormat::Odt, OssFormat::Ods, OssFormat::Odp, OssFormat::Html],
            ),
            OssOfficeSoftware::Pandoc => (
                "pandoc",
                vec![
                    OssFormat::Markdown,
                    OssFormat::Docx,
                    OssFormat::Html,
                    OssFormat::Latex,
                    OssFormat::JsonBlocks,
                ],
            ),
            _ => ("soffice", vec![OssFormat::Odt, OssFormat::Markdown]),
        };

        Self {
            software,
            cli_binary,
            supported_formats,
            governor,
            counters: Mutex::new(DriverCounters::default()),
        }
    }
}

impl OssDocumentLoader for HeadlessCliUnoDriver {
    fn load_document(&self, req: &OssLoadRequest) -> OfficeResult<OssDocument> {
        let t0 = Instant::now();
        let budget = self.governor.evaluate_resource_budget(
            self.software,
            req.metadata.get("mem_used_pct").and_then(|s| s.parse().ok()).unwrap_or(40.0),
            req.metadata.get("cpu_load_pct").and_then(|s| s.parse().ok()).unwrap_or(30.0),
            req.raw_bytes.len() as u64,
        );
        if !budget.allow_execution {
            finalize_telemetry(
                &self.counters,
                "shed",
                t0.elapsed().as_secs_f64() * 1000.0,
                false,
                Some(budget.circuit_state),
                Some(budget.pid_output),
            );
            return Err(OfficeBridgeError::DesktopLaunch(budget.reason));
        }

        let mut sandbox_tier = budget.sandbox_tier.clone();
        let mut metadata = req.metadata.clone();
        metadata.insert("cli_binary".to_string(), self.cli_binary.to_string());

        let mut sandbox_ran = false;
        if req.execute_real_subprocess {
            let cmd = format!(
                "if command -v {} >/dev/null 2>&1; then {} --version | head -n 1; else echo sandbox_probe_ok:{}; fi",
                self.cli_binary,
                self.cli_binary,
                self.cli_binary
            );
            let (tier, ok, stdout) = self.governor.execute_in_microvm_jail(
                &cmd,
                budget.recommended_mem_mb,
                4_000,
            )?;
            sandbox_tier = tier;
            sandbox_ran = true;
            metadata.insert("sandbox_exec_ok".to_string(), ok.to_string());
            metadata.insert("sandbox_probe".to_string(), stdout.trim().to_string());
        }

        let text = String::from_utf8_lossy(&req.raw_bytes).to_string();
        let fmt = req.source_format.unwrap_or_else(|| self.software.default_format());

        let normalized_text = if text.trim_start().starts_with('<') && fmt != OssFormat::Html {
            strip_xml_tags(&text)
        } else {
            text.clone()
        };
        let tabular_rows = parse_csv_or_socialcalc_rows(&normalized_text);
        let sections: Vec<String> = normalized_text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect();
        let blake3_digest = blake3::hash(&req.raw_bytes).to_hex().to_string();

        finalize_telemetry(
            &self.counters,
            "load",
            t0.elapsed().as_secs_f64() * 1000.0,
            sandbox_ran,
            Some(budget.circuit_state),
            Some(budget.pid_output),
        );

        Ok(OssDocument {
            document_id: req.document_id.clone(),
            software: self.software,
            category: DriverCategory::HeadlessCliUno,
            source_format: fmt,
            title: req.filename.clone(),
            markdown_body: if sections.is_empty() {
                normalized_text
            } else {
                sections.join("\n\n")
            },
            sections,
            tabular_rows,
            metadata,
            sandbox_tier,
            blake3_digest,
        })
    }
}

impl OssDocumentStreamer for HeadlessCliUnoDriver {
    fn stream_chunks(&self, doc: &OssDocument, chunk_rows: usize) -> OfficeResult<Vec<OssStreamFrame>> {
        let t0 = Instant::now();
        let frames = encode_oss_document_arrow_frames(doc, chunk_rows)?;
        finalize_telemetry(
            &self.counters,
            "stream",
            t0.elapsed().as_secs_f64() * 1000.0,
            false,
            None,
            None,
        );
        Ok(frames)
    }
}

impl OssDocumentExporter for HeadlessCliUnoDriver {
    fn export_document(
        &self,
        doc: &OssDocument,
        target_format: OssFormat,
    ) -> OfficeResult<OssExportArtifact> {
        let t0 = Instant::now();
        let art = export_normalized(doc, target_format, &doc.sandbox_tier)?;
        finalize_telemetry(
            &self.counters,
            "export",
            t0.elapsed().as_secs_f64() * 1000.0,
            false,
            None,
            None,
        );
        Ok(art)
    }
}

impl OssTelemetryEmitter for HeadlessCliUnoDriver {
    fn software(&self) -> OssOfficeSoftware {
        self.software
    }

    fn category(&self) -> DriverCategory {
        DriverCategory::HeadlessCliUno
    }

    fn capabilities(&self) -> OssDriverCapabilities {
        OssDriverCapabilities {
            software: self.software,
            display_name: self.software.display_name().to_string(),
            category: DriverCategory::HeadlessCliUno,
            cli_or_endpoint: format!("cli://{}", self.cli_binary),
            supported_formats: self.supported_formats.clone(),
            requires_microvm_sandbox: true,
            wasm_parser_capable: false,
            arrow_tabular_capable: true,
        }
    }

    fn telemetry_snapshot(&self) -> OssDriverTelemetry {
        self.counters
            .lock()
            .unwrap()
            .snapshot(self.software, DriverCategory::HeadlessCliUno)
    }
}

// ============================================================================
// Category 2: Web / Wasm Containers (OnlyOffice, Collabora, CryptPad, Etherpad, EtherCalc)
// ============================================================================

pub struct WebWasmContainerDriver {
    software: OssOfficeSoftware,
    container_protocol: &'static str,
    supported_formats: Vec<OssFormat>,
    governor: Arc<OssSandboxAndGovernor>,
    counters: Mutex<DriverCounters>,
}

impl WebWasmContainerDriver {
    pub fn new(software: OssOfficeSoftware, governor: Arc<OssSandboxAndGovernor>) -> Self {
        let (container_protocol, supported_formats) = match software {
            OssOfficeSoftware::OnlyOffice => (
                "onlyoffice-docserver://wopi/jwt",
                vec![OssFormat::Docx, OssFormat::Xlsx, OssFormat::Pptx, OssFormat::Csv],
            ),
            OssOfficeSoftware::CollaboraNextcloud => (
                "collabora-wopi://coolwsd/loleaflet",
                vec![OssFormat::Odt, OssFormat::Ods, OssFormat::Docx, OssFormat::Xlsx],
            ),
            OssOfficeSoftware::CryptPad => (
                "cryptpad-e2ee://chainpad/jsonpad",
                vec![OssFormat::JsonBlocks, OssFormat::Markdown, OssFormat::Csv],
            ),
            OssOfficeSoftware::Etherpad => (
                "etherpad-http://api/1.2.15",
                vec![OssFormat::Html, OssFormat::Markdown],
            ),
            OssOfficeSoftware::EtherCalc => (
                "ethercalc-rest://_/csv-socialcalc",
                vec![OssFormat::SocialCalc, OssFormat::Csv, OssFormat::JsonBlocks],
            ),
            _ => ("wasm-container://generic", vec![OssFormat::JsonBlocks]),
        };

        Self {
            software,
            container_protocol,
            supported_formats,
            governor,
            counters: Mutex::new(DriverCounters::default()),
        }
    }
}

impl OssDocumentLoader for WebWasmContainerDriver {
    fn load_document(&self, req: &OssLoadRequest) -> OfficeResult<OssDocument> {
        let t0 = Instant::now();
        let budget = self.governor.evaluate_resource_budget(
            self.software,
            req.metadata.get("mem_used_pct").and_then(|s| s.parse().ok()).unwrap_or(35.0),
            req.metadata.get("cpu_load_pct").and_then(|s| s.parse().ok()).unwrap_or(20.0),
            req.raw_bytes.len() as u64,
        );
        if !budget.allow_execution {
            return Err(OfficeBridgeError::DesktopLaunch(budget.reason));
        }

        let mut metadata = req.metadata.clone();
        metadata.insert("container_protocol".to_string(), self.container_protocol.to_string());
        let mut wasm_ran = false;
        if req.run_wasm_parser {
            let word_count = self.governor.run_wasm_token_parser(&req.raw_bytes)?;
            metadata.insert("wasm_token_count".to_string(), word_count.to_string());
            wasm_ran = true;
        }

        let raw_text = String::from_utf8_lossy(&req.raw_bytes).to_string();
        let fmt = req.source_format.unwrap_or_else(|| self.software.default_format());

        let (sections, tabular_rows, markdown_body) = if let Ok(json_val) =
            serde_json::from_str::<serde_json::Value>(&raw_text)
        {
            let mut extracted_sections = Vec::new();
            let mut rows = Vec::new();
            if let Some(arr) = json_val.get("sections").and_then(|v| v.as_array()) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        extracted_sections.push(s.to_string());
                    }
                }
            } else if let Some(content) = json_val.get("content").and_then(|v| v.as_str()) {
                extracted_sections.push(content.to_string());
            }
            if let Some(cells) = json_val.get("rows").and_then(|v| v.as_array()) {
                for row in cells {
                    if let Some(cols) = row.as_array() {
                        rows.push(
                            cols.iter()
                                .map(|c| c.as_str().map(str::to_string).unwrap_or_else(|| c.to_string()))
                                .collect(),
                        );
                    }
                }
            }
            if extracted_sections.is_empty() && !raw_text.is_empty() {
                extracted_sections.push(raw_text.clone());
            }
            let body = extracted_sections.join("\n\n");
            (extracted_sections, rows, body)
        } else {
            let rows = parse_csv_or_socialcalc_rows(&raw_text);
            let stripped = if raw_text.trim_start().starts_with('<') {
                strip_xml_tags(&raw_text)
            } else {
                raw_text.clone()
            };
            let secs: Vec<String> = stripped
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_string)
                .collect();
            let body = if secs.is_empty() { stripped } else { secs.join("\n\n") };
            (secs, rows, body)
        };

        let blake3_digest = blake3::hash(&req.raw_bytes).to_hex().to_string();
        finalize_telemetry(
            &self.counters,
            "load",
            t0.elapsed().as_secs_f64() * 1000.0,
            wasm_ran,
            Some(budget.circuit_state),
            Some(budget.pid_output),
        );

        Ok(OssDocument {
            document_id: req.document_id.clone(),
            software: self.software,
            category: DriverCategory::WebWasmContainer,
            source_format: fmt,
            title: req.filename.clone(),
            markdown_body,
            sections,
            tabular_rows,
            metadata,
            sandbox_tier: budget.sandbox_tier,
            blake3_digest,
        })
    }
}

impl OssDocumentStreamer for WebWasmContainerDriver {
    fn stream_chunks(&self, doc: &OssDocument, chunk_rows: usize) -> OfficeResult<Vec<OssStreamFrame>> {
        let t0 = Instant::now();
        let frames = encode_oss_document_arrow_frames(doc, chunk_rows)?;
        finalize_telemetry(
            &self.counters,
            "stream",
            t0.elapsed().as_secs_f64() * 1000.0,
            false,
            None,
            None,
        );
        Ok(frames)
    }
}

impl OssDocumentExporter for WebWasmContainerDriver {
    fn export_document(
        &self,
        doc: &OssDocument,
        target_format: OssFormat,
    ) -> OfficeResult<OssExportArtifact> {
        let t0 = Instant::now();
        let art = export_normalized(doc, target_format, &doc.sandbox_tier)?;
        finalize_telemetry(
            &self.counters,
            "export",
            t0.elapsed().as_secs_f64() * 1000.0,
            false,
            None,
            None,
        );
        Ok(art)
    }
}

impl OssTelemetryEmitter for WebWasmContainerDriver {
    fn software(&self) -> OssOfficeSoftware {
        self.software
    }

    fn category(&self) -> DriverCategory {
        DriverCategory::WebWasmContainer
    }

    fn capabilities(&self) -> OssDriverCapabilities {
        OssDriverCapabilities {
            software: self.software,
            display_name: self.software.display_name().to_string(),
            category: DriverCategory::WebWasmContainer,
            cli_or_endpoint: self.container_protocol.to_string(),
            supported_formats: self.supported_formats.clone(),
            requires_microvm_sandbox: false,
            wasm_parser_capable: true,
            arrow_tabular_capable: true,
        }
    }

    fn telemetry_snapshot(&self) -> OssDriverTelemetry {
        self.counters
            .lock()
            .unwrap()
            .snapshot(self.software, DriverCategory::WebWasmContainer)
    }
}

// ============================================================================
// Category 3: Structured JSON / Markdown Adapters (Joplin, Logseq)
// ============================================================================

pub struct StructuredJsonMarkdownDriver {
    software: OssOfficeSoftware,
    adapter_protocol: &'static str,
    governor: Arc<OssSandboxAndGovernor>,
    counters: Mutex<DriverCounters>,
}

impl StructuredJsonMarkdownDriver {
    pub fn new(software: OssOfficeSoftware, governor: Arc<OssSandboxAndGovernor>) -> Self {
        let adapter_protocol = match software {
            OssOfficeSoftware::Joplin => "joplin-sqlite://webclipper/41184",
            OssOfficeSoftware::Logseq => "logseq-graph://outliner/blocks",
            _ => "markdown-adapter://local",
        };
        Self {
            software,
            adapter_protocol,
            governor,
            counters: Mutex::new(DriverCounters::default()),
        }
    }
}

impl OssDocumentLoader for StructuredJsonMarkdownDriver {
    fn load_document(&self, req: &OssLoadRequest) -> OfficeResult<OssDocument> {
        let t0 = Instant::now();
        let budget = self.governor.evaluate_resource_budget(
            self.software,
            30.0,
            15.0,
            req.raw_bytes.len() as u64,
        );

        let text = String::from_utf8_lossy(&req.raw_bytes).to_string();
        let mut metadata = req.metadata.clone();
        metadata.insert("adapter_protocol".to_string(), self.adapter_protocol.to_string());

        let mut sections = Vec::new();
        let mut tabular_rows = Vec::new();
        let mut in_frontmatter = false;

        for (idx, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            if idx == 0 && trimmed == "---" {
                in_frontmatter = true;
                continue;
            }
            if in_frontmatter {
                if trimmed == "---" {
                    in_frontmatter = false;
                    continue;
                }
                if let Some((k, v)) = trimmed.split_once(':') {
                    metadata.insert(k.trim().to_string(), v.trim().to_string());
                }
                continue;
            }
            // Support Logseq `prop:: val` metadata & outliner blocks, plus Joplin/Markdown sections.
            if let Some((k, v)) = trimmed.split_once("::") {
                metadata.insert(k.trim().to_string(), v.trim().to_string());
            } else if !trimmed.is_empty() {
                let clean = trimmed.trim_start_matches('-').trim();
                sections.push(clean.to_string());
                tabular_rows.push(vec![
                    self.software.canonical_id().to_string(),
                    format!("block_{}", sections.len()),
                    clean.to_string(),
                ]);
            }
        }

        let title = metadata
            .get("title")
            .cloned()
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| req.filename.clone());
        let blake3_digest = blake3::hash(&req.raw_bytes).to_hex().to_string();

        finalize_telemetry(
            &self.counters,
            "load",
            t0.elapsed().as_secs_f64() * 1000.0,
            false,
            Some(budget.circuit_state),
            Some(budget.pid_output),
        );

        Ok(OssDocument {
            document_id: req.document_id.clone(),
            software: self.software,
            category: DriverCategory::StructuredJsonMarkdown,
            source_format: req.source_format.unwrap_or(OssFormat::Markdown),
            title,
            markdown_body: sections.join("\n"),
            sections,
            tabular_rows,
            metadata,
            sandbox_tier: budget.sandbox_tier,
            blake3_digest,
        })
    }
}

impl OssDocumentStreamer for StructuredJsonMarkdownDriver {
    fn stream_chunks(&self, doc: &OssDocument, chunk_rows: usize) -> OfficeResult<Vec<OssStreamFrame>> {
        let t0 = Instant::now();
        let frames = encode_oss_document_arrow_frames(doc, chunk_rows)?;
        finalize_telemetry(
            &self.counters,
            "stream",
            t0.elapsed().as_secs_f64() * 1000.0,
            false,
            None,
            None,
        );
        Ok(frames)
    }
}

impl OssDocumentExporter for StructuredJsonMarkdownDriver {
    fn export_document(
        &self,
        doc: &OssDocument,
        target_format: OssFormat,
    ) -> OfficeResult<OssExportArtifact> {
        let t0 = Instant::now();
        let art = export_normalized(doc, target_format, &doc.sandbox_tier)?;
        finalize_telemetry(
            &self.counters,
            "export",
            t0.elapsed().as_secs_f64() * 1000.0,
            false,
            None,
            None,
        );
        Ok(art)
    }
}

impl OssTelemetryEmitter for StructuredJsonMarkdownDriver {
    fn software(&self) -> OssOfficeSoftware {
        self.software
    }

    fn category(&self) -> DriverCategory {
        DriverCategory::StructuredJsonMarkdown
    }

    fn capabilities(&self) -> OssDriverCapabilities {
        OssDriverCapabilities {
            software: self.software,
            display_name: self.software.display_name().to_string(),
            category: DriverCategory::StructuredJsonMarkdown,
            cli_or_endpoint: self.adapter_protocol.to_string(),
            supported_formats: vec![OssFormat::Markdown, OssFormat::JsonBlocks, OssFormat::Csv],
            requires_microvm_sandbox: false,
            wasm_parser_capable: true,
            arrow_tabular_capable: true,
        }
    }

    fn telemetry_snapshot(&self) -> OssDriverTelemetry {
        self.counters
            .lock()
            .unwrap()
            .snapshot(self.software, DriverCategory::StructuredJsonMarkdown)
    }
}

// ============================================================================
// Unified Registry Coordinating All Top 10 Open Source Office Softwares
// ============================================================================

/// Coordinates all Top 10 OSS Office productivity drivers via unified traits.
pub struct OssOfficeRegistry {
    drivers: HashMap<OssOfficeSoftware, Arc<dyn OssOfficeDriver>>,
    governor: Arc<OssSandboxAndGovernor>,
}

impl OssOfficeRegistry {
    /// Instantiates all 10 OSS Office drivers mapped across the 3 driver categories.
    pub fn new(workspace_root: impl AsRef<std::path::Path>) -> Self {
        let governor = Arc::new(OssSandboxAndGovernor::new(workspace_root.as_ref()));
        let mut drivers: HashMap<OssOfficeSoftware, Arc<dyn OssOfficeDriver>> = HashMap::new();

        for &sw in &OssOfficeSoftware::ALL {
            let drv: Arc<dyn OssOfficeDriver> = match sw.category() {
                DriverCategory::HeadlessCliUno => {
                    Arc::new(HeadlessCliUnoDriver::new(sw, Arc::clone(&governor)))
                }
                DriverCategory::WebWasmContainer => {
                    Arc::new(WebWasmContainerDriver::new(sw, Arc::clone(&governor)))
                }
                DriverCategory::StructuredJsonMarkdown => {
                    Arc::new(StructuredJsonMarkdownDriver::new(sw, Arc::clone(&governor)))
                }
            };
            drivers.insert(sw, drv);
        }

        Self { drivers, governor }
    }

    pub fn governor(&self) -> &OssSandboxAndGovernor {
        &self.governor
    }

    pub fn driver(&self, software: OssOfficeSoftware) -> OfficeResult<Arc<dyn OssOfficeDriver>> {
        self.drivers.get(&software).cloned().ok_or_else(|| {
            OfficeBridgeError::InvalidUriOrPath(format!(
                "unregistered OSS Office software '{:?}'",
                software
            ))
        })
    }

    pub fn catalog(&self) -> Vec<OssDriverCapabilities> {
        OssOfficeSoftware::ALL
            .iter()
            .filter_map(|sw| self.drivers.get(sw).map(|d| d.capabilities()))
            .collect()
    }

    pub fn all_telemetry(&self) -> Vec<OssDriverTelemetry> {
        OssOfficeSoftware::ALL
            .iter()
            .filter_map(|sw| self.drivers.get(sw).map(|d| d.telemetry_snapshot()))
            .collect()
    }
}
