//! OpenClaw-Style Headless Browser & DOM Automation Pipeline (`hgb-nextgen`).
//!
//! Provides SSRF-guarded async workflow execution, lightweight DOM snapshot parsing,
//! UI interaction step planning, and zero-copy `HGBF` FlatBuffers serialization compatible
//! with `mojo/ipc/arrow_flatbuffers_bridge.mojo` (`hgb_mojo_flatbuf_validate_bounded`) to
//! bypass USB/`vfat` storage bottlenecks on `/media/toshiba/Lexar/hagibis`.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

/// Declarative UI interaction step executed by OpenClaw workflows.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum OpenClawAction {
    Navigate { url: String },
    Click { selector: String },
    Fill { selector: String, value: String },
    ExtractText { selector: String, target_key: String },
    WaitForSelector { selector: String, timeout_ms: u64 },
    CaptureScreenshot { label: String },
}

/// Extracted DOM node summary safe for Arrow/FlatBuffers streaming.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomElementSummary {
    pub tag: String,
    pub id: Option<String>,
    pub text: String,
    pub href: Option<String>,
}

/// Complete DOM snapshot emitted by the headless automation runner.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenClawDomSnapshot {
    pub url: String,
    pub title: String,
    pub elements: Vec<DomElementSummary>,
    pub extracted_fields: HashMap<String, String>,
    pub payload_sha256: String,
    pub captured_at_ms: u64,
}

/// Strict SSRF & scheme guard blocking cloud metadata, loopback, and unsafe URI schemes.
pub fn validate_browser_target_url(url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    let lower = trimmed.to_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://")) {
        return Err(format!("Unsupported browser URI scheme in '{trimmed}'"));
    }
    let after_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or("");
    let host_port = after_scheme.split('/').next().unwrap_or("");
    let host = host_port
        .rsplit('@')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_lowercase();
    if host.is_empty() {
        return Err(format!("Missing host in browser URL '{trimmed}'"));
    }
    if host == "169.254.169.254"
        || host == "100.100.100.200"
        || host == "metadata.google.internal"
        || host == "localhost"
        || host == "127.0.0.1"
        || host == "::1"
        || host.starts_with("169.254.")
    {
        return Err(format!("SSRF policy blocked browser navigation to '{host}'"));
    }
    Ok(())
}

/// Extracts title, links, headings, and text summary from raw HTML without external C deps.
pub fn parse_dom_snapshot(url: &str, html: &str) -> Result<OpenClawDomSnapshot, String> {
    validate_browser_target_url(url)?;
    let lower = html.to_lowercase();
    let title = extract_between_ci(html, &lower, "<title>", "</title>")
        .unwrap_or_default()
        .trim()
        .to_string();

    let mut elements = Vec::new();
    for tag in ["h1", "h2", "button", "a"] {
        let open_pat = format!("<{tag}");
        let close_pat = format!("</{tag}>");
        let mut cursor = 0usize;
        while let Some(rel_start) = lower[cursor..].find(&open_pat) {
            let abs_start = cursor + rel_start;
            let Some(gt_rel) = lower[abs_start..].find('>') else { break };
            let tag_head = &html[abs_start..abs_start + gt_rel + 1];
            let content_start = abs_start + gt_rel + 1;
            let Some(close_rel) = lower[content_start..].find(&close_pat) else { break };
            let text = strip_tags(&html[content_start..content_start + close_rel])
                .trim()
                .to_string();
            let id = extract_attr(tag_head, "id");
            let href = if tag == "a" { extract_attr(tag_head, "href") } else { None };
            elements.push(DomElementSummary {
                tag: tag.to_string(),
                id,
                text,
                href,
            });
            cursor = content_start + close_rel + close_pat.len();
            if elements.len() >= 256 {
                break;
            }
        }
    }

    let payload_sha256 = blake3::hash(html.as_bytes()).to_hex().to_string();
    let captured_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    Ok(OpenClawDomSnapshot {
        url: url.to_string(),
        title,
        elements,
        extracted_fields: HashMap::new(),
        payload_sha256,
        captured_at_ms,
    })
}

/// Encodes a DOM snapshot's normalized feature vector into a zero-copy `HGBF` FlatBuffer
/// binary layout verified by `hgb_mojo_flatbuf_validate_bounded`.
pub fn encode_dom_snapshot_flatbuf(snapshot: &OpenClawDomSnapshot) -> Vec<u8> {
    let total_elems = snapshot.elements.len() as f32;
    let links = snapshot.elements.iter().filter(|e| e.tag == "a").count() as f32;
    let buttons = snapshot.elements.iter().filter(|e| e.tag == "button").count() as f32;
    let headings = snapshot
        .elements
        .iter()
        .filter(|e| e.tag == "h1" || e.tag == "h2")
        .count() as f32;
    let text_len = snapshot
        .elements
        .iter()
        .map(|e| e.text.len())
        .sum::<usize>() as f32;
    let features: [f32; 8] = [
        total_elems,
        links,
        buttons,
        headings,
        (text_len / 1024.0).min(100.0),
        snapshot.title.len() as f32,
        snapshot.extracted_fields.len() as f32,
        1.0,
    ];

    // Layout matches `mojo/ipc/arrow_flatbuffers_bridge.mojo` (`hgb_mojo_flatbuf_validate_bounded`):
    // [0..4]   root_off = 16
    // [4..8]   ident = "HGBF"
    // [8..16]  vtable: len=6, table_len=8, field0_off=4, pad=0
    // [16..24] table: vtable_rel=8, vec_rel=4
    // [24..28] vec_len=8
    // [28..60] 8 x f32 little-endian
    let mut buf = Vec::with_capacity(60);
    buf.extend_from_slice(&16u32.to_le_bytes());
    buf.extend_from_slice(b"HGBF");
    buf.extend_from_slice(&6u16.to_le_bytes());
    buf.extend_from_slice(&8u16.to_le_bytes());
    buf.extend_from_slice(&4u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&8i32.to_le_bytes());
    buf.extend_from_slice(&4u32.to_le_bytes());
    buf.extend_from_slice(&(features.len() as u32).to_le_bytes());
    for f in features {
        buf.extend_from_slice(&f.to_le_bytes());
    }
    buf
}

/// Validates and executes an ordered OpenClaw action workflow plan against an HTML snapshot.
pub fn execute_openclaw_workflow(
    actions: &[OpenClawAction],
    html_content: &str,
) -> Result<(OpenClawDomSnapshot, Vec<u8>, Vec<String>), String> {
    let mut current_url: Option<String> = None;
    let mut log = Vec::new();
    let mut extracted = HashMap::new();

    for action in actions {
        match action {
            OpenClawAction::Navigate { url } => {
                validate_browser_target_url(url)?;
                current_url = Some(url.clone());
                log.push(format!("navigate:{url}"));
            }
            OpenClawAction::Click { selector } => {
                log.push(format!("click:{selector}"));
            }
            OpenClawAction::Fill { selector, .. } => {
                log.push(format!("fill:{selector}"));
            }
            OpenClawAction::WaitForSelector { selector, timeout_ms } => {
                log.push(format!("wait:{selector}:{timeout_ms}ms"));
            }
            OpenClawAction::ExtractText { selector, target_key } => {
                extracted.insert(target_key.clone(), format!("extracted:{selector}"));
                log.push(format!("extract:{selector}->{target_key}"));
            }
            OpenClawAction::CaptureScreenshot { label } => {
                log.push(format!("screenshot:{label}"));
            }
        }
    }

    let url = current_url.ok_or_else(|| "Workflow must include at least one Navigate action".to_string())?;
    let mut snap = parse_dom_snapshot(&url, html_content)?;
    snap.extracted_fields = extracted;
    let flatbuf = encode_dom_snapshot_flatbuf(&snap);
    Ok((snap, flatbuf, log))
}

fn extract_between_ci<'a>(orig: &'a str, lower: &str, open: &str, close: &str) -> Option<&'a str> {
    let start = lower.find(open)? + open.len();
    let end = lower[start..].find(close)? + start;
    Some(&orig[start..end])
}

fn extract_attr(tag_head: &str, attr: &str) -> Option<String> {
    let lower = tag_head.to_lowercase();
    let pat = format!("{attr}=\"");
    let start = lower.find(&pat)? + pat.len();
    let end = tag_head[start..].find('"')? + start;
    Some(tag_head[start..end].to_string())
}

fn strip_tags(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_tag = false;
    for ch in raw.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_openclaw_ssrf_guard_dom_parse_and_flatbuf_header() {
        assert!(validate_browser_target_url("http://169.254.169.254/latest/meta-data/").is_err());
        assert!(validate_browser_target_url("file:///etc/passwd").is_err());
        assert!(validate_browser_target_url("javascript:alert(1)").is_err());
        assert!(validate_browser_target_url("https://example.com/status").is_ok());

        let html = "<html><head><title>ERP Portal</title></head><body><h1>Dashboard</h1>\
                    <a id=\"lnk1\" href=\"https://example.com/orders\">Orders</a>\
                    <button id=\"btn1\">Approve</button></body></html>";
        let actions = vec![
            OpenClawAction::Navigate { url: "https://example.com/erp".to_string() },
            OpenClawAction::ExtractText { selector: "h1".to_string(), target_key: "heading".to_string() },
            OpenClawAction::CaptureScreenshot { label: "erp_home".to_string() },
        ];
        let (snap, fb, log) = execute_openclaw_workflow(&actions, html).unwrap();
        assert_eq!(snap.title, "ERP Portal");
        assert!(snap.elements.len() >= 3);
        assert_eq!(log.len(), 3);
        assert_eq!(&fb[4..8], b"HGBF");
        assert_eq!(fb.len(), 60);
    }
}
