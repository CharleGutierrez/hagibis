//! Microsoft Office Desktop URI Protocol Handler & Safe Launcher (`ms-word:ofe|u|...`, etc.).

use std::path::Path;
use std::process::{Command, Stdio};

use crate::types::{
    DesktopLaunchReceipt, DesktopLaunchRequest, DesktopOpenMode, OfficeApp, OfficeBridgeError,
    OfficeResult,
};

const FORBIDDEN_CHARS: &[char] = &['\0', '\r', '\n', ';', '`', '$', '|', '&'];

/// Encodes an HTTP/HTTPS URL or normalized `file://` URL using RFC-3986 percent-encoding
/// for safe embedding inside Microsoft Office desktop protocol URIs.
fn percent_encode_uri(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 16);
    for byte in raw.as_bytes() {
        let ch = *byte as char;
        let is_unreserved_or_uri_structural = ch.is_ascii_alphanumeric()
            || matches!(
                ch,
                '-' | '_' | '.' | '~' | ':' | '/' | '?' | '=' | '&' | '+' | '@'
            );
        if is_unreserved_or_uri_structural {
            out.push(ch);
        } else {
            out.push('%');
            let hi = (byte >> 4) & 0x0f;
            let lo = byte & 0x0f;
            out.push(char::from_digit(hi as u32, 16).unwrap().to_ascii_uppercase());
            out.push(char::from_digit(lo as u32, 16).unwrap().to_ascii_uppercase());
        }
    }
    out
}

/// Validates and normalizes a Web URL or local filesystem path into a safe URI target.
pub fn normalize_office_target(raw_target: &str) -> OfficeResult<String> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() {
        return Err(OfficeBridgeError::InvalidUriOrPath(
            "target URI or path cannot be empty".to_string(),
        ));
    }
    if trimmed.chars().any(|c| FORBIDDEN_CHARS.contains(&c)) {
        return Err(OfficeBridgeError::InvalidUriOrPath(
            "target contains forbidden control or shell characters".to_string(),
        ));
    }
    if trimmed.contains("..") {
        return Err(OfficeBridgeError::InvalidUriOrPath(
            "path traversal segment '..' rejected".to_string(),
        ));
    }

    if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        return Ok(trimmed.to_string());
    }
    if let Some(rest) = trimmed.strip_prefix("file://") {
        if rest.is_empty() || !rest.starts_with('/') {
            return Err(OfficeBridgeError::InvalidUriOrPath(
                "file:// target must use an absolute path".to_string(),
            ));
        }
        return Ok(trimmed.to_string());
    }

    let path = Path::new(trimmed);
    if !path.is_absolute() {
        return Err(OfficeBridgeError::InvalidUriOrPath(format!(
            "local path '{}' must be absolute",
            trimmed
        )));
    }
    Ok(format!("file://{}", path.to_string_lossy()))
}

/// Builds a Microsoft Office desktop URI such as
/// `ms-word:ofe|u|https://tenant.sharepoint.com/sites/eng/Spec.docx`.
pub fn build_office_protocol_uri(
    app: OfficeApp,
    target_uri_or_path: &str,
    mode: DesktopOpenMode,
) -> OfficeResult<String> {
    let normalized = normalize_office_target(target_uri_or_path)?;
    let encoded_target = percent_encode_uri(&normalized);
    Ok(format!(
        "{}:{}|u|{}",
        app.protocol_scheme(),
        mode.command_token(),
        encoded_target
    ))
}

/// Parses an Office desktop URI back into `(OfficeApp, DesktopOpenMode, target_uri)`.
pub fn parse_office_protocol_uri(uri: &str) -> OfficeResult<(OfficeApp, DesktopOpenMode, String)> {
    let trimmed = uri.trim();
    let (scheme, rest) = trimmed.split_once(':').ok_or_else(|| {
        OfficeBridgeError::InvalidUriOrPath("missing scheme separator ':'".to_string())
    })?;
    let app = match scheme.to_ascii_lowercase().as_str() {
        "ms-word" => OfficeApp::Word,
        "ms-excel" => OfficeApp::Excel,
        "ms-powerpoint" => OfficeApp::PowerPoint,
        other => {
            return Err(OfficeBridgeError::InvalidUriOrPath(format!(
                "unsupported Office protocol scheme '{}'",
                other
            )));
        }
    };

    let (cmd, remainder) = rest.split_once("|u|").ok_or_else(|| {
        OfficeBridgeError::InvalidUriOrPath("expected '|u|' Office URI delimiter".to_string())
    })?;
    let mode = match cmd.to_ascii_lowercase().as_str() {
        "ofe" => DesktopOpenMode::EditOfe,
        "ofv" => DesktopOpenMode::ViewOfv,
        "nft" => DesktopOpenMode::TemplateNft,
        other => {
            return Err(OfficeBridgeError::InvalidUriOrPath(format!(
                "unsupported Office command verb '{}'",
                other
            )));
        }
    };
    if remainder.is_empty() {
        return Err(OfficeBridgeError::InvalidUriOrPath(
            "empty URI target after '|u|'".to_string(),
        ));
    }
    Ok((app, mode, remainder.to_string()))
}

/// Launches Microsoft Office Desktop handlers safely on Linux/macOS/Windows workstations.
#[derive(Debug, Clone)]
pub struct DesktopLauncher {
    opener_binary: String,
}

impl Default for DesktopLauncher {
    fn default() -> Self {
        Self::new()
    }
}

impl DesktopLauncher {
    pub fn new() -> Self {
        #[cfg(target_os = "macos")]
        let bin = "open".to_string();
        #[cfg(target_os = "windows")]
        let bin = "cmd".to_string();
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        let bin = "xdg-open".to_string();
        Self { opener_binary: bin }
    }

    pub fn with_opener(opener_binary: impl Into<String>) -> Self {
        Self {
            opener_binary: opener_binary.into(),
        }
    }

    /// Validates, constructs, and optionally executes the desktop protocol URI handoff.
    pub fn launch(&self, req: &DesktopLaunchRequest) -> OfficeResult<DesktopLaunchReceipt> {
        let protocol_uri =
            build_office_protocol_uri(req.app, &req.target_uri_or_path, req.mode)?;

        if req.dry_run {
            return Ok(DesktopLaunchReceipt {
                document_id: req.document_id.clone(),
                app: req.app,
                protocol_uri,
                launched: false,
                pid: 0,
                diagnostic: "dry_run protocol URI synthesized cleanly".to_string(),
            });
        }

        let mut cmd = Command::new(&self.opener_binary);
        #[cfg(target_os = "windows")]
        {
            cmd.args(["/C", "start", "", &protocol_uri]);
        }
        #[cfg(not(target_os = "windows"))]
        {
            cmd.arg(&protocol_uri);
        }

        let child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| {
                OfficeBridgeError::DesktopLaunch(format!(
                    "failed to spawn opener '{}': {}",
                    self.opener_binary, e
                ))
            })?;

        Ok(DesktopLaunchReceipt {
            document_id: req.document_id.clone(),
            app: req.app,
            protocol_uri,
            launched: true,
            pid: child.id(),
            diagnostic: format!("dispatched via {}", self.opener_binary),
        })
    }
}
