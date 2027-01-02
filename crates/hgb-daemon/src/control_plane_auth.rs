//! # Unified Zero-Trust Control-Plane Auth (`control_plane_auth`)
//!
//! Shared security primitive enforced across all Hagibis v3.0 local HTTP/WebSocket
//! listeners (`:8083` MCP Streamable HTTP/SSE & Opencode Bridge, `:8084` Cockpit HUD
//! WebSocket, `:8085` Enterprise Control Plane security/alert/eBPF routes).
//!
//! ## Security Invariants
//! - Strict loopback `Host` and `Origin` authority + port validation (`127.0.0.1`,
//!   `localhost`, `[::1]`, rejecting DNS-rebinding suffixes, userinfo `@`, `null`,
//!   backslashes, and out-of-range ports).
//! - Length-hiding constant-time token comparison (`SHA-256` + `subtle::ConstantTimeEq`).
//! - Fail-closed OS CSPRNG token generation from `/dev/urandom`, persisted with
//!   `0700` parent directory, `O_NOFOLLOW`, `0600` mode *before* write, `sync_all`,
//!   and atomic `rename`.
//! - Zero `unsafe`, zero `.unwrap()` / `.expect()` in production paths.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use axum::http::header::{AUTHORIZATION, HOST, ORIGIN};
use axum::http::{HeaderMap, StatusCode};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Validate that an HTTP `Host` or `Origin` header value references strictly a
/// loopback authority (`127.0.0.1`, `localhost`, or `[::1]`) with an optional valid
/// TCP port (`1..=65535`) and no trailing hostname/authority garbage.
pub fn is_strict_loopback_authority(raw: &str) -> bool {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed == "null" || trimmed.contains('\\') {
        return false;
    }
    let without_scheme = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .or_else(|| trimmed.strip_prefix("ws://"))
        .or_else(|| trimmed.strip_prefix("wss://"))
        .unwrap_or(&trimmed);
    let authority = without_scheme.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let rest = if let Some(after_v6) = authority.strip_prefix("[::1]") {
        after_v6
    } else if let Some(after_v4) = authority.strip_prefix("127.0.0.1") {
        after_v4
    } else if let Some(after_lh) = authority.strip_prefix("localhost") {
        after_lh
    } else {
        return false;
    };
    if rest.is_empty() {
        return true;
    }
    let Some(port_str) = rest.strip_prefix(':') else {
        return false;
    };
    if port_str.is_empty() || port_str.len() > 5 || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    matches!(port_str.parse::<u16>(), Ok(1..=65535))
}

/// Enforce strict loopback `Host` and `Origin` headers to mitigate DNS-rebinding
/// and cross-site request forgery against localhost daemon control planes.
pub fn enforce_loopback_headers(headers: &HeaderMap) -> Result<(), StatusCode> {
    if let Some(host_val) = headers.get(HOST) {
        let ok = host_val
            .to_str()
            .map(is_strict_loopback_authority)
            .unwrap_or(false);
        if !ok {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    if let Some(origin_val) = headers.get(ORIGIN) {
        let ok = origin_val
            .to_str()
            .map(is_strict_loopback_authority)
            .unwrap_or(false);
        if !ok {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    Ok(())
}

/// Length-hiding constant-time secret comparison using `SHA-256` digests and
/// `subtle::ConstantTimeEq`. Empty provided or expected tokens always return `false`.
pub fn constant_time_token_eq(provided: &str, expected: &str) -> bool {
    let p = provided.trim();
    let e = expected.trim();
    if p.is_empty() || e.is_empty() {
        return false;
    }
    let pd = Sha256::digest(p.as_bytes());
    let ed = Sha256::digest(e.as_bytes());
    bool::from(pd.as_slice().ct_eq(ed.as_slice()))
}

/// Extract a Bearer token from `Authorization: Bearer <tok>` or optional WebSocket
/// query string (`?token=<tok>`).
pub fn extract_bearer_or_ws_token(headers: &HeaderMap, query_str: Option<&str>) -> Option<String> {
    if let Some(auth_val) = headers.get(AUTHORIZATION) {
        if let Ok(auth_str) = auth_val.to_str() {
            if let Some(tok) = auth_str
                .strip_prefix("Bearer ")
                .or_else(|| auth_str.strip_prefix("bearer "))
            {
                let trimmed = tok.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    if let Some(q) = query_str {
        for pair in q.split('&') {
            let mut parts = pair.splitn(2, '=');
            if parts.next() == Some("token") {
                if let Some(val) = parts.next() {
                    let trimmed = val.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed.to_string());
                    }
                }
            }
        }
    }
    None
}

/// Generate a 256-bit cryptographically random hex token directly from `/dev/urandom`,
/// failing closed if OS entropy cannot be read.
pub fn generate_csprng_hex_token() -> io::Result<String> {
    let mut bytes = [0u8; 32];
    let mut f = File::open("/dev/urandom")?;
    f.read_exact(&mut bytes)?;
    Ok(hex::encode(bytes))
}

/// Load an existing non-empty token from `path` (refusing symlinks) or atomically
/// mint and persist a new 256-bit OS CSPRNG hex token with `0700` parent directory
/// and `0600` file permissions applied *before* write via `O_NOFOLLOW` + `rename`.
pub fn load_or_create_csprng_token_0600(path: &Path) -> io::Result<String> {
    #[cfg(unix)]
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing to read symlinked auth token file",
                ));
            }
            if !meta.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "auth token path is not a regular file",
                ));
            }
            let existing = fs::read_to_string(path)?;
            let trimmed = existing.trim();
            if !trimmed.is_empty() {
                #[cfg(unix)]
                {
                    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
                }
                return Ok(trimmed.to_string());
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    let token = generate_csprng_hex_token()?;
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "token path has no parent"))?;
    let tmp_path = parent.join(format!(".hgb-tok-{}.tmp", uuid::Uuid::new_v4().simple()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(&tmp_path)?;
    if let Err(e) = file.write_all(token.as_bytes()).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    drop(file);

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn test_strict_loopback_authority() {
        assert!(is_strict_loopback_authority("127.0.0.1"));
        assert!(is_strict_loopback_authority("127.0.0.1:8083"));
        assert!(is_strict_loopback_authority("http://localhost:8084"));
        assert!(is_strict_loopback_authority("https://[::1]:8085/api"));
        assert!(is_strict_loopback_authority("ws://127.0.0.1:8084/ws"));

        assert!(!is_strict_loopback_authority(""));
        assert!(!is_strict_loopback_authority("null"));
        assert!(!is_strict_loopback_authority("127.0.0.1.evil.com:8083"));
        assert!(!is_strict_loopback_authority("localhost.attacker.org"));
        assert!(!is_strict_loopback_authority("http://127.0.0.1@evil.com:8083"));
        assert!(!is_strict_loopback_authority("http://127.0.0.1:0"));
        assert!(!is_strict_loopback_authority("http://127.0.0.1:99999"));
        assert!(!is_strict_loopback_authority("http://127.0.0.1\\@evil.com"));
        assert!(!is_strict_loopback_authority("192.168.1.10:8083"));
    }

    #[test]
    fn test_enforce_loopback_headers_and_constant_time_eq() {
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static("127.0.0.1:8083"));
        headers.insert(ORIGIN, HeaderValue::from_static("http://localhost:3000"));
        assert!(enforce_loopback_headers(&headers).is_ok());

        headers.insert(ORIGIN, HeaderValue::from_static("https://evil.example"));
        assert_eq!(enforce_loopback_headers(&headers), Err(StatusCode::FORBIDDEN));

        assert!(constant_time_token_eq("secret-v3-tok", "secret-v3-tok"));
        assert!(!constant_time_token_eq("secret-v3-toX", "secret-v3-tok"));
        assert!(!constant_time_token_eq("", ""));
        assert!(!constant_time_token_eq("abc", ""));
    }

    #[test]
    fn test_extract_bearer_or_ws_token() {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer abc123"));
        assert_eq!(
            extract_bearer_or_ws_token(&headers, Some("token=querytok")).as_deref(),
            Some("abc123")
        );
        headers.clear();
        assert_eq!(
            extract_bearer_or_ws_token(&headers, Some("foo=1&token=ws_tok_42")).as_deref(),
            Some("ws_tok_42")
        );
        assert_eq!(extract_bearer_or_ws_token(&headers, Some("foo=1")), None);
    }

    #[test]
    fn test_load_or_create_csprng_token_0600_and_symlink_refusal() {
        let dir = tempfile::tempdir().unwrap();
        let tok_path = dir.path().join("auth").join("token");
        let t1 = load_or_create_csprng_token_0600(&tok_path).unwrap();
        assert_eq!(t1.len(), 64);
        assert!(t1.bytes().all(|b| b.is_ascii_hexdigit()));

        let t2 = load_or_create_csprng_token_0600(&tok_path).unwrap();
        assert_eq!(t1, t2);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&tok_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);

            let link_path = dir.path().join("auth").join("link_tok");
            std::os::unix::fs::symlink(&tok_path, &link_path).unwrap();
            assert!(load_or_create_csprng_token_0600(&link_path).is_err());
        }
    }
}
