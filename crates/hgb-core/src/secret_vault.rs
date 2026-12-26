//! Per-host authenticated secret vault for `~/.hgb/credentials.json` and HMAC keys.
//!
//! Uses only workspace-native crates (`blake3`, `base64`, `hex`, `uuid`, `serde_json`).
//! - Key derivation: `blake3::derive_key` separates encryption and MAC subkeys.
//! - Stream cipher: BLAKE3 keyed XOF over `(enc_key, random 16-byte nonce)`.
//! - Integrity: Encrypt-then-MAC using keyed BLAKE3 with constant-time `Hash::eq`.
//! - Permissions: `0o700` parent directory and `0o600` key/vault files on Unix.
//! - Backward compatibility: legacy plaintext JSON objects are readable and upgraded
//!   to encrypted `hgb_vault_v1` envelopes on the next write.

use std::io::{Read, Write};
use std::path::Path;

use base64::Engine;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{HgbError, Result};

const ENC_DOMAIN: &str = "hgb-secret-vault-v1-enc";
const MAC_DOMAIN: &str = "hgb-secret-vault-v1-mac";
const MAC_TAG_PREFIX: &[u8] = b"hgb-vault-v1|";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultEnvelopeV1 {
    hgb_vault_v1: bool,
    nonce_hex: String,
    ciphertext_b64: String,
    mac_hex: String,
}

fn fill_random_bytes(out: &mut [u8]) {
    #[cfg(unix)]
    {
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            if f.read_exact(out).is_ok() {
                return;
            }
        }
    }
    // Non-Unix / fallback entropy derived from multiple CSPRNG UUIDv4 values
    let mut hasher = blake3::Hasher::new();
    for _ in 0..4 {
        hasher.update(Uuid::new_v4().as_bytes());
    }
    hasher.finalize_xof().fill(out);
}

fn ensure_private_dir(dir: &Path) -> Result<()> {
    if !dir.as_os_str().is_empty() {
        std::fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
    }
    Ok(())
}

fn write_file_atomic_0600(path: &Path, content: &[u8]) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    ensure_private_dir(parent)?;
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("secret");
    let tmp = parent.join(format!(".{}.tmp.{}", fname, Uuid::new_v4().simple()));

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(content)?;
        if let Err(e) = f.sync_all() {
            // Ignore EINVAL (22) / EOPNOTSUPP (95) on vfat filesystems
            if !matches!(e.raw_os_error(), Some(22) | Some(95)) {
                return Err(e);
            }
        }
        drop(f);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(HgbError::Io(e));
    }
    Ok(())
}

/// Loads an existing 32-byte key (raw 32 bytes or 64-char hex) or creates a new random one with `0o600`.
pub fn load_or_create_key_bytes(key_path: &Path) -> Result<[u8; 32]> {
    if key_path.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o600));
        }
        let raw = std::fs::read(key_path)?;
        if raw.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&raw);
            return Ok(key);
        }
        if let Ok(text) = std::str::from_utf8(&raw) {
            let trimmed = text.trim();
            if trimmed.len() == 64 {
                if let Ok(decoded) = hex::decode(trimmed) {
                    if decoded.len() == 32 {
                        let mut key = [0u8; 32];
                        key.copy_from_slice(&decoded);
                        return Ok(key);
                    }
                }
            }
        }
        return Err(HgbError::Security(format!(
            "Invalid secret key file length at {}",
            key_path.display()
        )));
    }

    let mut key = [0u8; 32];
    fill_random_bytes(&mut key);
    let encoded = hex::encode(key);
    write_file_atomic_0600(key_path, encoded.as_bytes())?;
    Ok(key)
}

/// Loads the Cognition Mesh HMAC secret from `HGB_COGNITION_HMAC_SECRET` (>= 32 bytes)
/// or creates/reads a per-host random 32-byte key in `<dir>/hmac_secret.key` (`0o600`).
pub fn load_or_create_host_hmac_secret(dir: &Path) -> Result<Vec<u8>> {
    if let Ok(env_val) = std::env::var("HGB_COGNITION_HMAC_SECRET") {
        let trimmed = env_val.trim();
        if trimmed.len() >= 32 {
            return Ok(trimmed.as_bytes().to_vec());
        }
        if !trimmed.is_empty() {
            return Err(HgbError::Security(
                "HGB_COGNITION_HMAC_SECRET must be at least 32 bytes".into(),
            ));
        }
    }
    Ok(load_or_create_key_bytes(&dir.join("hmac_secret.key"))?.to_vec())
}

fn derive_enc_key(master: &[u8; 32], nonce: &[u8; 16]) -> [u8; 32] {
    let mut ctx = Vec::with_capacity(48);
    ctx.extend_from_slice(master);
    ctx.extend_from_slice(nonce);
    blake3::derive_key(ENC_DOMAIN, &ctx)
}

fn compute_mac(master: &[u8; 32], nonce: &[u8; 16], ciphertext: &[u8]) -> blake3::Hash {
    let mac_key = blake3::derive_key(MAC_DOMAIN, master);
    let mut h = blake3::Hasher::new_keyed(&mac_key);
    h.update(MAC_TAG_PREFIX);
    h.update(nonce);
    h.update(ciphertext);
    h.finalize()
}

/// Encrypts plaintext JSON bytes into an authenticated `hgb_vault_v1` JSON envelope string.
pub fn encrypt_json_bytes(key: &[u8; 32], plaintext: &[u8]) -> Result<String> {
    let mut nonce = [0u8; 16];
    fill_random_bytes(&mut nonce);

    let enc_key = derive_enc_key(key, &nonce);
    let mut keystream = vec![0u8; plaintext.len()];
    blake3::Hasher::new_keyed(&enc_key)
        .update(&nonce)
        .finalize_xof()
        .fill(&mut keystream);

    let ciphertext: Vec<u8> = plaintext
        .iter()
        .zip(keystream.iter())
        .map(|(p, k)| p ^ k)
        .collect();
    let mac = compute_mac(key, &nonce, &ciphertext);

    let env = VaultEnvelopeV1 {
        hgb_vault_v1: true,
        nonce_hex: hex::encode(nonce),
        ciphertext_b64: base64::engine::general_purpose::STANDARD.encode(&ciphertext),
        mac_hex: mac.to_hex().to_string(),
    };
    serde_json::to_string_pretty(&env).map_err(|e| HgbError::Serialization(e.to_string()))
}

/// Attempts to decrypt an `hgb_vault_v1` envelope string.
/// Returns `Ok(None)` if the input is NOT a vault envelope (e.g., legacy plaintext JSON).
/// Returns `Err` if the input claims to be a vault envelope but fails MAC/format verification.
pub fn decrypt_json_bytes(key: &[u8; 32], envelope_str: &str) -> Result<Option<Vec<u8>>> {
    let val: serde_json::Value = match serde_json::from_str(envelope_str) {
        Ok(v) => v,
        Err(_) => return Ok(None),
    };
    if val.get("hgb_vault_v1").and_then(|v| v.as_bool()) != Some(true) {
        return Ok(None);
    }
    let env: VaultEnvelopeV1 = serde_json::from_value(val)
        .map_err(|e| HgbError::Security(format!("Corrupt vault envelope: {e}")))?;
    let nonce_vec = hex::decode(&env.nonce_hex)
        .map_err(|e| HgbError::Security(format!("Invalid vault nonce hex: {e}")))?;
    if nonce_vec.len() != 16 {
        return Err(HgbError::Security("Invalid vault nonce length".into()));
    }
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&nonce_vec);

    let ciphertext = base64::engine::general_purpose::STANDARD
        .decode(&env.ciphertext_b64)
        .map_err(|e| HgbError::Security(format!("Invalid vault ciphertext b64: {e}")))?;
    let mac_bytes = hex::decode(&env.mac_hex)
        .map_err(|e| HgbError::Security(format!("Invalid vault MAC hex: {e}")))?;
    if mac_bytes.len() != 32 {
        return Err(HgbError::Security("Invalid vault MAC length".into()));
    }
    let mut expected_arr = [0u8; 32];
    expected_arr.copy_from_slice(&mac_bytes);
    let expected_hash = blake3::Hash::from(expected_arr);
    let actual_hash = compute_mac(key, &nonce, &ciphertext);
    if actual_hash != expected_hash {
        return Err(HgbError::Security(
            "Vault MAC verification failed (ciphertext or key tampered)".into(),
        ));
    }

    let enc_key = derive_enc_key(key, &nonce);
    let mut keystream = vec![0u8; ciphertext.len()];
    blake3::Hasher::new_keyed(&enc_key)
        .update(&nonce)
        .finalize_xof()
        .fill(&mut keystream);

    let plaintext: Vec<u8> = ciphertext
        .iter()
        .zip(keystream.iter())
        .map(|(c, k)| c ^ k)
        .collect();
    Ok(Some(plaintext))
}

fn vault_key_path_for(secret_file: &Path) -> std::path::PathBuf {
    secret_file
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("vault.key")
}

/// Reads a JSON object map from an encrypted vault file (or legacy plaintext JSON file).
pub fn read_secret_json_map(file_path: &Path) -> Result<serde_json::Map<String, serde_json::Value>> {
    if !file_path.exists() {
        return Ok(serde_json::Map::new());
    }
    let raw = std::fs::read_to_string(file_path)?;
    if raw.trim().is_empty() {
        return Ok(serde_json::Map::new());
    }

    let is_envelope = serde_json::from_str::<serde_json::Value>(&raw)
        .ok()
        .and_then(|v| v.get("hgb_vault_v1").and_then(|b| b.as_bool()))
        == Some(true);

    if is_envelope {
        let key = load_or_create_key_bytes(&vault_key_path_for(file_path))?;
        let plaintext = decrypt_json_bytes(&key, &raw)?
            .ok_or_else(|| HgbError::Security("Missing vault envelope payload".into()))?;
        let val: serde_json::Value = serde_json::from_slice(&plaintext)
            .map_err(|e| HgbError::Serialization(format!("Decrypted vault JSON invalid: {e}")))?;
        return Ok(val.as_object().cloned().unwrap_or_default());
    }

    let val: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| HgbError::Serialization(format!("Plaintext credentials JSON invalid: {e}")))?;
    Ok(val.as_object().cloned().unwrap_or_default())
}

/// Encrypts and atomically writes a JSON object map to `file_path` using `<parent>/vault.key` (`0o600`).
pub fn write_secret_json_map(
    file_path: &Path,
    map: &serde_json::Map<String, serde_json::Value>,
) -> Result<()> {
    let key = load_or_create_key_bytes(&vault_key_path_for(file_path))?;
    let serialized = serde_json::to_vec_pretty(map)
        .map_err(|e| HgbError::Serialization(e.to_string()))?;
    let envelope = encrypt_json_bytes(&key, &serialized)?;
    write_file_atomic_0600(file_path, envelope.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vault_encrypt_decrypt_roundtrip_and_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let cred_file = dir.path().join("credentials.json");
        let mut map = serde_json::Map::new();
        map.insert("openai_api_key".into(), "sk-super-secret-value-12345".into());
        write_secret_json_map(&cred_file, &map).unwrap();

        let raw = std::fs::read_to_string(&cred_file).unwrap();
        assert!(!raw.contains("sk-super-secret-value-12345"));
        assert!(raw.contains("\"hgb_vault_v1\": true"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let key_mode = std::fs::metadata(dir.path().join("vault.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let cred_mode = std::fs::metadata(&cred_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(key_mode, 0o600);
            assert_eq!(cred_mode, 0o600);
        }

        let loaded = read_secret_json_map(&cred_file).unwrap();
        assert_eq!(
            loaded.get("openai_api_key").and_then(|v| v.as_str()),
            Some("sk-super-secret-value-12345")
        );
    }

    #[test]
    fn test_vault_tampered_ciphertext_fails_mac() {
        let dir = tempfile::tempdir().unwrap();
        let cred_file = dir.path().join("credentials.json");
        let mut map = serde_json::Map::new();
        map.insert("gemini_api_key".into(), "AIzaTestKeySecret".into());
        write_secret_json_map(&cred_file, &map).unwrap();

        let raw = std::fs::read_to_string(&cred_file).unwrap();
        let mut val: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let ct = val["ciphertext_b64"].as_str().unwrap().to_string();
        let mut decoded = base64::engine::general_purpose::STANDARD.decode(&ct).unwrap();
        decoded[0] ^= 0x01;
        val["ciphertext_b64"] =
            serde_json::Value::String(base64::engine::general_purpose::STANDARD.encode(decoded));
        std::fs::write(&cred_file, serde_json::to_string_pretty(&val).unwrap()).unwrap();

        let err = read_secret_json_map(&cred_file).unwrap_err();
        assert!(err.to_string().contains("MAC verification failed"));
    }

    #[test]
    fn test_vault_reads_legacy_plaintext_and_upgrades_on_write() {
        let dir = tempfile::tempdir().unwrap();
        let cred_file = dir.path().join("credentials.json");
        std::fs::write(&cred_file, r#"{"anthropic_api_key":"sk-ant-legacy-999"}"#).unwrap();

        let loaded = read_secret_json_map(&cred_file).unwrap();
        assert_eq!(
            loaded.get("anthropic_api_key").and_then(|v| v.as_str()),
            Some("sk-ant-legacy-999")
        );

        write_secret_json_map(&cred_file, &loaded).unwrap();
        let raw_after = std::fs::read_to_string(&cred_file).unwrap();
        assert!(!raw_after.contains("sk-ant-legacy-999"));
        assert!(raw_after.contains("\"hgb_vault_v1\": true"));
    }

    #[test]
    fn test_load_or_create_host_hmac_secret_persists_0600() {
        let dir = tempfile::tempdir().unwrap();
        std::env::remove_var("HGB_COGNITION_HMAC_SECRET");
        let s1 = load_or_create_host_hmac_secret(dir.path()).unwrap();
        assert_eq!(s1.len(), 32);
        let s2 = load_or_create_host_hmac_secret(dir.path()).unwrap();
        assert_eq!(s1, s2);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join("hmac_secret.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
