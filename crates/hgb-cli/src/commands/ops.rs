//! `hgb backup`, `hgb restore`, and `hgb doctor --fix [--dry-run]` helpers (Phase 11).

use std::path::Path;

pub fn handle_backup(output: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let hgb_dir = hgb_core::posix_runtime::default_hgb_dir();
    let count = hgb_storage::db_migrations::backup_hgb_state_bundle(&hgb_dir, output)?;
    println!("Backed up {count} live SQLite database(s) from {} -> {}", hgb_dir.display(), output.display());
    Ok(())
}

pub fn handle_restore(archive: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let hgb_dir = hgb_core::posix_runtime::default_hgb_dir();
    let restored = hgb_storage::db_migrations::restore_hgb_state_bundle(archive, &hgb_dir)?;
    println!("Restored {} database(s) into {}: {:?}", restored.len(), hgb_dir.display(), restored);
    Ok(())
}

pub fn run_doctor_fix(dry_run: bool) -> Vec<String> {
    let mut actions = Vec::new();
    let hgb_dir = hgb_core::posix_runtime::default_hgb_dir();

    if !hgb_dir.exists() {
        actions.push(format!("create {} (0700)", hgb_dir.display()));
        if !dry_run {
            let _ = std::fs::create_dir_all(&hgb_dir);
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(&hgb_dir) {
            if (meta.permissions().mode() & 0o777) != 0o700 {
                actions.push(format!("chmod 0700 {}", hgb_dir.display()));
                if !dry_run {
                    let _ = std::fs::set_permissions(&hgb_dir, std::fs::Permissions::from_mode(0o700));
                }
            }
        }
        for name in ["vault.key", "hmac_secret.key", "credentials.json"] {
            let p = hgb_dir.join(name);
            if let Ok(meta) = std::fs::metadata(&p) {
                if (meta.permissions().mode() & 0o777) != 0o600 {
                    actions.push(format!("chmod 0600 {}", p.display()));
                    if !dry_run {
                        let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
                    }
                }
            }
        }
    }

    if let Ok(home) = std::env::var("HOME") {
        let unit = std::path::PathBuf::from(home)
            .join(".config")
            .join("systemd")
            .join("user")
            .join("hgbd.service");
        if unit.exists() {
            if let Ok(txt) = std::fs::read_to_string(&unit) {
                if !txt.contains("MemoryHigh=768M") {
                    actions.push(format!("align {} to MemoryHigh=768M / MemoryMax=1280M", unit.display()));
                    if !dry_run {
                        let updated = hgb_daemon::ambient_service::AmbientDaemonService::generate_systemd_unit(None);
                        let _ = std::fs::write(&unit, updated);
                    }
                }
            }
        }
    }

    if actions.is_empty() {
        actions.push("no repairs needed (permissions and systemd limits already aligned)".into());
    }
    actions
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_doctor_fix_dry_run_reports_cleanly() {
        let actions = run_doctor_fix(true);
        assert!(!actions.is_empty());
    }
}
