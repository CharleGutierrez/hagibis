//! Live integration test exercising the real optional Blood `0.0.28` toolchain
//! against `tests/fixtures/blood_sample`.
//!
//! When `blood` is not installed on the host, this test logs a skip notice and
//! returns cleanly so CI and local test runs stay green without external binaries.

use std::path::PathBuf;

use hgb_compiler::{
    BloodDiagnosticSeverity, BloodEffect, BloodToolchain, CliBloodToolchain,
};

fn blood_sample_fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/blood_sample")
}

#[test]
fn test_blood_live_toolchain_against_sample_fixture() {
    let toolchain = CliBloodToolchain::default();
    let status = toolchain.detect();
    if !status.available {
        eprintln!(
            "SKIP blood_live_integration: optional `blood` binary not installed ({})",
            status.message
        );
        return;
    }

    let fixture_dir = blood_sample_fixture_dir();
    assert!(
        fixture_dir.is_dir(),
        "expected blood_sample fixture directory at '{}'",
        fixture_dir.display()
    );
    let main_file = fixture_dir.join("main.blood");
    assert!(
        main_file.is_file(),
        "expected blood_sample/main.blood at '{}'",
        main_file.display()
    );

    // 1. Real `blood check`
    let check_res = toolchain.check(&fixture_dir);
    assert!(
        check_res.available && check_res.ok,
        "blood check failed on '{}': diagnostics={:?}",
        fixture_dir.display(),
        check_res.diagnostics
    );

    // 2. Real `blood lint` (must succeed with zero error-severity findings)
    let lint_res = toolchain.lint(&fixture_dir);
    assert!(
        lint_res.available,
        "expected blood lint to report available=true"
    );
    let lint_errors: Vec<_> = lint_res
        .diagnostics
        .iter()
        .filter(|d| d.severity == BloodDiagnosticSeverity::Error)
        .collect();
    assert!(
        lint_errors.is_empty(),
        "blood lint reported error-severity findings: {lint_errors:?}"
    );

    // 3. Real `blood test`
    let test_res = toolchain.test(&fixture_dir);
    assert!(
        test_res.available && test_res.ok && test_res.passed >= 1 && test_res.failed == 0,
        "blood test failed on '{}': passed={}, failed={}, counterexamples={:?}",
        fixture_dir.display(),
        test_res.passed,
        test_res.failed,
        test_res.counterexamples
    );

    // 4. Real `blood map --sig --json`
    let sig_map = toolchain.inspect_signatures(&fixture_dir);
    assert!(
        sig_map.available && sig_map.ok && !sig_map.signatures.is_empty(),
        "blood map --sig --json failed on '{}': error={:?}, sig_count={}",
        fixture_dir.display(),
        sig_map.error,
        sig_map.signatures.len()
    );
    assert!(
        sig_map.combined_effects.contains(&BloodEffect::Io),
        "expected combined_effects to contain Io (from std.sys.Stdio), got {:?}",
        sig_map.combined_effects
    );
    assert!(
        sig_map.combined_effects.contains(&BloodEffect::FsRead)
            && sig_map.combined_effects.contains(&BloodEffect::FsWrite),
        "expected combined_effects to contain FsRead & FsWrite (from std.sys.Fs), got {:?}",
        sig_map.combined_effects
    );

    // 5. Authoritative merged static + compiler effect extraction on main.blood
    let auth_report = toolchain
        .extract_effects_authoritative(&main_file)
        .unwrap_or_else(|| {
            panic!(
                "expected authoritative effect report for '{}'",
                main_file.display()
            )
        });
    assert!(
        !auth_report.is_pure(),
        "expected blood_sample/main.blood effect report to be non-pure"
    );
    assert!(
        auth_report.extracted_effects.contains(&BloodEffect::FsRead),
        "expected authoritative report to contain FsRead, got {:?}",
        auth_report.extracted_effects
    );
    assert!(
        auth_report.extracted_effects.contains(&BloodEffect::FsWrite),
        "expected authoritative report to contain FsWrite, got {:?}",
        auth_report.extracted_effects
    );
    assert!(
        auth_report.extracted_effects.contains(&BloodEffect::Io),
        "expected authoritative report to contain Io, got {:?}",
        auth_report.extracted_effects
    );
}
