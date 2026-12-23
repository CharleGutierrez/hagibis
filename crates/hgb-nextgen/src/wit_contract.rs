//! WASI 0.2 Component Model WIT Contract Verification for `hgb-nextgen`.

use std::path::Path;

use serde::{Deserialize, Serialize};
use wit_parser::{Resolve, SizeAlign, UnresolvedPackage, WorldItem};

/// Embedded WASI 0.2 WIT schema for `hgb-nextgen` Cockpit & MCP Bridge.
pub const NEXTGEN_COCKPIT_WIT_SOURCE: &str = include_str!("../wit/nextgen-cockpit.wit");

/// Validation summary produced by resolving a WASI 0.2 WIT contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NextgenWitValidationReport {
    pub package_name: String,
    pub world_name: String,
    pub interfaces: Vec<String>,
    pub world_exports: Vec<String>,
    pub exported_functions: usize,
    pub resolved_types: usize,
}

/// Validates the embedded `hagibis:nextgen@0.2.0` WASI 0.2 WIT schema using `wit-parser`.
pub fn validate_nextgen_wit_contract() -> std::result::Result<NextgenWitValidationReport, String> {
    validate_wit_source("nextgen-cockpit.wit", NEXTGEN_COCKPIT_WIT_SOURCE)
}

/// Validates any WIT schema source string with `wit_parser::Resolve` and `SizeAlign`.
pub fn validate_wit_source(
    filename: &str,
    wit_source: &str,
) -> std::result::Result<NextgenWitValidationReport, String> {
    let unresolved = UnresolvedPackage::parse(Path::new(filename), wit_source)
        .map_err(|e| format!("WIT parse error ({}): {:?}", filename, e))?;
    let mut resolve = Resolve::new();
    let pkg_id = resolve
        .push(unresolved)
        .map_err(|e| format!("WIT resolve error ({}): {:?}", filename, e))?;

    let mut sizes = SizeAlign::default();
    sizes.fill(&resolve);

    let pkg = &resolve.packages[pkg_id];
    let package_name = format!("{}", pkg.name);
    let mut interfaces: Vec<String> = pkg.interfaces.keys().cloned().collect();
    interfaces.sort();

    let mut exported_functions = 0usize;
    for &iface_id in pkg.interfaces.values() {
        exported_functions += resolve.interfaces[iface_id].functions.len();
    }

    let mut world_name = String::new();
    let mut world_exports = Vec::new();
    if let Some((wname, &wid)) = pkg.worlds.iter().next() {
        world_name = wname.clone();
        for (ekey, item) in &resolve.worlds[wid].exports {
            if matches!(item, WorldItem::Interface(_)) {
                let name = match ekey {
                    wit_parser::WorldKey::Name(n) => n.clone(),
                    wit_parser::WorldKey::Interface(id) => resolve.interfaces[*id]
                        .name
                        .clone()
                        .unwrap_or_else(|| format!("{:?}", ekey)),
                };
                world_exports.push(name);
            }
        }
        world_exports.sort();
    }

    Ok(NextgenWitValidationReport {
        package_name,
        world_name,
        interfaces,
        world_exports,
        exported_functions,
        resolved_types: resolve.types.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nextgen_wasi_0_2_wit_contract_resolves() {
        let report = validate_nextgen_wit_contract().expect("nextgen WIT contract must resolve");
        assert_eq!(report.package_name, "hagibis:nextgen@0.2.0");
        assert_eq!(report.world_name, "nextgen-cockpit-runtime");
        assert_eq!(
            report.interfaces,
            vec![
                "cockpit-telemetry",
                "ebpf-safety-plane",
                "mcp-tool-bridge",
                "otel-hardware-correlator",
                "self-healing-dispatch",
                "wasm-component-hotswap",
            ]
        );
        assert_eq!(report.world_exports, report.interfaces);
        assert_eq!(report.exported_functions, 14);
    }

    #[test]
    fn test_workspace_wit_contracts_wasi_0_2_parse() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let checks = [
            ("wit/component-model.wit", "hagibis:component-model@0.2.0"),
            (
                "crates/hgb-wasm-kernel/wit/component-model.wit",
                "hagibis:component-model@0.2.0",
            ),
            (
                "crates/hgb-wasm-kernel/wit/wasi-nn.wit",
                "wasi:nn@0.2.0",
            ),
            (
                "crates/hgb-wasm-kernel/wit/hagibis-kernel.wit",
                "hagibis:kernel@0.2.0",
            ),
            (
                "crates/hgb-wasm-kernel/wit/hagibis-skills.wit",
                "hagibis:skills@0.3.0",
            ),
            (
                "crates/hgb-office-bridge/wit/office365-bridge.wit",
                "hagibis:office365@0.2.0",
            ),
            (
                "crates/hgb-office-bridge/wit/oss-office-parsers.wit",
                "hagibis:oss-office@0.2.0",
            ),
            (
                "crates/hgb-nextgen/wit/nextgen-cockpit.wit",
                "hagibis:nextgen@0.2.0",
            ),
            (
                "wit/canonical_abi_shm_views.wit",
                "hagibis:wasm-kernel@0.2.0",
            ),
            (
                "wit/dual-sandbox.wit",
                "hagibis:dual-sandbox@0.2.0",
            ),
        ];
        for (rel, expected_pkg) in checks {
            let full = root.join(rel);
            let src = std::fs::read_to_string(&full)
                .unwrap_or_else(|e| panic!("Failed reading {}: {}", full.display(), e));
            let rep = validate_wit_source(rel, &src)
                .unwrap_or_else(|e| panic!("WIT validation failed for {}: {}", rel, e));
            assert_eq!(rep.package_name, expected_pkg);
        }
    }
}
