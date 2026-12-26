//! Sovereign Apex Governance enterprise context header mappers for
//! Office 365, ERP, Oracle APEX, OSS Office, and resilient offline outbox flows.

use std::collections::{BTreeMap, HashMap};

use hgb_core::apex_governance::{EnterpriseBusSource, EnterpriseContextHeader};

use crate::oss_traits::OssLoadRequest;
use crate::types::{OfficeBridgeError, OfficeResult, OfficeSyncCommand};

/// Maps an `OfficeSyncCommand` into a validated `EnterpriseContextHeader`.
pub fn context_from_office_command(
    cmd: &OfficeSyncCommand,
    trace_id: &str,
    correlation_id: &str,
) -> OfficeResult<EnterpriseContextHeader> {
    let mut extra = BTreeMap::new();
    extra.insert("document_id".into(), cmd.document_id.clone());
    extra.insert("app".into(), format!("{:?}", cmd.app));
    extra.insert("surface".into(), format!("{:?}", cmd.surface));
    extra.insert(
        "schema_id".into(),
        "hagibis:office365@0.2.0/office-sync-command".into(),
    );
    let hdr = EnterpriseContextHeader {
        trace_id: trace_id.to_string(),
        correlation_id: correlation_id.to_string(),
        tenant_id: cmd.tenant_id.clone(),
        source_bus: EnterpriseBusSource::Office365,
        schema_version: "0.2.0".into(),
        extra_metadata: extra,
    };
    hdr.validate()
        .map_err(|e| OfficeBridgeError::WitValidation(e.to_string()))?;
    Ok(hdr)
}

/// Maps an `OssLoadRequest` into a validated `EnterpriseContextHeader`.
pub fn context_from_oss_request(req: &OssLoadRequest) -> OfficeResult<EnterpriseContextHeader> {
    let tenant_id = req
        .metadata
        .get("tenant_id")
        .cloned()
        .unwrap_or_else(|| "default".into());
    let correlation_id = req
        .metadata
        .get("correlation_id")
        .cloned()
        .unwrap_or_else(|| format!("oss-{}", req.document_id));
    let trace_id = req
        .metadata
        .get("trace_id")
        .cloned()
        .unwrap_or_else(|| correlation_id.clone());
    let source_bus = req
        .metadata
        .get("bus_source")
        .and_then(|s| EnterpriseBusSource::from_str_key(s))
        .unwrap_or(EnterpriseBusSource::WasmOutbox);
    let schema_id = req
        .metadata
        .get("schema_id")
        .cloned()
        .unwrap_or_else(|| format!("hagibis:oss-office@0.2.0/{}", req.software.canonical_id()));
    let mut extra = BTreeMap::new();
    extra.insert("schema_id".into(), schema_id);
    extra.insert("document_id".into(), req.document_id.clone());
    let hdr = EnterpriseContextHeader {
        trace_id,
        correlation_id,
        tenant_id,
        source_bus,
        schema_version: "0.2.0".into(),
        extra_metadata: extra,
    };
    hdr.validate()
        .map_err(|e| OfficeBridgeError::WitValidation(e.to_string()))?;
    Ok(hdr)
}

/// Extracts and validates an `EnterpriseContextHeader` from HTTP/webhook headers
/// emitted by ERP connectors, Microsoft Office 365 / Power Automate, or Oracle APEX.
pub fn context_from_enterprise_headers(
    headers: &HashMap<String, String>,
) -> OfficeResult<EnterpriseContextHeader> {
    let lower: HashMap<String, &str> = headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.trim()))
        .collect();
    let pick = |keys: &[&str]| -> Option<String> {
        keys.iter()
            .find_map(|k| lower.get(*k).copied().filter(|v| !v.is_empty()))
            .map(str::to_string)
    };

    let source_bus = if let Some(raw) = pick(&["x-hgb-bus-source"]) {
        EnterpriseBusSource::from_str_key(&raw).unwrap_or(EnterpriseBusSource::Office365)
    } else if lower.contains_key("x-oracle-apex-workspace") || lower.contains_key("apex-app-id") {
        EnterpriseBusSource::OracleApex
    } else if lower.contains_key("x-erp-system") {
        EnterpriseBusSource::Erp
    } else {
        EnterpriseBusSource::Office365
    };

    let tenant_id = pick(&[
        "x-hgb-tenant-id",
        "x-ms-tenant-id",
        "x-oracle-apex-workspace",
    ])
    .ok_or_else(|| {
        OfficeBridgeError::WitValidation("missing tenant header (x-hgb-tenant-id)".into())
    })?;
    let correlation_id = pick(&[
        "x-hgb-correlation-id",
        "client-request-id",
        "traceparent",
    ])
    .ok_or_else(|| {
        OfficeBridgeError::WitValidation("missing correlation header (x-hgb-correlation-id)".into())
    })?;
    let trace_id = pick(&["x-hgb-trace-id", "traceparent"]).unwrap_or_else(|| correlation_id.clone());
    let schema_id = pick(&["x-hgb-schema-id"]).unwrap_or_else(|| match source_bus {
        EnterpriseBusSource::OracleApex => "oracle:apex/ords-v1".into(),
        EnterpriseBusSource::Erp => "erp:event/v1".into(),
        _ => "hagibis:office365@0.2.0/event".into(),
    });

    let mut extra = BTreeMap::new();
    extra.insert("schema_id".into(), schema_id);
    if let Some(app_id) = pick(&["apex-app-id"]) {
        extra.insert("apex_app_id".into(), app_id);
    }
    if let Some(erp_sys) = pick(&["x-erp-system"]) {
        extra.insert("erp_system".into(), erp_sys);
    }

    let hdr = EnterpriseContextHeader {
        trace_id,
        correlation_id,
        tenant_id,
        source_bus,
        schema_version: "1.0".into(),
        extra_metadata: extra,
    };
    hdr.validate()
        .map_err(|e| OfficeBridgeError::WitValidation(e.to_string()))?;
    Ok(hdr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{EditSurface, OfficeApp};

    fn sample_cmd(tenant: &str) -> OfficeSyncCommand {
        OfficeSyncCommand {
            document_id: "doc-1".into(),
            app: OfficeApp::Word,
            surface: EditSurface::DesktopHandler,
            content: "quarterly report".into(),
            base_etag: String::new(),
            author: "alice".into(),
            conflict_policy: crate::types::ConflictPolicy::default(),
            tenant_id: tenant.into(),
            item_id: Some("item-1".into()),
            drive_id: None,
            title: Some("Q4.docx".into()),
        }
    }

    #[test]
    fn test_office_oracle_and_erp_header_mapping() {
        let cmd = sample_cmd("tenant-acme");
        let octx = context_from_office_command(&cmd, "tr-1", "corr-1").unwrap();
        assert_eq!(octx.source_bus, EnterpriseBusSource::Office365);
        assert_eq!(octx.tenant_id, "tenant-acme");

        let mut apex_hdrs = HashMap::new();
        apex_hdrs.insert("X-Oracle-Apex-Workspace".into(), "ACME_FIN".into());
        apex_hdrs.insert("X-Hgb-Correlation-Id".into(), "apex-corr-99".into());
        apex_hdrs.insert("Apex-App-Id".into(), "104".into());
        let actx = context_from_enterprise_headers(&apex_hdrs).unwrap();
        assert_eq!(actx.source_bus, EnterpriseBusSource::OracleApex);
        assert_eq!(actx.tenant_id, "ACME_FIN");
        assert_eq!(actx.extra_metadata.get("apex_app_id").map(String::as_str), Some("104"));

        let mut erp_hdrs = HashMap::new();
        erp_hdrs.insert("X-Erp-System".into(), "sap-s4".into());
        erp_hdrs.insert("X-Hgb-Tenant-Id".into(), "erp-ten-1".into());
        erp_hdrs.insert("X-Hgb-Correlation-Id".into(), "erp-corr-7".into());
        let ectx = context_from_enterprise_headers(&erp_hdrs).unwrap();
        assert_eq!(ectx.source_bus, EnterpriseBusSource::Erp);
        assert_eq!(ectx.tenant_id, "erp-ten-1");
    }

    #[test]
    fn test_offline_queue_preserves_and_cleans_enterprise_context() {
        let dir = tempfile::tempdir().unwrap();
        let queue = crate::resilience_queue::OfficeResilienceQueue::open(dir.path(), "apex_test").unwrap();
        let cmd = sample_cmd("tenant-acme");
        let ctx = context_from_office_command(&cmd, "tr-off-1", "corr-off-1").unwrap();
        let queued = queue.enqueue_with_context(&cmd, &ctx, "simulated dropout").unwrap();
        let looked = queue.lookup_context(&queued.op_id).unwrap().expect("context persisted");
        assert_eq!(looked.tenant_id, "tenant-acme");
        assert_eq!(looked.correlation_id, "corr-off-1");
        assert_eq!(looked.trace_id, "tr-off-1");

        queue.mark_replayed(&queued.op_id).unwrap();
        assert!(queue.lookup_context(&queued.op_id).unwrap().is_none());
    }
}
