"""Hagibis Microsoft Office 365 Web & Desktop Integration Package."""

from integrations.office365.desktop_launcher import (
    DesktopLaunchReceipt,
    DesktopProtocolLauncher,
    build_office_protocol_uri,
    parse_office_protocol_uri,
)
from integrations.office365.office_graph_client import (
    ConflictPolicy,
    EditSurface,
    GraphConflictError,
    GraphNetworkDropoutError,
    OfficeApp,
    OfficeDocumentRef,
    OfficeGraphClient,
    OfficeGraphConfig,
    OfficeJsCommand,
    compute_incremental_diff,
    resolve_document_conflict,
)
from integrations.office365.office_sync_service import (
    Office365SyncService,
    OfficeSyncConfig,
    OfficeSyncResult,
)
from integrations.office365.offline_resilience import (
    OfficeOfflineResilienceQueue,
    QueuedOfficeMutation,
    ReplaySummary,
    SpscMmapRingSpool,
)

__all__ = [
    "ConflictPolicy",
    "DesktopLaunchReceipt",
    "DesktopProtocolLauncher",
    "EditSurface",
    "GraphConflictError",
    "GraphNetworkDropoutError",
    "Office365SyncService",
    "OfficeApp",
    "OfficeDocumentRef",
    "OfficeGraphClient",
    "OfficeGraphConfig",
    "OfficeJsCommand",
    "OfficeOfflineResilienceQueue",
    "OfficeSyncConfig",
    "OfficeSyncResult",
    "QueuedOfficeMutation",
    "ReplaySummary",
    "SpscMmapRingSpool",
    "build_office_protocol_uri",
    "compute_incremental_diff",
    "parse_office_protocol_uri",
    "resolve_document_conflict",
]
