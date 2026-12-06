"""Hagibis Microsoft Power Platform & Oracle APEX federated integrations."""

from integrations.power_platform.power_apex_bridge import (
    PowerApexFederationConfig,
    PowerApexFederationOrchestrator,
    TraceSpanRecord,
    build_partition_sync_card,
)
from integrations.power_platform.power_automate_otel_sink import (
    CB_CLOSED,
    CB_HALF_OPEN,
    CB_OPEN,
    CircuitBreaker,
    PowerAutomateConfig,
    PowerAutomateOtelSink,
    build_adaptive_card_v1_5,
    build_power_automate_envelope,
    compute_hmac_sha256_signature,
    verify_hmac_sha256_signature,
)

__all__ = [
    "CB_CLOSED",
    "CB_HALF_OPEN",
    "CB_OPEN",
    "CircuitBreaker",
    "PowerApexFederationConfig",
    "PowerApexFederationOrchestrator",
    "PowerAutomateConfig",
    "PowerAutomateOtelSink",
    "TraceSpanRecord",
    "build_adaptive_card_v1_5",
    "build_partition_sync_card",
    "build_power_automate_envelope",
    "compute_hmac_sha256_signature",
    "verify_hmac_sha256_signature",
]
