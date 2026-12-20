# Hagibis v2.0.0 — Build-From-Scratch Developer Extension Guides

Three hands-on mini-projects taking you from *reading* Hagibis v2.0.0 to *extending* it cleanly.

---

## Project 1 — Add a Capability-Bounded Wasm Plugin (`plugins/wasm/`)

**Goal:** Create a minimal `adder` plugin complying with `deploy/policy/unified_sandbox_policy.toml`.

1. **WAT module (`adder.wat`):**
   ```wat
   (module
     (memory (export "memory") 1)
     (func (export "add_i32") (param $a i32) (param $b i32) (result i32)
       local.get $a
       local.get $b
       i32.add))
   ```
2. **WIT contract (`adder.wit`):**
   ```wit
   package hagibis:adder@2.0.0;
   world adder-plugin {
     export add-i32: func(a: s32, b: s32) -> s32;
   }
   ```
3. **Capability manifest (`adder.capabilities.json`):**
   ```json
   {
     "allowed_read_paths": [],
     "allowed_write_paths": [],
     "allowed_network_hosts": [],
     "fuel_limit": 500000,
     "max_memory_bytes": 1048576
   }
   ```
4. **Verify against unified policy:**
   ```bash
   PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 -c "
   from integrations.unified_sandbox_policy import verify_cross_runtime_parity
   r = verify_cross_runtime_parity()
   assert r.ok and r.plugins_ok, r.violations
   print('OK — plugins checked:', r.plugins_checked)
   "
   ```
   *(Never add `169.254.*` hosts or exceed `max_memory_bytes = 268435456` / `fuel_limit = 10000000`.)*

---

## Project 2 — Build a Resilient Enterprise Connector Using Shared Singletons

**Goal:** Wire a new downstream connector so it automatically inherits shared circuit breakers, jittered retries, ACID outbox persistence, and lease safety.

```python
from __future__ import annotations
from typing import Any, Callable, Dict
from integrations.resilience import get_shared_circuit_breaker, get_shared_retry_policy
from integrations.resilient_outbox import get_shared_outbox

class InventorySyncConnector:
    def __init__(self, namespace: str = "inventory_sync") -> None:
        self.namespace = namespace
        self.circuit = get_shared_circuit_breaker(namespace, failure_threshold=3, recovery_timeout_secs=15.0)
        self.retry = get_shared_retry_policy(namespace, max_attempts=3, base_delay_ms=50.0, max_delay_ms=2000.0)
        self.outbox = get_shared_outbox(namespace, strict_acid=True)

    def submit(self, entity_id: str, payload: Dict[str, Any], sender: Callable[[Dict[str, Any]], Dict[str, Any]]) -> Dict[str, Any]:
        allowed, state = self.circuit.allow_request()
        if not allowed:
            rec = self.outbox.enqueue(f"inv:{entity_id}", self.namespace, "upsert", entity_id, payload)
            return {"queued": True, "op_id": rec.op_id, "circuit": state}
        try:
            resp = sender(payload)
            self.circuit.record_success()
            return {"queued": False, "response": resp}
        except Exception as exc:
            self.circuit.record_failure(exc)
            rec = self.outbox.enqueue(f"inv:{entity_id}", self.namespace, "upsert", entity_id, payload, reason=str(exc))
            return {"queued": True, "op_id": rec.op_id, "error": str(exc)}
```

- **Key Guarantee:** Re-use `get_shared_circuit_breaker(namespace)` across every module talking to the same vendor so outages trip once process-wide.

---

## Project 3 — Add a Zero-Trust MCP Tool Handler

**Goal:** Guard any custom tool handler with policy-digest verification, HMAC-SHA256 payload authentication, replay nonce protection, and capability tokens.

```python
from pathlib import Path
from typing import Any, Dict, Mapping
from integrations.zero_trust_mcp import NonceReplayGuard, verify_mcp_invocation_zero_trust

POLICY_PATH = Path("deploy/policy/unified_sandbox_policy.toml")
_REPLAY_GUARD = NonceReplayGuard(max_entries=4096)

def handle_custom_tool(tool_name: str, arguments: Mapping[str, Any], *, secret: bytes, strict: bool = True) -> Dict[str, Any]:
    verify_mcp_invocation_zero_trust(
        tool_name=tool_name,
        arguments=arguments,
        policy_path=POLICY_PATH,
        secret=secret,
        strict=strict,
        replay_guard=_REPLAY_GUARD,
    )
    return {"ok": True, "tool": tool_name, "result": "executed safely"}
```

- **Production Tip:** Pair with `build_mtls_ssl_context(ca_cert_path=..., cert_path=..., key_path=..., server_side=True)` for TLS 1.3 mutual authentication over network sockets.
