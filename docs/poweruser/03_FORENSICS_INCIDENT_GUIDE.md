# Power-User Vol. 3 — Diagnostic & Incident Forensics Bundle Guide

Collect one reproducible, read-only incident snapshot before touching any running daemon.

## 1. Capture a Complete Forensics Snapshot
```bash
PYTHONDONTWRITEBYTECODE=1 python3 scripts/hgb_forensics_bundle.py \
  --journal-lines 40 --out /tmp/hgb_incident.json --markdown
```

## 2. What the Bundle Captures Automatically
- Host, kernel version, UTC timestamp, and live git `HEAD`.
- Size and SHA-256 of `~/.cargo/bin/{hgb,hgbd,hgb-otel,hgb-wasm-kernel}`.
- User systemd unit & timer states (`hgbd.service`, `hgb-otel-sink.service`, `hagibis.service`, `hgb-build-hygiene.timer`, `hgb-governor-loop.timer`).
- TCP reachability of `127.0.0.1:{8084,8085,8998}` and `127.0.0.1:8970`.
- Active `/proc/<pid>/maps` inspection flagging any `(deleted)` `libhgb_mojo*.so` mappings.
- Live `verify_cross_runtime_parity()` verdict across eBPF, Firecracker, Wasm kernel, and `plugins/wasm/`.
- Recent `hgbd.service` journal tail.

## 3. Add Database Integrity Checks (When Debugging Outboxes or Bus)
```python
from pathlib import Path
from integrations.enterprise_bus import BusAtomicStateStore
from integrations.resilient_outbox import PersistentTransactionalOutbox

ob = PersistentTransactionalOutbox(Path("/path/to/outbox.db"), strict_acid=True)
print("Outbox log integrity:", ob.verify_event_log_integrity())
ob.close()

store = BusAtomicStateStore(Path("/path/to/bus_ledger.db"))
print("Bus hash chain:", store.verify_chain())
store.close()
```
