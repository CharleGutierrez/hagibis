# Power-User Vol. 7 — Multi-Node Mesh, Quorum & Swarm Topology Manual

Operate Hagibis beyond a single workstation using `hgb-mesh`, `0.0.0.0:8970`, Raft quorum checks, and vector-clock causal ordering.

## 1. Listener Separation Policy
- **Keep Loopback-Only:** Cockpit PWA (`127.0.0.1:8998`), HUD WebSocket (`127.0.0.1:8084`), Enterprise Control Plane (`127.0.0.1:8085`).
- **Mesh/Swarm Listener:** `0.0.0.0:8970` (`DEFAULT_P2P_MCP_PORT`). Protect cross-host traffic with TLS 1.3 mTLS (`build_mtls_ssl_context()`) and host firewall rules allowing only trusted peer IPs.

## 2. Distributed Consensus Guarantees
- **Causal Ordering:** Vector clocks in `crates/hgb-mesh` and `integrations/enterprise_bus.py` detect concurrent conflicting state updates.
- **Quorum Checks:** Lightweight Raft quorum prevents split-brain writes during edge partitions.
- **Offline Buffering:** Disconnected nodes spool events locally in `PersistentTransactionalOutbox` and resync idempotently using `idempotency_key` upon reconnection.

## 3. Partition Recovery Checklist
1. Verify peer reachability and confirm `ss -tlnp | grep 8970` shows primary `hgbd`.
2. Capture `python3 scripts/hgb_forensics_bundle.py --out /tmp/mesh_recovery.json`.
3. Drain leased outbox queues in order using `claim_due_batch()` and inspect `dead_letter_count()` for poisoned payloads.
4. Confirm `BusAtomicStateStore.verify_chain()` reports `ok: True`.
