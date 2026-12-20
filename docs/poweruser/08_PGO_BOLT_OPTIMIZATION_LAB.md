# Power-User Vol. 8 — Compiler Self-Healing, PGO & BOLT Optimization Lab

Measure before optimizing. Use built-in `hgb-compiler` workflows and `Makefile` targets to validate every speedup.

## 1. AST Compaction & Guarded Healing
```bash
hgb agy compact
hgb agy heal-middleware -- cargo test --offline -p hgb-core --lib ffi_safety::tests
```

## 2. PGO & BOLT Optimization Targets (`Makefile`)
- `make mojo-build` — compiles Mojo kernels into `$(CARGO_TARGET_DIR)/release/`.
- `make pgo-bench` — runs `cargo bench -p hgb-core --bench pgo_workload -- --nocapture`.
- `make bolt` — runs LLVM BOLT post-link layout passes across binaries via `scripts/pgo-bolt-optimize.sh`.
- `make pgo-bolt-dynatune` — pairs thermal-aware hardware governor ramping with PGO + BOLT.

## 3. Measurement Discipline
1. Capture a clean baseline (`hgb-wasm-kernel --bench`, `hgb gpu-bench`, or `pgo-bench`).
2. Keep CPU governor and thermal state consistent across runs (avoid comparing throttled vs. cool runs).
3. Record delta instruction counts, branch misses, and wall-clock latency — revert any optimization that regresses tail latency or inflates binary size without measurable gain.
