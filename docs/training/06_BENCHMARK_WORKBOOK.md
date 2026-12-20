# Hagibis v2.0.0 — Performance Benchmarking & Profiling Workbook

Hands-on worksheets for capturing real baselines, measuring changes, and catching regressions.

---

## Worksheet 1 — Wasm SIMD & GPU Kernel Baselines
Record your machine's baseline numbers:

| Command | Metric | Baseline Run 1 | Run 2 (After Change) | Delta |
| :--- | :--- | :--- | :--- | :--- |
| `hgb-wasm-kernel --simd-test` | Pass / Fail | __________ | __________ | _____ |
| `hgb-wasm-kernel --bench` | Throughput / ms | __________ | __________ | _____ |
| `hgb gpu-bench` | GFLOPS / backend | __________ | __________ | _____ |

---

## Worksheet 2 — `MmapTelemetryRingStager` Staging Throughput
Run locally and record how many events/sec stage without touching external USB storage:

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 - <<'PY'
import tempfile, time
from pathlib import Path
from integrations.telemetry.otel_hardware_collector import MmapTelemetryRingStager

N = 2000
with tempfile.TemporaryDirectory(prefix="hgb_bench_") as tmp:
    stager = MmapTelemetryRingStager(ring_path=Path(tmp) / "bench.mmap", capacity_bytes=1_048_576)
    t0 = time.perf_counter()
    ok = sum(1 for i in range(N) if stager.stage({"seq": i, "temp_c": 52.0, "load": 0.4}))
    dt = time.perf_counter() - t0
    drained = len(stager.drain(max_records=N))
    stager.close()
    print(f"Staged {ok}/{N} in {dt*1000:.2f} ms ({ok/dt:,.0f} rec/s); drained={drained}")
PY
```

---

## Worksheet 3 — Verification Latency Budget
- Measure `python3 scripts/workshop_check.py --run-tests` wall-clock time (`time PYTHONDONTWRITEBYTECODE=1 python3 scripts/workshop_check.py --run-tests`).
- **Rule of Thumb:** Fast Python verification stays under **5 seconds**; `cargo test --lib` stays in the seconds-to-minutes range; reserve full `lto="fat"` release builds for final installs.
