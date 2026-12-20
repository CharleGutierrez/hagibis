# Power-User Vol. 6 — Custom Mojo 1.2.0 PID Tuning & Kernel Authoring Lab

Tune thermal/power control loops in `mojo/governance/pid_adaptive_governor.mojo` safely without introducing windup or library shadowing.

## 1. Key Controller Parameters
| Parameter | Role | Tuning Guidance |
| :--- | :--- | :--- |
| `kp` | Proportional response | Raise gently for faster ramp; too high causes oscillation |
| `ki` | Integral steady-state correction | Pair with anti-windup clamping so bursts do not saturate |
| `kd` | Derivative damping | Always filter with `deriv_tau_s` to suppress sensor noise |
| `thermal_hyst_c` | Hysteresis band | Prevent rapid throttle flapping around threshold temperatures |

## 2. Rebuild & Separate C vs. Mojo Libraries Permanently
```bash
# Hardened C companion library (never clobbers Mojo's .so)
HGB_MOJO_C_LIB_NAME=libhgb_mojo_governor_c.so bash scripts/build-mojo-c-hardened.sh

# Mojo 1.2.0 adaptive governor shared library (all 33 symbols + hgb_mojo_pid_stage_telemetry_sample)
export PATH="${HOME}/.pixi/bin:${HOME}/.pixi/envs/mojo/bin:${PATH}"
mojo build -I mojo --optimization-level 3 --emit shared-lib \
  -o /var/tmp/hagibis-lexar-target/release/libhgb_mojo_governor.so \
  mojo/governance/pid_adaptive_governor.mojo
```

## 3. Zero-I/O Telemetry Staging Rule
Never write files or hit sockets inside a PID step function. Always stage compact 6-double samples via `hgb_mojo_pid_stage_telemetry_sample` into a caller-owned ring buffer and flush asynchronously via `AsyncBatchedTelemetrySink`.
