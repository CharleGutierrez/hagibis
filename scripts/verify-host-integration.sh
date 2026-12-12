#!/usr/bin/env bash
# ==============================================================================
# Hagibis End-to-End Host Integration & Control Pipeline Verifier
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CTRL_PY="$REPO_ROOT/scripts/hagibis-host-controller.py"

echo "=== [1/5] Validating External Lexar Mount & Resilient Systemd Overlay Drop-ins ==="
findmnt -n /media/toshiba/Lexar
for svc in hagibis.service hgbd.service hgb-otel-sink.service; do
    wants=$(systemctl --user show "$svc" -p Wants --value)
    binds=$(systemctl --user show "$svc" -p BindsTo --value)
    active=$(systemctl --user show "$svc" -p ActiveState --value)
    wd=$(systemctl --user show "$svc" -p WorkingDirectory --value)
    echo "  • $svc: ActiveState=$active Wants=$wants BindsTo=$binds WorkingDirectory=$wd"
    [ "$active" = "active" ]
    [[ "$wants" == *"media-toshiba-Lexar.mount"* ]]
done

echo "=== [2/5] Verifying Hagibis Daemon <-> Host IPC Endpoints (:8085) ==="
curl -fsS http://127.0.0.1:8085/health
echo ""
RING_JSON=$(curl -fsS http://127.0.0.1:8085/api/v1/telemetry/ring/metrics)
echo "$RING_JSON"
echo "$RING_JSON" | grep -q '"executed_with_mojo":true'

echo "=== [3/5] Verifying Arrow/FlatBuffers IPC + Mojo PID + OTel Host Pipeline ==="
VERIFY_OUT=$(LD_LIBRARY_PATH="/home/toshiba/.local/lib:${LD_LIBRARY_PATH:-}" python3 "$CTRL_PY" verify --json)
echo "$VERIFY_OUT"
echo "$VERIFY_OUT" | grep -q '"verify_ok": true'

echo "=== [4/5] Testing Safe Host Process Modulation (Cgroups v2 CPUWeight Lifecycle) ==="
LD_LIBRARY_PATH="/home/toshiba/.local/lib:${LD_LIBRARY_PATH:-}" python3 "$CTRL_PY" modulate performance --json >/dev/null
W_PERF=$(systemctl --user show hgbd.service -p CPUWeight --value)
LD_LIBRARY_PATH="/home/toshiba/.local/lib:${LD_LIBRARY_PATH:-}" python3 "$CTRL_PY" modulate powersave --json >/dev/null
W_SAVE=$(systemctl --user show hgbd.service -p CPUWeight --value)
LD_LIBRARY_PATH="/home/toshiba/.local/lib:${LD_LIBRARY_PATH:-}" python3 "$CTRL_PY" modulate balanced --json >/dev/null
W_BAL=$(systemctl --user show hgbd.service -p CPUWeight --value)
echo "  • hgbd.service live cgroup CPUWeight modulation: performance=$W_PERF -> powersave=$W_SAVE -> balanced=$W_BAL"
[ "$W_PERF" = "200" ] && [ "$W_SAVE" = "60" ] && [ "$W_BAL" = "120" ]

echo "=== [5/5] Verifying Recent OTel Hardware Events in /tmp/hgb_otel_events.jsonl ==="
tail -n 2 /tmp/hgb_otel_events.jsonl | grep -q "node_health"
echo "✔ ALL 5 HOST INTEGRATION & CONTROL VERIFICATION CHECKS PASSED"
