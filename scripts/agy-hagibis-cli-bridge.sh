#!/usr/bin/env bash
# ==============================================================================
# scripts/agy-hagibis-cli-bridge.sh
# Google Antigravity CLI <-> Hagibis Polyglot Ecosystem Command Wrapper
#
# vfat-safe: Always invoke via `bash scripts/agy-hagibis-cli-bridge.sh <cmd>`
# without requiring POSIX executable bits on `/media/toshiba/Lexar/hagibis`.
# Routes commands directly to installed ext4 `/home/toshiba/.cargo/bin/hgb`
# and `integrations/antigravity_mcp_bridge.py` (stdio, AF_UNIX, or loopback HTTP).
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
HGB_BIN="${HGB_BIN:-${HOME}/.cargo/bin/hgb}"
BRIDGE_PY="${REPO_ROOT}/integrations/antigravity_mcp_bridge.py"
UNIX_SOCK="${HGB_AGY_MCP_SOCK:-/tmp/hgb_antigravity_mcp.sock}"
HTTP_PORT="${HGB_AGY_MCP_HTTP_PORT:-8766}"

export PYTHONPATH="${REPO_ROOT}:${PYTHONPATH:-}"
export LD_LIBRARY_PATH="${HOME}/.local/lib:/var/tmp/hagibis-lexar-target/release:${LD_LIBRARY_PATH:-}"

usage() {
    cat <<'EOF'
Usage: bash scripts/agy-hagibis-cli-bridge.sh <command> [args...]

Commands:
  map                           Inspect Antigravity <-> Hagibis bridge surface (JSON)
  otel                          Collect live Hagibis hardware/token OpenTelemetry snapshot (JSON)
  wasm-list                     List audited Wasm plugins in plugins/wasm/ (JSON)
  wasm-run <kernel> <args_json> Invoke capability-enforced Wasm kernel via MCP bridge
  heal <latency_ms> [fail_rate] Run Mojo PID/Homeostatic governor + gated compiler healer
  mutation-gate <lang> <file>   Validate AI-generated code mutation (AST + SSRF + eBPF)
  list-tools                    Print MCP 2024-11-05 JSON tool schemas
  serve-stdio                   Start MCP 2024-11-05 stdio JSON-RPC server
  serve-unix [socket_path]      Start sub-ms AF_UNIX MCP JSON-RPC server (default /tmp/hgb_antigravity_mcp.sock)
  serve-http [port]             Start loopback HTTP MCP JSON-RPC server (default 127.0.0.1:8766)
EOF
}

cmd="${1:-help}"
shift || true

case "$cmd" in
    map)
        python3 "$BRIDGE_PY" --cli-exec map
        ;;
    otel)
        python3 "$BRIDGE_PY" --cli-exec otel
        ;;
    wasm-list)
        python3 "$BRIDGE_PY" --cli-exec wasm_list
        ;;
    wasm-run)
        kernel="${1:?kernel name required}"
        args_json="${2-}"
        if [[ -z "$args_json" ]]; then
            args_json='{}'
        fi
        python3 - "$kernel" "$args_json" <<'PYEOF'
import json, sys
from integrations.antigravity_mcp_bridge import AntigravityHagibisMcpBridge
bridge = AntigravityHagibisMcpBridge()
try:
    res = bridge.invoke_wasm_kernel(kernel=sys.argv[1], args=json.loads(sys.argv[2]))
    print(json.dumps(res, indent=2))
finally:
    bridge.close()
PYEOF
        ;;
    heal)
        latency_ms="${1:-50.0}"
        fail_rate="${2:-0.0}"
        python3 - "$latency_ms" "$fail_rate" <<'PYEOF'
import json, sys
from integrations.antigravity_mcp_bridge import AntigravityHagibisMcpBridge
bridge = AntigravityHagibisMcpBridge()
try:
    res = bridge.closed_loop_tune_and_heal(
        latency_ms=float(sys.argv[1]),
        failure_rate=float(sys.argv[2]),
        trigger_healer=float(sys.argv[2]) >= 0.25,
    )
    print(json.dumps(res, indent=2))
finally:
    bridge.close()
PYEOF
        ;;
    mutation-gate)
        lang="${1:?language required (python|rust|wat)}"
        src_file="${2:?source file path required}"
        python3 - "$lang" "$src_file" <<'PYEOF'
import json, sys
from pathlib import Path
from integrations.antigravity_mcp_bridge import AntigravityHagibisMcpBridge
bridge = AntigravityHagibisMcpBridge()
try:
    code = Path(sys.argv[2]).read_text(encoding="utf-8")
    verdict = bridge.evaluate_mutation_gate(language=sys.argv[1], source_code=code)
    print(json.dumps(verdict.to_dict(), indent=2))
    sys.exit(0 if verdict.approved else 2)
finally:
    bridge.close()
PYEOF
        ;;
    list-tools)
        python3 "$BRIDGE_PY" --list-tools
        ;;
    serve-stdio)
        exec python3 "$BRIDGE_PY" --stdio
        ;;
    serve-unix)
        exec python3 "$BRIDGE_PY" --unix-socket "${1:-$UNIX_SOCK}"
        ;;
    serve-http)
        exec python3 "$BRIDGE_PY" --http-port "${1:-$HTTP_PORT}"
        ;;
    help|-h|--help)
        usage
        ;;
    *)
        echo "Unknown command: $cmd" >&2
        usage >&2
        exit 1
        ;;
esac
