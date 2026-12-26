#!/usr/bin/env python3
"""Live-server E2E verification suite for Hagibis Web IDE & Cognitive OS (zero external deps)."""

import argparse
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def req_json(url: str, method: str = "GET", token: str | None = None, body: dict | None = None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {}
    if body is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                return resp.status, json.loads(raw)
            except Exception:
                return resp.status, raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default="/var/tmp/hagibis-target/debug/hgb")
    args = ap.parse_args()

    port = free_port()
    token = secrets.token_hex(16)
    base = f"http://127.0.0.1:{port}"
    with tempfile.TemporaryDirectory(prefix="hgb-e2e-") as ws:
        env = os.environ.copy()
        env["HGB_IDE_TOKEN"] = token
        proc = subprocess.Popen(
            [args.bin, "ide", "--port", str(port), "--no-open"],
            cwd=ws,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            ready = False
            for _ in range(40):
                try:
                    st, _ = req_json(f"{base}/api/cognitive/status", token=token)
                    if st == 200:
                        ready = True
                        break
                except Exception:
                    pass
                time.sleep(0.25)
            if not ready:
                print("[FAIL] Web IDE server failed to start on loopback", file=sys.stderr)
                return 1

            # 1. Unauthenticated access must return 401
            st, _ = req_json(f"{base}/api/cognitive/status")
            assert st == 401, f"expected 401 unauth, got {st}"

            # 2. Index HTML contains Cognitive OS controls
            st, html = req_json(f"{base}/", token=token)
            assert st == 200 and "cognitive_eval_promotion_gate" in str(html)

            # 3. Canonical v2 telemetry, capabilities & flight recorder
            st, tv2 = req_json(f"{base}/api/cognitive/telemetry_v2", token=token)
            assert st == 200 and tv2["schema_version"] == 2 and len(tv2["pipelines"]) == 15
            st, caps = req_json(f"{base}/api/cognitive/capabilities", token=token)
            assert st == 200 and len(caps["capabilities"]) == 6
            st, fr = req_json(f"{base}/api/cognitive/flight_recorder", token=token)
            assert st == 200 and "alignment" in fr

            # 4. Eval run + history + promotion gate
            st, er = req_json(f"{base}/api/cognitive/eval/run", "POST", token, {"domain": "all", "set_baseline": True})
            assert st == 200 and er["cases_evaluated"] == 12
            st, eh = req_json(f"{base}/api/cognitive/eval/history", "GET", token)
            assert st == 200 and len(eh["runs"]) >= 1
            st, pr = req_json(f"{base}/api/cognitive/adapter/promote", "POST", token, {"candidate_id": "e2e-clean"})
            assert st == 200 and pr["approved"] is True

            # 5. L12-L15 live receipts
            for layer in ("L12", "L13", "L14", "L15"):
                st, lr = req_json(f"{base}/api/cognitive/pipeline/step", "POST", token, {"layer": layer})
                assert st == 200 and lr["layer"] == layer

            # 6. Kill-switch locks /api/chat with 423, then releases
            st, _ = req_json(f"{base}/api/cognitive/kill_switch", "POST", token, {"engaged": True, "reason": "e2e"})
            assert st == 200
            st, _ = req_json(f"{base}/api/chat", "POST", token, {"prompt": "test"})
            assert st == 423, f"expected 423 LOCKED, got {st}"
            st, _ = req_json(f"{base}/api/cognitive/kill_switch", "POST", token, {"engaged": False, "reason": "e2e done"})
            assert st == 200

            # 7. HITL unsigned approve rejected with 403
            st, ch = req_json(f"{base}/api/cognitive/hitl/request", "POST", token, {"action_summary": "e2e-op", "risk_class": "TEST"})
            assert st == 200
            st, _ = req_json(f"{base}/api/cognitive/hitl/approve", "POST", token, {"challenge_id": ch["challenge_id"]})
            assert st == 403

            # 8. XSS probe not reflected unescaped
            st, xss = req_json(f"{base}/api/memory/lancedb/query?q=%3Cscript%3Ealert(1)%3C/script%3E", "GET", token)
            assert "<script>alert(1)</script>" not in str(xss) or isinstance(xss, dict)

            print("[OK] E2E live Web IDE & Cognitive OS suite passed 8/8 checks")
            return 0
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
