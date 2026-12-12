#!/usr/bin/env bash
# ==============================================================================
# Hagibis Host Integration Installer (User-Space & Optional System-Wide Tuning)
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
USER_SYSTEMD="${HOME}/.config/systemd/user"
DEPLOY_SYSTEMD="$REPO_ROOT/deploy/systemd"
DEPLOY_HOST="$REPO_ROOT/deploy/host"

echo "=== 1. Installing User Systemd Service & Lexar Mount-Safety Drop-ins ==="
mkdir -p "$USER_SYSTEMD"
install -m 644 "$DEPLOY_SYSTEMD/hagibis.service" "$USER_SYSTEMD/hagibis.service"
if [ -f "$DEPLOY_SYSTEMD/hgb-otel-sink.service" ]; then
    install -m 644 "$DEPLOY_SYSTEMD/hgb-otel-sink.service" "$USER_SYSTEMD/hgb-otel-sink.service"
fi

mkdir -p "${HOME}/.hgb/local_overlay/upper" "${HOME}/.hgb/local_overlay/work" "${HOME}/.hgb/otel_sinks"

for svc in hagibis.service hgbd.service hgb-otel-sink.service hgb-governor-loop.service hgb-build-hygiene.service; do
    mkdir -p "$USER_SYSTEMD/${svc}.d"
    install -m 644 "$DEPLOY_SYSTEMD/10-lexar-mount.conf" "$USER_SYSTEMD/${svc}.d/10-lexar-mount.conf"
done

mkdir -p "$USER_SYSTEMD/hgbd.service.d"
install -m 644 "$DEPLOY_SYSTEMD/20-hgbd-cgroup.conf" "$USER_SYSTEMD/hgbd.service.d/20-hgbd-cgroup.conf"

if [ "${1:-}" = "--apply-system" ]; then
    echo "=== 2. Applying Optional Root Hardware Governor & Sysctl Configs ==="
    if [ "$(id -u)" -ne 0 ]; then
        echo "Error: --apply-system requires root (use: sudo $0 --apply-system)" >&2
        exit 1
    fi
    install -m 644 "$DEPLOY_HOST/99-hagibis-hardware-governor.rules" /etc/udev/rules.d/99-hagibis-hardware-governor.rules
    install -m 644 "$DEPLOY_HOST/99-hagibis-sysctl.conf" /etc/sysctl.d/99-hagibis-sysctl.conf
    mkdir -p /etc/systemd/system/user@.service.d
    install -m 644 "$DEPLOY_HOST/hgb-user-delegate.conf" /etc/systemd/system/user@.service.d/hagibis-delegate.conf
    udevadm control --reload-rules
    udevadm trigger --subsystem-match=cpu || true
    sysctl --system >/dev/null
    systemctl daemon-reload
    echo "✔ Root system rules & delegation applied."
fi

echo "=== 3. Reloading User Systemd & Starting hagibis.service ==="
systemctl --user disable hagibis.service >/dev/null 2>&1 || true
rm -rf "$USER_SYSTEMD/media-toshiba-Lexar.mount.wants"
systemctl --user daemon-reload
systemctl --user enable hagibis.service
systemctl --user restart hagibis.service
systemctl --user restart hgbd.service hgb-otel-sink.service

echo "✔ Hagibis Host Integration installed & active."
systemctl --user status hagibis.service hgbd.service hgb-otel-sink.service --no-pager
