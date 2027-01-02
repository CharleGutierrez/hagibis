#!/usr/bin/env bash
set -euo pipefail

# Reproducible Hagibis v3.0 installer for Linux (laptop-safe 512M/1024M microkernel cgroup defaults).
TARGET_HOME="${HOME}"
SKIP_BUILD=0
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --home)
      TARGET_HOME="$2"
      shift 2
      ;;
    --skip-build)
      SKIP_BUILD=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

BIN_DIR="${TARGET_HOME}/.cargo/bin"
UNIT_DIR="${TARGET_HOME}/.config/systemd/user"
HGB_DIR="${TARGET_HOME}/.hgb"

echo "[install] target_home=${TARGET_HOME} skip_build=${SKIP_BUILD} dry_run=${DRY_RUN}"
if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "[dry-run] would create ${BIN_DIR}, ${UNIT_DIR}, ${HGB_DIR} (0700)"
  echo "[dry-run] would install hgbd.service with MemoryHigh=512M / MemoryMax=1024M"
  exit 0
fi

mkdir -p "${BIN_DIR}" "${UNIT_DIR}" "${HGB_DIR}"
chmod 700 "${HGB_DIR}"

if [[ "${SKIP_BUILD}" -eq 0 ]]; then
  CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/var/tmp/hagibis-target}" \
  CARGO_BUILD_JOBS=1 OMP_NUM_THREADS=1 RAYON_NUM_THREADS=1 \
  cargo build --release --bins
fi

REL_DIR="${CARGO_TARGET_DIR:-/var/tmp/hagibis-target}/release"
for bin in hgb hgbd hgb-otel; do
  if [[ -f "${REL_DIR}/${bin}" ]]; then
    install -m 755 "${REL_DIR}/${bin}" "${BIN_DIR}/${bin}"
    echo "[install] installed ${BIN_DIR}/${bin}"
  fi
done

cat > "${UNIT_DIR}/hgbd.service" <<EOF
[Unit]
Description=Hagibis Resident Microkernel & Ambient Swarm Daemon
After=network.target

[Service]
Type=simple
ExecStart=${BIN_DIR}/hgbd --ambient
Restart=always
RestartSec=10s
MemoryHigh=512M
MemoryMax=1024M
CPUQuota=100%
Nice=15
StandardOutput=journal
StandardError=journal
Environment=RUST_LOG=info

[Install]
WantedBy=default.target
EOF

echo "[install] wrote ${UNIT_DIR}/hgbd.service (MemoryHigh=512M / MemoryMax=1024M)"
echo "[install] complete."
