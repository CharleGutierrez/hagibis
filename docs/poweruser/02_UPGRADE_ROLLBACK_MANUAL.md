# Power-User Vol. 2 — Zero-Downtime Upgrade, Rollback & Release Ops Manual

Atomic swaps, SHA-256 parity checks, and <30-second rollbacks for `hgb`, `hgbd`, `hgb-otel`, `hgb-wasm-kernel`, and native `.so` libraries.

## 1. Backup Before Upgrading
```bash
mkdir -p ~/.local/share/hagibis-rollback
for b in hgb hgbd hgb-otel hgb-wasm-kernel; do
  cp -a ~/.cargo/bin/"${b}" ~/.local/share/hagibis-rollback/"${b}".bak
done
sha256sum ~/.local/share/hagibis-rollback/*.bak > ~/.local/share/hagibis-rollback/SHA256SUMS
```

## 2. Build Release Artifacts Off `vfat`
```bash
CARGO_TARGET_DIR=/var/tmp/hagibis-lexar-target \
  cargo build --release --offline -p hgb-cli -p hgb-daemon --bin hgb --bin hgbd --bin hgb-otel
CARGO_TARGET_DIR=/var/tmp/hagibis-lexar-target \
  cargo build --release --offline -p hgb-wasm-kernel --bin hgb-wasm-kernel
```

## 3. Atomic Install (`install` + `mv -f`) & Restart
```bash
for b in hgb hgbd hgb-otel hgb-wasm-kernel; do
  install -m 755 "/var/tmp/hagibis-lexar-target/release/${b}" "${HOME}/.cargo/bin/${b}.new"
  mv -f "${HOME}/.cargo/bin/${b}.new" "${HOME}/.cargo/bin/${b}"
done
systemctl --user daemon-reload
systemctl --user restart hgbd.service hgb-otel-sink.service hagibis.service
```

## 4. Verify Zero Stale `(deleted)` Library Mappings
```bash
source /media/toshiba/Lexar/hagibis/scripts/hgb_poweruser_recipes.sh
hgb_deleted_libs
hgb_check
```

## 5. Fast Rollback (<30 Seconds)
```bash
for b in hgb hgbd hgb-otel hgb-wasm-kernel; do
  install -m 755 ~/.local/share/hagibis-rollback/"${b}".bak ~/.cargo/bin/"${b}.new"
  mv -f ~/.cargo/bin/"${b}.new" ~/.cargo/bin/"${b}"
done
systemctl --user restart hgbd.service hgb-otel-sink.service hagibis.service
```
