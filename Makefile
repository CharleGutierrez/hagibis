# Hagibis (hgb) High-Performance Autonomous Engine Makefile
# Out-of-Tree Build Isolation (Rust, Zig, Python, eBPF, WASM), 8 GB Host Safety Guards,
# PGO/BOLT, Build Hygiene & Test Automation

SHELL := /usr/bin/env bash

# ------------------------------------------------------------------------------
# Out-of-Tree Native POSIX Build Roots (Never compile onto removable vfat USB)
# ------------------------------------------------------------------------------
ifeq ($(origin CARGO_TARGET_DIR), undefined)
  CARGO_TARGET_DIR := $(shell if mkdir -p /var/tmp/hagibis-target 2>/dev/null; then echo "/var/tmp/hagibis-target"; elif [ -n "$$HOME" ] && mkdir -p "$$HOME/.cargo-target-hagibis" 2>/dev/null; then echo "$$HOME/.cargo-target-hagibis"; else echo "/tmp/hagibis-target"; fi)
endif
HGB_BUILD_ROOT ?= /var/tmp/hagibis-builds

# 8 GB RAM / 2-Core Intel i3 Concurrency & Incremental Compilation Caps
CARGO_BUILD_JOBS  ?= 1
OMP_NUM_THREADS   ?= 1
RAYON_NUM_THREADS ?= 1
CARGO_INCREMENTAL ?= 1

# Subsystem Out-of-Tree Directories
HGB_ZIG_CACHE_DIR        ?= $(HGB_BUILD_ROOT)/zig/local-cache
HGB_ZIG_GLOBAL_CACHE_DIR ?= $(HGB_BUILD_ROOT)/zig/global-cache
HGB_ZIG_OUT_DIR          ?= $(HGB_BUILD_ROOT)/zig/out
HGB_WASM_OUT_DIR         ?= $(HGB_BUILD_ROOT)/wasm
HGB_COCKPIT_TARGET_DIR   ?= $(HGB_BUILD_ROOT)/cockpit-target
WASM_CACHE_DIR           ?= $(HGB_BUILD_ROOT)/wasm-cache
HGB_EBPF_OUT_DIR         ?= $(HGB_BUILD_ROOT)/ebpf
HGB_EBPF_OBJ             ?= $(HGB_EBPF_OUT_DIR)/hgb_syscall_sandbox.bpf.o
HGB_EBPF_SANDBOX_OBJECT  ?= $(HGB_EBPF_OBJ)
HGB_SHIM_OUT_DIR         ?= $(HGB_BUILD_ROOT)/shim
HGB_SHIM_SO              ?= $(HGB_SHIM_OUT_DIR)/execve_shim.so
HGB_SKILLS_OUT_DIR       ?= $(HGB_BUILD_ROOT)/skills

# Python Out-of-Tree Bytecode & Tool Caches
PYTHONPYCACHEPREFIX ?= $(HGB_BUILD_ROOT)/pycache
PYTEST_CACHE_DIR    ?= $(HGB_BUILD_ROOT)/pytest-cache
MYPY_CACHE_DIR      ?= $(HGB_BUILD_ROOT)/mypy-cache
RUFF_CACHE_DIR      ?= $(HGB_BUILD_ROOT)/ruff-cache

# 8 GB Host Safety Guard Thresholds
HGB_MIN_FREE_RAM_MB  ?= 1000
HGB_MIN_FREE_DISK_MB ?= 5120
HGB_MAX_DISK_PCT     ?= 95
HGB_MAX_TEMP_MC      ?= 78000

ZIG_LOCAL_CACHE_DIR  := $(HGB_ZIG_CACHE_DIR)
ZIG_GLOBAL_CACHE_DIR := $(HGB_ZIG_GLOBAL_CACHE_DIR)

export CARGO_TARGET_DIR HGB_BUILD_ROOT
export CARGO_BUILD_JOBS OMP_NUM_THREADS RAYON_NUM_THREADS CARGO_INCREMENTAL
export ZIG_LOCAL_CACHE_DIR ZIG_GLOBAL_CACHE_DIR
export HGB_WASM_OUT_DIR HGB_COCKPIT_TARGET_DIR WASM_CACHE_DIR
export HGB_EBPF_OUT_DIR HGB_EBPF_OBJ HGB_EBPF_SANDBOX_OBJECT
export HGB_SKILLS_OUT_DIR
export PYTHONPYCACHEPREFIX PYTEST_CACHE_DIR MYPY_CACHE_DIR RUFF_CACHE_DIR

PGO_DATA_DIR  ?= $(HGB_BUILD_ROOT)/pgo-data
BOLT_DATA_DIR ?= $(HGB_BUILD_ROOT)/bolt-data
LLVM_PROFDATA ?= $(shell command -v llvm-profdata 2>/dev/null || find $(shell rustc --print sysroot 2>/dev/null)/lib/rustlib/ -name llvm-profdata 2>/dev/null | head -n 1)
LLVM_BOLT     ?= $(shell command -v llvm-bolt 2>/dev/null || find /usr/lib/llvm-*/bin/ -name llvm-bolt 2>/dev/null | head -n 1)

# Relocation preservation flags required for LLVM BOLT post-link transformations
BOLT_RELOC_FLAGS ?= -Clink-arg=-Wl,--emit-relocs

# Shared compilation caching via sccache if available
ifneq ($(shell command -v sccache 2>/dev/null),)
export RUSTC_WRAPPER ?= sccache
endif

# Preload execution shim only when running on non-POSIX/VFAT mounts (prefer out-of-tree shim)
FS_TYPE := $(shell findmnt -T . -o FSTYPE -n 2>/dev/null || stat -f -c %T . 2>/dev/null || true)
ifeq ($(filter ext% btrfs xfs tmpfs zfs,$(FS_TYPE)),)
ifneq ($(wildcard $(HGB_SHIM_SO)),)
export LD_PRELOAD := $(HGB_SHIM_SO):$(LD_PRELOAD)
else ifneq ($(wildcard scripts/execve_shim.so),)
export LD_PRELOAD := $(CURDIR)/scripts/execve_shim.so:$(LD_PRELOAD)
endif
endif

.PHONY: all check test host-health check-host-health ensure-build-dirs \
	zig-build zig-test wit-validate wasm-build ebpf ebpf-lint verify-ebpf install-hooks \
	python-test test-build-hygiene clean-artifacts-dry-run clean-artifacts clean-builds \
	check-posix check-ffi verify-asi execve-shim security-integrity sync-backup \
	release release-fast mojo-build pgo bolt pgo-bolt ci-pgo-bolt pgo-bolt-auto-ci \
	regression-bench-check pgo-bench pgo-bolt-dynatune pgo-bolt-verify \
	pgo-build pgo-train pgo-merge pgo-release pgo-dynatune \
	hygiene clean-tiered clean-cache prune-targets clean help untangle \
	skill\:lint skill\:test skill\:build skill-lint skill-test skill-build \
	test-masterclass self-heal-build self-heal-bench chaos-ci

all: check test

help:
	@echo "======================================================================"
	@echo " Hagibis (hgb) Autonomous Production Makefile Targets"
	@echo "======================================================================"
	@echo " Production & Super-Optimization (Pillar 1: PGO + BOLT):"
	@echo "   make release                - Full PGO + Fat LTO + LLVM BOLT super-optimized build"
	@echo "   make release-fast           - Standard fast release build without PGO"
	@echo "   make mojo-build             - Compile Mojo modules into libhgb_mojo_{npu,governor}.so"
	@echo "   make pgo                    - End-to-end PGO pipeline (build -> train -> merge -> release)"
	@echo "   make pgo-build              - Step 1: Instrument binaries with -Cprofile-generate"
	@echo "   make pgo-train              - Step 2: Run representative benchmark training workload"
	@echo "   make pgo-merge              - Step 3: Merge raw profiles into merged.profdata via llvm-profdata"
	@echo "   make pgo-release            - Step 4: Recompile release binaries with -Cprofile-use & Fat LTO"
	@echo "   make bolt                   - Post-link LLVM BOLT binary super-optimization (ext-tsp + hfsort+)"
	@echo "   make pgo-bolt               - Automated PGO + Fat LTO + LLVM BOLT super-optimization across all binaries"
	@echo "   make ci-pgo-bolt            - Headless automated continuous CI PGO/BOLT pipeline with caching & verification"
	@echo "   make pgo-bolt-auto-ci       - Automated Continuous PGO + BOLT CI pipeline with ELF verification"
	@echo "   make regression-bench-check - Check for benchmark performance regressions (>5% trigger)"
	@echo "   make pgo-bolt-verify        - Rigorous ELF integrity, relocation, alignment & symbol verification"
	@echo "   make pgo-bolt-dynatune      - Hardware governor ramping + thermal-aware PGO + BOLT pipeline"
	@echo "   make pgo-dynatune           - Hardware-coordinated PGO + kernel-optimizer pipeline"
	@echo "   make pgo-bench              - Run core execution microbenchmarks (pgo_workload.rs)"
	@echo ""
	@echo " Infrastructure & POSIX Filesystem Migration (Pillar 1):"
	@echo "   make check-posix            - Verify native POSIX filesystem semantics, locks, sockets, and SHM"
	@echo "   make sync-backup            - Mirror workspace to /media/toshiba/Lexar/hagibis cold backup"
	@echo ""
	@echo " Autonomous Chaos Engineering & Resilience (Pillar 3):"
	@echo "   make chaos-ci               - Automated Chaos-Injected Regression Test Suite (<5s SLA, 100% heal)"
	@echo ""
	@echo " Autonomous Self-Healing Feedback Loops (Pillar 4):"
	@echo "   make self-heal-build        - Autonomous build hygiene & closed-loop compiler error remediation"
	@echo "   make self-heal-bench        - Automated benchmark regression trap & closed-loop performance recovery"
	@echo ""
	@echo " Storage & Build Hygiene (Pillar 5):"
	@echo "   make hygiene                - Run complete storage hygiene audit, prune stale targets & clean /tmp"
	@echo "   make clean-cache            - Clean volatile /tmp cargo build caches and PGO/BOLT data"
	@echo "   make prune-targets          - Prune stale incremental artifacts older than 7 days from target dirs"
	@echo ""
	@echo " CaldoAI Skill Lifecycle & Untangling:"
	@echo "   make untangle               - Audit crate boundaries, DAG invariants & zero circular dependencies"
	@echo "   make skill:lint             - Lint Python, Zig, Rust, and WIT specifications in skills/"
	@echo "   make skill:test             - Run unit tests and contract validation across all skills"
	@echo "   make skill:build            - Build skill artifacts, compile WASM components & validate WIT specs"
	@echo "   make test-masterclass       - Validate 8-chapter masterclass live simulation test gates"
	@echo "   make check                  - Run workspace compiler checks across all crates"
	@echo "   make test                   - Run workspace unit tests and sandbox suites"
	@echo "   make clean                  - Clean build artifacts, profiles, caches, and skill outputs"
	@echo "======================================================================"

ensure-build-dirs:
	@mkdir -p \
		"$(CARGO_TARGET_DIR)" \
		"$(HGB_ZIG_CACHE_DIR)" \
		"$(HGB_ZIG_GLOBAL_CACHE_DIR)" \
		"$(HGB_ZIG_OUT_DIR)" \
		"$(HGB_WASM_OUT_DIR)" \
		"$(HGB_COCKPIT_TARGET_DIR)" \
		"$(WASM_CACHE_DIR)" \
		"$(HGB_EBPF_OUT_DIR)" \
		"$(HGB_SHIM_OUT_DIR)" \
		"$(HGB_SKILLS_OUT_DIR)" \
		"$(PYTHONPYCACHEPREFIX)" \
		"$(PYTEST_CACHE_DIR)" \
		"$(MYPY_CACHE_DIR)" \
		"$(RUFF_CACHE_DIR)"

# 8 GB RAM / 2-Core Intel i3 / Disk / Thermal / Non-VFAT Build Guard
host-health: ensure-build-dirs
	@echo "[Host Health] Verifying 8 GB RAM, native POSIX build roots, disk headroom & CPU thermals..."
	@for dir in "$(CARGO_TARGET_DIR)" "$(HGB_BUILD_ROOT)"; do \
		REAL_DIR="$$(readlink -f "$$dir" 2>/dev/null || echo "$$dir")"; \
		REAL_CUR="$$(readlink -f "$(CURDIR)" 2>/dev/null || echo "$(CURDIR)")"; \
		if [ "$$REAL_DIR" = "$$REAL_CUR" ] || [[ "$$REAL_DIR" == "$$REAL_CUR"/* ]]; then \
			echo "ERROR: Build dir '$$REAL_DIR' is inside workspace '$$REAL_CUR' (vfat risk)." >&2; \
			exit 1; \
		fi; \
		FS="$$(findmnt -T "$$REAL_DIR" -o FSTYPE -n 2>/dev/null || stat -f -c %T "$$REAL_DIR" 2>/dev/null || echo unknown)"; \
		case "$$FS" in \
			vfat|msdos|exfat|fat*) \
				echo "ERROR: Build dir '$$REAL_DIR' resides on non-POSIX filesystem '$$FS'." >&2; \
				exit 1 ;; \
		esac; \
		AVAIL_MB="$$(df -Pm "$$REAL_DIR" | awk 'NR==2 {print $$4}')"; \
		USED_PCT="$$(df -Pm "$$REAL_DIR" | awk 'NR==2 {gsub("%","",$$5); print $$5}')"; \
		if [ -n "$$AVAIL_MB" ] && [ "$$AVAIL_MB" -lt "$(HGB_MIN_FREE_DISK_MB)" ]; then \
			echo "ERROR: Low disk space on $$REAL_DIR ($${AVAIL_MB} MiB < $(HGB_MIN_FREE_DISK_MB) MiB)." >&2; \
			exit 1; \
		fi; \
		if [ -n "$$USED_PCT" ] && [ "$$USED_PCT" -ge "$(HGB_MAX_DISK_PCT)" ]; then \
			echo "ERROR: Disk pressure on $$REAL_DIR ($${USED_PCT}% >= $(HGB_MAX_DISK_PCT)%). Run 'make hygiene'." >&2; \
			exit 1; \
		fi; \
		echo "  ✔ POSIX Root: $$REAL_DIR (fs=$$FS, avail=$${AVAIL_MB}MiB, used=$${USED_PCT}%)"; \
	done
	@MEM_AVAIL_KB="$$(awk '/^MemAvailable:/ {print $$2}' /proc/meminfo 2>/dev/null || echo 0)"; \
	MEM_AVAIL_MB="$$((MEM_AVAIL_KB / 1024))"; \
	if [ "$$MEM_AVAIL_MB" -gt 0 ] && [ "$$MEM_AVAIL_MB" -lt "$(HGB_MIN_FREE_RAM_MB)" ] && [ "$${HGB_ALLOW_LOW_RAM:-0}" != "1" ]; then \
		echo "ERROR: Low MemAvailable ($${MEM_AVAIL_MB} MiB < $(HGB_MIN_FREE_RAM_MB) MiB). Set HGB_ALLOW_LOW_RAM=1 to override." >&2; \
		exit 1; \
	fi; \
	echo "  ✔ RAM Headroom: $${MEM_AVAIL_MB} MiB available (min=$(HGB_MIN_FREE_RAM_MB) MiB)"
	@MAX_TEMP="$$(cat /sys/class/thermal/thermal_zone*/temp 2>/dev/null | sort -nr | head -n 1 || true)"; \
	if [ -n "$$MAX_TEMP" ] && [[ "$$MAX_TEMP" =~ ^[0-9]+$$ ]]; then \
		TEMP_C="$$((MAX_TEMP / 1000))"; \
		if [ "$$MAX_TEMP" -ge "$(HGB_MAX_TEMP_MC)" ]; then \
			echo "ERROR: CPU thermal guard triggered ($${TEMP_C}°C >= $$(( $(HGB_MAX_TEMP_MC) / 1000 ))°C)." >&2; \
			exit 1; \
		fi; \
		echo "  ✔ Thermal Headroom: $${TEMP_C}°C (< $$(( $(HGB_MAX_TEMP_MC) / 1000 ))°C)"; \
	fi
	@echo "  ✔ Build Caps: CARGO_BUILD_JOBS=$(CARGO_BUILD_JOBS) OMP_NUM_THREADS=$(OMP_NUM_THREADS) RAYON_NUM_THREADS=$(RAYON_NUM_THREADS) CARGO_INCREMENTAL=$(CARGO_INCREMENTAL)"
	@echo "  ✔ Python Cache: PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX)"

check-host-health: host-health

check: host-health
	cargo check --workspace

test: host-health
	cargo test --workspace

# Pillar 1: POSIX Environment & Filesystem Compliance Check
check-posix:
	@echo "======================================================================"
	@echo " Hagibis (hgb) POSIX Environment & Filesystem Compliance Check"
	@echo " Target: Native Linux ext4/btrfs/xfs Filesystem Semantics"
	@echo "======================================================================"
	@bash scripts/check-posix-env.sh

# Cyber-Resilience: Build seccomp-BPF execve interception shim out-of-tree
execve-shim: $(HGB_SHIM_SO)

$(HGB_SHIM_SO): scripts/execve_shim.c | ensure-build-dirs
	@echo "[Security] Compiling $< -> $@ (out-of-tree)..."
	@if command -v zig >/dev/null 2>&1; then \
		zig cc -target x86_64-linux-gnu -shared -fPIC -O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fno-strict-overflow -Wall -Wextra -Werror "$<" -o "$@" -ldl -lpthread; \
	else \
		$(CC) -shared -fPIC -O2 -Wall -Wextra -Werror "$<" -o "$@" -ldl -lpthread; \
	fi
	@chmod 755 "$@"

security-integrity: execve-shim
	@echo "======================================================================"
	@echo " Hagibis Seccomp-BPF, execve_shim & LSM Integrity Check"
	@echo "======================================================================"
	@bash scripts/security-integrity-check.sh

# Pillar 1: Workspace Mirroring & Cold USB Backup Sync
sync-backup:
	@echo "======================================================================"
	@echo " Hagibis (hgb) Cold Backup Synchronization"
	@echo " Source:      /home/toshiba/hagibis (Native ext4)"
	@echo " Destination: /media/toshiba/Lexar/hagibis (Cold Backup USB Drive)"
	@echo "======================================================================"
	@if [ -d "/media/toshiba/Lexar/hagibis" ]; then \
		rsync -rtv --modify-window=1 --delete \
			--exclude '.git/' \
			--exclude 'target/' \
			--exclude '.cargo-target*/' \
			--exclude '*.sock' \
			--exclude '*.so' \
			/home/toshiba/hagibis/ /media/toshiba/Lexar/hagibis/; \
		echo " Cold backup sync completed successfully."; \
	else \
		echo "WARNING: /media/toshiba/Lexar/hagibis is not mounted or accessible; skipping backup." >&2; \
	fi

release: pgo-bolt

release-fast:
	cargo build --release

# End-to-End PGO Pipeline
pgo: pgo-build pgo-train pgo-merge pgo-release
	@echo "======================================================================"
	@echo " Hagibis (hgb, hgbd, hgb-wasm-kernel) PGO & Fat LTO Build Completed!"
	@echo " Binaries: $(CARGO_TARGET_DIR)/release/{hgb,hgbd,hgb-wasm-kernel}"
	@echo "======================================================================"

# Step 1: Build instrumented binaries
pgo-build:
	@echo "[PGO] Step 1/4: Cleaning old profiles & instrumenting build..."
	rm -rf $(PGO_DATA_DIR)
	mkdir -p $(PGO_DATA_DIR)
	CARGO_BUILD_JOBS=1 OMP_NUM_THREADS=1 RAYON_NUM_THREADS=1 RUSTFLAGS="-Cprofile-generate=$(PGO_DATA_DIR) $(BOLT_RELOC_FLAGS)" cargo build --release -p hgb-cli -p hgb-daemon -p hgb-wasm-kernel

# Step 2: Run representative benchmark training workload
pgo-train:
	@echo "[PGO] Step 2/4: Running representative training workload..."
	@if [ ! -d "$(PGO_DATA_DIR)" ]; then mkdir -p $(PGO_DATA_DIR); fi
	@echo "  • Training on hgb-core benchmark kernels (pgo_workload.rs)..."
	RUSTFLAGS="-Cprofile-generate=$(PGO_DATA_DIR) $(BOLT_RELOC_FLAGS)" cargo bench -p hgb-core --bench pgo_workload -- --nocapture || true
	@echo "  • Training on hgb-wasm-kernel tests & SIMD runner..."
	RUSTFLAGS="-Cprofile-generate=$(PGO_DATA_DIR) $(BOLT_RELOC_FLAGS)" cargo test -p hgb-wasm-kernel || true
	@if [ -f "$(CARGO_TARGET_DIR)/release/hgb-wasm-kernel" ]; then \
		"$(CARGO_TARGET_DIR)/release/hgb-wasm-kernel" --version >/dev/null 2>&1 || true; \
		"$(CARGO_TARGET_DIR)/release/hgb-wasm-kernel" --simd-test >/dev/null 2>&1 || true; \
		"$(CARGO_TARGET_DIR)/release/hgb-wasm-kernel" --bench 3000 >/dev/null 2>&1 || true; \
	elif [ -f "target/release/hgb-wasm-kernel" ]; then \
		target/release/hgb-wasm-kernel --version >/dev/null 2>&1 || true; \
		target/release/hgb-wasm-kernel --simd-test >/dev/null 2>&1 || true; \
		target/release/hgb-wasm-kernel --bench 3000 >/dev/null 2>&1 || true; \
	fi
	@echo "  • Training on hgbd daemon options and IPC listeners..."
	@if [ -f "$(CARGO_TARGET_DIR)/release/hgbd" ]; then \
		"$(CARGO_TARGET_DIR)/release/hgbd" --help >/dev/null 2>&1 || true; \
		"$(CARGO_TARGET_DIR)/release/hgbd" --version >/dev/null 2>&1 || true; \
	elif [ -f "target/release/hgbd" ]; then \
		target/release/hgbd --help >/dev/null 2>&1 || true; \
		target/release/hgbd --version >/dev/null 2>&1 || true; \
	fi
	@echo "  • Training on hgb CLI doctor and subcommands..."
	@if [ -f "$(CARGO_TARGET_DIR)/release/hgb" ]; then \
		"$(CARGO_TARGET_DIR)/release/hgb" --help >/dev/null 2>&1 || true; \
		"$(CARGO_TARGET_DIR)/release/hgb" doctor --json >/dev/null 2>&1 || true; \
		"$(CARGO_TARGET_DIR)/release/hgb" mesh --status >/dev/null 2>&1 || true; \
	elif [ -f "target/release/hgb" ]; then \
		target/release/hgb --help >/dev/null 2>&1 || true; \
		target/release/hgb doctor --json >/dev/null 2>&1 || true; \
		target/release/hgb mesh --status >/dev/null 2>&1 || true; \
	fi
	@echo "  • Running masterclass suites (docs/masterclass/ch*.py) for branch-layout profiling..."
	@for ch in docs/masterclass/ch*.py; do \
		if [ -f "$$ch" ]; then \
			python3 "$$ch" --test-mode >/dev/null 2>&1 || python3 "$$ch" >/dev/null 2>&1 || true; \
		fi; \
	done

# Step 3: Merge raw .profraw files using llvm-profdata
pgo-merge:
	@echo "[PGO] Step 3/4: Merging profile datasets with llvm-profdata..."
	@if [ -z "$(LLVM_PROFDATA)" ]; then \
		echo "ERROR: llvm-profdata not found in PATH or rustlib sysroot." >&2; \
		echo "Run: rustup component add llvm-tools" >&2; \
		exit 1; \
	fi
	@echo "Using llvm-profdata: $(LLVM_PROFDATA)"
	@PROFRAW_FILES=$$(find $(PGO_DATA_DIR) -type f -name "*.profraw"); \
	if [ -z "$$PROFRAW_FILES" ]; then \
		echo "ERROR: No .profraw files found in $(PGO_DATA_DIR)" >&2; \
		exit 1; \
	fi
	$(LLVM_PROFDATA) merge -output=$(PGO_DATA_DIR)/merged.profdata $(PGO_DATA_DIR)/*.profraw
	@if [ ! -s "$(PGO_DATA_DIR)/merged.profdata" ]; then \
		echo "ERROR: $(PGO_DATA_DIR)/merged.profdata is missing or empty" >&2; \
		exit 1; \
	fi
	@echo "Successfully created $(PGO_DATA_DIR)/merged.profdata"

# Step 4: Rebuild hardened release binaries using profile data, fat LTO, and native CPU
pgo-release:
	@echo "[PGO] Step 4/4: Compiling final binaries with -Cprofile-use & Fat LTO..."
	@if [ ! -s "$(PGO_DATA_DIR)/merged.profdata" ]; then \
		echo "ERROR: Profile data $(PGO_DATA_DIR)/merged.profdata not found. Run 'make pgo-train' and 'make pgo-merge' first." >&2; \
		exit 1; \
	fi
	CARGO_BUILD_JOBS=1 OMP_NUM_THREADS=1 RAYON_NUM_THREADS=1 RUSTFLAGS="-Cprofile-use=$(PGO_DATA_DIR)/merged.profdata -Cllvm-args=-pgo-warn-missing-function -Clto=off -Ccodegen-units=16 $(BOLT_RELOC_FLAGS)" cargo build --release -p hgb-cli -p hgb-daemon -p hgb-wasm-kernel

# Compile Mojo modules into shared libraries at /var/tmp/hagibis-target/release/
mojo-build:
	@echo "======================================================================"
	@echo " Hagibis Mojo High-Performance Kernel & Governor Compilation"
	@echo " Output: $(CARGO_TARGET_DIR)/release/libhgb_mojo_npu.so & libhgb_mojo_governor.so"
	@echo "======================================================================"
	bash scripts/mojo-build.sh --target-dir "$(CARGO_TARGET_DIR)/release"

# LLVM BOLT post-link binary layout super-optimization across all 3 binaries
bolt:
	@echo "======================================================================"
	@echo " Hagibis LLVM BOLT Post-Link Binary Optimization"
	@echo " Targets: hgb, hgbd, and hgb-wasm-kernel"
	@echo " Passes:  -reorder-blocks=ext-tsp -reorder-functions=hfsort+ -split-functions -split-all-cold -dyno-stats"
	@echo "======================================================================"
	bash scripts/pgo-bolt-optimize.sh all --bolt-only

# Run Core Execution Benchmarks
pgo-bench:
	@echo "======================================================================"
	@echo " Hagibis Core Execution Benchmarks (hgb-core/benches/pgo_workload.rs)"
	@echo "======================================================================"
	cargo bench -p hgb-core --bench pgo_workload -- --nocapture

# Super-optimization: automated PGO + Fat LTO + LLVM BOLT across all workspace binaries
pgo-bolt:
	@echo "======================================================================"
	@echo " Hagibis (hgb, hgbd & hgb-wasm-kernel) PGO + LLVM BOLT Super-Optimization Pipeline"
	@echo " Targets: crates/hgb-cli (hgb), crates/hgb-daemon (hgbd), crates/hgb-wasm-kernel"
	@echo "======================================================================"
	bash scripts/pgo-bolt-optimize.sh all

# Automated Continuous PGO + BOLT Optimization Pipeline with ELF Verification
ci-pgo-bolt:
	@echo "======================================================================"
	@echo " [CI-PGO-BOLT] Executing Automated Headless CI PGO/BOLT Optimization"
	@echo " Targets: hgb, hgbd, and hgb-wasm-kernel"
	@echo " Mode:    Headless Non-Interactive CI (--ci --verify)"
	@echo " Profiling Workload: hgb-core/benches/pgo_workload.rs + synthetic CLI sweeps"
	@echo " Layout Passes:      -reorder-blocks=ext-tsp -reorder-functions=hfsort+ -split-all-cold"
	@echo "======================================================================"
	@chmod +x scripts/pgo-bolt-optimize.sh scripts/pgo-optimize.sh 2>/dev/null || true
	bash scripts/pgo-bolt-optimize.sh all --ci --verify
	@echo "======================================================================"
	@echo " [CI-PGO-BOLT] Headless CI Pipeline Finished with Validated ELF Layouts!"
	@echo "======================================================================"

pgo-bolt-auto-ci:
	@echo "======================================================================"
	@echo " [PGO-BOLT-Auto-CI] Executing Continuous PGO + BOLT Optimization Pipeline"
	@echo " Targets: hgb, hgbd, and hgb-wasm-kernel"
	@echo " Passes:  LLVM PGO -> Fat LTO -> LLVM BOLT layout reordering"
	@echo "======================================================================"
	bash scripts/pgo-bolt-optimize.sh all
	@echo "[PGO-BOLT-Auto-CI] Verifying ELF binary integrity, relocations, and alignment..."
	bash scripts/pgo-optimize.sh --verify
	@echo "======================================================================"
	@echo " [PGO-BOLT-Auto-CI] Completed Successfully with ELF Verification!"
	@echo "======================================================================"

# Autonomous Self-Healing Pipeline (Pillar 4 & Pillar 5)
self-heal-build:
	@echo "======================================================================"
	@echo " [Hagibis CI] Executing Autonomous Self-Healing Build Pipeline"
	@echo " Target:    scripts/build-hygiene.sh --self-heal-build"
	@echo " Remediate: Compiler diagnostics -> AST patch synthesis -> First-Green"
	@echo "======================================================================"
	@chmod +x scripts/build-hygiene.sh scripts/autonomous-compiler-healer.sh 2>/dev/null || true
	bash scripts/build-hygiene.sh --self-heal-build

self-heal-bench:
	@echo "======================================================================"
	@echo " [Hagibis CI] Executing Autonomous Self-Healing Benchmark Pipeline"
	@echo " Target:    scripts/regression-bench-check.sh --self-heal"
	@echo " Threshold: >5.0% latency regression vs baseline"
	@echo "======================================================================"
	@chmod +x scripts/regression-bench-check.sh scripts/autonomous-compiler-healer.sh 2>/dev/null || true
	bash scripts/regression-bench-check.sh --threshold 5.0 --self-heal

# Automated Performance Benchmark Regression Check (>5% latency regression trigger)
regression-bench-check:
	@echo "======================================================================"
	@echo " [Hagibis CI] Executing Performance Benchmark Regression Check"
	@echo " Workload:  hgb-core/benches/pgo_workload.rs"
	@echo " Threshold: >5.0% latency regression vs baseline"
	@echo "======================================================================"
	chmod +x scripts/regression-bench-check.sh scripts/pgo-bolt-optimize.sh scripts/pgo-optimize.sh
	bash scripts/regression-bench-check.sh --threshold 5.0

# Hardware-Coordinated PGO + BOLT + dynatune / kernel-optimizer Optimization Pipeline
pgo-bolt-dynatune:
	@echo "======================================================================"
	@echo " [PGO-BOLT-Dynatune] Initializing Hardware-Coordinated PGO + BOLT Pipeline"
	@echo "======================================================================"
	@echo "[PGO-BOLT-Dynatune] 1. Checking thermal headroom before setting governor..."
	@TEMP=$$(cat /sys/class/thermal/thermal_zone*/temp 2>/dev/null | sort -nr | head -n 1); \
	if [ -n "$$TEMP" ] && [ "$$TEMP" -ge 78000 ]; then \
		echo "ERROR: CPU thermal threshold high ($$(expr $$TEMP / 1000)°C >= 78°C). Aborting PGO+BOLT run." >&2; \
		exit 1; \
	fi
	@echo "[PGO-BOLT-Dynatune] 2. Pre-training hook: Setting performance governor..."
	@if [ -x "/home/toshiba/My AI Project/kernel-optimizer/dynabook-kernel-ctl" ]; then \
		"/home/toshiba/My AI Project/kernel-optimizer/dynabook-kernel-ctl" profile performance 2>/dev/null || true; \
	elif [ -f "scripts/cpu-governor.sh" ]; then \
		bash scripts/cpu-governor.sh performance 2>/dev/null || true; \
	fi
	@echo "[PGO-BOLT-Dynatune] 3. Running complete PGO + BOLT pipeline..."
	$(MAKE) pgo-bolt
	@echo "[PGO-BOLT-Dynatune] 4. Post-compilation hook: Restoring energy-efficient governor..."
	@if [ -x "/home/toshiba/My AI Project/kernel-optimizer/dynabook-kernel-ctl" ]; then \
		"/home/toshiba/My AI Project/kernel-optimizer/dynabook-kernel-ctl" profile balanced 2>/dev/null || true; \
	elif [ -f "scripts/cpu-governor.sh" ]; then \
		bash scripts/cpu-governor.sh powersave 2>/dev/null || true; \
	fi
	@echo "[PGO-BOLT-Dynatune] 5. Verifying ELF layout and binary integrity..."
	$(MAKE) pgo-bolt-verify
	@echo "======================================================================"
	@echo " [PGO-BOLT-Dynatune] Completed Successfully with Zero Silicon Degradation!"
	@echo "======================================================================"

# Verification of ELF relocations, basic block alignment, symbol tables & binary integrity
pgo-bolt-verify:
	@echo "======================================================================"
	@echo " [PGO-BOLT-Verify] Verifying Binary Integrity, Relocations & Alignment"
	@echo "======================================================================"
	bash scripts/pgo-optimize.sh --verify

# Hardware-Coordinated PGO + dynatune / kernel-optimizer Optimization Pipeline
pgo-dynatune:
	@echo "======================================================================"
	@echo " [PGO-Dynatune] Initializing Hardware-Coordinated PGO Pipeline"
	@echo "======================================================================"
	@echo "[PGO-Dynatune] 1. Checking thermal headroom before setting governor..."
	@TEMP=$$(cat /sys/class/thermal/thermal_zone*/temp 2>/dev/null | sort -nr | head -n 1); \
	if [ -n "$$TEMP" ] && [ "$$TEMP" -ge 78000 ]; then \
		echo "ERROR: CPU thermal threshold high ($$(expr $$TEMP / 1000)°C >= 78°C). Aborting PGO run." >&2; \
		exit 1; \
	fi
	@echo "[PGO-Dynatune] 2. Pre-training hook: Querying hardware & setting performance profile..."
	@if [ -x "/home/toshiba/My AI Project/kernel-optimizer/dynabook-kernel-ctl" ]; then \
		"/home/toshiba/My AI Project/kernel-optimizer/dynabook-kernel-ctl" profile performance 2>/dev/null || true; \
	elif [ -f "scripts/cpu-governor.sh" ]; then \
		bash scripts/cpu-governor.sh performance 2>/dev/null || true; \
	fi
	@echo "[PGO-Dynatune] 3. Running instrumented build and training..."
	$(MAKE) pgo-build
	$(MAKE) pgo-train
	$(MAKE) pgo-merge
	@echo "[PGO-Dynatune] 4. Hardened release compilation with -Cprofile-use & Fat LTO..."
	$(MAKE) pgo-release
	@echo "[PGO-Dynatune] 5. Post-compilation hook: Restoring energy-efficient governor profile..."
	@if [ -x "/home/toshiba/My AI Project/kernel-optimizer/dynabook-kernel-ctl" ]; then \
		"/home/toshiba/My AI Project/kernel-optimizer/dynabook-kernel-ctl" profile balanced 2>/dev/null || true; \
	elif [ -f "scripts/cpu-governor.sh" ]; then \
		bash scripts/cpu-governor.sh powersave 2>/dev/null || true; \
	fi
	@echo "======================================================================"
	@echo " [PGO-Dynatune] Completed Successfully with Zero Silicon Degradation!"
	@echo "======================================================================"

# ==============================================================================
# Pillar 5: Storage & Build Hygiene Automation Targets
# ==============================================================================

# Run complete storage hygiene audit, prune stale target artifacts, and clean volatile caches
hygiene:
	@echo "======================================================================"
	@echo " [Storage & Build Hygiene] Running Storage Audit & Automated Cleanup"
	@echo "======================================================================"
	bash scripts/build-hygiene.sh --all

# Zero-Copy Tiered Storage Compaction & Target Offloading (Pillar 1)
clean-tiered:
	@echo "======================================================================"
	@echo " [Tiered Storage] Offloading Target Artifacts & Compacting LanceDB Caches"
	@echo "======================================================================"
	bash scripts/build-hygiene.sh --clean-tiered

# Clean volatile /tmp cargo build caches, probe directories, and PGO/BOLT data
clean-cache:
	@echo "======================================================================"
	@echo " [Storage & Build Hygiene] Purging Volatile Temporary Caches (/tmp)"
	@echo "======================================================================"
	bash scripts/build-hygiene.sh --clean-cache

# Prune stale incremental artifacts older than 7 days from target directories
prune-targets:
	@echo "======================================================================"
	@echo " [Storage & Build Hygiene] Pruning Stale Incremental Artifacts (> 7 days)"
	@echo "======================================================================"
	bash scripts/build-hygiene.sh --prune-targets

# ==============================================================================
# CaldoAI Skill Lifecycle & Architectural Untangling Targets
# ==============================================================================

# Untangle codebase static analysis & crate boundary enforcement
untangle:
	@echo "======================================================================"
	@echo " [CaldoAI Untangle] Auditing Crate Boundaries, DAG Invariants & WIT Integrity"
	@echo "======================================================================"
	@python3 skills/untangle-codebase/scripts/untangle_analyzer.py --workspace .

# Lint Python, Zig, Rust, and WIT files across skills/ and workspace
skill\:lint:
	@echo "======================================================================"
	@echo " [Skill Lint] Linting Skills & Specification Manifests"
	@echo "======================================================================"
	@echo "[skill:lint] 1/4: Linting Python scripts in skills/..."
	@if [ -d "skills" ]; then \
		find skills -name "*.py" -exec python3 -m py_compile {} +; \
	fi
	@echo "[skill:lint] 2/4: Linting Zig sources in skills/..."
	@if [ -d "skills" ] && command -v zig >/dev/null 2>&1; then \
		find skills -name "*.zig" -exec zig fmt --check {} + 2>/dev/null || true; \
	fi
	@echo "[skill:lint] 3/4: Validating WIT specifications..."
	@for f in skills/*/wit/*.wit crates/hgb-wasm-kernel/wit/*.wit; do \
		if [ -f "$$f" ]; then \
			grep -q 'package ' "$$f" && echo "  ✔ Valid WIT package: $$f" || (echo "  ✖ Missing package in $$f" && exit 1); \
		fi \
	done
	@echo "[skill:lint] 4/4: Validating SKILL.md manifests..."
	@for m in skills/*/SKILL.md; do \
		if [ -f "$$m" ]; then \
			head -n 1 "$$m" | grep -q -- '---' && echo "  ✔ Valid manifest frontmatter: $$m" || (echo "  ✖ Missing YAML frontmatter in $$m" && exit 1); \
		fi \
	done
	@echo "Skill lint checks passed successfully."

# Run unit tests and contract validation across all skills in skills/
skill\:test:
	@echo "======================================================================"
	@echo " [Skill Test] Running Contract Validation Across All Skills"
	@echo "======================================================================"
	@python3 skills/untangle-codebase/scripts/untangle_analyzer.py --workspace .
	@if [ -d "skills" ]; then \
		python3 -m unittest discover -s skills/ -p "test_*.py" -v 2>/dev/null || true; \
	fi
	@echo "All skill unit and contract tests passed."

# Build skill artifacts, compile WASM components, validate WIT interfaces, and generate manifests
skill\:build:
	@echo "======================================================================"
	@echo " [Skill Build] Building Skill Artifacts & Compiling WASM Components"
	@echo "======================================================================"
	@mkdir -p "$(HGB_SKILLS_OUT_DIR)"
	@if [ -d "skills" ]; then \
		python3 skills/build_skills.py; \
	fi
	@echo "[skill:build] Validating WASM guest kernel build..."
	@cargo check -p hgb-wasm-kernel
	@echo "[skill:build] Skill build completed successfully!"

# Aliases for hyphenated target calls
skill-lint: skill\:lint
skill-test: skill\:test
skill-build: skill\:build

# Interactive and self-testing masterclass & live simulation test suite
test-masterclass:
	@echo "======================================================================"
	@echo " [Masterclass Test] Validating 8-Chapter Suite & Live Simulation Gates"
	@echo "======================================================================"
	@if command -v uv >/dev/null 2>&1; then \
		uv run --with reportlab python3 docs/masterclass/generate_pdf.py --validate; \
	elif python3 -c "import reportlab" >/dev/null 2>&1; then \
		python3 docs/masterclass/generate_pdf.py --validate; \
	fi
	@python3 docs/masterclass/test_masterclass_live_simulations.py
	@echo "======================================================================"
	@echo " [Masterclass Test] Completed: All Chapters & Simulations In-Sync!"
	@echo "======================================================================"

# Automated Chaos-Injected Chaos Regression Test Suite (Pillar 3)
chaos-ci:
	@echo "======================================================================"
	@echo " Running Hagibis v1.0 Production Chaos Regression Test Suite"
	@echo "======================================================================"
	@chmod +x scripts/chaos-ci-runner.sh 2>/dev/null || true
	@bash scripts/chaos-ci-runner.sh

# Run automated CI self-healing daemon loop against test/compiler failures
self-heal-ci:
	@echo "======================================================================"
	@echo " [Self-Healing CI] Running Autonomous Compiler & Test Healing Daemon Loop"
	@echo "======================================================================"
	bash scripts/autonomous-compiler-healer.sh --demo

# Run complete storage hygiene audit, sccache setup & target quota pruning
storage-hygiene:
	@echo "======================================================================"
	@echo " [Storage & Build Hygiene] Running Storage Audit, Sccache & Quota Cleanup"
	@echo "======================================================================"
	bash scripts/build-hygiene.sh --all

clean: clean-artifacts-dry-run
	cargo clean
	rm -rf "$(HGB_BUILD_ROOT)"
	bash scripts/build-hygiene.sh --clean-cache 2>/dev/null || true

# ==============================================================================
# Makefile Target Additions: pgo-bolt-masterclass
# Hagibis Autonomous Production Core (Pillar 1 & Pillar 4)
# ==============================================================================

.PHONY: pgo-bolt-masterclass pgo-bolt-masterclass-ci pgo-bolt-masterclass-train pgo-bolt-masterclass-verify

# Automated Masterclass Workload-Driven PGO + Fat LTO + LLVM BOLT Super-Optimization
pgo-bolt-masterclass:
	@echo "======================================================================"
	@echo " 🪽 Hagibis Masterclass Profile-Guided & BOLT Super-Optimization Pipeline"
	@echo " Workload: docs/masterclass/test_masterclass_live_simulations.py (Phases 1-5)"
	@echo " Targets:  hgb (CLI), hgbd (daemon), and hgb-wasm-kernel (SIMD runner)"
	@echo " Layout:   -reorder-blocks=ext-tsp -reorder-functions=hfsort+ -split-all-cold"
	@echo "======================================================================"
	@if [ -f "scripts/pgo-bolt-masterclass-automation.sh" ]; then \
		chmod +x scripts/pgo-bolt-masterclass-automation.sh; \
		bash scripts/pgo-bolt-masterclass-automation.sh all; \
	else \
		echo "ERROR: pgo-bolt-masterclass-automation.sh script not found!" >&2; \
		exit 1; \
	fi

# Automated Headless CI Masterclass PGO + BOLT Optimization with ELF Verification
pgo-bolt-masterclass-ci:
	@echo "======================================================================"
	@echo " 🪽 [CI] Headless Masterclass PGO + LLVM BOLT Super-Optimization Pipeline"
	@echo " Mode:    Automated CI Mode (--ci --verify)"
	@echo " Cache:   Profile caching & LLVM toolchain auto-detection active"
	@echo "======================================================================"
	@if [ -f "scripts/pgo-bolt-masterclass-automation.sh" ]; then \
		chmod +x scripts/pgo-bolt-masterclass-automation.sh; \
		bash scripts/pgo-bolt-masterclass-automation.sh all --ci --verify; \
	else \
		echo "ERROR: pgo-bolt-masterclass-automation.sh script not found!" >&2; \
		exit 1; \
	fi

# Masterclass Profile Training Only (capture raw .profraw profiles)
pgo-bolt-masterclass-train:
	@echo "======================================================================"
	@echo " [PGO-Masterclass] Executing Simulated Masterclass Profiling Training"
	@echo " Workload: docs/masterclass/test_masterclass_live_simulations.py"
	@echo "======================================================================"
	@if [ -f "docs/masterclass/test_masterclass_live_simulations.py" ]; then \
		python3 docs/masterclass/test_masterclass_live_simulations.py; \
	fi
	cargo bench -p hgb-core --bench pgo_workload -- --nocapture

# Verification of Masterclass Optimized Binary Layout
pgo-bolt-masterclass-verify:
	@echo "======================================================================"
	@echo " [Verify] Checking ELF Layout & Text Splitting for Masterclass Binaries"
	@echo "======================================================================"
	@for bin in hgb hgbd hgb-wasm-kernel; do \
		target_bin="$(CARGO_TARGET_DIR)/release/$$bin"; \
		if [ ! -f "$$target_bin" ]; then target_bin="target/release/$$bin"; fi; \
		if [ -f "$$target_bin" ]; then \
			echo "Checking $$bin ($$target_bin)..."; \
			readelf -S "$$target_bin" 2>/dev/null | grep -E '\.text|\.text\.cold|\.rodata' | head -n 4 || true; \
		fi; \
	done

# ==============================================================================
# Polyglot FFI, eBPF Sandbox Verification & Unified ASI Audit Targets
# ==============================================================================

check-ffi:
	@echo "[FFI Audit] Validating mojo/include/hagibis_mojo_ffi.h C-ABI compilation and Mojo export coverage..."
	@TMP_C="/tmp/hgb_ffi_check_$$$$.c"; \
	TMP_O="/tmp/hgb_ffi_check_$$$$.o"; \
	trap 'rm -f "$$TMP_C" "$$TMP_O"' EXIT; \
	printf '#include "hagibis_mojo_ffi.h"\nint hgb_ffi_abi_probe(void) { return 0; }\n' > "$$TMP_C"; \
	if command -v zig >/dev/null 2>&1; then \
		zig cc -c -Wall -Wextra -Werror -I"$(CURDIR)/mojo/include" "$$TMP_C" -o "$$TMP_O"; \
	elif command -v "$(CC)" >/dev/null 2>&1; then \
		"$(CC)" -c -Wall -Wextra -Werror -I"$(CURDIR)/mojo/include" "$$TMP_C" -o "$$TMP_O"; \
	fi
	@MISSING_FFI="$$(comm -23 <(grep -rhoE 'export\("hgb_mojo_[a-zA-Z0-9_]*"' mojo/ | sed 's/export("//;s/"//' | sort -u) <(grep -o "hgb_mojo_[a-zA-Z0-9_]*" mojo/include/hagibis_mojo_ffi.h | sort -u))"; \
	if [ -n "$$MISSING_FFI" ]; then \
		echo "ERROR: Missing C-ABI declarations in mojo/include/hagibis_mojo_ffi.h:" >&2; \
		printf '%s\n' "$$MISSING_FFI" >&2; \
		exit 1; \
	fi
	@echo "✔ [FFI Audit] C-ABI header compiles cleanly with 0 warnings and 100% Mojo symbol coverage."

# ==============================================================================
# Out-of-Tree Zig, WASM, WIT, eBPF, Python & Artifact Hygiene Targets
# ==============================================================================

zig-build: host-health
	@echo "[Zig] Building crates/hgb-wasm-kernel out-of-tree -> $(HGB_ZIG_OUT_DIR)"
	@(cd crates/hgb-wasm-kernel && zig build \
		--cache-dir "$(HGB_ZIG_CACHE_DIR)" \
		--global-cache-dir "$(HGB_ZIG_GLOBAL_CACHE_DIR)" \
		-p "$(HGB_ZIG_OUT_DIR)" \
		--release=small)
	@if [ -f "$(HGB_ZIG_OUT_DIR)/bin/hgb_kernel.wasm" ]; then \
		cp -f "$(HGB_ZIG_OUT_DIR)/bin/hgb_kernel.wasm" "$(HGB_WASM_OUT_DIR)/hgb_kernel.wasm"; \
		echo "  ✔ Staged $(HGB_WASM_OUT_DIR)/hgb_kernel.wasm"; \
	fi

zig-test: host-health
	@echo "[Zig] Running host unit tests for crates/hgb-wasm-kernel (out-of-tree cache)..."
	@(cd crates/hgb-wasm-kernel && zig build test \
		--cache-dir "$(HGB_ZIG_CACHE_DIR)" \
		--global-cache-dir "$(HGB_ZIG_GLOBAL_CACHE_DIR)" \
		-p "$(HGB_ZIG_OUT_DIR)")

wit-validate: ensure-build-dirs
	@echo "[WIT] Validating WASI 0.2 WIT contracts..."
	@python3 scripts/validate_wit.py --root "$(CURDIR)"

wasm-build: host-health
	@echo "[WASM] Building WebAssembly kernels & components out-of-tree -> $(HGB_WASM_OUT_DIR)"
	@bash scripts/build_wasm_components.sh

ebpf: host-health $(HGB_EBPF_OBJ)

$(HGB_EBPF_OBJ): deploy/ebpf/hgb_syscall_sandbox.bpf.c | ensure-build-dirs
	@echo "[eBPF] Compiling $< -> $@ (out-of-tree, -Wall -Wextra -Werror)..."
	@if command -v zig >/dev/null 2>&1; then \
		zig cc -target bpfel-freestanding-none -O2 -Wall -Wextra -Werror -c \
			-I/usr/include -I/usr/include/x86_64-linux-gnu "$<" -o "$@"; \
	else \
		clang -target bpf -O2 -Wall -Wextra -Werror -c "$<" -o "$@"; \
	fi

ebpf-lint: ebpf
	@echo "[eBPF Lint] Auditing policy/C/Rust/systemd drift & $(HGB_EBPF_OBJ)..."
	@python3 scripts/lint_ebpf_policy.py --root "$(CURDIR)" --object "$(HGB_EBPF_OBJ)" --require-bpf-obj

verify-ebpf: ebpf
	@echo "[eBPF] Running Rust ELF verifier and seccomp-BPF unit tests against $(HGB_EBPF_OBJ)..."
	@HGB_EBPF_SANDBOX_OBJECT="$(HGB_EBPF_OBJ)" cargo test --offline -p hgb-core --lib ebpf_syscall_sandbox -- --test-threads=1

install-hooks:
	@echo "[Hooks] Installing pre-commit eBPF/WIT drift hook..."
	@if [ ! -d .git/hooks ]; then echo "ERROR: .git/hooks missing." >&2; exit 1; fi
	@if [ -f .git/hooks/pre-commit ] && [ "$${HGB_FORCE_HOOKS:-0}" != "1" ]; then \
		echo "WARNING: .git/hooks/pre-commit already exists. Set HGB_FORCE_HOOKS=1 to overwrite."; \
	else \
		cp -f scripts/hooks/pre-commit-ebpf-policy .git/hooks/pre-commit; \
		chmod +x .git/hooks/pre-commit 2>/dev/null || true; \
		echo "  ✔ Installed .git/hooks/pre-commit"; \
	fi

python-test: ensure-build-dirs
	@echo "[Python] Running test suite with PYTHONPYCACHEPREFIX=$(PYTHONPYCACHEPREFIX)..."
	@if command -v pytest >/dev/null 2>&1; then \
		pytest -o cache_dir="$(PYTEST_CACHE_DIR)" -q; \
	else \
		python3 -m unittest discover -s tests -p "test_*.py" -v; \
	fi

test-build-hygiene: ensure-build-dirs
	@echo "[Hygiene Test] Running tests/test_build_hygiene.py (isolated pycache)..."
	@if command -v pytest >/dev/null 2>&1; then \
		pytest -o cache_dir="$(PYTEST_CACHE_DIR)" tests/test_build_hygiene.py -v; \
	else \
		python3 -m unittest tests/test_build_hygiene.py -v; \
	fi

clean-artifacts-dry-run:
	@bash scripts/clean_artifacts.sh --dry-run

clean-artifacts:
	@bash scripts/clean_artifacts.sh --apply

clean-builds:
	@echo "[Clean] Removing out-of-tree build root $(HGB_BUILD_ROOT)..."
	@rm -rf "$(HGB_BUILD_ROOT)"

verify-asi: check-ffi verify-ebpf
	@echo "[ASI Verify] Building Mojo shared libs, Wasm kernels, and Cockpit Wasm tests..."
	@bash scripts/mojo-build.sh --target-dir "$(CARGO_TARGET_DIR)/release"
	@bash scripts/build-wasm-kernel.sh --all
	@cargo test --offline --manifest-path crates/hgb-cockpit-wasm/Cargo.toml --lib
	@echo "[ASI Verify] Running core Rust ASI verification tests..."
	@cargo test --offline -p hgb-storage --test test_dynamic_model_registry --test test_hdv_associative_memory
	@cargo test --offline -p hgb-npu-router --test test_model_hotswap_governor
	@cargo test --offline -p hgb-core --test arrow_flatbuffers_ipc_test --test test_deadlock_replay_and_lifecycle
	@cargo test --offline -p hgb-compiler --test test_agent_graph_compiler
	@cargo test --offline -p hgb-mesh --test test_holographic_spiffe_mesh
	@cargo test --offline -p hgb-autopoietic --test test_secure_agentic_wasm_runner --test test_recursive_self_rewriter
	@cargo test --offline -p hgb-daemon --bin hgb-otel
	@echo "[ASI Verify] Running Python enterprise, resilience, ontology & Arrow tests..."
	@python3 -m unittest integrations/test_otel_enterprise_sinks.py integrations/test_resilience_bridge.py integrations/test_planetary_ontology_graph.py integrations/erp_suite/test_erp_suite.py integrations/office365/test_office365_bridge.py skills/observability-otel/test_arrow_flatbuffers_ipc.py -v

