# Hagibis v2.0.0 — Sovereign Systems Interactive Workshop Handbook
### *From First `hgb doctor` to Zero-Trust Kernel-Enforced Agent Swarms*

**Edition:** v2.0.0 (`afa74f0` / code `476e512`) · **Repository:** `github.com/CharleGutierrez/hagibis` (`/media/toshiba/Lexar/hagibis`)  
**Format:** Self-Paced or Instructor-Led Interactive Lab Handbook (4 Tracks · 12 Modules · 1 Capstone · 3 Appendices)  
**Estimated Total Time:** ~10–12 hours (two full workshop days or four 2.5-hour tracks)

> **Print & Facilitation Guide:** Every module uses a consistent interactive cadence: **Objectives → Concept Walkthrough → Hands-On Lab → Verification Checklist → Stretch Challenge → Checkpoint Quiz → Troubleshooting Hint**. Quiz answers are intentionally isolated in **Appendix A** so learners can test recall before flipping to the key.

---

## Welcome & Workshop Architecture

**Hagibis v2.0.0** is a sovereign, multi-runtime systems and AI orchestration platform built around a 12-crate Rust workspace (`Cargo.toml` v2.0.0 compiled with `lto="fat"`, `opt-level=3`, `strip=true`, `panic="abort"`), hardened C/Mojo 1.2.0 numeric governance, capability-guarded WebAssembly kernels, fail-closed eBPF syscall enforcement, persistent ACIDic outboxes, non-blocking hardware telemetry, and zero-trust Model Context Protocol (MCP) agent orchestration.

### Curriculum Roadmap

```mermaid
flowchart LR
    T1["Track 1: Complete Beginner\nM1–M3 (~2h)"] --> T2["Track 2: Intermediate Operator\nM4–M6 (~2.5h)"]
    T2 --> T3["Track 3: Advanced Systems Engineer\nM7–M9 (~3h)"]
    T3 --> T4["Track 4: Sovereign Security Architect\nM10–M12 (~3h)"]
    T4 --> CAP["Capstone Project\nSovereign Workflow Drill (~1.5h)"]
```

| Track | Level | Modules | Core Outcome |
| :--- | :--- | :--- | :--- |
| **Track 1** | Complete Beginner | M1, M2, M3 | Verify binaries, navigate the Cockpit safely, isolate edits in sandboxes |
| **Track 2** | Intermediate Operator | M4, M5, M6 | Operate systemd units/ports, handle remount storage, drive `hgb agy` workflows |
| **Track 3** | Advanced Systems & Enterprise | M7, M8, M9 | Master ACID outboxes & circuit breakers, lock-free telemetry, hardened C/Rust/Mojo FFI |
| **Track 4** | Sovereign Security Architect | M10, M11, M12 | Enforce cross-runtime policy, eBPF fail-closed syscall sandboxing, zero-trust MCP swarms |
| **Capstone** | Sovereign Architect | Final Drill | Execute a verified end-to-end zero-trust workflow across every subsystem |

### Prerequisites & Ground-Truth Environment Checklist

Before starting Module 1, verify your lab environment meets these requirements:

- Linux workstation with access to `/media/toshiba/Lexar/hagibis` (or your local checkout of `github.com/CharleGutierrez/hagibis`).
- Installed Hagibis v2.0.0 binaries in `/home/toshiba/.cargo/bin/` (symlinked from `~/.local/bin/`): `hgb`, `hgbd`, `hgb-otel`, `hgb-wasm-kernel`.
- Python 3 (for `integrations/` and `unittest` suites), `bash`, `ss`, `systemctl --user`, `cargo` (for Rust tests), and `zig` (required for M9 C-FFI build and M11 eBPF compilation).

> **Five Verified Platform Gotchas — Read Before Lab 1**
> 1. **`vfat` Repository Filesystem:** `/media/toshiba/Lexar/hagibis` is formatted `vfat`. You cannot `chmod +x` files or create Unix domain sockets inside `/media/`. Invoke scripts via `bash` or `python3`, and always build Rust crates with `CARGO_TARGET_DIR=/var/tmp/hagibis-lexar-target`.
> 2. **Shared Library Name Collision:** Both the C-hardened governor (`~/.local/lib/`) and the Mojo 1.2 governor (`/var/tmp/hagibis-target/release/`) can emit `libhgb_mojo_governor.so`. Override the C-hardened library name with `HGB_MOJO_C_LIB_NAME=libhgb_mojo_governor_c.so`.
> 3. **Systemd Variable Expansion:** Systemd does **not** expand environment variables inside `WorkingDirectory=`; variable expansion only applies inside `ExecStart=`.
> 4. **Harmless Secondary Port `8970` Warning:** If primary `hgbd` already owns `0.0.0.0:8970` (`DEFAULT_P2P_MCP_PORT`), a secondary listener warning on `8970` is benign.
> 5. **Strict Anti-Bot Compliance:** Never attempt to bypass CAPTCHAs or anti-bot gates. `integrations/web_crawler_agent/` enforces a halt-and-report policy on challenged resources.

---

# Track 1 — Complete Beginner
*Estimated Track Time: ~2 hours · Focus: Orientation, Safe Cockpit Usage, and Sandboxed Editing*

---

## Module 1 — Welcome to Hagibis, Installation Check & `hgb doctor`

**Difficulty:** Beginner (`★☆☆☆`) · **Duration:** 35 minutes

### Learning Objectives
By the end of this module, you will be able to:
- Identify the four installed Hagibis v2.0.0 binaries and explain the role of the 12-crate Rust workspace.
- Navigate the `vfat` constraint on `/media/toshiba/Lexar/hagibis` without hitting permission or socket errors.
- Run `hgb --version`, `hgb doctor`, and `hgb-wasm-kernel --status` to establish a verified baseline health snapshot.

### Concept Walkthrough
Hagibis v2.0.0 separates its runtime into four focused user-space binaries installed under `/home/toshiba/.cargo/bin/` (and symlinked into `~/.local/bin/` so they are on standard interactive `PATH`s):

| Binary | Primary Responsibility |
| :--- | :--- |
| `hgb` | Operator CLI, interactive chat/cockpit launcher, sandbox commands, and `hgb agy` bridge |
| `hgbd` | Resident background daemon coordinating swarm/P2P MCP (`0.0.0.0:8970`) and runtime orchestration |
| `hgb-otel` | Telemetry binary working alongside the resident `hgb-otel-sink.service` collector |
| `hgb-wasm-kernel` | Standalone WebAssembly kernel runner/inspector (`--status`, `--manifest`, `--simd-test`, `--bench`) |

Under the hood, these binaries are compiled from a **12-crate Rust workspace** defined in `Cargo.toml` (v2.0.0): `hgb-cli`, `hgb-daemon`, `hgb-core`, `hgb-storage`, `hgb-wasm-kernel`, `wat`, `hgb-mesh`, `hgb-compiler`, `hgb-npu-router`, `hgb-autopoietic`, `hgb-office-bridge`, and `hgb-nextgen` — plus the standalone browser UI crate `crates/hgb-cockpit-wasm` compiled to `assets/hgb_cockpit_wasm.wasm`.

Release builds are aggressively hardened and stripped in `Cargo.toml`: `lto="fat"`, `opt-level=3`, `strip=true`, and `panic="abort"`. Because the repository checkout lives on a `vfat` volume (`/media/toshiba/Lexar/hagibis`), keep build artifacts off the drive using `CARGO_TARGET_DIR=/var/tmp/hagibis-lexar-target`.

### Hands-On Lab: Baseline Binary & Health Audit

1. Verify that all four binaries resolve cleanly and check symlinks:
   ```bash
   ls -la /home/toshiba/.cargo/bin/hgb /home/toshiba/.cargo/bin/hgbd \
          /home/toshiba/.cargo/bin/hgb-otel /home/toshiba/.cargo/bin/hgb-wasm-kernel
   ls -la ~/.local/bin/hgb ~/.local/bin/hgbd ~/.local/bin/hgb-otel ~/.local/bin/hgb-wasm-kernel
   ```
2. Confirm the CLI version and run your first full diagnostic sweep:
   ```bash
   hgb --version
   hgb doctor
   ```
3. Inspect the standalone Wasm kernel status and manifest:
   ```bash
   hgb-wasm-kernel --version
   hgb-wasm-kernel --status
   hgb-wasm-kernel --manifest
   ```
4. Inspect the repository location and verify the active filesystem type (`vfat`):
   ```bash
   cd /media/toshiba/Lexar/hagibis
   findmnt -T /media/toshiba/Lexar/hagibis
   ```

### Expected Output / What to Look For
- [ ] `hgb --version` outputs `hgb 2.0.0`.
- [ ] All four binaries (`hgb`, `hgbd`, `hgb-otel`, `hgb-wasm-kernel`) exist in `/home/toshiba/.cargo/bin/` and are symlinked from `~/.local/bin/`.
- [ ] `hgb doctor` completes cleanly and reports live diagnostics for your environment.
- [ ] `hgb-wasm-kernel --status` and `--manifest` display the kernel runtime status and manifest details without panicking.
- [ ] `findmnt` confirms `vfat` on `/media/toshiba/Lexar/hagibis` (explaining why scripts are invoked with `bash`/`python3` and Rust uses `/var/tmp/hagibis-lexar-target`).

### Try It Yourself / Stretch Challenge
Run `hgb-wasm-kernel --simd-test` and `hgb-wasm-kernel --bench`. Record the observed output in your lab notes, then inspect `hgb-wasm-kernel --help` to review every supported standalone flag.

### Checkpoint Quiz (Q1)
> **Q1.** You run a script inside `/media/toshiba/Lexar/hagibis` and see a permission error after trying `chmod +x`. You also want to run `cargo test`. What **two** rules immediately resolve both issues?
> - **A)** Remount `/media` with `exec` and pass `panic=unwind` to Cargo.
> - **B)** Invoke scripts via `bash`/`python3` and set `CARGO_TARGET_DIR=/var/tmp/hagibis-lexar-target`.
> - **C)** Copy binaries into `/media/toshiba/Lexar/hagibis/bin` and run as root.
> - **D)** Replace `hgb` with `hgb-wasm-kernel --status`.

*(Answer in Appendix A)*

### Troubleshooting Hint
If `hgb: command not found` appears, confirm `~/.local/bin` and `/home/toshiba/.cargo/bin` are included in `$PATH` (`export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"`), and avoid invoking `./script.sh` directly inside the `vfat` repo directory.

---

## Module 2 — Your First Cockpit Session, Auth & Safe Vibe Coding

**Difficulty:** Beginner (`★☆☆☆`) · **Duration:** 40 minutes

### Learning Objectives
By the end of this module, you will be able to:
- Authenticate safely with `hgb login` and navigate the interactive entrypoints (`hgb`, `hgb chat`, `hgb --classic`, `hgb menu`).
- Resume prior work with `hgb resume` and dispatch focused actions with `hgb do`.
- Locate optional advanced developer surfaces (`hgb desktop-ide`, `hgb model-pull`, `hgb gpu-bench`) and know when to use them.

### Concept Walkthrough
Hagibis meets you where you prefer to work. Rather than forcing one rigid interface, `hgb` exposes layered interaction modes:

- **Default Interactive Cockpit (`hgb` / `hgb chat`):** Modern interactive coding and orchestration session.
- **Classic Terminal Mode (`hgb --classic`):** Lightweight terminal-first workflow ideal for constrained SSH sessions or low-overhead troubleshooting.
- **Guided Menu (`hgb menu`):** Quick selector when you want discoverability instead of memorizing subcommands.
- **Continuity (`hgb resume`):** Picks up where your last session stopped so context is preserved cleanly.
- **Direct Task Execution (`hgb do`):** Hands a concise directive straight to Hagibis.
- **Authentication (`hgb login`):** Establishes your credentials cleanly without pasting raw tokens into shell history or repo files.

For operators who also use graphical or local-model workflows, Hagibis ships companion entrypoints: `hgb desktop-ide` (desktop IDE launcher), `hgb model-pull` (local model retrieval), `hgb gpu-bench` (GPU benchmark utility), and `hgb proxy` (proxy entrypoint).

### Hands-On Lab: Launching, Navigating & Resuming Safely

1. Check your interactive menu and classic terminal launch options safely (press quit/exit after inspecting):
   ```bash
   hgb menu
   ```
2. Check authentication flow without modifying credentials on a shared lab box (or complete login if this is your personal workstation):
   ```bash
   hgb login
   ```
3. Launch a classic session, inspect the interface, and exit cleanly:
   ```bash
   hgb --classic
   ```
4. Launch the default chat/cockpit mode and test session continuity:
   ```bash
   hgb chat
   # Exit cleanly, then verify resumption:
   hgb resume
   ```
5. Review the direct-action entrypoint and optional workstation utilities:
   ```bash
   hgb do
   hgb desktop-ide
   ```
   *(If `hgb desktop-ide` expects a graphical display and you are over SSH, note that behavior cleanly and continue to the verification checklist.)*

### Expected Output / What to Look For
- [ ] `hgb menu` opens an interactive menu listing Hagibis workflows.
- [ ] `hgb --classic` launches cleanly in a standard terminal without rendering glitches.
- [ ] `hgb chat` and `hgb resume` work as a pair so interrupted tasks can be continued without starting from zero.
- [ ] No secrets or API tokens were pasted into git-tracked files inside `/media/toshiba/Lexar/hagibis`.

### Try It Yourself / Stretch Challenge
Open a browser to the local Cockpit PWA at `http://127.0.0.1:8998` (if `hagibis.service` is active; we inspect systemd in Module 4) and compare the web Cockpit experience with `hgb --classic`. Also note how `hgb proxy`, `hgb gpu-bench`, and `hgb model-pull` fit into a local-first workstation setup.

### Checkpoint Quiz (Q2)
> **Q2.** You are connected over a minimal SSH terminal and want to continue yesterday's interrupted Hagibis session using low-overhead classic rendering. Which commands match those two needs?
> - **A)** `hgb --version` and `hgb desktop-ide`
> - **B)** `hgb --classic` and `hgb resume`
> - **C)** `hgb model-pull` and `hgb gpu-bench`
> - **D)** `hgb proxy` and `hgb daemon`

*(Answer in Appendix A)*

### Troubleshooting Hint
If `hgb login` or `hgb resume` cannot locate local state, confirm your `$HOME` matches the user owning `~/.local/bin/` and check `hgb doctor` first to verify environment paths before troubleshooting credentials.

---

## Module 3 — Safe Sandboxed Changes (`cow-sandbox`, `speculative-sandbox`, `submarine`)

**Difficulty:** Beginner (`★★☆☆`) · **Duration:** 45 minutes

### Learning Objectives
By the end of this module, you will be able to:
- Distinguish copy-on-write isolation (`hgb cow-sandbox`), speculative execution (`hgb speculative-sandbox`), and deep containment (`hgb submarine`).
- Explain how `hgb tournament`, `hgb bisect`, and `hgb blast-radius` reduce the risk of autonomous or experimental code changes.
- Select the right safety wrapper before letting any agent modify production files.

### Concept Walkthrough
"Vibe coding" becomes engineering when every risky change starts inside a reversible boundary. Hagibis v2.0.0 ships six first-class safety and analysis commands right inside `hgb`:

| Command | Safety Mental Model | When to Reach for It |
| :--- | :--- | :--- |
| `hgb cow-sandbox` | Copy-on-Write workspace isolation | Trying refactors or patches without mutating your original tree until you approve |
| `hgb speculative-sandbox` | Speculative branching/evaluation | Testing an uncertain approach before committing runtime side effects |
| `hgb submarine` | Deep/submerged isolated execution | Running sensitive or exploratory operations under strict separation |
| `hgb tournament` | Side-by-side candidate comparison | Letting multiple candidate implementations compete objectively |
| `hgb bisect` | Binary-search regression hunting | Pinpointing the exact step that broke a previously passing check |
| `hgb blast-radius` | Impact scope estimation | Checking what subsystems/files a change can affect before applying it |

```mermaid
flowchart TD
    IDEA["Proposed Change"] --> BR["hgb blast-radius\nAssess impact scope"]
    BR -->|"Low / Local"| COW["hgb cow-sandbox\nCopy-on-Write edit"]
    BR -->|"Uncertain Design"| SPEC["hgb speculative-sandbox\nor hgb tournament"]
    BR -->|"High Risk / Untrusted"| SUB["hgb submarine\nDeep containment"]
    COW & SPEC & SUB --> CHECK{"Tests Pass?"}
    CHECK -->|"No"| BISECT["hgb bisect\nIsolate regression"]
    CHECK -->|"Yes"| PROMOTE["Promote Verified Change"]
```

### Hands-On Lab: Mapping Risk to Sandbox Mode

1. Inspect the command surface for the three sandbox commands and three analysis commands:
   ```bash
   cd /media/toshiba/Lexar/hagibis
   hgb blast-radius
   ```
2. Practice running the isolated sandbox entrypoints interactively (read each prompt carefully before confirming any action):
   ```bash
   hgb cow-sandbox
   hgb speculative-sandbox
   hgb submarine
   ```
3. Inspect the comparison and regression-triage helpers:
   ```bash
   hgb tournament
   hgb bisect
   ```
4. Verify your repository stayed completely clean after exploring:
   ```bash
   git -C /media/toshiba/Lexar/hagibis status --short
   ```

### Expected Output / What to Look For
- [ ] You ran `hgb blast-radius` to understand change scope before applying edits.
- [ ] You can articulate the difference between `cow-sandbox` (copy-on-write), `speculative-sandbox` (speculative trial), and `submarine` (deep containment).
- [ ] `git status --short` shows zero unintended modifications to tracked repository files.

### Try It Yourself / Stretch Challenge
Draft a one-page **Team Change Policy** mapping three realistic engineering tasks (a typo fix, a dependency upgrade touching storage paths, and testing an untrusted third-party snippet) to `cow-sandbox`, `speculative-sandbox` + `tournament`, `blast-radius`, `bisect`, and `submarine`.

### Checkpoint Quiz (Q3)
> **Q3.** A teammate wants to evaluate three competing refactor ideas without altering the live working tree, and if a regression sneaks in later, quickly isolate which step introduced it. Which **pair** of `hgb` commands is tailor-made for this?
> - **A)** `hgb menu` and `hgb login`
> - **B)** `hgb tournament` and `hgb bisect`
> - **C)** `hgb model-pull` and `hgb gpu-bench`
> - **D)** `hgb daemon` and `hgb proxy`

*(Answer in Appendix A)*

### Troubleshooting Hint
Remember that `/media/toshiba/Lexar/hagibis` is `vfat` (no POSIX `chmod +x` or Unix sockets). If any sandboxed workflow compiles Rust or opens local IPC sockets, verify `CARGO_TARGET_DIR=/var/tmp/hagibis-lexar-target` is exported in your environment.

---

# Track 2 — Intermediate Operator
*Estimated Track Time: ~2.5 hours · Focus: Systemd Services, Dynamic Storage, and Antigravity CLI*

---

## Module 4 — Resident Services, Systemd Drop-Ins & Live Ports

**Difficulty:** Intermediate (`★★☆☆`) · **Duration:** 50 minutes

### Learning Objectives
By the end of this module, you will be able to:
- Verify all five active user systemd units and timers that keep Hagibis running continuously.
- Map every live local port (`8998`, `8084`, `8085`, `8970`) to its exact Hagibis subsystem.
- Audit systemd drop-ins and system-level hardening files (`10-lexar-mount.conf`, `hagibis.env.example`, `hagibis-system.service`) without tripping over `WorkingDirectory=` env-expansion gotchas.

### Concept Walkthrough
In production or persistent workstation mode, Hagibis runs as a coordinated set of **user systemd units and timers**:

| Unit / Timer | Type | Role |
| :--- | :--- | :--- |
| `hgbd.service` | Service | Core Hagibis daemon (`hgb daemon` / `hgbd`) & P2P MCP swarm listener |
| `hgb-otel-sink.service` | Service | Resident OpenTelemetry / hardware metrics collector sink |
| `hagibis.service` | Service | Primary Hagibis platform service |
| `hgb-build-hygiene.timer` | Timer | Periodic build hygiene maintenance |
| `hgb-governor-loop.timer` | Timer | Periodic adaptive governor control loop |

Deployment templates and drop-ins live under `deploy/systemd/`:
- `deploy/systemd/10-lexar-mount.conf` — drop-in ensuring the Lexar mount dependency is respected.
- `deploy/systemd/hagibis.env.example` — template documenting operator environment variables.
- `deploy/systemd/hagibis-system.service` — system-level hardened unit enforcing `HGB_EBPF_FAIL_CLOSED=1` and `ExecStartPre` validation.

**Live Port Map:**

| Bind Address | Port | Subsystem |
| :--- | :--- | :--- |
| `127.0.0.1` | `8998` | Cockpit PWA (loopback only) |
| `127.0.0.1` | `8084` | Cockpit HUD WebSocket (loopback only) |
| `127.0.0.1` | `8085` | Enterprise Control Plane (loopback only) |
| `0.0.0.0` | `8970` | P2P MCP swarm (`DEFAULT_P2P_MCP_PORT`) |

> **Systemd Gotcha:** Systemd does **not** expand `$VAR` or `${VAR}` inside `WorkingDirectory=`. Environment variable expansion only works inside `ExecStart=` (and `ExecStartPre=` / `ExecStop=` lines). Always use literal paths in `WorkingDirectory=`.

### Hands-On Lab: Live Service, Port & Unit Audit

1. Verify all five user units and timers are active:
   ```bash
   systemctl --user status hgbd.service hgb-otel-sink.service hagibis.service \
     hgb-build-hygiene.timer hgb-governor-loop.timer --no-pager
   ```
2. Inspect all scheduled user timers to see last/next trigger times:
   ```bash
   systemctl --user list-timers 'hgb-*' --no-pager
   ```
3. Verify the four live TCP listeners (`8998`, `8084`, `8085`, `8970`):
   ```bash
   ss -tulpn | grep -E ':(8998|8084|8085|8970)\b'
   ```
4. Read and validate the systemd deployment artifacts inside the repo:
   ```bash
   cd /media/toshiba/Lexar/hagibis
   cat deploy/systemd/10-lexar-mount.conf
   cat deploy/systemd/hagibis.env.example
   grep -E 'WorkingDirectory=|ExecStartPre=|HGB_EBPF_FAIL_CLOSED' deploy/systemd/hagibis-system.service
   systemd-analyze verify deploy/systemd/hagibis-system.service || true
   ```
5. Check recent journal entries for `hgbd.service` (confirming any secondary port `8970` notice):
   ```bash
   journalctl --user -u hgbd.service -n 25 --no-pager
   ```

### Expected Output / What to Look For
- [ ] All five units/timers (`hgbd.service`, `hgb-otel-sink.service`, `hagibis.service`, `hgb-build-hygiene.timer`, `hgb-governor-loop.timer`) show `active`.
- [ ] Ports `8998`, `8084`, and `8085` bind strictly to loopback (`127.0.0.1`), while `8970` (`DEFAULT_P2P_MCP_PORT`) binds `0.0.0.0`.
- [ ] `deploy/systemd/hagibis-system.service` explicitly enforces `HGB_EBPF_FAIL_CLOSED=1` and contains an `ExecStartPre` check.
- [ ] `WorkingDirectory=` uses a literal path, not an unexpanded environment variable.

### Try It Yourself / Stretch Challenge
Run `hgb daemon` only after checking `ss -tulpn | grep :8970` — observe why running a second listener warns about port `8970` already being owned by primary `hgbd` (and why that warning is harmless when primary `hgbd` is healthy). Compare user-unit isolation with `deploy/systemd/hagibis-system.service`.

### Checkpoint Quiz (Q4)
> **Q4.** You edit a systemd drop-in to set `WorkingDirectory=${HGB_ROOT}` and restart the unit, and it fails immediately. Meanwhile, another log line says a secondary P2P swarm listener couldn't bind `8970` even though `hgbd.service` is active and owns `0.0.0.0:8970`. What is the correct diagnosis?
> - **A)** Systemd does not expand env vars in `WorkingDirectory=` (only in `ExecStart=`); the secondary `8970` warning is harmless because primary `hgbd` already owns `0.0.0.0:8970`.
> - **B)** Port `8970` should be moved to `8998`, and `WorkingDirectory=` requires `sudo`.
> - **C)** `hagibis.service` must be stopped before `hgb-build-hygiene.timer` can run.
> - **D)** `DEFAULT_P2P_MCP_PORT` is `8085`, so `8970` is always a rogue process.

*(Answer in Appendix A)*

### Troubleshooting Hint
If `systemd-analyze verify` flags missing paths or non-root environment differences on `deploy/systemd/hagibis-system.service`, remember it is a **system** unit template referencing system-level prerequisites (`ExecStartPre`) and Lexar mount ordering (`10-lexar-mount.conf`).

---

## Module 5 — Flexible Dynamic Storage & Remount Recovery

**Difficulty:** Intermediate (`★★☆☆`) · **Duration:** 45 minutes

### Learning Objectives
By the end of this module, you will be able to:
- Explain how Hagibis discovers storage paths dynamically across Python (`integrations/storage_paths.py`) and Rust (`crates/hgb-storage/src/local_overlay_resilience.rs`).
- Use `paths.env` concepts and `resync_pending_file` / `auto_resync_directory` to recover cleanly when removable media remounts.
- Run the verified Rust storage resilience unit test suite (`7/7` passing).

### Concept Walkthrough
Because Hagibis can operate across removable media like `/media/toshiba/Lexar/hagibis` (`vfat`) and fast local storage, hardcoded paths are fragile. Hagibis solves this with dual-language dynamic path discovery and overlay resync:

```mermaid
flowchart LR
    CONF["paths.env / Runtime Env"] --> PY["integrations/storage_paths.py\nresolve_storage_paths()"]
    CONF --> RS["crates/hgb-storage/src/local_overlay_resilience.rs\ndiscover_hagibis_storage_paths()"]
    PY --> RESYNC["resync_pending_file()\nauto_resync_directory()"]
    RESYNC --> SAFE["Remount-Safe Sync\nNo Lost Pending Writes"]
```

- **Python layer (`integrations/storage_paths.py`):**
  - `resolve_storage_paths` resolves active storage roots dynamically rather than baking in static paths.
  - `resync_pending_file` reconciles an individual pending overlay file after storage becomes available again.
  - `auto_resync_directory` sweeps a directory of pending files to bring the store back to parity automatically.
- **Rust layer (`crates/hgb-storage/src/local_overlay_resilience.rs`):**
  - `discover_hagibis_storage_paths` provides matching path discovery for Rust crates (`hgb-storage`, `hgbd`, `hgb`).
  - Backed by **7 unit tests** verifying overlay resilience behavior.

### Hands-On Lab: Inspecting Dual-Language Discovery & Testing Recovery

1. Inspect the public symbols and live signatures in `integrations/storage_paths.py`:
   ```bash
   cd /media/toshiba/Lexar/hagibis
   PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 -c "
   import inspect
   import integrations.storage_paths as sp
   for name in ('resolve_storage_paths', 'resync_pending_file', 'auto_resync_directory'):
       fn = getattr(sp, name)
       print(f'{name}{inspect.signature(fn)}')
   "
   ```
2. Print the resolved storage paths in your current session:
   ```bash
   PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 -c "
   import integrations.storage_paths as sp
   print(sp.resolve_storage_paths())
   "
   ```
3. Run the verified Rust unit test suite for `local_overlay_resilience` (remember `CARGO_TARGET_DIR` for `vfat`!):
   ```bash
   CARGO_TARGET_DIR=/var/tmp/hagibis-lexar-target \
     cargo test -p hgb-storage --lib local_overlay_resilience
   ```
4. Inspect `discover_hagibis_storage_paths` in the Rust source to compare its discovery order with Python:
   ```bash
   grep -n "discover_hagibis_storage_paths" crates/hgb-storage/src/local_overlay_resilience.rs
   ```

### Expected Output / What to Look For
- [ ] Python prints exact live signatures for `resolve_storage_paths`, `resync_pending_file`, and `auto_resync_directory`.
- [ ] `resolve_storage_paths()` returns valid paths without crashing even if optional mount variables change.
- [ ] `cargo test -p hgb-storage --lib local_overlay_resilience` reports **7 passed; 0 failed**.
- [ ] You understand how `paths.env` and `10-lexar-mount.conf` coordinate when removable media is mounted late or remounted.

### Try It Yourself / Stretch Challenge
Read `integrations/storage_paths.py` and `crates/hgb-storage/src/local_overlay_resilience.rs` side-by-side. Write a short checklist comparing how both handle missing mounts, pending files, and `auto_resync_directory` reconciliation order.

### Checkpoint Quiz (Q5)
> **Q5.** After a transient USB/removable-drive remount leaves queued overlay files waiting to reconcile, which Python functions in `integrations/storage_paths.py` resolve the active locations and resync the pending directory?
> - **A)** `resolve_storage_paths` and `auto_resync_directory`
> - **B)** `sign_mcp_payload` and `verify_mcp_payload`
> - **C)** `claim_due_batch` and `release_lease`
> - **D)** `catch_ffi_panic` and `write_ffi_error_message`

*(Answer in Appendix A)*

### Troubleshooting Hint
Always pass `PYTHONDONTWRITEBYTECODE=1` when running Python directly from `/media/toshiba/Lexar/hagibis` so `__pycache__` artifacts don't clutter the `vfat` workspace.

---

## Module 6 — Mastering Google Antigravity CLI Integration (`hgb agy`)

**Difficulty:** Intermediate (`★★★☆`) · **Duration:** 55 minutes

### Learning Objectives
By the end of this module, you will be able to:
- Drive structured, machine-readable `hgb agy` subcommands (`map --json`, `wasm --list --json`, `jobs --json`, `otel --collect-hardware --json`).
- Route workloads and maintain hygiene with `route-npu`, `sanitize`, `compact`, `sandbox-exec`, `run-manifest`, and `heal-middleware`.
- Connect `hgb agy` to its backing bridge files (`integrations/antigravity_mcp_bridge.py` and `scripts/agy-hagibis-cli-bridge.sh`).

### Concept Walkthrough
The `hgb agy` command family integrates Hagibis directly with **Google Antigravity CLI** workflows. Its bridge layer lives in `integrations/antigravity_mcp_bridge.py` and `scripts/agy-hagibis-cli-bridge.sh` (remember to run shell scripts on `vfat` via `bash scripts/agy-hagibis-cli-bridge.sh`).

Every verified `hgb agy` subcommand serves a clear operational stage:

| Subcommand | Purpose | Output / Mode |
| :--- | :--- | :--- |
| `hgb agy map --json` | Emit structured topology/capability map | JSON |
| `hgb agy route-npu` | Dispatch or evaluate NPU-aware routing (`hgb-npu-router`) | CLI |
| `hgb agy wasm --list --json` | List available WebAssembly modules/capabilities | JSON |
| `hgb agy sanitize` | Sanitize inputs/artifacts before processing | CLI |
| `hgb agy compact` | Compact context/state footprint | CLI |
| `hgb agy sandbox-exec` | Execute an operation inside sandboxed boundaries | CLI |
| `hgb agy run-manifest` | Execute a declared manifest workflow | CLI |
| `hgb agy jobs --json` | Query active/recent job status | JSON |
| `hgb agy heal-middleware` | Detect and repair middleware drift/issues | CLI |
| `hgb agy otel --collect-hardware --json` | Trigger hardware telemetry collection and emit JSON | JSON |

### Hands-On Lab: Structured JSON Pipeline with `hgb agy`

1. Collect the four structured JSON snapshots (`map`, `wasm`, `jobs`, `otel`):
   ```bash
   hgb agy map --json
   hgb agy wasm --list --json
   hgb agy jobs --json
   hgb agy otel --collect-hardware --json
   ```
2. Validate that each JSON response parses cleanly (great for piping into automation):
   ```bash
   hgb agy map --json | python3 -m json.tool | head -n 40
   hgb agy wasm --list --json | python3 -m json.tool
   hgb agy jobs --json | python3 -m json.tool
   hgb agy otel --collect-hardware --json | python3 -m json.tool | head -n 40
   ```
3. Explore the hygiene, routing, and self-healing subcommands:
   ```bash
   hgb agy route-npu
   hgb agy sanitize
   hgb agy compact
   hgb agy heal-middleware
   ```
4. Inspect the sandboxed execution and manifest entrypoints along with the backing bridge script (invoking via `bash`, never `./`):
   ```bash
   cd /media/toshiba/Lexar/hagibis
   ls -la integrations/antigravity_mcp_bridge.py scripts/agy-hagibis-cli-bridge.sh
   head -n 30 scripts/agy-hagibis-cli-bridge.sh
   ```

### Expected Output / What to Look For
- [ ] All four `--json` commands (`map --json`, `wasm --list --json`, `jobs --json`, `otel --collect-hardware --json`) return valid parseable JSON.
- [ ] You understand how `route-npu`, `sanitize`, `compact`, `sandbox-exec`, `run-manifest`, and `heal-middleware` compose into an end-to-end agent operations loop.
- [ ] You verified `integrations/antigravity_mcp_bridge.py` and `scripts/agy-hagibis-cli-bridge.sh` without modifying permissions on the `vfat` volume.

### Try It Yourself / Stretch Challenge
Save the JSON outputs of `hgb agy map --json`, `hgb agy wasm --list --json`, `hgb agy jobs --json`, and `hgb agy otel --collect-hardware --json` into `/tmp/agy-snapshot/` and write a quick 10-line Python script that compares two snapshots taken before and after running a workload.

### Checkpoint Quiz (Q6)
> **Q6.** Which exact `hgb agy` command returns **machine-readable JSON** showing available WebAssembly kernels, and which one triggers **hardware telemetry collection** as JSON?
> - **A)** `hgb agy wasm --list --json` and `hgb agy otel --collect-hardware --json`
> - **B)** `hgb agy compact` and `hgb agy heal-middleware`
> - **C)** `hgb agy map --json` and `hgb agy route-npu`
> - **D)** `hgb agy sandbox-exec` and `hgb agy run-manifest`

*(Answer in Appendix A)*

### Troubleshooting Hint
If `hgb agy otel --collect-hardware --json` or `hgb agy jobs --json` appears delayed, verify `hgbd.service` and `hgb-otel-sink.service` are both active (`systemctl --user status hgbd.service hgb-otel-sink.service`).

---

# Track 3 — Advanced Systems & Enterprise Engineer
*Estimated Track Time: ~3 hours · Focus: ACID Outboxes, Lock-Free Telemetry, and Hardened C/Rust/Mojo FFI*

---

## Module 7 — Acidic Resilient Outboxes, Lease Locks & Unified Circuit Breakers

**Difficulty:** Advanced (`★★★☆`) · **Duration:** 60 minutes

### Learning Objectives
By the end of this module, you will be able to:
- Explain how `PersistentTransactionalOutbox` guarantees crash-safe, duplicate-resistant event delivery with SQLite WAL, `strict_acid=True`, BLAKE2b event logs, leases, and Dead-Letter Queues (DLQ).
- Inspect `claim_due_batch`, `get_active_lease`, `release_lease`, `_run_with_busy_retry`, and `get_shared_outbox`.
- Connect unified circuit breakers and retry policies (`integrations/resilience.py`) to enterprise connectors (ERP, Office 365, Oracle APEX, Power Platform).

### Concept Walkthrough
Enterprise automation fails when network calls flake halfway through a state transition. Hagibis v2.0.0 separates **durable intent** from **external delivery** using two tightly aligned Python subsystems:

1. **Transactional Outbox (`integrations/resilient_outbox.py`):**
   - `PersistentTransactionalOutbox` stores outbox events in **SQLite WAL** mode with `strict_acid=True` durability semantics.
   - Events carry **BLAKE2b** integrity event logs for tamper-evident auditability.
   - Multi-worker safety relies on lease management: `claim_due_batch` atomically claims work, `get_active_lease` checks ownership, and `release_lease` yields cleanly on completion or failure.
   - SQLite write contention is absorbed via `_run_with_busy_retry`.
   - Poison messages that exceed retry thresholds route safely to a **Dead-Letter Queue (DLQ)** instead of stalling the queue.
   - `get_shared_outbox` provides a unified shared singleton handle across components.

2. **Unified Resilience & Enterprise Connectors:**
   - `integrations/resilience.py`: `SharedResilienceRegistry`, `get_shared_circuit_breaker`, and `get_shared_retry_policy` coordinate failure isolation so a flapping downstream API trips open once across the entire process.
   - Enterprise connectors built on top of this spine:
     - `integrations/erp_suite/resilience_wrapper.py` (`get_shared_erp_resilience_wrapper`)
     - `integrations/office365/office_graph_client.py`
     - `integrations/oracle_apex/ords_client.py`
     - `integrations/power_platform/power_apex_bridge.py`

```mermaid
stateDiagram-v2
    [*] --> Pending: Enqueue (SQLite WAL, strict_acid=True, BLAKE2b log)
    Pending --> Leased: claim_due_batch()
    Leased --> Delivered: Downstream OK (Circuit Closed)
    Leased --> Pending: Transient Error / release_lease()
    Leased --> DLQ: Max Retries Exceeded
    Delivered --> [*]
```

### Hands-On Lab: Auditing Outbox Leases & Unified Resilience Contracts

1. Inspect the exact verified API signatures of `PersistentTransactionalOutbox` and `get_shared_outbox`:
   ```bash
   cd /media/toshiba/Lexar/hagibis
   PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 -c "
   import inspect
   import integrations.resilient_outbox as ro
   cls = ro.PersistentTransactionalOutbox
   print('__init__', inspect.signature(cls.__init__))
   for m in ('claim_due_batch', 'get_active_lease', 'release_lease', '_run_with_busy_retry'):
       print(f'  .{m}{inspect.signature(getattr(cls, m))}')
   print('get_shared_outbox', inspect.signature(ro.get_shared_outbox))
   "
   ```
2. Inspect the shared resilience registry and ERP wrapper signatures:
   ```bash
   PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 -c "
   import inspect
   import integrations.resilience as res
   import integrations.erp_suite.resilience_wrapper as erp
   print('SharedResilienceRegistry:', res.SharedResilienceRegistry)
   print('get_shared_circuit_breaker', inspect.signature(res.get_shared_circuit_breaker))
   print('get_shared_retry_policy', inspect.signature(res.get_shared_retry_policy))
   print('get_shared_erp_resilience_wrapper', inspect.signature(erp.get_shared_erp_resilience_wrapper))
   "
   ```
3. Verify the enterprise connector modules are present and cleanly organized:
   ```bash
   ls -la integrations/erp_suite/resilience_wrapper.py \
          integrations/office365/office_graph_client.py \
          integrations/oracle_apex/ords_client.py \
          integrations/power_platform/power_apex_bridge.py
   ```
4. Confirm `strict_acid=True` and BLAKE2b usage directly in source, then run the verified hardening tests that exercise these pillars:
   ```bash
   grep -nE 'strict_acid|blake2b|WAL|DLQ|dlq' integrations/resilient_outbox.py | head -n 20
   PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 -m unittest -v tests.test_five_pillar_remediation
   ```

### Expected Output / What to Look For
- [ ] Signatures for `claim_due_batch`, `get_active_lease`, `release_lease`, `_run_with_busy_retry`, and `get_shared_outbox` print cleanly.
- [ ] `grep` confirms SQLite WAL, `strict_acid`, BLAKE2b event logging, and DLQ handling in `integrations/resilient_outbox.py`.
- [ ] `SharedResilienceRegistry`, `get_shared_circuit_breaker`, `get_shared_retry_policy`, and `get_shared_erp_resilience_wrapper` are all importable cleanly.
- [ ] `tests.test_five_pillar_remediation` passes completely.

### Try It Yourself / Stretch Challenge
Trace how an Oracle APEX call (`integrations/oracle_apex/ords_client.py`) bridged through `integrations/power_platform/power_apex_bridge.py` benefits from `get_shared_circuit_breaker` + `PersistentTransactionalOutbox` when an upstream outage lasts 5 minutes. Document how `claim_due_batch` prevents two concurrent workers from double-sending the same event.

### Checkpoint Quiz (Q7)
> **Q7.** Which combination of mechanisms allows `PersistentTransactionalOutbox` to prevent duplicate concurrent dispatch, survive crashes with tamper-evident history, and avoid blocking the queue on a permanently broken payload?
> - **A)** In-memory dicts, `chmod +x`, and TCP port `8998`
> - **B)** SQLite WAL (`strict_acid=True`), BLAKE2b event logs, lease locks (`claim_due_batch` / `get_active_lease` / `release_lease`), `_run_with_busy_retry`, and a DLQ
> - **C)** Disabling retries and dropping events when a circuit breaker opens
> - **D)** Writing raw JSON directly to `/media/toshiba/Lexar/hagibis` without locking

*(Answer in Appendix A)*

### Troubleshooting Hint
When testing concurrent SQLite outbox access, avoid creating SQLite databases on `vfat` paths with heavy lock contention — point temporary test databases to `/tmp` or `/var/tmp` while keeping `PYTHONDONTWRITEBYTECODE=1`.

---

## Module 8 — High-Throughput Non-Blocking Telemetry & Host Tuning

**Difficulty:** Advanced (`★★★☆`) · **Duration:** 55 minutes

### Learning Objectives
By the end of this module, you will be able to:
- Trace the non-blocking hardware telemetry pipeline in `integrations/telemetry/otel_hardware_collector.py`.
- Distinguish the roles of `AdaptiveTelemetrySampler`, `LockFreeMetricsRing`, `MmapTelemetryRingStager`, `AsyncBatchedTelemetrySink`, and `AsyncWriteBackCache`.
- Inspect host kernel tuning in `deploy/host/99-hagibis-sysctl.conf` and verify how telemetry connects to `hgb-otel-sink.service`.

### Concept Walkthrough
Observability must never slow down the hot path it monitors. Instead of synchronously writing every sample to disk or blocking on HTTP exports, `integrations/telemetry/otel_hardware_collector.py` chains five decoupled components:

```mermaid
flowchart LR
    HW["Hardware Samples"] --> SAMPLER["AdaptiveTelemetrySampler\nDynamic sample rate"]
    SAMPLER --> RING["LockFreeMetricsRing\nZero-lock hot buffer"]
    RING --> MMAP["MmapTelemetryRingStager\nShared mmap staging"]
    MMAP --> SINK["AsyncBatchedTelemetrySink\nBatched off-thread flush"]
    SINK --> CACHE["AsyncWriteBackCache\nNon-blocking write-back"]
    SINK --> SVC["hgb-otel-sink.service\n(hgb-otel)"]
```

- **`AdaptiveTelemetrySampler`:** Adjusts sampling frequency dynamically so idle systems stay quiet and anomalies keep high resolution.
- **`LockFreeMetricsRing`:** Fixed-size ring buffer decoupling producers from consumers without mutex stalls.
- **`MmapTelemetryRingStager`:** Memory-mapped ring staging layer enabling fast zero-copy-friendly handoff across processes/runtimes (interfacing cleanly with the 128B/64B-aligned `HgbArrowRingControlHeader` explored in Module 9).
- **`AsyncBatchedTelemetrySink`:** Flushes accumulated metrics in batches off the critical path.
- **`AsyncWriteBackCache`:** Smooths bursty writes with asynchronous write-back semantics.

At the host OS level, `deploy/host/99-hagibis-sysctl.conf` documents the matching Linux kernel parameters tuned for Hagibis workloads.

### Hands-On Lab: Inspecting the Non-Blocking Telemetry Pipeline & `sysctl`

1. Verify all five telemetry classes in `integrations/telemetry/otel_hardware_collector.py`:
   ```bash
   cd /media/toshiba/Lexar/hagibis
   PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 -c "
   import inspect
   import integrations.telemetry.otel_hardware_collector as otel
   for name in (
       'AdaptiveTelemetrySampler',
       'LockFreeMetricsRing',
       'MmapTelemetryRingStager',
       'AsyncBatchedTelemetrySink',
       'AsyncWriteBackCache',
   ):
       cls = getattr(otel, name)
       print(f'{name}{inspect.signature(cls.__init__)}')
   "
   ```
2. Trigger a live hardware telemetry snapshot through `hgb agy` and confirm `hgb-otel-sink.service` is active:
   ```bash
   systemctl --user is-active hgb-otel-sink.service
   hgb agy otel --collect-hardware --json | python3 -m json.tool | head -n 45
   ```
3. Audit the kernel tuning profile in `deploy/host/99-hagibis-sysctl.conf` (read-only audit — do not overwrite host sysctl without change control):
   ```bash
   cat deploy/host/99-hagibis-sysctl.conf
   ```
4. Run the real-time hardening Python test suite:
   ```bash
   PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 -m unittest -v tests.test_zero_trust_and_realtime_hardening
   ```

### Expected Output / What to Look For
- [ ] All five classes (`AdaptiveTelemetrySampler`, `LockFreeMetricsRing`, `MmapTelemetryRingStager`, `AsyncBatchedTelemetrySink`, `AsyncWriteBackCache`) import and show clean signatures.
- [ ] `hgb-otel-sink.service` reports `active`, and `hgb agy otel --collect-hardware --json` returns valid hardware telemetry JSON.
- [ ] `deploy/host/99-hagibis-sysctl.conf` is readable and understood.
- [ ] `tests.test_zero_trust_and_realtime_hardening` passes completely.

### Try It Yourself / Stretch Challenge
Compare `hgb-otel-sink.service` logs (`journalctl --user -u hgb-otel-sink.service -n 20 --no-pager`) against a live `hgb agy otel --collect-hardware --json` poll. Also note which `sysctl` settings in `deploy/host/99-hagibis-sysctl.conf` differ from your kernel's current runtime values (`sysctl -n <key>`).

### Checkpoint Quiz (Q8)
> **Q8.** Why does Hagibis place `LockFreeMetricsRing`, `MmapTelemetryRingStager`, and `AsyncBatchedTelemetrySink` between hardware sampling and persistent output?
> - **A)** To keep hot-path telemetry producers non-blocking while batching and staging flushes off-thread
> - **B)** To encrypt stdout using TLS 1.3
> - **C)** To replace SQLite WAL inside `PersistentTransactionalOutbox`
> - **D)** To expand systemd variables inside `WorkingDirectory=`

*(Answer in Appendix A)*

### Troubleshooting Hint
If `hgb agy otel` shows stale or empty samples, inspect `hgb-governor-loop.timer` alongside `hgb-otel-sink.service` (`systemctl --user list-timers 'hgb-*' --no-pager`).

---

## Module 9 — Hardened C-FFI, Rust Panic Boundaries & Mojo 1.2 Governors

**Difficulty:** Advanced (`★★★★`) · **Duration:** 65 minutes

### Learning Objectives
By the end of this module, you will be able to:
- Read and verify the ABI struct layout contract in `mojo/include/hagibis_mojo_ffi.h` (`HgbFfiStatus`, `HgbFfiError` 136B, `HgbByteSpan` 24B, `HgbTrackedView` 40B, `HgbRefCountedView` 40B, `HgbArrowRingControlHeader` 128B/64B-aligned).
- Build the hardened C governor cleanly with `zig cc` security flags and prevent `.so` collisions using `HGB_MOJO_C_LIB_NAME=libhgb_mojo_governor_c.so`.
- Verify panic-safe Rust FFI boundaries (`catch_ffi_panic`, `write_ffi_error_message`) and checked Python FFI invocation (`call_ffi_checked`, `HagibisFfiException`).

### Concept Walkthrough
When **Python**, **Rust**, **C**, and **Mojo 1.2.0** share memory directly, one sloppy panic or misaligned struct corrupts the entire process. Hagibis v2.0.0 locks down every boundary explicitly:

1. **Frozen C ABI Contract (`mojo/include/hagibis_mojo_ffi.h`):**

| C Struct / Enum | Exact Size / Alignment | Purpose |
| :--- | :--- | :--- |
| `HgbFfiStatus` | Status enum | Standardized cross-runtime success/error codes |
| `HgbFfiError` | `136B` | Structured status + fixed-size error message buffer |
| `HgbByteSpan` | `24B` | Non-owning contiguous byte slice descriptor |
| `HgbTrackedView` | `40B` | Lifetime-tracked view across FFI boundaries |
| `HgbRefCountedView` | `40B` | Reference-counted zero-copy view |
| `HgbArrowRingControlHeader` | `128B` / `64B`-aligned | Cache-line-aligned Arrow/ring control header |

2. **Mojo 1.2.0 Adaptive PID Governor (`mojo/governance/pid_adaptive_governor.mojo` & `mojo/ipc/arrow_flatbuffers_bridge.mojo`):**
   - Implements PID control with **anti-windup**, **`deriv_tau_s`** derivative filtering, and **thermal hysteresis**.
   - Exports `@export("hgb_mojo_pid_stage_telemetry_sample")` for direct staging into the telemetry pipeline.

3. **Hardened C Governor Build (`mojo/governor/libhgb_mojo_governor.c` & `scripts/build-mojo-c-hardened.sh`):**
   - Compiled via `zig cc` with aggressive hardening flags:
     `-O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fno-strict-overflow -Wall -Wextra -Werror -Wl,-z,relro,-z,now`
   - **Critical Name-Collision Rule:** To avoid colliding with the Mojo 1.2 library (`libhgb_mojo_governor.so` under `/var/tmp/hagibis-target/release/`), build the C-hardened library with `HGB_MOJO_C_LIB_NAME=libhgb_mojo_governor_c.so`.

4. **Rust Panic Boundary (`crates/hgb-core/src/ffi_safety.rs`):**
   - Because unwinding a Rust panic across `extern "C"` is Undefined Behavior (and release uses `panic="abort"`), `catch_ffi_panic` traps unwinding panics in test/dev paths and `write_ffi_error_message` safely populates `HgbFfiError`. Verified by `ffi_safety::tests` (**3/3 pass**).

5. **Python Checked Contract (`integrations/ffi_contracts.py`):**
   - Mirrors `HgbFfiStatus` and `HgbFfiError`, raises `HagibisFfiException` on non-OK status, and wraps native calls via `call_ffi_checked`.

### Hands-On Lab: ABI Verification, Hardened Build & Rust Panic Boundary Tests

1. Inspect the exact byte-size and alignment declarations in `mojo/include/hagibis_mojo_ffi.h`:
   ```bash
   cd /media/toshiba/Lexar/hagibis
   grep -nE 'HgbFfiStatus|HgbFfiError|HgbByteSpan|HgbTrackedView|HgbRefCountedView|HgbArrowRingControlHeader' \
     mojo/include/hagibis_mojo_ffi.h
   ```
2. Verify Python's mirrored ABI struct sizes against the header contract:
   ```bash
   PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 -c "
   import ctypes, inspect
   import integrations.ffi_contracts as fc
   print('HgbFfiError bytes:', ctypes.sizeof(fc.HgbFfiError))
   print('HgbFfiStatus:', fc.HgbFfiStatus)
   print('HagibisFfiException:', fc.HagibisFfiException)
   print('call_ffi_checked', inspect.signature(fc.call_ffi_checked))
   "
   ```
3. Inspect the Mojo PID governor and Arrow bridge headers/exports:
   ```bash
   grep -nE 'deriv_tau_s|hgb_mojo_pid_stage_telemetry_sample|hysteresis|windup' \
     mojo/governance/pid_adaptive_governor.mojo | head -n 20
   ls -la mojo/ipc/arrow_flatbuffers_bridge.mojo mojo/governor/libhgb_mojo_governor.c
   ```
4. Build the hardened C governor **with the collision-safe library name** (note `bash`, not `./` on `vfat`, and verify `zig` is installed first):
   ```bash
   command -v zig && HGB_MOJO_C_LIB_NAME=libhgb_mojo_governor_c.so bash scripts/build-mojo-c-hardened.sh
   ls -la ~/.local/lib/libhgb_mojo_governor_c.so || true
   ```
5. Run the verified Rust FFI safety unit tests (`3/3 pass`):
   ```bash
   CARGO_TARGET_DIR=/var/tmp/hagibis-lexar-target \
     cargo test -p hgb-core --lib ffi_safety::tests
   ```

### Expected Output / What to Look For
- [ ] `HgbFfiError` matches **136 bytes** in both `mojo/include/hagibis_mojo_ffi.h` and `integrations/ffi_contracts.py`.
- [ ] `scripts/build-mojo-c-hardened.sh` compiles cleanly under `-O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fno-strict-overflow -Wall -Wextra -Werror -Wl,-z,relro,-z,now` into `libhgb_mojo_governor_c.so`.
- [ ] `cargo test -p hgb-core --lib ffi_safety::tests` reports **3 passed; 0 failed**.
- [ ] `pid_adaptive_governor.mojo` exports `hgb_mojo_pid_stage_telemetry_sample` with anti-windup, `deriv_tau_s`, and thermal hysteresis.

### Try It Yourself / Stretch Challenge
Inspect `scripts/build-mojo-c-hardened.sh` line by line and explain the concrete security property enforced by each compiler/linker flag: `-D_FORTIFY_SOURCE=3`, `-fstack-protector-strong`, `-fno-strict-overflow`, `-Werror`, and `-Wl,-z,relro,-z,now`.

### Checkpoint Quiz (Q9)
> **Q9.** You built the hardened C governor in `~/.local/lib/` and also compiled the Mojo 1.2 governor into `/var/tmp/hagibis-target/release/`, and both claim the filename `libhgb_mojo_governor.so`. Which environment variable cleanly eliminates the collision when running `scripts/build-mojo-c-hardened.sh`?
> - **A)** `CARGO_TARGET_DIR=libhgb_mojo_governor_c.so`
> - **B)** `HGB_MOJO_C_LIB_NAME=libhgb_mojo_governor_c.so`
> - **C)** `HGB_EBPF_FAIL_CLOSED=1`
> - **D)** `HGB_MCP_ZERO_TRUST_STRICT=1`

*(Answer in Appendix A)*

### Troubleshooting Hint
If `build-mojo-c-hardened.sh` fails with `permission denied`, you invoked it directly instead of via `bash scripts/build-mojo-c-hardened.sh` (remember `/media/toshiba/Lexar/hagibis` is `vfat`).

---

# Track 4 — Sovereign Security Architect
*Estimated Track Time: ~3 hours · Focus: Cross-Runtime Policy, Fail-Closed eBPF, and Zero-Trust MCP Swarms*

---

## Module 10 — Unified Cross-Runtime Sandbox Policy & Capability-Guarded Wasm

**Difficulty:** Sovereign Architect (`★★★★`) · **Duration:** 60 minutes

### Learning Objectives
By the end of this module, you will be able to:
- Read and enforce `deploy/policy/unified_sandbox_policy.toml` (`profile = "sovereign-fail-closed"`).
- Run `verify_cross_runtime_parity` from `integrations/unified_sandbox_policy.py` to detect policy drift across runtimes.
- Trace capability-guarded WebAssembly execution (`WasmCapabilityToken`, `GuardedZeroCopyView`, `plugins/wasm/*.capabilities.json`) and microVM settings (`crates/hgb-core/firecracker.toml`).

### Concept Walkthrough
Security policies rot the moment Python, Rust, Wasm, eBPF, and Firecracker keep separate copies. Hagibis v2.0.0 anchors everything to **one single source of truth**: `deploy/policy/unified_sandbox_policy.toml`:

- `profile = "sovereign-fail-closed"`
- `fail_closed = true`
- `allow_wx_pages = false`
- **19 denied syscalls**
- `wasm_max_linear_memory_bytes = 268435456` (256 MiB ceiling)
- `max_fuel_per_invocation = 10000000` (deterministic compute budget)

Three enforcement layers mirror this unified policy:
1. **Cross-Runtime Parity Verifier (`integrations/unified_sandbox_policy.py`):** `verify_cross_runtime_parity` asserts that runtime configs stay synchronized — catching silent drift before deployment.
2. **Capability-Guarded Wasm (`crates/hgb-wasm-kernel/src/guarded_vector_dot.rs` + `plugins/wasm/`):**
   - `WasmCapabilityToken` binds explicit invocation authority.
   - `GuardedZeroCopyView` guards host/guest buffer access safely.
   - Declarative plugin manifests: `plugins/wasm/calculator.capabilities.json` and `plugins/wasm/arrow_vector_dot.capabilities.json`.
   - Verified by Rust test `guarded_vector_dot` (**1/1 pass**).
   - Dynamic JIT helper lives in `integrations/dynamic_wasm_jit_sandbox.py`.
3. **Firecracker MicroVM Profile (`crates/hgb-core/firecracker.toml`):**
   - `2 vCPUs`, `1024 MiB` RAM, `smt = false` (mitigates hyperthread side channels), `isolation_level = "strict"`, `ebpf_cgroup_enforced = true`.

### Hands-On Lab: Auditing Unified Policy, Wasm Capabilities & Firecracker

1. Inspect the core invariants in `deploy/policy/unified_sandbox_policy.toml`:
   ```bash
   cd /media/toshiba/Lexar/hagibis
   cat deploy/policy/unified_sandbox_policy.toml
   ```
2. Check cross-runtime policy parity using `integrations/unified_sandbox_policy.py`:
   ```bash
   PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 -c "
   import inspect
   import integrations.unified_sandbox_policy as usp
   print('verify_cross_runtime_parity', inspect.signature(usp.verify_cross_runtime_parity))
   print('Result:', usp.verify_cross_runtime_parity())
   "
   ```
3. Inspect both Wasm plugin capability manifests and the Firecracker microVM config:
   ```bash
   cat plugins/wasm/calculator.capabilities.json
   cat plugins/wasm/arrow_vector_dot.capabilities.json
   cat crates/hgb-core/firecracker.toml
   ```
4. Run the verified Rust capability-guarded Wasm test (`1/1 pass`):
   ```bash
   CARGO_TARGET_DIR=/var/tmp/hagibis-lexar-target \
     cargo test -p hgb-wasm-kernel --lib guarded_vector_dot
   ```

### Expected Output / What to Look For
- [ ] `deploy/policy/unified_sandbox_policy.toml` specifies `profile = "sovereign-fail-closed"`, `fail_closed = true`, `allow_wx_pages = false`, 19 denied syscalls, `wasm_max_linear_memory_bytes = 268435456`, and `max_fuel_per_invocation = 10000000`.
- [ ] `verify_cross_runtime_parity()` runs cleanly and confirms runtime parity.
- [ ] `crates/hgb-core/firecracker.toml` enforces `2` vCPUs, `1024` MiB, `smt = false`, `isolation_level = "strict"`, and `ebpf_cgroup_enforced = true`.
- [ ] `cargo test -p hgb-wasm-kernel --lib guarded_vector_dot` reports **1 passed; 0 failed**.

### Try It Yourself / Stretch Challenge
Run `hgb agy wasm --list --json` and compare its output with the capability files in `plugins/wasm/`. Check `integrations/dynamic_wasm_jit_sandbox.py` to see how dynamic Wasm execution inherits fuel and linear-memory limits.

### Checkpoint Quiz (Q10)
> **Q10.** Which exact limits does `deploy/policy/unified_sandbox_policy.toml` enforce for WebAssembly linear memory, fuel per invocation, and W^X pages?
> - **A)** Unlimited linear memory, `1000` fuel, `allow_wx_pages = true`
> - **B)** `268435456` bytes (256 MiB), `10000000` fuel, `allow_wx_pages = false`
> - **C)** `1024` MiB, `2` vCPUs, `smt = true`
> - **D)** `65536` bytes, `136` fuel, `fail_closed = false`

*(Answer in Appendix A)*

### Troubleshooting Hint
If `verify_cross_runtime_parity()` flags a mismatch after you edit a config or policy file, check whether `deploy/policy/unified_sandbox_policy.toml` and `crates/hgb-core/firecracker.toml` are both aligned before restarting `hgbd.service`.

---

## Module 11 — Fail-Closed eBPF Syscall Sandbox & Kernel PID Triggers

**Difficulty:** Sovereign Architect (`★★★★`) · **Duration:** 60 minutes

### Learning Objectives
By the end of this module, you will be able to:
- Explain the kernel-level protections compiled into `deploy/ebpf/hgb_syscall_sandbox.bpf.c`.
- Compile the eBPF object cleanly with `zig cc -target bpfel-freestanding-none -O2 -Wall -Werror` and confirm its verified artifact size (`20,832` bytes).
- Trace how `hgb_pid_governor_map` connects kernel telemetry triggers to the Mojo 1.2 / C-hardened PID governor loop, and how `HGB_EBPF_FAIL_CLOSED=1` governs startup.

### Concept Walkthrough
User-space checks can be bypassed if an attacker gains native code execution. Hagibis v2.0.0 backs up its policy layer inside the Linux kernel via **`deploy/ebpf/hgb_syscall_sandbox.bpf.c`**, compiled to **`20,832` bytes** (`.bpf.o`) using `zig cc -target bpfel-freestanding-none -O2 -Wall -Werror`.

Key protections implemented inside the eBPF program:
- **Dynamic Hash Maps:** Runtime-updatable enforcement maps instead of hardcoded static arrays.
- **W^X Memory Protection (`mmap` / `mprotect`):** Blocks writable-and-executable memory page creation (`allow_wx_pages = false` mirrored in kernel space).
- **IPv4 / IPv6 IMDS SSRF Defense:** Blocks unauthorized connection attempts to cloud instance metadata endpoints across both IPv4 and IPv6.
- **Kernel PID Governor Trigger Map (`hgb_pid_governor_map`):** Exposes a kernel-to-governance signal map coordinating with Hagibis's adaptive PID governor loop (`hgb-governor-loop.timer` & `mojo/governance/pid_adaptive_governor.mojo`).
- **Fail-Closed Startup (`HGB_EBPF_FAIL_CLOSED=1`):** As configured in `deploy/systemd/hagibis-system.service` (`HGB_EBPF_FAIL_CLOSED=1` + `ExecStartPre`), if the sandbox cannot load or verify, execution **stops** instead of degrading silently to unprotected mode.

```mermaid
flowchart TD
    PROC["Hagibis Workload Syscall"] --> BPF["hgb_syscall_sandbox.bpf.o (20,832 B)"]
    BPF --> WX["W^X Check\nmmap / mprotect"]
    BPF --> SSRF["IMDS SSRF Filter\nIPv4 & IPv6"]
    BPF --> DENY["Dynamic Hash Maps\n19 Denied Syscalls"]
    BPF --> PID["hgb_pid_governor_map\nKernel PID Governor Trigger"]
    WX & SSRF & DENY --> DEC{"Policy Pass?"}
    DEC -->|"No (Fail-Closed)"| BLOCK["Deny / Abort"]
    DEC -->|"Yes"| ALLOW["Allow Syscall"]
```

### Hands-On Lab: Compiling & Auditing the eBPF Bytecode

1. Inspect the key sections inside `deploy/ebpf/hgb_syscall_sandbox.bpf.c`:
   ```bash
   cd /media/toshiba/Lexar/hagibis
   grep -nE 'hgb_pid_governor_map|mmap|mprotect|169\.254|imds|IMDS|BPF_MAP_TYPE_HASH' \
     deploy/ebpf/hgb_syscall_sandbox.bpf.c | head -n 30
   ```
2. Compile the eBPF object into `/tmp/hgb_syscall_sandbox.bpf.o` (avoid writing build artifacts into `/media/`) and verify its size:
   ```bash
   zig cc -target bpfel-freestanding-none -O2 -Wall -Werror \
     -c deploy/ebpf/hgb_syscall_sandbox.bpf.c \
     -o /tmp/hgb_syscall_sandbox.bpf.o
   ls -l /tmp/hgb_syscall_sandbox.bpf.o
   file /tmp/hgb_syscall_sandbox.bpf.o
   ```
3. Confirm fail-closed enforcement inside the system systemd template:
   ```bash
   grep -nE 'HGB_EBPF_FAIL_CLOSED|ExecStartPre' deploy/systemd/hagibis-system.service
   ```
4. Confirm the verified pre-existing object (if present in `deploy/ebpf/`) matches your build metadata:
   ```bash
   ls -l deploy/ebpf/
   ```

### Expected Output / What to Look For
- [ ] `zig cc -target bpfel-freestanding-none -O2 -Wall -Werror` compiles cleanly with **zero warnings** and **zero errors**.
- [ ] Output object matches the verified BPF ELF artifact size (`20,832` bytes for the canonical build; check toolchain version if byte count differs slightly).
- [ ] `grep` confirms `hgb_pid_governor_map`, dynamic hash maps, W^X `mmap`/`mprotect` checks, and IPv4/IPv6 IMDS SSRF checks.
- [ ] `deploy/systemd/hagibis-system.service` explicitly sets `HGB_EBPF_FAIL_CLOSED=1`.

### Try It Yourself / Stretch Challenge
Cross-check the 19 denied syscalls in `deploy/policy/unified_sandbox_policy.toml` against the maps and handlers inside `deploy/ebpf/hgb_syscall_sandbox.bpf.c`. Confirm how `HGB_EBPF_FAIL_CLOSED=1` prevents silent fail-open regressions during boot.

### Checkpoint Quiz (Q11)
> **Q11.** Which **three** runtime threats are explicitly guarded inside `deploy/ebpf/hgb_syscall_sandbox.bpf.c`, and which env var forces fail-closed startup in `deploy/systemd/hagibis-system.service`?
> - **A)** W^X `mmap`/`mprotect`, IPv4/IPv6 IMDS SSRF, and denied syscalls (via dynamic hash maps) — `HGB_EBPF_FAIL_CLOSED=1`
> - **B)** CAPTCHA solving, SQLite busy timeouts, and vfat `chmod` — `HGB_MCP_ZERO_TRUST_STRICT=1`
> - **C)** Font rendering, GPU benchmarks, and model pulls — `HGB_MOJO_C_LIB_NAME`
> - **D)** Systemd `WorkingDirectory=` expansion, browser tabs, and log rotation — `PYTHONDONTWRITEBYTECODE=1`

*(Answer in Appendix A)*

### Troubleshooting Hint
Always compile `.bpf.o` with `-target bpfel-freestanding-none -O2 -Wall -Werror` to `/tmp/` or `/var/tmp/`. Do not expect unprivileged users to attach BPF programs to kernel cgroups directly — attachment requires the privileged system unit (`deploy/systemd/hagibis-system.service`) or appropriate capabilities.

---

## Module 12 — Zero-Trust MCP Signing, Replay Guards, mTLS & Autonomous Agent Swarms

**Difficulty:** Sovereign Architect (`★★★★`) · **Duration:** 65 minutes

### Learning Objectives
By the end of this module, you will be able to:
- Trace the full zero-trust MCP verification pipeline in `integrations/zero_trust_mcp.py` (payload signing, replay guard, TLS 1.3 mTLS, capability tokens, signed policy manifests).
- Audit external skills with `integrations/external_skill_mcp_bridge.py` (`verify_external_skill_zero_trust`).
- Map Hagibis's autonomous agent and swarm architecture (`hermes_reflection.rs`, `planetary_ontology_graph.py`, `swarm_orchestrator.rs`, `openclaw_browser.rs`, `web_crawler_agent/`).

### Concept Walkthrough
When autonomous agents communicate over MCP (`0.0.0.0:8970`, `DEFAULT_P2P_MCP_PORT`), implicit trust is unacceptable. Every message must prove **integrity, authenticity, freshness, and scoped authority**:

| Function / Class (`integrations/zero_trust_mcp.py`) | Zero-Trust Control |
| :--- | :--- |
| `sign_mcp_payload` / `verify_mcp_payload` | Cryptographic signing & verification (configured with `HGB_MCP_SIGNING_SECRET`) |
| `NonceReplayGuard` | Rejects replayed nonces inside the active window |
| `build_mtls_ssl_context` | Mutual TLS configured for **TLS 1.3** with **`CERT_REQUIRED`** |
| `McpCapabilityToken` | Fine-grained per-invocation capability grant |
| `sign_policy_manifest` / `verify_signed_policy_manifest` | Signed policy manifest integrity verification |
| `verify_mcp_invocation_zero_trust` | End-to-end strict zero-trust gate (enabled strictly via `HGB_MCP_ZERO_TRUST_STRICT=1`) |

External skills pass through `integrations/external_skill_mcp_bridge.py` (`verify_external_skill_zero_trust`) before being trusted inside the swarm.

**Autonomous Agent & Swarm Components:**
- **Self-Reflection:** `crates/hgb-autopoietic/src/hermes_reflection.rs`
- **Knowledge / Ontology Spine:** `integrations/planetary_ontology_graph.py`
- **Swarm Coordination:** `crates/hgb-daemon/src/swarm_orchestrator.rs`
- **Browser Automation:** `crates/hgb-nextgen/src/openclaw_browser.rs`
- **Web Crawler Agent:** `integrations/web_crawler_agent/` — **enforces strict halt-and-report policy on CAPTCHAs and anti-bot gates** (never bypass!).

### Hands-On Lab: Inspecting Zero-Trust MCP & Agent Swarm Architecture

1. Inspect every verified zero-trust primitive and live signature in `integrations/zero_trust_mcp.py`:
   ```bash
   cd /media/toshiba/Lexar/hagibis
   PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 -c "
   import inspect
   import integrations.zero_trust_mcp as ztm
   import integrations.external_skill_mcp_bridge as esb
   for name in (
       'sign_mcp_payload',
       'verify_mcp_payload',
       'NonceReplayGuard',
       'build_mtls_ssl_context',
       'McpCapabilityToken',
       'sign_policy_manifest',
       'verify_signed_policy_manifest',
       'verify_mcp_invocation_zero_trust',
   ):
       obj = getattr(ztm, name)
       sig = inspect.signature(obj.__init__ if inspect.isclass(obj) else obj)
       print(f'{name}{sig}')
   print('verify_external_skill_zero_trust', inspect.signature(esb.verify_external_skill_zero_trust))
   "
   ```
2. Verify strict TLS 1.3 + `CERT_REQUIRED` and strict-mode environment controls in source:
   ```bash
   grep -nE 'TLSVersion\.TLSv1_3|CERT_REQUIRED|HGB_MCP_ZERO_TRUST_STRICT|HGB_MCP_SIGNING_SECRET' \
     integrations/zero_trust_mcp.py | head -n 20
   ```
3. Verify the autonomous agent and swarm files exist across Rust and Python:
   ```bash
   ls -la crates/hgb-autopoietic/src/hermes_reflection.rs \
          integrations/planetary_ontology_graph.py \
          crates/hgb-daemon/src/swarm_orchestrator.rs \
          crates/hgb-nextgen/src/openclaw_browser.rs \
          integrations/web_crawler_agent/
   ```
4. Run the remaining verified Python hardening test suites (`test_remediation_hardening_v3` and `test_platform_hardening_suite`):
   ```bash
   PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 -m unittest -v \
     tests.test_remediation_hardening_v3 \
     tests.test_platform_hardening_suite
   ```

### Expected Output / What to Look For
- [ ] All 8 symbols in `integrations/zero_trust_mcp.py` plus `verify_external_skill_zero_trust` import cleanly with visible signatures.
- [ ] `build_mtls_ssl_context` enforces TLS 1.3 and `CERT_REQUIRED`; strict mode checks `HGB_MCP_ZERO_TRUST_STRICT=1` and `HGB_MCP_SIGNING_SECRET`.
- [ ] All agent/swarm modules are present (`hermes_reflection.rs`, `planetary_ontology_graph.py`, `swarm_orchestrator.rs`, `openclaw_browser.rs`, `web_crawler_agent/`).
- [ ] `tests.test_remediation_hardening_v3` and `tests.test_platform_hardening_suite` pass completely.

### Try It Yourself / Stretch Challenge
Sketch a sequence diagram tracing an external skill call arriving at `0.0.0.0:8970`: TLS 1.3 mTLS handshake → `verify_external_skill_zero_trust` → `NonceReplayGuard` check → `verify_mcp_payload` → `McpCapabilityToken` scope check → `verify_signed_policy_manifest` → `swarm_orchestrator.rs` dispatch → `hermes_reflection.rs` post-action reflection.

### Checkpoint Quiz (Q12)
> **Q12.** An attacker captures a valid signed MCP request sent to `0.0.0.0:8970` and replays it 10 seconds later, while a second attacker tries to connect without a client certificate. Which **pair** of controls in `integrations/zero_trust_mcp.py` stops those two attacks?
> - **A)** `NonceReplayGuard` and `build_mtls_ssl_context` (TLS 1.3 `CERT_REQUIRED`)
> - **B)** `hgb --classic` and `hgb resume`
> - **C)** `AdaptiveTelemetrySampler` and `AsyncWriteBackCache`
> - **D)** `resolve_storage_paths` and `auto_resync_directory`

*(Answer in Appendix A)*

### Troubleshooting Hint
Never hardcode `HGB_MCP_SIGNING_SECRET` into source files or git commits. Pass it via environment variable (following `deploy/systemd/hagibis.env.example` patterns kept out of version control) and enable `HGB_MCP_ZERO_TRUST_STRICT=1` for zero-trust verification drills.

---

# Capstone Project — End-to-End Sovereign Workflow Drill
*Estimated Time: ~90 minutes · Level: Sovereign Architect*

### Scenario
You are onboarding a hardened Hagibis v2.0.0 node before approving it for autonomous zero-trust agent execution. You must prove — using **only live, reproducible checks** — that every layer from binaries and systemd units through unified policy, ACID outbox contracts, zero-trust MCP, hardware telemetry, all **20 Python hardening tests**, and all **11 Rust tests across 3 crates** passes with zero silent drift.

### Phase-by-Phase Execution Drill

#### Phase 1 — Check Live Stack, Services & Ports
```bash
hgb --version
hgb doctor
hgb-wasm-kernel --status
systemctl --user is-active hgbd.service hgb-otel-sink.service hagibis.service \
  hgb-build-hygiene.timer hgb-governor-loop.timer
ss -tulpn | grep -E ':(8998|8084|8085|8970)\b'
```

#### Phase 2 — Validate Cross-Runtime Sandbox Parity & Antigravity JSON Surfaces
```bash
cd /media/toshiba/Lexar/hagibis
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 -c "
import integrations.unified_sandbox_policy as usp
print('PARITY:', usp.verify_cross_runtime_parity())
"
hgb agy map --json | python3 -m json.tool > /dev/null && echo "agy map OK"
hgb agy wasm --list --json | python3 -m json.tool > /dev/null && echo "agy wasm OK"
hgb agy jobs --json | python3 -m json.tool > /dev/null && echo "agy jobs OK"
hgb agy otel --collect-hardware --json | python3 -m json.tool > /dev/null && echo "agy otel OK"
```

#### Phase 3 — Verify Outbox Lease, Zero-Trust MCP & Telemetry Readiness
```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 -c "
import integrations.storage_paths as sp
import integrations.resilient_outbox as ro
import integrations.resilience as res
import integrations.zero_trust_mcp as ztm
import integrations.telemetry.otel_hardware_collector as otel
import integrations.ffi_contracts as fc
import ctypes

print('storage paths resolved:', bool(sp.resolve_storage_paths()))
print('outbox API ok:', all(hasattr(ro.PersistentTransactionalOutbox, m) for m in ('claim_due_batch', 'get_active_lease', 'release_lease', '_run_with_busy_retry')))
print('resilience registry ok:', hasattr(res, 'SharedResilienceRegistry') and hasattr(res, 'get_shared_circuit_breaker'))
print('zero-trust MCP API ok:', all(hasattr(ztm, s) for s in ('sign_mcp_payload', 'verify_mcp_payload', 'NonceReplayGuard', 'build_mtls_ssl_context', 'McpCapabilityToken', 'sign_policy_manifest', 'verify_signed_policy_manifest', 'verify_mcp_invocation_zero_trust')))
print('telemetry pipeline ok:', all(hasattr(otel, s) for s in ('AdaptiveTelemetrySampler', 'LockFreeMetricsRing', 'MmapTelemetryRingStager', 'AsyncBatchedTelemetrySink', 'AsyncWriteBackCache')))
print('HgbFfiError sizeof:', ctypes.sizeof(fc.HgbFfiError))
"
```

#### Phase 4 — Run All 20 Verified Python Hardening Tests
```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 -m unittest -v \
  tests.test_zero_trust_and_realtime_hardening \
  tests.test_five_pillar_remediation \
  tests.test_remediation_hardening_v3 \
  tests.test_platform_hardening_suite
```
*(Target: **20/20 tests OK**)*

#### Phase 5 — Run All 3 Verified Rust Hardening Test Suites
```bash
CARGO_TARGET_DIR=/var/tmp/hagibis-lexar-target cargo test -p hgb-core --lib ffi_safety::tests
CARGO_TARGET_DIR=/var/tmp/hagibis-lexar-target cargo test -p hgb-storage --lib local_overlay_resilience
CARGO_TARGET_DIR=/var/tmp/hagibis-lexar-target cargo test -p hgb-wasm-kernel --lib guarded_vector_dot
```
*(Targets: `ffi_safety::tests` **3/3**, `local_overlay_resilience` **7/7**, `guarded_vector_dot` **1/1**)*

#### Phase 6 — Verify eBPF Artifact Compilation & `systemd-analyze`
```bash
zig cc -target bpfel-freestanding-none -O2 -Wall -Werror \
  -c deploy/ebpf/hgb_syscall_sandbox.bpf.c \
  -o /tmp/hgb_syscall_sandbox.bpf.o
ls -l /tmp/hgb_syscall_sandbox.bpf.o
systemd-analyze verify deploy/systemd/hagibis-system.service || true
```

#### Capstone Acceptance Checklist
- [ ] `hgb --version` is `2.0.0`, `hgb doctor` passes, `hgb-wasm-kernel --status` responds cleanly.
- [ ] All 5 user systemd units/timers are `active`; loopback ports `8998`/`8084`/`8085` and swarm port `8970` are confirmed.
- [ ] `verify_cross_runtime_parity()` passes against `deploy/policy/unified_sandbox_policy.toml`.
- [ ] All 4 `hgb agy ... --json` endpoints emit valid JSON.
- [ ] Outbox lease API, unified circuit breakers, zero-trust MCP symbols, telemetry pipeline, and `HgbFfiError` (`136B`) all pass inspection.
- [ ] **20/20** Python hardening tests pass.
- [ ] **3/3** `hgb-core`, **7/7** `hgb-storage`, and **1/1** `hgb-wasm-kernel` Rust tests pass.
- [ ] `hgb_syscall_sandbox.bpf.c` compiles cleanly under `-Wall -Werror` and `systemd-analyze verify` is audited.
- [ ] Repository working tree remains clean (`git status --short`).

---

# Appendix A — Complete 12-Question Interactive Quiz Answer Key

| Q# | Correct | Concise Explanation |
| :--- | :---: | :--- |
| **Q1** | **B** | `/media/toshiba/Lexar/hagibis` is formatted `vfat`, which does not support POSIX `chmod +x` or Unix sockets. Run scripts with `bash`/`python3` and direct Cargo artifacts to `CARGO_TARGET_DIR=/var/tmp/hagibis-lexar-target`. |
| **Q2** | **B** | `hgb --classic` gives lightweight classic terminal mode for SSH, and `hgb resume` continues your prior session. |
| **Q3** | **B** | `hgb tournament` evaluates competing candidate solutions side by side, and `hgb bisect` pinpoints which step introduced a regression. |
| **Q4** | **A** | Systemd only expands env vars in `ExecStart=` (not `WorkingDirectory=`), and a secondary port `8970` bind warning is benign when primary `hgbd` already owns `0.0.0.0:8970`. |
| **Q5** | **A** | `resolve_storage_paths` discovers dynamic storage roots, and `auto_resync_directory` reconciles pending overlay files after remounts. |
| **Q6** | **A** | The verified JSON commands are `hgb agy wasm --list --json` and `hgb agy otel --collect-hardware --json`. |
| **Q7** | **B** | `PersistentTransactionalOutbox` combines SQLite WAL (`strict_acid=True`), BLAKE2b event logs, lease locks (`claim_due_batch`/`get_active_lease`/`release_lease`), `_run_with_busy_retry`, and a DLQ. |
| **Q8** | **A** | `LockFreeMetricsRing`, `MmapTelemetryRingStager`, and `AsyncBatchedTelemetrySink` decouple hot-path sampling from slow I/O so telemetry stays non-blocking. |
| **Q9** | **B** | Setting `HGB_MOJO_C_LIB_NAME=libhgb_mojo_governor_c.so` avoids colliding with the Mojo 1.2 governor's `libhgb_mojo_governor.so`. |
| **Q10** | **B** | `deploy/policy/unified_sandbox_policy.toml` enforces `wasm_max_linear_memory_bytes = 268435456`, `max_fuel_per_invocation = 10000000`, and `allow_wx_pages = false` (plus `fail_closed = true` and 19 denied syscalls). |
| **Q11** | **A** | `hgb_syscall_sandbox.bpf.c` guards W^X `mmap`/`mprotect`, IPv4/IPv6 IMDS SSRF, and denied syscalls via dynamic hash maps; `deploy/systemd/hagibis-system.service` enforces `HGB_EBPF_FAIL_CLOSED=1`. |
| **Q12** | **A** | `NonceReplayGuard` blocks replayed captured requests, and `build_mtls_ssl_context` enforces TLS 1.3 with `CERT_REQUIRED` to reject unauthenticated peers. |

---

# Appendix B — Self-Grading Scorecard & Completion Certificate

### Workshop Self-Grading Scorecard

| Assessment Area | Points Possible | Your Score |
| :--- | :---: | :---: |
| Track 1 Labs & Quizzes (M1–M3: 10 pts each) | 30 | ____ / 30 |
| Track 2 Labs & Quizzes (M4–M6: 10 pts each) | 30 | ____ / 30 |
| Track 3 Labs & Quizzes (M7–M9: 10 pts each) | 30 | ____ / 30 |
| Track 4 Labs & Quizzes (M10–M12: 10 pts each) | 30 | ____ / 30 |
| Capstone: 20/20 Python Hardening Tests Passed | 25 | ____ / 25 |
| Capstone: 11/11 Rust Tests Passed (`3` + `7` + `1`) | 20 | ____ / 20 |
| Capstone: Policy Parity, eBPF Compile & `systemd-analyze` | 15 | ____ / 15 |
| **Total Score** | **180** | **____ / 180** |

**Tier Benchmarks:** `90–119` Hagibis Operator · `120–149` Systems & Enterprise Engineer · `150–169` Zero-Trust Specialist · `170–180` **Sovereign Systems Architect**

---

> ### Certificate of Completion — Hagibis v2.0.0 Interactive Workshop
>
> *This certifies that* **________________________________________**
>
> *has completed the 4-Track, 12-Module Interactive Workshop and End-to-End Sovereign Workflow Capstone for **Hagibis v2.0.0** (`afa74f0` / `476e512`), demonstrating verified hands-on mastery across CLI operations, systemd services, dynamic storage resilience, Antigravity CLI orchestration, ACIDic outboxes, non-blocking telemetry, hardened C/Rust/Mojo 1.2 FFI, cross-runtime sandbox policy, fail-closed eBPF enforcement, and zero-trust MCP agent swarms.*
>
> **Track Tier Achieved:** ________________________ &nbsp;&nbsp; **Score:** ______ / 180  
> **Date:** ____________________ &nbsp;&nbsp; **Instructor / Self-Verification:** ____________________

---

# Appendix C — Tear-Out Operator Quick-Reference & Troubleshooting Matrix

### Essential Commands & Ports Cheat Sheet

| Domain | Quick Command / Value |
| :--- | :--- |
| **Version & Health** | `hgb --version` (`hgb 2.0.0`), `hgb doctor`, `hgb-wasm-kernel --status` |
| **Session Modes** | `hgb` / `hgb chat`, `hgb --classic`, `hgb menu`, `hgb resume`, `hgb login`, `hgb do` |
| **Safety Wrappers** | `hgb cow-sandbox`, `hgb speculative-sandbox`, `hgb submarine`, `hgb tournament`, `hgb bisect`, `hgb blast-radius` |
| **Utility Commands** | `hgb daemon`, `hgb proxy`, `hgb gpu-bench`, `hgb model-pull`, `hgb desktop-ide` |
| **Antigravity (`hgb agy`)** | `map --json`, `route-npu`, `wasm --list --json`, `sanitize`, `compact`, `sandbox-exec`, `run-manifest`, `jobs --json`, `heal-middleware`, `otel --collect-hardware --json` |
| **Wasm Kernel Flags** | `--status`, `--manifest`, `--simd-test`, `--bench`, `--version`, `--help` |
| **Systemd Units/Timers** | `hgbd.service`, `hgb-otel-sink.service`, `hagibis.service`, `hgb-build-hygiene.timer`, `hgb-governor-loop.timer` |
| **Live Ports** | PWA `127.0.0.1:8998` · HUD WS `127.0.0.1:8084` · Control Plane `127.0.0.1:8085` · P2P MCP `0.0.0.0:8970` |
| **Key Env Vars** | `CARGO_TARGET_DIR=/var/tmp/hagibis-lexar-target` · `HGB_MOJO_C_LIB_NAME=libhgb_mojo_governor_c.so` · `HGB_EBPF_FAIL_CLOSED=1` · `HGB_MCP_ZERO_TRUST_STRICT=1` · `HGB_MCP_SIGNING_SECRET` |
| **Python Test Suite (20/20)** | `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 -m unittest -v tests.test_zero_trust_and_realtime_hardening tests.test_five_pillar_remediation tests.test_remediation_hardening_v3 tests.test_platform_hardening_suite` |
| **Rust Test Suites (11/11)** | `CARGO_TARGET_DIR=/var/tmp/hagibis-lexar-target cargo test -p hgb-core --lib ffi_safety::tests` (`3/3`) · `-p hgb-storage --lib local_overlay_resilience` (`7/7`) · `-p hgb-wasm-kernel --lib guarded_vector_dot` (`1/1`) |

### Rapid Troubleshooting Matrix

| Symptom | Root Cause | Exact Verified Fix |
| :--- | :--- | :--- |
| `Permission denied` running `.sh` / `chmod +x` fails in `/media/toshiba/Lexar/hagibis` | Repository volume is `vfat` | Run scripts via `bash <script>` or `python3 <script>`; never expect POSIX exec bits on `/media/` |
| Cargo fails or tries to create Unix sockets under `/media/` | `vfat` limitation | Export `CARGO_TARGET_DIR=/var/tmp/hagibis-lexar-target` |
| `libhgb_mojo_governor.so` conflict between C & Mojo builds | Shared default library filename | Build C governor with `HGB_MOJO_C_LIB_NAME=libhgb_mojo_governor_c.so bash scripts/build-mojo-c-hardened.sh` |
| Systemd unit fails when `WorkingDirectory=` uses `$VAR` | Systemd does not expand env vars in `WorkingDirectory=` | Use a literal path in `WorkingDirectory=`; restrict env vars to `ExecStart=` |
| Secondary listener warning on port `8970` | Primary `hgbd` already owns `0.0.0.0:8970` | Benign if `hgbd.service` is active and healthy |
| `hgb agy otel` or `jobs` unresponsive | Resident service stopped | Run `systemctl --user status hgbd.service hgb-otel-sink.service` |
| `verify_cross_runtime_parity()` reports drift | Config mismatch vs. `unified_sandbox_policy.toml` | Re-align runtime config against `deploy/policy/unified_sandbox_policy.toml` (`profile = "sovereign-fail-closed"`) |
| Crawler encounters CAPTCHA / anti-bot gate | Protected external resource | **Halt and report** — never attempt to bypass (`integrations/web_crawler_agent/` policy) |

*End of Hagibis v2.0.0 Interactive Workshop Handbook.*
