# Hagibis v2.0.0 — Live Instructor Facilitation Guide

Companion pacing script, pre-flight checklist, and coaching cues for teaching **HAGIBIS_INSTRUCTOR_DECK.pdf** and **HAGIBIS_INTERACTIVE_WORKSHOP.pdf**.

---

## Pre-Workshop Checklist (T–24 Hours)
- Run `PYTHONDONTWRITEBYTECODE=1 python3 scripts/workshop_check.py --run-tests` on the instructor machine (confirm `10/10` PASS).
- Verify `/usr/bin/google-chrome`, `zig`, `cargo`, `mojo`, and `python3` are on `PATH`.
- Pre-print **HAGIBIS_DESK_CARDS.pdf** (4 landscape pages per learner).
- Confirm learners know the `vfat` rule on `/media/toshiba/Lexar/hagibis` before Module 1 begins.

## Pacing Schedules

| Format | Session Plan | Focus |
| :--- | :--- | :--- |
| **1-Day Intensive (6.5 h)** | Morning: Tracks 1–2 (M1–M6) · Afternoon: Key labs from M7, M9, M10, M12 + Capstone Check | Fast operational fluency & verification |
| **2-Day Deep Dive (11–12 h)** | Day 1: Welcome + Track 1 + Track 2 + M7 · Day 2: M8–M12 + Red/Blue Drills + Capstone + Debrief | Full architecture, FFI, eBPF & zero-trust mastery |

## Common Learner Stumbling Points & Coaching Cues
- **Running `./script.sh` on `vfat`:** Redirect immediately to `bash script.sh` / `python3 script.py`.
- **Forgetting `CARGO_TARGET_DIR`:** Have learners export it in `~/.bashrc` or session header before Track 2.
- **Confusing C vs. Mojo `libhgb_mojo_governor.so`:** Point learners to Desk Card 4 (ABI layout) and Casebook Case 3.
- **Expecting silent pass on strict MCP calls:** Walk through `scripts/workshop_check.py` `_check_zero_trust_mcp()` live on screen to show the exact three envelopes (`_signed_policy`, `_signed_envelope`, `_capability_token`).
- **Closing:** Have every learner run `python3 scripts/workshop_check.py --run-tests` and sign the Completion Certificate in Appendix B of the Workshop Handbook.
