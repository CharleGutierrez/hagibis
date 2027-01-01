//! Battery-, thermal-, and quiet-hours-aware autonomous cron scheduler.
//!
//! Enforces strict allowlisted job kinds (no arbitrary shell commands),
//! bounded TOML manifest loading, deterministic 5-field cron matching,
//! single-concurrency execution via an RAII guard, hardware & quiet-hours
//! safety gates, optional Kill-Switch enforcement, and BLAKE3 hash-chained
//! governance audit logging on every run and skip decision.

use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Datelike, Local, Timelike};
use hgb_core::sovereign_alignment_gate::SovereignAlignmentGate;
use serde::{Deserialize, Serialize};

/// Maximum permitted size for a schedules TOML manifest (256 KiB).
pub const MAX_SCHEDULES_MANIFEST_BYTES: usize = 256 * 1024;

/// Maximum permitted byte length for a scheduled job identifier.
pub const MAX_JOB_ID_LEN: usize = 64;

const MINUTES_PER_DAY: u32 = 24 * 60;
const DEFAULT_MIN_RAM_MB: u64 = 1500;
const DEFAULT_MAX_TEMP_C: f32 = 75.0;
const DEFAULT_MIN_BATTERY_PCT: u8 = 30;

fn default_enabled() -> bool {
    true
}

fn default_min_ram_mb() -> u64 {
    DEFAULT_MIN_RAM_MB
}

fn default_max_temp_c() -> f32 {
    DEFAULT_MAX_TEMP_C
}

fn default_min_battery_pct() -> u8 {
    DEFAULT_MIN_BATTERY_PCT
}

fn current_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn path_contains_nul(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes().contains(&0)
    }
    #[cfg(not(unix))]
    {
        path.to_string_lossy().contains('\0')
    }
}

fn read_bounded_string(path: &Path, max_bytes: usize) -> Option<String> {
    let file = File::open(path).ok()?;
    let mut buf = Vec::new();
    let mut limited = file.take((max_bytes as u64).saturating_add(1));
    limited.read_to_end(&mut buf).ok()?;
    if buf.len() > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

/// Strict allowlist of autonomous maintenance job kinds.
///
/// Arbitrary shell commands are intentionally disallowed by construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduledJobKind {
    VerifyContracts,
    BloodLint,
    BloodTestVm,
    DlpScan,
    SbomRefresh,
}

impl ScheduledJobKind {
    /// Returns the canonical snake_case identifier for this job kind.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::VerifyContracts => "verify_contracts",
            Self::BloodLint => "blood_lint",
            Self::BloodTestVm => "blood_test_vm",
            Self::DlpScan => "dlp_scan",
            Self::SbomRefresh => "sbom_refresh",
        }
    }
}

/// Half-open `[start_hhmm, end_hhmm)` local quiet-hours window.
///
/// Supports both daytime windows (e.g., `"09:00"` -> `"12:00"`) and
/// midnight-wrapping windows (e.g., `"23:00"` -> `"07:00"`).
/// When `start_hhmm == end_hhmm`, the half-open window is empty and never quiet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuietHoursWindow {
    pub start_hhmm: String,
    pub end_hhmm: String,
}

impl QuietHoursWindow {
    /// Parses a strict `"HH:MM"` 24-hour clock string into minute-of-day (`0..1440`).
    pub fn parse_hhmm(s: &str) -> Result<u32, String> {
        let trimmed = s.trim();
        let (hh_str, mm_str) = trimmed
            .split_once(':')
            .ok_or_else(|| format!("invalid HH:MM format (missing ':'): '{trimmed}'"))?;
        if hh_str.len() != 2
            || mm_str.len() != 2
            || !hh_str.bytes().all(|b| b.is_ascii_digit())
            || !mm_str.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(format!("invalid HH:MM format: '{trimmed}'"));
        }
        let hh: u32 = hh_str
            .parse()
            .map_err(|e| format!("invalid hour in '{trimmed}': {e}"))?;
        let mm: u32 = mm_str
            .parse()
            .map_err(|e| format!("invalid minute in '{trimmed}': {e}"))?;
        if hh >= 24 || mm >= 60 {
            return Err(format!("HH:MM out of range (expected 00:00..=23:59): '{trimmed}'"));
        }
        Ok(hh * 60 + mm)
    }

    /// Returns `true` if `minute_of_day` (`0..1440`) falls inside this quiet window.
    pub fn is_quiet(&self, minute_of_day: u32) -> Result<bool, String> {
        if minute_of_day >= MINUTES_PER_DAY {
            return Err(format!(
                "minute_of_day out of range (expected 0..1440): {minute_of_day}"
            ));
        }
        let start = Self::parse_hhmm(&self.start_hhmm)?;
        let end = Self::parse_hhmm(&self.end_hhmm)?;
        if start == end {
            Ok(false)
        } else if start < end {
            Ok(minute_of_day >= start && minute_of_day < end)
        } else {
            Ok(minute_of_day >= start || minute_of_day < end)
        }
    }
}

/// Declarative specification for a single laptop-aware scheduled job.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleJobSpec {
    pub id: String,
    pub cron: String,
    pub kind: ScheduledJobKind,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default = "default_min_ram_mb")]
    pub min_ram_mb: u64,
    #[serde(default = "default_max_temp_c")]
    pub max_temp_c: f32,
    #[serde(default)]
    pub ac_power_only: bool,
    #[serde(default = "default_min_battery_pct")]
    pub min_battery_pct: u8,
    #[serde(default)]
    pub quiet_hours: Option<QuietHoursWindow>,
}

impl ScheduleJobSpec {
    /// Validates job identifier, cron syntax, thermal/battery bounds, and quiet hours.
    pub fn validate(&self) -> Result<(), String> {
        if self.id.is_empty()
            || self.id.len() > MAX_JOB_ID_LEN
            || !self
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!(
                "invalid job id '{}' (expected 1..={MAX_JOB_ID_LEN} ASCII [A-Za-z0-9_-] chars)",
                self.id
            ));
        }
        CronExpr::parse(&self.cron)
            .map_err(|e| format!("job '{}' has invalid cron '{}': {e}", self.id, self.cron))?;
        if !self.max_temp_c.is_finite() || self.max_temp_c <= 0.0 || self.max_temp_c > 150.0 {
            return Err(format!(
                "job '{}' has invalid max_temp_c {} (expected finite value in (0.0, 150.0])",
                self.id, self.max_temp_c
            ));
        }
        if self.min_battery_pct > 100 {
            return Err(format!(
                "job '{}' has invalid min_battery_pct {} (expected 0..=100)",
                self.id, self.min_battery_pct
            ));
        }
        if let Some(ref qh) = self.quiet_hours {
            QuietHoursWindow::parse_hhmm(&qh.start_hhmm)
                .map_err(|e| format!("job '{}' quiet_hours.start_hhmm invalid: {e}", self.id))?;
            QuietHoursWindow::parse_hhmm(&qh.end_hhmm)
                .map_err(|e| format!("job '{}' quiet_hours.end_hhmm invalid: {e}", self.id))?;
        }
        Ok(())
    }
}

/// Collection of validated scheduled jobs loaded from TOML.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchedulesManifest {
    #[serde(default)]
    pub jobs: Vec<ScheduleJobSpec>,
}

impl SchedulesManifest {
    /// Loads and validates a schedules manifest from a TOML file (bounded to 256 KiB).
    pub fn load_from_toml(path: &Path) -> Result<Self, String> {
        if path_contains_nul(path) {
            return Err("schedules manifest path contains NUL byte".into());
        }
        let meta = std::fs::symlink_metadata(path).map_err(|e| {
            format!(
                "failed to inspect schedules manifest '{}': {e}",
                path.display()
            )
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "schedules manifest '{}' rejected: must be a regular non-symlink file",
                path.display()
            ));
        }
        let file = File::open(path)
            .map_err(|e| format!("failed to open schedules manifest '{}': {e}", path.display()))?;
        let mut buf = Vec::new();
        let mut limited = file.take((MAX_SCHEDULES_MANIFEST_BYTES as u64).saturating_add(1));
        limited
            .read_to_end(&mut buf)
            .map_err(|e| format!("failed to read schedules manifest '{}': {e}", path.display()))?;
        if buf.len() > MAX_SCHEDULES_MANIFEST_BYTES {
            return Err(format!(
                "schedules manifest exceeds maximum size of {MAX_SCHEDULES_MANIFEST_BYTES} bytes"
            ));
        }
        let content = String::from_utf8(buf)
            .map_err(|e| format!("schedules manifest is not valid UTF-8: {e}"))?;
        Self::from_toml_str(&content)
    }

    /// Parses and validates a schedules manifest from a TOML string (bounded to 256 KiB).
    pub fn from_toml_str(s: &str) -> Result<Self, String> {
        if s.len() > MAX_SCHEDULES_MANIFEST_BYTES {
            return Err(format!(
                "schedules manifest exceeds maximum size of {MAX_SCHEDULES_MANIFEST_BYTES} bytes"
            ));
        }
        let manifest: SchedulesManifest =
            toml::from_str(s).map_err(|e| format!("invalid schedules TOML: {e}"))?;
        let mut seen_ids = HashSet::with_capacity(manifest.jobs.len());
        for job in &manifest.jobs {
            job.validate()?;
            if !seen_ids.insert(job.id.as_str()) {
                return Err(format!("duplicate job id '{}' in schedules manifest", job.id));
            }
        }
        Ok(manifest)
    }
}

/// Deterministic 5-field cron expression (`minute hour dom month dow`).
///
/// Supports `*`, `*/step` (`step >= 1`), single integers, inclusive ranges `a-b`,
/// range/start steps (`a-b/step`, `a/step`), and comma-separated lists.
/// Day-of-week treats both `0` and `7` as Sunday.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronExpr {
    minutes: [bool; 60],
    hours: [bool; 24],
    days_of_month: [bool; 32], // index 1..=31
    months: [bool; 13],        // index 1..=12
    days_of_week: [bool; 7],   // index 0..=6 (0 = Sunday)
    dom_is_wildcard: bool,
    dow_is_wildcard: bool,
}

impl CronExpr {
    /// Parses a 5-field cron expression.
    pub fn parse(expr: &str) -> Result<Self, String> {
        let fields: Vec<&str> = expr.split_ascii_whitespace().collect();
        if fields.len() != 5 {
            return Err(format!(
                "expected exactly 5 cron fields (minute hour dom month dow), got {}",
                fields.len()
            ));
        }

        let mut parsed = Self {
            minutes: [false; 60],
            hours: [false; 24],
            days_of_month: [false; 32],
            months: [false; 13],
            days_of_week: [false; 7],
            dom_is_wildcard: fields[2] == "*",
            dow_is_wildcard: fields[4] == "*",
        };

        parse_cron_field(fields[0], 0, 59, false, &mut parsed.minutes, "minute")?;
        parse_cron_field(fields[1], 0, 23, false, &mut parsed.hours, "hour")?;
        parse_cron_field(fields[2], 1, 31, false, &mut parsed.days_of_month, "dom")?;
        parse_cron_field(fields[3], 1, 12, false, &mut parsed.months, "month")?;
        parse_cron_field(fields[4], 0, 7, true, &mut parsed.days_of_week, "dow")?;

        Ok(parsed)
    }

    /// Returns `true` if the local timestamp matches this cron expression.
    pub fn matches(&self, dt: &DateTime<Local>) -> bool {
        let minute = dt.minute() as usize;
        let hour = dt.hour() as usize;
        let dom = dt.day() as usize;
        let month = dt.month() as usize;
        let dow = dt.weekday().num_days_from_sunday() as usize;

        if minute >= self.minutes.len()
            || hour >= self.hours.len()
            || dom >= self.days_of_month.len()
            || month >= self.months.len()
            || dow >= self.days_of_week.len()
        {
            return false;
        }

        if !self.minutes[minute] || !self.hours[hour] || !self.months[month] {
            return false;
        }

        let dom_match = self.days_of_month[dom];
        let dow_match = self.days_of_week[dow];
        if self.dom_is_wildcard || self.dow_is_wildcard {
            dom_match && dow_match
        } else {
            dom_match || dow_match
        }
    }
}

fn parse_strict_u32(s: &str, label: &str) -> Result<u32, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid {label} token '{s}'"));
    }
    s.parse::<u32>()
        .map_err(|e| format!("invalid {label} number '{s}': {e}"))
}

fn parse_cron_field(
    field: &str,
    min: u32,
    max: u32,
    is_dow: bool,
    out: &mut [bool],
    label: &str,
) -> Result<(), String> {
    if field.is_empty() {
        return Err(format!("empty {label} field"));
    }
    for part in field.split(',') {
        if part.is_empty() {
            return Err(format!("empty list item in {label} field '{field}'"));
        }
        let mut slash_iter = part.split('/');
        let base = slash_iter
            .next()
            .ok_or_else(|| format!("invalid {label} token '{part}'"))?;
        let step_opt = slash_iter.next();
        if slash_iter.next().is_some() {
            return Err(format!("too many '/' in {label} token '{part}'"));
        }

        let step = match step_opt {
            Some(step_str) => {
                let s = parse_strict_u32(step_str, label)?;
                if s == 0 {
                    return Err(format!("step cannot be 0 in {label} token '{part}'"));
                }
                s
            }
            None => 1,
        };

        let (start, end) = if base == "*" {
            // For dow wildcard, iterate 0..=6 so Sunday (0/7) is set cleanly.
            (min, if is_dow { 6 } else { max })
        } else if let Some((a_str, b_str)) = base.split_once('-') {
            if b_str.contains('-') {
                return Err(format!("invalid range in {label} token '{part}'"));
            }
            let a = parse_strict_u32(a_str, label)?;
            let b = parse_strict_u32(b_str, label)?;
            if a < min || b > max || a > b {
                return Err(format!(
                    "range '{base}' out of bounds or reversed in {label} (allowed {min}..={max})"
                ));
            }
            (a, b)
        } else {
            let n = parse_strict_u32(base, label)?;
            if n < min || n > max {
                return Err(format!(
                    "value {n} out of bounds in {label} (allowed {min}..={max})"
                ));
            }
            let range_end = if step_opt.is_some() {
                if is_dow && n < 7 {
                    6
                } else {
                    max
                }
            } else {
                n
            };
            (n, range_end)
        };

        let mut v = start;
        while v <= end {
            let idx = if is_dow { (v % 7) as usize } else { v as usize };
            if idx < out.len() {
                out[idx] = true;
            }
            match v.checked_add(step) {
                Some(next) => v = next,
                None => break,
            }
        }
    }
    Ok(())
}

/// Point-in-time hardware health telemetry used to gate scheduled jobs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HardwareHealthSnapshot {
    pub avail_ram_mb: u64,
    pub cpu_temp_c: f32,
    pub on_ac_power: bool,
    pub battery_pct: Option<u8>,
}

/// Read-only hardware telemetry provider abstraction.
pub trait HardwareProbe: Send + Sync {
    fn snapshot(&self) -> HardwareHealthSnapshot;
}

/// Production Linux probe reading `/proc/meminfo`, `/sys/class/thermal`, and `/sys/class/power_supply`.
///
/// Missing or unreadable sysfs/procfs entries degrade gracefully without panicking.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxSysfsHardwareProbe;

impl LinuxSysfsHardwareProbe {
    fn parse_meminfo_available_mb(content: &str) -> u64 {
        for line in content.lines() {
            if let Some(rest) = line.strip_prefix("MemAvailable:") {
                if let Some(kb_str) = rest.split_ascii_whitespace().next() {
                    if let Ok(kb) = kb_str.parse::<u64>() {
                        return kb / 1024;
                    }
                }
            }
        }
        0
    }

    fn read_thermal_max_temp_c(thermal_root: &Path) -> f32 {
        let Ok(entries) = std::fs::read_dir(thermal_root) else {
            return f32::NAN;
        };
        let mut max_temp: Option<f32> = None;
        for entry in entries.flatten() {
            let name = entry.file_name();
            if !name.to_string_lossy().starts_with("thermal_zone") {
                continue;
            }
            let temp_path = entry.path().join("temp");
            if let Some(raw) = read_bounded_string(&temp_path, 64) {
                if let Ok(milli_c) = raw.trim().parse::<f64>() {
                    let temp_c = (milli_c / 1000.0) as f32;
                    if temp_c.is_finite() && (-40.0..=150.0).contains(&temp_c) {
                        max_temp = Some(match max_temp {
                            Some(cur) if cur >= temp_c => cur,
                            _ => temp_c,
                        });
                    }
                }
            }
        }
        // Fail closed when no readable thermal zone exists.
        max_temp.unwrap_or(f32::NAN)
    }

    fn read_power_supply(power_root: &Path) -> (bool, Option<u8>) {
        let Ok(entries) = std::fs::read_dir(power_root) else {
            return (false, None);
        };
        let mut saw_mains = false;
        let mut any_mains_readable = false;
        let mut any_mains_online = false;
        let mut any_battery_discharging = false;
        let mut any_battery_ac_status = false;
        let mut min_battery_pct: Option<u8> = None;

        for entry in entries.flatten() {
            let supply_dir = entry.path();
            let Some(kind_raw) = read_bounded_string(&supply_dir.join("type"), 64) else {
                continue;
            };
            let kind = kind_raw.trim().to_ascii_lowercase();
            if kind == "mains" || kind == "usb" {
                saw_mains = true;
                if let Some(online_raw) = read_bounded_string(&supply_dir.join("online"), 16) {
                    let online = online_raw.trim();
                    if online == "1" {
                        any_mains_readable = true;
                        any_mains_online = true;
                    } else if online == "0" {
                        any_mains_readable = true;
                    }
                }
            } else if kind == "battery" {
                if let Some(status_raw) = read_bounded_string(&supply_dir.join("status"), 32) {
                    let status = status_raw.trim().to_ascii_lowercase();
                    if status == "discharging" {
                        any_battery_discharging = true;
                    } else if matches!(status.as_str(), "charging" | "full" | "not charging") {
                        any_battery_ac_status = true;
                    }
                }
                if let Some(cap_raw) = read_bounded_string(&supply_dir.join("capacity"), 16) {
                    if let Ok(pct) = cap_raw.trim().parse::<u8>() {
                        let clamped = pct.min(100);
                        min_battery_pct = Some(match min_battery_pct {
                            Some(cur) => cur.min(clamped),
                            None => clamped,
                        });
                    }
                }
            }
        }

        // Fail closed when power supply telemetry is missing or unreadable.
        let on_ac_power = if saw_mains {
            any_mains_readable && any_mains_online
        } else if any_battery_discharging {
            false
        } else {
            any_battery_ac_status
        };

        (on_ac_power, min_battery_pct)
    }
}

impl HardwareProbe for LinuxSysfsHardwareProbe {
    fn snapshot(&self) -> HardwareHealthSnapshot {
        let avail_ram_mb = read_bounded_string(Path::new("/proc/meminfo"), 64 * 1024)
            .map(|s| Self::parse_meminfo_available_mb(&s))
            .unwrap_or(0);
        let cpu_temp_c = Self::read_thermal_max_temp_c(Path::new("/sys/class/thermal"));
        let (on_ac_power, battery_pct) = Self::read_power_supply(Path::new("/sys/class/power_supply"));
        HardwareHealthSnapshot {
            avail_ram_mb,
            cpu_temp_c,
            on_ac_power,
            battery_pct,
        }
    }
}

/// Deterministic hardware probe for unit tests and simulations.
#[derive(Debug, Clone)]
pub struct MockHardwareProbe {
    snapshot: HardwareHealthSnapshot,
}

impl MockHardwareProbe {
    pub fn new(snapshot: HardwareHealthSnapshot) -> Self {
        Self { snapshot }
    }
}

impl HardwareProbe for MockHardwareProbe {
    fn snapshot(&self) -> HardwareHealthSnapshot {
        self.snapshot.clone()
    }
}

/// Reason a scheduled job was skipped rather than executed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SchedulerSkipReason {
    Disabled,
    KillSwitchEngaged,
    AlreadyRunning,
    QuietHours,
    LowMemory,
    HighThermal,
    BatteryGuard,
    CronNotDue,
    InvalidCron,
}

impl SchedulerSkipReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::KillSwitchEngaged => "kill_switch_engaged",
            Self::AlreadyRunning => "already_running",
            Self::QuietHours => "quiet_hours",
            Self::LowMemory => "low_memory",
            Self::HighThermal => "high_thermal",
            Self::BatteryGuard => "battery_guard",
            Self::CronNotDue => "cron_not_due",
            Self::InvalidCron => "invalid_cron",
        }
    }
}

/// Outcome record produced for each scheduler evaluation or dry-run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchedulerRunOutcome {
    pub job_id: String,
    pub kind: ScheduledJobKind,
    pub executed: bool,
    pub skip_reason: Option<SchedulerSkipReason>,
    pub summary: String,
    pub hardware: HardwareHealthSnapshot,
    pub ts_ms: u64,
}

/// RAII guard that releases the scheduler's single-concurrency lock on drop.
pub struct ConcurrencyGuard {
    running: Arc<AtomicBool>,
}

impl Drop for ConcurrencyGuard {
    fn drop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
    }
}

/// Battery-, thermal-, and quiet-hours-aware single-concurrency scheduler.
#[derive(Debug, Clone)]
pub struct LaptopAwareScheduler {
    running: Arc<AtomicBool>,
}

impl Default for LaptopAwareScheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl LaptopAwareScheduler {
    /// Creates a new idle scheduler instance.
    pub fn new() -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Returns `true` if a scheduled job currently holds the concurrency lock.
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// Attempts to acquire the single-concurrency lock, returning an RAII guard on success.
    pub fn try_acquire_lock(&self) -> Option<ConcurrencyGuard> {
        self.running
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| ConcurrencyGuard {
                running: Arc::clone(&self.running),
            })
    }

    /// Test helper exposing lock acquisition to simulate overlapping job runs.
    pub fn try_acquire_lock_for_test(&self) -> Option<ConcurrencyGuard> {
        self.try_acquire_lock()
    }

    fn emit_audit(
        gate: Option<&SovereignAlignmentGate>,
        job_id: &str,
        action: &str,
        detail: &str,
    ) {
        if let Some(g) = gate {
            g.record_governance_event(&format!("scheduler:{job_id}"), action, detail);
        }
    }

    fn check_env_gates(
        spec: &ScheduleJobSpec,
        hw: &HardwareHealthSnapshot,
        minute_of_day: u32,
    ) -> Option<(SchedulerSkipReason, String)> {
        if let Some(ref qh) = spec.quiet_hours {
            match qh.is_quiet(minute_of_day) {
                Ok(true) => {
                    return Some((
                        SchedulerSkipReason::QuietHours,
                        format!(
                            "minute_of_day={minute_of_day} within quiet window {}-{}",
                            qh.start_hhmm, qh.end_hhmm
                        ),
                    ));
                }
                Ok(false) => {}
                Err(e) => {
                    return Some((
                        SchedulerSkipReason::QuietHours,
                        format!("quiet hours validation failed (fail-closed): {e}"),
                    ));
                }
            }
        }

        if hw.avail_ram_mb < spec.min_ram_mb {
            return Some((
                SchedulerSkipReason::LowMemory,
                format!(
                    "avail_ram_mb={} < min_ram_mb={}",
                    hw.avail_ram_mb, spec.min_ram_mb
                ),
            ));
        }

        if !hw.cpu_temp_c.is_finite() || hw.cpu_temp_c >= spec.max_temp_c {
            let detail = if !hw.cpu_temp_c.is_finite() {
                format!(
                    "thermal sensor unavailable or unreadable (cpu_temp_c={:?}); deferring fail-closed",
                    hw.cpu_temp_c
                )
            } else {
                format!(
                    "cpu_temp_c={:.1} >= max_temp_c={:.1}",
                    hw.cpu_temp_c, spec.max_temp_c
                )
            };
            return Some((SchedulerSkipReason::HighThermal, detail));
        }

        if spec.ac_power_only && !hw.on_ac_power {
            return Some((
                SchedulerSkipReason::BatteryGuard,
                if hw.battery_pct.is_none() {
                    "power supply telemetry unavailable or on battery; AC power required (fail-closed)"
                        .into()
                } else {
                    "job requires AC power but system is on battery".into()
                },
            ));
        }

        if !hw.on_ac_power {
            match hw.battery_pct {
                None => {
                    return Some((
                        SchedulerSkipReason::BatteryGuard,
                        "power supply/battery telemetry unavailable while off AC (fail-closed)"
                            .into(),
                    ));
                }
                Some(pct) if pct < spec.min_battery_pct => {
                    return Some((
                        SchedulerSkipReason::BatteryGuard,
                        format!(
                            "battery_pct={} < min_battery_pct={}",
                            pct, spec.min_battery_pct
                        ),
                    ));
                }
                Some(_) => {}
            }
        }

        None
    }

    fn make_skip_outcome(
        spec: &ScheduleJobSpec,
        hw: &HardwareHealthSnapshot,
        reason: SchedulerSkipReason,
        detail: String,
        gate: Option<&SovereignAlignmentGate>,
    ) -> SchedulerRunOutcome {
        let audit_detail = format!(
            "kind={} reason={} {}",
            spec.kind.as_str(),
            reason.as_str(),
            detail
        );
        Self::emit_audit(gate, &spec.id, "SKIP", &audit_detail);
        SchedulerRunOutcome {
            job_id: spec.id.clone(),
            kind: spec.kind,
            executed: false,
            skip_reason: Some(reason),
            summary: detail,
            hardware: hw.clone(),
            ts_ms: current_epoch_ms(),
        }
    }

    /// Evaluates safety gates in strict order and executes `exec(spec.kind)` if allowed.
    ///
    /// Gate order:
    /// 1. `Disabled`
    /// 2. `KillSwitchEngaged`
    /// 3. `AlreadyRunning` (single-concurrency RAII lock)
    /// 4. `QuietHours`
    /// 5. `LowMemory`
    /// 6. `HighThermal`
    /// 7. `BatteryGuard`
    /// 8. Execute `exec(spec.kind)` and release concurrency lock
    ///
    /// Emits a BLAKE3 governance audit event via `SovereignAlignmentGate::record_governance_event`
    /// on both RUN and SKIP outcomes when `gate` is provided.
    pub fn evaluate_and_run_job<F>(
        &self,
        spec: &ScheduleJobSpec,
        hw: &HardwareHealthSnapshot,
        minute_of_day: u32,
        gate: Option<&SovereignAlignmentGate>,
        exec: F,
    ) -> SchedulerRunOutcome
    where
        F: FnOnce(ScheduledJobKind) -> Result<String, String>,
    {
        if !spec.enabled {
            return Self::make_skip_outcome(
                spec,
                hw,
                SchedulerSkipReason::Disabled,
                "job is disabled".into(),
                gate,
            );
        }

        if gate.is_some_and(|g| g.is_kill_switch_engaged()) {
            return Self::make_skip_outcome(
                spec,
                hw,
                SchedulerSkipReason::KillSwitchEngaged,
                "alignment gate kill switch is engaged".into(),
                gate,
            );
        }

        let Some(_guard) = self.try_acquire_lock() else {
            return Self::make_skip_outcome(
                spec,
                hw,
                SchedulerSkipReason::AlreadyRunning,
                "another scheduled job is currently running".into(),
                gate,
            );
        };

        if let Some((reason, detail)) = Self::check_env_gates(spec, hw, minute_of_day) {
            return Self::make_skip_outcome(spec, hw, reason, detail, gate);
        }

        let result = exec(spec.kind);
        drop(_guard);

        let (action, summary) = match result {
            Ok(msg) => ("RUN", msg),
            Err(err) => ("RUN_FAILED", format!("job execution failed: {err}")),
        };
        let audit_detail = format!("kind={} {}", spec.kind.as_str(), summary);
        Self::emit_audit(gate, &spec.id, action, &audit_detail);

        SchedulerRunOutcome {
            job_id: spec.id.clone(),
            kind: spec.kind,
            executed: true,
            skip_reason: None,
            summary,
            hardware: hw.clone(),
            ts_ms: current_epoch_ms(),
        }
    }

    /// Evaluates an entire manifest without acquiring the lock, executing jobs,
    /// or mutating the audit ledger.
    pub fn dry_run_manifest(
        &self,
        manifest: &SchedulesManifest,
        now: &DateTime<Local>,
        probe: &dyn HardwareProbe,
        gate: Option<&SovereignAlignmentGate>,
    ) -> Vec<SchedulerRunOutcome> {
        let hw = probe.snapshot();
        let minute_of_day = now.hour() * 60 + now.minute();
        let ts_ms = current_epoch_ms();
        let kill_engaged = gate.is_some_and(|g| g.is_kill_switch_engaged());
        let already_running = self.is_running();

        manifest
            .jobs
            .iter()
            .map(|spec| {
                let outcome = |skip_reason: Option<SchedulerSkipReason>, summary: String| {
                    SchedulerRunOutcome {
                        job_id: spec.id.clone(),
                        kind: spec.kind,
                        executed: false,
                        skip_reason,
                        summary,
                        hardware: hw.clone(),
                        ts_ms,
                    }
                };

                if !spec.enabled {
                    return outcome(Some(SchedulerSkipReason::Disabled), "job is disabled".into());
                }
                if kill_engaged {
                    return outcome(
                        Some(SchedulerSkipReason::KillSwitchEngaged),
                        "alignment gate kill switch is engaged".into(),
                    );
                }
                if already_running {
                    return outcome(
                        Some(SchedulerSkipReason::AlreadyRunning),
                        "another scheduled job is currently running".into(),
                    );
                }
                match CronExpr::parse(&spec.cron) {
                    Ok(cron) if !cron.matches(now) => {
                        return outcome(
                            Some(SchedulerSkipReason::CronNotDue),
                            format!("cron '{}' does not match current local time", spec.cron),
                        );
                    }
                    Err(e) => {
                        return outcome(
                            Some(SchedulerSkipReason::InvalidCron),
                            format!("invalid cron '{}': {e}", spec.cron),
                        );
                    }
                    Ok(_) => {}
                }
                if let Some((reason, detail)) = Self::check_env_gates(spec, &hw, minute_of_day) {
                    return outcome(Some(reason), detail);
                }
                outcome(
                    None,
                    format!("dry-run: would execute {}", spec.kind.as_str()),
                )
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use hgb_core::sovereign_alignment_gate::CapabilityBudget;
    use hgb_core::PathJail;
    use std::io::Write;
    use tempfile::NamedTempFile;

    fn local_dt(y: i32, m: u32, d: u32, h: u32, min: u32) -> DateTime<Local> {
        Local
            .with_ymd_and_hms(y, m, d, h, min, 0)
            .single()
            .expect("valid local test datetime")
    }

    fn healthy_hw() -> HardwareHealthSnapshot {
        HardwareHealthSnapshot {
            avail_ram_mb: 4096,
            cpu_temp_c: 55.0,
            on_ac_power: true,
            battery_pct: Some(90),
        }
    }

    fn sample_spec(id: &str, kind: ScheduledJobKind) -> ScheduleJobSpec {
        ScheduleJobSpec {
            id: id.into(),
            cron: "*/15 * * * *".into(),
            kind,
            enabled: true,
            min_ram_mb: 1500,
            max_temp_c: 75.0,
            ac_power_only: false,
            min_battery_pct: 30,
            quiet_hours: None,
        }
    }

    fn make_gate() -> SovereignAlignmentGate {
        let jail = PathJail::new(std::env::temp_dir()).expect("temp_dir jail");
        SovereignAlignmentGate::new(CapabilityBudget::default(), jail, Vec::new())
    }

    #[test]
    fn test_cron_expr_parsing_and_matching() {
        // 2026-04-05 is Sunday (dow 0 / 7); 2026-04-06 is Monday (dow 1).
        let sun_10_30 = local_dt(2026, 4, 5, 10, 30);
        let mon_10_30 = local_dt(2026, 4, 6, 10, 30);
        let mon_10_17 = local_dt(2026, 4, 6, 10, 17);

        let every_15 = CronExpr::parse("*/15 * * * *").expect("valid */15");
        assert!(every_15.matches(&sun_10_30));
        assert!(every_15.matches(&mon_10_30));
        assert!(!every_15.matches(&mon_10_17));

        let weekday_work = CronExpr::parse("0,15,30,45 9-17 * * 1-5").expect("valid range/list");
        assert!(weekday_work.matches(&mon_10_30));
        assert!(!weekday_work.matches(&sun_10_30));
        assert!(!weekday_work.matches(&mon_10_17));

        let dow_zero = CronExpr::parse("30 10 * * 0").expect("dow 0");
        let dow_seven = CronExpr::parse("30 10 * * 7").expect("dow 7");
        assert!(dow_zero.matches(&sun_10_30));
        assert!(dow_seven.matches(&sun_10_30));
        assert!(!dow_zero.matches(&mon_10_30));
        assert!(!dow_seven.matches(&mon_10_30));

        // Invalid expressions rejected.
        for bad in [
            "* * * *",          // wrong field count
            "* * * * * *",      // too many fields
            "*/0 * * * *",      // step 0
            "60 * * * *",       // minute out of range
            "0 24 * * *",       // hour out of range
            "0 0 0 * *",        // dom 0 out of range
            "0 0 * 13 *",       // month out of range
            "0 0 * * 8",        // dow out of range
            "0 17-9 * * *",     // reversed range
            "0,,15 * * * *",    // empty list item
            "+5 * * * *",       // leading plus rejected
        ] {
            assert!(CronExpr::parse(bad).is_err(), "expected error for '{bad}'");
        }
    }

    #[test]
    fn test_quiet_hours_midnight_wrap_and_daytime() {
        let overnight = QuietHoursWindow {
            start_hhmm: "23:00".into(),
            end_hhmm: "07:00".into(),
        };
        assert_eq!(overnight.is_quiet(23 * 60), Ok(true));
        assert_eq!(overnight.is_quiet(0), Ok(true));
        assert_eq!(overnight.is_quiet(6 * 60 + 59), Ok(true));
        assert_eq!(overnight.is_quiet(7 * 60), Ok(false));
        assert_eq!(overnight.is_quiet(12 * 60), Ok(false));
        assert_eq!(overnight.is_quiet(22 * 60 + 59), Ok(false));

        let daytime = QuietHoursWindow {
            start_hhmm: "09:00".into(),
            end_hhmm: "12:00".into(),
        };
        assert_eq!(daytime.is_quiet(8 * 60 + 59), Ok(false));
        assert_eq!(daytime.is_quiet(9 * 60), Ok(true));
        assert_eq!(daytime.is_quiet(11 * 60 + 59), Ok(true));
        assert_eq!(daytime.is_quiet(12 * 60), Ok(false));

        let empty = QuietHoursWindow {
            start_hhmm: "10:00".into(),
            end_hhmm: "10:00".into(),
        };
        assert_eq!(empty.is_quiet(10 * 60), Ok(false));

        assert!(QuietHoursWindow::parse_hhmm("24:00").is_err());
        assert!(QuietHoursWindow::parse_hhmm("9:00").is_err());
        assert!(QuietHoursWindow::parse_hhmm("12:60").is_err());
        assert!(overnight.is_quiet(1440).is_err());
    }

    #[test]
    fn test_kill_switch_skips_and_emits_audit() {
        let scheduler = LaptopAwareScheduler::new();
        let gate = make_gate();
        gate.set_kill_switch(true, "emergency halt");
        let spec = sample_spec("ks-job", ScheduledJobKind::VerifyContracts);
        let mut called = false;

        let outcome = scheduler.evaluate_and_run_job(&spec, &healthy_hw(), 600, Some(&gate), |_| {
            called = true;
            Ok("should not run".into())
        });

        assert!(!called);
        assert!(!outcome.executed);
        assert_eq!(outcome.skip_reason, Some(SchedulerSkipReason::KillSwitchEngaged));

        let snap = gate.status_snapshot(10);
        assert!(snap.chain_valid);
        assert!(snap.recent_entries.iter().any(|e| {
            e.action_id == "scheduler:ks-job"
                && e.decision == "SKIP"
                && e.reason.contains("kill_switch_engaged")
        }));
    }

    #[test]
    fn test_low_memory_skip() {
        let scheduler = LaptopAwareScheduler::new();
        let spec = sample_spec("mem-job", ScheduledJobKind::BloodLint);
        let mut hw = healthy_hw();
        hw.avail_ram_mb = 1499;

        let outcome = scheduler.evaluate_and_run_job(&spec, &hw, 600, None, |_| {
            Ok("unreachable".into())
        });

        assert!(!outcome.executed);
        assert_eq!(outcome.skip_reason, Some(SchedulerSkipReason::LowMemory));
    }

    #[test]
    fn test_high_thermal_skip() {
        let scheduler = LaptopAwareScheduler::new();
        let spec = sample_spec("therm-job", ScheduledJobKind::BloodTestVm);

        let mut hw_hot = healthy_hw();
        hw_hot.cpu_temp_c = 75.0;
        let outcome = scheduler.evaluate_and_run_job(&spec, &hw_hot, 600, None, |_| {
            Ok("unreachable".into())
        });
        assert!(!outcome.executed);
        assert_eq!(outcome.skip_reason, Some(SchedulerSkipReason::HighThermal));

        let mut hw_nan = healthy_hw();
        hw_nan.cpu_temp_c = f32::NAN;
        let outcome_nan = scheduler.evaluate_and_run_job(&spec, &hw_nan, 600, None, |_| {
            Ok("unreachable".into())
        });
        assert!(!outcome_nan.executed);
        assert_eq!(outcome_nan.skip_reason, Some(SchedulerSkipReason::HighThermal));
    }

    #[test]
    fn test_battery_guard_skip() {
        let scheduler = LaptopAwareScheduler::new();

        // ac_power_only skips when on battery even at 90%.
        let mut ac_spec = sample_spec("ac-job", ScheduledJobKind::SbomRefresh);
        ac_spec.ac_power_only = true;
        let mut on_battery_high = healthy_hw();
        on_battery_high.on_ac_power = false;
        on_battery_high.battery_pct = Some(90);

        let out_ac = scheduler.evaluate_and_run_job(&ac_spec, &on_battery_high, 600, None, |_| {
            Ok("unreachable".into())
        });
        assert!(!out_ac.executed);
        assert_eq!(out_ac.skip_reason, Some(SchedulerSkipReason::BatteryGuard));

        // Low battery skips even when ac_power_only is false.
        let batt_spec = sample_spec("batt-job", ScheduledJobKind::DlpScan);
        let mut on_battery_low = healthy_hw();
        on_battery_low.on_ac_power = false;
        on_battery_low.battery_pct = Some(29);

        let out_low = scheduler.evaluate_and_run_job(&batt_spec, &on_battery_low, 600, None, |_| {
            Ok("unreachable".into())
        });
        assert!(!out_low.executed);
        assert_eq!(out_low.skip_reason, Some(SchedulerSkipReason::BatteryGuard));

        // Low battery on AC power is allowed.
        let mut on_ac_low = on_battery_low.clone();
        on_ac_low.on_ac_power = true;
        let out_ok = scheduler.evaluate_and_run_job(&batt_spec, &on_ac_low, 600, None, |k| {
            Ok(format!("ran {}", k.as_str()))
        });
        assert!(out_ok.executed);
        assert_eq!(out_ok.skip_reason, None);
    }

    #[test]
    fn test_concurrency_lock_happy_path_audit_and_manifest() {
        let scheduler = LaptopAwareScheduler::new();
        let gate = make_gate();
        let spec = sample_spec("happy-job", ScheduledJobKind::DlpScan);

        // Hold lock to verify AlreadyRunning rejection.
        let guard = scheduler
            .try_acquire_lock_for_test()
            .expect("first lock should succeed");
        let busy = scheduler.evaluate_and_run_job(&spec, &healthy_hw(), 600, Some(&gate), |_| {
            Ok("unreachable".into())
        });
        assert!(!busy.executed);
        assert_eq!(busy.skip_reason, Some(SchedulerSkipReason::AlreadyRunning));
        drop(guard);
        assert!(!scheduler.is_running());

        // Happy-path execution + lock release + BLAKE3 audit record.
        let ran = scheduler.evaluate_and_run_job(&spec, &healthy_hw(), 600, Some(&gate), |kind| {
            assert_eq!(kind, ScheduledJobKind::DlpScan);
            Ok("scan clean".into())
        });
        assert!(ran.executed);
        assert_eq!(ran.skip_reason, None);
        assert_eq!(ran.summary, "scan clean");
        assert!(!scheduler.is_running());

        let snap = gate.status_snapshot(10);
        assert!(snap.chain_valid);
        assert!(snap.recent_entries.iter().any(|e| {
            e.action_id == "scheduler:happy-job" && e.decision == "RUN" && e.reason.contains("dlp_scan")
        }));

        // Valid TOML manifest with defaults + dry-run.
        let valid_toml = r#"
[[jobs]]
id = "due-job"
cron = "*/15 * * * *"
kind = "verify_contracts"

[[jobs]]
id = "later-job"
cron = "0 3 * * *"
kind = "sbom_refresh"
"#;
        let manifest = SchedulesManifest::from_toml_str(valid_toml).expect("valid manifest");
        assert_eq!(manifest.jobs.len(), 2);
        assert!(manifest.jobs[0].enabled);
        assert_eq!(manifest.jobs[0].min_ram_mb, 1500);
        assert_eq!(manifest.jobs[0].min_battery_pct, 30);

        let probe = MockHardwareProbe::new(healthy_hw());
        let dry = scheduler.dry_run_manifest(&manifest, &local_dt(2026, 4, 6, 10, 30), &probe, Some(&gate));
        assert_eq!(dry.len(), 2);
        assert!(!dry[0].executed);
        assert_eq!(dry[0].skip_reason, None);
        assert!(!dry[1].executed);
        assert_eq!(dry[1].skip_reason, Some(SchedulerSkipReason::CronNotDue));

        // Duplicate ID rejected.
        let dup_toml = r#"
[[jobs]]
id = "same-id"
cron = "0 * * * *"
kind = "blood_lint"

[[jobs]]
id = "same-id"
cron = "30 * * * *"
kind = "dlp_scan"
"#;
        assert!(SchedulesManifest::from_toml_str(dup_toml).is_err());

        // Invalid cron rejected.
        let bad_cron_toml = r#"
[[jobs]]
id = "bad-cron"
cron = "*/0 * * * *"
kind = "blood_lint"
"#;
        assert!(SchedulesManifest::from_toml_str(bad_cron_toml).is_err());

        // Arbitrary shell command field rejected.
        let bad_field_toml = r#"
[[jobs]]
id = "shell-job"
cron = "0 * * * *"
kind = "blood_lint"
command = "echo pwned"
"#;
        assert!(SchedulesManifest::from_toml_str(bad_field_toml).is_err());

        // Bounded file loading (reject > 256 KiB).
        let mut oversized = NamedTempFile::new().expect("temp file");
        oversized
            .write_all(&vec![b' '; MAX_SCHEDULES_MANIFEST_BYTES + 1])
            .expect("write oversized");
        assert!(SchedulesManifest::load_from_toml(oversized.path()).is_err());
    }

    #[test]
    fn test_missing_sensors_fail_closed() {
        let missing_dir = std::env::temp_dir().join("hagibis_nonexistent_sensor_dir_xyz");
        let temp = LinuxSysfsHardwareProbe::read_thermal_max_temp_c(&missing_dir);
        assert!(temp.is_nan(), "missing thermal dir must return NaN, got {temp}");

        let (on_ac, batt) = LinuxSysfsHardwareProbe::read_power_supply(&missing_dir);
        assert!(!on_ac, "missing power supply dir must fail closed (on_ac_power=false)");
        assert_eq!(batt, None);

        let scheduler = LaptopAwareScheduler::new();
        let spec = sample_spec("sensor-job", ScheduledJobKind::DlpScan);

        // Missing thermal sensor defers fail-closed.
        let mut hw_no_temp = healthy_hw();
        hw_no_temp.cpu_temp_c = f32::NAN;
        let out_temp = scheduler.evaluate_and_run_job(&spec, &hw_no_temp, 600, None, |_| {
            Ok("unreachable".into())
        });
        assert!(!out_temp.executed);
        assert_eq!(out_temp.skip_reason, Some(SchedulerSkipReason::HighThermal));
        assert!(
            out_temp.summary.contains("unavailable") || out_temp.summary.contains("fail-closed"),
            "unexpected summary: {}",
            out_temp.summary
        );

        // Off AC with missing battery_pct defers fail-closed even when ac_power_only is false.
        let mut hw_no_batt = healthy_hw();
        hw_no_batt.on_ac_power = false;
        hw_no_batt.battery_pct = None;
        let out_batt = scheduler.evaluate_and_run_job(&spec, &hw_no_batt, 600, None, |_| {
            Ok("unreachable".into())
        });
        assert!(!out_batt.executed);
        assert_eq!(out_batt.skip_reason, Some(SchedulerSkipReason::BatteryGuard));
        assert!(out_batt.summary.contains("fail-closed"));
    }

    #[test]
    fn test_dry_run_distinguishes_invalid_cron_from_not_due() {
        let scheduler = LaptopAwareScheduler::new();
        let mut bad_spec = sample_spec("bad-cron-dry", ScheduledJobKind::BloodLint);
        bad_spec.cron = "not a cron".into();
        let manifest = SchedulesManifest {
            jobs: vec![bad_spec],
        };
        let probe = MockHardwareProbe::new(healthy_hw());
        let dry = scheduler.dry_run_manifest(&manifest, &local_dt(2026, 4, 6, 10, 30), &probe, None);
        assert_eq!(dry.len(), 1);
        assert!(!dry[0].executed);
        assert_eq!(dry[0].skip_reason, Some(SchedulerSkipReason::InvalidCron));
        assert!(dry[0].summary.contains("invalid cron"));
    }

    #[cfg(unix)]
    #[test]
    fn test_load_from_toml_rejects_symlink() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().expect("tempdir");
        let real = dir.path().join("schedules.toml");
        std::fs::write(&real, "jobs = []\n").expect("write real");
        let link = dir.path().join("link.toml");
        symlink(&real, &link).expect("symlink");

        let err = SchedulesManifest::load_from_toml(&link).expect_err("must reject symlink");
        assert!(
            err.contains("symlink") || err.contains("regular"),
            "unexpected error: {err}"
        );
    }
}
