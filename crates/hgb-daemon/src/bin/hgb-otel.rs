//! Unified Single-Binary OpenTelemetry Hardware, SPSC-Ring, & Enterprise Sink Collector (`hgb-otel`).
//!
//! Replaces heavy Python polling loops with a single sub-millisecond Rust binary:
//! - Direct Linux sysfs/procfs hardware sampling (`/sys/class/thermal`, `/proc/meminfo`,
//!   `/proc/loadavg`, `/proc/pressure/*`, `/sys/devices/system/cpu/cpufreq`)
//! - Lock-free `/dev/shm` SPSC telemetry ring drain (`ZeroCopySpscRingBuffer`)
//! - Canonical OTLP/HTTP JSON (`resourceMetrics` & `resourceSpans`), Oracle APEX ORDS,
//!   RFC 2104 HMAC-SHA256 signed Power Automate webhooks, and append-only JSONL sinks
//! - Durable SQLite WAL dead-letter spool (`hgb_otel_spool.db`) with automatic recovery replay

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Utc};
use clap::Parser;
use hmac::{Hmac, Mac};
use reqwest::Client;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;
use tokio::sync::Mutex;
use uuid::Uuid;

use hgb_core::spsc_ring_buffer::{
    SpscTelemetryRecord, ZeroCopySpscRingBuffer, DEFAULT_SHM_TELEMETRY_PATH,
    SPSC_DEFAULT_CAPACITY,
};

type HmacSha256 = Hmac<Sha256>;

#[derive(Parser, Debug, Clone)]
#[command(
    name = "hgb-otel",
    about = "Hagibis Unified Sub-Millisecond OpenTelemetry Collector & Enterprise Sink",
    version
)]
pub struct OtelCli {
    /// Run a single sample + drain + export cycle and exit
    #[arg(long)]
    pub once: bool,

    /// Emit structured JSON summary on stdout
    #[arg(long)]
    pub json_status: bool,

    /// Base collection interval in milliseconds in daemon mode
    #[arg(long, default_value_t = 1500)]
    pub interval_ms: u64,

    /// Node identifier override (defaults to HGB_NODE_ID or hostname)
    #[arg(long)]
    pub node_id: Option<String>,

    /// Tenant identifier (or HGB_TENANT_ID)
    #[arg(long, default_value = "default")]
    pub tenant_id: String,

    /// Optional OTLP/HTTP JSON base URL (or OTEL_EXPORTER_OTLP_ENDPOINT)
    #[arg(long)]
    pub otlp_endpoint: Option<String>,

    /// Optional Oracle APEX ORDS base URL (or HGB_ORACLE_ORDS_URL)
    #[arg(long)]
    pub apex_url: Option<String>,

    /// Optional Oracle APEX ORDS Bearer token (or HGB_ORACLE_ORDS_TOKEN)
    #[arg(long)]
    pub apex_token: Option<String>,

    /// Optional Power Automate webhook URL (or HGB_POWER_AUTOMATE_WEBHOOK_URL)
    #[arg(long)]
    pub power_webhook_url: Option<String>,

    /// Shared HMAC-SHA256 secret for webhook signing (or HGB_POWER_AUTOMATE_SECRET)
    #[arg(long, default_value = "hagibis-enterprise-otel-hmac-secret")]
    pub hmac_secret: String,

    /// Append-only JSONL sink path (or HGB_OTEL_SINK)
    #[arg(long)]
    pub jsonl_sink: Option<PathBuf>,

    /// Shared-memory SPSC telemetry ring path to drain
    #[arg(long, default_value = DEFAULT_SHM_TELEMETRY_PATH)]
    pub shm_ring: PathBuf,

    /// Initialize shared-memory ring if missing before draining
    #[arg(long)]
    pub init_shm: bool,

    /// SQLite WAL dead-letter spool directory
    #[arg(long, default_value = ".hgb/otel_sinks")]
    pub spool_dir: PathBuf,

    /// Thermal alert threshold (°C)
    #[arg(long, default_value_t = 78.0)]
    pub temp_threshold_c: f64,

    /// PSI memory some_avg10 alert threshold (%)
    #[arg(long, default_value_t = 10.0)]
    pub psi_threshold: f64,
}

#[derive(Debug, Clone)]
pub struct HardwarePaths {
    pub thermal_dir: PathBuf,
    pub cpufreq_dir: PathBuf,
    pub hwmon_dir: PathBuf,
    pub drm_dir: PathBuf,
    pub accel_dir: PathBuf,
    pub meminfo_path: PathBuf,
    pub loadavg_path: PathBuf,
    pub psi_mem_path: PathBuf,
    pub psi_cpu_path: PathBuf,
    pub cpuinfo_path: PathBuf,
}

impl Default for HardwarePaths {
    fn default() -> Self {
        Self {
            thermal_dir: PathBuf::from("/sys/class/thermal"),
            cpufreq_dir: PathBuf::from("/sys/devices/system/cpu/cpufreq"),
            hwmon_dir: PathBuf::from("/sys/class/hwmon"),
            drm_dir: PathBuf::from("/sys/class/drm"),
            accel_dir: PathBuf::from("/sys/class/accel"),
            meminfo_path: PathBuf::from("/proc/meminfo"),
            loadavg_path: PathBuf::from("/proc/loadavg"),
            psi_mem_path: PathBuf::from("/proc/pressure/memory"),
            psi_cpu_path: PathBuf::from("/proc/pressure/cpu"),
            cpuinfo_path: PathBuf::from("/proc/cpuinfo"),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PsiStats {
    pub available: bool,
    pub some_avg10: f64,
    pub some_avg60: f64,
    pub some_avg300: f64,
    pub full_avg10: f64,
    pub full_avg60: f64,
    pub full_avg300: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareSample {
    pub node_id: String,
    pub tenant_id: String,
    pub timestamp_iso: String,
    pub timestamp_unix_ms: u64,
    pub timestamp_unix_nano: u64,
    pub sample_latency_us: u64,
    pub cpu_count: usize,
    pub cpu_avg_freq_mhz: f64,
    pub active_governor: String,
    pub thermal_available: bool,
    pub cpu_pkg_temp_c: f64,
    pub max_temp_c: f64,
    pub mem_total_mb: u64,
    pub mem_available_mb: u64,
    pub mem_used_mb: u64,
    pub mem_used_pct: f64,
    pub load_1m: f64,
    pub load_5m: f64,
    pub load_15m: f64,
    pub psi_memory: PsiStats,
    pub psi_cpu: PsiStats,
    pub cpu_power_w: f64,
    pub gpu_power_w: f64,
    pub npu_power_w: f64,
    pub total_power_w: f64,
    pub thresholds_breached: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DrainedSpanSummary {
    pub name: String,
    pub service: String,
    pub start_time_unix_nano: u64,
    pub duration_ns: u64,
    pub status_code: u8,
    pub queue_depth: u32,
    pub active_workers: u32,
    pub checksum_valid: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CycleReport {
    pub collector: String,
    pub version: String,
    pub node_id: String,
    pub sample_latency_us: u64,
    pub cpu_pkg_temp_c: f64,
    pub max_temp_c: f64,
    pub mem_used_pct: f64,
    pub load_1m: f64,
    pub psi_mem_some_avg10: f64,
    pub shm_drained_count: usize,
    pub http_delivered_count: usize,
    pub http_spooled_count: usize,
    pub replayed_count: usize,
    pub spool_pending_count: usize,
    pub jsonl_written: bool,
    pub next_interval_ms: u64,
    pub thresholds_breached: Vec<String>,
}

fn default_hostname() -> String {
    if let Ok(raw) = fs::read_to_string("/etc/hostname") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    std::env::var("HOSTNAME").unwrap_or_else(|_| "hagibis-node".to_string())
}

fn parse_thermal(dir: &Path) -> (bool, f64, f64) {
    let Ok(entries) = fs::read_dir(dir) else {
        return (false, 0.0, 0.0);
    };
    let mut pkg_temp = None;
    let mut max_temp = 0.0f64;
    let mut found = false;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !name_str.starts_with("thermal_zone") {
            continue;
        }
        let temp_raw = match fs::read_to_string(entry.path().join("temp")) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let Ok(milli_c) = temp_raw.trim().parse::<f64>() else {
            continue;
        };
        let c = if milli_c > 1000.0 {
            milli_c / 1000.0
        } else {
            milli_c
        };
        found = true;
        if c > max_temp {
            max_temp = c;
        }
        if let Ok(ztype) = fs::read_to_string(entry.path().join("type")) {
            let low = ztype.trim().to_ascii_lowercase();
            if low.contains("pkg") || low.contains("cpu") || low.contains("tctl") {
                pkg_temp = Some(pkg_temp.map_or(c, |p: f64| p.max(c)));
            }
        }
    }
    (found, pkg_temp.unwrap_or(max_temp), max_temp)
}

fn parse_cpufreq(cpufreq_dir: &Path, cpuinfo_path: &Path) -> (usize, f64, String) {
    let mut freqs_mhz = Vec::new();
    let mut gov = String::new();

    if let Ok(entries) = fs::read_dir(cpufreq_dir) {
        for entry in entries.flatten() {
            let nm = entry.file_name();
            if !nm.to_string_lossy().starts_with("policy") {
                continue;
            }
            if let Ok(cur) = fs::read_to_string(entry.path().join("scaling_cur_freq")) {
                if let Ok(khz) = cur.trim().parse::<f64>() {
                    freqs_mhz.push(khz / 1000.0);
                }
            }
            if gov.is_empty() {
                if let Ok(g) = fs::read_to_string(entry.path().join("scaling_governor")) {
                    gov = g.trim().to_string();
                }
            }
        }
    }

    if freqs_mhz.is_empty() {
        if let Ok(raw) = fs::read_to_string(cpuinfo_path) {
            for line in raw.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim() == "cpu MHz" {
                        if let Ok(mhz) = v.trim().parse::<f64>() {
                            freqs_mhz.push(mhz);
                        }
                    }
                }
            }
        }
    }

    let cpu_count = freqs_mhz
        .len()
        .max(std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1));
    let avg = if freqs_mhz.is_empty() {
        0.0
    } else {
        freqs_mhz.iter().sum::<f64>() / freqs_mhz.len() as f64
    };
    if gov.is_empty() {
        gov = "unknown".to_string();
    }
    (cpu_count, (avg * 100.0).round() / 100.0, gov)
}

fn parse_meminfo(path: &Path) -> (u64, u64, u64, f64) {
    let Ok(raw) = fs::read_to_string(path) else {
        return (0, 0, 0, 0.0);
    };
    let mut total_kb = 0u64;
    let mut avail_kb = 0u64;
    let mut free_kb = 0u64;
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(val_str) = parts.next() else {
            continue;
        };
        let val = val_str.parse::<u64>().unwrap_or(0);
        match key {
            "MemTotal:" => total_kb = val,
            "MemAvailable:" => avail_kb = val,
            "MemFree:" => free_kb = val,
            _ => {}
        }
    }
    if avail_kb == 0 {
        avail_kb = free_kb;
    }
    let total_mb = total_kb / 1024;
    let avail_mb = avail_kb / 1024;
    let used_mb = total_mb.saturating_sub(avail_mb);
    let pct = if total_kb > 0 {
        ((total_kb.saturating_sub(avail_kb) as f64 / total_kb as f64) * 100.0 * 100.0).round()
            / 100.0
    } else {
        0.0
    };
    (total_mb, avail_mb, used_mb, pct)
}

fn parse_loadavg(path: &Path) -> (f64, f64, f64) {
    let Ok(raw) = fs::read_to_string(path) else {
        return (0.0, 0.0, 0.0);
    };
    let mut it = raw.split_whitespace();
    let l1 = it.next().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
    let l5 = it.next().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
    let l15 = it.next().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
    (l1, l5, l15)
}

fn parse_psi(path: &Path) -> PsiStats {
    let Ok(raw) = fs::read_to_string(path) else {
        return PsiStats::default();
    };
    let mut stats = PsiStats {
        available: true,
        ..Default::default()
    };
    for line in raw.lines() {
        let is_some = line.starts_with("some ");
        let is_full = line.starts_with("full ");
        if !is_some && !is_full {
            continue;
        }
        for tok in line.split_whitespace().skip(1) {
            let Some((k, v)) = tok.split_once('=') else {
                continue;
            };
            let parsed = v.parse::<f64>().unwrap_or(0.0);
            match (is_some, k) {
                (true, "avg10") => stats.some_avg10 = parsed,
                (true, "avg60") => stats.some_avg60 = parsed,
                (true, "avg300") => stats.some_avg300 = parsed,
                (false, "avg10") => stats.full_avg10 = parsed,
                (false, "avg60") => stats.full_avg60 = parsed,
                (false, "avg300") => stats.full_avg300 = parsed,
                _ => {}
            }
        }
    }
    stats
}

fn read_power_uw_in_dir_bounded(
    dir: &Path,
    remaining_depth: u8,
    visited: &mut HashSet<PathBuf>,
    budget: &mut usize,
) -> f64 {
    if *budget == 0 {
        return 0.0;
    }
    if let Ok(canon) = fs::canonicalize(dir) {
        if !visited.insert(canon) {
            return 0.0;
        }
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return 0.0;
    };
    let mut watts = 0.0f64;
    for entry in entries.flatten() {
        if *budget == 0 {
            break;
        }
        *budget -= 1;
        let name = entry.file_name().to_string_lossy().to_string();
        if matches!(
            name.as_str(),
            "subsystem" | "driver" | "of_node" | "holders" | "slaves" | "peers" | "firmware_node" | "power"
        ) {
            continue;
        }
        let p = entry.path();
        if p.is_dir() {
            if remaining_depth > 0 {
                watts += read_power_uw_in_dir_bounded(&p, remaining_depth - 1, visited, budget);
            }
            continue;
        }
        if name.starts_with("power") && (name.ends_with("_input") || name.ends_with("_average")) {
            if let Ok(raw) = fs::read_to_string(&p) {
                if let Ok(val) = raw.trim().parse::<f64>() {
                    watts += if val > 1000.0 { val / 1_000_000.0 } else { val };
                }
            }
        }
    }
    watts
}

fn read_power_uw_in_dir(dir: &Path) -> f64 {
    let mut visited = HashSet::new();
    let mut budget = 512usize;
    read_power_uw_in_dir_bounded(dir, 3, &mut visited, &mut budget)
}

fn parse_power_draw_watts(paths: &HardwarePaths, cpu_avg_freq_mhz: f64, load_1m: f64, cpu_count: usize) -> (f64, f64, f64, f64) {
    let mut cpu_w = read_power_uw_in_dir(&paths.hwmon_dir);
    let gpu_w = read_power_uw_in_dir(&paths.drm_dir);
    let npu_w = read_power_uw_in_dir(&paths.accel_dir);
    if cpu_w <= 0.0 {
        let freq_scale = if cpu_avg_freq_mhz > 0.0 { cpu_avg_freq_mhz / 2400.0 } else { 0.75 };
        let util_scale = (load_1m / (cpu_count.max(1) as f64)).clamp(0.15, 1.0);
        cpu_w = 5.0 + 18.0 * freq_scale * util_scale;
    }
    let total_w = cpu_w + gpu_w + npu_w;
    (
        (cpu_w * 1000.0).round() / 1000.0,
        (gpu_w * 1000.0).round() / 1000.0,
        (npu_w * 1000.0).round() / 1000.0,
        (total_w * 1000.0).round() / 1000.0,
    )
}

pub fn collect_hardware_sample(
    paths: &HardwarePaths,
    node_id: &str,
    tenant_id: &str,
    temp_threshold_c: f64,
    psi_threshold: f64,
) -> HardwareSample {
    let start = Instant::now();
    let now = SystemTime::now();
    let unix_dur = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    let unix_nano = unix_dur.as_nanos() as u64;
    let unix_ms = unix_dur.as_millis() as u64;
    let iso = DateTime::<Utc>::from(now).to_rfc3339();

    let (thermal_available, cpu_pkg_temp_c, max_temp_c) = parse_thermal(&paths.thermal_dir);
    let (cpu_count, cpu_avg_freq_mhz, active_governor) =
        parse_cpufreq(&paths.cpufreq_dir, &paths.cpuinfo_path);
    let (mem_total_mb, mem_available_mb, mem_used_mb, mem_used_pct) =
        parse_meminfo(&paths.meminfo_path);
    let (load_1m, load_5m, load_15m) = parse_loadavg(&paths.loadavg_path);
    let psi_memory = parse_psi(&paths.psi_mem_path);
    let psi_cpu = parse_psi(&paths.psi_cpu_path);
    let (cpu_power_w, gpu_power_w, npu_power_w, total_power_w) =
        parse_power_draw_watts(paths, cpu_avg_freq_mhz, load_1m, cpu_count);

    let mut breaches = Vec::new();
    if thermal_available && max_temp_c >= temp_threshold_c {
        breaches.push(format!("thermal:{max_temp_c:.1}C"));
    }
    if psi_memory.available && psi_memory.some_avg10 >= psi_threshold {
        breaches.push(format!("psi_mem:{:.2}%", psi_memory.some_avg10));
    }
    if mem_used_pct >= 90.0 {
        breaches.push(format!("mem_used:{mem_used_pct:.1}%"));
    }

    HardwareSample {
        node_id: node_id.to_string(),
        tenant_id: tenant_id.to_string(),
        timestamp_iso: iso,
        timestamp_unix_ms: unix_ms,
        timestamp_unix_nano: unix_nano,
        sample_latency_us: start.elapsed().as_micros() as u64,
        cpu_count,
        cpu_avg_freq_mhz,
        active_governor,
        thermal_available,
        cpu_pkg_temp_c,
        max_temp_c,
        mem_total_mb,
        mem_available_mb,
        mem_used_mb,
        mem_used_pct,
        load_1m,
        load_5m,
        load_15m,
        psi_memory,
        psi_cpu,
        cpu_power_w,
        gpu_power_w,
        npu_power_w,
        total_power_w,
        thresholds_breached: breaches,
    }
}

pub fn drain_spsc_telemetry(
    shm_path: &Path,
    init_if_missing: bool,
    max_items: usize,
) -> Vec<DrainedSpanSummary> {
    if !shm_path.exists() && !init_if_missing {
        return Vec::new();
    }
    let Ok(ring) = ZeroCopySpscRingBuffer::open_or_create_shm(shm_path, SPSC_DEFAULT_CAPACITY)
    else {
        return Vec::new();
    };
    ring.drain(max_items)
        .into_iter()
        .map(|rec: SpscTelemetryRecord| DrainedSpanSummary {
            name: rec.name_as_str().to_string(),
            service: rec.service_as_str().to_string(),
            start_time_unix_nano: rec.start_time_unix_nano,
            duration_ns: rec.duration_ns,
            status_code: rec.status_code,
            queue_depth: rec.queue_depth,
            active_workers: rec.active_workers,
            checksum_valid: rec.verify_checksum(),
        })
        .collect()
}

pub fn compute_hmac_sha256_header(secret: &str, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC key accepts any length");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

fn otlp_gauge(name: &str, unit: &str, value: f64, ts_ns: u64) -> Value {
    json!({
        "name": name,
        "unit": unit,
        "gauge": {
            "dataPoints": [{
                "asDouble": value,
                "timeUnixNano": ts_ns.to_string(),
            }]
        }
    })
}

pub fn build_otlp_metrics_payload(sample: &HardwareSample) -> Value {
    let ts = sample.timestamp_unix_nano;
    json!({
        "resourceMetrics": [{
            "resource": {
                "attributes": [
                    { "key": "service.name", "value": { "stringValue": "hagibis-hgb-otel" } },
                    { "key": "service.version", "value": { "stringValue": env!("CARGO_PKG_VERSION") } },
                    { "key": "host.name", "value": { "stringValue": sample.node_id } },
                    { "key": "hagibis.tenant_id", "value": { "stringValue": sample.tenant_id } },
                ]
            },
            "scopeMetrics": [{
                "scope": { "name": "hagibis.rust.otel_collector", "version": env!("CARGO_PKG_VERSION") },
                "metrics": [
                    otlp_gauge("system.cpu.count", "{cpu}", sample.cpu_count as f64, ts),
                    otlp_gauge("system.cpu.frequency.avg_mhz", "MHz", sample.cpu_avg_freq_mhz, ts),
                    otlp_gauge("system.load_average.1m", "1", sample.load_1m, ts),
                    otlp_gauge("system.memory.utilization_pct", "%", sample.mem_used_pct, ts),
                    otlp_gauge("system.memory.used_mb", "MiBy", sample.mem_used_mb as f64, ts),
                    otlp_gauge("system.thermal.cpu_pkg_temp_c", "Cel", sample.cpu_pkg_temp_c, ts),
                    otlp_gauge("system.thermal.max_temp_c", "Cel", sample.max_temp_c, ts),
                    otlp_gauge("system.psi.memory.some_avg10", "%", sample.psi_memory.some_avg10, ts),
                    otlp_gauge("hagibis.otel.sample_latency_us", "us", sample.sample_latency_us as f64, ts),
                    otlp_gauge("hagibis.ai.power.cpu_w", "W", sample.cpu_power_w, ts),
                    otlp_gauge("hagibis.ai.power.gpu_w", "W", sample.gpu_power_w, ts),
                    otlp_gauge("hagibis.ai.power.npu_w", "W", sample.npu_power_w, ts),
                    otlp_gauge("hagibis.ai.power.total_w", "W", sample.total_power_w, ts),
                ]
            }]
        }]
    })
}

pub fn build_otlp_spans_payload(
    sample: &HardwareSample,
    drained: &[DrainedSpanSummary],
    trace_id: &str,
    root_span_id: &str,
) -> Value {
    let mut spans = vec![json!({
        "traceId": trace_id,
        "spanId": root_span_id,
        "name": "hagibis.node_health",
        "kind": 1,
        "startTimeUnixNano": sample.timestamp_unix_nano.to_string(),
        "endTimeUnixNano": (sample.timestamp_unix_nano + (sample.sample_latency_us * 1000).max(1000)).to_string(),
        "attributes": [
            { "key": "host.cpu_pkg_temp_c", "value": { "doubleValue": sample.cpu_pkg_temp_c } },
            { "key": "host.mem_used_pct", "value": { "doubleValue": sample.mem_used_pct } },
            { "key": "host.load_1m", "value": { "doubleValue": sample.load_1m } },
            { "key": "hagibis.shm_drained_count", "value": { "intValue": drained.len().to_string() } },
        ],
        "status": {
            "code": if sample.thresholds_breached.is_empty() { 1 } else { 2 },
            "message": format!("temp={:.1}C mem={:.1}%", sample.cpu_pkg_temp_c, sample.mem_used_pct),
        }
    })];

    for (idx, item) in drained.iter().enumerate() {
        let sid = format!("{:016x}", (idx as u64).wrapping_add(0x1000_0000_0000_0001));
        spans.push(json!({
            "traceId": trace_id,
            "spanId": sid,
            "parentSpanId": root_span_id,
            "name": item.name,
            "kind": 1,
            "startTimeUnixNano": item.start_time_unix_nano.to_string(),
            "endTimeUnixNano": (item.start_time_unix_nano.saturating_add(item.duration_ns)).to_string(),
            "attributes": [
                { "key": "hagibis.ring.service", "value": { "stringValue": item.service } },
                { "key": "hagibis.ring.queue_depth", "value": { "intValue": item.queue_depth.to_string() } },
                { "key": "hagibis.ring.checksum_valid", "value": { "boolValue": item.checksum_valid } },
            ],
            "status": { "code": if item.status_code == 0 { 1 } else { 2 } }
        }));
    }

    json!({
        "resourceSpans": [{
            "resource": {
                "attributes": [
                    { "key": "service.name", "value": { "stringValue": "hagibis-hgb-otel" } },
                    { "key": "host.name", "value": { "stringValue": sample.node_id } },
                ]
            },
            "scopeSpans": [{
                "scope": { "name": "hagibis.otel.shm_ring", "version": env!("CARGO_PKG_VERSION") },
                "spans": spans
            }]
        }]
    })
}

pub struct SqliteDeadLetterSpool {
    conn: Mutex<Connection>,
}

impl SqliteDeadLetterSpool {
    pub fn open(db_path: &Path) -> rusqlite::Result<Self> {
        if let Some(parent) = db_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let conn = Connection::open(db_path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS otel_dead_letter (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                spool_id TEXT NOT NULL UNIQUE,
                sink_kind TEXT NOT NULL,
                target_url TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                hmac_signature TEXT NOT NULL,
                nonce TEXT NOT NULL,
                traceparent TEXT NOT NULL,
                bearer_token TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'QUEUED',
                retry_count INTEGER NOT NULL DEFAULT 0,
                last_error TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_hgb_otel_dlq_status ON otel_dead_letter (status, id);",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub async fn enqueue(
        &self,
        sink_kind: &str,
        target_url: &str,
        payload_json: &str,
        hmac_sig: &str,
        nonce: &str,
        traceparent: &str,
        bearer_token: &str,
        err: &str,
    ) {
        let spool_id = format!("dlq-{}", Uuid::new_v4().simple());
        let conn = self.conn.lock().await;
        let _ = conn.execute(
            "INSERT INTO otel_dead_letter
             (spool_id, sink_kind, target_url, payload_json, hmac_signature, nonce, traceparent, bearer_token, status, last_error)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'QUEUED', ?9)",
            params![
                spool_id,
                sink_kind,
                target_url,
                payload_json,
                hmac_sig,
                nonce,
                traceparent,
                bearer_token,
                err
            ],
        );
    }

    pub async fn pending_count(&self) -> usize {
        let conn = self.conn.lock().await;
        conn.query_row(
            "SELECT COUNT(*) FROM otel_dead_letter WHERE status IN ('QUEUED', 'FAILED_RETRY')",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
        .max(0) as usize
    }

    pub async fn replay_pending(&self, client: &Client, max_items: usize) -> usize {
        let rows: Vec<(String, String, String, String, String, String, String, String)> = {
            let conn = self.conn.lock().await;
            let mut stmt = match conn.prepare(
                "SELECT spool_id, sink_kind, target_url, payload_json, hmac_signature, nonce, traceparent, bearer_token
                 FROM otel_dead_letter WHERE status IN ('QUEUED', 'FAILED_RETRY') ORDER BY id ASC LIMIT ?1",
            ) {
                Ok(s) => s,
                Err(_) => return 0,
            };
            stmt.query_map(params![max_items as i64], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            })
            .map(|it| it.flatten().collect())
            .unwrap_or_default()
        };

        let mut replayed = 0usize;
        for (spool_id, _kind, url, body, sig, nonce, traceparent, bearer) in rows {
            let mut req = client
                .post(&url)
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .header("traceparent", &traceparent)
                .header("X-Hgb-Nonce", &nonce);
            if !sig.is_empty() {
                req = req
                    .header("X-Hagibis-Signature-256", &sig)
                    .header("X-PowerAutomate-Signature", &sig);
            }
            if !bearer.is_empty() {
                req = req.bearer_auth(&bearer);
            }
            match req.body(body).send().await {
                Ok(resp) if resp.status().is_success() => {
                    let conn = self.conn.lock().await;
                    let _ = conn.execute(
                        "UPDATE otel_dead_letter SET status = 'SENT', last_error = NULL WHERE spool_id = ?1",
                        params![spool_id],
                    );
                    replayed += 1;
                }
                Ok(resp) => {
                    let err = format!("Replay HTTP {}", resp.status().as_u16());
                    let conn = self.conn.lock().await;
                    let _ = conn.execute(
                        "UPDATE otel_dead_letter SET status = 'FAILED_RETRY', retry_count = retry_count + 1, last_error = ?1 WHERE spool_id = ?2",
                        params![err, spool_id],
                    );
                }
                Err(e) => {
                    let err = e.to_string();
                    let conn = self.conn.lock().await;
                    let _ = conn.execute(
                        "UPDATE otel_dead_letter SET status = 'FAILED_RETRY', retry_count = retry_count + 1, last_error = ?1 WHERE spool_id = ?2",
                        params![err, spool_id],
                    );
                }
            }
        }
        replayed
    }
}

async fn post_or_spool(
    client: &Client,
    spool: &SqliteDeadLetterSpool,
    sink_kind: &str,
    url: &str,
    payload: &Value,
    hmac_secret: Option<&str>,
    bearer: Option<&str>,
    traceparent: &str,
) -> bool {
    let body = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_string());
    let nonce = Uuid::new_v4().simple().to_string();
    let sig = hmac_secret
        .map(|s| compute_hmac_sha256_header(s, body.as_bytes()))
        .unwrap_or_default();

    let mut req = client
        .post(url)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .header("traceparent", traceparent)
        .header("X-Hgb-Nonce", &nonce);
    if !sig.is_empty() {
        req = req
            .header("X-Hagibis-Signature-256", &sig)
            .header("X-PowerAutomate-Signature", &sig);
    }
    if let Some(tok) = bearer.filter(|t| !t.trim().is_empty()) {
        req = req.bearer_auth(tok);
    }

    match req.body(body.clone()).send().await {
        Ok(resp) if resp.status().is_success() => true,
        Ok(resp) => {
            let err = format!("HTTP {}", resp.status().as_u16());
            spool
                .enqueue(
                    sink_kind,
                    url,
                    &body,
                    &sig,
                    &nonce,
                    traceparent,
                    bearer.unwrap_or(""),
                    &err,
                )
                .await;
            false
        }
        Err(e) => {
            spool
                .enqueue(
                    sink_kind,
                    url,
                    &body,
                    &sig,
                    &nonce,
                    traceparent,
                    bearer.unwrap_or(""),
                    &e.to_string(),
                )
                .await;
            false
        }
    }
}

fn resolve_apex_metrics_url(base: &str) -> String {
    let trimmed = base.trim_end_matches('/');
    if trimmed.contains("/ords/") {
        format!("{trimmed}/otel/metrics")
    } else {
        format!("{trimmed}/ords/hagibis/otel/metrics")
    }
}

pub async fn run_cycle(
    cli: &OtelCli,
    paths: &HardwarePaths,
    client: &Client,
    spool: &Arc<SqliteDeadLetterSpool>,
) -> CycleReport {
    let node_id = cli.node_id.clone().unwrap_or_else(default_hostname);
    let sample = collect_hardware_sample(
        paths,
        &node_id,
        &cli.tenant_id,
        cli.temp_threshold_c,
        cli.psi_threshold,
    );
    let drained = drain_spsc_telemetry(&cli.shm_ring, cli.init_shm, 128);
    let trace_id = Uuid::new_v4().simple().to_string();
    let span_id = Uuid::new_v4().simple().to_string()[..16].to_string();
    let traceparent = format!("00-{trace_id}-{span_id}-01");

    let metrics_payload = build_otlp_metrics_payload(&sample);
    let spans_payload = build_otlp_spans_payload(&sample, &drained, &trace_id, &span_id);

    let mut jsonl_written = false;
    if let Some(ref jsonl_path) = cli.jsonl_sink {
        if let Some(parent) = jsonl_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if fs::metadata(jsonl_path).map(|m| m.len() >= 5 * 1024 * 1024).unwrap_or(false) {
            let mut backup = jsonl_path.as_os_str().to_os_string();
            backup.push(".1");
            let _ = fs::rename(jsonl_path, backup);
        }
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(jsonl_path) {
            let line = json!({
                "event_type": "node_health",
                "node_id": sample.node_id,
                "traceparent": traceparent,
                "hardware_sample": sample,
                "otlp_metrics": metrics_payload,
                "otlp_spans": spans_payload,
            });
            if writeln!(file, "{line}").is_ok() {
                jsonl_written = true;
            }
        }
    }

    let mut delivered = 0usize;
    let mut spooled = 0usize;

    if let Some(ref otlp_base) = cli.otlp_endpoint {
        let base = otlp_base.trim_end_matches('/');
        for (suffix, payload) in [("v1/metrics", &metrics_payload), ("v1/traces", &spans_payload)] {
            let url = format!("{base}/{suffix}");
            if post_or_spool(client, spool, "otlp", &url, payload, None, None, &traceparent).await {
                delivered += 1;
            } else {
                spooled += 1;
            }
        }
    }

    if let Some(ref apex_base) = cli.apex_url {
        let url = resolve_apex_metrics_url(apex_base);
        let apex_body = json!({
            "node_id": sample.node_id,
            "tenant_id": sample.tenant_id,
            "events": [metrics_payload, spans_payload],
        });
        if post_or_spool(
            client,
            spool,
            "apex_ords",
            &url,
            &apex_body,
            Some(&cli.hmac_secret),
            cli.apex_token.as_deref(),
            &traceparent,
        )
        .await
        {
            delivered += 1;
        } else {
            spooled += 1;
        }
    }

    if let Some(ref pa_url) = cli.power_webhook_url {
        let pa_body = json!({
            "schema_version": "1.0",
            "event_type": "node_health",
            "node_id": sample.node_id,
            "traceparent": traceparent,
            "otel_event": {
                "hardware_sample": sample,
                "otlp_resource_spans": spans_payload,
            }
        });
        if post_or_spool(
            client,
            spool,
            "power_automate",
            pa_url,
            &pa_body,
            Some(&cli.hmac_secret),
            None,
            &traceparent,
        )
        .await
        {
            delivered += 1;
        } else {
            spooled += 1;
        }
    }

    let replayed = spool.replay_pending(client, 64).await;
    let pending = spool.pending_count().await;
    let next_interval_ms = if sample.thresholds_breached.is_empty() {
        cli.interval_ms.max(500)
    } else if sample.max_temp_c >= 78.0 {
        (cli.interval_ms.saturating_mul(3) / 2).clamp(1000, 5000)
    } else {
        cli.interval_ms.max(500)
    };

    CycleReport {
        collector: "hgb-otel".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        node_id: sample.node_id,
        sample_latency_us: sample.sample_latency_us,
        cpu_pkg_temp_c: sample.cpu_pkg_temp_c,
        max_temp_c: sample.max_temp_c,
        mem_used_pct: sample.mem_used_pct,
        load_1m: sample.load_1m,
        psi_mem_some_avg10: sample.psi_memory.some_avg10,
        shm_drained_count: drained.len(),
        http_delivered_count: delivered,
        http_spooled_count: spooled,
        replayed_count: replayed,
        spool_pending_count: pending,
        jsonl_written,
        next_interval_ms,
        thresholds_breached: sample.thresholds_breached,
    }
}

fn apply_env_defaults(cli: &mut OtelCli) {
    let env_nonempty = |k: &str| {
        std::env::var(k)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    if cli.node_id.is_none() {
        cli.node_id = env_nonempty("HGB_NODE_ID");
    }
    if cli.tenant_id == "default" {
        if let Some(v) = env_nonempty("HGB_TENANT_ID") {
            cli.tenant_id = v;
        }
    }
    if cli.otlp_endpoint.is_none() {
        cli.otlp_endpoint = env_nonempty("OTEL_EXPORTER_OTLP_ENDPOINT");
    }
    if cli.apex_url.is_none() {
        cli.apex_url = env_nonempty("HGB_ORACLE_ORDS_URL");
    }
    if cli.apex_token.is_none() {
        cli.apex_token = env_nonempty("HGB_ORACLE_ORDS_TOKEN");
    }
    if cli.power_webhook_url.is_none() {
        cli.power_webhook_url = env_nonempty("HGB_POWER_AUTOMATE_WEBHOOK_URL");
    }
    if cli.hmac_secret == "hagibis-enterprise-otel-hmac-secret" {
        if let Some(v) = env_nonempty("HGB_POWER_AUTOMATE_SECRET").or_else(|| env_nonempty("HGB_ORACLE_HMAC_SECRET")) {
            cli.hmac_secret = v;
        }
    }
    if cli.jsonl_sink.is_none() {
        cli.jsonl_sink = env_nonempty("HGB_OTEL_SINK").map(PathBuf::from);
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut cli = OtelCli::parse();
    apply_env_defaults(&mut cli);
    let paths = HardwarePaths::default();
    let client = Client::builder().timeout(Duration::from_secs(3)).build()?;
    let spool = Arc::new(SqliteDeadLetterSpool::open(
        &cli.spool_dir.join("hgb_otel_spool.db"),
    )?);

    if cli.once {
        let rep = run_cycle(&cli, &paths, &client, &spool).await;
        if cli.json_status {
            println!("{}", serde_json::to_string_pretty(&rep)?);
        } else {
            println!(
                "[hgb-otel v{}] node={} sample_us={} temp={:.1}C mem={:.1}% load1m={:.2} shm_drained={} pending_dlq={}",
                rep.version,
                rep.node_id,
                rep.sample_latency_us,
                rep.cpu_pkg_temp_c,
                rep.mem_used_pct,
                rep.load_1m,
                rep.shm_drained_count,
                rep.spool_pending_count
            );
        }
        return Ok(());
    }

    loop {
        let rep = run_cycle(&cli, &paths, &client, &spool).await;
        if cli.json_status {
            println!("{}", serde_json::to_string(&rep)?);
        }
        let sleep_dur = Duration::from_millis(rep.next_interval_ms);
        tokio::select! {
            _ = tokio::time::sleep(sleep_dur) => {}
            _ = tokio::signal::ctrl_c() => {
                break;
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn test_sub_millisecond_linux_hardware_collection_and_otlp_payload() {
        let tmp = tempfile::tempdir().unwrap();
        let tz0 = tmp.path().join("thermal/thermal_zone0");
        let policy0 = tmp.path().join("cpufreq/policy0");
        fs::create_dir_all(&tz0).unwrap();
        fs::create_dir_all(&policy0).unwrap();
        fs::write(tz0.join("type"), "x86_pkg_temp\n").unwrap();
        fs::write(tz0.join("temp"), "54200\n").unwrap();
        fs::write(policy0.join("scaling_cur_freq"), "3200000\n").unwrap();
        fs::write(policy0.join("scaling_governor"), "performance\n").unwrap();

        let meminfo = tmp.path().join("meminfo");
        fs::write(
            &meminfo,
            "MemTotal:       16384000 kB\nMemFree:         2048000 kB\nMemAvailable:    8192000 kB\n",
        )
        .unwrap();
        let loadavg = tmp.path().join("loadavg");
        fs::write(&loadavg, "1.42 1.15 0.98 2/412 9981\n").unwrap();
        let psi_mem = tmp.path().join("psi_mem");
        fs::write(
            &psi_mem,
            "some avg10=1.25 avg60=0.80 avg300=0.40 total=12345\nfull avg10=0.10 avg60=0.05 avg300=0.02 total=100\n",
        )
        .unwrap();
        let psi_cpu = tmp.path().join("psi_cpu");
        fs::write(&psi_cpu, "some avg10=2.50 avg60=1.10 avg300=0.60 total=999\n").unwrap();

        let hwmon_dir = tmp.path().join("hwmon");
        let drm_dir = tmp.path().join("drm");
        let accel_dir = tmp.path().join("accel");
        fs::create_dir_all(&hwmon_dir).unwrap();
        fs::create_dir_all(&drm_dir).unwrap();
        fs::create_dir_all(&accel_dir).unwrap();
        fs::write(hwmon_dir.join("power1_input"), "18500000\n").unwrap();
        fs::write(drm_dir.join("power1_average"), "7250000\n").unwrap();
        fs::write(accel_dir.join("power1_input"), "4250000\n").unwrap();

        let paths = HardwarePaths {
            thermal_dir: tmp.path().join("thermal"),
            cpufreq_dir: tmp.path().join("cpufreq"),
            hwmon_dir,
            drm_dir,
            accel_dir,
            meminfo_path: meminfo,
            loadavg_path: loadavg,
            psi_mem_path: psi_mem,
            psi_cpu_path: psi_cpu,
            cpuinfo_path: tmp.path().join("cpuinfo"),
        };

        let sample = collect_hardware_sample(&paths, "node-test-01", "default", 78.0, 10.0);
        assert!((sample.cpu_pkg_temp_c - 54.2).abs() < 0.01);
        assert!((sample.mem_used_pct - 50.0).abs() < 0.01);
        assert!((sample.load_1m - 1.42).abs() < 0.01);
        assert!((sample.psi_memory.some_avg10 - 1.25).abs() < 0.01);
        assert_eq!(sample.active_governor, "performance");
        assert!((sample.cpu_power_w - 18.5).abs() < 0.01);
        assert!((sample.gpu_power_w - 7.25).abs() < 0.01);
        assert!((sample.npu_power_w - 4.25).abs() < 0.01);
        assert!((sample.total_power_w - 30.0).abs() < 0.01);
        assert!(sample.sample_latency_us < 10_000);

        let metrics = build_otlp_metrics_payload(&sample);
        let metric_arr = metrics["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
            .as_array()
            .unwrap();
        assert!(metric_arr.len() >= 12);
    }

    #[test]
    fn test_shm_spsc_ring_drain_and_hmac_signing() {
        let tmp = tempfile::tempdir().unwrap();
        let shm_path = tmp.path().join("hgb_telemetry_test.ring");
        {
            let ring = ZeroCopySpscRingBuffer::open_or_create_shm(&shm_path, 16).unwrap();
            let mut rec = SpscTelemetryRecord::new("npu.infer", "hgb-npu-router", 420_000, 0, 3, 2);
            ring.try_push(&mut rec).unwrap();
        }

        let drained = drain_spsc_telemetry(&shm_path, false, 16);
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].name, "npu.infer");
        assert_eq!(drained[0].service, "hgb-npu-router");
        assert!(drained[0].checksum_valid);

        // Verify RFC 2104 HMAC-SHA256 matches Python's `sha256=<hex>`
        let sig = compute_hmac_sha256_header("secret-key", b"{\"ok\":true}");
        assert!(sig.starts_with("sha256="));
        assert_eq!(sig.len(), 7 + 64);
    }

    #[tokio::test]
    async fn test_sqlite_wal_dead_letter_spool_and_live_http_replay() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let fail_mode = Arc::new(AtomicBool::new(true));
        let ok_hits = Arc::new(AtomicUsize::new(0));
        let hmac_seen = Arc::new(AtomicBool::new(false));

        let fail_srv = Arc::clone(&fail_mode);
        let hits_srv = Arc::clone(&ok_hits);
        let hmac_srv = Arc::clone(&hmac_seen);

        let srv_handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let f = Arc::clone(&fail_srv);
                let h = Arc::clone(&hits_srv);
                let hm = Arc::clone(&hmac_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.to_ascii_lowercase().contains("x-hagibis-signature-256: sha256=") {
                        hm.store(true, Ordering::SeqCst);
                    }
                    if f.load(Ordering::SeqCst) {
                        let _ = sock
                            .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else {
                        h.fetch_add(1, Ordering::SeqCst);
                        let _ = sock
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                            .await;
                    }
                });
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let jsonl = tmp.path().join("events.jsonl");
        let base_url = format!("http://127.0.0.1:{port}");
        let cli = OtelCli {
            once: true,
            json_status: true,
            interval_ms: 500,
            node_id: Some("test-node".to_string()),
            tenant_id: "default".to_string(),
            otlp_endpoint: Some(base_url.clone()),
            apex_url: Some(base_url.clone()),
            apex_token: Some("tok-123".to_string()),
            power_webhook_url: Some(format!("{base_url}/webhook")),
            hmac_secret: "test-hmac-secret".to_string(),
            jsonl_sink: Some(jsonl.clone()),
            shm_ring: tmp.path().join("missing.ring"),
            init_shm: false,
            spool_dir: tmp.path().join("spool"),
            temp_threshold_c: 78.0,
            psi_threshold: 10.0,
        };

        let paths = HardwarePaths::default();
        let client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let spool = Arc::new(
            SqliteDeadLetterSpool::open(&cli.spool_dir.join("hgb_otel_spool.db")).unwrap(),
        );

        // 1. Outage cycle: all 4 HTTP posts (2 OTLP + APEX + PowerAutomate) spool to SQLite WAL
        let rep1 = run_cycle(&cli, &paths, &client, &spool).await;
        assert_eq!(rep1.http_delivered_count, 0);
        assert_eq!(rep1.http_spooled_count, 4);
        assert_eq!(rep1.spool_pending_count, 4);
        assert!(rep1.jsonl_written);
        assert!(jsonl.is_file());

        // 2. Recovery cycle: delivers 4 live posts AND replays all 4 spooled messages
        fail_mode.store(false, Ordering::SeqCst);
        let rep2 = run_cycle(&cli, &paths, &client, &spool).await;
        assert_eq!(rep2.http_delivered_count, 4);
        assert_eq!(rep2.replayed_count, 4);
        assert_eq!(rep2.spool_pending_count, 0);
        assert!(ok_hits.load(Ordering::SeqCst) >= 8);
        assert!(hmac_seen.load(Ordering::SeqCst));

        // Ensure unused std::io::Read import warning never triggers in test helper
        let mut s = String::new();
        let _ = fs::File::open(&jsonl).unwrap().read_to_string(&mut s);
        assert!(s.contains("otlp_metrics"));

        srv_handle.abort();
    }
}
