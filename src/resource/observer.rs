//! Live unprivileged host resource observer (`VEKLOM-RAG-001`).
//!
//! Uses only unprivileged Win32 APIs (`GlobalMemoryStatusEx` and `GetSystemTimes`).
//! Tracks:
//!   - Rolling window of recent CPU utilization readings (never a single spike alone)
//!   - Real in-flight inference workload count (RAII-guarded)
//!   - Observed inference latency history per model for deadline feasibility checks
//! Never fabricates missing telemetry: unavailable fields are reported explicitly.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const CPU_WINDOW_CAPACITY: usize = 8;
const LATENCY_HISTORY_CAPACITY: usize = 32;

static ACTIVE_INFERENCE_WORKLOADS: AtomicUsize = AtomicUsize::new(0);

#[derive(Debug, Clone, Copy)]
struct CpuTimesSample {
    idle: u64,
    kernel: u64,
    user: u64,
}

#[derive(Default)]
struct CpuWindowState {
    last_raw: Option<CpuTimesSample>,
    recent_pct: VecDeque<f64>,
}

static CPU_WINDOW: OnceLock<Mutex<CpuWindowState>> = OnceLock::new();
static LATENCY_HISTORY: OnceLock<Mutex<HashMap<String, VecDeque<u64>>>> = OnceLock::new();

/// RAII guard tracking real in-flight inference workloads.
pub struct ActiveWorkloadGuard;

impl ActiveWorkloadGuard {
    pub fn enter() -> Self {
        ACTIVE_INFERENCE_WORKLOADS.fetch_add(1, Ordering::SeqCst);
        Self
    }
}

impl Drop for ActiveWorkloadGuard {
    fn drop(&mut self) {
        ACTIVE_INFERENCE_WORKLOADS.fetch_sub(1, Ordering::SeqCst);
    }
}

pub fn active_inference_workloads() -> usize {
    ACTIVE_INFERENCE_WORKLOADS.load(Ordering::SeqCst)
}

/// Records an actual observed inference duration (ms) for a model.
pub fn record_observed_latency_ms(model: &str, duration_ms: u64) {
    if duration_ms == 0 {
        return;
    }
    let map_lock = LATENCY_HISTORY.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(mut map) = map_lock.lock() {
        let q = map.entry(model.to_string()).or_default();
        if q.len() >= LATENCY_HISTORY_CAPACITY {
            q.pop_front();
        }
        q.push_back(duration_ms);
    }
}

/// Returns `(p95_ms, sample_count)` from observed latency history for `model`.
pub fn observed_latency_p95_ms(model: &str) -> (Option<u64>, usize) {
    let map_lock = LATENCY_HISTORY.get_or_init(|| Mutex::new(HashMap::new()));
    let Ok(map) = map_lock.lock() else {
        return (None, 0);
    };
    let Some(q) = map.get(model) else {
        return (None, 0);
    };
    if q.is_empty() {
        return (None, 0);
    }
    let mut vals: Vec<u64> = q.iter().copied().collect();
    vals.sort_unstable();
    let idx = ((vals.len() as f64) * 0.95).ceil() as usize;
    let clamped = idx.saturating_sub(1).min(vals.len() - 1);
    (Some(vals[clamped]), vals.len())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceSnapshot {
    pub schema: String,
    pub telemetry_available: bool,
    pub memory_telemetry_available: bool,
    pub cpu_telemetry_available: bool,
    pub total_memory_mb: u64,
    pub available_memory_mb: u64,
    pub memory_load_pct: u32,
    pub cpu_utilization_pct: Option<f64>,
    pub cpu_recent_avg_pct: Option<f64>,
    pub cpu_sample_count: usize,
    pub active_inference_workloads: usize,
    pub loaded_model_memory_mb: u64,
    pub observed_latency_p95_ms: Option<u64>,
    pub observed_latency_samples: usize,
    pub source: String,
    pub missing_fields: Vec<String>,
    pub sampled_at_unix: u64,
}

#[cfg(windows)]
fn read_system_cpu_times() -> Option<CpuTimesSample> {
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct FileTime {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }

    impl FileTime {
        fn to_u64(self) -> u64 {
            ((self.dw_high_date_time as u64) << 32) | (self.dw_low_date_time as u64)
        }
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemTimes(
            lp_idle_time: *mut FileTime,
            lp_kernel_time: *mut FileTime,
            lp_user_time: *mut FileTime,
        ) -> i32;
    }

    let mut idle = FileTime::default();
    let mut kernel = FileTime::default();
    let mut user = FileTime::default();
    let ok = unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) };
    if ok == 0 {
        return None;
    }
    Some(CpuTimesSample {
        idle: idle.to_u64(),
        kernel: kernel.to_u64(),
        user: user.to_u64(),
    })
}

#[cfg(windows)]
fn sample_cpu_window() -> (Option<f64>, Option<f64>, usize) {
    let Some(current) = read_system_cpu_times() else {
        return (None, None, 0);
    };
    let lock = CPU_WINDOW.get_or_init(|| Mutex::new(CpuWindowState::default()));
    let Ok(mut state) = lock.lock() else {
        return (None, None, 0);
    };
    let prev = state.last_raw;
    state.last_raw = Some(current);

    let latest_pct = prev.and_then(|p| {
        let idle_delta = current.idle.saturating_sub(p.idle);
        let kernel_delta = current.kernel.saturating_sub(p.kernel);
        let user_delta = current.user.saturating_sub(p.user);
        let total_delta = kernel_delta.saturating_add(user_delta);
        if total_delta == 0 {
            return None;
        }
        let busy = total_delta.saturating_sub(idle_delta);
        let pct = (busy as f64 / total_delta as f64) * 100.0;
        Some((pct.clamp(0.0, 100.0) * 100.0).round() / 100.0)
    });

    if let Some(pct) = latest_pct {
        if state.recent_pct.len() >= CPU_WINDOW_CAPACITY {
            state.recent_pct.pop_front();
        }
        state.recent_pct.push_back(pct);
    }

    let count = state.recent_pct.len();
    let avg = if count > 0 {
        let sum: f64 = state.recent_pct.iter().sum();
        Some(((sum / count as f64) * 100.0).round() / 100.0)
    } else {
        None
    };

    (latest_pct, avg, count)
}

#[cfg(not(windows))]
fn sample_cpu_window() -> (Option<f64>, Option<f64>, usize) {
    (None, None, 0)
}

/// Captures a real, unprivileged resource snapshot from the host OS.
pub fn observe_host_resources() -> ResourceSnapshot {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mut missing_fields = Vec::new();
    let active = active_inference_workloads();

    #[cfg(windows)]
    let (mem_ok, total_mb, avail_mb, load_pct) = {
        use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
        unsafe {
            let mut status = MEMORYSTATUSEX {
                dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
                ..Default::default()
            };
            if GlobalMemoryStatusEx(&mut status).is_ok() && status.ullTotalPhys > 0 {
                (
                    true,
                    status.ullTotalPhys / (1024 * 1024),
                    status.ullAvailPhys / (1024 * 1024),
                    status.dwMemoryLoad,
                )
            } else {
                (false, 0, 0, 100)
            }
        }
    };

    #[cfg(not(windows))]
    let (mem_ok, total_mb, avail_mb, load_pct) = (false, 0u64, 0u64, 100u32);

    if !mem_ok {
        missing_fields.push("memory".to_string());
    }

    let (cpu_pct, cpu_avg_pct, cpu_samples) = sample_cpu_window();
    let cpu_ok = cpu_avg_pct.is_some();
    if !cpu_ok {
        missing_fields.push("cpu_utilization_pct".to_string());
    }

    ResourceSnapshot {
        schema: "veklom.resource_snapshot.v1".to_string(),
        telemetry_available: mem_ok,
        memory_telemetry_available: mem_ok,
        cpu_telemetry_available: cpu_ok,
        total_memory_mb: total_mb,
        available_memory_mb: avail_mb,
        memory_load_pct: load_pct,
        cpu_utilization_pct: cpu_pct,
        cpu_recent_avg_pct: cpu_avg_pct,
        cpu_sample_count: cpu_samples,
        active_inference_workloads: active,
        loaded_model_memory_mb: 0,
        observed_latency_p95_ms: None,
        observed_latency_samples: 0,
        source: if mem_ok {
            "win32_global_memory_status_ex".to_string()
        } else {
            "telemetry_unavailable".to_string()
        },
        missing_fields,
        sampled_at_unix: now,
    }
}
