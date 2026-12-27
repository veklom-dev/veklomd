use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum AiAdmissionTier {
    /// >= 3.5 GB available RAM: safe for FTS5 + bge-small-en-v1.5 (0.35 GB) + on-demand 3B-4B Q4 SLM (2.80 GB)
    Slm3bAllowed,
    /// 1.0 GB .. 3.5 GB available RAM: safe for FTS5 + bge-small-en-v1.5 (0.35 GB); blocks 3B SLM to prevent swap thrashing
    EmbedderOnly,
    /// < 1.0 GB available RAM: pure FTS5 + deterministic rules only (~0.19 GB steady-state)
    Fts5Only,
}

#[derive(Debug, Clone, Serialize)]
pub struct MemoryGateStatus {
    pub total_phys_gb: f64,
    pub avail_phys_gb: f64,
    pub memory_load_pct: u32,
    pub admission_tier: AiAdmissionTier,
    pub allow_slm_3b: bool,
    pub allow_embedder: bool,
    pub reason: String,
}

const GB: f64 = 1024.0 * 1024.0 * 1024.0;

pub fn evaluate_admission(total_bytes: u64, avail_bytes: u64, load_pct: u32) -> MemoryGateStatus {
    let total_gb = (total_bytes as f64) / GB;
    let avail_gb = (avail_bytes as f64) / GB;

    let (tier, allow_slm, allow_emb, reason) = if avail_gb >= 3.5 {
        (
            AiAdmissionTier::Slm3bAllowed,
            true,
            true,
            format!(
                "{:.2} GB free ({}% load): sufficient headroom for on-demand 3B Q4 SLM (2.80 GB) + bge-small-en-v1.5 (0.35 GB)",
                avail_gb, load_pct
            ),
        )
    } else if avail_gb >= 1.0 {
        (
            AiAdmissionTier::EmbedderOnly,
            false,
            true,
            format!(
                "{:.2} GB free ({}% load): blocking 3B Q4 SLM (2.80 GB) to prevent swap overflow; bge-small-en-v1.5 (0.35 GB) + FTS5 allowed",
                avail_gb, load_pct
            ),
        )
    } else {
        (
            AiAdmissionTier::Fts5Only,
            false,
            false,
            format!(
                "{:.2} GB free ({}% load): high memory pressure; degrading gracefully to pure SQLite FTS5 + deterministic rules",
                avail_gb, load_pct
            ),
        )
    };

    MemoryGateStatus {
        total_phys_gb: (total_gb * 100.0).round() / 100.0,
        avail_phys_gb: (avail_gb * 100.0).round() / 100.0,
        memory_load_pct: load_pct,
        admission_tier: tier,
        allow_slm_3b: allow_slm,
        allow_embedder: allow_emb,
        reason,
    }
}

/// ActiveCore-style live-RAM admission gate using Win32 `GlobalMemoryStatusEx`.
#[cfg(windows)]
pub fn probe_memory_gate() -> MemoryGateStatus {
    use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

    unsafe {
        let mut status = MEMORYSTATUSEX {
            dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
            ..Default::default()
        };
        if GlobalMemoryStatusEx(&mut status).is_ok() {
            evaluate_admission(status.ullTotalPhys, status.ullAvailPhys, status.dwMemoryLoad)
        } else {
            MemoryGateStatus {
                total_phys_gb: 0.0,
                avail_phys_gb: 0.0,
                memory_load_pct: 100,
                admission_tier: AiAdmissionTier::Fts5Only,
                allow_slm_3b: false,
                allow_embedder: false,
                reason: "GlobalMemoryStatusEx failed; failing closed to Fts5Only".to_string(),
            }
        }
    }
}

#[cfg(not(windows))]
pub fn probe_memory_gate() -> MemoryGateStatus {
    MemoryGateStatus {
        total_phys_gb: 0.0,
        avail_phys_gb: 0.0,
        memory_load_pct: 100,
        admission_tier: AiAdmissionTier::Fts5Only,
        allow_slm_3b: false,
        allow_embedder: false,
        reason: "Non-Windows host; failing closed to Fts5Only".to_string(),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct MemoryHygieneProfile {
    pub total_phys_gb: f64,
    pub avail_phys_gb: f64,
    pub memory_load_pct: u32,
    pub wslconfig_present: bool,
    pub wslconfig_memory_cap: Option<String>,
    pub wslconfig_auto_reclaim: Option<String>,
    pub browser_bridge_47821_reachable: bool,
    pub startup_entries: Vec<String>,
    pub persistence_blake3: String,
}

fn inspect_wslconfig() -> (bool, Option<String>, Option<String>) {
    let Ok(profile) = std::env::var("USERPROFILE") else {
        return (false, None, None);
    };
    let path = std::path::Path::new(&profile).join(".wslconfig");
    let Ok(text) = std::fs::read_to_string(&path) else {
        return (false, None, None);
    };
    let mut mem_cap = None;
    let mut reclaim = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "memory" {
                mem_cap = Some(val);
            } else if key == "automemoryreclaim" {
                reclaim = Some(val);
            }
        }
    }
    (true, mem_cap, reclaim)
}

/// Read-only, unprivileged Startup folder + HKCU\Run persistence inventory (zero OpenProcess).
fn inspect_user_persistence() -> (Vec<String>, String) {
    let mut entries = Vec::new();

    if let Ok(appdata) = std::env::var("APPDATA") {
        let startup = std::path::Path::new(&appdata)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup");
        if let Ok(rd) = std::fs::read_dir(&startup) {
            for item in rd.flatten() {
                let name = item.file_name().to_string_lossy().into_owned();
                if !name.eq_ignore_ascii_case("desktop.ini") {
                    entries.push(format!("StartupFolder:{}", name));
                }
            }
        }
    }

    #[cfg(windows)]
    {
        const HKEY_CURRENT_USER: isize = -2147483647; // 0x80000001
        const KEY_READ: u32 = 0x20019;
        #[link(name = "advapi32")]
        extern "system" {
            fn RegOpenKeyExW(
                hkey: isize,
                lp_sub_key: *const u16,
                ul_options: u32,
                sam_desired: u32,
                phk_result: *mut isize,
            ) -> i32;
            fn RegEnumValueW(
                hkey: isize,
                dw_index: u32,
                lp_value_name: *mut u16,
                lpcch_value_name: *mut u32,
                lp_reserved: *const u32,
                lp_type: *mut u32,
                lp_data: *mut u8,
                lpcb_data: *mut u32,
            ) -> i32;
            fn RegCloseKey(hkey: isize) -> i32;
        }
        let subkey: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Run"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut hkey: isize = 0;
        if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) } == 0
        {
            let mut idx = 0u32;
            loop {
                let mut name_buf = [0u16; 256];
                let mut name_len = name_buf.len() as u32;
                let rc = unsafe {
                    RegEnumValueW(
                        hkey,
                        idx,
                        name_buf.as_mut_ptr(),
                        &mut name_len,
                        std::ptr::null(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                };
                if rc != 0 {
                    break;
                }
                let val_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                if !val_name.is_empty() {
                    entries.push(format!("HKCU\\Run:{}", val_name));
                }
                idx += 1;
            }
            unsafe {
                let _ = RegCloseKey(hkey);
            }
        }
    }

    entries.sort();
    let mut hasher = blake3::Hasher::new();
    for e in &entries {
        hasher.update(e.as_bytes());
        hasher.update(b"\n");
    }
    let digest = hasher.finalize().to_hex().to_string();
    (entries, digest)
}

/// Smart-App-Control-clean host memory & persistence posture probe (zero OpenProcess handles).
pub fn probe_memory_hygiene_profile() -> MemoryHygieneProfile {
    let gate = probe_memory_gate();
    let (wslconfig_present, wslconfig_memory_cap, wslconfig_auto_reclaim) = inspect_wslconfig();
    let (startup_entries, persistence_blake3) = inspect_user_persistence();
    let browser_bridge_47821_reachable = std::net::TcpStream::connect_timeout(
        &"127.0.0.1:47821".parse().unwrap(),
        std::time::Duration::from_millis(60),
    )
    .is_ok();

    MemoryHygieneProfile {
        total_phys_gb: gate.total_phys_gb,
        avail_phys_gb: gate.avail_phys_gb,
        memory_load_pct: gate.memory_load_pct,
        wslconfig_present,
        wslconfig_memory_cap,
        wslconfig_auto_reclaim,
        browser_bridge_47821_reachable,
        startup_entries,
        persistence_blake3,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_live_93_pct_load_blocks_slm() {
        // ProBook G8 at 93% RAM: 15.73 GB usable, 1.13 GB free -> EmbedderOnly (blocks 3B SLM)
        let total = (15.73 * GB) as u64;
        let avail = (1.13 * GB) as u64;
        let gate = evaluate_admission(total, avail, 93);
        assert_eq!(gate.admission_tier, AiAdmissionTier::EmbedderOnly);
        assert!(!gate.allow_slm_3b);
        assert!(gate.allow_embedder);
    }

    #[test]
    fn test_extreme_pressure_degrades_to_fts5() {
        let total = (15.73 * GB) as u64;
        let avail = (0.60 * GB) as u64;
        let gate = evaluate_admission(total, avail, 96);
        assert_eq!(gate.admission_tier, AiAdmissionTier::Fts5Only);
        assert!(!gate.allow_slm_3b);
        assert!(!gate.allow_embedder);
    }

    #[test]
    fn test_ample_headroom_allows_3b_slm() {
        let total = (15.73 * GB) as u64;
        let avail = (4.70 * GB) as u64;
        let gate = evaluate_admission(total, avail, 70);
        assert_eq!(gate.admission_tier, AiAdmissionTier::Slm3bAllowed);
        assert!(gate.allow_slm_3b);
        assert!(gate.allow_embedder);
    }
}
