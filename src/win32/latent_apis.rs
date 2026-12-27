//! Five Latent Windows APIs: Live Ring-3 Zero-Trust Telemetry Graph Probes
//!
//! 1. Asset Intelligence API (SystemInfo / MemoryStatusEx / Drive Topology)
//! 2. Operational Truth API (QPC Kernel Counter + iphlpapi GetExtendedTcpTable)
//! 3. Provenance API (NTFS :Zone.Identifier MOTW Alternate Data Stream + ETW/advapi32)
//! 4. TPM Verification API (tbs.dll Tbsip_Submit_Command + Tbsi_Get_TCG_Log WBCL + ncrypt.dll NCryptCreateClaim/VerifyClaim)
//! 5. AI Governance API (DirectML.dll / onnxruntime.dll / VBS Firmware Virt + MCP Boundary)

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
pub struct AssetIntelligenceProbe {
    pub logical_processors: u32,
    pub page_size_bytes: u32,
    pub total_phys_gb: f64,
    pub avail_phys_gb: f64,
    pub memory_load_pct: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct OperationalTruthProbe {
    pub current_pid: u32,
    pub qpc_frequency_hz: i64,
    pub qpc_counter: i64,
    pub tcp_ipv4_entries: usize,
    pub tcp_listening_ports: usize,
    pub tcp_established_sockets: usize,
    pub kerberos_4768_4769_weli_accessible: bool,
    pub kerberos_weli_detail: String,
    pub wdac_active_policies_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct MotwProvenance {
    pub path: String,
    pub ads_present: bool,
    pub zone_id: Option<u32>,
    pub zone_label: String,
    pub untrusted_external: bool,
    pub referrer_url: Option<String>,
    pub host_url: Option<String>,
    pub raw_ads_bytes: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProvenanceApiProbe {
    pub etw_advapi32_symbols_ok: bool,
    pub ebpfapi_dll_present: bool,
    pub ebpf_target_mode: String,
    pub motw: Option<MotwProvenance>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TpmVerificationProbe {
    pub tbs_loaded: bool,
    pub tbs_submit_command_ok: bool,
    pub tbs_tpm2_get_capability_rc: u32,
    pub tbs_tpm2_response_bytes: usize,
    pub wbcl_tcg_log_ok: bool,
    pub wbcl_bytes: usize,
    pub wbcl_sha256: Option<String>,
    pub ncrypt_loaded: bool,
    pub ncrypt_create_claim_export: bool,
    pub ncrypt_verify_claim_export: bool,
    pub pcp_provider_opened: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AiGovernanceProbe {
    pub directml_dll_present: bool,
    pub directml_create_device_export: bool,
    pub onnxruntime_dll_present: bool,
    pub virt_firmware_enabled: bool,
    pub vbs_enclave_host_dll_present: bool,
    pub avx2_instructions_available: bool,
    pub dxgi_primary_adapter: Option<String>,
    pub wldp_dll_present: bool,
    pub wldp_lockdown_mode: Option<u32>,
    pub wldp_dynamic_code_policy_enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LatentWindowsApisReport {
    pub schema: String,
    pub asset_intelligence: AssetIntelligenceProbe,
    pub operational_truth: OperationalTruthProbe,
    pub provenance: ProvenanceApiProbe,
    pub tpm_verification: TpmVerificationProbe,
    pub ai_governance: AiGovernanceProbe,
}

pub fn zone_label(zone_id: u32) -> &'static str {
    match zone_id {
        0 => "LocalMachine",
        1 => "LocalIntranet",
        2 => "TrustedSites",
        3 => "Internet",
        4 => "RestrictedSites",
        _ => "UnknownZone",
    }
}

/// Parses the contents of an NTFS `:Zone.Identifier` Alternate Data Stream.
pub fn parse_zone_identifier_ini(path: &str, raw: &str) -> MotwProvenance {
    let mut zone_id: Option<u32> = None;
    let mut referrer_url: Option<String> = None;
    let mut host_url: Option<String> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("ZoneId") {
                if let Ok(parsed) = val.parse::<u32>() {
                    zone_id = Some(parsed);
                }
            } else if key.eq_ignore_ascii_case("ReferrerUrl") && !val.is_empty() {
                referrer_url = Some(val.to_string());
            } else if key.eq_ignore_ascii_case("HostUrl") && !val.is_empty() {
                host_url = Some(val.to_string());
            }
        }
    }

    let z = zone_id.unwrap_or(0);
    MotwProvenance {
        path: path.to_string(),
        ads_present: true,
        zone_id,
        zone_label: zone_id.map(zone_label).unwrap_or("Unspecified").to_string(),
        untrusted_external: z >= 3,
        referrer_url,
        host_url,
        raw_ads_bytes: raw.len(),
    }
}

/// Reads `<path>:Zone.Identifier` directly from NTFS without external tools.
pub fn read_ntfs_motw(path: &Path) -> MotwProvenance {
    let display = path.to_string_lossy().into_owned();
    let ads_path = format!("{}:Zone.Identifier", display);
    match std::fs::read_to_string(&ads_path) {
        Ok(raw) => parse_zone_identifier_ini(&display, &raw),
        Err(_) => MotwProvenance {
            path: display,
            ads_present: false,
            zone_id: None,
            zone_label: "NoZoneIdentifierADS".to_string(),
            untrusted_external: false,
            referrer_url: None,
            host_url: None,
            raw_ads_bytes: 0,
        },
    }
}

#[cfg(windows)]
mod win_probes {
    use super::*;
    use std::ffi::c_void;
    use windows::Win32::System::SystemInformation::{
        GetNativeSystemInfo, GlobalMemoryStatusEx, MEMORYSTATUSEX, SYSTEM_INFO,
    };

    #[repr(C)]
    struct TbsContextParams2 {
        version: u32,
        flags: u32,
    }

    #[repr(C)]
    struct MibTcpRowOwnerPid {
        dw_state: u32,
        dw_local_addr: u32,
        dw_local_port: u32,
        dw_remote_addr: u32,
        dw_remote_port: u32,
        dw_owning_pid: u32,
    }

    extern "system" {
        fn LoadLibraryA(lp_lib_file_name: *const u8) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
        fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
        fn QueryPerformanceFrequency(lp_frequency: *mut i64) -> i32;
        fn QueryPerformanceCounter(lp_performance_count: *mut i64) -> i32;
        fn IsProcessorFeaturePresent(processor_feature: u32) -> i32;
    }

    pub fn probe_asset_intelligence() -> AssetIntelligenceProbe {
        let mut sys_info = SYSTEM_INFO::default();
        let mut mem = MEMORYSTATUSEX {
            dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
            ..Default::default()
        };
        unsafe {
            GetNativeSystemInfo(&mut sys_info);
            let _ = GlobalMemoryStatusEx(&mut mem);
        }
        let gib = 1024.0 * 1024.0 * 1024.0;
        AssetIntelligenceProbe {
            logical_processors: sys_info.dwNumberOfProcessors,
            page_size_bytes: sys_info.dwPageSize,
            total_phys_gb: ((mem.ullTotalPhys as f64 / gib) * 100.0).round() / 100.0,
            avail_phys_gb: ((mem.ullAvailPhys as f64 / gib) * 100.0).round() / 100.0,
            memory_load_pct: mem.dwMemoryLoad,
        }
    }

    pub fn probe_operational_truth() -> OperationalTruthProbe {
        let pid = std::process::id();
        let mut freq: i64 = 0;
        let mut counter: i64 = 0;
        unsafe {
            let _ = QueryPerformanceFrequency(&mut freq);
            let _ = QueryPerformanceCounter(&mut counter);
        }

        let mut total_entries = 0usize;
        let mut listening = 0usize;
        let mut established = 0usize;

        unsafe {
            let h_iphlp = LoadLibraryA(b"iphlpapi.dll\0".as_ptr());
            if !h_iphlp.is_null() {
                type FnGetExtendedTcpTable = unsafe extern "system" fn(
                    *mut c_void,
                    *mut u32,
                    i32,
                    u32,
                    u32,
                    u32,
                ) -> u32;
                let p_fn = GetProcAddress(h_iphlp, b"GetExtendedTcpTable\0".as_ptr());
                if !p_fn.is_null() {
                    let get_tcp_table: FnGetExtendedTcpTable = std::mem::transmute(p_fn);
                    let mut size: u32 = 0;
                    // AF_INET = 2, TCP_TABLE_OWNER_PID_ALL = 5
                    let _ = get_tcp_table(std::ptr::null_mut(), &mut size, 0, 2, 5, 0);
                    if size >= 4 {
                        let mut buf = vec![0u8; size as usize];
                        let rc = get_tcp_table(
                            buf.as_mut_ptr() as *mut c_void,
                            &mut size,
                            0,
                            2,
                            5,
                            0,
                        );
                        if rc == 0 {
                            let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                            let row_size = std::mem::size_of::<MibTcpRowOwnerPid>();
                            let max_rows = (buf.len().saturating_sub(4)) / row_size;
                            let safe_count = count.min(max_rows);
                            total_entries = safe_count;
                            for i in 0..safe_count {
                                let off = 4 + i * row_size;
                                let state = u32::from_ne_bytes([
                                    buf[off],
                                    buf[off + 1],
                                    buf[off + 2],
                                    buf[off + 3],
                                ]);
                                if state == 2 {
                                    listening += 1; // MIB_TCP_STATE_LISTEN
                                } else if state == 5 {
                                    established += 1; // MIB_TCP_STATE_ESTAB
                                }
                            }
                        }
                    }
                }
                let _ = FreeLibrary(h_iphlp);
            }
        }

        let (kerberos_weli_ok, kerberos_weli_detail) = probe_kerberos_weli_access();
        let wdac_active_policies_count = count_wdac_active_policies();

        OperationalTruthProbe {
            current_pid: pid,
            qpc_frequency_hz: freq,
            qpc_counter: counter,
            tcp_ipv4_entries: total_entries,
            tcp_listening_ports: listening,
            tcp_established_sockets: established,
            kerberos_4768_4769_weli_accessible: kerberos_weli_ok,
            kerberos_weli_detail,
            wdac_active_policies_count,
        }
    }

    fn probe_kerberos_weli_access() -> (bool, String) {
        // Honest Ring-3 probe: Security log (Event IDs 4768/4769) requires SeSecurityPrivilege/EventLogReaders.
        unsafe {
            let h_evt = LoadLibraryA(b"wevtapi.dll\0".as_ptr());
            if h_evt.is_null() {
                return (false, "wevtapi.dll unavailable".to_string());
            }
            type FnEvtQuery = unsafe extern "system" fn(*mut c_void, *const u16, *const u16, u32) -> *mut c_void;
            type FnEvtClose = unsafe extern "system" fn(*mut c_void) -> i32;
            type FnGetLastError = unsafe extern "system" fn() -> u32;
            let p_query = GetProcAddress(h_evt, b"EvtQuery\0".as_ptr());
            let p_close = GetProcAddress(h_evt, b"EvtClose\0".as_ptr());
            let h_k32 = LoadLibraryA(b"kernel32.dll\0".as_ptr());
            let p_gle = if !h_k32.is_null() {
                GetProcAddress(h_k32, b"GetLastError\0".as_ptr())
            } else {
                std::ptr::null()
            };
            let mut res = (false, "EvtQuery symbol missing".to_string());
            if !p_query.is_null() && !p_close.is_null() {
                let evt_query: FnEvtQuery = std::mem::transmute(p_query);
                let evt_close: FnEvtClose = std::mem::transmute(p_close);
                let channel: Vec<u16> = "Security\0".encode_utf16().collect();
                let query: Vec<u16> = "*[System[(EventID=4768 or EventID=4769)]]\0".encode_utf16().collect();
                // EvtQueryChannelPath = 0x1
                let h_res = evt_query(std::ptr::null_mut(), channel.as_ptr(), query.as_ptr(), 0x1);
                if !h_res.is_null() {
                    let _ = evt_close(h_res);
                    res = (true, "Security log Event IDs 4768/4769 readable".to_string());
                } else {
                    let err = if !p_gle.is_null() {
                        let gle: FnGetLastError = std::mem::transmute(p_gle);
                        gle()
                    } else {
                        0
                    };
                    res = (false, format!("Security log requires elevation/EventLogReaders (Win32 err={})", err));
                }
            }
            if !h_k32.is_null() {
                let _ = FreeLibrary(h_k32);
            }
            let _ = FreeLibrary(h_evt);
            res
        }
    }

    fn count_wdac_active_policies() -> usize {
        let dir = Path::new(r"C:\Windows\System32\CodeIntegrity\CiPolicies\Active");
        match std::fs::read_dir(dir) {
            Ok(entries) => entries.filter_map(|e| e.ok()).count(),
            Err(_) => 0,
        }
    }

    pub fn probe_ebpfapi_dll() -> bool {
        unsafe {
            let h_ebpf = LoadLibraryA(b"ebpfapi.dll\0".as_ptr());
            let present = !h_ebpf.is_null();
            if present {
                let _ = FreeLibrary(h_ebpf);
            }
            present
        }
    }

    pub fn probe_etw_advapi32() -> bool {
        unsafe {
            let h_adv = LoadLibraryA(b"advapi32.dll\0".as_ptr());
            if h_adv.is_null() {
                return false;
            }
            let p_reg = GetProcAddress(h_adv, b"EventRegister\0".as_ptr());
            let p_open = GetProcAddress(h_adv, b"OpenTraceW\0".as_ptr());
            let ok = !p_reg.is_null() && !p_open.is_null();
            let _ = FreeLibrary(h_adv);
            ok
        }
    }

    pub fn probe_tpm_verification() -> TpmVerificationProbe {
        let mut tbs_loaded = false;
        let mut tbs_submit_ok = false;
        let mut tbs_rc = u32::MAX;
        let mut tbs_resp_bytes = 0usize;
        let mut wbcl_ok = false;
        let mut wbcl_bytes = 0usize;
        let mut wbcl_sha256: Option<String> = None;

        unsafe {
            let h_tbs = LoadLibraryA(b"tbs.dll\0".as_ptr());
            if !h_tbs.is_null() {
                tbs_loaded = true;
                type FnTbsiContextCreate =
                    unsafe extern "system" fn(*const TbsContextParams2, *mut u32) -> u32;
                type FnTbsipContextClose = unsafe extern "system" fn(u32) -> u32;
                type FnTbsipSubmitCommand =
                    unsafe extern "system" fn(u32, u32, u32, *const u8, u32, *mut u8, *mut u32) -> u32;
                type FnTbsiGetTcgLog = unsafe extern "system" fn(u32, *mut u8, *mut u32) -> u32;

                let p_create = GetProcAddress(h_tbs, b"Tbsi_Context_Create\0".as_ptr());
                let p_close = GetProcAddress(h_tbs, b"Tbsip_Context_Close\0".as_ptr());
                let p_submit = GetProcAddress(h_tbs, b"Tbsip_Submit_Command\0".as_ptr());
                let p_tcg = GetProcAddress(h_tbs, b"Tbsi_Get_TCG_Log\0".as_ptr());

                if !p_create.is_null() && !p_close.is_null() {
                    let create_fn: FnTbsiContextCreate = std::mem::transmute(p_create);
                    let close_fn: FnTbsipContextClose = std::mem::transmute(p_close);
                    let params = TbsContextParams2 {
                        version: 2,
                        flags: 0x0000_0004,
                    };
                    let mut handle: u32 = 0;
                    if create_fn(&params, &mut handle) == 0 {
                        // 1. Tbsip_Submit_Command: TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES=6, TPM_PT_MANUFACTURER=0x105, count=1)
                        if !p_submit.is_null() {
                            let submit_fn: FnTbsipSubmitCommand = std::mem::transmute(p_submit);
                            let cmd: [u8; 22] = [
                                0x80, 0x01, // TPM_ST_NO_SESSIONS
                                0x00, 0x00, 0x00, 0x16, // commandSize = 22
                                0x00, 0x00, 0x01, 0x7A, // TPM_CC_GetCapability
                                0x00, 0x00, 0x00, 0x06, // TPM_CAP_TPM_PROPERTIES
                                0x00, 0x00, 0x01, 0x05, // TPM_PT_MANUFACTURER
                                0x00, 0x00, 0x00, 0x01, // propertyCount = 1
                            ];
                            let mut resp = [0u8; 256];
                            let mut resp_len: u32 = resp.len() as u32;
                            // locality = 0 (TBS_COMMAND_LOCALITY_ZERO), priority = 200 (TBS_COMMAND_PRIORITY_NORMAL)
                            let rc = submit_fn(
                                handle,
                                0,
                                200,
                                cmd.as_ptr(),
                                cmd.len() as u32,
                                resp.as_mut_ptr(),
                                &mut resp_len,
                            );
                            tbs_rc = rc;
                            if rc == 0 && resp_len >= 10 {
                                tbs_submit_ok = true;
                                tbs_resp_bytes = resp_len as usize;
                            }
                        }

                        // 2. Tbsi_Get_TCG_Log: Live Measured Boot WBCL
                        if !p_tcg.is_null() {
                            let tcg_fn: FnTbsiGetTcgLog = std::mem::transmute(p_tcg);
                            let mut log_len: u32 = 0;
                            let _ = tcg_fn(handle, std::ptr::null_mut(), &mut log_len);
                            if log_len > 0 && log_len < 16 * 1024 * 1024 {
                                let mut buf = vec![0u8; log_len as usize];
                                if tcg_fn(handle, buf.as_mut_ptr(), &mut log_len) == 0 {
                                    wbcl_ok = true;
                                    wbcl_bytes = log_len as usize;
                                    let mut hasher = Sha256::new();
                                    hasher.update(&buf[..wbcl_bytes]);
                                    wbcl_sha256 = Some(hex::encode(hasher.finalize()));
                                }
                            }
                        }

                        let _ = close_fn(handle);
                    }
                }
                let _ = FreeLibrary(h_tbs);
            }
        }

        let mut ncrypt_loaded = false;
        let mut ncrypt_create_claim_export = false;
        let mut ncrypt_verify_claim_export = false;
        let mut pcp_provider_opened = false;

        unsafe {
            let h_ncrypt = LoadLibraryA(b"ncrypt.dll\0".as_ptr());
            if !h_ncrypt.is_null() {
                ncrypt_loaded = true;
                ncrypt_create_claim_export =
                    !GetProcAddress(h_ncrypt, b"NCryptCreateClaim\0".as_ptr()).is_null();
                ncrypt_verify_claim_export =
                    !GetProcAddress(h_ncrypt, b"NCryptVerifyClaim\0".as_ptr()).is_null();
                let _ = FreeLibrary(h_ncrypt);
            }

            use windows::core::PCWSTR;
            use windows::Win32::Security::Cryptography::{
                NCryptFreeObject, NCryptOpenStorageProvider, MS_PLATFORM_CRYPTO_PROVIDER,
                NCRYPT_PROV_HANDLE,
            };
            let mut prov = NCRYPT_PROV_HANDLE::default();
            if NCryptOpenStorageProvider(&mut prov, PCWSTR(MS_PLATFORM_CRYPTO_PROVIDER.as_ptr()), 0)
                .is_ok()
            {
                pcp_provider_opened = true;
                let _ = NCryptFreeObject(prov);
            }
        }

        TpmVerificationProbe {
            tbs_loaded,
            tbs_submit_command_ok: tbs_submit_ok,
            tbs_tpm2_get_capability_rc: tbs_rc,
            tbs_tpm2_response_bytes: tbs_resp_bytes,
            wbcl_tcg_log_ok: wbcl_ok,
            wbcl_bytes,
            wbcl_sha256,
            ncrypt_loaded,
            ncrypt_create_claim_export,
            ncrypt_verify_claim_export,
            pcp_provider_opened,
        }
    }

    pub fn probe_ai_governance() -> AiGovernanceProbe {
        unsafe {
            let h_dml = LoadLibraryA(b"DirectML.dll\0".as_ptr());
            let directml_dll_present = !h_dml.is_null();
            let directml_create_device_export = if directml_dll_present {
                !GetProcAddress(h_dml, b"DMLCreateDevice\0".as_ptr()).is_null()
            } else {
                false
            };
            if !h_dml.is_null() {
                let _ = FreeLibrary(h_dml);
            }

            let h_ort = LoadLibraryA(b"onnxruntime.dll\0".as_ptr());
            let onnxruntime_dll_present = !h_ort.is_null();
            if !h_ort.is_null() {
                let _ = FreeLibrary(h_ort);
            }

            // PF_VIRT_FIRMWARE_ENABLED = 21, PF_AVX2_INSTRUCTIONS_AVAILABLE = 40
            let virt_firmware_enabled = IsProcessorFeaturePresent(21) != 0;
            let avx2_instructions_available = IsProcessorFeaturePresent(40) != 0;

            let h_vbs = LoadLibraryA(b"vertdll.dll\0".as_ptr());
            let vbs_enclave_host_dll_present = !h_vbs.is_null();
            if !h_vbs.is_null() {
                let _ = FreeLibrary(h_vbs);
            }

            let dxgi_primary_adapter = probe_dxgi_adapter_name();
            let (wldp_dll_present, wldp_lockdown_mode, wldp_dynamic_code_policy_enabled) =
                probe_wldp_policy();

            AiGovernanceProbe {
                directml_dll_present,
                directml_create_device_export,
                onnxruntime_dll_present,
                virt_firmware_enabled,
                vbs_enclave_host_dll_present,
                avx2_instructions_available,
                dxgi_primary_adapter,
                wldp_dll_present,
                wldp_lockdown_mode,
                wldp_dynamic_code_policy_enabled,
            }
        }
    }

    fn probe_wldp_policy() -> (bool, Option<u32>, Option<bool>) {
        unsafe {
            let h_wldp = LoadLibraryA(b"wldp.dll\0".as_ptr());
            if h_wldp.is_null() {
                return (false, None, None);
            }
            type FnLockdownMode = unsafe extern "system" fn(*mut u32) -> i32;
            type FnDynCode = unsafe extern "system" fn(*mut i32) -> i32;

            let p_mode = GetProcAddress(h_wldp, b"WldpQueryWindowsLockdownMode\0".as_ptr());
            let p_dyn = GetProcAddress(h_wldp, b"WldpIsDynamicCodePolicyEnabled\0".as_ptr());

            let mut mode_out: Option<u32> = None;
            if !p_mode.is_null() {
                let f: FnLockdownMode = std::mem::transmute(p_mode);
                let mut m: u32 = 0;
                if f(&mut m) == 0 {
                    mode_out = Some(m);
                }
            }

            let mut dyn_out: Option<bool> = None;
            if !p_dyn.is_null() {
                let f: FnDynCode = std::mem::transmute(p_dyn);
                let mut enabled: i32 = 0;
                if f(&mut enabled) == 0 {
                    dyn_out = Some(enabled != 0);
                }
            }

            let _ = FreeLibrary(h_wldp);
            (true, mode_out, dyn_out)
        }
    }

    fn probe_dxgi_adapter_name() -> Option<String> {
        unsafe {
            let h_dxgi = LoadLibraryA(b"dxgi.dll\0".as_ptr());
            if h_dxgi.is_null() {
                return None;
            }
            let p_create = GetProcAddress(h_dxgi, b"CreateDXGIFactory1\0".as_ptr());
            if p_create.is_null() {
                let _ = FreeLibrary(h_dxgi);
                return None;
            }
            // IID_IDXGIFactory1 = {770aae78-f26f-4dba-a829-253c83d1b387}
            #[repr(C)]
            struct Guid {
                data1: u32,
                data2: u16,
                data3: u16,
                data4: [u8; 8],
            }
            let iid = Guid {
                data1: 0x770aae78,
                data2: 0xf26f,
                data3: 0x4dba,
                data4: [0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87],
            };
            type FnCreateFactory = unsafe extern "system" fn(*const Guid, *mut *mut c_void) -> i32;
            let create_fn: FnCreateFactory = std::mem::transmute(p_create);
            let mut factory: *mut c_void = std::ptr::null_mut();
            let hr = create_fn(&iid, &mut factory);
            if hr != 0 || factory.is_null() {
                let _ = FreeLibrary(h_dxgi);
                return None;
            }
            // IDXGIFactory1 vtable: 0=QI, 1=AddRef, 2=Release, ..., 12=EnumAdapters1
            let vtbl = *(factory as *const *const *const c_void);
            type FnEnumAdapters1 = unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32;
            type FnRelease = unsafe extern "system" fn(*mut c_void) -> u32;
            let enum_adapters1: FnEnumAdapters1 = std::mem::transmute(*vtbl.add(12));
            let release_factory: FnRelease = std::mem::transmute(*vtbl.add(2));

            let mut adapter: *mut c_void = std::ptr::null_mut();
            let mut out_name: Option<String> = None;
            if enum_adapters1(factory, 0, &mut adapter) == 0 && !adapter.is_null() {
                let a_vtbl = *(adapter as *const *const *const c_void);
                // IDXGIAdapter1 vtable: 2=Release, 10=GetDesc1
                #[repr(C)]
                struct DxgiAdapterDesc1 {
                    description: [u16; 128],
                    vendor_id: u32,
                    device_id: u32,
                    subsys_id: u32,
                    revision: u32,
                    dedicated_video_memory: usize,
                    dedicated_system_memory: usize,
                    shared_system_memory: usize,
                    adapter_luid: [u32; 2],
                    flags: u32,
                }
                type FnGetDesc1 = unsafe extern "system" fn(*mut c_void, *mut DxgiAdapterDesc1) -> i32;
                let get_desc1: FnGetDesc1 = std::mem::transmute(*a_vtbl.add(10));
                let release_adapter: FnRelease = std::mem::transmute(*a_vtbl.add(2));
                let mut desc: DxgiAdapterDesc1 = std::mem::zeroed();
                if get_desc1(adapter, &mut desc) == 0 {
                    let len = desc.description.iter().position(|&c| c == 0).unwrap_or(128);
                    let name = String::from_utf16_lossy(&desc.description[..len]);
                    out_name = Some(format!(
                        "{} (PCI\\VEN_{:04X}&DEV_{:04X})",
                        name, desc.vendor_id, desc.device_id
                    ));
                }
                let _ = release_adapter(adapter);
            }
            let _ = release_factory(factory);
            let _ = FreeLibrary(h_dxgi);
            out_name
        }
    }
}

pub fn collect_latent_windows_apis(target_path: Option<&Path>) -> LatentWindowsApisReport {
    let motw = target_path.map(read_ntfs_motw);

    #[cfg(windows)]
    {
        LatentWindowsApisReport {
            schema: "veklom.latent_windows_apis.v1".to_string(),
            asset_intelligence: win_probes::probe_asset_intelligence(),
            operational_truth: win_probes::probe_operational_truth(),
            provenance: ProvenanceApiProbe {
                etw_advapi32_symbols_ok: win_probes::probe_etw_advapi32(),
                ebpfapi_dll_present: win_probes::probe_ebpfapi_dll(),
                ebpf_target_mode: "Native_PREVAIL_bpf2c_sys".to_string(),
                motw,
            },
            tpm_verification: win_probes::probe_tpm_verification(),
            ai_governance: win_probes::probe_ai_governance(),
        }
    }

    #[cfg(not(windows))]
    {
        LatentWindowsApisReport {
            schema: "veklom.latent_windows_apis.v1".to_string(),
            asset_intelligence: AssetIntelligenceProbe {
                logical_processors: 0,
                page_size_bytes: 0,
                total_phys_gb: 0.0,
                avail_phys_gb: 0.0,
                memory_load_pct: 0,
            },
            operational_truth: OperationalTruthProbe {
                current_pid: 0,
                qpc_frequency_hz: 0,
                qpc_counter: 0,
                tcp_ipv4_entries: 0,
                tcp_listening_ports: 0,
                tcp_established_sockets: 0,
                kerberos_4768_4769_weli_accessible: false,
                kerberos_weli_detail: "non-windows".to_string(),
                wdac_active_policies_count: 0,
            },
            provenance: ProvenanceApiProbe {
                etw_advapi32_symbols_ok: false,
                ebpfapi_dll_present: false,
                ebpf_target_mode: "Native_PREVAIL_bpf2c_sys".to_string(),
                motw,
            },
            tpm_verification: TpmVerificationProbe {
                tbs_loaded: false,
                tbs_submit_command_ok: false,
                tbs_tpm2_get_capability_rc: u32::MAX,
                tbs_tpm2_response_bytes: 0,
                wbcl_tcg_log_ok: false,
                wbcl_bytes: 0,
                wbcl_sha256: None,
                ncrypt_loaded: false,
                ncrypt_create_claim_export: false,
                ncrypt_verify_claim_export: false,
                pcp_provider_opened: false,
            },
            ai_governance: AiGovernanceProbe {
                directml_dll_present: false,
                directml_create_device_export: false,
                onnxruntime_dll_present: false,
                virt_firmware_enabled: false,
                vbs_enclave_host_dll_present: false,
                avx2_instructions_available: false,
                dxgi_primary_adapter: None,
                wldp_dll_present: false,
                wldp_lockdown_mode: None,
                wldp_dynamic_code_policy_enabled: None,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn parses_motw_zone_identifier_and_flags_internet_zone() {
        let sample = "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://example.com/\r\nHostUrl=https://cdn.example.com/payload.exe\r\n";
        let parsed = parse_zone_identifier_ini("C:\\temp\\payload.exe", sample);
        assert!(parsed.ads_present);
        assert_eq!(parsed.zone_id, Some(3));
        assert_eq!(parsed.zone_label, "Internet");
        assert!(parsed.untrusted_external);
        assert_eq!(parsed.referrer_url.as_deref(), Some("https://example.com/"));
    }

    #[cfg(windows)]
    #[test]
    fn live_windows_latent_apis_and_real_ntfs_motw_ads() {
        let tmp_dir = std::env::temp_dir();
        let test_file = tmp_dir.join(format!("veklom_motw_test_{}.txt", std::process::id()));
        let ads_file = format!("{}:Zone.Identifier", test_file.display());

        fs::write(&test_file, b"clean payload").expect("write test file");
        fs::write(&ads_file, b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://untrusted.test/bin\r\n")
            .expect("write Zone.Identifier ADS");

        let report = collect_latent_windows_apis(Some(&test_file));
        let _ = fs::remove_file(&test_file);

        assert!(report.asset_intelligence.logical_processors >= 1);
        assert!(report.operational_truth.qpc_frequency_hz > 0);
        assert!(report.provenance.etw_advapi32_symbols_ok);

        let motw = report.provenance.motw.expect("motw present");
        assert!(motw.ads_present);
        assert_eq!(motw.zone_id, Some(3));
        assert!(motw.untrusted_external);

        assert!(report.tpm_verification.ncrypt_loaded);
        assert!(report.tpm_verification.ncrypt_create_claim_export);
        assert!(report.tpm_verification.ncrypt_verify_claim_export);
        assert!(report.tpm_verification.tbs_loaded);
        assert!(report.tpm_verification.tbs_submit_command_ok);
        assert!(report.tpm_verification.wbcl_tcg_log_ok);
        assert!(report.tpm_verification.wbcl_bytes > 0);
    }
}
