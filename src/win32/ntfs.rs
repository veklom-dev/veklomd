use serde::Serialize;
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
pub struct NtfsFileIdentity {
    pub volume_serial: u64,
    pub file_id_hex: String,
    pub available: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct UsnJournalStatus {
    pub volume: String,
    pub available: bool,
    pub journal_id: Option<u64>,
    pub first_usn: Option<i64>,
    pub next_usn: Option<i64>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TpmCngStatus {
    pub provider_available: bool,
    pub provider_name: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UnprivilegedUsnProbe {
    pub volume: String,
    pub available: bool,
    pub journal_id: Option<u64>,
    pub next_usn: Option<i64>,
    pub records_read: usize,
    pub resolved_paths: Vec<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileAuthorityInfo {
    pub owner_sid: String,
    pub owner_account: String,
    pub dacl_present: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct TpmCheckpointSignature {
    pub signed: bool,
    pub key_name: String,
    pub algorithm: String,
    pub state_root_hex: String,
    pub signature_hex: Option<String>,
    pub detail: String,
}

#[cfg(windows)]
pub fn get_ntfs_file_id(path: &Path) -> NtfsFileIdentity {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FileIdInfo, GetFileInformationByHandleEx, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_ID_INFO, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        // dwDesiredAccess = 0 (metadata query only; succeeds without read-data permission)
        let handle = match CreateFileW(
            PCWSTR(wide.as_ptr()),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            None,
        ) {
            Ok(h) => h,
            Err(_) => {
                return NtfsFileIdentity {
                    volume_serial: 0,
                    file_id_hex: String::new(),
                    available: false,
                };
            }
        };

        let mut info = FILE_ID_INFO::default();
        let res = GetFileInformationByHandleEx(
            handle,
            FileIdInfo,
            &mut info as *mut FILE_ID_INFO as *mut c_void,
            std::mem::size_of::<FILE_ID_INFO>() as u32,
        );
        let _ = CloseHandle(handle);

        if res.is_ok() {
            let id_hex = hex::encode(info.FileId.Identifier);
            NtfsFileIdentity {
                volume_serial: info.VolumeSerialNumber,
                file_id_hex: id_hex,
                available: true,
            }
        } else {
            NtfsFileIdentity {
                volume_serial: 0,
                file_id_hex: String::new(),
                available: false,
            }
        }
    }
}

#[cfg(not(windows))]
pub fn get_ntfs_file_id(_path: &Path) -> NtfsFileIdentity {
    NtfsFileIdentity {
        volume_serial: 0,
        file_id_hex: String::new(),
        available: false,
    }
}

#[cfg(windows)]
pub fn get_file_owner_sid(path: &Path) -> String {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let mut owner_sid = PSID::default();
        let mut sd = PSECURITY_DESCRIPTOR::default();

        let status = GetNamedSecurityInfoW(
            PCWSTR(wide.as_ptr()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner_sid),
            None,
            None,
            None,
            &mut sd,
        );

        if status.0 != 0 || owner_sid.0.is_null() {
            if !sd.0.is_null() {
                let _ = LocalFree(HLOCAL(sd.0));
            }
            return "UNAVAILABLE".to_string();
        }

        let mut sid_pwstr = PWSTR::null();
        let result = if ConvertSidToStringSidW(owner_sid, &mut sid_pwstr).is_ok()
            && !sid_pwstr.0.is_null()
        {
            let s = sid_pwstr
                .to_string()
                .unwrap_or_else(|_| "UNAVAILABLE".to_string());
            let _ = LocalFree(HLOCAL(sid_pwstr.0 as *mut _));
            s
        } else {
            "UNAVAILABLE".to_string()
        };

        if !sd.0.is_null() {
            let _ = LocalFree(HLOCAL(sd.0));
        }
        result
    }
}

#[cfg(not(windows))]
pub fn get_file_owner_sid(_path: &Path) -> String {
    "UNAVAILABLE".to_string()
}

/// Probes the NTFS USN Change Journal on a volume (e.g. `\\.\C:`) unprivileged.
#[cfg(windows)]
pub fn probe_usn_journal(volume_letter: char) -> UsnJournalStatus {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows::Win32::System::IO::DeviceIoControl;
    use windows::Win32::System::Ioctl::{FSCTL_QUERY_USN_JOURNAL, USN_JOURNAL_DATA_V0};

    let vol_path = format!("\\\\.\\{}:", volume_letter);
    let wide: Vec<u16> = std::ffi::OsStr::new(&vol_path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        // Open volume handle with 0 access first (unprivileged query), or FILE_READ_ATTRIBUTES
        let handle = match CreateFileW(
            PCWSTR(wide.as_ptr()),
            0x0000_0080, // FILE_READ_ATTRIBUTES
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        ) {
            Ok(h) => h,
            Err(e) => {
                return UsnJournalStatus {
                    volume: vol_path,
                    available: false,
                    journal_id: None,
                    first_usn: None,
                    next_usn: None,
                    detail: format!(
                        "Volume handle open requires elevated or unprivileged FSCTL_READ_UNPRIVILEGED_USN_JOURNAL access: {}",
                        e
                    ),
                };
            }
        };

        let mut journal_data = USN_JOURNAL_DATA_V0::default();
        let mut bytes_returned: u32 = 0;
        let res = DeviceIoControl(
            handle,
            FSCTL_QUERY_USN_JOURNAL,
            None,
            0,
            Some(&mut journal_data as *mut USN_JOURNAL_DATA_V0 as *mut c_void),
            std::mem::size_of::<USN_JOURNAL_DATA_V0>() as u32,
            Some(&mut bytes_returned),
            None,
        );
        let _ = CloseHandle(handle);

        match res {
            Ok(_) => UsnJournalStatus {
                volume: vol_path,
                available: true,
                journal_id: Some(journal_data.UsnJournalID),
                first_usn: Some(journal_data.FirstUsn),
                next_usn: Some(journal_data.NextUsn),
                detail: "NTFS USN Change Journal active and queryable".to_string(),
            },
            Err(e) => UsnJournalStatus {
                volume: vol_path,
                available: false,
                journal_id: None,
                first_usn: None,
                next_usn: None,
                detail: format!("FSCTL_QUERY_USN_JOURNAL returned: {}", e),
            },
        }
    }
}

#[cfg(not(windows))]
pub fn probe_usn_journal(volume_letter: char) -> UsnJournalStatus {
    UsnJournalStatus {
        volume: format!("{}:", volume_letter),
        available: false,
        journal_id: None,
        first_usn: None,
        next_usn: None,
        detail: "Non-Windows platform".to_string(),
    }
}

/// Probes Windows CNG Microsoft Platform Crypto Provider (PCPKsp.dll) for real TPM 2.0 availability.
#[cfg(windows)]
pub fn probe_tpm_cng() -> TpmCngStatus {
    use windows::Win32::Security::Cryptography::{
        NCryptFreeObject, NCryptOpenStorageProvider, MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_PROV_HANDLE,
    };

    unsafe {
        let mut prov = NCRYPT_PROV_HANDLE::default();
        let res = NCryptOpenStorageProvider(&mut prov, MS_PLATFORM_CRYPTO_PROVIDER, 0);
        match res {
            Ok(_) => {
                let _ = NCryptFreeObject(prov);
                TpmCngStatus {
                    provider_available: true,
                    provider_name: "Microsoft Platform Crypto Provider".to_string(),
                    detail: "TPM 2.0 CNG Key Storage Provider opened successfully (hardware-backed keys ready)".to_string(),
                }
            }
            Err(e) => TpmCngStatus {
                provider_available: false,
                provider_name: "Microsoft Platform Crypto Provider".to_string(),
                detail: format!("CNG Platform Crypto Provider unavailable: {}", e),
            },
        }
    }
}

#[cfg(not(windows))]
pub fn probe_tpm_cng() -> TpmCngStatus {
    TpmCngStatus {
        provider_available: false,
        provider_name: "Microsoft Platform Crypto Provider".to_string(),
        detail: "Non-Windows platform".to_string(),
    }
}

/// Queries CAPI authority info: Owner SID, resolved `DOMAIN\User` account via `LookupAccountSidW`,
/// and whether a DACL is present on the file's security descriptor.
#[cfg(windows)]
pub fn get_file_authority(path: &Path) -> FileAuthorityInfo {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows::Win32::Security::{
        LookupAccountSidW, ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, SID_NAME_USE,
    };

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let mut owner_sid = PSID::default();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sd = PSECURITY_DESCRIPTOR::default();

        let status = GetNamedSecurityInfoW(
            PCWSTR(wide.as_ptr()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut owner_sid),
            None,
            Some(&mut dacl),
            None,
            &mut sd,
        );

        if status.0 != 0 || owner_sid.0.is_null() {
            if !sd.0.is_null() {
                let _ = LocalFree(HLOCAL(sd.0));
            }
            return FileAuthorityInfo {
                owner_sid: "UNAVAILABLE".to_string(),
                owner_account: "UNAVAILABLE".to_string(),
                dacl_present: false,
            };
        }

        let mut sid_pwstr = PWSTR::null();
        let sid_str = if ConvertSidToStringSidW(owner_sid, &mut sid_pwstr).is_ok()
            && !sid_pwstr.0.is_null()
        {
            let s = sid_pwstr
                .to_string()
                .unwrap_or_else(|_| "UNAVAILABLE".to_string());
            let _ = LocalFree(HLOCAL(sid_pwstr.0 as *mut _));
            s
        } else {
            "UNAVAILABLE".to_string()
        };

        let mut name_buf = [0u16; 256];
        let mut dom_buf = [0u16; 256];
        let mut name_len = name_buf.len() as u32;
        let mut dom_len = dom_buf.len() as u32;
        let mut use_type = SID_NAME_USE::default();

        let account = if LookupAccountSidW(
            PCWSTR::null(),
            owner_sid,
            PWSTR(name_buf.as_mut_ptr()),
            &mut name_len,
            PWSTR(dom_buf.as_mut_ptr()),
            &mut dom_len,
            &mut use_type,
        )
        .is_ok()
        {
            let dom = String::from_utf16_lossy(&dom_buf[..dom_len as usize]);
            let usr = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            if dom.is_empty() {
                usr
            } else {
                format!("{}\\{}", dom, usr)
            }
        } else {
            "UNRESOLVED".to_string()
        };

        let dacl_present = !dacl.is_null();
        if !sd.0.is_null() {
            let _ = LocalFree(HLOCAL(sd.0));
        }
        FileAuthorityInfo {
            owner_sid: sid_str,
            owner_account: account,
            dacl_present,
        }
    }
}

#[cfg(not(windows))]
pub fn get_file_authority(_path: &Path) -> FileAuthorityInfo {
    FileAuthorityInfo {
        owner_sid: "UNAVAILABLE".to_string(),
        owner_account: "UNAVAILABLE".to_string(),
        dacl_present: false,
    }
}

/// Probes `FSCTL_QUERY_USN_JOURNAL` + `FSCTL_READ_UNPRIVILEGED_USN_JOURNAL` (READ_USN_JOURNAL_DATA_V0)
/// unprivileged via a root directory handle (`C:\` with `FILE_FLAG_BACKUP_SEMANTICS`), coalesces
/// unique `FileReferenceNumber`s per poll cycle, and resolves them back to live paths via
/// `OpenFileById` + `GetFinalPathNameByHandleW`.
pub fn read_unprivileged_usn_probe(volume_letter: char, start_usn: i64) -> UnprivilegedUsnProbe {
    read_unprivileged_usn_delta(volume_letter, start_usn, 10)
}

#[cfg(windows)]
pub fn read_unprivileged_usn_delta(
    volume_letter: char,
    start_usn: i64,
    max_resolve: usize,
) -> UnprivilegedUsnProbe {
    use std::collections::HashSet;
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, GetFinalPathNameByHandleW, OpenFileById, FileIdType, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_ID_DESCRIPTOR, FILE_ID_DESCRIPTOR_0, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, GETFINALPATHNAMEBYHANDLE_FLAGS, OPEN_EXISTING,
    };
    use windows::Win32::System::IO::DeviceIoControl;
    use windows::Win32::System::Ioctl::{
        FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_UNPRIVILEGED_USN_JOURNAL, READ_USN_JOURNAL_DATA_V0,
        USN_JOURNAL_DATA_V0,
    };

    let root_dir = format!("{}:\\", volume_letter);
    let wide: Vec<u16> = std::ffi::OsStr::new(&root_dir)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        // FILE_LIST_DIRECTORY (0x1) | FILE_READ_ATTRIBUTES (0x80) on `C:\` works unprivileged
        let handle = match CreateFileW(
            PCWSTR(wide.as_ptr()),
            0x0000_0081,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            None,
        ) {
            Ok(h) => h,
            Err(e) => {
                return UnprivilegedUsnProbe {
                    volume: root_dir.clone(),
                    available: false,
                    journal_id: None,
                    next_usn: None,
                    records_read: 0,
                    resolved_paths: Vec::new(),
                    detail: format!("CreateFileW({}) failed: {}", root_dir, e),
                };
            }
        };

        let mut jdata = USN_JOURNAL_DATA_V0::default();
        let mut bytes_q: u32 = 0;
        let q_res = DeviceIoControl(
            handle,
            FSCTL_QUERY_USN_JOURNAL,
            None,
            0,
            Some(&mut jdata as *mut USN_JOURNAL_DATA_V0 as *mut c_void),
            std::mem::size_of::<USN_JOURNAL_DATA_V0>() as u32,
            Some(&mut bytes_q),
            None,
        );

        let (journal_id, effective_start) = match q_res {
            Ok(_) => {
                // StartUsn MUST be 0, FirstUsn, NextUsn, or a prior valid USN boundary
                // Pass start_usn == -1 to anchor cleanly at current NextUsn (for live tailing)
                let s = if start_usn < 0 {
                    jdata.NextUsn
                } else if start_usn > 0 {
                    start_usn
                } else {
                    jdata.FirstUsn
                };
                (jdata.UsnJournalID, s)
            }
            Err(e) => {
                let _ = CloseHandle(handle);
                return UnprivilegedUsnProbe {
                    volume: root_dir.clone(),
                    available: false,
                    journal_id: None,
                    next_usn: None,
                    records_read: 0,
                    resolved_paths: Vec::new(),
                    detail: format!("FSCTL_QUERY_USN_JOURNAL on {} returned: {}", root_dir, e),
                };
            }
        };

        let read_data = READ_USN_JOURNAL_DATA_V0 {
            StartUsn: effective_start,
            ReasonMask: 0xFFFF_FFFF,
            ReturnOnlyOnClose: 0,
            Timeout: 0,
            BytesToWaitFor: 0,
            UsnJournalID: journal_id,
        };

        let mut out_buf = vec![0u8; 64 * 1024];
        let mut bytes_returned: u32 = 0;

        let res = DeviceIoControl(
            handle,
            FSCTL_READ_UNPRIVILEGED_USN_JOURNAL,
            Some(&read_data as *const READ_USN_JOURNAL_DATA_V0 as *const c_void),
            std::mem::size_of::<READ_USN_JOURNAL_DATA_V0>() as u32,
            Some(out_buf.as_mut_ptr() as *mut c_void),
            out_buf.len() as u32,
            Some(&mut bytes_returned),
            None,
        );

        let mut resolved_paths: Vec<String> = Vec::new();
        let mut seen_frns: HashSet<i64> = HashSet::new();
        let probe = match res {
            Ok(_) if bytes_returned >= 8 => {
                let next_usn = i64::from_le_bytes(out_buf[0..8].try_into().unwrap_or([0; 8]));
                let mut offset = 8usize;
                let mut records = 0usize;
                let total = bytes_returned as usize;
                while offset + 16 <= total {
                    let rec_len = u32::from_le_bytes(
                        out_buf[offset..offset + 4].try_into().unwrap_or([0; 4]),
                    ) as usize;
                    if rec_len == 0 || offset + rec_len > total {
                        break;
                    }
                    let major_ver = u16::from_le_bytes(
                        out_buf[offset + 4..offset + 6].try_into().unwrap_or([0; 2]),
                    );
                    if major_ver == 2 && resolved_paths.len() < max_resolve && offset + 16 <= total {
                        let frn = i64::from_le_bytes(
                            out_buf[offset + 8..offset + 16]
                                .try_into()
                                .unwrap_or([0; 8]),
                        );
                        // Coalesce burst temp-file churn per FileReferenceNumber
                        if seen_frns.insert(frn) {
                            let desc = FILE_ID_DESCRIPTOR {
                                dwSize: std::mem::size_of::<FILE_ID_DESCRIPTOR>() as u32,
                                Type: FileIdType,
                                Anonymous: FILE_ID_DESCRIPTOR_0 { FileId: frn },
                            };
                            if let Ok(fh) = OpenFileById(
                                handle,
                                &desc,
                                0x0000_0080, // FILE_READ_ATTRIBUTES
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                None,
                                FILE_FLAG_BACKUP_SEMANTICS,
                            ) {
                                let mut pbuf = [0u16; 512];
                                let n = GetFinalPathNameByHandleW(
                                    fh,
                                    &mut pbuf,
                                    GETFINALPATHNAMEBYHANDLE_FLAGS(0),
                                );
                                let _ = CloseHandle(fh);
                                if n > 0 && (n as usize) < pbuf.len() {
                                    let p = String::from_utf16_lossy(&pbuf[..n as usize])
                                        .trim_start_matches("\\\\?\\")
                                        .to_string();
                                    if !resolved_paths.contains(&p) {
                                        resolved_paths.push(p);
                                    }
                                }
                            }
                        }
                    }
                    records += 1;
                    offset += rec_len;
                }
                UnprivilegedUsnProbe {
                    volume: root_dir,
                    available: true,
                    journal_id: Some(journal_id),
                    next_usn: Some(next_usn),
                    records_read: records,
                    resolved_paths,
                    detail: format!(
                        "Unprivileged NTFS USN active (journal_id=0x{:X}, {} records, {} unique FRNs, next_usn={})",
                        journal_id, records, seen_frns.len(), next_usn
                    ),
                }
            }
            Ok(_) => UnprivilegedUsnProbe {
                volume: root_dir,
                available: true,
                journal_id: Some(journal_id),
                next_usn: Some(jdata.NextUsn),
                records_read: 0,
                resolved_paths,
                detail: format!(
                    "Unprivileged NTFS USN active (journal_id=0x{:X}, 0 new records)",
                    journal_id
                ),
            },
            Err(e) => UnprivilegedUsnProbe {
                volume: root_dir,
                available: false,
                journal_id: Some(journal_id),
                next_usn: Some(jdata.NextUsn),
                records_read: 0,
                resolved_paths,
                detail: format!("FSCTL_READ_UNPRIVILEGED_USN_JOURNAL returned: {}", e),
            },
        };

        let _ = CloseHandle(handle);
        probe
    }
}

#[cfg(not(windows))]
pub fn read_unprivileged_usn_delta(
    volume_letter: char,
    _start_usn: i64,
    _max_resolve: usize,
) -> UnprivilegedUsnProbe {
    UnprivilegedUsnProbe {
        volume: format!("{}:\\", volume_letter),
        available: false,
        journal_id: None,
        next_usn: None,
        records_read: 0,
        resolved_paths: Vec::new(),
        detail: "Non-Windows platform".to_string(),
    }
}

/// Signs a 32-byte SHA-256 state root digest using a non-exportable RSA-2048 key inside
/// the local TPM 2.0 via Windows CNG `Microsoft Platform Crypto Provider` (PCPKsp.dll).
#[cfg(windows)]
pub fn sign_state_root_tpm_cng(state_root_hex: &str) -> TpmCheckpointSignature {
    use std::ffi::c_void;
    use windows::core::{w, PCWSTR};
    use windows::Win32::Security::Cryptography::{
        BCRYPT_PKCS1_PADDING_INFO, BCRYPT_RSA_ALGORITHM, BCRYPT_SHA256_ALGORITHM, CERT_KEY_SPEC,
        MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_FLAGS, NCRYPT_KEY_HANDLE, NCRYPT_PAD_PKCS1_FLAG,
        NCRYPT_PROV_HANDLE, NCryptCreatePersistedKey, NCryptFinalizeKey, NCryptFreeObject,
        NCryptOpenKey, NCryptOpenStorageProvider, NCryptSignHash,
    };

    let key_name_str = "VEKLOM_GNOMLEDGER_TPM_RSA";
    let key_name_w = w!("VEKLOM_GNOMLEDGER_TPM_RSA");

    let digest = match hex::decode(state_root_hex) {
        Ok(d) if d.len() == 32 => d,
        _ => {
            return TpmCheckpointSignature {
                signed: false,
                key_name: key_name_str.to_string(),
                algorithm: "RSA-2048-PKCS1-SHA256".to_string(),
                state_root_hex: state_root_hex.to_string(),
                signature_hex: None,
                detail: "State root must be a 64-char (32-byte) hex SHA-256 digest".to_string(),
            };
        }
    };

    unsafe {
        let mut prov = NCRYPT_PROV_HANDLE::default();
        if let Err(e) = NCryptOpenStorageProvider(&mut prov, MS_PLATFORM_CRYPTO_PROVIDER, 0) {
            return TpmCheckpointSignature {
                signed: false,
                key_name: key_name_str.to_string(),
                algorithm: "RSA-2048-PKCS1-SHA256".to_string(),
                state_root_hex: state_root_hex.to_string(),
                signature_hex: None,
                detail: format!("NCryptOpenStorageProvider failed: {}", e),
            };
        }

        let mut key = NCRYPT_KEY_HANDLE::default();
        let open_res = NCryptOpenKey(prov, &mut key, key_name_w, CERT_KEY_SPEC(0), NCRYPT_FLAGS(0));
        if open_res.is_err() {
            // Create non-exportable persisted RSA key in TPM 2.0
            if let Err(e) = NCryptCreatePersistedKey(
                prov,
                &mut key,
                BCRYPT_RSA_ALGORITHM,
                key_name_w,
                CERT_KEY_SPEC(0),
                NCRYPT_FLAGS(0),
            ) {
                let _ = NCryptFreeObject(prov);
                return TpmCheckpointSignature {
                    signed: false,
                    key_name: key_name_str.to_string(),
                    algorithm: "RSA-2048-PKCS1-SHA256".to_string(),
                    state_root_hex: state_root_hex.to_string(),
                    signature_hex: None,
                    detail: format!("NCryptCreatePersistedKey failed: {}", e),
                };
            }
            if let Err(e) = NCryptFinalizeKey(key, NCRYPT_FLAGS(0)) {
                let _ = NCryptFreeObject(key);
                let _ = NCryptFreeObject(prov);
                return TpmCheckpointSignature {
                    signed: false,
                    key_name: key_name_str.to_string(),
                    algorithm: "RSA-2048-PKCS1-SHA256".to_string(),
                    state_root_hex: state_root_hex.to_string(),
                    signature_hex: None,
                    detail: format!("NCryptFinalizeKey failed: {}", e),
                };
            }
        }

        let pad_info = BCRYPT_PKCS1_PADDING_INFO {
            pszAlgId: PCWSTR(BCRYPT_SHA256_ALGORITHM.as_ptr()),
        };

        let mut sig_len: u32 = 0;
        let size_res = NCryptSignHash(
            key,
            Some(&pad_info as *const BCRYPT_PKCS1_PADDING_INFO as *const c_void),
            &digest,
            None,
            &mut sig_len,
            NCRYPT_PAD_PKCS1_FLAG,
        );

        if let Err(e) = size_res {
            let _ = NCryptFreeObject(key);
            let _ = NCryptFreeObject(prov);
            return TpmCheckpointSignature {
                signed: false,
                key_name: key_name_str.to_string(),
                algorithm: "RSA-2048-PKCS1-SHA256".to_string(),
                state_root_hex: state_root_hex.to_string(),
                signature_hex: None,
                detail: format!("NCryptSignHash(size) failed: {}", e),
            };
        }

        let mut sig_buf = vec![0u8; sig_len as usize];
        let sign_res = NCryptSignHash(
            key,
            Some(&pad_info as *const BCRYPT_PKCS1_PADDING_INFO as *const c_void),
            &digest,
            Some(&mut sig_buf),
            &mut sig_len,
            NCRYPT_PAD_PKCS1_FLAG,
        );

        let _ = NCryptFreeObject(key);
        let _ = NCryptFreeObject(prov);

        match sign_res {
            Ok(_) => {
                sig_buf.truncate(sig_len as usize);
                TpmCheckpointSignature {
                    signed: true,
                    key_name: key_name_str.to_string(),
                    algorithm: "RSA-2048-PKCS1-SHA256".to_string(),
                    state_root_hex: state_root_hex.to_string(),
                    signature_hex: Some(hex::encode(sig_buf)),
                    detail: format!(
                        "Signed 32-byte Invariant 5 state root inside hardware TPM 2.0 ({} bytes signature)",
                        sig_len
                    ),
                }
            }
            Err(e) => TpmCheckpointSignature {
                signed: false,
                key_name: key_name_str.to_string(),
                algorithm: "RSA-2048-PKCS1-SHA256".to_string(),
                state_root_hex: state_root_hex.to_string(),
                signature_hex: None,
                detail: format!("NCryptSignHash failed: {}", e),
            },
        }
    }
}

#[cfg(not(windows))]
pub fn sign_state_root_tpm_cng(state_root_hex: &str) -> TpmCheckpointSignature {
    TpmCheckpointSignature {
        signed: false,
        key_name: "VEKLOM_GNOMLEDGER_TPM_RSA".to_string(),
        algorithm: "RSA-2048-PKCS1-SHA256".to_string(),
        state_root_hex: state_root_hex.to_string(),
        signature_hex: None,
        detail: "Non-Windows platform".to_string(),
    }
}
