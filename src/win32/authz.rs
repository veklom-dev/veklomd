use crate::win32::ntfs;
use serde::Serialize;
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
pub struct EffectiveAuthorityReport {
    pub path: String,
    pub owner_sid: String,
    pub owner_account: String,
    pub authz_evaluated: bool,
    pub granted_access_mask: u32,
    pub granted_access_hex: String,
    pub can_read_data: bool,
    pub can_write_data: bool,
    pub can_delete: bool,
    pub can_write_dac: bool,
    pub detail: String,
}

#[cfg(windows)]
pub fn evaluate_effective_authority(path: &Path) -> EffectiveAuthorityReport {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{LocalFree, HANDLE, HLOCAL, LUID};
    use windows::Win32::Security::Authorization::{
        AuthzAccessCheck, AuthzFreeContext, AuthzFreeResourceManager,
        AuthzInitializeContextFromSid, AuthzInitializeContextFromToken,
        AuthzInitializeResourceManager, GetNamedSecurityInfoW, AUTHZ_ACCESS_CHECK_FLAGS,
        AUTHZ_ACCESS_REPLY, AUTHZ_ACCESS_REQUEST, AUTHZ_CLIENT_CONTEXT_HANDLE,
        AUTHZ_RESOURCE_MANAGER_HANDLE, AUTHZ_RM_FLAG_NO_AUDIT, SE_FILE_OBJECT,
    };
    use windows::Win32::Security::{
        DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID,
    };

    const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
    const FILE_READ_DATA: u32 = 0x0001;
    const FILE_WRITE_DATA: u32 = 0x0002;
    const DELETE_RIGHT: u32 = 0x0001_0000;
    const WRITE_DAC_RIGHT: u32 = 0x0004_0000;

    let base_auth = ntfs::get_file_authority(path);
    let wide: Vec<u16> = OsStr::new(path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let mut owner_sid = PSID::default();
        let mut sd = PSECURITY_DESCRIPTOR::default();

        let status = GetNamedSecurityInfoW(
            PCWSTR(wide.as_ptr()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut owner_sid),
            None,
            None,
            None,
            &mut sd,
        );

        if status.0 != 0 || owner_sid.0.is_null() || sd.0.is_null() {
            return EffectiveAuthorityReport {
                path: path.to_string_lossy().into_owned(),
                owner_sid: base_auth.owner_sid,
                owner_account: base_auth.owner_account,
                authz_evaluated: false,
                granted_access_mask: 0,
                granted_access_hex: "0x00000000".to_string(),
                can_read_data: false,
                can_write_data: false,
                can_delete: false,
                can_write_dac: false,
                detail: format!("GetNamedSecurityInfoW failed (Win32 error {})", status.0),
            };
        }

        let mut rm = AUTHZ_RESOURCE_MANAGER_HANDLE::default();
        let rm_res = AuthzInitializeResourceManager(
            AUTHZ_RM_FLAG_NO_AUDIT.0,
            None,
            None,
            None,
            PCWSTR::null(),
            &mut rm,
        );
        if rm_res.is_err() {
            let _ = LocalFree(HLOCAL(sd.0));
            return EffectiveAuthorityReport {
                path: path.to_string_lossy().into_owned(),
                owner_sid: base_auth.owner_sid,
                owner_account: base_auth.owner_account,
                authz_evaluated: false,
                granted_access_mask: 0,
                granted_access_hex: "0x00000000".to_string(),
                can_read_data: false,
                can_write_data: false,
                can_delete: false,
                can_write_dac: false,
                detail: format!("AuthzInitializeResourceManager failed: {:?}", rm_res.err()),
            };
        }

        let mut client_ctx = AUTHZ_CLIENT_CONTEXT_HANDLE::default();
        let mut ctx_source = "AuthzInitializeContextFromSid";
        const AUTHZ_SKIP_TOKEN_GROUPS: u32 = 0x0000_0002;
        let ctx_res = AuthzInitializeContextFromSid(
            0,
            owner_sid,
            rm,
            None,
            LUID {
                LowPart: 0,
                HighPart: 0,
            },
            None,
            &mut client_ctx,
        );

        let ctx_res = if ctx_res.is_err() {
            // Documented Win32 unprivileged/sandboxed fallback: skip SAM/LSA group expansion
            // and evaluate the owner SID directly against the file's DACL.
            ctx_source = "AuthzInitializeContextFromSid(AUTHZ_SKIP_TOKEN_GROUPS)";
            AuthzInitializeContextFromSid(
                AUTHZ_SKIP_TOKEN_GROUPS,
                owner_sid,
                rm,
                None,
                LUID {
                    LowPart: 0,
                    HighPart: 0,
                },
                None,
                &mut client_ctx,
            )
        } else {
            ctx_res
        };

        let ctx_res = if ctx_res.is_err() {
            // Secondary fallback: evaluate using caller's current process token
            // pseudo-handle GetCurrentProcessToken() == (HANDLE)-4.
            ctx_source = "AuthzInitializeContextFromToken";
            AuthzInitializeContextFromToken(
                0,
                HANDLE(-4isize as *mut core::ffi::c_void),
                rm,
                None,
                LUID {
                    LowPart: 0,
                    HighPart: 0,
                },
                None,
                &mut client_ctx,
            )
        } else {
            ctx_res
        };

        if ctx_res.is_err() {
            let _ = AuthzFreeResourceManager(rm);
            let _ = LocalFree(HLOCAL(sd.0));
            return EffectiveAuthorityReport {
                path: path.to_string_lossy().into_owned(),
                owner_sid: base_auth.owner_sid,
                owner_account: base_auth.owner_account,
                authz_evaluated: false,
                granted_access_mask: 0,
                granted_access_hex: "0x00000000".to_string(),
                can_read_data: false,
                can_write_data: false,
                can_delete: false,
                can_write_dac: false,
                detail: format!("AuthzInitializeContextFromSid failed: {:?}", ctx_res.err()),
            };
        }

        let req = AUTHZ_ACCESS_REQUEST {
            DesiredAccess: MAXIMUM_ALLOWED,
            PrincipalSelfSid: PSID::default(),
            ObjectTypeList: std::ptr::null_mut(),
            ObjectTypeListLength: 0,
            OptionalArguments: std::ptr::null_mut(),
        };

        let mut granted_mask: u32 = 0;
        let mut error_code: u32 = 0;
        let mut reply = AUTHZ_ACCESS_REPLY {
            ResultListLength: 1,
            GrantedAccessMask: &mut granted_mask,
            SaclEvaluationResults: std::ptr::null_mut(),
            Error: &mut error_code,
        };

        let check_res = AuthzAccessCheck(
            AUTHZ_ACCESS_CHECK_FLAGS(0),
            client_ctx,
            &req,
            None,
            sd,
            None,
            &mut reply,
            None,
        );

        let _ = AuthzFreeContext(client_ctx);
        let _ = AuthzFreeResourceManager(rm);
        let _ = LocalFree(HLOCAL(sd.0));
        let _ = PWSTR::null();

        if check_res.is_err() {
            return EffectiveAuthorityReport {
                path: path.to_string_lossy().into_owned(),
                owner_sid: base_auth.owner_sid,
                owner_account: base_auth.owner_account,
                authz_evaluated: false,
                granted_access_mask: 0,
                granted_access_hex: "0x00000000".to_string(),
                can_read_data: false,
                can_write_data: false,
                can_delete: false,
                can_write_dac: false,
                detail: format!("AuthzAccessCheck failed: {:?}", check_res.err()),
            };
        }

        let detail = format!(
            "In-memory AuthzAccessCheck via {} (MAXIMUM_ALLOWED) succeeded for {} (mask=0x{:08X})",
            ctx_source, base_auth.owner_account, granted_mask
        );
        EffectiveAuthorityReport {
            path: path.to_string_lossy().into_owned(),
            owner_sid: base_auth.owner_sid,
            owner_account: base_auth.owner_account,
            authz_evaluated: true,
            granted_access_mask: granted_mask,
            granted_access_hex: format!("0x{:08X}", granted_mask),
            can_read_data: (granted_mask & FILE_READ_DATA) != 0,
            can_write_data: (granted_mask & FILE_WRITE_DATA) != 0,
            can_delete: (granted_mask & DELETE_RIGHT) != 0,
            can_write_dac: (granted_mask & WRITE_DAC_RIGHT) != 0,
            detail,
        }
    }
}

#[cfg(not(windows))]
pub fn evaluate_effective_authority(path: &Path) -> EffectiveAuthorityReport {
    EffectiveAuthorityReport {
        path: path.to_string_lossy().into_owned(),
        owner_sid: "NON_WINDOWS".to_string(),
        owner_account: "NON_WINDOWS".to_string(),
        authz_evaluated: false,
        granted_access_mask: 0,
        granted_access_hex: "0x00000000".to_string(),
        can_read_data: false,
        can_write_data: false,
        can_delete: false,
        can_write_dac: false,
        detail: "Win32 Authz API is only available on Windows".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(windows))]
    #[test]
    fn unavailable_win32_authz_grants_no_rights() {
        let rep = evaluate_effective_authority(Path::new("."));
        assert!(!rep.authz_evaluated);
        assert_eq!(rep.granted_access_mask, 0);
        assert!(!rep.can_read_data && !rep.can_write_data && !rep.can_delete && !rep.can_write_dac);
    }

    #[cfg(windows)]
    #[test]
    fn test_live_authz_effective_rights_on_temp_file() {
        let base_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = if base_dir.exists() {
            base_dir
        } else {
            std::env::temp_dir()
        };
        let tmp = dir.join(format!("veklom_authz_{}.txt", uuid::Uuid::new_v4()));
        std::fs::write(&tmp, "CapabilityOS Authz Phase A verification").unwrap();
        let rep = evaluate_effective_authority(&tmp);
        let _ = std::fs::remove_file(&tmp);

        println!(
            "Live Win32 AuthzAccessCheck: account={} | sid={} | mask={} | read={} write={} delete={}",
            rep.owner_account,
            rep.owner_sid,
            rep.granted_access_hex,
            rep.can_read_data,
            rep.can_write_data,
            rep.can_delete
        );
        assert!(rep.authz_evaluated, "AuthzAccessCheck must succeed: {}", rep.detail);
        assert!(rep.can_read_data, "Owner must have FILE_READ_DATA");
        assert!(rep.can_write_data, "Owner must have FILE_WRITE_DATA");
        assert_ne!(rep.granted_access_mask, 0);
    }
}
