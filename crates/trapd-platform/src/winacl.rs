//! Windows file/directory DACL helpers (the `chmod` / `chattr` analogue).
//!
//! Used to lock down quarantined payloads and the agent's state directory to
//! `SYSTEM` + `Administrators`, and to capture / re-apply a file's original DACL
//! so a quarantine restore returns the file exactly as it was.

use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use anyhow::{anyhow, bail, Result};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
    SetNamedSecurityInfoW, SetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT, SE_KERNEL_OBJECT,
    SE_OBJECT_TYPE, SE_REGISTRY_KEY,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, ACL, DACL_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    UNPROTECTED_DACL_SECURITY_INFORMATION,
};

/// Directory readable and writable only by `SYSTEM` and `Administrators`, with
/// inheritance cut so a permissive parent (`ProgramData`) cannot leak in.
pub(crate) const PRIVATE_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
/// The same for a single file.
#[cfg(test)]
pub(crate) const PRIVATE_FILE_SDDL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";
/// Quarantined objects must lose their original owner's implicit WRITE_DAC.
pub const QUARANTINE_FILE_SDDL: &str = "O:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)";

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

fn wide_str(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// Whether an SDDL string describes a protected DACL (inheritance cut).
pub fn sddl_is_protected(sddl: &str) -> bool {
    sddl.contains("D:P")
}

/// Whether this process runs with an elevated (administrator / SYSTEM) token.
/// Used to avoid locking a directory down to `SYSTEM` + `Administrators` from a
/// non-elevated console run, where that would lock the caller out of it.
pub fn is_elevated() -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    // SAFETY: the token handle is closed on every path; the out-buffer is a
    // TOKEN_ELEVATION and its byte length is passed.
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut returned = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

/// Predefined registry root a read targets. A typed root instead of a raw
/// `HKEY` keeps [`reg_dword`] a safe API.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegRoot {
    LocalMachine,
    CurrentUser,
    Users,
}

impl RegRoot {
    fn hkey(self) -> windows_sys::Win32::System::Registry::HKEY {
        use windows_sys::Win32::System::Registry::{
            HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS,
        };
        match self {
            RegRoot::LocalMachine => HKEY_LOCAL_MACHINE,
            RegRoot::CurrentUser => HKEY_CURRENT_USER,
            RegRoot::Users => HKEY_USERS,
        }
    }
}

/// A `REG_DWORD` value below `root`. `flags` are extra `RRF_*` flags (for
/// example `RRF_SUBKEY_WOW6464KEY`); `RRF_RT_REG_DWORD` is always set. `None`
/// when the value is missing, has another type or cannot be read.
pub fn reg_dword(root: RegRoot, path: &str, name: &str, flags: u32) -> Option<u32> {
    use windows_sys::Win32::System::Registry::{RegGetValueW, RRF_RT_REG_DWORD};
    let path = wide_str(path);
    let name = wide_str(name);
    let mut value = 0u32;
    let mut size = std::mem::size_of::<u32>() as u32;
    // SAFETY: terminated strings; the out-buffer is a u32 and `size` its byte length.
    let status = unsafe {
        RegGetValueW(
            root.hkey(),
            path.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_DWORD | flags,
            std::ptr::null_mut(),
            (&mut value as *mut u32).cast(),
            &mut size,
        )
    };
    (status == 0 && size == std::mem::size_of::<u32>() as u32).then_some(value)
}

/// Whether this process runs as `LocalSystem` (the service account). A console
/// run by an administrator is not, and must not be locked out of its own process.
pub fn is_local_system() -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
    use windows_sys::Win32::Security::{
        EqualSid, GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let system_sid = wide_str("S-1-5-18");
    // SAFETY: the token handle and the converted SID are released on every
    // path; the token-user buffer is 8-byte aligned (u64) and its byte length
    // is the one GetTokenInformation reported.
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut needed = 0u32;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        let mut buffer = vec![0u64; (needed as usize).div_ceil(8).max(1)];
        let mut returned = 0u32;
        let mut result = false;
        if GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            (buffer.len() * 8) as u32,
            &mut returned,
        ) != 0
        {
            let user = &*(buffer.as_ptr().cast::<TOKEN_USER>());
            let mut sid = std::ptr::null_mut();
            if ConvertStringSidToSidW(system_sid.as_ptr(), &mut sid) != 0 {
                result = EqualSid(user.User.Sid, sid) != 0;
                LocalFree(sid);
            }
        }
        CloseHandle(token);
        result
    }
}

/// Replace the DACL of the current process object with the one described by
/// `sddl`. The descriptor must be protected so no ACE is inherited.
pub fn set_current_process_dacl(sddl: &str) -> Result<()> {
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    if !sddl_is_protected(sddl) {
        bail!("process DACL must be protected");
    }
    let wsddl = wide_str(sddl);
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: NUL-terminated input; `sd` is a valid out-pointer freed below;
    // the DACL pointer points into `sd`, which outlives the call.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wsddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        ) == 0
        {
            bail!(
                "invalid security descriptor: {}",
                std::io::Error::last_os_error()
            );
        }
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let got = GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted);
        let result = if got == 0 || present == 0 || dacl.is_null() {
            Err(anyhow!("security descriptor carries no DACL"))
        } else {
            let status = SetSecurityInfo(
                GetCurrentProcess(),
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null_mut(),
            );
            if status == 0 {
                Ok(())
            } else {
                Err(anyhow!(
                    "SetSecurityInfo(process) failed: {}",
                    std::io::Error::from_raw_os_error(status as i32)
                ))
            }
        };
        LocalFree(sd);
        result
    }
}

/// Replace the DACL of `path` with the one described by `sddl`.
pub fn set_dacl(path: &Path, sddl: &str) -> Result<()> {
    set_security(path, sddl, false)
}

/// Apply an original owner and DACL, or a DACL-only legacy record. Ownership
/// assignment requires SeRestorePrivilege (even administrators cannot normally
/// assign SYSTEM or an arbitrary previous owner). Scope it to this thread.
pub fn set_file_security(path: &Path, sddl: &str) -> Result<()> {
    if sddl.contains("O:") {
        with_restore_privilege(|| set_security(path, sddl, true))
    } else {
        set_dacl(path, sddl)
    }
}

fn set_security(path: &Path, sddl: &str, include_owner: bool) -> Result<()> {
    set_security_typed(
        &wide(path),
        &path.display().to_string(),
        SE_FILE_OBJECT,
        sddl,
        include_owner,
    )
}

fn set_security_typed(
    wpath: &[u16],
    label: &str,
    object_type: SE_OBJECT_TYPE,
    sddl: &str,
    include_owner: bool,
) -> Result<()> {
    let wsddl = wide_str(sddl);
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: NUL-terminated inputs; `sd` is a valid out-pointer freed below.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wsddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        ) == 0
        {
            bail!(
                "invalid security descriptor: {}",
                std::io::Error::last_os_error()
            );
        }
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let got = GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted);
        let mut owner = std::ptr::null_mut();
        let got_owner = !include_owner
            || (GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted) != 0
                && !owner.is_null());
        let result = if got == 0 || present == 0 || !got_owner {
            Err(anyhow!("security descriptor carries no DACL"))
        } else {
            let protection = if sddl_is_protected(sddl) {
                PROTECTED_DACL_SECURITY_INFORMATION
            } else {
                UNPROTECTED_DACL_SECURITY_INFORMATION
            };
            let status = SetNamedSecurityInfoW(
                wpath.as_ptr() as *mut u16,
                object_type,
                DACL_SECURITY_INFORMATION
                    | protection
                    | if include_owner {
                        OWNER_SECURITY_INFORMATION
                    } else {
                        0
                    },
                owner,
                std::ptr::null_mut(),
                dacl,
                std::ptr::null_mut(),
            );
            if status == 0 {
                Ok(())
            } else {
                Err(anyhow!(
                    "SetNamedSecurityInfo({}) failed: {}",
                    label,
                    std::io::Error::from_raw_os_error(status as i32)
                ))
            }
        };
        LocalFree(sd);
        result
    }
}

/// The DACL of `path` as an SDDL string.
#[cfg(test)]
pub(crate) fn get_dacl(path: &Path) -> Result<String> {
    get_security(path, DACL_SECURITY_INFORMATION)
}

/// Capture ownership and DACL together so a restored quarantine preserves both.
pub fn get_file_security(path: &Path) -> Result<String> {
    get_security(path, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION)
}

fn get_security(path: &Path, information: u32) -> Result<String> {
    get_security_typed(
        &wide(path),
        &path.display().to_string(),
        SE_FILE_OBJECT,
        information,
    )
}

fn get_security_typed(
    wpath: &[u16],
    label: &str,
    object_type: SE_OBJECT_TYPE,
    information: u32,
) -> Result<String> {
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    // SAFETY: valid out-pointers; the descriptor is freed on every path.
    unsafe {
        let status = GetNamedSecurityInfoW(
            wpath.as_ptr(),
            object_type,
            information,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut sd,
        );
        if status != 0 {
            bail!(
                "GetNamedSecurityInfo({}) failed: {}",
                label,
                std::io::Error::from_raw_os_error(status as i32)
            );
        }
        let mut text: *mut u16 = std::ptr::null_mut();
        let mut len = 0u32;
        let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            information,
            &mut text,
            &mut len,
        );
        let result = if ok == 0 || text.is_null() {
            Err(anyhow!(
                "cannot render DACL: {}",
                std::io::Error::last_os_error()
            ))
        } else {
            let slice = std::slice::from_raw_parts(text, len as usize);
            let s = String::from_utf16_lossy(slice);
            Ok(s.trim_end_matches('\0').to_string())
        };
        if !text.is_null() {
            LocalFree(text.cast());
        }
        LocalFree(sd);
        result
    }
}

/// `HKLM\<subkey>` in the form `GetNamedSecurityInfo` wants (`MACHINE\...`).
fn machine_key(subkey: &str) -> Vec<u16> {
    wide_str(&format!("MACHINE\\{subkey}"))
}

/// Owner and DACL of `HKLM\<subkey>` as an SDDL string.
pub fn get_machine_key_security(subkey: &str) -> Result<String> {
    get_security_typed(
        &machine_key(subkey),
        subkey,
        SE_REGISTRY_KEY,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
    )
}

/// Replace the DACL of `HKLM\<subkey>`. Inheritable ACEs propagate to the
/// subkeys that inherit (the key's `Parameters`, for instance).
pub fn set_machine_key_dacl(subkey: &str, sddl: &str) -> Result<()> {
    set_security_typed(&machine_key(subkey), subkey, SE_REGISTRY_KEY, sddl, false)
}

const READ_CONTROL: u32 = 0x0002_0000;
const WRITE_DAC: u32 = 0x0004_0000;

struct ServiceHandle(windows_sys::Win32::System::Services::SC_HANDLE);
impl Drop for ServiceHandle {
    fn drop(&mut self) {
        // SAFETY: a handle returned by OpenSCManagerW/OpenServiceW, closed once.
        unsafe {
            windows_sys::Win32::System::Services::CloseServiceHandle(self.0);
        }
    }
}

fn open_service(name: &str, access: u32) -> Result<ServiceHandle> {
    use windows_sys::Win32::System::Services::{OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT};
    let wname = wide_str(name);
    // SAFETY: null machine/database select the local active database.
    let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        bail!("OpenSCManager failed: {}", std::io::Error::last_os_error());
    }
    let scm = ServiceHandle(scm);
    // SAFETY: `scm` is a valid manager handle; `wname` is NUL-terminated.
    let svc = unsafe { OpenServiceW(scm.0, wname.as_ptr(), access) };
    if svc.is_null() {
        bail!(
            "OpenService({name}) failed: {}",
            std::io::Error::last_os_error()
        );
    }
    Ok(ServiceHandle(svc))
}

/// The DACL of the named service as an SDDL string.
pub fn get_service_dacl(name: &str) -> Result<String> {
    use windows_sys::Win32::System::Services::QueryServiceObjectSecurity;
    let svc = open_service(name, READ_CONTROL)?;
    let mut buf = vec![0u8; 1024];
    let mut needed = 0u32;
    // SAFETY: `buf` is writable for `buf.len()` bytes; `needed` is a valid out-pointer.
    let mut ok = unsafe {
        QueryServiceObjectSecurity(
            svc.0,
            DACL_SECURITY_INFORMATION,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            &mut needed,
        )
    };
    if ok == 0 && needed as usize > buf.len() && needed <= 64 * 1024 {
        buf.resize(needed as usize, 0);
        // SAFETY: as above, with the size the first call asked for.
        ok = unsafe {
            QueryServiceObjectSecurity(
                svc.0,
                DACL_SECURITY_INFORMATION,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut needed,
            )
        };
    }
    if ok == 0 {
        bail!(
            "QueryServiceObjectSecurity({name}) failed: {}",
            std::io::Error::last_os_error()
        );
    }
    // SAFETY: `buf` now holds a self-relative security descriptor.
    unsafe { descriptor_to_sddl(buf.as_mut_ptr().cast(), DACL_SECURITY_INFORMATION) }
}

/// Replace the DACL of the named service.
pub fn set_service_dacl(name: &str, sddl: &str) -> Result<()> {
    use windows_sys::Win32::System::Services::SetServiceObjectSecurity;
    let svc = open_service(name, WRITE_DAC)?;
    let wsddl = wide_str(sddl);
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: NUL-terminated input; `sd` is a valid out-pointer freed below.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wsddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        ) == 0
        {
            bail!(
                "invalid security descriptor: {}",
                std::io::Error::last_os_error()
            );
        }
        let ok = SetServiceObjectSecurity(svc.0, DACL_SECURITY_INFORMATION, sd);
        let err = std::io::Error::last_os_error();
        LocalFree(sd);
        if ok == 0 {
            bail!("SetServiceObjectSecurity({name}) failed: {err}");
        }
    }
    Ok(())
}

/// # Safety
/// `sd` must point to a valid security descriptor.
unsafe fn descriptor_to_sddl(sd: PSECURITY_DESCRIPTOR, information: u32) -> Result<String> {
    let mut text: *mut u16 = std::ptr::null_mut();
    let mut len = 0u32;
    let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(
        sd,
        SDDL_REVISION_1,
        information,
        &mut text,
        &mut len,
    );
    let result = if ok == 0 || text.is_null() {
        Err(anyhow!(
            "cannot render DACL: {}",
            std::io::Error::last_os_error()
        ))
    } else {
        let slice = std::slice::from_raw_parts(text, len as usize);
        Ok(String::from_utf16_lossy(slice)
            .trim_end_matches('\0')
            .to_string())
    };
    if !text.is_null() {
        LocalFree(text.cast());
    }
    result
}

/// Execute using a duplicate of the effective token, preserving any existing
/// impersonation and never enabling a privilege on the shared process token.
fn with_restore_privilege<T>(action: impl FnOnce() -> Result<T>) -> Result<T> {
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_NO_TOKEN, ERROR_SUCCESS, HANDLE, LUID,
    };
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, DuplicateTokenEx, LookupPrivilegeValueW, SecurityImpersonation,
        TokenImpersonation, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED, SE_RESTORE_NAME,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_DUPLICATE, TOKEN_IMPERSONATE, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken, SetThreadToken,
    };
    struct Token(HANDLE);
    impl Drop for Token {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
    struct Impersonation {
        previous: HANDLE,
        active: bool,
    }
    impl Drop for Impersonation {
        fn drop(&mut self) {
            // SAFETY: saved token remains alive until after this guard drops.
            if self.active && unsafe { SetThreadToken(std::ptr::null(), self.previous) } == 0 {
                tracing::error!("cannot restore thread impersonation after file security update");
            }
        }
    }
    // SAFETY: all token handles are owned and closed; descriptors and privilege
    // arrays have their declared lengths. This scope contains no awaits.
    unsafe {
        let mut original = std::ptr::null_mut();
        let had_thread_token = OpenThreadToken(
            GetCurrentThread(),
            TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE,
            1,
            &mut original,
        ) != 0;
        if !had_thread_token && GetLastError() != ERROR_NO_TOKEN {
            return Err(std::io::Error::last_os_error().into());
        }
        let original_thread = had_thread_token.then(|| Token(original));
        let process_token = if had_thread_token {
            None
        } else {
            if OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY | TOKEN_DUPLICATE,
                &mut original,
            ) == 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
            Some(Token(original))
        };
        let source = original_thread.as_ref().or(process_token.as_ref()).unwrap();
        let mut duplicate = std::ptr::null_mut();
        if DuplicateTokenEx(
            source.0,
            TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES | TOKEN_IMPERSONATE,
            std::ptr::null(),
            SecurityImpersonation,
            TokenImpersonation,
            &mut duplicate,
        ) == 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        let duplicate = Token(duplicate);
        let mut luid = LUID {
            LowPart: 0,
            HighPart: 0,
        };
        if LookupPrivilegeValueW(std::ptr::null(), SE_RESTORE_NAME, &mut luid) == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let privileges = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        if AdjustTokenPrivileges(
            duplicate.0,
            0,
            &privileges,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        ) == 0
            || GetLastError() != ERROR_SUCCESS
        {
            return Err(std::io::Error::last_os_error().into());
        }
        if SetThreadToken(std::ptr::null(), duplicate.0) == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let mut restore = Impersonation {
            previous: original_thread
                .as_ref()
                .map_or(std::ptr::null_mut(), |t| t.0),
            active: true,
        };
        let result = action();
        if SetThreadToken(std::ptr::null(), restore.previous) == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        restore.active = false;
        drop(restore);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_dacls_are_recognised() {
        assert!(sddl_is_protected(PRIVATE_DIR_SDDL));
        assert!(sddl_is_protected(PRIVATE_FILE_SDDL));
        assert!(sddl_is_protected("D:PAI(A;;FA;;;SY)"));
        assert!(!sddl_is_protected("D:AI(A;ID;FA;;;SY)"));
    }
}

#[cfg(test)]
mod native_tests {
    use super::*;

    fn temp_file(tag: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("trapd-acl-{tag}-{}", std::process::id()));
        std::fs::write(&p, b"payload").unwrap();
        p
    }

    #[test]
    fn locking_a_file_down_and_restoring_its_dacl_round_trips() {
        let path = temp_file("roundtrip");
        let original = get_dacl(&path).expect("read the original DACL");

        set_dacl(&path, PRIVATE_FILE_SDDL).expect("lock down");
        let locked = get_dacl(&path).expect("read the locked DACL");
        assert!(
            locked.starts_with("D:P"),
            "inheritance must be cut: {locked}"
        );
        assert!(
            locked.contains(";;;SY)") && locked.contains(";;;BA)"),
            "{locked}"
        );
        assert!(!locked.contains(";;;WD)"), "no Everyone ACE: {locked}");

        set_dacl(&path, &original).expect("restore");
        let restored = get_dacl(&path).unwrap();
        // Inherited ACEs are recomputed from the parent, so compare the access
        // entries as a set (order and the AI/AR header flags may differ).
        let aces = |sddl: &str| -> std::collections::BTreeSet<String> {
            sddl.split('(')
                .skip(1)
                .map(|a| a.trim_end_matches(')').to_string())
                .collect()
        };
        assert_eq!(aces(&restored), aces(&original), "{restored} vs {original}");
        assert!(
            !restored.starts_with("D:P"),
            "inheritance must be back on: {restored}"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn quarantine_security_changes_owner_and_restores_it() {
        let path = temp_file("owner");
        let original = get_file_security(&path).expect("capture owner and DACL");
        set_file_security(&path, "O:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)").expect("transfer ownership");
        let locked = get_file_security(&path).unwrap();
        assert!(locked.starts_with("O:SY"), "{locked}");
        assert!(locked.contains("D:P"), "{locked}");
        set_file_security(&path, &original).expect("restore owner and DACL");
        let restored = get_file_security(&path).unwrap();
        assert_eq!(restored.split("D:").next(), original.split("D:").next());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn an_invalid_descriptor_is_rejected_cleanly() {
        let path = temp_file("invalid");
        assert!(set_dacl(&path, "not an sddl").is_err());
        let _ = std::fs::remove_file(&path);
    }
}
