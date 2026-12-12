//! Does a WFP user condition (`FWPM_CONDITION_ALE_USER_ID`) select this process?
//!
//! The filter engine evaluates a security-descriptor condition with an access
//! check of the connecting process's token for `FWP_ACTRL_MATCH_FILTER`: granted
//! means the condition is true, denied means false. We repeat that check with our
//! own token, so a filter scoped to another account (a sandbox user, a kiosk
//! account) is recognised as unable to block the agent.
//!
//! The engine accepts descriptors without owner or group (the WFP SDK sample
//! builds them that way), but `AccessCheck` rejects those. The DACL is therefore
//! copied into a fresh absolute descriptor with owner and group filled in; neither
//! grants `FWP_ACTRL_MATCH_FILTER` implicitly, so the result is the DACL's.

use std::mem::{size_of, zeroed};
use std::ptr::null_mut;

use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_INVALID_SECURITY_DESCR, HANDLE,
};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTRL_MATCH_FILTER, FWP_BYTE_BLOB,
};
use windows_sys::Win32::Security::{
    AccessCheck, CreateWellKnownSid, DuplicateToken, GetSecurityDescriptorDacl,
    GetSecurityDescriptorLength, GetSecurityDescriptorOwner, InitializeSecurityDescriptor,
    IsValidSecurityDescriptor, SecurityImpersonation, SetSecurityDescriptorDacl,
    SetSecurityDescriptorGroup, SetSecurityDescriptorOwner, WinLocalSystemSid, ACL,
    GENERIC_MAPPING, PRIVILEGE_SET, PSECURITY_DESCRIPTOR, PSID, SECURITY_DESCRIPTOR,
    SECURITY_MAX_SID_SIZE, TOKEN_DUPLICATE, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// `SECURITY_DESCRIPTOR_REVISION`.
const SD_REVISION: u32 = 1;
/// Size of the self-relative descriptor header.
const SD_MIN_LEN: u32 = 20;
const SD_MAX_LEN: u32 = 64 * 1024;

/// Impersonation token of this process, as `AccessCheck` requires.
pub struct OwnToken(HANDLE);

// SAFETY: a token handle is a kernel handle without thread affinity.
unsafe impl Send for OwnToken {}

impl OwnToken {
    pub fn open() -> Result<Self, u32> {
        let mut primary: HANDLE = null_mut();
        // SAFETY: pseudo handle of the current process; valid out-pointer.
        if unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_DUPLICATE | TOKEN_QUERY,
                &mut primary,
            )
        } == 0
        {
            // SAFETY: no preconditions.
            return Err(unsafe { GetLastError() });
        }
        let mut imp: HANDLE = null_mut();
        // SAFETY: `primary` is a token opened with TOKEN_DUPLICATE; valid out-pointer.
        let ok = unsafe { DuplicateToken(primary, SecurityImpersonation, &mut imp) };
        // SAFETY: no preconditions; read before CloseHandle can overwrite it.
        let err = unsafe { GetLastError() };
        // SAFETY: opened above, closed once.
        unsafe { CloseHandle(primary) };
        if ok == 0 {
            return Err(err);
        }
        Ok(Self(imp))
    }
}

impl Drop for OwnToken {
    fn drop(&mut self) {
        // SAFETY: duplicated in `open`, closed once.
        unsafe { CloseHandle(self.0) };
    }
}

/// Whether the self-relative descriptor `blob` grants `FWP_ACTRL_MATCH_FILTER` to
/// `token`. An error means "not evaluated": callers must then assume the filter
/// may select us.
///
/// # Safety
/// `blob.data` must point to `blob.size` readable bytes.
pub unsafe fn descriptor_selects(token: &OwnToken, blob: &FWP_BYTE_BLOB) -> Result<bool, u32> {
    if blob.data.is_null() || !(SD_MIN_LEN..=SD_MAX_LEN).contains(&blob.size) {
        return Err(ERROR_INVALID_SECURITY_DESCR);
    }
    let sd: PSECURITY_DESCRIPTOR = blob.data.cast();
    // The descriptor's internal offsets must stay inside the blob.
    if IsValidSecurityDescriptor(sd) == 0 || GetSecurityDescriptorLength(sd) > blob.size {
        return Err(ERROR_INVALID_SECURITY_DESCR);
    }
    let mut present: BOOL = 0;
    let mut defaulted: BOOL = 0;
    let mut dacl: *mut ACL = null_mut();
    if GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) == 0 {
        return Err(GetLastError());
    }
    let mut owner: PSID = null_mut();
    if GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted) == 0 {
        return Err(GetLastError());
    }
    let mut system_sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
    if owner.is_null() {
        let mut len = SECURITY_MAX_SID_SIZE;
        if CreateWellKnownSid(
            WinLocalSystemSid,
            null_mut(),
            system_sid.as_mut_ptr().cast(),
            &mut len,
        ) == 0
        {
            return Err(GetLastError());
        }
        owner = system_sid.as_mut_ptr().cast();
    }

    // `abs` points into `sd` (DACL, owner) or `system_sid`; both outlive the check.
    let mut abs: SECURITY_DESCRIPTOR = zeroed();
    let abs_ptr: PSECURITY_DESCRIPTOR = (&mut abs as *mut SECURITY_DESCRIPTOR).cast();
    if InitializeSecurityDescriptor(abs_ptr, SD_REVISION) == 0
        || SetSecurityDescriptorDacl(abs_ptr, present, dacl, 0) == 0
        || SetSecurityDescriptorOwner(abs_ptr, owner, 0) == 0
        || SetSecurityDescriptorGroup(abs_ptr, owner, 0) == 0
    {
        return Err(GetLastError());
    }

    // Only the specific right is requested, so no generic mapping applies.
    let mapping = GENERIC_MAPPING {
        GenericRead: 0,
        GenericWrite: 0,
        GenericExecute: 0,
        GenericAll: 0,
    };
    let mut privileges: PRIVILEGE_SET = zeroed();
    let mut privileges_len = size_of::<PRIVILEGE_SET>() as u32;
    let mut granted = 0u32;
    let mut status: BOOL = 0;
    if AccessCheck(
        abs_ptr,
        token.0,
        FWP_ACTRL_MATCH_FILTER,
        &mapping,
        &mut privileges,
        &mut privileges_len,
        &mut granted,
        &mut status,
    ) == 0
    {
        return Err(GetLastError());
    }
    Ok(status != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };

    fn check(sddl: &str) -> Result<bool, u32> {
        let wide: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        let mut len = 0u32;
        // SAFETY: NUL-terminated SDDL; out-pointers valid; `sd` freed below.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                &mut len,
            )
        };
        assert_ne!(ok, 0, "SDDL {sddl} did not convert");
        let blob = FWP_BYTE_BLOB {
            size: len,
            data: sd.cast(),
        };
        let token = OwnToken::open().expect("own token");
        // SAFETY: `blob` describes the LocalAlloc'd self-relative descriptor.
        let result = unsafe { descriptor_selects(&token, &blob) };
        // SAFETY: allocated by the conversion above, not used afterwards.
        unsafe { LocalFree(sd) };
        result
    }

    #[test]
    fn another_local_user_does_not_select_us() {
        // The shape of the Codex sandbox filters: owner only, no group, one allow ACE for a
        // different local account.
        assert_eq!(
            check("O:LSD:(A;;CC;;;S-1-5-21-3864933943-567474989-1343131093-1003)"),
            Ok(false)
        );
    }

    #[test]
    fn everyone_selects_us_even_without_owner_or_group() {
        assert_eq!(check("D:(A;;CC;;;WD)"), Ok(true));
        assert_eq!(check("O:LSD:(A;;CC;;;WD)"), Ok(true));
    }

    #[test]
    fn deny_and_empty_dacls_do_not_select_us() {
        assert_eq!(check("D:(D;;CC;;;WD)(A;;CC;;;WD)"), Ok(false));
        assert_eq!(check("D:"), Ok(false));
    }

    #[test]
    fn null_dacl_selects_everyone() {
        assert_eq!(check("D:NO_ACCESS_CONTROL"), Ok(true));
    }

    #[test]
    fn other_rights_do_not_count() {
        // Generic read is not FWP_ACTRL_MATCH_FILTER.
        assert_eq!(check("D:(A;;GR;;;WD)"), Ok(false));
    }

    #[test]
    fn truncated_blob_is_an_error_not_a_verdict() {
        let token = OwnToken::open().expect("own token");
        let mut bytes = [0u8; 8];
        let blob = FWP_BYTE_BLOB {
            size: bytes.len() as u32,
            data: bytes.as_mut_ptr(),
        };
        // SAFETY: `blob` describes `bytes`.
        assert!(unsafe { descriptor_selects(&token, &blob) }.is_err());
    }
}
