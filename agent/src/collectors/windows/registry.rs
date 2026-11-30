//! Bounded registry reads shared by MSI configuration and Windows inventory.
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW, RegGetValueW,
    RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_SET_VALUE,
    REG_OPTION_NON_VOLATILE, REG_SZ, RRF_NOEXPAND, RRF_RT_REG_DWORD, RRF_RT_REG_EXPAND_SZ,
    RRF_RT_REG_SZ,
};

/// Which hive a read targets.
#[derive(Clone, Copy)]
pub enum Hive {
    LocalMachine,
    #[cfg(test)]
    CurrentUser,
    /// `HKEY_USERS`: per-user keys under `<SID>\…`, present while the
    /// user's profile hive is loaded (logged on, or a service holds it).
    Users,
}

impl Hive {
    fn key(self) -> HKEY {
        match self {
            Hive::LocalMachine => HKEY_LOCAL_MACHINE,
            #[cfg(test)]
            Hive::CurrentUser => windows_sys::Win32::System::Registry::HKEY_CURRENT_USER,
            Hive::Users => HKEY_USERS,
        }
    }
}

/// Expand-suppressing flag for [`string_in`].
pub const NO_EXPAND: u32 = RRF_NOEXPAND;

pub fn dword(path: &str, name: &str, view: u32) -> Option<u32> {
    dword_in(Hive::LocalMachine, path, name, view)
}

pub fn dword_in(hive: Hive, path: &str, name: &str, view: u32) -> Option<u32> {
    let path: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
    let name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let mut value = 0u32;
    let mut size = std::mem::size_of::<u32>() as u32;
    // SAFETY: terminated strings; the out-buffer is a u32 and `size` its byte length.
    let status = unsafe {
        RegGetValueW(
            hive.key(),
            path.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_DWORD | view,
            std::ptr::null_mut(),
            (&mut value as *mut u32).cast(),
            &mut size,
        )
    };
    (status == 0 && size == std::mem::size_of::<u32>() as u32).then_some(value)
}

pub fn string(path: &str, name: &str, view: u32) -> Option<String> {
    string_in(Hive::LocalMachine, path, name, view)
}

/// A string value from `hive`. `REG_EXPAND_SZ` values are returned
/// unexpanded when `view` contains `RRF_NOEXPAND` (needed for per-user
/// values that reference *that* user's `%USERPROFILE%`, not the service's).
pub fn string_in(hive: Hive, path: &str, name: &str, view: u32) -> Option<String> {
    let root = hive.key();
    let path: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
    let name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let mut size = 0u32;
    // SAFETY: terminated strings and valid out-parameters; null data queries size.
    let status = unsafe {
        RegGetValueW(
            root,
            path.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | view,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if status != 0 || size == 0 || size > 65536 {
        return None;
    }
    let mut data = vec![0u16; (size as usize).div_ceil(2)];
    // SAFETY: buffer capacity is the byte count returned by the first call.
    let status = unsafe {
        RegGetValueW(
            root,
            path.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | view,
            std::ptr::null_mut(),
            data.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if status != 0 {
        return None;
    }
    data.truncate(size as usize / 2);
    if data.last() == Some(&0) {
        data.pop();
    }
    String::from_utf16(&data).ok()
}

pub fn subkeys(path: &str, view: u32) -> Vec<String> {
    subkeys_in(Hive::LocalMachine, path, view)
}

pub fn subkeys_in(hive: Hive, path: &str, view: u32) -> Vec<String> {
    subkeys_read(hive, path, view, false).unwrap_or_default()
}

/// Missing keys are empty; inaccessible, partial and bounded-out reads fail.
pub fn subkeys_checked(hive: Hive, path: &str, view: u32) -> Result<Vec<String>, u32> {
    subkeys_read(hive, path, view, true)
}

fn subkeys_read(hive: Hive, path: &str, view: u32, strict: bool) -> Result<Vec<String>, u32> {
    let path: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
    let mut key = std::ptr::null_mut();
    let mut names = Vec::new();
    // SAFETY: key is a valid out-pointer and the returned handle is always closed.
    unsafe {
        let status = RegOpenKeyExW(hive.key(), path.as_ptr(), 0, KEY_READ | view, &mut key);
        if status != 0 {
            return if status == 2 || status == 3 {
                Ok(names)
            } else {
                Err(status)
            };
        }
        for index in 0..=8192 {
            let mut name = [0u16; 256];
            let mut len = name.len() as u32;
            let status = RegEnumKeyExW(
                key,
                index,
                name.as_mut_ptr(),
                &mut len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
            if status == 259 {
                RegCloseKey(key);
                return Ok(names);
            }
            if status != 0 || index == 8192 {
                RegCloseKey(key);
                if !strict {
                    tracing::warn!(status, "registry inventory enumeration incomplete");
                    return Ok(names);
                }
                return Err(if status != 0 { status } else { 234 });
            }
            let Some(name) = name.get(..len as usize) else {
                RegCloseKey(key);
                return Err(234);
            };
            names.push(String::from_utf16_lossy(name));
        }
        RegCloseKey(key);
    }
    Err(234)
}

/// Render one raw registry value for telemetry. Text types are decoded
/// (`REG_MULTI_SZ` joined with `|`), numbers printed, anything else
/// hex-encoded. The caller truncates.
fn render_value(kind: u32, data: &[u8]) -> String {
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    const REG_DWORD: u32 = 4;
    const REG_MULTI_SZ: u32 = 7;
    const REG_QWORD: u32 = 11;
    let wide = |bytes: &[u8]| -> Vec<u16> {
        bytes
            .chunks(2)
            .filter(|c| c.len() == 2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect()
    };
    match kind {
        REG_SZ | REG_EXPAND_SZ => {
            let w = wide(data);
            let end = w.iter().position(|c| *c == 0).unwrap_or(w.len());
            String::from_utf16_lossy(&w[..end])
        }
        REG_MULTI_SZ => wide(data)
            .split(|c| *c == 0)
            .filter(|part| !part.is_empty())
            .map(String::from_utf16_lossy)
            .collect::<Vec<_>>()
            .join("|"),
        REG_DWORD if data.len() == 4 => {
            u32::from_le_bytes([data[0], data[1], data[2], data[3]]).to_string()
        }
        REG_QWORD if data.len() == 8 => {
            let mut b = [0u8; 8];
            b.copy_from_slice(data);
            u64::from_le_bytes(b).to_string()
        }
        _ => data.iter().take(64).map(|b| format!("{b:02x}")).collect(),
    }
}

/// All values of a key as `(name, rendered data)`; the unnamed value has the
/// name `""`. Bounded: at most 1024 values, 256 KiB of data each (larger values
/// are reported as `<value too large>`). Missing or unreadable keys yield an
/// empty list.
pub fn values_in(hive: Hive, path: &str, view: u32) -> Vec<(String, String)> {
    values_read(hive, path, view, false).unwrap_or_default()
}

pub fn values_checked(hive: Hive, path: &str, view: u32) -> Result<Vec<(String, String)>, u32> {
    values_read(hive, path, view, true)
}

fn value_fits(retained: usize, bytes: usize) -> bool {
    bytes <= (2usize * 1024 * 1024).saturating_sub(retained)
}

fn values_read(
    hive: Hive,
    path: &str,
    view: u32,
    strict: bool,
) -> Result<Vec<(String, String)>, u32> {
    const MAX_VALUES: u32 = 1024;
    const MORE_DATA: u32 = 234;
    const MAX_DATA: usize = 256 * 1024;
    let path: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
    let mut key = std::ptr::null_mut();
    let mut out = Vec::new();
    let mut retained_bytes = 0usize;
    // SAFETY: key is a valid out-pointer and the handle is always closed; every
    // buffer length passed to RegEnumValueW matches its allocation.
    unsafe {
        let status = RegOpenKeyExW(hive.key(), path.as_ptr(), 0, KEY_READ | view, &mut key);
        if status != 0 {
            return if status == 2 || status == 3 {
                Ok(out)
            } else {
                Err(status)
            };
        }
        for index in 0..=MAX_VALUES {
            let mut name = vec![0u16; 16384]; // names are at most 16383 chars
            let mut name_len: u32;
            let mut capacity = 4 * 1024usize;
            let mut kind = 0u32;
            let rendered = loop {
                let mut data = vec![0u8; capacity];
                let mut data_len = capacity as u32;
                name_len = name.len() as u32;
                let status = RegEnumValueW(
                    key,
                    index,
                    name.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null_mut(),
                    &mut kind,
                    data.as_mut_ptr(),
                    &mut data_len,
                );
                if status == 0 {
                    break render_value(kind, &data[..(data_len as usize).min(capacity)]);
                }
                if status == 259 {
                    RegCloseKey(key);
                    return Ok(out);
                }
                if status != MORE_DATA {
                    RegCloseKey(key);
                    return if strict { Err(status) } else { Ok(out) };
                }
                if (data_len as usize) > capacity && (data_len as usize) <= MAX_DATA {
                    capacity = data_len as usize;
                    continue;
                }
                // Too large to inspect: fetch the name alone so the value stays
                // visible (an oversized decoy must not hide the values after it).
                name_len = name.len() as u32;
                let status = RegEnumValueW(
                    key,
                    index,
                    name.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                );
                if status != 0 {
                    RegCloseKey(key);
                    return if strict { Err(status) } else { Ok(out) };
                }
                // The size is part of the text so a resize is still a change.
                break format!("<value too large: {data_len} bytes>");
            };
            if index == MAX_VALUES {
                RegCloseKey(key);
                return if strict { Err(MORE_DATA) } else { Ok(out) };
            }
            let Some(native_name) = name.get(..name_len as usize) else {
                RegCloseKey(key);
                return Err(MORE_DATA);
            };
            let name = crate::collectors::registry_watch::escaped_value_name(native_name);
            let rendered = crate::collectors::registry_watch::truncate_value(&rendered);
            let bytes = name.capacity() + rendered.capacity();
            if !value_fits(retained_bytes, bytes) {
                RegCloseKey(key);
                crate::telemetry::metrics::metrics()
                    .event_dropped(crate::telemetry::DropReason::RateLimitApplied);
                return if strict { Err(MORE_DATA) } else { Ok(out) };
            }
            retained_bytes += bytes;
            out.push((name, rendered));
        }
        RegCloseKey(key);
    }
    Err(MORE_DATA)
}

#[cfg(test)]
mod render_tests {
    use super::render_value;

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    #[test]
    fn renders_text_numbers_and_binary() {
        assert_eq!(render_value(1, &utf16(r"C:.exe")), r"C:.exe");
        assert_eq!(render_value(4, &1u32.to_le_bytes()), "1");
        assert_eq!(render_value(3, &[0xde, 0xad]), "dead");
        // REG_MULTI_SZ: each entry ends in a UTF-16 NUL; a second NUL
        // terminates the list. Keep the separator between "a" and "b".
        let multi = [b'a', 0, 0, 0, b'b', 0, 0, 0, 0, 0];
        assert_eq!(render_value(7, &multi), "a|b");
        let single = [b'a', 0, b'b', 0, 0, 0, 0, 0];
        assert_eq!(render_value(7, &single), "ab");
        assert_eq!(render_value(7, &[0, 0, 0, 0]), "");
    }
}

#[cfg(test)]
mod checked_read_tests {
    use super::*;
    use windows_sys::Win32::System::Registry::{
        RegCreateKeyExW, RegDeleteTreeW, RegSetValueExW, HKEY_CURRENT_USER, KEY_WRITE, REG_DWORD,
        REG_OPTION_NON_VOLATILE,
    };

    struct TestKey(Vec<u16>);
    impl Drop for TestKey {
        fn drop(&mut self) {
            // SAFETY: the test-owned HKCU path is NUL terminated.
            unsafe {
                RegDeleteTreeW(HKEY_CURRENT_USER, self.0.as_ptr());
            }
        }
    }

    #[test]
    fn checked_missing_keys_are_empty_and_value_cap_is_incomplete() {
        let path = format!(r"Software\TRAPD_RegistryTests_{}", uuid::Uuid::new_v4());
        let wide: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
        let _cleanup = TestKey(wide.clone());
        assert!(values_checked(Hive::CurrentUser, &path, 0)
            .unwrap()
            .is_empty());
        assert!(subkeys_checked(Hive::CurrentUser, &path, 0)
            .unwrap()
            .is_empty());
        let mut key = std::ptr::null_mut();
        // SAFETY: buffers are NUL terminated, key is an out-pointer and all
        // RegSetValueExW data buffers contain the declared four bytes.
        unsafe {
            assert_eq!(
                RegCreateKeyExW(
                    HKEY_CURRENT_USER,
                    wide.as_ptr(),
                    0,
                    std::ptr::null_mut(),
                    REG_OPTION_NON_VOLATILE,
                    KEY_WRITE,
                    std::ptr::null(),
                    &mut key,
                    std::ptr::null_mut()
                ),
                0
            );
            for index in 0..1025 {
                let name: Vec<u16> = format!("v{index}").encode_utf16().chain(Some(0)).collect();
                let value = 1u32.to_le_bytes();
                let status = RegSetValueExW(key, name.as_ptr(), 0, REG_DWORD, value.as_ptr(), 4);
                if status != 0 {
                    RegCloseKey(key);
                    panic!("test registry write failed: {status}");
                }
            }
            RegCloseKey(key);
        }
        assert_eq!(
            values_checked(Hive::CurrentUser, &path, 0).unwrap_err(),
            234
        );
        assert_eq!(values_in(Hive::CurrentUser, &path, 0).len(), 1024);
    }
}

/// Delete one value of a `HKEY_LOCAL_MACHINE` key. `view` is a `KEY_WOW64_*`
/// flag. A value that is already absent counts as success.
pub fn delete_value(path: &str, name: &str, view: u32) -> Result<(), u32> {
    const ERROR_FILE_NOT_FOUND: u32 = 2;
    let path: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
    let name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let mut key = std::ptr::null_mut();
    // SAFETY: terminated strings, valid out-pointer, handle closed below.
    unsafe {
        let status = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            path.as_ptr(),
            0,
            KEY_SET_VALUE | view,
            &mut key,
        );
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(());
        }
        if status != 0 {
            return Err(status);
        }
        let status = RegDeleteValueW(key, name.as_ptr());
        RegCloseKey(key);
        match status {
            0 | ERROR_FILE_NOT_FOUND => Ok(()),
            other => Err(other),
        }
    }
}

/// Write one `REG_SZ` value under a `HKEY_LOCAL_MACHINE` key, creating the key
/// when missing (an existing key keeps its security descriptor). `view` is a
/// `KEY_WOW64_*` flag. Returns the Win32 status on failure.
pub fn set_string(path: &str, name: &str, value: &str, view: u32) -> Result<(), u32> {
    let path: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
    let name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let data: Vec<u16> = value.encode_utf16().chain(Some(0)).collect();
    let mut key = std::ptr::null_mut();
    // SAFETY: terminated strings, valid out-pointer, handle closed below; the
    // data length is the byte size of the terminated UTF-16 buffer.
    unsafe {
        let status = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            path.as_ptr(),
            0,
            std::ptr::null_mut(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE | view,
            std::ptr::null(),
            &mut key,
            std::ptr::null_mut(),
        );
        if status != 0 {
            return Err(status);
        }
        let status = RegSetValueExW(
            key,
            name.as_ptr(),
            0,
            REG_SZ,
            data.as_ptr().cast(),
            (data.len() * 2) as u32,
        );
        RegCloseKey(key);
        if status == 0 {
            Ok(())
        } else {
            Err(status)
        }
    }
}

#[cfg(test)]
mod value_budget_tests {
    #[test]
    fn aggregate_limit_applies_even_when_each_value_fits() {
        assert!(super::value_fits(2 * 1024 * 1024 - 1, 1));
        assert!(!super::value_fits(2 * 1024 * 1024, 1));
    }
}
