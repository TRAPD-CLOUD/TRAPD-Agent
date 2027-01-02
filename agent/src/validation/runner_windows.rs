//! Windows runner for validation scenarios (plan 6.4, ADR 0002 "Windows").
//!
//! Only compiled and clippy-checked by cross-compilation; it has never run on
//! a Windows host. Every Windows scenario is an R0 `exec` of a System32
//! program (catalog lint), so the steps are harmless by construction; this
//! module is the second line:
//!
//! * the child is created **suspended** with a restricted copy of the agent's
//!   token (`CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)`: every privilege
//!   except `SeChangeNotifyPrivilege` removed), no inherited handles, no
//!   window, `System32` as working directory and a minimal environment
//!   (`SystemRoot`, `windir`, `PATH`);
//! * before it runs a single instruction it is put into a fresh **Job Object**
//!   with `KILL_ON_JOB_CLOSE`, at most 8 processes, 256 MiB job memory, 10 s
//!   job CPU time and no error dialogs;
//! * its identity `(pid, creation FILETIME)` is registered, and only then is
//!   its thread resumed, so every event of it is attributable;
//! * on timeout, and in any case after the step, the whole job is terminated.

use super::{registry, ExecStatus, Planned, StepOutcome};
use std::time::Duration;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DISABLED_BY_POLICY, ERROR_VIRUS_INFECTED, FILETIME,
    HANDLE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::{
    CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE,
    TOKEN_QUERY,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_JOB_TIME, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, GetCurrentProcess, GetExitCodeProcess, GetProcessTimes, OpenProcessToken,
    ResumeThread, TerminateProcess, WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED,
    CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTUPINFOW,
};

/// Closes the handle when dropped.
struct Owned(HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: a handle this module opened and owns.
            unsafe { CloseHandle(self.0) };
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// `C:\Windows`, from the system, not from the (inheritable) environment.
fn system_root() -> Option<String> {
    let mut buf = [0u16; 260];
    // SAFETY: the buffer and its length match.
    let n = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    (n > 0 && n < buf.len()).then(|| String::from_utf16_lossy(&buf[..n]))
}

/// Catalog programs start with `%SystemRoot%\System32\` (catalog lint).
pub fn expand_program(program: &str) -> String {
    const PREFIX: &str = "%systemroot%";
    match system_root() {
        Some(root) if program.to_ascii_lowercase().starts_with(PREFIX) => {
            format!("{root}{}", &program[PREFIX.len()..])
        }
        _ => program.to_string(),
    }
}

/// The command line `CreateProcess` parses: the program quoted, arguments
/// with spaces quoted as a whole. Catalog arguments never contain `"`.
fn command_line(program: &str, args: &[String]) -> Vec<u16> {
    let mut s = format!("\"{program}\"");
    for a in args {
        s.push(' ');
        if a.is_empty() || a.contains([' ', '\t']) {
            s.push('"');
            s.push_str(a);
            s.push('"');
        } else {
            s.push_str(a);
        }
    }
    wide(&s)
}

/// `KEY=value\0...\0\0` in UTF-16.
fn environment(root: &str) -> Vec<u16> {
    let mut env = Vec::new();
    for var in [
        format!("PATH={root}\\System32"),
        format!("SystemRoot={root}"),
        format!("windir={root}"),
    ] {
        env.extend(var.encode_utf16());
        env.push(0);
    }
    env.push(0);
    env
}

fn failed(reason: String) -> StepOutcome {
    StepOutcome {
        status: ExecStatus::SpawnFailed,
        reason: Some(reason),
        pid: None,
        start: None,
        exit_code: None,
        cleaned: true,
    }
}

fn last_error(what: &str) -> String {
    // SAFETY: plain call.
    format!("{what}: os error {}", unsafe { GetLastError() })
}

/// A job that kills everything in it when closed, with tight limits.
fn limited_job() -> Result<Owned, String> {
    // SAFETY: no name, default security.
    let job = Owned(unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) });
    if job.0.is_null() {
        return Err(last_error("job"));
    }
    // SAFETY: plain-data struct; all-zero is "no limit".
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_JOB_MEMORY
        | JOB_OBJECT_LIMIT_JOB_TIME
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    info.BasicLimitInformation.ActiveProcessLimit = 8;
    // 100-ns units.
    info.BasicLimitInformation.PerJobUserTimeLimit = 10 * 10_000_000;
    info.JobMemoryLimit = 256 << 20;
    // SAFETY: the struct and its size match the information class.
    let ok = unsafe {
        SetInformationJobObject(
            job.0,
            JobObjectExtendedLimitInformation,
            (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if ok == 0 {
        return Err(last_error("job_limits"));
    }
    Ok(job)
}

/// The agent's token with every privilege but `SeChangeNotifyPrivilege`
/// removed. A restricted copy of the caller's own primary token needs no
/// extra privilege for `CreateProcessAsUser`.
fn restricted_token() -> Result<Owned, String> {
    let mut own: HANDLE = std::ptr::null_mut();
    // SAFETY: pseudo handle of this process; out-parameter is valid.
    let ok = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY,
            &mut own,
        )
    };
    if ok == 0 {
        return Err(last_error("token"));
    }
    let own = Owned(own);
    let mut restricted: HANDLE = std::ptr::null_mut();
    // SAFETY: valid token handle; no SID lists; valid out-parameter.
    let ok = unsafe {
        CreateRestrictedToken(
            own.0,
            DISABLE_MAX_PRIVILEGE,
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
            &mut restricted,
        )
    };
    if ok == 0 {
        return Err(last_error("restricted_token"));
    }
    Ok(Owned(restricted))
}

fn creation_time(process: HANDLE) -> Option<u64> {
    let mut created = FILETIME::default();
    let mut exited = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: valid process handle and out-parameters. Same value as
    // `trapd_platform::procstart::process_start_time` reads for the pid.
    let ok = unsafe { GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user) };
    (ok != 0).then_some(((created.dwHighDateTime as u64) << 32) | created.dwLowDateTime as u64)
}

pub fn run_step(step: &Planned, budget: Duration) -> StepOutcome {
    if budget.is_zero() {
        return StepOutcome {
            status: ExecStatus::Timeout,
            reason: Some("scenario_deadline".into()),
            ..failed(String::new())
        };
    }
    let Some(root) = system_root() else {
        return failed("no_system_root".into());
    };
    let job = match limited_job() {
        Ok(j) => j,
        Err(e) => return failed(e),
    };
    let token = match restricted_token() {
        Ok(t) => t,
        Err(e) => return failed(e),
    };
    let app = wide(&step.program);
    let mut cmdline = command_line(&step.program, &step.args);
    let env = environment(&root);
    let cwd = wide(&format!("{root}\\System32"));
    let si = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut pi = PROCESS_INFORMATION::default();
    // SAFETY: all strings are NUL-terminated UTF-16 that outlive the call;
    // the command line buffer is mutable as the API requires; no handles are
    // inherited.
    let ok = unsafe {
        CreateProcessAsUserW(
            token.0,
            app.as_ptr(),
            cmdline.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            env.as_ptr().cast(),
            cwd.as_ptr(),
            &si,
            &mut pi,
        )
    };
    if ok == 0 {
        // SAFETY: plain call.
        let err = unsafe { GetLastError() };
        // Another security product refused the image: the simulation was
        // blocked outside TRAPD, which is a result, not a runner failure.
        if err == ERROR_VIRUS_INFECTED || err == ERROR_ACCESS_DISABLED_BY_POLICY {
            return StepOutcome {
                status: ExecStatus::BlockedExternal,
                reason: Some(format!("create_process: os error {err}")),
                ..failed(String::new())
            };
        }
        return failed(format!("create_process: os error {err}"));
    }
    let process = Owned(pi.hProcess);
    let thread = Owned(pi.hThread);
    let pid = pi.dwProcessId as i32;
    let kill_suspended = |reason: String| {
        // SAFETY: our own, still suspended child.
        unsafe { TerminateProcess(process.0, 1) };
        failed(reason)
    };
    // SAFETY: valid handles.
    if unsafe { AssignProcessToJobObject(job.0, process.0) } == 0 {
        return kill_suspended(last_error("job_assign"));
    }
    let Some(start) = creation_time(process.0) else {
        return kill_suspended("no_start_time".into());
    };
    if !registry::add_child(pid, start) {
        return kill_suspended("registry_refused".into());
    }
    // SAFETY: valid thread handle of our suspended child.
    if unsafe { ResumeThread(thread.0) } == u32::MAX {
        let out = kill_suspended(last_error("resume"));
        registry::child_reaped(pid);
        return out;
    }
    drop(thread);

    let ms = budget.as_millis().min(u128::from(u32::MAX - 1)) as u32;
    // SAFETY: valid process handle.
    let timed_out = unsafe { WaitForSingleObject(process.0, ms) } != WAIT_OBJECT_0;
    if timed_out {
        // SAFETY: valid job handle; then wait for the child to be gone.
        unsafe {
            TerminateJobObject(job.0, 1);
            WaitForSingleObject(process.0, 5_000);
        }
    }
    let mut code = 0u32;
    // SAFETY: valid process handle and out-parameter.
    let exit_code = (unsafe { GetExitCodeProcess(process.0, &mut code) } != 0).then_some(code);
    registry::child_reaped(pid);
    // Descendants left behind go with the job.
    // SAFETY: valid job handle.
    let cleaned = unsafe { TerminateJobObject(job.0, 1) } != 0;
    drop(process);
    drop(job);

    let mut out = StepOutcome {
        status: ExecStatus::Executed,
        reason: None,
        pid: Some(pid),
        start: Some(start),
        exit_code: exit_code.map(|c| c as i32),
        cleaned,
    };
    if timed_out {
        out.status = ExecStatus::Timeout;
        out.reason = Some("scenario_deadline".into());
    } else if super::super::policy_killed(pid) {
        out.status = ExecStatus::KilledByPolicy;
        out.reason = Some(format!("exit {code}"));
    }
    out
}

pub struct Decoy;

impl Decoy {
    pub fn remove(self) -> bool {
        true
    }
}

/// Decoys are Linux-only (catalog lint).
pub fn decoy_ready() -> Result<(), String> {
    Err("decoy_linux_only".into())
}

/// memfd steps are Linux-only (catalog lint).
pub fn memfd_ready() -> Result<(), String> {
    Err("memfd_linux_only".into())
}

pub fn stage_empty_file(_path: &str) -> Result<Decoy, String> {
    Err("runner_unavailable".into())
}

pub fn stage_decoy(_name: &str) -> Result<Decoy, String> {
    Err("decoy_linux_only".into())
}

pub fn remove_stale_decoys() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_line_quotes_whole_arguments() {
        let s = String::from_utf16_lossy(&command_line(
            r"C:\Windows\System32\cmd.exe",
            &["/D".into(), "/C".into(), "rem certutil -urlcache x".into()],
        ));
        assert_eq!(
            s.trim_end_matches('\0'),
            r#""C:\Windows\System32\cmd.exe" /D /C "rem certutil -urlcache x""#
        );
    }

    #[test]
    fn catalog_programs_expand_to_system32() {
        let p = expand_program(r"%SystemRoot%\System32\whoami.exe");
        assert!(
            p.to_ascii_lowercase().ends_with(r"\system32\whoami.exe"),
            "{p}"
        );
        assert!(!p.contains('%'));
    }
}
