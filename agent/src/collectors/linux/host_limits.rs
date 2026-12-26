//! Which start failures of a sensor hold for as long as the agent runs.
//!
//! The supervisor retries a failed collector. Where the unit lacks a capability
//! or the kernel lacks an interface, every retry would fail the same way and
//! only repeat the message, so such an error is marked [`Permanent`]. An error
//! that is not clearly one of these is retried: a needless retry every five
//! minutes costs little, a sensor given up by mistake stays blind.

use aya::programs::ProgramError;

use crate::collectors::supervisor::Permanent;

fn cause_of(errno: i32) -> Option<&'static str> {
    // ENOTSUPP: kernel-internal, but bpf(2) returns it.
    const ENOTSUPP: i32 = 524;
    match errno {
        libc::EPERM | libc::EACCES => Some("permission_denied"),
        libc::ENOSYS
        | libc::EAFNOSUPPORT
        | libc::EPROTONOSUPPORT
        | libc::ESOCKTNOSUPPORT
        | libc::EOPNOTSUPP
        | ENOTSUPP => Some("kernel_unsupported"),
        _ => None,
    }
}

/// For BPF_PROG_LOAD, where these are the verifier's answers: EACCES there is
/// no missing permission.
fn load_cause_of(errno: i32) -> Option<&'static str> {
    match errno {
        libc::EINVAL | libc::EACCES | libc::E2BIG => Some("kernel_unsupported"),
        other => cause_of(other),
    }
}

fn errno_of(error: &anyhow::Error) -> Option<i32> {
    error
        .chain()
        .find_map(|e| e.downcast_ref::<std::io::Error>())
        .and_then(std::io::Error::raw_os_error)
}

fn marked(error: anyhow::Error, cause: Option<&'static str>) -> anyhow::Error {
    match cause {
        Some(cause) => error.context(Permanent(cause)),
        None => error,
    }
}

/// For the error of opening a socket.
pub(super) fn socket_error(error: anyhow::Error) -> anyhow::Error {
    let cause = errno_of(&error).and_then(cause_of);
    marked(error, cause)
}

/// For the error of loading or attaching the eBPF object. Anything else (the
/// file cannot be read, a map is missing in it) is returned as it is: a package
/// upgrade replaces the file while the agent runs.
pub(super) fn ebpf_error(error: anyhow::Error) -> anyhow::Error {
    if super::perf_sysctl::report_attach_failure(&error) {
        return error.context(Permanent("perf_event_paranoid"));
    }
    let from_kernel = error.chain().any(|e| {
        e.is::<aya::EbpfError>() || e.is::<ProgramError>() || e.is::<aya::maps::MapError>()
    });
    if !from_kernel {
        return error;
    }
    let load_errno = error.chain().find_map(|e| match e.downcast_ref()? {
        ProgramError::LoadError { io_error, .. } => io_error.raw_os_error(),
        _ => None,
    });
    let cause = match load_errno {
        Some(errno) => load_cause_of(errno),
        None => errno_of(&error).and_then(cause_of),
    };
    marked(error, cause)
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Context;

    fn cause(error: &anyhow::Error) -> Option<&'static str> {
        error.downcast_ref::<Permanent>().map(|p| p.0)
    }

    fn os(errno: i32) -> std::io::Error {
        std::io::Error::from_raw_os_error(errno)
    }

    fn syscall(call: &'static str, errno: i32) -> anyhow::Error {
        anyhow::Error::new(ProgramError::SyscallError(aya::sys::SyscallError {
            call,
            io_error: os(errno),
        }))
        .context("failed to attach")
    }

    #[test]
    fn a_missing_capability_or_address_family_is_permanent_for_a_socket() {
        let of = |errno| {
            let e = Err::<(), _>(os(errno)).context("open socket").unwrap_err();
            cause(&socket_error(e))
        };
        assert_eq!(of(libc::EPERM), Some("permission_denied"));
        assert_eq!(of(libc::EAFNOSUPPORT), Some("kernel_unsupported"));
        for errno in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
            assert_eq!(of(errno), None, "errno {errno}");
        }
        assert_eq!(cause(&socket_error(anyhow::anyhow!("no errno"))), None);
    }

    #[test]
    fn what_the_kernel_refuses_ebpf_is_permanent() {
        let of = |e| cause(&ebpf_error(e));
        assert_eq!(
            of(syscall("bpf_prog_load", libc::EPERM)),
            Some("permission_denied")
        );
        assert_eq!(
            of(syscall("bpf_link_create", libc::ENOSYS)),
            Some("kernel_unsupported")
        );
        let map = aya::EbpfError::MapError(aya::maps::MapError::CreateError {
            name: "EXEC_EVENTS".into(),
            code: -1,
            io_error: os(libc::EPERM),
        });
        assert_eq!(of(anyhow::Error::new(map)), Some("permission_denied"));
        assert_eq!(load_cause_of(libc::EACCES), Some("kernel_unsupported"));
        assert_eq!(load_cause_of(libc::EPERM), Some("permission_denied"));
        assert_eq!(load_cause_of(libc::ENOMEM), None);
    }

    #[test]
    fn a_shortage_or_an_unreadable_object_is_retried() {
        let of = |e| cause(&ebpf_error(e));
        assert_eq!(of(syscall("bpf_map_create", libc::ENOMEM)), None);
        assert_eq!(of(syscall("bpf_map_create", libc::EMFILE)), None);
        let file = Err::<(), _>(os(libc::EACCES))
            .context("cannot read eBPF binary")
            .unwrap_err();
        assert_eq!(of(file), None);
        assert_eq!(of(anyhow::anyhow!("map 'X' not found")), None);
    }

    #[test]
    fn the_mark_keeps_the_original_message() {
        let e = ebpf_error(syscall("bpf_prog_load", libc::EPERM));
        let text = format!("{e:#}");
        assert!(text.contains("permission_denied") && text.contains("failed to attach"));
    }
}
