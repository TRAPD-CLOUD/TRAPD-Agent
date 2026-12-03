//! Real-Time Response commands.

use std::time::Duration;

use base64::Engine as _;
use serde_json::{json, Value};

use crate::prevention::audit::AuditRecord;
use crate::prevention::rtr as response_rtr;
use crate::schema::{EventAction, Severity};

use super::{is_valid_target_pid, Engine};

impl Engine {
    /// Read `(rtr_enabled, rtr_max_artifact_bytes)` from the live config.
    pub(super) fn rtr_settings(&self) -> (bool, u64) {
        let settings = self.settings();
        (settings.rtr_enabled, settings.rtr_max_artifact_bytes)
    }

    /// Audit an RTR command that was refused because RTR is disabled.
    pub(super) fn rtr_refuse(&self, kind: &str, target: impl Into<String>, cmd_id: &str) {
        self.audit.command_rejected(
            cmd_id,
            kind,
            target,
            "RTR is disabled (set rtr_enabled=true to allow)",
            Value::Null,
        );
    }

    /// Execute a signed remediation script with a timeout, returning capped
    /// stdout/stderr in the audited result.
    pub(super) async fn cmd_run_script(
        &self,
        interpreter: Option<&str>,
        script_b64: &str,
        timeout_secs: Option<u64>,
        cmd_id: &str,
    ) {
        let (enabled, max_bytes) = self.rtr_settings();
        if !enabled {
            return self.rtr_refuse("rtr_run_script", "script", cmd_id);
        }
        let script = match base64::engine::general_purpose::STANDARD.decode(script_b64) {
            Ok(b) => match String::from_utf8(b) {
                Ok(s) => s,
                Err(_) => return self.rtr_refuse("rtr_run_script", "script", cmd_id),
            },
            Err(_) => return self.rtr_refuse("rtr_run_script", "script", cmd_id),
        };

        let prog = response_rtr::interpreter(interpreter);
        let script_args = response_rtr::script_args(&prog, &script);
        let timeout = Duration::from_secs(timeout_secs.unwrap_or(30).clamp(1, 300));

        let max = max_bytes as usize;
        let run = response_rtr::run_script_bounded(&prog, &script_args, timeout, max).await;
        let (success, code, note) = (run.success, run.code, run.note);
        let out_art = response_rtr::encode_prefix(&run.stdout, run.stdout_total);
        let err_cap = max.saturating_sub(out_art.b64.len()).max(1);
        let err_art = response_rtr::encode_prefix(
            &run.stderr[..run.stderr.len().min(err_cap)],
            run.stderr_total,
        );

        self.audit.record(
            AuditRecord::ok(
                EventAction::CommandAccepted,
                if success {
                    Severity::Info
                } else {
                    Severity::Medium
                },
                "rtr_run_script",
                prog.clone(),
                format!(
                    "ran script via {prog} (exit {}{})",
                    code.map(|c| c.to_string()).unwrap_or_else(|| "?".into()),
                    if note.is_empty() {
                        String::new()
                    } else {
                        format!(", {note}")
                    }
                ),
            )
            .success(success)
            .command_id(cmd_id)
            .details(json!({
                "interpreter": prog,
                "exit_code": code,
                "note": note,
                "stdout_b64": out_art.b64,
                "stdout_len": out_art.total_len,
                "stdout_truncated": out_art.truncated,
                "stderr_b64": err_art.b64,
                "stderr_len": err_art.total_len,
                "stderr_truncated": err_art.truncated,
            })),
        );
    }

    /// Read a file and return its capped contents as a base64 artifact.
    pub(super) fn cmd_collect_file(&self, path: &str, max_bytes: Option<u64>, cmd_id: &str) {
        let (enabled, default_max) = self.rtr_settings();
        if !enabled {
            return self.rtr_refuse("rtr_collect_file", path.to_string(), cmd_id);
        }
        let cap = max_bytes.unwrap_or(default_max).min(default_max) as usize;
        match response_rtr::collect_file(path, cap) {
            Ok(art) => {
                self.audit.record(
                    AuditRecord::ok(
                        EventAction::CommandAccepted,
                        Severity::Info,
                        "rtr_collect_file",
                        path,
                        format!(
                            "collected {} of {} bytes from {path}",
                            art.returned_len, art.total_len
                        ),
                    )
                    .command_id(cmd_id)
                    .details(json!({
                        "path": path,
                        "content_b64": art.b64,
                        "total_len": art.total_len,
                        "truncated": art.truncated,
                    })),
                );
            }
            Err(e) => self.audit.command_rejected(
                cmd_id,
                "rtr_collect_file",
                path,
                format!("collect_file failed: {e}"),
                Value::Null,
            ),
        }
    }

    /// List a directory (names, types, sizes) for triage.
    pub(super) fn cmd_list_directory(&self, path: &str, cmd_id: &str) {
        let (enabled, _) = self.rtr_settings();
        if !enabled {
            return self.rtr_refuse("rtr_list_directory", path.to_string(), cmd_id);
        }
        match std::fs::read_dir(path) {
            Ok(rd) => {
                let entries: Vec<serde_json::Value> = rd
                    .flatten()
                    .take(4096)
                    .map(|e| {
                        let md = e.metadata().ok();
                        json!({
                            "name": e.file_name().to_string_lossy(),
                            "dir": md.as_ref().map(|m| m.is_dir()).unwrap_or(false),
                            "size": md.as_ref().map(|m| m.len()).unwrap_or(0),
                        })
                    })
                    .collect();
                self.audit.record(
                    AuditRecord::ok(
                        EventAction::CommandAccepted,
                        Severity::Info,
                        "rtr_list_directory",
                        path,
                        format!("listed {} entries in {path}", entries.len()),
                    )
                    .command_id(cmd_id)
                    .details(json!({ "path": path, "entries": entries })),
                );
            }
            Err(e) => self.audit.command_rejected(
                cmd_id,
                "rtr_list_directory",
                path,
                format!("list_directory failed: {e}"),
                Value::Null,
            ),
        }
    }

    /// Read up to `cap` bytes of `pid`'s memory, anonymous-executable regions
    /// first. Returns the bytes, the number of regions read and a note for the
    /// audit trail when the process memory could not be opened.
    #[cfg(not(windows))]
    pub(super) fn read_process_memory(
        pid: i32,
        cap: u64,
        expected_start: Option<u64>,
    ) -> anyhow::Result<(Vec<u8>, usize, &'static str)> {
        use std::io::{Read, Seek, SeekFrom};

        let expected = expected_start
            .filter(|value| *value > 0)
            .ok_or_else(|| anyhow::anyhow!("unknown observed identity for pid {pid}; refusing"))?;
        let verify_generation = || -> anyhow::Result<()> {
            anyhow::ensure!(
                crate::telemetry::identity::process_start_time(pid) == Some(expected),
                "pid {pid} belongs to a different or unknown process; refusing"
            );
            Ok(())
        };
        verify_generation()?;

        let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap_or_default();
        let regions = response_rtr::dumpable_regions(&maps, cap);

        let mut buf = Vec::new();
        let mut mem = std::fs::File::open(format!("/proc/{pid}/mem"));
        // Check again after opening: subsequent reads use the retained memory
        // fd, which cannot switch to a recycled PID's address space.
        verify_generation()?;
        if let Ok(f) = mem.as_mut() {
            for (start, end) in &regions {
                if f.seek(SeekFrom::Start(*start)).is_err() {
                    continue;
                }
                let mut chunk = vec![0u8; (end - start) as usize];
                // Reads can short-read or fail per region (guard pages, races);
                // keep whatever we got and move on.
                if let Ok(n) = f.read(&mut chunk) {
                    buf.extend_from_slice(&chunk[..n]);
                }
            }
        }
        let note = if mem.is_err() {
            " (/proc/<pid>/mem unreadable — need CAP_SYS_PTRACE)"
        } else {
            ""
        };
        Ok((buf, regions.len(), note))
    }

    #[cfg(windows)]
    pub(super) fn read_process_memory(
        pid: i32,
        cap: u64,
        expected_start: Option<u64>,
    ) -> anyhow::Result<(Vec<u8>, usize, &'static str)> {
        let dump = crate::prevention::winproc::dump_memory(pid, cap, expected_start)?;
        Ok((dump.bytes, dump.regions, ""))
    }

    /// Dump a process's readable memory (anonymous-executable regions first) as
    /// a capped base64 artifact. Requires CAP_SYS_PTRACE / root to read
    /// `/proc/<pid>/mem`; partial reads are returned best-effort.
    pub(super) fn cmd_collect_process_memory(
        &self,
        pid: i32,
        max_bytes: Option<u64>,
        process_start_time: Option<u64>,
        cmd_id: &str,
    ) {
        let refuse = |reason: String| {
            self.audit.command_rejected(
                cmd_id,
                "rtr_collect_memory",
                format!("pid {pid}"),
                reason,
                json!({ "pid": pid, "process_start_time": process_start_time }),
            );
        };
        if !is_valid_target_pid(pid, std::process::id() as i32) {
            refuse(format!(
                "refusing PID-targeted command: invalid target pid {pid}"
            ));
            return;
        }

        let (enabled, default_max) = self.rtr_settings();
        if !enabled {
            return refuse("RTR is disabled (set rtr_enabled=true to allow)".into());
        }
        let cap = max_bytes.unwrap_or(default_max).min(default_max);

        let (buf, region_count, unreadable_note) =
            match Self::read_process_memory(pid, cap, process_start_time) {
                Ok(dump) => dump,
                Err(e) => {
                    return refuse(format!("process memory collection refused or failed: {e}"))
                }
            };
        if buf.is_empty() {
            return refuse(format!(
                "no readable memory returned for pid {pid}{unreadable_note}"
            ));
        }

        let art = response_rtr::cap_and_encode(&buf, cap as usize);
        self.audit.record(
            AuditRecord::ok(
                EventAction::CommandAccepted,
                Severity::Info,
                "rtr_collect_memory",
                format!("pid {pid}"),
                format!(
                    "dumped {} bytes from {} region(s) of pid {pid}{}",
                    art.returned_len, region_count, unreadable_note
                ),
            )
            .command_id(cmd_id)
            .details(json!({
                "pid": pid,
                "process_start_time": process_start_time,
                "regions": region_count,
                "memory_b64": art.b64,
                "total_len": art.total_len,
                "truncated": art.truncated,
            })),
        );
    }
}
