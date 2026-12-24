use super::*;
use crate::schema::{EventAction, EventClass, Severity};
use serde_json::json;

const O_WRONLY: u64 = 1;

fn at(s: u64) -> Instant {
    static BASE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    *BASE.get_or_init(Instant::now) + Duration::from_secs(s)
}

fn open(pid: i32, path: &str) -> AgentEvent {
    let data = json!({
        "pid": pid, "uid": 33, "gid": 33, "username": "www", "comm": "worker", "path": path,
        "flags": O_WRONLY, "exe": "/usr/bin/worker", "process_start_time": 77,
    });
    AgentEvent::new(
        "agent".into(),
        "host".into(),
        EventClass::Filesystem,
        EventAction::Open,
        Severity::Info,
        EventData::FileOpen(serde_json::from_value(data).unwrap()),
    )
}

fn data(e: &AgentEvent) -> &FileOpenData {
    match &e.data {
        EventData::FileOpen(d) => d,
        other => panic!("{other:?}"),
    }
}

/// Opens the events stand for.
fn told(events: &[AgentEvent]) -> u64 {
    events
        .iter()
        .map(|e| 1 + data(e).suppressed_repeats.unwrap_or(0))
        .sum()
}

/// Paths of shipped rules on file access, and more that an
/// investigation needs. A path may be added here, never taken away.
#[test]
fn paths_of_rules_stand_alone() {
    for path in [
        "/etc/shadow",
        "/etc/passwd",
        "/etc/crontab",
        "/etc/cron.d/x",
        "/etc/cron.daily/x",
        "/var/spool/cron/crontabs/root",
        "/var/spool/cron/atjobs/a0001",
        "/var/spool/at/a0001",
        "/etc/ld.so.preload",
        "/etc/ld.so.conf.d/x.conf",
        "/etc/profile.d/x",
        "/etc/environment",
        "/etc/bash.bashrc",
        "/etc/zsh/zshrc",
        "/etc/sudoers.d/x",
        "/etc/rc.local",
        "/etc/init.d/x",
        "/etc/update-motd.d/99-x",
        "/etc/pam.d/sshd",
        "/lib/security/pam_x.so",
        "/lib/x86_64-linux-gnu/security/pam_x",
        "/usr/lib/security/pam_x",
        "/usr/lib64/security/pam_x",
        "/etc/systemd/system/x",
        "/run/systemd/system/x",
        "/usr/lib/systemd/system/x",
        "/lib/systemd/system/x",
        "/home/u/.config/systemd/user/x",
        "/etc/udev/rules.d/x",
        "/lib/udev/rules.d/x",
        "/run/udev/rules.d/x",
        "/etc/xdg/autostart/x",
        "/home/u/.config/autostart/x",
        "/home/u/.bashrc",
        "/home/u/.bash_profile",
        "/home/u/.bash_login",
        "/home/u/.bash_logout",
        "/home/u/.profile",
        "/home/u/.zshrc",
        "/home/u/.zshenv",
        "/home/u/.zprofile",
        "/home/u/.bash_history",
        "/home/u/.ssh/authorized_keys",
        "/home/u/.ssh/id_ed25519",
        "/home/u/.aws/credentials",
        "/home/u/.kube/config",
        // Below another root.
        "/var/lib/docker/overlay2/x/diff/etc/cron.d/x",
        "/srv/chroot/etc/shadow",
        // Rules compare without case.
        "/home/u/.BashRC",
        // Not to be judged.
        "",
        "crontabs/tmp.x",
        "/tmp/../etc/x",
        "/tmp//x",
        // Investigation.
        "/usr/bin/ssh",
        "/snap/x/1/y",
        "/var/lib/docker/overlay2/x/merged/usr/bin/ssh",
        "/var/lib/dpkg/info/x.postinst",
        "/var/lib/kubelet/pki/x",
        "/home/u/bin/x",
        "/home/u/.local/bin/x",
        "/home/u/.bash_aliases",
        "/home/u/.pam_environment",
        "/home/u/.xprofile",
        "/home/u/.npmrc",
        "/home/u/.bashrc.d/x",
        "/home/u/.xsessionrc",
        "/home/u/.cshrc",
        "/home/u/.login",
        "/home/u/.config/openbox/autostart",
        "/home/u/.vim/plugin/x.vim",
        "/home/u/.config/rclone/rclone.conf",
        "/data/app/.git/config",
        "/data/app/.env",
        "/home/u/.gitconfig",
        "/home/u/.config/gh/hosts.yml",
        "/home/u/.config/fish/config.fish",
        "/data/libx.so.1",
        // Emptied by ftruncate, without a flag.
        "/var/log/auth.log",
        "/opt/app/bin/x",
        "/boot/grub/grub.cfg",
        "/var/www/html/x",
        "/tmp/.hidden",
        "/dev/shm/.x/y",
        "/tmp/payload.sh",
        "/home/u/x.so",
        "/dev/sda",
        "/dev/mem",
        "/dev/kmsg",
        "/proc/1/mem",
        "/proc/sys/kernel/core_pattern",
        "/proc/sysrq-trigger",
        "/proc/sys/kernel/comm",
        "/proc/self/root/usr/bin/comm",
        "/proc/1/root/data/comm",
        "/proc/self/cwd/comm",
        "/proc/12/task/13/root/comm",
        "/sys/kernel/x",
        "/sys/fs/cgroup/x/release_agent",
        "/sys/fs/cgroup/devices/x/devices.allow",
        "/var/log/wtmp",
        "/var/log/audit/audit.log",
    ] {
        assert!(stands_alone(path, O_WRONLY, &[]), "{path:?}");
    }
    let long = format!("/data/{}", "x".repeat(CUT_AT - 6));
    assert!(stands_alone(&long, O_WRONLY, &[]), "may be cut");
}

#[test]
fn noise_is_counted() {
    for path in [
        "/dev/null",
        "/dev/pts/0",
        "/tmp/x",
        "/dev/shm/sem.x",
        "/home/u/.cache/mozilla/x",
        "/var/lib/postgresql/16/main/base/1/2",
        "/var/cache/x",
        "/var/log/app.log",
        "/run/x.pid",
        "/proc/self/oom_score_adj",
        "/proc/12/task/13/comm",
        "/sys/fs/cgroup/system.slice/cgroup.procs",
    ] {
        assert!(!stands_alone(path, O_WRONLY, &[]), "{path}");
    }
    assert!(stands_alone("/var/log/app.log", O_WRONLY | O_TRUNC, &[]));
}

#[test]
fn the_setting_only_adds_directories() {
    let keep = parse_keep(" /Data/ledger : relative ::/x");
    assert_eq!(keep, ["/data/ledger", "/x"]);
    assert!(stands_alone("/data/ledger/a", O_WRONLY, &keep));
    assert!(!stands_alone("/data/other", O_WRONLY, &keep));
    assert!(stands_alone("/etc/cron.d/x", O_WRONLY, &keep));
    let many = vec!["/a"; KEEP_CAP + 9].join(":");
    assert_eq!(parse_keep(&many).len(), KEEP_CAP);
}

/// (path, others it stands for), sorted.
fn sums(events: &[AgentEvent]) -> Vec<(&str, u64)> {
    let mut all: Vec<_> = events
        .iter()
        .map(|e| {
            (
                data(e).path.as_str(),
                data(e).suppressed_repeats.unwrap_or(0),
            )
        })
        .collect();
    all.sort_unstable();
    all
}

#[test]
fn the_weight_stays_with_process_directory_and_type() {
    let mut c = OpenCounter::new(Vec::new());
    let mut out = Vec::new();
    for i in 0..30 {
        for path in [
            format!("/data/a/f{i}"),
            format!("/data/a/f{i}.locked"),
            format!("/var/cache/f.{i}"),
        ] {
            assert!(c.process(open(5, &path), at(i), &mut out).is_none());
        }
    }
    assert!(c.process(open(6, "/data/a/x"), at(30), &mut out).is_none());
    assert!(c.process(open(6, "/etc/x"), at(31), &mut out).is_some());
    assert!(out.is_empty());
    assert_eq!(c.next_deadline(), Some(at(60)));
    c.flush_due(at(60), &mut out);
    assert_eq!(
        sums(&out),
        [
            ("/data/a/f29", 29),
            ("/data/a/f29.locked", 29),
            ("/data/a/x", 0),
            ("/var/cache/f.29", 29),
        ]
    );
    assert_eq!(c.next_deadline(), None);
}

#[test]
fn no_program_or_user_answers_for_another() {
    let mut c = OpenCounter::new(Vec::new());
    let mut out = Vec::new();
    for (exe, uid) in [
        ("/tmp/evil", 1000),
        ("/usr/bin/touch", 1000),
        ("/tmp/evil", 0),
    ] {
        for _ in 0..3 {
            let mut event = open(5, "/data/x");
            if let EventData::FileOpen(d) = &mut event.data {
                (d.exe, d.uid) = (Some(exe.into()), uid);
            }
            c.process(event, at(0), &mut out);
        }
    }
    c.report(&mut out);
    assert_eq!(sums(&out), [("/data/x", 2); 3]);
}

#[test]
fn sinks_are_counted_per_program() {
    let mut c = OpenCounter::new(Vec::new());
    let mut out = Vec::new();
    for pid in 0..50 {
        c.process(open(pid, "/dev/null"), at(0), &mut out);
        c.process(open(pid, "/proc/self/oom_score_adj"), at(0), &mut out);
    }
    c.report(&mut out);
    assert_eq!((out.len(), told(&out)), (2, 100), "one per file");
}

#[test]
fn a_process_cannot_split_itself_by_its_name() {
    let mut c = OpenCounter::new(Vec::new());
    let mut out = Vec::new();
    for i in 0..2 * GROUPS_CAP {
        let mut event = open(5, "/data/x");
        if let EventData::FileOpen(d) = &mut event.data {
            d.comm = format!("n{i}");
        }
        c.process(event, at(0), &mut out);
    }
    c.report(&mut out);
    assert_eq!(out.len(), 1);
}

#[test]
fn marked_events_are_not_counted() {
    let mut c = OpenCounter::new(Vec::new());
    let mut out = Vec::new();
    let mut sensitive = open(5, "/data/x");
    let mut repeated = open(5, "/data/x");
    if let (EventData::FileOpen(a), EventData::FileOpen(b)) =
        (&mut sensitive.data, &mut repeated.data)
    {
        a.sensitive_class = Some("shadow".into());
        b.suppressed_repeats = Some(3);
    }
    assert!(c.process(sensitive, at(0), &mut out).is_some());
    assert!(c.process(repeated, at(0), &mut out).is_some());
}

/// Paths of control characters grow sixfold in JSON.
#[test]
fn hostile_paths_lose_no_open_and_make_no_big_event() {
    let mut c = OpenCounter::new(Vec::new());
    let mut out = Vec::new();
    let total = 3 * GROUPS_CAP + 5;
    let long = "\u{1}".repeat(230);
    for pid in 0..total {
        for i in 0..5 {
            let path = format!("/data/{long}{i}/f");
            assert!(c
                .process(open(pid as i32, &path), at(0), &mut out)
                .is_none());
        }
        assert!(c.groups.len() <= GROUPS_CAP);
    }
    c.report(&mut out);
    assert_eq!(told(&out), 5 * total as u64);
    for e in &out {
        let size = serde_json::to_vec(e).unwrap().len();
        assert!(size < 16 * 1024, "{size}");
        assert!(crate::pipeline::is_bulk(e), "gives way to evidence");
        crate::schema::ocsf::to_ocsf(&serde_json::to_value(e).unwrap()).unwrap();
    }
}
