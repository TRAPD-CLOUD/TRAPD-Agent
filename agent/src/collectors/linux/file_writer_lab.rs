//! Who is named for a file change, measured with real programs against both
//! sensors as the service runs them: the agent in a mount namespace of its own,
//! the writers in PID 1's. As root on a disposable machine:
//!   systemd-run --pipe --wait -p ProtectSystem=strict -p ProtectHome=read-only \
//!     -E TRAPD_EBPF_PATH=... <test binary> --ignored --nocapture file_writer_lab
//!
//! Everything it creates is below `trapd-lab-<pid>` in `/tmp`, `/etc` and
//! `/dev/shm`.

use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use crate::collectors::Collector;
use crate::config::AgentConfig;
use crate::schema::{AgentEvent, EventData, FilesystemOperation};

/// Tens of thousands of events per run, and millions of opens in the cost test,
/// which an agent installed on the same machine records too: not next to one that
/// is in use.
const CHANGES: usize = 50;
const BURST: usize = 3000;

/// Paths as the writers see them, and the same tree reached through PID 1's
/// root, because the test's own view of it is read-only.
fn on_host(path: &str) -> PathBuf {
    Path::new("/proc/1/root").join(path.trim_start_matches('/'))
}

/// `program` in the mount namespace of PID 1. `nsenter`, `unshare` and `chroot`
/// exec it, so it keeps the process id of the returned child.
fn host(args: &[&str]) -> Child {
    Command::new("nsenter")
        .args(["-t", "1", "-m", "--"])
        .args(args)
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap()
}

fn run(args: &[&str]) -> i32 {
    let mut child = host(args);
    let pid = child.id() as i32;
    assert!(child.wait().unwrap().success(), "{args:?}");
    pid
}

/// Which process changes which path in which case.
#[derive(Default)]
struct Expected {
    order: Vec<&'static str>,
    paths: HashMap<(String, bool), (&'static str, i32)>,
}

impl Expected {
    fn change(&mut self, case: &'static str, path: &str, deleted: bool, pid: i32) {
        if !self.order.contains(&case) {
            self.order.push(case);
        }
        self.paths.insert((path.to_owned(), deleted), (case, pid));
    }
}

/// Events of one case: the right writer, none, a wrong one.
type Tally = HashMap<&'static str, [usize; 3]>;

fn tally(expected: &Expected, events: &[AgentEvent]) -> Tally {
    let mut tally = Tally::new();
    for event in events {
        let EventData::Filesystem(change) = &event.data else {
            continue;
        };
        let deleted = change.operation == FilesystemOperation::Deleted;
        let Some((case, pid)) = expected.paths.get(&(change.path.clone(), deleted)) else {
            continue;
        };
        let slot = match &change.actor {
            Some(actor) if actor.pid == *pid => 0,
            None => 1,
            Some(actor) => {
                println!("wrong: {} by {pid}, named {actor:?}", change.path);
                2
            }
        };
        tally.entry(case).or_default()[slot] += 1;
    }
    tally
}

/// All writers one after the other. Blocks.
fn write_everything(dir: &str, etc: &str) -> Expected {
    let mut expected = Expected::default();
    let own = std::process::id() as i32;
    let prepared = |path: &str| std::fs::write(on_host(path), b"prepared").unwrap();
    prepared(&format!("{dir}/source"));

    for i in 0..CHANGES {
        let path = format!("{dir}/tee-{i}");
        expected.change("tee", &path, false, run(&["tee", &path]));
        let path = format!("{dir}/cp-{i}");
        let source = format!("{dir}/source");
        expected.change("cp", &path, false, run(&["cp", &source, &path]));
        let path = format!("{etc}/cp-{i}");
        expected.change("cp in /etc", &path, false, run(&["cp", &source, &path]));
        let (old, new) = (format!("{dir}/mv-old-{i}"), format!("{dir}/mv-{i}"));
        prepared(&old);
        let pid = run(&["mv", &old, &new]);
        expected.change("mv, old name", &old, true, pid);
        expected.change("mv, new name", &new, false, pid);
        let path = format!("{dir}/rm-{i}");
        prepared(&path);
        expected.change("rm", &path, true, run(&["rm", &path]));
        let path = format!("{dir}/sh-{i}");
        let script = format!("echo x > {path}");
        expected.change("sh redirect", &path, false, run(&["sh", "-c", &script]));
        let script = format!("cd {dir} && echo x > relative-{i}");
        let pid = run(&["sh", "-c", &script]);
        let path = format!("{dir}/relative-{i}");
        expected.change("relative path", &path, false, pid);
        let path = format!("{dir}/dotted-{i}");
        let dotted = format!("/.{dir}//./dotted-{i}");
        expected.change("path with /./", &path, false, run(&["tee", &dotted]));
    }

    let pid = run(&[
        "sh",
        "-c",
        &format!("i=0; while [ $i -lt {CHANGES} ]; do echo x > {dir}/loop-$i; i=$((i+1)); sleep 0.05; done"),
    ]);
    for i in 0..CHANGES {
        expected.change("long-running shell", &format!("{dir}/loop-{i}"), false, pid);
    }
    let pid = run(&[
        "sh",
        "-c",
        &format!(
            "i=0; while [ $i -lt 200 ]; do echo x >> {dir}/append; i=$((i+1)); sleep 0.05; done"
        ),
    ]);
    expected.change("appends to one file", &format!("{dir}/append"), false, pid);

    // Another file at the same path: a tmpfs over the directory in a private
    // mount namespace, a jail, and a bind mount of the root as a jail. While
    // it writes there, this process changes the host's file through a
    // descriptor opened long before, which leaves no writer to be found.
    let jail = format!("{dir}/jail");
    let script = format!(
        "mkdir -p {jail}{dir} {jail}/usr/bin {jail}/etc && cp /usr/bin/tee {jail}/tee && \
         for l in $(ldd /usr/bin/tee | grep -o '/[^ ]*'); do mkdir -p {jail}$(dirname $l); cp $l {jail}$l; done"
    );
    run(&["sh", "-c", &script]);
    let mut held = Vec::new();
    for case in ["ns", "jail", "bound"] {
        for i in 0..CHANGES {
            let path = format!("{dir}/other-{case}-{i}");
            prepared(&path);
            let file = std::fs::OpenOptions::new()
                .append(true)
                .open(on_host(&path))
                .unwrap();
            held.push((case, path, file));
        }
    }
    std::thread::sleep(Duration::from_secs(5));
    let bound =
        format!("mount --bind / /mnt && mount -t tmpfs none /mnt{dir} && exec chroot /mnt tee");
    for (case, path, mut file) in held {
        use std::io::Write;
        let (case, mut child) = match case {
            "ns" => {
                let script = format!("mount -t tmpfs none {dir} && exec tee {path}");
                let args = ["unshare", "-m", "sh", "-c", &script];
                ("another file in a private namespace", host(&args))
            }
            "jail" => {
                let args = ["chroot", &jail, "/tee", &path];
                ("another file in a chroot", host(&args))
            }
            _ => {
                let script = format!("{bound} {path}");
                let args = ["unshare", "-m", "sh", "-c", &script];
                ("another file in a chroot into a mount", host(&args))
            }
        };
        file.write_all(b"changed").unwrap();
        child.wait().unwrap();
        file.write_all(b"changed").unwrap();
        expected.change(case, &path, false, own);
    }

    // The same file, written from a private mount namespace.
    for i in 0..CHANGES {
        let path = format!("{dir}/private-{i}");
        let pid = run(&["unshare", "-m", "tee", &path]);
        expected.change("same file from a private namespace", &path, false, pid);
    }

    // One process writes the path relative to its directory, another one
    // tries to open it by its full name and is refused.
    run(&["sh", "-c", &format!("chmod 755 {dir}")]);
    for i in 0..CHANGES {
        let path = format!("{dir}/refused-{i}");
        let script =
            format!("cd {dir} && echo x > refused-{i} && sleep 0.05 && echo x >> refused-{i}");
        let writer = host(&["sh", "-c", &script]);
        let pid = writer.id() as i32;
        for _ in 0..3 {
            let _ = host(&["setpriv", "--reuid=65534", "--clear-groups", "tee", &path]).wait();
        }
        let mut writer = writer;
        writer.wait().unwrap();
        expected.change("refused open next to a relative write", &path, false, pid);
    }

    // The write comes through a descriptor opened long ago, and the only open
    // of the path nearby is one that was refused.
    let mut held = Vec::new();
    for i in 0..CHANGES {
        let path = format!("{dir}/old-descriptor-{i}");
        prepared(&path);
        let mut options = std::fs::OpenOptions::new();
        held.push((options.append(true).open(on_host(&path)).unwrap(), path));
    }
    std::thread::sleep(Duration::from_secs(5));
    for (mut file, path) in held {
        use std::io::Write;
        let _ = host(&["setpriv", "--reuid=65534", "--clear-groups", "tee", &path]).wait();
        file.write_all(b"changed").unwrap();
        let case = "refused open next to an old descriptor";
        expected.change(case, &path, false, own);
    }

    // Many files at once by one process.
    let script = format!(
        "mkdir {dir}/many-src {dir}/many && cd {dir}/many-src && seq {BURST} | split -l 1 -a 4 - f && sleep 3 && \
         exec cp {dir}/many-src/* {dir}/many/"
    );
    let pid = run(&["sh", "-c", &script]);
    for entry in std::fs::read_dir(on_host(&format!("{dir}/many"))).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        expected.change(
            "many files at once",
            &format!("{dir}/many/{name}"),
            false,
            pid,
        );
    }
    expected
}

/// What one open for writing costs with the kernel side attached. The agent
/// skips its own records, so nothing else runs per open.
fn open_cost(what: &str, path: &str) {
    const OPENS: u32 = 50_000;
    let mut best = Duration::MAX;
    for _ in 0..20 {
        let start = std::time::Instant::now();
        for _ in 0..OPENS {
            let null = std::fs::OpenOptions::new().write(true).open(path);
            drop(null.unwrap());
        }
        best = best.min(start.elapsed() / OPENS);
    }
    println!("one open for writing and close, {what}, best of 20 rounds: {best:?}");
}

/// Processes that name files from a directory. Blocks.
fn write_relative(bases: &[(&'static [&'static str; 13], String)]) -> Expected {
    let mut expected = Expected::default();
    let own = std::process::id() as i32;
    let sh = |script: String| run(&["sh", "-c", &script]);
    let prepared = |path: &str| std::fs::write(on_host(path), b"prepared").unwrap();
    for (cases, dir) in bases {
        let [redirect, remove, two, moved, python, chroot, middle, last, dots, private, other, bound, held] =
            cases;
        // The sensor watches new directories a moment after they appear.
        sh(format!(
            "cd {dir} && mkdir sub real jail before && ln -s real middle && echo x > source && \
             mkdir -p $(seq -f 'tree-%g' 0 {}) && cp /usr/bin/tee jail/ && \
             for l in $(ldd /usr/bin/tee | grep -o '/[^ ]*'); do mkdir -p jail$(dirname $l); cp $l jail$l; done",
            CHANGES - 1
        ));
        for i in 0..CHANGES {
            for name in ["tree-{i}/f", "bound-{i}", "held-{i}", "other-{i}"] {
                prepared(&format!("{dir}/{}", name.replace("{i}", &i.to_string())));
            }
        }
        std::thread::sleep(Duration::from_secs(3));
        for i in 0..CHANGES {
            let pid = sh(format!("cd {dir} && echo x > redirect-{i}"));
            expected.change(redirect, &format!("{dir}/redirect-{i}"), false, pid);
            let pid = run(&["rm", "-r", &format!("{dir}/tree-{i}")]);
            expected.change(remove, &format!("{dir}/tree-{i}/f"), true, pid);
            expected.change(remove, &format!("{dir}/tree-{i}"), true, pid);
            let pid = sh(format!("cd {dir} && exec cp source ./sub/two-{i}"));
            expected.change(two, &format!("{dir}/sub/two-{i}"), false, pid);
            let script = format!(
                "import os; d = os.open('{dir}/sub', os.O_RDONLY); \
                 os.close(os.open('fd-{i}', os.O_CREAT | os.O_WRONLY, dir_fd=d)); \
                 os.rename('fd-{i}', 'fd-new-{i}', src_dir_fd=d, dst_dir_fd=d); \
                 os.unlink('fd-new-{i}', dir_fd=d)"
            );
            let pid = run(&["python3", "-S", "-c", &script]);
            for name in ["fd", "fd-new"] {
                for deleted in [false, true] {
                    expected.change(python, &format!("{dir}/sub/{name}-{i}"), deleted, pid);
                }
            }
            // Its files are those of the host, whatever its root directory.
            let script = format!("cd {dir}/jail && exec chroot . /tee inside-{i}");
            let pid = sh(script);
            expected.change(chroot, &format!("{dir}/jail/inside-{i}"), false, pid);
            let pid = sh(format!("cd {dir} && echo x > middle/real-{i}"));
            expected.change(middle, &format!("{dir}/real/real-{i}"), false, pid);
            // Nobody sees `ln`; the shell only opens what the link leads to.
            sh(format!(
                "cd {dir} && ln -s source last-{i} && echo x > last-{i}"
            ));
            expected.change(last, &format!("{dir}/last-{i}"), false, own);
            let pid = sh(format!("cd {dir}/sub && echo x > ../dots-{i}"));
            expected.change(dots, &format!("{dir}/dots-{i}"), false, pid);
            let script = format!("cd {dir} && exec tee private-{i}");
            let pid = run(&["unshare", "-m", "sh", "-c", &script]);
            expected.change(private, &format!("{dir}/private-{i}"), false, pid);
        }
        // The directory is renamed under a process that stands in it.
        let pid = sh(format!(
            "cd {dir}/before && mv {dir}/before {dir}/after && sleep 1 && i=0 && \
             while [ $i -lt {CHANGES} ]; do echo x > in-$i; i=$((i+1)); sleep 0.02; done"
        ));
        for i in 0..CHANGES {
            expected.change(moved, &format!("{dir}/after/in-{i}"), false, pid);
        }
        // This process changes the host's file through an old descriptor while
        // others open something else by the same relative name.
        let open = |name: &str| {
            let path = on_host(&format!("{dir}/{name}"));
            std::fs::OpenOptions::new().append(true).open(path).unwrap()
        };
        let files: Vec<_> = (0..CHANGES)
            .map(|i| {
                (
                    i,
                    ["other", "bound", "held"].map(|n| open(&format!("{n}-{i}"))),
                )
            })
            .collect();
        std::thread::sleep(Duration::from_secs(3));
        for (i, [mut other_file, mut bound_file, mut held_file]) in files {
            use std::io::Write;
            let script = format!("mount -t tmpfs none {dir} && cd {dir} && exec tee other-{i}");
            run(&["unshare", "-m", "sh", "-c", &script]);
            other_file.write_all(b"changed").unwrap();
            expected.change(other, &format!("{dir}/other-{i}"), false, own);
            let script = format!("cd {dir} && mount --bind source bound-{i} && exec tee bound-{i}");
            run(&["unshare", "-m", "sh", "-c", &script]);
            bound_file.write_all(b"changed").unwrap();
            expected.change(bound, &format!("{dir}/bound-{i}"), false, own);
            let script =
                format!("cd {dir} && exec setpriv --reuid=65534 --clear-groups tee held-{i}");
            let _ = host(&["sh", "-c", &script]).wait();
            held_file.write_all(b"changed").unwrap();
            expected.change(held, &format!("{dir}/held-{i}"), false, own);
        }
    }
    expected
}

/// Run `work` in `dirs` next to both sensors, print who was named and check
/// that nobody was named wrongly and the writers of `named` were named.
async fn lab(
    dirs: Vec<String>,
    watched: Vec<String>,
    named: &[&str],
    work: impl FnOnce() -> Expected + Send + 'static,
) {
    let ino = |ns: &str| std::fs::metadata(ns).unwrap().ino();
    assert_ne!(ino("/proc/self/ns/mnt"), ino("/proc/1/ns/mnt"));
    let mut args = vec!["mkdir", "-m", "755"];
    args.extend(dirs.iter().map(String::as_str));
    run(&args);

    let (tx, mut rx) = tokio::sync::mpsc::channel(262_144);
    let syscalls = tx.clone();
    tokio::spawn(async move {
        super::ebpf_syscalls::EbpfSyscallCollector::new()
            .run(syscalls, "agent".into(), "host".into())
            .await
            .unwrap()
    });
    let cfg = Arc::new(RwLock::new(AgentConfig {
        fim_enabled: false,
        fim_paths: watched,
        ..AgentConfig::default()
    }));
    tokio::spawn(async move {
        super::filesystem::FilesystemCollector::new(cfg)
            .run(tx, "agent".into(), "host".into())
            .await
            .unwrap()
    });
    tokio::time::sleep(Duration::from_secs(4)).await;

    let mut work = tokio::task::spawn_blocking(work);
    let mut events = Vec::new();
    let expected = loop {
        tokio::select! {
            done = &mut work => break done,
            Some(event) = rx.recv() => events.push(event),
        }
    };
    let end = tokio::time::Instant::now() + Duration::from_secs(3);
    while let Ok(Some(event)) = tokio::time::timeout_at(end, rx.recv()).await {
        events.push(event);
    }
    let mut args = vec!["rm", "-rf"];
    args.extend(dirs.iter().map(String::as_str));
    run(&args);

    let expected = expected.unwrap();
    let tally = tally(&expected, &events);
    println!("{:<50} {:>6} {:>6} {:>6}", "case", "right", "none", "wrong");
    for case in &expected.order {
        let [right, none, wrong] = tally.get(case).copied().unwrap_or_default();
        println!("{case:<50} {right:>6} {none:>6} {wrong:>6}");
    }
    for case in &expected.order {
        let [right, none, wrong] = tally.get(case).copied().unwrap_or_default();
        assert!(right + none > 0, "{case}: no event");
        assert_eq!(wrong, 0, "{case}");
    }
    for case in named {
        let [right, none, _] = tally[case];
        assert!(right * 100 >= (right + none) * 95, "{case}: {none} unnamed");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root, eBPF and a mount namespace apart from PID 1's"]
async fn file_writer_lab_names_the_right_writer() {
    let dir = format!("/tmp/trapd-lab-{}", std::process::id());
    let etc = format!("/etc/trapd-lab-{}", std::process::id());
    let named = [
        "tee",
        "cp",
        "cp in /etc",
        "mv, old name",
        "mv, new name",
        "rm",
        "sh redirect",
        "path with /./",
        "long-running shell",
    ];
    lab(
        vec![dir.clone(), etc.clone()],
        vec![etc.clone()],
        &named,
        move || write_everything(&dir, &etc),
    )
    .await;
}

macro_rules! relative_cases {
    ($on:literal) => {
        [
            concat!("cd, sh redirect", $on),
            concat!("rm -r", $on),
            concat!("cd, cp to ./sub/x", $on),
            concat!("directory renamed under the writer", $on),
            concat!("create, rename, unlink by descriptor", $on),
            concat!("chroot, relative", $on),
            concat!("symbolic link on the way", $on),
            concat!("symbolic link created, then written", $on),
            concat!("../x", $on),
            concat!("same file from a private namespace", $on),
            concat!("other file: tmpfs over the directory", $on),
            concat!("other file: bind mount over the name", $on),
            concat!("refused relative open, old descriptor", $on),
        ]
    };
}
/// The first ones are to be named.
const RELATIVE_NAMED: usize = 6;
const ON_ETC: [&str; 13] = relative_cases!(" (/etc)");
const ON_TMPFS: [&str; 13] = relative_cases!(" (tmpfs)");

/// ext4 or XFS below `/etc`, tmpfs below `/dev/shm`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root, eBPF and a mount namespace apart from PID 1's"]
async fn file_writer_lab_names_writers_of_relative_paths() {
    let etc = format!("/etc/trapd-lab-{}", std::process::id());
    let shm = format!("/dev/shm/trapd-lab-{}", std::process::id());
    let dirs = vec![etc.clone(), shm.clone()];
    let named: Vec<_> = [ON_ETC, ON_TMPFS]
        .iter()
        .flat_map(|cases| &cases[..RELATIVE_NAMED])
        .copied()
        .collect();
    lab(dirs.clone(), dirs, &named, move || {
        write_relative(&[(&ON_ETC, etc), (&ON_TMPFS, shm)])
    })
    .await;
}

/// Measures only. With the object of an earlier version it shows the cost
/// without the root directory.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root and eBPF; a measurement"]
async fn cost_of_naming_a_writer() {
    let (tx, mut rx) = tokio::sync::mpsc::channel(4096);
    tokio::spawn(async move {
        super::ebpf_syscalls::EbpfSyscallCollector::new()
            .run(tx, "agent".into(), "host".into())
            .await
            .unwrap()
    });
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    tokio::time::sleep(Duration::from_secs(4)).await;
    tokio::task::spawn_blocking(|| {
        use super::mount_view::{MountViews, RootMount};
        std::env::set_current_dir("/dev").unwrap();
        open_cost("full path", "/dev/null");
        open_cost("relative path", "null");
        let start = std::time::Instant::now();
        let mut views = MountViews::new();
        println!("reading both mount tables: {:?}", start.elapsed());
        let pid = std::process::id();
        for (what, root) in [
            ("recorded root", RootMount::Top(u64::MAX - 1)),
            ("/proc", RootMount::Unknown),
        ] {
            let start = std::time::Instant::now();
            for _ in 0..100_000 {
                let path = std::hint::black_box("/home/user/.ssh/authorized_keys");
                std::hint::black_box(views.leads_to_same_file(root, pid, None, path));
            }
            println!("one path, {what}: {:?}", start.elapsed() / 100_000);
        }
    })
    .await
    .unwrap();
}
