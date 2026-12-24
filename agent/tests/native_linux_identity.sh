#!/usr/bin/env bash
# Record on a real kernel whether the process start times and boot ids the agent
# emits are the canonical process identity of ADR B-0025 D2 (TRAPD#667, #671).
# Runbook: docs/process-identity-validation.md.
#
#   native_linux_identity.sh AGENT_BIN EBPF_OBJECT OUT.json [PREVIOUS.json]
#
# Runs the agent offline, with temporary state, as root on this host: with the
# polling collector, with the eBPF sensors, and with each inside a time
# namespace whose boot-time clock is shifted by 100000 s. Expected values are
# read from /proc in the host's time namespace. PREVIOUS.json is the result of
# an earlier run on the same machine before a reboot.
#
# Every check is pass, fail or not_run with the reason. A check that could not
# be measured is never a pass, and `result` is pass only when none is open.
# Exit status: 0 pass, 1 fail (a wrong value was measured), 3 incomplete, 2 usage
# or aborted. OUT.json is removed first, so after an abort there is no result.
#
# Needs python3 (3.6 or newer) only. Use a disposable lab machine without an
# installed agent: the script sets kernel.ns_last_pid to provoke PID reuse, and
# mounts tracefs when the host has not.
set -euo pipefail
[[ $# -eq 3 || $# -eq 4 ]] || { echo "usage: $0 AGENT_BIN EBPF_OBJECT OUT.json [PREVIOUS.json]" >&2; exit 2; }
if [[ $# -eq 4 && $(realpath -m "$3") == "$(realpath -m "$4")" ]]; then
  echo "OUT.json would overwrite PREVIOUS.json" >&2; exit 2
fi
rm -f -- "$3" || exit 2
[[ $(id -u) == 0 ]] || { echo "needs root" >&2; exit 2; }
command -v python3 >/dev/null || { echo "needs python3" >&2; exit 2; }
[[ -x $1 ]] || { echo "not executable: $1" >&2; exit 2; }
[[ -e /sys/kernel/tracing/events ]] || mount -t tracefs nodev /sys/kernel/tracing 2>/dev/null || true
status=0
python3 - "$@" <<'PY' || status=$?
import ctypes, hashlib, json, os, platform, shutil, signal, subprocess, sys, tempfile, time

AGENT = os.path.realpath(sys.argv[1])
EBPF = os.path.realpath(sys.argv[2])
OUT = sys.argv[3]
PREVIOUS = sys.argv[4] if len(sys.argv) == 5 else None
SHIFT = 100000            # seconds the boot-time clock of the namespace is ahead
CLONE_NEWTIME = 0x80
HZ = os.sysconf("SC_CLK_TCK")
libc = ctypes.CDLL(None, use_errno=True)
work = tempfile.mkdtemp(prefix="trapd-identity.")
children, agents, checks = [], [], {}


class NotRun(Exception):
    """The check could not be measured here."""


def read(path):
    with open(path) as f:
        return f.read()


def ticks(pid):
    """Field 22 of /proc/<pid>/stat as this (host namespace) process reads it."""
    try:
        with open("/proc/%d/stat" % pid, "rb") as f:
            return int(f.read().rsplit(b")", 1)[1].split()[19])
    except (OSError, IndexError, ValueError):
        return None


def enter_time_namespace():
    """In a child: put the next child into a shifted time namespace."""
    if libc.unshare(CLONE_NEWTIME) != 0:
        raise OSError(ctypes.get_errno(), "unshare(CLONE_NEWTIME)")
    with open("/proc/self/timens_offsets", "w") as f:
        # Another offset for the clock of the kernel's event times.
        f.write("monotonic 7 0\nboottime %d 0\n" % SHIFT)


def spawn(action, shifted=False):
    """Fork a process that waits for a go before running `action`.

    Returns (pid, start, go). The start time is read while the process waits, so
    it is known even if `action` ends at once. go(False) lets it exit instead.
    """
    ready_r, ready_w = os.pipe()
    go_r, go_w = os.pipe()
    first = os.fork()
    if first == 0:
        try:
            if shifted:
                enter_time_namespace()
                if os.fork():
                    os._exit(0)  # the shifted process is reparented
            os.setpgid(0, 0)
            os.close(go_w)
            os.write(ready_w, b"%d\n" % os.getpid())
            os.close(ready_w)
            if os.read(go_r, 1):
                action()
        except BaseException as e:  # noqa: reported by the missing pid or event
            sys.stderr.write("child: %r\n" % (e,))
        os._exit(1)
    os.close(ready_w)
    os.close(go_r)
    line = b""
    while not line.endswith(b"\n"):
        chunk = os.read(ready_r, 32)
        if not chunk:
            break
        line += chunk
    os.close(ready_r)
    if shifted:
        os.waitpid(first, 0)
    if not line:
        os.close(go_w)
        if not shifted:
            os.waitpid(first, 0)
        raise NotRun("could not start the test process")
    pid = int(line)
    start = ticks(pid)

    def go(run=True):
        if run:
            os.write(go_w, b"g")
        os.close(go_w)
    if start is None:
        go(False)
        raise NotRun("start time of the test process unreadable")
    children.append((pid, start))
    return pid, start, go


def exec_sleep():
    os.execvp("sleep", ["sleep", "600"])


def sleeper(shifted=False):
    pid, start, go = spawn(exec_sleep, shifted)
    go()
    return pid, start


def end(pid, start):
    """Kill and reap the process that started at `start`; a later owner of its
    PID is left alone."""
    if ticks(pid) != start:
        return
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass
    try:
        os.waitpid(pid, 0)
    except OSError:
        deadline = time.time() + 5  # not our child: wait until init reaped it
        while ticks(pid) == start and time.time() < deadline:
            time.sleep(0.05)


class Agent:
    """One offline agent run; its events are read from its standard output."""

    def __init__(self, name, ebpf, shifted=False):
        self.name, self.ebpf, self.shifted = name, ebpf, shifted
        self.dir = os.path.join(work, name)
        for sub in ("state", "log", "config"):
            os.makedirs(os.path.join(self.dir, sub), mode=0o700)
        env = dict(
            os.environ, TRAPD_OFFLINE="1", TRAPD_OUTPUT="stdout", RUST_LOG="info",
            TRAPD_STATE_DIR=self.dir + "/state", TRAPD_LOG_DIR=self.dir + "/log",
            TRAPD_CONFIG_DIR=self.dir + "/config",
            TRAPD_EBPF_PATH=EBPF if ebpf else "/nonexistent")
        self.events_path, self.log_path = self.dir + "/events", self.dir + "/agent.log"

        def run():
            os.dup2(os.open(self.events_path, os.O_WRONLY | os.O_CREAT, 0o600), 1)
            os.dup2(os.open(self.log_path, os.O_WRONLY | os.O_CREAT, 0o600), 2)
            os.execve(AGENT, [AGENT], env)
        self.sentinel, self.sentinel_start = sleeper()
        self.pid, self.start, go = spawn(run, shifted)
        agents.append(self)
        go()

    def log(self):
        return open(self.log_path, errors="replace").read() if os.path.exists(self.log_path) else ""

    def alive(self):
        if ticks(self.pid) != self.start:
            return False
        try:
            return os.waitpid(self.pid, os.WNOHANG)[0] == 0
        except OSError:
            return True  # not our child, and still the process we started

    def events(self):
        out = []
        if not os.path.exists(self.events_path):
            return out
        for line in open(self.events_path, errors="replace"):
            try:
                event = json.loads(line)
            except ValueError:
                continue  # the line still being written
            trapd = event.get("unmapped", {}).get("trapd")
            if isinstance(trapd, dict) and isinstance(trapd.get("data"), dict):
                trapd["time_ms"] = event.get("time")
                out.append(trapd)
        return out

    def find(self, action, pid, source=None, timeout=25, **data):
        """Events of `action` about `pid`; waits for the first one."""
        deadline = time.time() + timeout
        while True:
            found = [
                e for e in self.events()
                if e.get("action") == action and e["data"].get("pid") == pid
                and (source is None or (e.get("origin") or {}).get("source") == source)
                and all(e["data"].get(k) == v for k, v in data.items())]
            if found or time.time() > deadline:
                return found
            if not self.alive():
                raise NotRun("agent %s exited: %s" % (self.name, self.log()[-400:]))
            time.sleep(0.5)

    def ready(self):
        # The poller starts with a scan for SUID files; the baseline follows.
        if not self.find("snapshot", self.sentinel, timeout=300):
            raise NotRun("agent %s: no process baseline within 300 s" % self.name)
        if self.ebpf and "eBPF exec tracer attached" not in self.log():
            raise NotRun("the eBPF exec tracer did not attach: " + " | ".join(
                l for l in self.log().splitlines() if "bpf" in l.lower())[-600:])
        return self

    def stop(self):
        if self.alive():
            os.kill(self.pid, signal.SIGTERM)
            deadline = time.time() + 15
            while self.alive() and time.time() < deadline:
                time.sleep(0.2)
        end(self.pid, self.start)
        end(self.sentinel, self.sentinel_start)


def check(name, fn):
    """Run one check. `fn` returns its evidence, raises AssertionError on a
    wrong value and NotRun when there was nothing to compare."""
    if name in checks:
        raise RuntimeError("duplicate check " + name)
    try:
        evidence = fn()
        if not evidence:
            raise NotRun("no evidence collected")
        checks[name] = {"status": "pass", "evidence": evidence}
    except AssertionError as e:
        checks[name] = {"status": "fail", "detail": str(e)}
    except NotRun as e:
        checks[name] = {"status": "not_run", "detail": str(e)}
    except Exception as e:  # a defect of the script or host is not a result
        checks[name] = {"status": "not_run", "detail": "%s: %s" % (type(e).__name__, e)}
    print("%-34s %s" % (name, checks[name]["status"]), file=sys.stderr)


def same_start(events, expected, what):
    if not events:
        raise NotRun("no %s event for the test process" % what)
    got = sorted({str(e["data"].get("process_start_time")) for e in events})
    assert got == [str(expected)], "%s: emitted %s, /proc shows %d" % (what, got, expected)
    return {"proc_ticks": expected, "emitted_ticks": expected, "events": len(events), "action": what}


def lifetime(agent, shifted=False):
    """Polling: create and terminate carry the start time /proc showed."""
    pid, start = sleeper(shifted)
    evidence = [same_start(agent.find("create", pid), start, "create")]
    end(pid, start)
    evidence.append(same_start(agent.find("terminate", pid), start, "terminate"))
    return evidence


def execed(agent, shifted=False):
    pid, start = sleeper(shifted)
    evidence = same_start(agent.find("exec", pid, source="ebpf_exec"), start, "exec")
    end(pid, start)
    return evidence


def kernel_only(agent, shifted=False):
    """An unlink record's start time comes from the kernel alone: the agent has
    no /proc fallback for it, so this compares the two sources directly."""
    fd, path = tempfile.mkstemp(prefix="probe-", dir=work)
    os.close(fd)

    def unlink():
        os.unlink(path)
        os._exit(0)
    pid, start, go = spawn(unlink, shifted)
    go()
    events = agent.find("unlink", pid, path=path)
    if events and all(e["data"].get("process_start_time") is None for e in events):
        raise NotRun("the kernel side provided no start time (no BTF or an older eBPF object)")
    return same_start(events, start, "unlink")


def fork_events(agent, pid, timeout=25):
    deadline = time.time() + timeout
    while True:
        found = [e for e in agent.events()
                 if e.get("action") == "fork" and e["data"].get("child_pid") == pid]
        if found or time.time() > deadline:
            return found
        time.sleep(0.5)


def classic_fork():
    if os.path.exists("/sys/kernel/btf/vmlinux"):
        raise AssertionError("the raw fork tracepoint is not in use although the kernel has BTF")
    raise NotRun("no BTF: forks come from the classic tracepoint")


def fork_then_exec(agent):
    """systemd starts a service by fork, preparation, exec, and at times a
    second exec: one process, so one start time on every event, and events
    dated in the order the kernel saw them."""
    def twice():
        time.sleep(0.554)
        os.execvp("sh", ["sh", "-c", "sleep 0.3; exec sleep 600"])
    before = time.time()
    pid, start, go = spawn(twice)
    after = time.time()
    go()
    forks = fork_events(agent, pid)
    if not forks:
        raise AssertionError("no fork event for pid %d" % pid)
    if forks[0]["data"].get("thread") is None:
        classic_fork()
    deadline = time.time() + 25
    execs = []
    while len(execs) < 2 and time.time() < deadline:
        execs = agent.find("exec", pid, source="ebpf_exec")
        time.sleep(0.3)
    end(pid, start)
    assert len(execs) == 2, "%d exec events" % len(execs)
    starts = [e["data"].get("process_start_time") for e in forks + execs]
    assert starts == [start] * 3, "fork, exec, exec carry %r, /proc shows %d" % (starts, start)
    fork = forks[0]["data"]
    assert (fork["parent_pid"], fork.get("parent_start_time")) == (os.getpid(), ticks(os.getpid())), \
        "parent of the fork %r" % fork
    at = [e["origin"]["monotonic_timestamp_ns"] for e in forks + execs]
    assert at == sorted(at) and at[1] - at[0] >= 500000000, "kernel times %r" % at
    # Wall clock, so a kernel time read on the wrong clock shows.
    forked = forks[0]["time_ms"] / 1000.0
    assert before - 0.1 <= forked <= after + 0.1, "fork dated %.1f s off" % (forked - before)
    return {"start": start, "fork_to_exec_ms": (at[1] - at[0]) // 1000000}


def preload(agent):
    """An exec with LD_PRELOAD is reported at its entry too: that record must not
    be dated behind the exec, whatever the agent does in between."""
    pid, start, go = spawn(lambda: os.execvpe(
        # A small environment: the sensor looks at the first 32 variables.
        "sleep", ["sleep", "600"], {"LD_PRELOAD": "/nonexistent-probe.so", "PATH": os.environ["PATH"]}))
    go()
    deadline = time.time() + 25
    execs = []
    while len(execs) < 2 and time.time() < deadline:
        execs = agent.find("exec", pid, source="ebpf_exec")
        time.sleep(0.3)
    end(pid, start)
    entry = [e["origin"]["monotonic_timestamp_ns"] for e in execs if e["data"].get("ld_preload")]
    done = [e["origin"]["monotonic_timestamp_ns"] for e in execs if not e["data"].get("ld_preload")]
    assert entry and done, "%d records at the entry, %d execs" % (len(entry), len(done))
    assert max(entry) <= min(done), "entry %r after exec %r" % (entry, done)
    return {"entry_to_exec_us": (min(done) - max(entry)) // 1000}


def thread_fork(agent):
    """A new thread is no process, and a thread that forks is not the parent."""
    import threading
    seen = {}

    def forker():
        seen["tid"] = threading.get_native_id() if hasattr(threading, "get_native_id") else None
        seen["child"], seen["start"], go = spawn(exec_sleep)
        go()
    if not hasattr(threading, "get_native_id"):
        raise NotRun("needs python 3.8 for the thread id")
    t = threading.Thread(target=forker)
    t.start()
    t.join()
    thread, child = fork_events(agent, seen["tid"]), fork_events(agent, seen["child"])
    end(seen["child"], seen["start"])
    if child and child[0]["data"].get("thread") is None:
        classic_fork()
    assert thread and child, "%d events for the thread, %d for its child" % (len(thread), len(child))
    assert thread[0]["data"].get("thread") is True, "thread not marked: %r" % thread[0]["data"]
    assert "process_start_time" not in thread[0]["data"], "a thread with a process start time"
    assert child[0]["data"]["parent_pid"] == os.getpid(), \
        "parent %d, the process is %d" % (child[0]["data"]["parent_pid"], os.getpid())
    return {"tid": seen["tid"], "child": seen["child"]}


def reuse(agent):
    """Two processes with one PID, both seen by the poller."""
    if not os.path.exists("/proc/sys/kernel/ns_last_pid"):
        raise NotRun("kernel.ns_last_pid is not available")
    for _ in range(5):
        old, old_start = sleeper()
        if not agent.find("create", old):
            raise NotRun("the first process was not reported")
        end(old, old_start)
        new = new_start = None
        for _ in range(200):
            with open("/proc/sys/kernel/ns_last_pid", "w") as f:
                f.write(str(old - 1))
            pid, start, go = spawn(exec_sleep)
            go(pid == old)
            if pid == old:
                new, new_start = pid, start
                break
            end(pid, start)
        if new is None:
            continue
        if new_start == old_start:
            end(new, new_start)
            continue
        ended = agent.find("terminate", old)
        created = [e for e in agent.find("create", old, process_start_time=new_start)]
        end(new, new_start)
        if not ended or not created:
            raise AssertionError("reuse not reported: %d terminate, %d create of the second process"
                                 % (len(ended), len(created)))
        assert [e["data"].get("process_start_time") for e in ended][0] == old_start, \
            "terminate carries %r, the process that exited started at %d" % (
                ended[0]["data"].get("process_start_time"), old_start)
        keys = [(e["origin"]["boot_id"], e["data"]["pid"], e["data"]["process_start_time"])
                for e in (ended[0], created[0])]
        assert keys[0][:2] == keys[1][:2] and keys[0] != keys[1], "keys %r" % keys
        return {"keys": keys}
    raise NotRun("the kernel did not hand out the same PID again")


def same_tick(agent):
    """Two processes with one PID in one tick: the kernel's nanoseconds tell
    them apart, the emitted key cannot, so the second one must have none."""
    if not os.path.exists("/proc/sys/kernel/ns_last_pid"):
        raise NotRun("kernel.ns_last_pid is not available")
    for _ in range(400):
        old, old_start, go = spawn(exec_sleep)
        go()
        deadline = time.time() + 0.004
        while time.time() < deadline and read("/proc/%d/comm" % old).strip() != "sleep":
            pass
        end(old, old_start)
        with open("/proc/sys/kernel/ns_last_pid", "w") as f:
            f.write(str(old - 1))
        new, new_start, go = spawn(exec_sleep)
        go()
        if (new, new_start) != (old, old_start):
            end(new, new_start)
            continue
        time.sleep(0.2)
        events = agent.find("exec", new, source="ebpf_exec")
        time.sleep(1)
        events = agent.find("exec", new, source="ebpf_exec")
        end(new, new_start)
        if len(events) < 2:
            continue  # the first one was killed before its exec
        starts = [e["data"].get("process_start_time") for e in events]
        assert starts[-1] is None, "the second process of pid %d carries %r" % (new, starts[-1])
        return {"pid": new, "tick": new_start, "start_times": starts}
    raise NotRun("no two processes shared a PID and a tick")


def boot_ids(runs):
    kernel = read("/proc/sys/kernel/random/boot_id").strip()
    seen = 0
    for agent in runs:
        for e in agent.events():
            origin = e.get("origin") or {}
            assert origin.get("boot_id") == kernel, "%s: boot_id %r, kernel says %s" % (
                agent.name, origin.get("boot_id"), kernel)
            assert "boot_id_scope" not in origin, "a host boot id is marked as a fallback"
            seen += 1
    return {"boot_id": kernel, "events": seen} if seen else None


def restart(first, second, pid, start):
    a, b = (r.find("snapshot", pid, timeout=5) for r in (first, second))
    evidence = [same_start(a, start, "snapshot"), same_start(b, start, "snapshot")]
    runs = [x[0]["origin"].get("run_id") for x in (a, b)]
    assert runs[0] and runs[1] and runs[0] != runs[1], "run ids %r" % runs
    assert a[0]["origin"]["boot_id"] == b[0]["origin"]["boot_id"], "boot_id changed"
    return evidence


def machine():
    try:
        return hashlib.sha256(b"trapd-identity" + open("/etc/machine-id", "rb").read()).hexdigest()[:16]
    except OSError:
        return None


def rebooted(boot):
    if PREVIOUS is None:
        raise NotRun("no result from before a reboot given")
    before = json.loads(read(PREVIOUS))
    if not machine() or before.get("machine") != machine():
        raise NotRun("the earlier result is of another machine")
    if before.get("checks", {}).get("boot_id_is_the_kernels", {}).get("status") != "pass":
        raise NotRun("the earlier run did not establish its boot id")
    if before.get("btime") is None or abs(before["btime"] - btime()) < 5:
        raise NotRun("the machine was not rebooted since the earlier run")
    assert before["boot_id"] != boot, "boot_id did not change across a reboot"
    return {"before": before["boot_id"], "after": boot}


def btime():
    return int([l for l in read("/proc/stat").splitlines() if l.startswith("btime")][0].split()[1])


def distro():
    try:
        return [l.split("=", 1)[1].strip().strip('"') for l in read("/etc/os-release").splitlines()
                if l.startswith("PRETTY_NAME=")][0]
    except (OSError, IndexError):
        return None


def version():
    try:
        out = subprocess.run([AGENT, "--version"], stdout=subprocess.PIPE, timeout=20)
        return out.stdout.decode().strip()
    except (OSError, subprocess.SubprocessError):
        return None


def sha256(path):
    try:
        return hashlib.sha256(open(path, "rb").read()).hexdigest()
    except OSError:
        return None


has_time_ns = os.path.exists("/proc/self/ns/time")
in_host_ns = not has_time_ns or os.readlink("/proc/self/ns/time") == "time:[4026531834]"
boot = read("/proc/sys/kernel/random/boot_id").strip()
result = {
    "schema": 1, "kernel": platform.release(), "arch": platform.machine(), "distro": distro(),
    "libc": " ".join(platform.libc_ver()), "clk_tck": HZ, "time_namespaces": has_time_ns,
    "btf": os.path.exists("/sys/kernel/btf/vmlinux"), "agent_version": version(),
    "agent_sha256": sha256(AGENT), "ebpf_sha256": sha256(EBPF),
    "boot_id": boot, "btime": btime(), "machine": machine(),
}
NO_TIME_NS = "this kernel has no time namespaces"


def blocked(names, reason):
    def fail():
        raise NotRun(reason)
    for name in names:
        check(name, fail)


def with_agent(name, ebpf, shifted, tests):
    """Start one agent and run its checks; without it none of them is measured."""
    names = [n for n, _ in tests]
    if ebpf and not os.path.isfile(EBPF):
        return blocked(names, "no eBPF object at " + EBPF)
    if shifted and not has_time_ns:
        return blocked(names, NO_TIME_NS)
    agent = None
    try:
        agent = Agent(name, ebpf, shifted)
        if shifted and os.readlink("/proc/%d/ns/time" % agent.pid) == os.readlink("/proc/self/ns/time"):
            raise NotRun("the agent did not enter the time namespace")
        agent.ready()
    except (NotRun, OSError) as e:
        blocked(names, str(e))
        if agent:
            agent.stop()
        return None
    for test, fn in tests:
        check(test, lambda fn=fn: fn(agent))
    agent.stop()
    return agent


def in_namespace(fn):
    def run(agent):
        if not has_time_ns:
            raise NotRun(NO_TIME_NS)
        return fn(agent, shifted=True)
    return run


try:
    if not in_host_ns:
        raise SystemExit("run this in the host's time namespace")
    steady, steady_start = sleeper()
    polling = with_agent("polling", False, False, [
        ("polling_ticks_equal_proc", lifetime),
        ("polling_process_in_time_namespace", in_namespace(lifetime)),
        ("pid_reuse_yields_two_keys", reuse),
    ])
    ebpf = with_agent("ebpf", True, False, [
        ("ebpf_exec_ticks_equal_proc", execed),
        ("ebpf_kernel_ticks_equal_proc", kernel_only),
        ("ebpf_process_in_time_namespace", in_namespace(kernel_only)),
        ("ebpf_fork_and_exec_share_one_start_time", fork_then_exec),
        ("ebpf_thread_is_no_process", thread_fork),
        ("ebpf_preload_record_precedes_the_exec", preload),
        ("ebpf_same_tick_reuse_has_no_start_time", same_tick),
    ])
    with_agent("polling-shifted", False, True, [("polling_agent_in_time_namespace", lifetime)])
    with_agent("ebpf-shifted", True, True, [
        ("ebpf_agent_in_time_namespace", execed),
        ("ebpf_kernel_agent_in_time_namespace", kernel_only),
        ("ebpf_fork_agent_in_time_namespace", fork_then_exec),
    ])
    done = [a for a in (polling, ebpf) if a]
    check("boot_id_is_the_kernels", lambda: boot_ids(done))
    if len(done) == 2:
        check("agent_restart_keeps_the_key", lambda: restart(polling, ebpf, steady, steady_start))
    else:
        blocked(["agent_restart_keeps_the_key"], "needs both agent runs")
    check("reboot_changes_the_boot_id", lambda: rebooted(boot))
finally:
    for agent in agents:
        try:
            agent.stop()
        except OSError:
            pass
    for pid, start in children:
        # Only a process this script started, never a later owner of its PID.
        end(pid, start)
    if os.environ.get("KEEP"):
        print("kept " + work, file=sys.stderr)
    else:
        shutil.rmtree(work, ignore_errors=True)

states = [c["status"] for c in checks.values()]
# A kernel without time namespaces cannot shift anybody's clock: those checks
# have no subject there and do not keep the result open. Nothing else is excused.
open_checks = [n for n, c in checks.items()
               if c["status"] == "not_run" and c["detail"] != NO_TIME_NS]
result["checks"] = checks
result["open"] = open_checks
result["result"] = "fail" if "fail" in states else "incomplete" if open_checks or "pass" not in states else "pass"
with open(OUT, "w") as f:
    json.dump(result, f, indent=2)
    f.write("\n")
print(json.dumps(result))
sys.exit({"pass": 0, "fail": 10}.get(result["result"], 3))
PY
# An exception makes python exit with 1, so a measured failure has its own code.
case $status in
  0 | 3) exit "$status" ;;
  10) exit 1 ;;
  *) echo "aborted (status $status), no result" >&2; exit 2 ;;
esac
