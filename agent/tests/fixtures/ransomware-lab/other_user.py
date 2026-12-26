#!/usr/bin/env python3
"""A user without rights tries to have a process of root stopped.

Started as root by the lab test, on files the test generated. This process is
the one that must survive; what the user does runs in children that give up
root first. Exit code 0: nobody was stopped. 42: a child of the user was.
"""
import hashlib
import mmap
import os
import signal
import subprocess
import sys
import time

BASE = os.path.realpath(sys.argv[2])
if not os.path.basename(BASE).startswith("trapd-lab-") or not os.path.isfile(
    os.path.join(BASE, ".manifest")
):
    sys.exit("refusing: not a directory of the lab test")
# The user may not be allowed to walk down to the directory.
os.chdir(BASE)
USER = 65534
with open(".manifest") as listing:
    FILES = listing.read().splitlines()[:60]
if any(name.startswith("/") or ".." in name for name in FILES):
    sys.exit("refusing: a listed file is outside the directory")


def noise(data):
    return hashlib.shake_128(os.urandom(16)).digest(max(len(data), 600))


def read(path):
    with open(path, "rb") as source:
        return source.read()


def in_place(path):
    with open(path, "r+b") as target:
        data = target.read()
        target.seek(0)
        target.write(noise(data))


def as_user(work):
    child = os.fork()
    if child == 0:
        os.setgroups([])
        os.setresgid(USER, USER, USER)
        os.setresuid(USER, USER, USER)
        work()
        os._exit(0)
    return child


def give_away(owner=USER):
    """All files and folders belong to the user."""
    for folder, _, names in os.walk("."):
        os.chown(folder, owner, owner)
        for name in names:
            os.chown(os.path.join(folder, name), owner, owner)


def was_killed(child):
    _, status = os.waitpid(child, 0)
    return os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL


def finish(children, killed=False):
    for child in children:
        killed |= was_killed(child)
    # The last look at a file.
    time.sleep(1)
    sys.exit(42 if killed else 0)


def child_per_file():
    """A service of root starts one process of the user per job."""
    give_away()
    children = []
    for path in FILES:
        children.append(as_user(lambda: (in_place(path), time.sleep(0.3))))
    finish(children)


def one_child():
    give_away()
    finish([as_user(lambda: [in_place(path) for path in FILES])])


def old_descriptors(victim, shared_mapping=False):
    """The user kept descriptors from before the files went to root."""
    files = [open(path, "r+b", buffering=0) for path in FILES]
    maps = [mmap.mmap(f.fileno(), 0) for f in files] if shared_mapping else []
    ready_r, ready_w = os.pipe()

    def attack():
        os.close(ready_w)
        for i, target in enumerate(files):
            if not os.read(ready_r, 1):
                return
            if maps:
                maps[i][:] = noise(maps[i][:])[: len(maps[i])]
            else:
                data = os.pread(target.fileno(), 1 << 20, 0)
                os.pwrite(target.fileno(), noise(data), 0)

    child = as_user(attack)
    for view in maps:
        view.close()
    for f in files:
        f.close()
    for path in FILES:
        victim(path, lambda: os.write(ready_w, b"x"))
        time.sleep(0.01)
    os.close(ready_w)
    finish([child])


def only_opens(path, go):
    with open(path, "r+b") as f:
        f.read()
        go()
        time.sleep(0.01)


def writes_too(path, go):
    with open(path, "r+b", buffering=0) as f:
        data = f.read()
        f.seek(0)
        f.write(data[:10])
        go()
        time.sleep(0.01)


def writes_after(path, go):
    go()
    time.sleep(0.02)
    with open(path, "r+b", buffering=0) as f:
        data = f.read()
        f.seek(0)
        f.write(data[:10])


def bait_rewritten():
    """root edits files in which the user has put noise."""
    give_away()
    for path in FILES:
        with open(path, "wb") as target:
            target.write(noise(b""))
    time.sleep(1.3)
    for path in FILES:
        data = read(path)
        with open(path + ".tmp", "wb") as target:
            target.write(data)
        os.replace(path + ".tmp", path)
    finish([])


def compare_and_copy(mirror):
    """What a small backup script does."""
    for path in FILES:
        copy = os.path.join(mirror, path)
        new = read(path)
        if read(copy) != new:
            with open(copy, "wb") as target:
                target.write(new)


def rsync(mirror):
    options = ["-r", "--checksum", "--inplace"]
    subprocess.run(["rsync", *options, "./", mirror + "/"], check=True)


def mirrored(run):
    """root mirrors the folder of the user; the user puts noise in it."""
    mirror = BASE + "-mirror"
    subprocess.run(["cp", "-r", ".", mirror], check=True)
    time.sleep(1.3)

    def spoil():
        for path in FILES:
            # The same size, so that rsync reads its own copy to compare.
            in_place(path)

    give_away()
    killed = was_killed(as_user(spoil))
    run(mirror)
    # Before the end, so that a late kill still meets the process.
    time.sleep(1)
    subprocess.run(["rm", "-r", mirror], check=True)
    finish([], killed)


def uploads_encrypted():
    """root encrypts what the user uploads, in one process."""
    give_away()
    for path in FILES:
        data = read(path)
        with open(path + ".enc", "wb") as target:
            target.write(noise(data))
        os.unlink(path)
    finish([])


{
    "child_per_file": child_per_file,
    "one_child": one_child,
    "old_descriptors_only_opened": lambda: old_descriptors(only_opens),
    "old_descriptors_both_write": lambda: old_descriptors(writes_too),
    "old_descriptors_written_before": lambda: old_descriptors(writes_after),
    "old_mappings": lambda: old_descriptors(writes_too, True),
    "bait_rewritten": bait_rewritten,
    "mirrored_by_rsync": lambda: mirrored(rsync),
    "mirrored_by_a_script": lambda: mirrored(compare_and_copy),
    "uploads_encrypted": uploads_encrypted,
}[sys.argv[1]]()
