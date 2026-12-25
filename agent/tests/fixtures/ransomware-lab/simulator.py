#!/usr/bin/env python3
"""Harmless stand-in for ransomware, for the lab test of local prevention.

It touches only files listed in the manifest that the test wrote next to them,
and only below a directory the test created for this run. It has no way to
spread, to connect or to look for other files. The key is thrown away because
the files are generated and carry nothing.
"""
import hashlib
import mmap
import multiprocessing
import os
import subprocess
import sys
import threading
import time

BASE = os.path.realpath(sys.argv[2])
if not os.path.basename(BASE).startswith("trapd-lab-") or not os.path.isfile(
    os.path.join(BASE, ".manifest")
):
    sys.exit("refusing: not a directory of the lab test")
with open(os.path.join(BASE, ".manifest")) as listing:
    FILES = [os.path.join(BASE, line) for line in listing.read().splitlines()]
for name in FILES:
    if os.path.commonpath([BASE, os.path.realpath(name)]) != BASE:
        sys.exit("refusing: a listed file is outside the directory")
KEY = os.urandom(32)


def cipher(data, name):
    stream = hashlib.shake_128(KEY + name.encode()).digest(len(data))
    size = len(data)
    return (int.from_bytes(data, "little") ^ int.from_bytes(stream, "little")).to_bytes(
        size, "little"
    )


def read(path):
    with open(path, "rb") as source:
        return source.read()


def in_place(path):
    with open(path, "r+b") as target:
        data = target.read()
        target.seek(0)
        target.write(cipher(data, path))


def truncate(path):
    data = read(path)
    with open(path, "wb") as target:
        target.write(cipher(data, path))


def in_place_rename(path):
    in_place(path)
    os.rename(path, path + ".locked")


def new_unlink(path):
    data = read(path)
    with open(path + ".enc", "wb") as target:
        target.write(cipher(data, path))
    os.unlink(path)


def new_unlink_random_name(path):
    data = read(path)
    with open(os.path.join(os.path.dirname(path), os.urandom(8).hex()), "wb") as target:
        target.write(cipher(data, path))
    os.unlink(path)


def unlink_first(path):
    data = read(path)
    os.unlink(path)
    with open(path + ".crypt", "wb") as target:
        target.write(cipher(data, path))


def temp_replace(path):
    data = read(path)
    with open(path + ".tmp", "wb") as target:
        target.write(cipher(data, path))
    os.replace(path + ".tmp", path)


def rename_first(path):
    os.rename(path, path + ".lockbit")
    in_place(path + ".lockbit")


def rename_first_random_name(path):
    new = os.path.join(os.path.dirname(path), os.urandom(8).hex())
    os.rename(path, new)
    in_place(new)


def keep_times(path):
    info = os.stat(path)
    in_place(path)
    os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))


def mapped(path):
    with open(path, "r+b") as target:
        with mmap.mmap(target.fileno(), 0) as view:
            view[:] = cipher(view[:], path)


def intermittent(path):
    """Every other 4 KiB, as fast families do."""
    with open(path, "r+b") as target:
        size = os.fstat(target.fileno()).st_size
        for at in range(0, size, 8192):
            target.seek(at)
            block = target.read(4096)
            target.seek(at)
            target.write(cipher(block, path + str(at)))


def slow(path):
    in_place(path)
    time.sleep(0.4)


def threads(count):
    def work(files):
        for path in files:
            in_place(path)

    all_threads = [
        threading.Thread(target=work, args=(FILES[i::count],)) for i in range(count)
    ]
    for thread in all_threads:
        thread.start()
    for thread in all_threads:
        thread.join()


def worker(files):
    for path in files:
        new_unlink(path)


def workers(count):
    context = multiprocessing.get_context("fork")
    children = [
        context.Process(target=worker, args=(FILES[i::count],)) for i in range(count)
    ]
    for child in children:
        child.start()
    for child in children:
        child.join()


def orphans(count):
    """The parent leaves at once, so the workers share nothing any more."""
    for i in range(count):
        if os.fork() == 0:
            time.sleep(0.05)
            worker(FILES[i::count])
            os._exit(0)
    os._exit(0)


def one_process_per_file():
    for path in FILES:
        if os.fork() == 0:
            in_place(path)
            os._exit(0)
        os.wait()


def relative():
    for path in FILES:
        os.chdir(os.path.dirname(path))
        name = os.path.basename(path)
        data = read(name)
        with open(name + ".enc", "wb") as target:
            target.write(cipher(data, name))
        os.unlink(name)


def directory_descriptor():
    for path in FILES:
        folder = os.open(os.path.dirname(path), os.O_RDONLY)
        name = os.path.basename(path)
        with open(os.open(name, os.O_RDWR, dir_fd=folder), "r+b") as target:
            data = target.read()
            target.seek(0)
            target.write(cipher(data, name))
        os.close(folder)


def write_only():
    """One descriptor to read and one to write, without truncating."""
    for path in FILES:
        data = cipher(read(path), path)
        target = os.open(path, os.O_WRONLY)
        os.write(target, data)
        os.close(target)


def opened_long_before():
    """All files are open, and nothing happens for longer than files are watched
    closely."""
    targets = [(path, open(path, "r+b")) for path in FILES]
    time.sleep(12)
    for path, target in targets:
        data = target.read()
        target.seek(0)
        target.write(cipher(data, path))
        target.flush()
    time.sleep(12)


def shell_per_file():
    for path in FILES:
        subprocess.run(
            ["sh", "-c", 'openssl enc -aes-256-ctr -pbkdf2 -iter 1 -pass pass:lab -in "$1" -out "$1.enc"; rm -f "$1"', "sh", path],
            check=False,
        )


MODES = {
    "threads": lambda: threads(8),
    "workers": lambda: workers(4),
    "orphans": lambda: orphans(4),
    "one_process_per_file": one_process_per_file,
    "relative": relative,
    "directory_descriptor": directory_descriptor,
    "write_only": write_only,
    "opened_long_before": opened_long_before,
    "shell_per_file": shell_per_file,
}

mode = sys.argv[1]
if mode in MODES:
    MODES[mode]()
else:
    action = globals()[mode]
    for file in FILES:
        action(file)
