# Local prevention

Local prevention is the agent acting on its own finding, without waiting for the
backend. The rules come from TRAPD ADR B-0028. The list `RELEASED` in
`crates/trapd-response/src/local_prevention.rs` is empty: **no action is released.**
Every class only reports.

The pilot for `ransomware` (kill process, Linux) is built and was measured in the lab, but
is held back for three reasons: that services are spared was never run on a host with systemd;
another user can still have a synchronisation script of root stopped ("Who did it"); and it
stops only the process that is named, not workers it has forked. What
ships is detection: `ransomware.file_encryption` raises a finding and nothing else.

## When an action would run

Nothing below runs while `RELEASED` is empty. For a released class all of this has to hold:

1. The finding is an alert of a rule in one of the detector classes below. Rules
   are listed by their exact id.
2. The class declares the action for this operating system.
3. The signed config sets the class to `prevent` and permits the action.
4. The action is released for this class revision and operating system. A release
   for pilots also needs an unexpired pilot and a proven time.
5. Process id and start time were observed together, and the process may be stopped at
   all. Never stopped are: the agent; kernel threads; programs a host cannot be used or
   reached without, such as systemd, sshd, sudo or containerd, known by a root-owned file
   in a system directory and not by name alone, and programs that cannot be read
   (`critical_process`); every process of a system service and the first process of a
   container (`service_process`). **Ransomware that runs as a service, or was started by
   one such as cron, a web server or a CI runner, would be reported and not stopped.**
6. No exception names the program, see below.
7. The intent is stored on disk.

| Class | Actions | Why the backend would be too late |
|---|---|---|
| `ransomware` | kill process, isolate host | encryption goes on during the round trip |
| `credential_dump` | kill process (Windows) | secrets that were read are lost |

The class `ransomware` holds one rule, `ransomware.file_encryption` (Linux, below).
The host-wide indicators `high_write_rate`, `high_entropy`, `mass_modification`,
`rename_burst` and `suspicious_extension` are in no class: an ordinary installer
raises the first two together, so they only report, alone or combined. Because
Windows has no rule in the class yet, nothing can act there. Known-bad
hashes at process start are not a class: they follow `ioc-blocking-authorization.md`.

## `ransomware.file_encryption`

`agent/src/collectors/linux/file_encryption/` names the process that destroys
documents. Its input are the eBPF records of write opens, unlinks, renames and forks.
A file counts as destroyed when

- it had the name of a document (`content.rs` lists the types) for more than a second
  before, and
- it now holds unstructured bytes instead: overwritten in place, replaced by a rename,
  or removed with only such bytes left next to it by the same process or its close
  relatives. If the new name does not contain the old one (`enc_a.txt` for `a.txt` too),
  the new file must also be as large as the original or larger by at most 1 KiB and a
  thousandth. Otherwise a bundler that empties a folder
  and fills it with files of an unknown type would count.

Who writes over files without having opened them for reading, truncated or replaced them must
have read half as many bytes since it opened the first of them, or it is a shredder. What the
processes above it read does not count: a script may copy each file before it shreds it.

New files never count, however many and however random, nor do files whose name already
said encrypted (`db.sql.gpg` over yesterday's). **Only the name says so.** The content from
before is gone when the agent looks, so ciphertext that replaces ciphertext under a plain
name is reported. Files of git-crypt are the exception, because they begin with a mark
(`\0GITCRYPT\0`): `git pull` in a locked repository is no finding. Compressors do not count where the format
can be checked: gzip by unpacking, xz, zstd, bzip2, lz4, zip, 7z, rar, lzip and lzop by
their header. Brotli, `.lzma`, `.Z`, `.lrz` and `.sz` cannot be checked. Files with such a
name are left out, **so ransomware that calls its output `.br` is not noticed.** Five
different files within ten minutes make a finding, for the process, its parent or its
grandparent; the lowest one that reaches five is named. A run makes one finding. The other
processes that destroyed a file up to then are in its evidence (`other_pids`, at most 16,
and `other_processes`, their number); later ones are not reported. All state is bounded.

**State and counters.** The heartbeat lists the worker as `file-encryption` under
`detectors`. After a panic it is started again after 1 s, 10 s, 1 min, 10 min and 1 h
(`panicked`), then it stays off until the agent restarts (`gave_up`). If it hangs, its cause
is `stalled`. Its counters since the start of the agent:

| Counter | Meaning |
|---|---|
| `queue_full` | records dropped because more came than the worker could take |
| `given_up` | something dropped within a minute of its last use, or a document whose folder could not be found out because the process was gone, as with short-lived tools on a busy host |
| `skipped_remote_or_fuse` | records and looks left out because of the file system, see below |
| `files_after_finding` | destroyed files of a run that was reported already |

**Load.** The worker runs at nice 10, looks at new files under new names once and looks at
the others less often while more than 512 records wait. `TRAPD_FILE_ENCRYPTION=off` in
`agent.env` keeps it from starting (state `disabled_by_policy`); this is per host and needs
a restart of the agent.

**Network shares and FUSE are not watched.** Any access there can block for ever, and while
a FUSE daemon that hangs holds a request, the kernel cannot end the agent, not even with
SIGKILL. So the worker reads the mount table before each access and leaves out NFS, CIFS/SMB,
AFS, Ceph, Lustre, GPFS, BeeGFS, OrangeFS, 9p, virtiofs, vboxsf, everything on FUSE
(sshfs, rclone, also ntfs-3g) and autofs, also where a symbolic link leads there. Local disks
mounted below such a file system, as the volumes of a container whose root is on
fuse-overlayfs, are left out with it, and so are containers with a mount table of more than
1 MiB. **Encryption
of files on a share is not seen by this detector on the client, and a user can hide a folder by
mounting a FUSE file system over it.** On the file server it is
seen only if a process there opens the files, as Samba does; the finding then names the
server process. The servers in the kernel (nfsd, ksmbd) make no system calls. Neither was
tested. The worker enters a path folder by folder and follows links itself, so a folder
that is swapped for a link does not lead it there. It asks the kernel after entering a mount
whether the table still holds, and with `openat2` (Linux 5.6) it does not enter a mount that is
missing from the table either. What can still block it: on older kernels, or if the service
filter refuses `openat2`, a mount made in the instant between table and call; an overlay file
system with a layer on a share, which the table does not show; and a process whose root
directory or program is on NFS, in the instant the share fails.

**Leases.** With `fcntl(F_SETLEASE)` a user can keep others from opening its files. Such a
file is tried again after 0.1, 1 and 5 seconds and then after each time the kernel has ended
the lease (`/proc/sys/fs/lease-break-time`, 45 seconds by default), four times, before it is
given up and counted. A process that keeps leases on five such files for more than five
seconds is reported under the same rule with the title "Files are locked while they are
rewritten" and `"unproven_because": ["content_locked"]`. When the leases end and the content
is unreadable, the usual finding follows.

Files in `/dev/shm` are watched like others; the rest of `/dev`, `/proc` and `/sys` is not.

Not seen:

- content that keeps a valid document header or is written as text (Base64);
- a prefix with little entropy of about 600 bytes in a PDF, Office or image file: only
  the first 4 KB of those are looked at;
- ciphertext that starts with the few magic bytes of LZ4, 7z, RAR or bzip2, or, under a name
  that says nothing, of WOFF, JPEG XL, JPEG 2000, WavPack, Monkey's Audio or Parquet;
- new names that do not contain the old one, if the size changes by more than 1 KiB and a
  thousandth or becomes smaller (compressed first, larger padding); the first document removed
  from each folder, those beyond 512 per folder and those made or resized after the folder
  was listed (at most ten minutes ago), because their size is not known;
- files encrypted in place by one process each that opens them only for writing and has the
  data read by another (`openssl enc -in f | dd of=f conv=notrunc`), or that had read it all
  before the agent handled its record: it looks like a shredder;
- files encrypted later than nine seconds after they were opened, if they were closed by then
  and changed through a mapping. While a file stays open it is looked at again, at last once
  a minute, so such a finding can come a minute late;
- originals deleted more than 60 seconds after the ciphertext was written;
- ciphertext written to another folder or into one archive;
- a chain in which every process handles one file and starts the next: nobody in reach
  has five;
- originals read through `mmap` by a process that opens its output only for writing: its read
  counter stays low, as that of a shredder. `git-crypt lock` is such a case;
- files under 512 bytes, file types that are not listed (databases, disk images, logs),
  encryption slower than five files in ten minutes;
- `io_uring` opens, 32-bit system calls, folders a process opened and closed before the agent
  could look, and network shares and FUSE (above).

The detector needs the eBPF sensor.

### Who did it

**As shipped, the agent does not prove it.** The finding names the process that opened or
renamed the files, with `"attribution": "unproven"`, `"unproven_because":
["writers_not_watched"]`, confidence 70 and no `process_start_time`. Usually that is the
right process, but another user who kept a descriptor may be the one who wrote. Check the
process before you act on it.

What follows describes the proof. It is attached only if `RELEASED` has an entry for this
class on Linux, because it costs time at every system call and 39 MB of kernel memory. If it
cannot be loaded or attached, nothing of it stays and the other sensors run without it.

An open, an unlink or a rename in the records only says where to look. `proof.rs` then asks
the kernel's own records (`trapd-agent-ebpf/src/file_proof.rs`) who wrote. The finding says
`"attribution": "proven"`, has confidence 95 and carries `process_start_time`, without which
nothing acts, only if for **each** counted file

- one process alone wrote this inode since the open (or since its birth), and at that
  moment nobody else had it open for writing or mapped,
- no other user and no container ever wrote it, as far back as records go,
- it, its parent or a child of the same parent had read the original,
- none of them had read a file of the same name that belongs to another user, and the
  writer is no installed mirror program (rsync, rclone, restic, git and others),
- user, user namespace and depth of the process list are the same along the chain; it
  ends where they change,
- the file is on ext4, xfs, f2fs, tmpfs, bcachefs or zfs. On overlayfs and btrfs the
  device numbers may not match; then nothing is proven,
- no record was lost or evicted meanwhile, and no program moved content between files with
  an ioctl (`EXT4_IOC_MOVE_EXT` and the like).

Otherwise `unproven_because` lists what was missing for the files: `writer_not_seen`,
`not_one_writer`, `open_for_others`, `written_by_other_user`, `user_not_known`,
`original_not_read`, `copied_from_other_user`, `controlled_by_other_user`,
`mirror_program`, `remover_not_seen`, `remover_not_related`, `file_system`,
`records_incomplete` or, if each file is proven but not five for one process,
`not_one_process`. The kernel also forgets what was read when more than 65,536 files were
read since. That is not counted and shows as `original_not_read`.

Files controlled by one other user (by owner, folder, or write permission) do not suffice:
the largest share of a single one is left out of the five. **So ransomware that runs as
root and finds only the files of one user would be reported and not stopped.** Neither is
anything on arm64 or without kernel BTF, where there is no proof; the detector
`ebpf:file_encryption/proof` says so.

Known ways that remain to have a process of somebody else stopped, all of which need that
process to destroy five files of its own:

- A program of root that fetches content over the network, compares it with its own copy
  and overwrites that, and is neither part of a service nor on the list of mirrors: a
  synchronisation script of one's own, started from a login session.
- A process that hands a writable descriptor or mapping to a process of another user. Its
  direct writes are seen, those through `io_uring` or a race with the descriptor table may
  not be.
- Content prepared by another user in files that belong to root by now, if it was written
  before the agent started or the inode version was changed afterwards.
- Access given by POSIX ACLs to files with a group of one member is not looked at.
- Another user who can feed input to a job that encrypts files of root and removes the
  originals. Such a job would be stopped anyway, see next.

**Encryption a user wants can look the same.** A loop of `gpg`, `age` or `openssl` that
removes five or more originals is reported, and a pilot would stop it. restic, borg,
duplicity and encrypted archives leave the originals alone and are not. For the first
kind set an exception before the pilot. It must name the process that is named in the
finding. For a script that is the interpreter, and then *every* script it runs is
excepted, so give such a job a program of its own, or leave the host out of the pilot.

## Config

```json
"local_prevention": [
  { "class": "ransomware", "mode": "prevent", "actions": ["kill_process"],
    "pilot": { "id": "…", "expires_at": 1767225600 },
    "exceptions": [{ "id": "…", "path": "/opt/backup/run", "expires_at": 1767225600 }] }
]
```

Modes: `correlation_only`, `report_only`, `prevent`. A class without an entry, an
unknown mode and an expired pilot only report. Two entries for one class are
combined to the stricter one. `correlation_only` does not act; turning the alert
of a class into a signal is done with `rule_modes`.

The field is the last one of the signed config and is left out while empty. An
older agent refuses a v1 config that has it, so the console may only send it to
agents whose heartbeat has the `local_prevention` block. That block lists the
classes with their revision and, per action, `none`, `pilot` or `general`.

The older `auto_response_*` fields have no effect. They stay in the config
because v1 signatures cover them.

## Exceptions

An exception means "do not act on this program". It names exactly one program, by
full path or by `sha256`, and has an end. The finding is raised as without it, and
the `local_prevention` event says `withheld: exception` with the `exception_id`.

The program is read from the process right before the action, not taken from the
finding. In doubt the agent does not act:

- An entry it cannot read stops every action of the class (`exception_unreadable`).
- If the program cannot be read, for example over 64 MiB for a hash, an entry that
  needs it stops the action (`image_unknown`).
- Without a proven time no exception ends.

A path protects whatever runs from it, so whoever can write there can use the
exception. Prefer the hash for a program outside protected directories. A path
in a container is the path inside that container.

The heartbeat says `"exceptions": true`. An older agent ignores the entries, so the
console must not send it `prevent` for a class that has some.

## Action record

Every action has an id derived from agent, finding, action and process. Its
record is stored before the action runs and sent until the backend confirms it:

`POST /api/v1/agents/{agent_id}/prevention-actions/{action_id}`

`status` is `succeeded`, `failed` or, when the agent stopped in between,
`interrupted_unknown`. An action with a stored record never runs again.
`process_start_time` is text, because Windows times do not fit a JSON number. 400, 404,
409 and 413 are final; the telemetry event of the action was sent anyway.

## Validation as shipped (report only)

Measured on 2026-12-25 on the virtual machine described below, with the shipped `RELEASED`
list, a `--release` build, real eBPF records and real processes:

| Runs | Result |
|---|---|
| 62 attacks: 31 variants, twice each, 200 documents per attack | 62 found with exactly one finding each, nothing acted on |
| Encryption by a user who holds leases on 30 files | reported as locked within 12 seconds, as encryption after the kernel had ended the leases |
| 68 everyday programs, 60 documents each | 0 findings |
| 5 kinds of encryption a user may want | `age` loop reported; `git-crypt lock`, gocryptfs (two ways) and `zip -P` not |

Load of the worker (`--release`, 4 cores, 6 runs of the first row and 14 of the second).
"Lost" are the records it had to drop, at about 50 000 files per second:

| | Worker CPU | Lost |
|---|---|---|
| `git checkout` of 20 000 files in about 0.6 s | 0.8 to 1.1 s | 0 to 5 700 |
| 21 000 files as `npm install` writes them, in about 0.5 s | 0.6 to 0.9 s | 6 500 to 11 900 |

An attack on 200 files that began together with the load and was over with it was found in 3
of 3 runs of the first kind and in 6 of 11 of the second. **While that many files are written,
an attack can be missed**: its records are dropped, or its process is gone before they are
handled and nobody can say what its relative paths meant (`queue_full`, `given_up`).

Cost of the sensor as shipped, compared with the agent that attached the proof (best of 15
runs, one thread, other work on the machine):

| | No agent | With proof | As shipped |
|---|---|---|---|
| `getppid` | 89 ns | 119 ns | 112 ns |
| `pread` | 223 ns | 326 ns | 251 ns |
| `pwrite` | 248 ns | 420 ns | 272 ns |
| Memory of all eBPF maps | | 63.8 MB | 24.9 MB |

This says nothing about real workstations, see "Not tested" below.

## Validation of the pilot (not released)

Measured on 2026-12-25 on one virtual machine: Linux 6.18 (Firecracker, x86-64, 4 cores
shared with other builds, ext4, no systemd), agent code built with `--release`. Real were
the eBPF sensor, the detector, the classification, the prevention engine, the processes,
the users and the SIGKILL. The release of the pilot and its setting were put in directly,
so signature and transport of the config were not part of the runs.

| Runs | Result |
|---|---|
| 216 attacks: 27 variants, 8 times each, 200 documents (22 MB) per attack, in two series | 216 stopped |
| Files lost before the kill | median 9 in both series; 95 % at most 39 and 47; worst 185 and 95 |
| 27 attacks from outside the mount namespace of the agent, as with the shipped unit | 27 stopped, median 9, worst 141 |
| 52 attacks with only the capabilities of the shipped unit | 52 stopped, median 9, worst 181 |
| 10 ways in which a user without rights tries to have a process of root stopped, 5 times each | the process of root survived all 50 and was never named with proof |
| 57 everyday programs, 60 documents each | 0 kills, 0 findings |
| 5 kinds of encryption a user may want | `age` loop killed; `git-crypt lock` reported; gocryptfs (two ways) and `zip -P` neither |

These runs were made before findings of one run were merged. Since then only the named
process is stopped, no longer its workers one by one. **Forked workers then finish the job:**
with a debug build all 200 files were lost in 19 of 20 runs of that variant, with a release
build 155 and 159 in two runs. The other 26 variants were stopped in a short series each, and
the process of root survived all 10 ways. Before a release the action has to cover the
workers, and the full series has to be repeated. A series before these missed 2 of 108: one attack
because of a fault that is fixed since, and one because **a compiled program was through
with all 200 files in about 26 ms.** That can happen again: a fast program is through with
a small folder before any reaction after the fact. Expect the loss of five files at least,
about ten usually, and up to all files that can be written in some tens of milliseconds.
Programs that split the work among processes without a common parent lose the most,
because each of them is judged alone. The kill waits until its intent is on disk. That
took 3 to 7 ms here; a separate measurement of a synced 4 KB write while 3 GB were being
written gave 22 ms median and 127 ms at most.

The attacks: overwriting in place, truncating, new file and unlink, random names, rename
before or after, replace by rename, restored times, `mmap`, every second block only,
slow, threads, forked workers, orphaned workers, one process per file, relative paths,
directory descriptors, shell loops with `openssl` and `gpg`, `xargs -P`, Perl, an own
mount namespace, a compiled program. Added after the pilot: writing without opening for
reading, `openssl` under names such as `enc_a.txt`, and files opened twelve seconds before
they are encrypted. A later look finds the last one only after all files are lost.

The user without rights: a parent of root with one process of the user per file, and with
one for all files; descriptors and mappings kept from before the files went to root, while
root only opens, writes too, or writes later; noise in files that root then edits, mirrors
with `rsync --checksum --inplace` or with a script of its own; uploads that root encrypts.
One process of the user per file is not reported at all, because nobody reaches five.

The everyday programs: tar, gzip, bzip2, xz, zstd, zip, lzma, brotli, rsync, cp, git, git-lfs,
gpg and openssl on one file, signing, encrypted dumps over yesterday's, sed, shred, rm,
sqlite with `VACUUM`, logs, logrotate, image conversion in place, a web build with
precompressed assets twice, a folder shared by two users, installers (dpkg, pip, npm,
self-extracting, each also over an existing installation), cargo, restic, borg, duplicity.

**Not tested:** any other kernel, distribution or file system (CI only loads the
eBPF programs on six other kernels from 4.18 to 6.8, it does not run them there), a host with systemd, where `service_process` is
decided by the control group (unit tests only), containers, `io_uring` and AIO writers,
remote rsync, real ransomware, real workstations, and hosts under
sustained load.

**This is not the gate K6.** K6 asks for 30 benign endpoint-days in the lab and 300
endpoint-days in shadow on the fleet. Neither was measured, so there is no figure here for
the misfire rate.

To repeat (root; about 60 s for the attacks with `TRAPD_LAB_REPEAT=4`, 170 s for the
everyday programs, 45 s for the other user):

```sh
cargo xtask build-ebpf --release
cargo test --release -p trapd-agent --bin trapd-agent --no-run   # prints the binary
sudo TRAPD_EBPF_PATH=$PWD/target/bpfel-unknown-none/release/trapd-agent-exec \
  <binary> --ignored --nocapture --test-threads 1 ransomware_lab
```

## Reversal

A pilot ends by itself: from `expires_at` on, without a proven time, or when the config
no longer holds it, the class only reports. The finding stays.

A kill cannot be undone. Isolation stays until a signed `deisolate_network`
command or an offline recovery (`deploy/OFFLINE-RECOVERY.md`) lifts it, also
after a restart.
