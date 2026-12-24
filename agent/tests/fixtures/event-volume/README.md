# `linux-mixed.ndjson`

528 events of one scripted run (about 5 seconds) under the agent on kernel 6.18,
recorded on a throw-away VM on 2026-12-24 with eBPF. Read by
`agent/src/pipeline/reduce/replay_tests.rs`.

Everyday part: shell loops that start small programs and write to `/dev/null`, a
program that rewrites cache files, 30 threads, two services started like systemd does
(fork, wait 554 ms, exec, exec again), ten workers that never exec.

Attack part, harmless content: files below `/etc/cron.d`, `/etc/systemd/system`,
`/etc/profile.d`, `/etc/ld.so.preload`, a home directory with `.bashrc`,
`authorized_keys`, autostart entry and emptied history, a hidden program in `/tmp`, a
write with a relative path, a child that acts before its exec.

Only events of the script and its descendants were kept. Host name, agent id and boot id
are placeholders; `env`, `loaded_libraries` and `exe_sha256` were removed. **The mix is
made up**: the reduction measured on it shows that the stage works, not what a real host saves.
