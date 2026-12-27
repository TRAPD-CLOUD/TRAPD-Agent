# ADR 0001: Disk-overflow spool with a protected lane

- Status: proposed
- Date: 2026-11-30
- Scope: `agent/src/pipeline/spool.rs`, `journal.rs`, `receipt.rs`, the
  open `spool_seal.rs` (PR #244)
- Related: commits `280911d` (PR #225) and `4421254` (PR #135),
  `docs/transport-backlog.md`, `docs/windows-v0.7.2-field-test.md` (F14), PRs
  #244 and #245

This is the first ADR in this repository. Earlier design notes are plain
documents in `docs/`. ADRs now go in `docs/adr/NNNN-title.md`.

## Context

In the v0.7.12 field test, a 90 s backend outage plus an event burst evicted
about 49,000 events:

```
spool at capacity — evicting oldest events ... max_events=16384 max_bytes=16777216 priority_evicted=0
```

Facts about the current spool:

- The queue lives entirely in memory (`VecDeque<SpoolEntry>`). The append-only
  `queue.journal` only exists so a restart can replay it. Each event is
  written to the journal and held in memory until it is acknowledged or
  evicted.
- The caps are `SPOOL_MAX_DURABLE = 16384` and `SPOOL_MAX_BYTES = 16 MiB`. The
  environment variables can only lower them.
- `280911d` (PR #225, "Bound resident telemetry backlog") lowered the caps from
  50k / 1 GiB. 1 GiB of resident payload, plus envelope and wire-buffer
  overhead, was an unacceptable RSS risk on endpoints. **That reason still
  holds. This ADR keeps RSS bounded at the current level.**
- Eviction drops the oldest event first. Losses are counted as
  `persistent_queue_full` and `spool_priority_evicted`. The backend shows them
  as "Agent dropped telemetry".
- Compaction rewrites the whole journal every 5,000 appends or acks. This is
  O(queue size), which is fine at 16 MiB but not at hundreds of MiB.
- `journal.reserve` (64 MiB) is pre-allocated as an emergency reserve for a
  full disk.
- Windows checkpointing sources (event log, registry snapshot) wait for a
  durable receipt (`receipt::complete(id, retained && durable)`) before
  advancing their cursor. Retries are deduplicated by scanning `mem` for the
  `event_id`.
- PR #244 (open) adds a clean-shutdown seal (`queue.journal.seal`: bytes,
  records, sha256) that detects truncation, rewriting or deletion while the
  agent is stopped.
- PR #245 (open) folds identical exec floods before the collector→consumer
  channel.

### Why priority-aware eviction was removed (`4421254`)

`4421254`, from the Windows v0.7.2 review (F14), replaced "evict the oldest
bulk event first" with plain oldest-first. It kept the exact priority-loss
counters and the priority *delivery* lane. Its tests make the reasons
concrete:

1. **Fresh telemetry was lost.** With a queue full of detections, every new
   process or network event was evicted immediately
   (`overflow_keeps_current_bulk_telemetry_in_a_queue_of_detections`,
   `byte_overflow_keeps_the_newest_bulk_event`). That made the agent blind to
   the present, which is exactly the "newest wins" principle in the module
   docs.
2. **Detection storms can be triggered by an attacker.** Honeytoken touches,
   rename bursts and other triggers could fill the queue with detections. Under
   bulk-first eviction, the process and network context needed to investigate
   those detections was the first thing discarded.
3. **The guarantee was unbounded and implicit.** Protection was "whatever fits
   the shared cap". There was no budget, a linear `position()` scan on every
   eviction, and no clean accounting.

Any protection reintroduced here must answer all three.

### What #245 does and does not change

#245 reduces the input rate for one flood pattern before the spool. It does
not help with an outage, where the input is legitimate and the backend is
gone. The two changes are orthogonal. Folded execs are counted as
`rate_limit_applied`, never as `persistent_queue_full`. Neither change depends
on the other, in any order.

## Decision

1. **Disk is the source of truth, memory is a bounded window.** Every accepted
   event is appended to an on-disk *segment*, as it is appended to the journal
   today, so no record is written twice. Memory holds only a *resident window*
   of the oldest unacknowledged records, capped at the existing 16 MiB / 16,384
   entries. When the backlog outgrows the window, newer records stay on disk
   only. The sender reads them back in order through a *spill cursor* as the
   window drains. With no backlog, behavior is identical to today.
2. **Bounded disk.** Segments are 8 MiB. The bulk lane is capped at 256 MiB.
   An additional dynamic *free-space floor* stops the spool from growing when
   the filesystem gets low. `journal.reserve` is not counted against the cap,
   and its logic is unchanged.
3. **Eviction is still oldest-first, per segment.** When a cap or the floor
   is reached, the oldest bulk segment is dropped. Its unacknowledged records
   are counted exactly as `persistent_queue_full`. No record-level scan.
4. **A narrow protected lane.** Detection-class events (this includes all
   `selfprotect.*` findings) are written to a separate lane with its own
   segments and its own cap: 32 MiB on disk and up to 4 MiB / 4,096 entries
   resident. Within that lane, eviction is also oldest-first and is counted as
   `spool_priority_evicted`. The bulk lane can never evict protected records,
   and the protected lane can never evict bulk records. `Prevention` events
   stay in the bulk lane, but the existing *delivery* lane still sends them
   first. Moving them is an open question.
5. **Delivery order is unchanged.** `peek_batch` keeps the three-quarter
   priority rule. Because the protected lane is always fully resident, up to
   its resident cap, a detection is never stuck behind 256 MiB of spilled bulk
   records.

How this answers the `4421254` reasons:

1. Fresh bulk telemetry is never evicted to make room for detections, because
   the bulk lane has its own budget.
2. A detection storm fills only the 32 MiB protected lane, and it loses its
   own oldest records first. Bulk context survives, at the 256 MiB cap instead
   of 16 MiB.
3. Both budgets are explicit constants. Eviction removes a whole segment, and
   the accounting invariant (below) covers both lanes.

## Alternatives considered

| Option | Why not |
| --- | --- |
| Raise the in-memory caps again (for example back to 1 GiB) | Reverses `280911d`. RSS becomes unbounded under outages, the original problem. |
| Keep one journal and grow it | Compaction rewrites the whole file (O(size)) every 5,000 acks. At 256 MiB that is constant write amplification and long fsyncs on the push path. |
| Embedded KV store (SQLite, sled, RocksDB, redb) | A new dependency and on-disk format on the most security-critical path of the agent, plus its own crash semantics to audit. Segments plus the existing CRC framing solve the problem with code we already own and test. Rejected per CLAUDE.md dependency rules. |
| General priority eviction (several classes, scores) | The problem `4421254` removed. Not needed: one narrow lane covers the cases the maintainer named. |
| Refuse new events when full (oldest wins) | Blinds the agent for the remainder of an outage. Contradicts the overflow policy. |
| Carry protected records forward when a bulk segment is dropped | Breaks seq monotonicity inside a lane, which the cursor and replay rely on, and rewrites records under pressure. A separate lane is simpler. |
| `mmap` segments | Page-cache residency is hard to bound and account for, and Windows file locking adds complexity. Plain buffered reads are enough at 4,000 events/s. |

## Design

### On-disk layout

```
<state>/spool/                       0700 / SDDL SY+BA only (unchanged)
  segments/
    b-00000000000000000001.seg       bulk lane, named by first seq (20 digits)
    b-00000000000000052113.seg
    p-00000000000000000417.seg       protected lane
  acks.log                           acknowledged seq ranges
  spool.seal                         clean-shutdown manifest (from #244)
  journal.reserve                    unchanged, not counted
  queue.journal.pre-budget           legacy archive, untouched if present
```

- Each segment starts with the header `TRAPD-SPOOL v2 <lane> <first_seq>\n`,
  followed by the unchanged v1 record framing (`<crc32> <len> <json>\n`,
  `JournalRecord`). Readers are reused.
- Seq numbers come from one counter shared by both lanes. Within a lane, seq
  is strictly increasing across and within segments. Replay rejects any
  violation as corruption.
- `acks.log` uses the same CRC/len framing with payload `{from, to}`
  (inclusive seq ranges). It is append-only and lazily fsynced.

### Memory bounds

| Item | Bound |
| --- | --- |
| Resident window, bulk lane | 16 MiB / 16,384 entries minus the protected share (unchanged total) |
| Resident window, protected lane | ≤ 4 MiB / 4,096, carved out of the same total, so total RSS for queued payloads is still ≤ 16 MiB |
| Segment metadata | ≤ 40 segments × ~128 B |
| Spill read buffer | 1 MiB, one reader |
| Ack ranges for live segments | Coalesced ranges, bounded by window size (acks only refer to resident seqs) |
| Windows receipt dedup index | ≤ 65,536 `event_id → seq`, about 3 MiB, Windows only (see below) |

The cursor is `(segment, byte offset, next seq)`. Spilled records are never
indexed individually, so memory does not grow with disk backlog.

### Disk bounds and the free-space floor

- Defaults: bulk 256 MiB (32 segments), protected 32 MiB (4 segments),
  segment 8 MiB. `TRAPD_SPOOL_DISK_MAX_MB` can only lower the bulk cap,
  following the existing env convention.
- Floor: append to a new or active segment only while free space after the
  write stays ≥ `max(10 % of filesystem size, 2 × reserve size, 256 MiB)`.
  Free space is queried at each rotation and after every 1 MiB written,
  through the existing `free_space_bytes`. If a query fails, the cap is
  treated as reached. When the floor is hit, the oldest bulk segment is
  evicted, counted as `persistent_queue_full`, and `spool_disk_floor_hit` is
  incremented. The effective cap shrinks with the disk. The spool never
  pushes the host towards disk-full.
- Only an actual `ENOSPC` uses `journal.reserve`, exactly as today. The floor
  is designed to make that path rare.

Order of magnitude: at the ~1 KiB/event average seen in the field log, 256 MiB
holds about 260k events. That covers the 90 s outage with more than 5× margin
and several minutes of sustained burst. Catch-up stays limited by the
existing 4,000 events/s transport.

### Crash consistency

**Append.** Records are written to the active segment of their lane with the
existing `FSYNC_EVERY = 50` cadence. Receipts force an fsync (see Windows).
The first append after start, or after a seal was written, deletes the seal
first (the #244 rule).

**Rotation.** When the active segment would exceed 8 MiB:

1. fsync the active segment.
2. Create `<lane>-<next_seq>.seg` with `O_CREAT|O_EXCL`, mode 0600 (Windows:
   `create_new` plus file SDDL), and write the header.
3. fsync the new file and the `segments/` directory.

If the agent crashes after step 2, replay finds a segment with a header and
no records and deletes it. If it crashes during step 2 (no valid header),
the file is a torn tail and is deleted.

**Ack and GC.** `ack()` appends ranges to `acks.log`, with no fsync on the hot
path. A segment is deleted once every seq in it is acked or evicted:

1. unlink the segment.
2. fsync the directory.
3. When `acks.log` passes 1 MiB, rewrite it with tmp + fsync + rename + dir
   fsync, keeping only ranges ≥ the oldest live segment's first seq.

A crash can lose recent ack entries. Those events are re-sent, which is the
documented at-least-once guarantee: `event_id` deduplication on the backend
handles it. A crash between unlink and the ack-log rewrite leaves stale
ranges, which are ignored.

**Eviction.** Unlink the oldest segment of the lane and fsync the directory.
The counted loss is the number of unacked records in that segment. For
resident records this is known in memory. For a never-loaded segment it is
the record count tracked at append time.

**Replay.**

1. List `segments/` and accept only names matching
   `^[bp]-\d{20}\.seg$`. Ignore other files, log them, and never follow
   symlinks (`O_NOFOLLOW` / reparse-point check).
2. Sort each lane by first seq. Check the header and that the name matches
   the header seq.
3. Read `acks.log`. A torn tail at its end is discarded.
4. Stream each lane. A torn tail is accepted only at the end of the *last*
   segment of a lane (append was interrupted). That tail is truncated before
   appending again. A torn or CRC-failed record anywhere else is corruption:
   it increments `corrupt_records` and sets `recovery_required`, and the
   segment is kept for the operator. A seq gap between segments is expected
   (GC, other lane). A seq that goes backwards is corruption.
5. Load the protected lane up to its resident cap. Load the bulk lane up to
   the window and set the cursor. `next_seq` = max seen + 1.
6. Enforce caps (a smaller configured cap after an upgrade evicts oldest
   segments, counted).

Replay reads segments sequentially once. RSS stays within the window, and the
hash for the seal check is computed in the same pass.

**Seal (#244).** The seal becomes a manifest:
`{v:2, segments:[{name, bytes, records, sha256}], acks:{bytes, sha256}}`.
Hashes are computed incrementally: a running SHA-256 per active segment,
finalized at rotation, so shutdown does not reread 288 MiB. Checks at start
are the same as #244, applied per file: a listed file that is missing means
`deleted`, a shorter file means `truncated`, a different hash means
`modified`, and an unlisted `.seg` file means `modified` (injected). The
finding is the same `selfprotect.spool_tampered` detection. The rules
"No seal after an unclean end means no check" and "first append deletes the
seal" are unchanged. **#244 should merge first.** This design extends its
format to v2, and a v1 seal is still honored for the migration case below.

### Windows durable checkpoint receipts

- `Durable` means the record is fsynced in a segment of either lane. Whether
  it is resident or spilled does not matter. This replaces
  `retained = mem.back() == seq`, which would be wrong once records spill.
  The receipt is resolved after the fsync that covers the record, as today.
- Deduplicating retries (`wants_receipt`, `windows_eventlog:*`,
  `windows_registry_snapshot`) currently scans `mem`. Spilled records would
  be missed and duplicated. Replacement: a bounded `event_id → seq` map only
  for those sources. Entries are added on push, removed on ack or eviction,
  and rebuilt during replay for records whose origin source matches. If the
  map is full (65,536), the oldest entry is dropped. A missed dedup then
  produces a duplicate, which the backend tolerates; it never causes a loss.
- Degraded mode (no usable disk) falls back to today's in-memory spool with
  the same caps. Receipts are `NotDurable`, as today.

### Migration from `queue.journal` (v1)

On first start of the new version, if `queue.journal` exists and `segments/`
does not:

1. Run the #244 v1 seal check against `queue.journal`, if a v1 seal exists.
2. Replay it with the existing v1 reader (caps applied, losses counted as
   today).
3. Write the recovered records into fresh v2 segments split by lane, fsync
   them, and fsync the directory.
4. Rename `queue.journal` to `queue.journal.migrated` (one fixed name, so
   repeated failures cannot fill the disk). Delete it after the first
   successful GC cycle.

A crash before step 4 repeats the migration from the untouched v1 file. The
partial `segments/` directory is wiped first, because the v1 file is
authoritative until it is renamed. `queue.journal.pre-budget` from `280911d`
is left untouched.

**Downgrade:** an older agent ignores `segments/` and starts with an empty
queue. Spilled events are not deleted, but the old agent does not deliver
them. This goes in the release notes. A downgrade is a rare operator action,
and supporting two writers is not worth it.

### Observability

Existing counters keep their meaning, so the backend's "Agent dropped
telemetry" alerting needs no change:

- `persistent_queue_full`: bulk records lost to cap, floor or replay-time
  caps.
- `spool_priority_evicted`: protected-lane records lost. The meaning narrows
  from "priority class evicted from the shared queue" to "protected lane
  overflow". Documented in the changelog.

New, in `telemetry.json`, `diagnostics telemetry` and the heartbeat `pipeline`
section:

- gauges: `spool_disk_bytes{lane}`, `spool_segments{lane}`,
  `spool_resident_bytes`, `spool_spilled_events`,
  `spool_disk_cap_bytes{lane}` (effective, after the floor)
- counters: `spool_disk_floor_hit`, `spool_segments_rotated`,
  `spool_segments_evicted{lane}`, `spool_ackslog_rewrites`
- the existing oldest-event age now also covers spilled records, taken from
  the cursor's segment.

Accounting invariant, tested: `accepted = acked + resident + spilled +
dropped` per lane, across restarts. Overflow logs keep the existing "first
plus every 1,000th" rate limit and add `lane`.

### Security

- **Permissions.** These do not change: the directory is 0700 (Windows
  protected DACL SY+BA, `SPOOL_DIR_SDDL`) and files are 0600 / `SPOOL_FILE_SDDL`.
  New files are created with `O_EXCL` and never through symlinks or reparse
  points. Names are parsed with a strict pattern, so a crafted name cannot
  cause path traversal.
- **Untrusted input on replay.** Record length is validated before
  allocation (`MAX_RECORD_BYTES`). Segments over 8 MiB plus one record are
  rejected. Enumeration is capped at 256 entries, so a directory stuffed with
  files cannot cause unbounded work.
- **Disk-fill DoS.** A local process that generates events can, at most, fill
  288 MiB. The floor keeps the host's free space intact. The reserve still
  covers the `ENOSPC` race. An attacker who triggers detections at volume
  only fills the protected lane's 32 MiB and evicts their *own* older
  detections, which are counted and visible in the heartbeat. Bulk context is
  not affected.
- **Tamper.** While the agent runs, `AgentProtectCollector` watches the spool
  directory. That watch must cover `segments/` recursively; verify this in
  phase 3. While the agent is stopped, the v2 seal manifest covers each
  segment and the ack log. Root can still forge the seal. This is the same
  limit #244 documents, and it is not a cryptographic guarantee.
- **Data at rest.** Telemetry already sits on disk unencrypted in
  `queue.journal`. With this change it can stay longer and in larger
  amounts, which is a privacy consideration: command lines and paths are
  stored for longer. It is acceptable within the existing state-directory
  trust model. Encrypting the spool at rest with a host-bound key is a
  separate follow-up, not part of this ADR.
- **Ack-log forgery.** Someone who can write `acks.log` can make events
  "acknowledged". That requires the same privilege as deleting segments, so
  it is covered by the same permissions and seal.

## Test plan

1. **Segment unit tests:** framing round-trip, rotation at the size limit,
   header and name mismatch, strict name parsing, symlink refusal, oversize
   segment and record rejection.
2. **Crash injection:** a fault-injecting file layer fails or "crashes"
   after each step of append, rotation, ack append, GC unlink, ack-log
   rewrite and migration. Replay must then yield a state that satisfies the
   invariant, with no silent loss. Torn tails are accepted only at a lane's
   last segment.
3. **Model-based property test:** random push/ack/nack/restart/crash
   sequences against a reference model, for the accounting invariant and for
   delivery order (protected first, within the three-quarter rule).
4. **Overflow policy:**
   - bulk flood never evicts protected records.
   - a detection flood never evicts bulk records.
   - port the `4421254` tests per lane
     (`byte_overflow_keeps_the_newest_bulk_event`,
     `overflow_evicts_oldest_detection_before_newer_bulk` becomes an
     oldest-first test within the protected lane).
5. **Free-space floor:** uses the existing `free_space_override`. Hitting the
   floor evicts the oldest segment and never touches the reserve.
6. **Migration:** v1 fixtures (clean, torn tail, over-cap, with
   `.pre-budget`, with a v1 seal both intact and truncated). Crash during
   migration, then re-run.
7. **Seal v2:** delete a middle segment, truncate the last one, modify
   `acks.log`, inject an extra segment. Clean restart cycles produce no
   finding. A crash after an append produces no finding.
8. **Windows:** receipt is `Durable` for a spilled record. Retry dedup
   finds a spilled record. Dedup map overflow causes a duplicate, never a
   loss. Run on CLT-MBL.
9. **Load (`telemetry_load`, ignored):** 300k events against a 503 backend,
   then recovery. Assert peak RSS stays within today's baseline +8 MiB, there
   is no `persistent_queue_full` below the cap, and catch-up ≥ 3,500 events/s.
10. **Field:** repeat the v0.7.12 scenario (90 s outage plus burst) on the
    Linux VM. Expect `persistent_queue_full = 0`. Then run a disk-nearly-full
    variant.

## Implementation plan (PR-sized)

1. **ADR** (this PR).
2. **`pipeline/segment.rs`:** segment writer and reader, rotation, strict
   naming, replay of one lane, torn-tail handling. Unit and crash-injection
   tests. Not wired in yet.
3. **`pipeline/acklog.rs` and segment GC:** the ack-range log, its rewrite,
   and fully-acked deletion. Tests.
4. **Wire the bulk lane into `Spool`:** resident window and cursor, disk cap,
   floor, segment eviction, counters, and v1→v2 migration. Remove
   journal-wide compaction. Ports the existing spool tests; the depth of
   change is the reason it is its own PR. Includes the `AgentProtectCollector`
   recursive-watch check.
5. **Protected lane:** a second lane, the resident share, per-lane counters,
   and the overflow-policy tests.
6. **Seal v2 manifest:** after #244 merges. Incremental hashing plus the v1
   seal for migration.
7. **Windows receipts:** durable-in-segment semantics and the bounded dedup
   index, verified on CLT-MBL.
8. **Load test, docs (`transport-backlog.md`, README caps, release notes on
   downgrade and counter meaning), field test.**

Steps 2–3 are independent of #244 and #245. Step 4 must rebase onto #244 if
it has merged by then, because both touch `open_at` and `checkpoint`.

## Open questions

- Should `Prevention` events join the protected lane? They are the agent's
  own actions, so it is plausible, but the request was "detection and
  self-protection" only.
- The bulk cap default: 256 MiB fits "a few hundred MiB". Should it be raised
  per platform (servers vs. laptops) through signed policy later rather than
  env?
- Encryption of the spool at rest (separate ADR).

## Addendum 2026-12-26: eviction by source

"Oldest bulk event first" looked at 1024 entries from the front only. After a
while under load those were all security events, and the oldest of them went
although thousands of bulk events waited behind (TRAPD-Agent#335). The spool now
finds the oldest bulk event wherever it is. Without bulk events it takes the
oldest event of a source that holds more than a quarter of the queue, otherwise
the oldest event.

How this answers the three objections above: a storm of findings is a source like
any other, so fresh program starts and connections are not evicted by it, only
fresh bulk events once no older ones are left (1), and it displaces itself (2); the search never walks an entry twice, and evictions far from the front are
done up to 1024 at a time, at most 1/64 of the queue, which is what the shorter
search had been for (3).
