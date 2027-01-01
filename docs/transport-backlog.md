# Event transport backlog design

## Root cause

The durable spool was healthy but its consumer attempted exactly one 100-event
batch per five-second tick.  That hard-capped delivery at 20 events/s regardless
of backend capacity.  The queue is FIFO (retry-ineligible records are skipped),
so broad inotify watches could put process and detection telemetry behind many
low-value file notifications.  Restarting correctly replayed the journal and
therefore could not remove the lag.

## Production defaults and backpressure

The transport now flushes once per second in normal mode.  At 200 queued events
it enters catch-up mode and sends another batch 25 ms after each successful
response: at most 40 requests/s. A request holds at most 500 events and 4 MiB; until
the backend has advertised gzip, and at shutdown, at most 100 events.  Every gateway
that advertises gzip takes bodies of 8 MiB, so no backend needs an update.  A batch
never waits to fill.  Only one request is in flight, bounding cloned request
memory to one batch. Backend response latency therefore provides natural
backpressure. Transient responses and timeouts retain every event and use the
existing jittered exponential backoff (1 second through 5 minutes). A 413 for
several events halves the batch until the queue is empty, because a proxy may take
less than the gateway. Other permanent 4xx and partial acknowledgements keep their
existing explicit accounting.

The queue remains durable and acknowledgement is still idempotent by spool
sequence, so delivery order never carried meaning for correctness (retry
backoff already skips ineligible records). That makes a priority lane safe:
`Detection` and `Prevention` events are selected into a batch ahead of bulk
telemetry, up to three quarters of the batch while bulk is waiting, so a
detection storm delays process/network events but cannot starve them. Unused
slots go to the other class. A queued priority event also wakes the transport
immediately (at most one flush per 50 ms) instead of waiting for the 1 s tick;
the failure backoff is never shortened. Inside one batch events keep arrival
order, and the lane is a selection rule over the same journal, so a crash has no
extra state to recover. The backend sees `origin.sequence` gaps/reordering across
batches for these classes, which the dedup on `event_id` already tolerates.

Generic filesystem telemetry coalesces identical `(path, action)` notifications
for two seconds and suppresses cache/editor temporary artifacts. Credential,
SSH, sudoers, cron, systemd, executable, and agent configuration paths always
bypass suppression. Ransomware, FIM, YARA, honeytoken, and tamper detections run
before this generic filter and are unaffected.

Diagnostics expose queue depth/bytes, oldest-event age, catch-up state, last
batch size, request latency, successful/failed batches, retries, acknowledged
events, drops, and end-to-end latency percentiles in `telemetry.json` and the
`diagnostics telemetry` command.

## Load validation

Run correctness and the existing sustained 100/1,000 events/s, 5,000 events/s
burst, large-record, and 200,000-record recovery workloads:

```sh
cargo test --manifest-path agent/Cargo.toml
cargo test --release --manifest-path agent/Cargo.toml --test telemetry_load -- --ignored --nocapture
```

For an environment-specific ingest benchmark, queue at least 50,000 synthetic
events while returning 503, restore 2xx responses, and sample once per second:

```sh
trapd-agent diagnostics telemetry
/usr/bin/time -v trapd-agent
```

Catch-up throughput is at most `500 / (backend_latency_seconds + 0.025)` and must
remain above the measured producer rate. The gateway accepts 60,000 events per agent
and minute by default and answers 429 above that, so a longer backlog drains at that
rate. `transport::ap011_upload` measures the agent side against a loopback backend
with a given latency (see its module comment for the command). Record queue depth
over time, process CPU and maximum RSS from `time -v`, and request/end-to-end average and P95 from
backend and agent telemetry. These host/backend-dependent figures must be
measured in staging rather than claimed from a developer machine.

## End-to-end verification

1. Deploy with the production CA pin and record a healthy diagnostics baseline.
2. Temporarily make ingest return 503 while generating filesystem load; verify
   the journal survives an agent restart and retries rise without queue loss.
3. Restore ingest and verify `catching_up`, falling depth/oldest age, then
   `healthy` below 200 records.
4. Run `touch /tmp/trapd-detection-test` and a short-lived process/network test.
5. Correlate the stable `event_id` through ingest, Kafka, stream processor,
   detection engine, ClickHouse and Findings Console; target visibility is a
   few seconds once the queue returns to normal mode.
