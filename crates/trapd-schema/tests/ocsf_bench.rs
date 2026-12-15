//! Cost of the OCSF delivery conversion (ignored; run by hand).
use serde_json::json;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use trapd_schema::ocsf;

struct Counting;
static ALLOCS: AtomicUsize = AtomicUsize::new(0);
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        System.dealloc(p, l)
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        System.realloc(p, l, n)
    }
}
#[global_allocator]
static GLOBAL: Counting = Counting;

fn source(
    class: serde_json::Value,
    action: serde_json::Value,
    data: serde_json::Value,
) -> serde_json::Value {
    json!({"event_id":"cbd68d02-60d2-4ef7-8ed0-5c763245ffb4", "agent_id":"contract-agent", "hostname":"contract-host",
        "timestamp":"2026-10-09T12:34:56.789Z", "class":class, "action":action, "severity":"medium", "data":data})
}

/// Throughput of the delivery conversion on representative events.
/// `cargo test -p trapd-schema --release --test ocsf_bench ocsf_bench -- --ignored --nocapture`
#[test]
#[ignore]
fn ocsf_bench() {
    use trapd_schema::AgentEvent;
    let events: Vec<AgentEvent> = [
        source(json!("process"), json!("exec"), serde_json::to_value(trapd_schema::ExecEventData {
            pid: 4242, ppid: 1, comm: "curl".into(), exe: "/usr/bin/curl".into(),
            cmdline: "curl -fsSL https://example.test/install.sh -o /tmp/i.sh".into(),
            username: "deploy".into(), ..Default::default() }).unwrap()),
        source(json!("filesystem"), json!("modify"), json!({"path":"/etc/ssh/sshd_config","event_type":"modify","source":"realtime"})),
        source(json!("network"), json!("connection"), json!({"protocol":"tcp","src_addr":"10.0.0.5","src_port":51514,"dst_addr":"198.51.100.7","dst_port":443,"state":"established","pid":4242,"process":"curl"})),
        source(json!("detection"), json!("detected"), json!({"rule_id":"lolbin.shell_spawns_downloader","title":"Shell spawns downloader","category":"lolbin","confidence":80,"subject":"pid 4242","detail":"bash -> curl https://example.test","evidence":{"pid":4242,"exe":"/usr/bin/curl"}})),
    ]
    .into_iter()
    .map(|v| serde_json::from_value(v).unwrap())
    .collect();
    const N: usize = 100_000;
    let typed = || {
        let a0 = ALLOCS.load(Relaxed);
        let start = std::time::Instant::now();
        let mut bytes = 0usize;
        for i in 0..N {
            bytes += ocsf::encode_event(&events[i % events.len()]).unwrap().len();
        }
        let ns = start.elapsed().as_nanos() / N as u128;
        (ns, (ALLOCS.load(Relaxed) - a0) / N, bytes)
    };
    let run = |owned: bool| {
        let a0 = ALLOCS.load(Relaxed);
        let start = std::time::Instant::now();
        let mut bytes = 0usize;
        for i in 0..N {
            let legacy = serde_json::to_value(&events[i % events.len()]).unwrap();
            let out = if owned {
                ocsf::to_ocsf_owned(legacy)
            } else {
                ocsf::to_ocsf(&legacy)
            };
            bytes += serde_json::to_vec(&out.unwrap()).unwrap().len();
        }
        let ns = start.elapsed().as_nanos() / N as u128;
        (ns, (ALLOCS.load(Relaxed) - a0) / N, bytes)
    };
    for _ in 0..2 {
        let (old, oa, b1) = run(false);
        let (new, na, b2) = run(true);
        assert_eq!(b1, b2);
        let (t, ta, b3) = typed();
        // Same documents; only key order inside `unmapped.trapd.data` differs.
        assert_eq!(b1, b3);
        println!("encode_event(&AgentEvent): {t} ns, {ta} allocs/event");
        println!("to_ocsf(&Value): {old} ns, {oa} allocs/event; to_ocsf_owned(Value): {new} ns, {na} allocs/event");
    }
}
