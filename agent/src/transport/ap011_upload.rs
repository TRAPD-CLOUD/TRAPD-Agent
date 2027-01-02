//! Upload throughput of a backlog against a backend with latency: the network
//! half of the AP-0.11 measurement, on the durable spool and the events of
//! `spool::ap011_bench`. Ignored by default; run:
//! `AP011_DIR=/some/empty/dir cargo test -p trapd-agent --release --bin trapd-agent
//! transport::ap011_upload -- --ignored --nocapture`.
//! `AP011_LATENCY_MS` (default `0,50,100`) lists the latencies.
//!
//! The backend is a loopback server that answers every request after the given
//! time and advertises gzip and OCSF like the gateway. Bandwidth, TLS and the
//! rate limit of the gateway are not part of the measurement.

use super::tests::transport_for;
use super::*;
use crate::pipeline::spool::ap011_bench::{event, fresh};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

const EVENTS: usize = 16_000;
/// Measured up to here: the last events leave in normal mode, one batch a second.
const MEASURED: usize = 15_000;

struct Request {
    gzip: bool,
    body: Vec<u8>,
    answered: Instant,
}

/// Answer requests on kept-alive connections until the client closes them.
async fn backend(
    listener: tokio::net::TcpListener,
    latency: Duration,
    seen: tokio::sync::mpsc::UnboundedSender<Request>,
) {
    while let Ok((sock, _)) = listener.accept().await {
        sock.set_nodelay(true).unwrap();
        let seen = seen.clone();
        tokio::spawn(async move {
            let mut sock = BufReader::new(sock);
            loop {
                let (mut length, mut gzip, mut line) = (0usize, false, String::new());
                while line != "\r\n" {
                    line.clear();
                    if sock.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let header = line.trim().to_ascii_lowercase();
                    if let Some(v) = header.strip_prefix("content-length:") {
                        length = v.trim().parse().unwrap();
                    }
                    gzip |= header == "content-encoding: gzip";
                }
                let mut body = vec![0; length];
                sock.read_exact(&mut body).await.unwrap();
                tokio::time::sleep(latency).await;
                let answer = "HTTP/1.1 202 Accepted\r\nAccept-Encoding: gzip\r\nX-TRAPD-Event-Formats: ocsf-1.9.0\r\nContent-Length: 14\r\n\r\n{\"received\":1}";
                sock.write_all(answer.as_bytes()).await.unwrap();
                let answered = Instant::now();
                let _ = seen.send(Request {
                    gzip,
                    body,
                    answered,
                });
            }
        });
    }
}

/// The pids (see `event`) of the events in a request, in their order.
fn pids(request: &Request) -> Vec<u64> {
    let mut raw = Vec::new();
    if request.gzip {
        std::io::Read::read_to_end(
            &mut flate2::read::GzDecoder::new(&request.body[..]),
            &mut raw,
        )
        .unwrap();
    } else {
        raw.clone_from(&request.body);
    }
    let events: Vec<serde_json::Value> = serde_json::from_slice(&raw).unwrap();
    events
        .iter()
        .map(|e| {
            e.pointer("/data/pid")
                .or_else(|| e.pointer("/process/pid"))
                .and_then(serde_json::Value::as_u64)
                .unwrap()
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn ap011_upload() {
    let dir = std::env::var("AP011_DIR").expect("set AP011_DIR to an empty directory");
    let dir = std::path::PathBuf::from(dir).join("ap011-upload");
    let latencies = std::env::var("AP011_LATENCY_MS").unwrap_or_else(|_| "0,50,100".into());

    for latency in latencies.split(',') {
        let latency = Duration::from_millis(latency.trim().parse().unwrap());
        let mut spool = fresh(&dir);
        for i in 0..EVENTS {
            spool.push(event(i)).unwrap();
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let server = tokio::spawn(backend(listener, latency, tx));

        let mut transport = transport_for(url, 0);
        transport.priority_wake = spool.priority_wake();
        transport.buffer = Arc::new(Mutex::new(spool));
        let started = Instant::now();
        let upload = tokio::spawn(transport.run());

        let mut next = 0u64;
        let mut measured = None;
        let (mut requests, mut largest) = (0, 0);
        while next < EVENTS as u64 {
            let request = rx.recv().await.unwrap();
            let pids = pids(&request);
            for pid in &pids {
                assert_eq!(*pid, next, "every event once and in order");
                next += 1;
            }
            if measured.is_none() {
                requests += 1;
                largest = largest.max(request.body.len());
                if next >= MEASURED as u64 {
                    measured = Some((next, request.answered - started));
                }
            }
        }
        let (events, elapsed) = measured.unwrap();
        eprintln!(
            "AP011 upload latency {latency:?}: {events} events in {elapsed:?} ({:.0} ev/s), {requests} requests, largest body {} KiB",
            events as f64 / elapsed.as_secs_f64(),
            largest >> 10
        );
        upload.abort();
        server.abort();
    }
    let _ = std::fs::remove_dir_all(&dir);
}
