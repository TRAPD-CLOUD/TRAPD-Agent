//! Where ordinary file and fork events wait when the collector channel is full.
//!
//! The channel is small because a single record can be 256 KiB. A build or a
//! large copy produces thousands of events of a few hundred bytes within a
//! second, more than the channel holds while the consumer writes the journal,
//! and those used to be dropped. They wait here instead, bounded by the bytes
//! they occupy.
//!
//! Only [`super::is_bulk`] events come here, so what an attacker would hide
//! behind them keeps its slots in the channel and is taken first. Passively
//! captured DNS and TLS stay out: anyone on the network can forge a flood of
//! them. So do process exits: one that waits could be taken for the exit of a
//! newer process with the same pid.
//!
//! Linux only for now: on Windows the consumer merges process reports, and an
//! exit that arrives late there has not been examined.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, OnceLock};

use tokio::sync::{mpsc, Notify};

use crate::schema::{AgentEvent, EventData};

/// Bytes the waiting events may occupy.
const MAX_BYTES: usize = 8 * 1024 * 1024;

#[derive(Default)]
struct Queue {
    events: VecDeque<(usize, AgentEvent)>,
    bytes: usize,
}

pub struct BulkOverflow {
    queue: Mutex<Queue>,
    max_bytes: usize,
    added: Notify,
}

/// Memory of an event that may wait here, `None` for all others.
fn weight(event: &AgentEvent) -> Option<usize> {
    let len = |s: &Option<String>| s.as_ref().map_or(0, String::capacity);
    let strings = match &event.data {
        EventData::FileOpen(e) => {
            e.path.capacity()
                + e.comm.capacity()
                + e.username.capacity()
                + len(&e.exe)
                + len(&e.cmdline)
                + len(&e.parent_exe)
        }
        EventData::Fork(_)
        | EventData::Filesystem(_)
        | EventData::FileUnlink(_)
        | EventData::FileRename(_) => serde_json::to_vec(&event.data).ok()?.len(),
        _ => return None,
    };
    // The payload may be boxed: count the event twice rather than too little.
    Some(2 * std::mem::size_of::<(usize, AgentEvent)>() + strings)
}

impl BulkOverflow {
    fn new(max_bytes: usize) -> Self {
        Self {
            queue: Mutex::default(),
            max_bytes,
            added: Notify::new(),
        }
    }

    /// Gives the event back when it may not wait here or there is no room.
    #[allow(clippy::result_large_err)] // like `try_send`: the event itself
    fn push(&self, event: AgentEvent) -> Result<(), AgentEvent> {
        let Some(weight) = weight(&event) else {
            return Err(event);
        };
        let Ok(mut queue) = self.queue.lock() else {
            return Err(event);
        };
        if queue.bytes + weight > self.max_bytes {
            return Err(event);
        }
        queue.bytes += weight;
        queue.events.push_back((weight, event));
        drop(queue);
        self.added.notify_one();
        Ok(())
    }

    /// Move the oldest events into `batch` until it holds `limit`.
    pub(super) fn drain_into(&self, batch: &mut Vec<AgentEvent>, limit: usize) {
        let Ok(mut queue) = self.queue.lock() else {
            return;
        };
        while batch.len() < limit {
            let Some((weight, event)) = queue.events.pop_front() else {
                // Give the memory of a burst back.
                queue.events = VecDeque::new();
                break;
            };
            queue.bytes -= weight;
            batch.push(event);
        }
    }

    /// Resolves once something was added since the last call. Cancel-safe.
    pub(super) async fn added(&self) {
        self.added.notified().await;
    }
}

static MAIN: OnceLock<(mpsc::WeakSender<AgentEvent>, Arc<BulkOverflow>)> = OnceLock::new();

/// Give the agent's event channel an overflow. The consumer must read it with
/// [`super::next_batch_with`]. The channel still closes with its last sender.
#[cfg_attr(windows, allow(dead_code))]
pub fn enable(tx: &mpsc::Sender<AgentEvent>) -> Arc<BulkOverflow> {
    let (_, overflow) =
        MAIN.get_or_init(|| (tx.downgrade(), Arc::new(BulkOverflow::new(MAX_BYTES))));
    Arc::clone(overflow)
}

/// Keep an event the channel `tx` has no slot for.
#[allow(clippy::result_large_err)]
pub(super) fn keep(tx: &mpsc::Sender<AgentEvent>, event: AgentEvent) -> Result<(), AgentEvent> {
    match MAIN.get() {
        Some((main, overflow)) if main.upgrade().is_some_and(|m| m.same_channel(tx)) => {
            overflow.push(event)
        }
        _ => Err(event),
    }
}

#[cfg(test)]
mod tests {
    use super::super::{next_batch_with, try_emit, CHANNEL_CAPACITY, MAX_BATCH};
    use super::*;
    use crate::schema::{EventAction, EventClass, ForkData, Severity};

    fn fork(child: i32) -> AgentEvent {
        AgentEvent::new(
            "a".into(),
            "h".into(),
            EventClass::Process,
            EventAction::Fork,
            Severity::Info,
            EventData::Fork(ForkData {
                parent_pid: 1,
                child_pid: child,
                parent_comm: "make".into(),
                child_comm: "cc".into(),
                process_start_time: None,
                parent_start_time: None,
                thread: None,
                suppressed_repeats: None,
            }),
        )
    }

    fn child(event: &AgentEvent) -> i32 {
        match &event.data {
            EventData::Fork(f) => f.child_pid,
            _ => panic!("not a fork"),
        }
    }

    /// The only test that may call [`enable`]: the overflow is process-wide.
    #[tokio::test]
    async fn a_burst_the_channel_cannot_hold_arrives_completely() {
        let (tx, mut rx) = super::super::create_pipeline();
        let overflow = enable(&tx);
        let total = 5_000;
        for i in 0..total {
            assert!(try_emit(&tx, fork(i), "test"), "event {i} was dropped");
        }
        // Another channel has no overflow.
        let (other, _other_rx) = super::super::create_pipeline();
        let kept = (0..200)
            .filter(|i| try_emit(&other, fork(*i), "test"))
            .count();
        assert!(kept < CHANNEL_CAPACITY);

        // The channel closes although the overflow knows it, and what waits is
        // still delivered.
        drop(tx);
        let (mut seen, mut batch) = (Vec::new(), Vec::new());
        while next_batch_with(&mut rx, Some(&overflow), &mut batch).await {
            assert!(batch.len() <= MAX_BATCH);
            seen.extend(batch.drain(..).map(|e| child(&e)));
        }
        seen.sort_unstable();
        assert_eq!(seen, (0..total).collect::<Vec<_>>());
    }

    #[tokio::test]
    async fn the_channel_goes_first_and_a_waiting_consumer_is_woken() {
        let (tx, mut rx) = mpsc::channel(4);
        let overflow = Arc::new(BulkOverflow::new(MAX_BYTES));
        overflow.push(fork(2)).unwrap();
        tx.try_send(fork(1)).unwrap();
        let mut batch = Vec::new();
        assert!(next_batch_with(&mut rx, Some(&overflow), &mut batch).await);
        assert_eq!(batch.iter().map(child).collect::<Vec<_>>(), [1, 2]);

        batch.clear();
        let late = Arc::clone(&overflow);
        let push = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            late.push(fork(3)).unwrap();
        });
        let woken = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            next_batch_with(&mut rx, Some(&overflow), &mut batch),
        );
        assert!(woken.await.expect("the consumer slept through it"));
        assert_eq!(child(&batch[0]), 3);
        push.await.unwrap();
    }

    #[test]
    fn a_process_exit_does_not_wait() {
        let mut exit = fork(1);
        exit.data = EventData::ProcessTerminate(crate::schema::ProcessTerminateData {
            pid: 1,
            name: "cc".into(),
            process_start_time: None,
        });
        assert!(super::super::is_bulk(&exit));
        assert!(BulkOverflow::new(MAX_BYTES).push(exit).is_err());
    }

    #[test]
    fn the_bytes_are_bounded_and_come_free_again() {
        let one = weight(&fork(0)).unwrap();
        let overflow = BulkOverflow::new(3 * one + one / 2);
        assert_eq!(
            (0..10).filter(|i| overflow.push(fork(*i)).is_ok()).count(),
            3
        );
        let mut batch = Vec::new();
        overflow.drain_into(&mut batch, 2);
        assert_eq!(batch.len(), 2);
        assert_eq!(
            (0..10).filter(|i| overflow.push(fork(*i)).is_ok()).count(),
            2
        );
        overflow.drain_into(&mut batch, 100);
        assert_eq!(overflow.queue.lock().unwrap().bytes, 0);
    }
}
