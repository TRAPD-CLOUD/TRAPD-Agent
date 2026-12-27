//! Where events wait when the collector channel is full.
//!
//! The channel is small because a single record can be 256 KiB. A build, a
//! large copy or a burst of connections produces thousands of events of a few
//! hundred bytes within a second, more than the channel holds while the
//! consumer writes the journal, and those used to be dropped, the events of an
//! attacker among them (issue #335). They wait here instead, in one queue per
//! [`Lane`], each bounded by the bytes it occupies. The consumer takes the
//! lanes in order of importance (see [`super::next_batch_with`]).
//!
//! A full lane takes from the source that holds most of it
//! ([`super::fairness`]), so a flood displaces itself.
//!
//! Passively captured DNS and TLS never wait: anyone on the network can forge
//! a flood of them.
//!
//! **Order.** Events of the activity lane (program starts, connections, ...)
//! keep their order: while one waits, later ones queue up behind it instead of
//! taking a free slot of the channel, process exits included, so an exit never
//! overtakes the start of its process. Nothing is waiting otherwise, and an
//! exit without a slot is dropped as before: it could be taken for the exit of
//! a newer process with the same pid. Between lanes there is no order, and
//! events sent with `Sender::send` can overtake waiting ones; the sensors stamp
//! time and process start time for that reason.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};

use tokio::sync::{mpsc, Notify};

use super::{
    fairness::{source, Shares},
    Lane,
};
use crate::schema::{AgentEvent, EventData};

/// Bytes the waiting events of each lane may occupy: evidence, activity, bulk.
const MAX_BYTES: [usize; 3] = [4 * 1024 * 1024, 8 * 1024 * 1024, 8 * 1024 * 1024];

struct Waiting {
    weight: usize,
    source: u8,
    event: AgentEvent,
}

#[derive(Default)]
struct Queue {
    events: VecDeque<Waiting>,
    bytes: usize,
    shares: Shares,
}

impl Queue {
    fn take(&mut self, at: usize) -> Option<AgentEvent> {
        let out = self.events.remove(at)?;
        self.bytes -= out.weight;
        self.shares.remove(out.source, out.weight as u64);
        Some(out.event)
    }

    /// Queue `event`, and return what had to go for it: older events of the
    /// source that holds most, or `event` itself if that is its own source.
    fn push(&mut self, event: AgentEvent, max_bytes: usize) -> Vec<AgentEvent> {
        let (weight, source) = (weight(&event), source(&event));
        let mut lost = Vec::new();
        while self.bytes + weight > max_bytes {
            let (largest, held) = self.shares.largest();
            if held <= self.shares.of(source) + weight as u64 {
                lost.push(event);
                return lost;
            }
            let oldest = self.events.iter().position(|w| w.source == largest);
            match oldest.and_then(|at| self.take(at)) {
                Some(old) => lost.push(old),
                None => {
                    lost.push(event);
                    return lost;
                }
            }
        }
        self.bytes += weight;
        self.shares.add(source, weight as u64);
        self.events.push_back(Waiting {
            weight,
            source,
            event,
        });
        lost
    }
}

pub struct Overflow {
    lanes: [Mutex<Queue>; 3],
    max_bytes: [usize; 3],
    /// Whether the activity lane holds anything; read for every event.
    activity_waits: AtomicBool,
    added: Notify,
}

/// Memory an event occupies while it waits.
fn weight(event: &AgentEvent) -> usize {
    let len = |s: &Option<String>| s.as_ref().map_or(0, String::capacity);
    let slot = std::mem::size_of::<Waiting>();
    let payload = match &event.data {
        // The most frequent kinds, all stored in the event itself.
        EventData::FileOpen(e) => {
            e.path.capacity()
                + e.comm.capacity()
                + e.username.capacity()
                + len(&e.exe)
                + len(&e.cmdline)
                + len(&e.parent_exe)
        }
        EventData::Fork(e) => e.parent_comm.capacity() + e.child_comm.capacity(),
        EventData::NetworkSocket(e) => {
            e.username.capacity()
                + e.comm.capacity()
                + e.op.capacity()
                + e.family.capacity()
                + e.addr.capacity()
        }
        EventData::FileUnlink(e) => {
            e.username.capacity() + e.comm.capacity() + e.path.capacity() + len(&e.exe)
        }
        // May be boxed: count the event twice rather than too little. What
        // cannot be serialized is refused by the spool later.
        data => slot + serde_json::to_vec(data).map_or(0, |json| json.len()),
    };
    slot + event.agent_id.capacity() + event.hostname.capacity() + payload
}

impl Overflow {
    fn new(max_bytes: [usize; 3]) -> Self {
        Self {
            lanes: Default::default(),
            max_bytes,
            activity_waits: AtomicBool::new(false),
            added: Notify::new(),
        }
    }

    fn lane(&self, lane: Lane) -> MutexGuard<'_, Queue> {
        self.lanes[lane as usize]
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether an activity event has to queue up behind others.
    pub(super) fn activity_waits(&self) -> bool {
        self.activity_waits.load(Ordering::Acquire)
    }

    /// Let `event` wait. Returns the events lost for it, which is `event`
    /// itself when it may not wait or its own source fills the lane.
    pub(super) fn push(&self, lane: Lane, event: AgentEvent) -> Vec<AgentEvent> {
        let lane = match &event.data {
            EventData::DnsResolution(_) | EventData::TlsHandshake(_) => return vec![event],
            EventData::ProcessTerminate(_) if self.activity_waits() => Lane::Activity,
            EventData::ProcessTerminate(_) => return vec![event],
            _ => lane,
        };
        let mut queue = self.lane(lane);
        let lost = queue.push(event, self.max_bytes[lane as usize]);
        if lane == Lane::Activity {
            self.activity_waits
                .store(!queue.events.is_empty(), Ordering::Release);
        }
        drop(queue);
        self.added.notify_one();
        lost
    }

    /// Move the oldest events of `lane` into `batch` until it holds `limit`.
    pub(super) fn drain_into(&self, lane: Lane, batch: &mut Vec<AgentEvent>, limit: usize) {
        let mut queue = self.lane(lane);
        while batch.len() < limit {
            let Some(event) = queue.take(0) else {
                // Give the memory of a burst back.
                queue.events = VecDeque::new();
                break;
            };
            batch.push(event);
        }
        if lane == Lane::Activity {
            self.activity_waits
                .store(!queue.events.is_empty(), Ordering::Release);
        }
    }

    /// Everything that still waits, for a consumer that was stopped.
    pub fn take_all(&self) -> Vec<AgentEvent> {
        let mut rest = Vec::new();
        for lane in [Lane::Evidence, Lane::Activity, Lane::Bulk] {
            self.drain_into(lane, &mut rest, usize::MAX);
        }
        rest
    }

    /// Resolves once something was added since the last call. Cancel-safe.
    pub(super) async fn added(&self) {
        self.added.notified().await;
    }
}

type Entry = (mpsc::WeakSender<AgentEvent>, Arc<Overflow>);

/// The channels with an overflow: one in the agent, several in tests.
static CHANNELS: RwLock<Vec<Entry>> = RwLock::new(Vec::new());

/// Give the agent's event channel an overflow. The consumer must read it with
/// [`super::next_batch_with`]. The channel still closes with its last sender.
pub fn enable(tx: &mpsc::Sender<AgentEvent>) -> Arc<Overflow> {
    let overflow = Arc::new(Overflow::new(MAX_BYTES));
    let mut channels = CHANNELS.write().unwrap_or_else(PoisonError::into_inner);
    channels.retain(|(channel, _)| channel.upgrade().is_some());
    channels.push((tx.downgrade(), Arc::clone(&overflow)));
    overflow
}

/// The overflow of the channel `tx`.
pub(super) fn of(tx: &mpsc::Sender<AgentEvent>) -> Option<Arc<Overflow>> {
    CHANNELS
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .find(|(channel, _)| channel.upgrade().is_some_and(|c| c.same_channel(tx)))
        .map(|(_, overflow)| Arc::clone(overflow))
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

    fn exec(exe: &str, pid: i32) -> AgentEvent {
        let mut event = fork(pid);
        event.data = EventData::ProcessExec(Box::new(crate::schema::ExecEventData {
            pid,
            exe: exe.into(),
            // Distinct, so that the repeat gate does not fold them.
            cmdline: format!("{exe} {pid}"),
            ..Default::default()
        }));
        event
    }

    fn exit(pid: i32) -> AgentEvent {
        let mut event = fork(pid);
        event.data = EventData::ProcessTerminate(crate::schema::ProcessTerminateData {
            pid,
            name: "cc".into(),
            process_start_time: None,
        });
        event
    }

    fn finding() -> AgentEvent {
        let mut event = fork(0);
        event.class = EventClass::Detection;
        event.data = EventData::Detection(Box::default());
        event
    }

    /// What happened to a process, and its pid.
    fn step(event: &AgentEvent) -> (&'static str, i32) {
        match &event.data {
            EventData::Fork(f) => ("fork", f.child_pid),
            EventData::ProcessExec(e) => ("exec", e.pid),
            EventData::ProcessTerminate(e) => ("exit", e.pid),
            _ => ("other", 0),
        }
    }

    async fn drain(rx: &mut mpsc::Receiver<AgentEvent>, overflow: &Overflow) -> Vec<AgentEvent> {
        let (mut seen, mut batch) = (Vec::new(), Vec::new());
        while next_batch_with(rx, Some(overflow), &mut batch).await {
            assert!(batch.len() <= MAX_BATCH);
            seen.append(&mut batch);
        }
        seen
    }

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
        let mut seen: Vec<i32> = drain(&mut rx, &overflow).await.iter().map(child).collect();
        seen.sort_unstable();
        assert_eq!(seen, (0..total).collect::<Vec<_>>());
    }

    #[tokio::test]
    async fn starts_and_exits_keep_their_order_while_they_wait() {
        let (tx, mut rx) = super::super::create_pipeline();
        let overflow = enable(&tx);
        let mut sent = Vec::new();
        let mut seen = Vec::new();
        let mut batch = Vec::new();
        for pid in 0..2_000 {
            for event in [exec("/usr/bin/cc", pid), exit(pid)] {
                // An exit may be dropped, but only while no start waits.
                if try_emit(&tx, event.clone(), "test") {
                    sent.push(step(&event));
                }
            }
            // The consumer catches up now and then, which frees the channel
            // while events still wait.
            if pid % 40 == 0 {
                for _ in 0..3 {
                    tokio::select! {
                        biased;
                        more = next_batch_with(&mut rx, Some(&overflow), &mut batch) => assert!(more),
                        () = std::future::ready(()) => {}
                    }
                    seen.extend(batch.drain(..).map(|e| step(&e)));
                }
            }
        }
        drop(tx);
        seen.extend(drain(&mut rx, &overflow).await.iter().map(step));
        assert_eq!(seen, sent);
        assert_eq!(sent.iter().filter(|s| s.0 == "exec").count(), 2_000);
    }

    #[tokio::test]
    async fn evidence_goes_first_and_bulk_is_not_starved() {
        let (tx, mut rx) = super::super::create_pipeline();
        let overflow = enable(&tx);
        for i in 0..500 {
            try_emit(&tx, exec("/usr/bin/cc", i), "test");
            try_emit(&tx, fork(i), "test");
        }
        assert!(try_emit(&tx, finding(), "test"));
        let mut batch = Vec::new();
        assert!(next_batch_with(&mut rx, Some(&overflow), &mut batch).await);
        assert_eq!(step(&batch[0]).0, "other", "the finding is taken first");
        assert_eq!(batch.len(), MAX_BATCH);
        // Once the channel is empty, both kinds that wait are in a batch.
        for _ in 0..4 {
            batch.clear();
            assert!(next_batch_with(&mut rx, Some(&overflow), &mut batch).await);
        }
        for kind in ["exec", "fork"] {
            assert!(batch.iter().any(|e| step(e).0 == kind), "no {kind}");
        }
    }

    #[test]
    fn a_full_lane_takes_from_the_flood_not_from_the_rest() {
        let one = weight(&exec("/usr/bin/flood", 1));
        let overflow = Overflow::new([0, 20 * one, 0]);
        assert!(overflow
            .push(Lane::Activity, exec("/tmp/first", 1))
            .is_empty());
        let mut lost = Vec::new();
        for i in 0..100 {
            lost.extend(overflow.push(Lane::Activity, exec("/usr/bin/flood", i)));
        }
        lost.extend(overflow.push(Lane::Activity, exec("/tmp/last", 1)));
        assert!(!lost.is_empty());
        for event in &lost {
            let EventData::ProcessExec(e) = &event.data else {
                panic!("not an exec")
            };
            assert_eq!(e.exe, "/usr/bin/flood");
        }
        let mut kept = Vec::new();
        overflow.drain_into(Lane::Activity, &mut kept, usize::MAX);
        assert_eq!(kept.len() + lost.len(), 102, "every event is accounted for");
        for exe in ["/tmp/first", "/tmp/last"] {
            assert!(kept
                .iter()
                .any(|e| matches!(&e.data, EventData::ProcessExec(x) if x.exe == exe)));
        }
        let queue = overflow.lane(Lane::Activity);
        assert_eq!((queue.bytes, queue.shares.largest().1), (0, 0));
    }

    #[tokio::test]
    async fn a_waiting_consumer_is_woken() {
        let (_tx, mut rx) = mpsc::channel(4);
        let overflow = Arc::new(Overflow::new(MAX_BYTES));
        let mut batch = Vec::new();
        let late = Arc::clone(&overflow);
        let push = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            assert!(late.push(Lane::Bulk, fork(3)).is_empty());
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
    fn an_exit_waits_only_behind_a_start() {
        let overflow = Overflow::new(MAX_BYTES);
        assert!(super::super::is_bulk(&exit(1)));
        assert_eq!(overflow.push(Lane::Bulk, exit(1)).len(), 1);
        assert!(overflow.push(Lane::Activity, exec("/bin/cc", 1)).is_empty());
        assert!(overflow.push(Lane::Bulk, exit(1)).is_empty());
        let rest: Vec<_> = overflow.take_all().iter().map(step).collect();
        assert_eq!(rest, [("exec", 1), ("exit", 1)]);
        assert!(!overflow.activity_waits());
    }

    #[test]
    fn the_bytes_are_bounded_and_come_free_again() {
        let one = weight(&fork(0));
        let overflow = Overflow::new([0, 0, 3 * one + one / 2]);
        let kept = |n: i32| {
            (0..n)
                .filter(|i| overflow.push(Lane::Bulk, fork(*i)).is_empty())
                .count()
        };
        assert_eq!(kept(10), 3);
        let mut batch = Vec::new();
        overflow.drain_into(Lane::Bulk, &mut batch, 2);
        assert_eq!(batch.len(), 2);
        assert_eq!(kept(10), 2);
        overflow.drain_into(Lane::Bulk, &mut batch, 100);
        assert_eq!(overflow.lane(Lane::Bulk).bytes, 0);
    }
}
