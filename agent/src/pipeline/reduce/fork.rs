//! One event for a process that is forked and execs, instead of two.
//!
//! A fork is held for [`HOLD`]. What happens then:
//!
//! * the child execs: the exec takes over parent and time of the fork
//!   ([`ForkOrigin`]) and the fork is withheld. Only with proof that both are the
//!   same process, which is the same PID *and* the same known start time, and only
//!   if the exec names the same parent. An exec whose parent is unknown or already
//!   the process that adopted it does not tell who created it;
//!   The fork is kept until its time is up all the same: exec and fork come from
//!   different kernel buffers, so a fork *by* the process, dated before its exec,
//!   can still come in, and then the first fork is sent after all;
//! * the child does anything else first (opens a file, forks, connects): the
//!   fork leaves at once, in front of that event, so that the actor is known. The act can
//!   also arrive before the fork, again because of the separate buffers, so
//!   PIDs that acted lately are remembered ([`ACTED_CAP`]);
//! * a finding of any kind comes by: all held forks leave in front of it, since
//!   it may name one of them in a way this stage does not read;
//! * nothing happens: the fork leaves on its own when its time is up.
//!
//! Forks that leave because their time is up are single events, up to [`SINGLES`] per
//! [`WINDOW`]. Beyond that, which is a load generator or a fork bomb, a fork waits
//! [`EXTRA_HOLD`] longer for its child to act, by when the `/proc` poller has reported
//! every child that still lives. Then one event per parent process stands for the
//! rest and says for how many in `suppressed_repeats`. A fork whose child acts is never summed
//! up and does not use the budget, so a bomb whose children fork themselves is reduced only
//! in part.
//!
//! Events of one minute leave before those of the next ([`ForkFolder::new_minute`]), because
//! the backend counts events per minute: sums go out when the minute ends, and so
//! do forks still waiting for an exec, which costs some folding. Forks beyond the budget
//! keep waiting for their child.
//!
//! New **threads** also come as forks. They name no process, so no rule, chain
//! or view can use a single one; they are always summed up that way.
//!
//! The state is bounded: [`HELD_CAP`] events and [`GROUPS_CAP`] sums. At either limit
//! events leave early, none is discarded. Under a storm of more than [`HELD_CAP`] forks
//! within their waiting time, the oldest are summed up without that wait: a child that acts later
//! and is gone before the poller sees it then has no process event of its own.
//!
//! Pure and clock-injected, like `pipeline::process_merge`.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::time::{Duration, Instant};

use crate::schema::{AgentEvent, EventClass, EventData, ExecEventData, ForkData, ForkOrigin};
use crate::telemetry::metrics::{metrics, Withheld};

/// How long a fork waits for the exec. The lab saw 554 ms between the two for a
/// service that systemd starts; an exec event also comes late by the time it
/// takes to hash the program.
pub const HOLD: Duration = Duration::from_secs(3);
/// Forks held at once, about 4 MB. Beyond it the oldest leave early.
pub const HELD_CAP: usize = 4096;
/// Processes remembered for having acted within [`HOLD`]. Beyond it the oldest are
/// forgotten, and a fork that comes in after its child's act can be folded.
pub const ACTED_CAP: usize = 4096;
/// How much longer a fork beyond the budget waits. The poller runs every 3 s.
pub const EXTRA_HOLD: Duration = Duration::from_secs(12);
/// Length of the window for [`SINGLES`] and for sums.
pub const WINDOW: Duration = Duration::from_secs(60);
/// Forks without exec that are sent as single events per window.
pub const SINGLES: u32 = 300;
/// Sums open at once. Beyond it all are sent and new ones begun.
pub const GROUPS_CAP: usize = 256;

struct Held {
    event: AgentEvent,
    /// Known start time of the child, without which no exec can claim it.
    start: u64,
    /// Kernel time of the exec that stands for the fork, once there is one.
    exec_at: Option<u64>,
    /// Its time was up, but the budget for single events was used up.
    over_budget: bool,
    /// Tells this entry from a later one of the same PID in the queue.
    ticket: u64,
}

struct Group {
    /// The newest event of the group; it stands for all.
    event: AgentEvent,
    more: u64,
}

#[derive(Default)]
pub struct ForkFolder {
    held: HashMap<i32, Held>,
    /// Deadlines in order, by child PID and ticket. Entries whose fork has left
    /// are skipped and cost nothing but their slot until their time.
    queue: VecDeque<(Instant, i32, u64)>,
    ticket: u64,
    /// PIDs of recent acts whose process had no fork held, and when to forget them.
    acted: HashMap<i32, Instant>,
    acted_order: VecDeque<(Instant, i32)>,
    window_end: Option<Instant>,
    singles: u32,
    /// By (thread, PID and name of the parent).
    groups: BTreeMap<(bool, i32, String), Group>,
}

fn fork_of(event: &AgentEvent) -> Option<&ForkData> {
    match &event.data {
        EventData::Fork(d) => Some(d),
        _ => None,
    }
}

/// Kernel time of a `fork` or `exec`; 0 when the event has none.
fn kernel_time(event: &AgentEvent) -> u64 {
    event
        .origin
        .as_ref()
        .map_or(0, |origin| origin.monotonic_timestamp_ns)
}

/// The process an event says did something. `None` when it names none or names
/// it in a way that is not read here; see [`names_unknown_actor`].
fn actor(data: &EventData) -> Option<i32> {
    Some(match data {
        EventData::ProcessCreate(d) => d.pid,
        EventData::ProcessTerminate(d) => d.pid,
        EventData::ProcessExec(d) => d.pid,
        EventData::Fork(d) => d.parent_pid,
        EventData::NetworkConnection(d) => d.pid?,
        EventData::FileOpen(d) => d.pid,
        EventData::NetworkSocket(d) => d.pid,
        EventData::FileUnlink(d) => d.pid,
        EventData::FileRename(d) => d.pid,
        EventData::FileChmod(d) => d.pid,
        EventData::FileChown(d) => d.pid,
        EventData::Mmap(d) => d.pid,
        EventData::Ptrace(d) => d.pid,
        EventData::ModuleLoad(d) => d.pid,
        EventData::Shm(d) => d.pid,
        EventData::NsChange(d) => d.pid,
        EventData::Dns(d) => d.pid,
        EventData::DnsResolution(d) => d.pid?,
        EventData::WriteRateAnomaly(d) => d.pid,
        EventData::KillAttempt(d) => i32::try_from(d.sender_pid).ok()?,
        EventData::PrivilegeChange(d) => d.pid,
        EventData::Setuid(d) => d.pid,
        EventData::MemfdCreate(d) => d.pid,
        EventData::MemoryAnomaly(d) => d.pid,
        EventData::Log(d) => d.pid?,
        _ => return None,
    })
}

/// Events that may be about any process: findings, prevention, decoys, file
/// events with a writer in the evidence.
fn names_unknown_actor(event: &AgentEvent) -> bool {
    matches!(event.class, EventClass::Detection | EventClass::Prevention)
        || matches!(
            event.data,
            EventData::HoneytokenAccess(_)
                | EventData::RansomwareIndicator(_)
                | EventData::AgentTamper(_)
        )
}

impl ForkFolder {
    pub fn process(&mut self, mut event: AgentEvent, now: Instant, out: &mut Vec<AgentEvent>) {
        self.flush_due(now, out);
        if names_unknown_actor(&event) {
            self.release_all(out);
            out.push(event);
            return;
        }
        let at = kernel_time(&event);
        // A validation run must find its own events unchanged.
        if event.validation.is_none() {
            if let EventData::ProcessExec(exec) = &mut event.data {
                self.claim(exec, at);
            }
        }
        if let Some(pid) = actor(&event.data) {
            let told = self
                .held
                .get(&pid)
                .and_then(|h| h.exec_at)
                .is_some_and(|exec_at| !matches!(event.data, EventData::Fork(_)) || at >= exec_at);
            // The poller names the process itself, and its parent.
            let named = matches!(event.data, EventData::ProcessCreate(_))
                && self.held.get(&pid).is_some_and(|h| h.over_budget);
            if named {
                self.settle(pid, now, out);
            } else if !told && !self.release(pid, out) {
                self.remember(pid, now);
            }
        }
        if event.validation.is_some() {
            out.push(event);
            return;
        }
        let Some((child, start, thread)) =
            fork_of(&event).map(|f| (f.child_pid, f.process_start_time, f.thread))
        else {
            out.push(event);
            return;
        };
        if thread == Some(true) {
            self.sum_up(true, event, now, out);
            return;
        }
        // The PID has a new owner: the fork of the old one can only leave.
        self.settle(child, now, out);
        // Unknown identity: nothing can prove which exec belongs to it.
        let Some(start) = start else {
            self.leave(event, now, out);
            return;
        };
        if self.acted.get(&child).is_some_and(|until| *until > now) {
            out.push(event);
            return;
        }
        while self.held.len() >= HELD_CAP {
            let Some((_, pid, ticket)) = self.queue.pop_front() else {
                break;
            };
            if self.holds(pid, ticket) {
                // No room to wait any longer.
                self.settle(pid, now, out);
            }
        }
        if self.queue.len() >= 2 * HELD_CAP {
            // Mostly entries whose fork was claimed long before its time.
            let held = &self.held;
            self.queue
                .retain(|(_, pid, ticket)| held.get(pid).is_some_and(|h| h.ticket == *ticket));
        }
        self.ticket += 1;
        self.enqueue(now + HOLD, child, self.ticket);
        self.held.insert(
            child,
            Held {
                event,
                start,
                exec_at: None,
                over_budget: false,
                ticket: self.ticket,
            },
        );
    }

    /// `pid` did something that will be told later.
    pub fn acted(&mut self, pid: i32, now: Instant, out: &mut Vec<AgentEvent>) {
        self.flush_due(now, out);
        let told = self.held.get(&pid).is_some_and(|h| h.exec_at.is_some());
        if !told && !self.release(pid, out) {
            self.remember(pid, now);
        }
    }

    /// Let the exec stand for the held fork of the same process.
    fn claim(&mut self, exec: &mut ExecEventData, at: u64) {
        // Reported at the entry of execve, which may still fail.
        if exec.ld_preload.is_some() || at == 0 {
            return;
        }
        let Some(held) = self.held.get_mut(&exec.pid) else {
            return;
        };
        if exec.process_start_time != Some(held.start) || held.exec_at.is_some() {
            return;
        }
        let Some(fork) = fork_of(&held.event) else {
            return;
        };
        if exec.ppid != fork.parent_pid {
            return;
        }
        if exec.parent_start_time.is_none() {
            exec.parent_start_time = fork.parent_start_time;
        } else if exec.parent_start_time != fork.parent_start_time {
            return;
        }
        exec.fork = Some(ForkOrigin {
            forked_at: held.event.timestamp,
            parent_pid: fork.parent_pid,
            parent_start_time: fork.parent_start_time,
            parent_comm: fork.parent_comm.clone(),
        });
        held.exec_at = Some(at);
    }

    /// Send the held fork of `pid`: it is needed in front of what comes next, so
    /// it is not summed up. `false`: there is none.
    fn release(&mut self, pid: i32, out: &mut Vec<AgentEvent>) -> bool {
        let Some(held) = self.held.remove(&pid) else {
            return false;
        };
        out.push(held.event);
        true
    }

    fn remember(&mut self, pid: i32, now: Instant) {
        while self
            .acted_order
            .front()
            .is_some_and(|(until, _)| *until <= now || self.acted_order.len() >= ACTED_CAP)
        {
            if let Some((until, pid)) = self.acted_order.pop_front() {
                if self.acted.get(&pid) == Some(&until) {
                    self.acted.remove(&pid);
                }
            }
        }
        // Refreshed at most once a second, so that a busy process does not
        // push the others out.
        let until = now + HOLD;
        let known = self.acted.get(&pid);
        if known.is_none_or(|k| *k + Duration::from_secs(1) <= until) {
            self.acted.insert(pid, until);
            self.acted_order.push_back((until, pid));
        }
    }

    /// Keep the queue in the order of its deadlines.
    fn enqueue(&mut self, at: Instant, pid: i32, ticket: u64) {
        let behind = self.queue.iter().rev().take_while(|e| e.0 > at).count();
        let index = self.queue.len() - behind;
        self.queue.insert(index, (at, pid, ticket));
    }

    /// End the wait for the held fork of `pid`: withheld if an exec tells it.
    fn settle(&mut self, pid: i32, now: Instant, out: &mut Vec<AgentEvent>) {
        let Some(held) = self.held.remove(&pid) else {
            return;
        };
        if held.exec_at.is_some() {
            metrics().event_withheld(Withheld::MergedFork);
        } else if held.over_budget {
            self.sum_up(false, held.event, now, out);
        } else {
            self.leave(held.event, now, out);
        }
    }

    fn holds(&self, pid: i32, ticket: u64) -> bool {
        self.held.get(&pid).is_some_and(|h| h.ticket == ticket)
    }

    /// The time of a held fork is up.
    fn expire(&mut self, pid: i32, ticket: u64, now: Instant, out: &mut Vec<AgentEvent>) {
        if !self.holds(pid, ticket) {
            return;
        }
        self.roll_window(now, out);
        let spent = self.singles >= SINGLES;
        if let Some(held) = self.held.get_mut(&pid) {
            if spent && held.exec_at.is_none() && !held.over_budget {
                held.over_budget = true;
                self.enqueue(now + EXTRA_HOLD, pid, ticket);
                return;
            }
        }
        self.settle(pid, now, out);
    }

    /// Send every fork that no exec tells, in order.
    fn release_all(&mut self, out: &mut Vec<AgentEvent>) {
        let mut told = VecDeque::new();
        for (at, pid, ticket) in std::mem::take(&mut self.queue) {
            if !self.holds(pid, ticket) {
                continue;
            }
            if self.held.get(&pid).is_some_and(|h| h.exec_at.is_some()) {
                told.push_back((at, pid, ticket));
            } else {
                self.release(pid, out);
            }
        }
        self.queue = told;
    }

    /// A fork that no exec claimed: single within the budget, summed up beyond.
    fn leave(&mut self, event: AgentEvent, now: Instant, out: &mut Vec<AgentEvent>) {
        self.roll_window(now, out);
        if self.singles < SINGLES {
            self.singles += 1;
            out.push(event);
        } else {
            self.sum_up(false, event, now, out);
        }
    }

    fn sum_up(&mut self, thread: bool, event: AgentEvent, now: Instant, out: &mut Vec<AgentEvent>) {
        self.roll_window(now, out);
        let Some((pid, name)) = fork_of(&event).map(|f| (f.parent_pid, f.parent_comm.clone()))
        else {
            out.push(event);
            return;
        };
        let key = (thread, pid, name);
        if let Some(group) = self.groups.get_mut(&key) {
            if event.timestamp >= group.event.timestamp {
                group.event = event;
            }
            group.more += 1;
            metrics().event_withheld(if thread {
                Withheld::MergedThread
            } else {
                Withheld::MergedFork
            });
            return;
        }
        if self.groups.len() >= GROUPS_CAP {
            self.send_groups(out);
        }
        self.groups.insert(key, Group { event, more: 0 });
    }

    fn send_groups(&mut self, out: &mut Vec<AgentEvent>) {
        for (_, mut group) in std::mem::take(&mut self.groups) {
            if let EventData::Fork(fork) = &mut group.event.data {
                fork.suppressed_repeats = (group.more > 0).then_some(group.more);
            }
            out.push(group.event);
        }
    }

    fn roll_window(&mut self, now: Instant, out: &mut Vec<AgentEvent>) {
        if self.window_end.is_some_and(|end| now < end) {
            return;
        }
        self.window_end = Some(now + WINDOW);
        self.singles = 0;
        self.send_groups(out);
    }

    /// The first event of a new minute is about to pass, `left` before that minute ends.
    pub fn new_minute(&mut self, left: Duration, now: Instant, out: &mut Vec<AgentEvent>) {
        self.window_end = Some(now + left);
        self.singles = 0;
        self.send_groups(out);
        let (due, mut wait): (Vec<_>, Vec<_>) = std::mem::take(&mut self.queue)
            .into_iter()
            .filter(|(_, pid, ticket)| self.holds(*pid, *ticket))
            .partition(|(_, pid, _)| {
                self.held
                    .get(pid)
                    .is_some_and(|h| h.exec_at.is_none() && !h.over_budget)
            });
        for (_, pid, ticket) in due {
            self.expire(pid, ticket, now, out);
        }
        wait.extend(self.queue.drain(..));
        wait.sort_by_key(|(at, _, _)| *at);
        self.queue = wait.into();
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        let held = self.queue.front().map(|(at, _, _)| *at);
        let sums = self.window_end.filter(|_| !self.groups.is_empty());
        [held, sums].into_iter().flatten().min()
    }

    pub fn flush_due(&mut self, now: Instant, out: &mut Vec<AgentEvent>) {
        while let Some(&(at, pid, ticket)) = self.queue.front() {
            if at > now {
                break;
            }
            self.queue.pop_front();
            self.expire(pid, ticket, now, out);
        }
        if !self.groups.is_empty() {
            self.roll_window(now, out);
        }
    }

    pub fn flush_all(&mut self, out: &mut Vec<AgentEvent>) {
        for (_, pid, ticket) in std::mem::take(&mut self.queue) {
            if !self.holds(pid, ticket) {
                continue;
            }
            if let Some(held) = self.held.remove(&pid) {
                if held.exec_at.is_some() {
                    metrics().event_withheld(Withheld::MergedFork);
                } else {
                    out.push(held.event);
                }
            }
        }
        self.send_groups(out);
    }
}

#[cfg(test)]
#[path = "fork_tests.rs"]
mod tests;
