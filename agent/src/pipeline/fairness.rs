//! Who takes the room when there is not enough of it.
//!
//! Severity alone does not protect an attack hidden in noise: a flood of
//! program starts or connections is of the same kind as the attacker's own
//! start or connection. What tells them apart is that one program produces
//! nearly all of the flood. So the full queues take from the *source* that
//! holds most, not from whoever comes last or came first.
//!
//! Sources are hashed into [`BUCKETS`] with a key drawn per run, so the memory
//! is fixed and nobody can choose a name that shares a bucket with another. A
//! flood from the same program and user as the attack is the same source;
//! there an event of that source goes, as in a plain queue.

use std::hash::{Hash, Hasher};
use std::sync::OnceLock;

use crate::schema::{AgentEvent, EventData};

pub const BUCKETS: usize = 256;

/// The program an event is about, or its directory or kind if it names none.
pub fn source(event: &AgentEvent) -> u8 {
    static KEY: OnceLock<u64> = OnceLock::new();
    // Fixed in tests, so that they do not depend on chance.
    let key = *KEY.get_or_init(|| if cfg!(test) { 0 } else { random_key() });
    let mut hash = std::collections::hash_map::DefaultHasher::new();
    key.hash(&mut hash);
    std::mem::discriminant(&event.data).hash(&mut hash);
    match &event.data {
        EventData::ProcessExec(e) => (e.uid, &e.exe).hash(&mut hash),
        EventData::ProcessCreate(e) => (&e.username, &e.name).hash(&mut hash),
        EventData::NetworkSocket(e) => (e.uid, &e.comm).hash(&mut hash),
        EventData::NetworkConnection(e) => e.process.hash(&mut hash),
        EventData::FileOpen(e) => (e.uid, &e.comm).hash(&mut hash),
        EventData::FileUnlink(e) => (e.uid, &e.comm).hash(&mut hash),
        EventData::FileRename(e) => (e.uid, &e.comm).hash(&mut hash),
        EventData::FileChmod(e) => (e.uid, &e.comm).hash(&mut hash),
        EventData::FileChown(e) => (e.uid, &e.comm).hash(&mut hash),
        EventData::Mmap(e) => (e.uid, &e.comm).hash(&mut hash),
        EventData::Fork(e) => e.parent_comm.hash(&mut hash),
        EventData::ProcessTerminate(e) => e.name.hash(&mut hash),
        EventData::Filesystem(e) => e
            .path
            .rsplit_once(['/', '\\'])
            .map_or("", |(dir, _)| dir)
            .hash(&mut hash),
        EventData::Detection(e) => e.rule_id.hash(&mut hash),
        _ => {}
    }
    hash.finish() as u8
}

fn random_key() -> u64 {
    use std::hash::BuildHasher;
    std::collections::hash_map::RandomState::new().hash_one(0u8)
}

/// How much every source holds of one queue, in whatever unit the queue uses.
#[derive(Debug, Clone)]
pub struct Shares([u64; BUCKETS]);

impl Default for Shares {
    fn default() -> Self {
        Self([0; BUCKETS])
    }
}

impl Shares {
    pub fn add(&mut self, source: u8, amount: u64) {
        self.0[usize::from(source)] += amount;
    }

    pub fn remove(&mut self, source: u8, amount: u64) {
        let held = &mut self.0[usize::from(source)];
        *held = held.saturating_sub(amount);
    }

    pub fn of(&self, source: u8) -> u64 {
        self.0[usize::from(source)]
    }

    /// The source that holds most, and how much.
    pub fn largest(&self) -> (u8, u64) {
        let mut best = (0u8, 0u64);
        for (source, held) in (0..=u8::MAX).zip(self.0) {
            if held > best.1 {
                best = (source, held);
            }
        }
        best
    }
}
