//! What happened to each validation-marked event after it was stamped: still in
//! the persistent queue, acknowledged by the backend, or dropped with a named
//! reason. Only marked events are tracked, so the map stays tiny; it is bounded
//! anyway and forgets the oldest entries first.
//!
//! This is the agent's half of the chain view: compared with what the backend
//! stored it tells "lost in the agent" from "lost on the way" (spec §8.2).

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use uuid::Uuid;

const MAX_TRACKED: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fate {
    Queued,
    Acked,
    Dropped(&'static str),
}

#[derive(Default)]
struct State {
    fates: HashMap<Uuid, Fate>,
    order: VecDeque<Uuid>,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

fn set(id: Uuid, fate: Fate) {
    let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let state = guard.get_or_insert_with(State::default);
    if state.fates.insert(id, fate).is_none() {
        state.order.push_back(id);
        while state.order.len() > MAX_TRACKED {
            if let Some(old) = state.order.pop_front() {
                state.fates.remove(&old);
            }
        }
    }
}

pub fn queued(id: Uuid) {
    // Never downgrade a final state (an ack can race a late queue report).
    if get(id).is_none() {
        set(id, Fate::Queued);
    }
}

pub fn acked(id: Uuid) {
    set(id, Fate::Acked);
}

pub fn dropped(id: Uuid, reason: &'static str) {
    set(id, Fate::Dropped(reason));
}

pub fn get(id: Uuid) -> Option<Fate> {
    let guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
    guard.as_ref().and_then(|s| s.fates.get(&id).copied())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_and_no_downgrade() {
        let id = Uuid::new_v4();
        assert_eq!(get(id), None);
        queued(id);
        assert_eq!(get(id), Some(Fate::Queued));
        acked(id);
        queued(id);
        assert_eq!(get(id), Some(Fate::Acked));
        let d = Uuid::new_v4();
        dropped(d, "persistent_queue_full");
        assert_eq!(get(d), Some(Fate::Dropped("persistent_queue_full")));
    }

    #[test]
    fn bounded() {
        let first = Uuid::new_v4();
        queued(first);
        for _ in 0..MAX_TRACKED + 10 {
            queued(Uuid::new_v4());
        }
        assert_eq!(get(first), None);
    }
}
