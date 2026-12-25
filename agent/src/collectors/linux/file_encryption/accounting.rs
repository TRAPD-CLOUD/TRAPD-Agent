//! Which process a run of destroyed files is charged to.
//!
//! Every destroyed file is charged to the process that destroyed it and to two
//! generations above it: ransomware may start a tool per file or share the work
//! among workers. The lowest process that reaches [`THRESHOLD`] is named once for
//! the whole run, with the others that took part up to then. Pure: no I/O, no
//! clock.
//!
//! The caller ends the chain where the user changes: what a user does never
//! counts against a process of another one.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use super::gap;
use super::proof::Doubt;

/// A process, never by its PID alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Key {
    pub pid: i32,
    pub start: u64,
}

/// Distinct destroyed files that name a process.
pub const THRESHOLD: usize = 5;
/// Files further apart than this are not one run.
pub const WINDOW: Duration = Duration::from_secs(600);
const MAX_PROCESSES: usize = 512;
const MAX_FILES: usize = 32;
const MAX_NAMED: usize = 256;

/// Who, besides the user of the charged process, decides what a file holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Owner {
    /// Nobody.
    Own,
    /// This other user.
    Of(u32),
    /// Several, or not known.
    Anyone,
}

/// One user file whose content is gone.
#[derive(Debug)]
pub struct Harm<'a> {
    /// The process first, then its parent and grandparent as far as known.
    /// Processes that may not be charged are left out.
    pub chain: &'a [Key],
    /// The name the file had before.
    pub original: &'a str,
    pub bytes: u64,
    /// The file was opened such that its writer could not read it.
    pub write_only: bool,
    /// Bytes the processes above the first one had read when the file was
    /// opened.
    pub read_before: &'a [(Key, u64)],
    pub owner: Owner,
    /// Why it is not certain who did it.
    pub doubt: Option<Doubt>,
}

/// A process to be reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    pub key: Key,
    /// Files charged to the run at this moment.
    pub files: usize,
    /// Processes below it that destroyed some of them.
    pub others: Vec<Key>,
    /// The doubts about these files, each once.
    pub doubts: Vec<Doubt>,
}

struct File {
    seen: Instant,
    name: u64,
    bytes: u64,
    write_only: bool,
    /// Bytes the charged process had read when the file was opened, if known.
    read_before: Option<u64>,
    owner: Owner,
    writer: Key,
    doubt: Option<Doubt>,
}

#[derive(Default)]
struct Entry {
    files: VecDeque<File>,
}

impl Entry {
    fn expire(&mut self, now: Instant) {
        while self
            .files
            .front()
            .is_some_and(|f| now.saturating_duration_since(f.seen) > WINDOW)
        {
            self.files.pop_front();
        }
    }

    /// Files that count. One other user could have laid out all files of its
    /// own for this process to run into, so the largest share of a single one is
    /// left out, and with it every file anyone can write.
    fn counted(&self) -> usize {
        let mut own = 0;
        let mut others: HashMap<u32, usize> = HashMap::new();
        for file in &self.files {
            match file.owner {
                Owner::Own => own += 1,
                Owner::Of(user) => *others.entry(user).or_default() += 1,
                Owner::Anyone => {}
            }
        }
        let largest = others.values().max().copied().unwrap_or(0);
        own + others.values().sum::<usize>() - largest
    }

    /// Everyone who destroyed one of the files, the earliest first.
    fn taking_part(&self) -> Vec<Key> {
        let mut all = Vec::new();
        for file in &self.files {
            if !all.contains(&file.writer) {
                all.push(file.writer);
            }
        }
        all
    }
}

#[derive(Default)]
pub struct Accounting {
    entries: HashMap<Key, Entry>,
    named: VecDeque<(Instant, Key)>,
    /// Destroyed files of runs that were reported before.
    pub after: u64,
}

fn hash(name: &str) -> u64 {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    name.hash(&mut hasher);
    hasher.finish()
}

impl Accounting {
    pub fn is_named(&self, key: &Key) -> bool {
        self.named.iter().any(|(_, k)| k == key)
    }

    fn name(&mut self, key: Key, now: Instant) {
        if self.named.len() == MAX_NAMED {
            gap("a reported process");
            self.named.pop_front();
        }
        self.named.push_back((now, key));
        self.entries.remove(&key);
    }

    /// Charge `harm`. Returns the process to report now, once for a run.
    /// `bytes_read` says how much a process and the children it waited for
    /// have read: whoever only overwrites (a shredder) encrypts nothing.
    pub fn charge(
        &mut self,
        harm: &Harm<'_>,
        now: Instant,
        bytes_read: impl Fn(Key) -> Option<u64>,
    ) -> Option<Named> {
        self.named
            .retain(|(at, _)| now.saturating_duration_since(*at) <= WINDOW);
        let &writer = harm.chain.first()?;
        if self.is_named(&writer) {
            self.after += 1;
            return None;
        }
        // A worker of a run that was reported already.
        if harm.chain.iter().any(|k| self.is_named(k)) {
            self.after += 1;
            self.name(writer, now);
            return None;
        }
        for key in harm.chain {
            self.make_room(key, now);
            let entry = self.entries.entry(*key).or_default();
            entry.expire(now);
            let name = hash(harm.original);
            entry.files.retain(|f| f.name != name);
            if entry.files.len() == MAX_FILES {
                gap("a destroyed file");
                entry.files.pop_front();
            }
            entry.files.push_back(File {
                seen: now,
                name,
                bytes: harm.bytes,
                write_only: harm.write_only,
                read_before: harm
                    .read_before
                    .iter()
                    .find(|(k, _)| k == key)
                    .map(|(_, bytes)| *bytes),
                owner: harm.owner,
                writer,
                doubt: harm.doubt,
            });
        }
        let found = harm.chain.iter().find_map(|key| {
            let entry = self.entries.get(key)?;
            (entry.counted() >= THRESHOLD && has_read(*key, entry, &bytes_read))
                .then(|| (*key, entry.files.len(), entry.taking_part()))
        });
        let (key, files, mut others) = found?;
        others.retain(|other| *other != key);
        let mut doubts: Vec<Doubt> = self.entries[&key]
            .files
            .iter()
            .filter_map(|f| f.doubt)
            .collect();
        doubts.sort_unstable();
        doubts.dedup();
        // These files are accounted for. Left with the processes above, they
        // would condemn the next thing a user starts from the same shell.
        let spent: Vec<u64> = self.entries[&key].files.iter().map(|f| f.name).collect();
        for above in harm.chain {
            if let Some(entry) = self.entries.get_mut(above) {
                entry.files.retain(|f| !spent.contains(&f.name));
            }
        }
        self.name(key, now);
        for other in &others {
            if !self.is_named(other) {
                self.name(*other, now);
            }
        }
        Some(Named {
            key,
            files,
            others,
            doubts,
        })
    }

    fn make_room(&mut self, key: &Key, now: Instant) {
        if self.entries.len() < MAX_PROCESSES || self.entries.contains_key(key) {
            return;
        }
        self.entries.retain(|_, e| {
            e.expire(now);
            !e.files.is_empty()
        });
        if self.entries.len() < MAX_PROCESSES {
            return;
        }
        // The one with the fewest files, the oldest of those.
        let weakest = self
            .entries
            .iter()
            .min_by_key(|(_, e)| (e.files.len(), e.files.back().map(|f| f.seen)))
            .map(|(k, _)| *k);
        if let Some(weakest) = weakest {
            self.entries.remove(&weakest);
            gap("the files of a process");
        }
    }
}

/// Encrypting takes reading. A file opened for reading and writing proves
/// nothing against it; otherwise the read counters must cover half the bytes.
///
/// A process above has often read a lot that has nothing to do with these files,
/// so of its counter only what was added since the first of them counts. It gets
/// the reads of each child that has ended.
fn has_read(key: Key, entry: &Entry, bytes_read: impl Fn(Key) -> Option<u64>) -> bool {
    let blind = || entry.files.iter().filter(|f| f.write_only);
    let bytes: u64 = blind().map(|f| f.bytes).sum();
    if bytes == 0 {
        return true;
    }
    let writers = entry.taking_part();
    let mut read: u64 = writers
        .iter()
        .filter_map(|k| bytes_read(*k))
        .fold(0, u64::saturating_add);
    if !writers.contains(&key) {
        let before = blind().filter_map(|f| f.read_before).min();
        let since = bytes_read(key).zip(before);
        read = read.saturating_add(since.map_or(0, |(now, before)| now.saturating_sub(before)));
    }
    read >= bytes / 2
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(pid: i32) -> Key {
        Key { pid, start: 9 }
    }

    fn charge(a: &mut Accounting, chain: &[i32], file: usize, now: Instant) -> Vec<i32> {
        let chain: Vec<_> = chain.iter().copied().map(key).collect();
        let original = format!("/d/{file}.txt");
        let harm = Harm {
            chain: &chain,
            original: &original,
            bytes: 100,
            write_only: false,
            read_before: &[],
            owner: Owner::Own,
            doubt: Some(if file.is_multiple_of(2) {
                "even"
            } else {
                "odd"
            }),
        };
        let Some(named) = a.charge(&harm, now, |_| None) else {
            return Vec::new();
        };
        assert!(named.files < 2 || named.doubts == ["even", "odd"]);
        let others = named.others.iter().map(|k| k.pid);
        std::iter::once(named.key.pid).chain(others).collect()
    }

    #[test]
    fn the_writer_itself_is_named_once() {
        let (mut a, now) = (Accounting::default(), Instant::now());
        for file in 0..THRESHOLD - 1 {
            assert!(charge(&mut a, &[10, 5, 2], file, now).is_empty());
        }
        assert_eq!(charge(&mut a, &[10, 5, 2], 4, now), [10], "not its parent");
        assert!(charge(&mut a, &[10, 5, 2], 5, now).is_empty());
    }

    #[test]
    fn one_file_counts_once_and_old_files_expire() {
        let (mut a, now) = (Accounting::default(), Instant::now());
        for _ in 0..50 {
            assert!(charge(&mut a, &[10], 1, now).is_empty());
        }
        for file in 0..20 {
            let at = now + (WINDOW / 3) * file;
            assert!(
                charge(&mut a, &[11], file as usize, at).is_empty(),
                "{file}"
            );
        }
    }

    #[test]
    fn a_tool_per_file_names_the_process_that_starts_them() {
        let (mut a, now) = (Accounting::default(), Instant::now());
        for file in 0..THRESHOLD - 1 {
            assert!(charge(&mut a, &[100 + file as i32, 50, 7], file, now).is_empty());
        }
        let named = charge(&mut a, &[104, 50, 7], 4, now);
        assert_eq!(named[0], 50);
        assert!(!named.contains(&7), "the lowest one only");
    }

    #[test]
    fn a_run_is_reported_once_with_its_workers() {
        let (mut a, now) = (Accounting::default(), Instant::now());
        for file in 0..THRESHOLD - 1 {
            assert!(charge(&mut a, &[20 + file as i32 % 2, 5], file, now).is_empty());
        }
        assert_eq!(charge(&mut a, &[22, 5], 4, now), [5, 20, 21, 22]);
        for file in 5..50 {
            assert!(charge(&mut a, &[23, 5], file, now).is_empty(), "one run");
        }
        assert!(charge(&mut a, &[20, 5], 6, now).is_empty(), "named already");
        assert_eq!(a.after, 46, "but counted");
    }

    #[test]
    fn a_named_process_leaves_nothing_against_its_shell() {
        let (mut a, now) = (Accounting::default(), Instant::now());
        for file in 0..THRESHOLD {
            charge(&mut a, &[10, 5, 2], file, now);
        }
        assert!(charge(&mut a, &[11, 5, 2], 90, now).is_empty());
    }

    #[test]
    fn a_reused_pid_starts_from_zero() {
        let (mut a, now) = (Accounting::default(), Instant::now());
        for file in 0..THRESHOLD + 3 {
            let chain = [Key {
                pid: 10,
                start: file as u64,
            }];
            let original = file.to_string();
            let harm = Harm {
                chain: &chain,
                original: &original,
                bytes: 1,
                write_only: false,
                read_before: &[],
                owner: Owner::Own,
                doubt: None,
            };
            assert!(a.charge(&harm, now, |_| None).is_none());
        }
    }

    #[test]
    fn whoever_only_writes_must_have_read_as_much() {
        let run = |read: Option<u64>| {
            let mut a = Accounting::default();
            (0..THRESHOLD)
                .map(|file| {
                    let harm = Harm {
                        chain: &[key(10)],
                        original: &file.to_string(),
                        bytes: 1000,
                        write_only: true,
                        read_before: &[],
                        owner: Owner::Own,
                        doubt: None,
                    };
                    a.charge(&harm, Instant::now(), |_| read)
                })
                .filter(Option::is_some)
                .count()
        };
        assert_eq!([run(None), run(Some(100)), run(Some(5000))], [0, 0, 1]);
    }

    /// A shell that has read a lot before it starts a shredder, or a cipher.
    #[test]
    fn what_a_parent_read_before_does_not_count() {
        for (read_in_the_run, found) in [(100, 0), (5000, 1)] {
            let mut a = Accounting::default();
            let (shell, before) = (key(5), 8_000_000);
            let named = (0..THRESHOLD).filter_map(|file| {
                let harm = Harm {
                    chain: &[key(10 + file as i32), shell],
                    original: &file.to_string(),
                    bytes: 1000,
                    write_only: true,
                    read_before: &[(shell, before + file as u64)],
                    owner: Owner::Own,
                    doubt: None,
                };
                // The children are gone.
                let read = |k| (k == shell).then_some(before + read_in_the_run);
                a.charge(&harm, Instant::now(), read)
            });
            assert_eq!(named.count(), found);
        }
    }

    #[test]
    fn files_of_one_other_user_never_suffice() {
        let run = |owners: &[Owner]| {
            let mut a = Accounting::default();
            owners
                .iter()
                .enumerate()
                .map(|(file, owner)| {
                    let harm = Harm {
                        chain: &[key(10)],
                        original: &file.to_string(),
                        bytes: 1,
                        write_only: false,
                        read_before: &[],
                        owner: *owner,
                        doubt: None,
                    };
                    a.charge(&harm, Instant::now(), |_| None)
                })
                .filter(Option::is_some)
                .count()
        };
        let mixed = |own: usize, one: usize, two: usize| {
            let mut all = vec![Owner::Own; own];
            all.extend(vec![Owner::Of(1000); one]);
            all.extend(vec![Owner::Of(1001); two]);
            run(&all)
        };
        assert_eq!(mixed(0, 30, 0), 0);
        assert_eq!(mixed(THRESHOLD - 1, 25, 0), 0);
        assert_eq!(mixed(THRESHOLD, 0, 0), 1);
        assert_eq!(mixed(0, THRESHOLD, THRESHOLD), 1, "two users at once");
        assert_eq!(run(&[Owner::Anyone; 30]), 0);
    }

    #[test]
    fn state_is_bounded_and_a_flood_does_not_hide_a_run() {
        let (mut a, now) = (Accounting::default(), Instant::now());
        for file in 0..THRESHOLD - 1 {
            charge(&mut a, &[10], file, now);
        }
        for pid in 0..2000 {
            charge(&mut a, &[1000 + pid], 0, now);
        }
        assert!(a.entries.len() <= MAX_PROCESSES);
        assert_eq!(charge(&mut a, &[10], 99, now), [10]);
    }
}
