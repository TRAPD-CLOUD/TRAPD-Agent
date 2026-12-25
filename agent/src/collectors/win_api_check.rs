//! Compares the AMSI/ETW entry points of one process with the files on disk.
//!
//! The flow behind `win_api_integrity`, over two traits so that it runs on
//! every CI host against synthetic images: [`Target`] reads the process,
//! [`Files`] reads the disk and answers trust questions. Nothing here writes.
//!
//! The loader leaves valid headers behind, so a mapped `amsi.dll` or
//! `ntdll.dll` whose header or export table cannot be parsed was damaged on
//! purpose, to hide the functions from a check like this one. That is a
//! finding itself, and the addresses then come from the file.
//!
//! A process decides how many modules it loads under these names. Copies
//! outside the system directories are therefore limited in number and time
//! ([`Limits`]), and the ones from the system directories come first, so that
//! no number of copies hides the module that is really used.
//!
//! Every situation in which a function could *not* be compared is counted
//! ([`Checker::counters`]) and never a finding by itself:
//!
//! * the file no longer belongs to the loaded image (an update since the
//!   load): the header stamps differ. The function is then located through
//!   the export table in memory and only a patch that is recognisable without
//!   the original is reported (it returns at once, or jumps to memory no image
//!   backs). A process that forges its own header to look updated therefore
//!   still gets caught with the usual patches;
//!   The mismatch itself is a context signal (`build_mismatch`) if the file
//!   was in place before the process started, so that no update explains it;
//! * a 32-bit view that is relocated for another base ([`Module`]);
//! * the bytes change between two reads (a hook being installed right now);
//! * memory or files that cannot be read, exports that are forwarded.
//!
//! Module paths come from the kernel's section object, not from the loader
//! list of the process: that list lives in the process, which could point the
//! agent at any file, also on another host.

#![cfg_attr(not(windows), allow(dead_code))]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;

use crate::collectors::win_api_integrity::{
    self as api, file_name, Jump, Landing, TamperFacts, Verdict,
};
use crate::schema::{DetectionData, Severity};
use crate::selfprotect::process_integrity::pe::{self, ExpectedBytes, Export, ImageStamp};

/// The image mapped at an address, as the kernel names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapped {
    /// `X:\...`; anything else is not opened.
    pub path: String,
    pub base: u64,
}

pub trait Target {
    /// Exactly `len` bytes, or `None`.
    fn read(&self, address: u64, len: usize) -> Option<Vec<u8>>;
    /// The image section `address` lies in; `None` for private or data memory.
    fn image_at(&self, address: u64) -> Option<Mapped>;
}

pub trait Files {
    /// Shared, so an implementation can keep a file that is asked for often.
    fn read(&self, path: &str) -> Option<Rc<Vec<u8>>>;
    fn trust(&self, path: &str, intact: Option<bool>) -> api::HookTrust;
    /// See [`api::is_system_module`].
    fn is_system(&self, path: &str) -> bool;
    /// When the file came to its place or last changed, whichever is later;
    /// same clock and unit as [`Subject::start`].
    fn changed_at(&self, path: &str) -> Option<u64>;
    /// Start of the running kernel; same clock and unit.
    fn booted_at(&self) -> u64;
}

/// What one check may use.
#[derive(Clone, Copy)]
pub struct Limits<'a> {
    /// Findings.
    pub findings: usize,
    /// The counter to raise once the time is used up. Then no further copy
    /// outside the system directories is compared and no further jump target
    /// is verified.
    pub over: &'a dyn Fn() -> Option<&'static str>,
}

/// The process a check is about.
pub struct Subject<'a> {
    pub pid: i32,
    pub start: u64,
    pub name: &'a str,
    pub exe: Option<String>,
    pub trigger: Option<&'static str>,
}

/// Jumps followed from a patched function to where it really goes. Hooks use
/// one or two (a stub near the function, then the product's module).
const MAX_HOPS: usize = 6;
/// Bytes read at each jump target.
const HOP_BYTES: usize = 16;
/// Compared at the jump target to notice overwritten code there.
const LANDING_BYTES: usize = 16;
/// Expected-prologue cache entries (module path, load base, build).
const MAX_CACHE: usize = 128;
const MAX_SEEN: usize = 4096;
/// Watched modules compared per process and scan: mapped from the system
/// directories (a process has at most four), and from anywhere else.
const MAX_SYSTEM_MODULES: usize = 16;
const MAX_OTHER_MODULES: usize = 8;
/// Bytes of a damaged header shown in the finding.
const SHOWN_BYTES: usize = 16;
/// Largest export directory read from a process (ntdll's is below 100 KiB).
const MAX_EXPORT_DIR: usize = 256 * 1024;
/// One page of a mapped image holds its headers.
const HEADER_BYTES: usize = 4096;
/// Unit of the reads of an export directory.
const READ_CHUNK: usize = 4096;
/// Tolerance when a file time is compared with a start time (100 ns units):
/// the clock may be corrected between the two, above all shortly after boot.
const CLOCK_SLACK: u64 = 10 * 60 * 10_000_000;

/// What the file prescribes for one export.
#[derive(Debug, Clone)]
enum Expected {
    At(u32, ExpectedBytes),
    Forwarded,
    /// Not exported, or not in readable code.
    Missing,
}

#[derive(Debug, Clone)]
enum Image {
    Functions(ImageStamp, HashMap<&'static str, Expected>),
    /// The file belongs to another build than the loaded image; where that
    /// build has the functions.
    Updated(ImageStamp, HashMap<&'static str, u32>),
    Unreadable,
}

/// Stands in while neither header nor file tells the build.
const UNKNOWN_BUILD: ImageStamp = ImageStamp {
    pe32_plus: true,
    time_date_stamp: 0,
    size_of_image: 0,
    checksum: 0,
};

/// A reported function: `(pid, start, function, alert)`.
type SeenKey = (i32, u64, &'static str, bool);
/// A list longer than its limit: `(pid, start, second pass, system)`.
type WindowKey = (i32, u64, bool, bool);

#[derive(Debug, Clone, Default)]
pub struct Checker {
    images: HashMap<(String, u64, ImageStamp), Image>,
    seen: HashSet<SeenKey>,
    counters: BTreeMap<&'static str, u64>,
    /// Lists past a limit: base of the copy looked at last.
    windows: HashMap<WindowKey, u64>,
    /// `(path, base)` of system modules in the loader list of any process.
    loaded: HashSet<(String, u64)>,
}

/// A module chosen for comparison.
struct Selected {
    name: String,
    mapped: Mapped,
    system: bool,
    window: Option<WindowKey>,
}

/// What stays the same while one process is checked.
#[derive(Clone, Copy)]
struct Scan<'a> {
    start: u64,
    /// The modules are not in the loader list.
    unlisted: bool,
    target: &'a dyn Target,
    files: &'a dyn Files,
    limits: Limits<'a>,
}

struct Tampered {
    function: &'static str,
    module: String,
    expected: Option<Vec<u8>>,
    offset: usize,
    actual: Vec<u8>,
    wow64: bool,
    verdict: Verdict,
    copies: Option<usize>,
}

impl Checker {
    pub fn count(&mut self, label: &'static str) {
        *self.counters.entry(label).or_default() += 1;
    }

    /// Cumulative since agent start: `processes`, `functions` compared,
    /// `patched`, `hooks_excused`, and one label per reason for not comparing.
    pub fn counters(&self) -> &BTreeMap<&'static str, u64> {
        &self.counters
    }

    /// After a sweep: forget exited processes and everything that may have
    /// changed on disk since.
    pub fn end_sweep(&mut self, live: &HashSet<(i32, u64)>) {
        self.seen
            .retain(|(pid, start, _, _)| live.contains(&(*pid, *start)));
        self.windows
            .retain(|(pid, start, _, _), _| live.contains(&(*pid, *start)));
        self.images.retain(|_, i| matches!(i, Image::Functions(..)));
    }

    /// New findings for one process, each function once per process
    /// generation. `modules`: `(loader path, base)`.
    pub fn check(
        &mut self,
        subject: &Subject<'_>,
        modules: &[(String, u64)],
        target: &dyn Target,
        files: &dyn Files,
        limits: Limits<'_>,
    ) -> Vec<(Severity, DetectionData)> {
        self.pass(false, subject, modules, target, files, limits)
    }

    /// Remember where the loader of this process has its system modules. To be
    /// called for every process with a readable list: see
    /// [`Module::relocated_elsewhere`]. A forged entry can only make other
    /// processes be judged more strictly.
    pub fn note_loaded(
        &mut self,
        listed: &[(String, u64)],
        target: &dyn Target,
        files: &dyn Files,
    ) {
        for (_, base) in listed
            .iter()
            .filter(|(path, _)| is_watched(&file_name(path)))
            .take(MAX_SYSTEM_MODULES)
        {
            let Some(m) = target
                .image_at(*base)
                .filter(|m| m.base == *base && files.is_system(&m.path))
            else {
                continue;
            };
            if self.loaded.len() >= MAX_SEEN {
                self.loaded.clear(); // the next processes fill it again
                crate::telemetry::metrics::metrics().state_capacity_dropped(1);
            }
            self.loaded.insert((m.path.to_ascii_lowercase(), m.base));
        }
    }

    /// As [`Self::check`] for modules that are not in the loader list. The two
    /// passes of one scan see different lists, so each has its own place in
    /// them.
    pub fn check_rest(
        &mut self,
        subject: &Subject<'_>,
        modules: &[(String, u64)],
        target: &dyn Target,
        files: &dyn Files,
        limits: Limits<'_>,
    ) -> Vec<(Severity, DetectionData)> {
        self.pass(true, subject, modules, target, files, limits)
    }

    fn pass(
        &mut self,
        unlisted: bool,
        subject: &Subject<'_>,
        modules: &[(String, u64)],
        target: &dyn Target,
        files: &dyn Files,
        limits: Limits<'_>,
    ) -> Vec<(Severity, DetectionData)> {
        self.count("processes");
        let scan = Scan {
            start: subject.start,
            unlisted,
            target,
            files,
            limits,
        };
        let mut out = Vec::new();
        let (selected, crowd) = self.select((subject.pid, subject.start), modules, scan);
        for m in selected {
            // What was reported needs no second look, whatever it costs.
            let functions: Vec<_> = functions_of(&m.name)
                .filter(|f| !self.seen.contains(&(subject.pid, subject.start, *f, true)))
                .collect();
            if !functions.is_empty() {
                if !m.system {
                    if let Some(label) = (limits.over)() {
                        self.count(label);
                        break;
                    }
                }
                for t in self.module(&m.name, &m.mapped, &functions, scan) {
                    self.report(subject, t, limits.findings, &mut out);
                }
            }
            if let Some(key) = m.window {
                self.advance(key, m.mapped.base);
            }
        }
        // After the findings, which may need the budget. Once per process,
        // also when the module with the most copies changes.
        let known = [api::AMSI_COPIES, api::NTDLL_COPIES]
            .iter()
            .any(|f| self.seen.contains(&(subject.pid, subject.start, *f, false)));
        if let Some(crowd) = crowd.filter(|_| !known) {
            self.report(subject, crowd, limits.findings, &mut out);
        }
        out
    }

    /// The next scan goes on behind `base`.
    fn advance(&mut self, key: WindowKey, base: u64) {
        if self.windows.len() >= MAX_SEEN && !self.windows.contains_key(&key) {
            self.windows.clear();
            crate::telemetry::metrics::metrics().state_capacity_dropped(1);
        }
        self.windows.insert(key, base);
    }

    fn report(
        &mut self,
        subject: &Subject<'_>,
        t: Tampered,
        budget: usize,
        out: &mut Vec<(Severity, DetectionData)>,
    ) {
        let facts = TamperFacts {
            pid: subject.pid,
            process_name: subject.name,
            module_path: &t.module,
            function: t.function,
            expected: t.expected.as_deref(),
            offset: t.offset,
            actual: &t.actual,
            wow64: t.wow64,
            trigger: subject.trigger,
            copies: t.copies,
        };
        let Some((severity, mut det)) = api::detection(&facts, &t.verdict) else {
            return;
        };
        // A context signal must not hide a later real patch.
        let alert = det.confidence >= 50;
        let key = (subject.pid, subject.start, t.function, alert);
        if !api::admit(&mut self.seen, key, out.len(), budget, MAX_SEEN) {
            return;
        }
        self.count(if t.copies.is_some() {
            api::MANY_COPIES
        } else {
            "patched"
        });
        det.evidence["process_start_time"] = subject.start.into();
        det.correlation = Some(crate::schema::CorrelationKeys {
            pid: Some(subject.pid),
            exe: subject.exe.clone(),
            ..Default::default()
        });
        det.dedup_key = Some(format!(
            "{}:{}:{}:{}",
            det.rule_id, t.function, subject.pid, subject.start
        ));
        out.push((severity, det));
    }

    /// The watched modules to compare: those from the system directories, then
    /// the others. Past a limit each scan goes on, in address order, where the
    /// previous one of this process stopped. So every copy has its turn within
    /// `ceil(copies / limit)` scans, unless the process keeps mapping new ones
    /// in front of it. That cannot be prevented, but it needs more system
    /// copies than the limit, which no ordinary process has (one `amsi.dll` and
    /// one `ntdll.dll` per bitness): then a signal is returned as well.
    fn select(
        &mut self,
        (pid, start): (i32, u64),
        modules: &[(String, u64)],
        scan: Scan<'_>,
    ) -> (Vec<Selected>, Option<Tampered>) {
        let (mut system, mut other) = (Vec::new(), Vec::new());
        let mut bases = HashSet::new();
        for (loader_path, base) in modules {
            let name = file_name(loader_path);
            if !is_watched(&name) || !bases.insert(*base) {
                continue;
            }
            let Some(mapped) = scan.target.image_at(*base).filter(|m| m.base == *base) else {
                self.count("module_not_mapped");
                continue;
            };
            let is_system = scan.files.is_system(&mapped.path);
            let list = if is_system { &mut system } else { &mut other };
            list.push(Selected {
                name,
                mapped,
                system: is_system,
                window: None,
            });
        }
        let crowd = (system.len() > MAX_SYSTEM_MODULES)
            .then(|| crowd(&system))
            .flatten();
        for (list, limit, is_system) in [
            (&mut system, MAX_SYSTEM_MODULES, true),
            (&mut other, MAX_OTHER_MODULES, false),
        ] {
            if list.len() > limit {
                self.count("modules_over_limit");
                let key = (pid, start, scan.unlisted, is_system);
                list.sort_by_key(|m| m.mapped.base);
                let first = self.windows.get(&key).map_or(0, |last| {
                    list.partition_point(|m| m.mapped.base <= *last) % list.len()
                });
                list.rotate_left(first);
                list.truncate(limit);
                list.iter_mut().for_each(|m| m.window = Some(key));
            }
        }
        system.extend(other);
        (system, crowd)
    }

    /// `functions`: those to compare, a subset of [`functions_of`] `name`.
    fn module(
        &mut self,
        name: &str,
        mapped: &Mapped,
        functions: &[&'static str],
        scan: Scan<'_>,
    ) -> Vec<Tampered> {
        let Scan { target, files, .. } = scan;
        let mut out = Vec::new();
        let header = target.read(mapped.base, HEADER_BYTES);
        let parsed = header
            .as_deref()
            .and_then(|h| pe::stamp_and_exports(h).ok());
        let mut ctx = Module {
            mapped,
            stamp: parsed.map_or(UNKNOWN_BUILD, |(stamp, _)| stamp),
            target,
            files,
            limits: scan.limits,
            by_loader: !scan.unlisted
                || self
                    .loaded
                    .contains(&(mapped.path.to_ascii_lowercase(), mapped.base)),
        };
        let Some((stamp, exports)) = parsed else {
            let image = load_image(mapped, None, files);
            let expected = match image {
                Image::Functions(stamp, expected) => {
                    ctx.stamp = stamp;
                    expected
                }
                Image::Updated(..) | Image::Unreadable => {
                    self.count("file_unreadable");
                    HashMap::new()
                }
            };
            let rvas = expected.values().filter_map(|e| match e {
                Expected::At(rva, _) => Some(*rva),
                _ => None,
            });
            if header.is_none() && !ctx.readable(rvas) {
                self.count("read_failed"); // the process is gone
                return out;
            }
            self.count(api::HEADER_DAMAGED);
            let file = is_local_path(&mapped.path)
                .then(|| files.read(&mapped.path))
                .flatten();
            let difference =
                header_difference(file.as_ref().map(|f| f.as_slice()), header.as_deref());
            out.push(ctx.damaged(name, api::HEADER_DAMAGED, difference));
            if !expected.is_empty() {
                self.compare_all(&ctx, functions, &expected, &mut out);
            }
            return out;
        };
        let (file_stamp, in_file) = match self.image(mapped, stamp, files) {
            Image::Functions(_, expected) => {
                self.compare_all(&ctx, functions, &expected, &mut out);
                return out;
            }
            Image::Updated(file_stamp, rvas) => {
                self.count("image_updated");
                (Some(file_stamp), rvas)
            }
            Image::Unreadable => {
                self.count("file_unreadable");
                (None, HashMap::new())
            }
        };
        let directory = read_directory(target, mapped.base, exports);
        let mut damaged = false;
        for f in functions {
            let rva = match pe::find_mapped_export(&directory, exports, stamp, f) {
                Export::Rva(rva) => rva,
                Export::Forwarded => {
                    self.count("export_forwarded");
                    continue;
                }
                // Every build of these modules exports the function. If the
                // file does and the image does not, its table was damaged.
                Export::Missing => match in_file.get(f) {
                    Some(rva) if ctx.readable([*rva]) => {
                        damaged = true;
                        *rva
                    }
                    _ => {
                        self.count("export_missing");
                        continue;
                    }
                },
            };
            out.extend(self.recognise(&ctx, f, rva));
        }
        if damaged {
            self.count(api::EXPORTS_DAMAGED);
            let start = directory.into_iter().take(SHOWN_BYTES).collect();
            out.push(ctx.damaged(name, api::EXPORTS_DAMAGED, (0, None, start)));
        }
        // A finding, now or earlier, already says more than this signal.
        let nothing_found = out.is_empty() && functions.len() == functions_of(name).count();
        if let Some(file_stamp) = file_stamp.filter(|_| nothing_found) {
            match files.changed_at(&mapped.path) {
                None => self.count("file_time_unknown"),
                Some(changed) => {
                    let own_name = file_name(&mapped.path);
                    if !may_predate(&own_name, scan.start, files.booted_at(), changed) {
                        self.count(api::BUILD_MISMATCH);
                        let difference = stamp_difference(file_stamp, stamp);
                        out.push(ctx.damaged(name, api::BUILD_MISMATCH, difference));
                    }
                }
            }
        }
        out
    }

    fn compare_all(
        &mut self,
        m: &Module<'_>,
        functions: &[&'static str],
        expected: &HashMap<&'static str, Expected>,
        out: &mut Vec<Tampered>,
    ) {
        for f in functions {
            self.count("functions");
            match expected.get(f) {
                Some(Expected::At(rva, want)) => out.extend(self.compare(m, f, *rva, want)),
                Some(Expected::Forwarded) => self.count("export_forwarded"),
                Some(Expected::Missing) | None => self.count("export_missing"),
            }
        }
    }

    /// What the file behind `mapped` prescribes, from the cache if possible.
    /// All processes share an entry, so it holds every watched function and
    /// depends on nothing one process decides.
    fn image(&mut self, mapped: &Mapped, stamp: ImageStamp, files: &dyn Files) -> Image {
        let system = files.is_system(&mapped.path);
        let key = (mapped.path.to_ascii_lowercase(), mapped.base, stamp);
        if let Some(known) = self.images.get(&key) {
            return known.clone();
        }
        let image = load_image(mapped, Some(stamp), files);
        if self.images.len() >= MAX_CACHE {
            if !system {
                return image; // must not push out the modules every process has
            }
            self.images.clear();
            crate::telemetry::metrics::metrics().state_capacity_dropped(1);
        }
        self.images.insert(key, image.clone());
        image
    }

    fn compare(
        &mut self,
        m: &Module<'_>,
        function: &'static str,
        rva: u32,
        want: &ExpectedBytes,
    ) -> Option<Tampered> {
        let at = m.mapped.base.checked_add(u64::from(rva))?;
        let Some(now) = m.target.read(at, want.bytes.len()) else {
            self.count("read_failed");
            return None;
        };
        let offset = want.first_difference(&now)?;
        if m.target.read(at, want.bytes.len()).as_ref() != Some(&now) {
            // Being written this moment; the next scan sees the result.
            self.count("unstable");
            return None;
        }
        if m.relocated_elsewhere(rva, want, &now, offset) {
            self.count("relocated_elsewhere");
            return None;
        }
        let verdict = api::judge(&now, &m.landing(at, &now), &|p, i| m.files.trust(p, i));
        if let Verdict::ExcusedHook { module } = &verdict {
            tracing::debug!(function, module = %module, "inline hook of another security product");
            self.count("hooks_excused");
            return None;
        }
        Some(m.tampered(function, Some(want.bytes.clone()), offset, now, verdict))
    }

    /// Without the original bytes: only forms no original function has.
    fn recognise(&mut self, m: &Module<'_>, function: &'static str, rva: u32) -> Option<Tampered> {
        let at = m.mapped.base.checked_add(u64::from(rva))?;
        let Some(now) = m.target.read(at, api::prologue_len(function)) else {
            self.count("read_failed");
            return None;
        };
        let landing = m.landing(at, &now);
        if !api::is_early_return(&now) && landing != Landing::Unbacked {
            return None;
        }
        let verdict = api::judge(&now, &landing, &|_, _| api::HookTrust::Untrusted);
        Some(m.tampered(function, None, 0, now, verdict))
    }
}

struct Module<'a> {
    mapped: &'a Mapped,
    stamp: ImageStamp,
    target: &'a dyn Target,
    files: &'a dyn Files,
    limits: Limits<'a>,
    /// In the loader list of this process, or where the loader of some process
    /// has the same file.
    by_loader: bool,
}

impl Module<'_> {
    /// A finding about the headers. `expected`: the file's bytes, if known.
    fn damaged(
        &self,
        name: &str,
        patch: &'static str,
        (offset, expected, actual): (usize, Option<Vec<u8>>, Vec<u8>),
    ) -> Tampered {
        let verdict = Verdict::Tampered {
            patch,
            target_module: None,
        };
        self.tampered(api::header_of(name), expected, offset, actual, verdict)
    }

    /// The module is there and its process lives: code of it can be read.
    fn readable(&self, rvas: impl IntoIterator<Item = u32>) -> bool {
        rvas.into_iter().any(|rva| {
            let at = self.mapped.base.checked_add(u64::from(rva));
            at.is_some_and(|a| self.target.read(a, 1).is_some())
        })
    }

    /// Whether the code is what the file prescribes for a load at another
    /// base, where the same file is mapped in this process as well.
    ///
    /// The kernel relocates an image once, for the base it chose. A second
    /// view that is mapped without the loader keeps the addresses of the
    /// first. 32-bit code holds absolute addresses, also in `NtTraceEvent`.
    ///
    /// The other base is taken from the bytes, thus from the process, and
    /// counts only if the kernel confirms the same file there. Otherwise the
    /// difference stays a finding: a changed address in the module really used
    /// is also what a redirected call looks like.
    ///
    /// Never for a module of the loader, which relocates what it loads: there
    /// the address can lead to a second view whose code was patched. The
    /// process can take its real `ntdll.dll` off the loader list, but all
    /// processes have that at the same base, so another one gives it away.
    fn relocated_elsewhere(
        &self,
        rva: u32,
        want: &ExpectedBytes,
        now: &[u8],
        offset: usize,
    ) -> bool {
        let other_base = |file: &[u8], info: &pe::PeInfo| -> Option<u64> {
            let (kind, width) = if self.stamp.pe32_plus {
                (10, 8)
            } else {
                (3, 4)
            };
            let field = pe::relocations_in(file, info, rva, want.bytes.len())
                .into_iter()
                .filter(|r| r.kind == kind)
                .map(|r| r.offset..r.offset + width)
                .find(|r| r.contains(&offset))?;
            let value = |b: &[u8]| -> Option<u64> {
                let mut v = [0u8; 8];
                v[..width].copy_from_slice(b.get(field.clone())?);
                Some(u64::from_le_bytes(v))
            };
            let shift = value(now)?.wrapping_sub(value(&want.bytes)?);
            let base = self.mapped.base.wrapping_add(shift);
            Some(if self.stamp.pe32_plus {
                base
            } else {
                base & u64::from(u32::MAX)
            })
        };
        if self.by_loader || api::is_early_return(now) {
            return false; // no need to look at the file
        }
        let check = || -> Option<bool> {
            let file = is_local_path(&self.mapped.path)
                .then(|| self.files.read(&self.mapped.path))
                .flatten()?;
            let info = pe::parse_any(&file).ok()?;
            let base = other_base(&file, &info).filter(|_| info.stamp == self.stamp)?;
            let there = self.target.image_at(base)?;
            let same = there.base == base
                && base != self.mapped.base
                && there.path.eq_ignore_ascii_case(&self.mapped.path);
            let moved = pe::expected_range(&file, &info, rva, want.bytes.len(), base)?;
            Some(same && moved.first_difference(now).is_none())
        };
        check().unwrap_or(false)
    }

    fn tampered(
        &self,
        function: &'static str,
        expected: Option<Vec<u8>>,
        offset: usize,
        actual: Vec<u8>,
        verdict: Verdict,
    ) -> Tampered {
        Tampered {
            function,
            module: self.mapped.path.clone(),
            expected,
            offset,
            actual,
            wow64: !self.stamp.pe32_plus,
            verdict,
            copies: None,
        }
    }

    /// Follows the jumps that start with `code` at `at` until they reach
    /// another module or stop. Stubs in private memory and in the padding of
    /// the hooked module are passed through.
    fn landing(&self, at: u64, code: &[u8]) -> Landing {
        let wide = self.stamp.pe32_plus;
        let (mut at, mut code) = (at, code.to_vec());
        for hop in 0..=MAX_HOPS {
            let jump = if wide {
                api::decode_jump(&code, at)
            } else {
                api::decode_jump32(&code, at)
            };
            let next = match jump {
                Some(Jump::Direct(t)) => t,
                Some(Jump::Indirect { slot }) => match self.pointer(slot, wide) {
                    Some(t) => t,
                    None => return Landing::Unresolved,
                },
                None if hop == 0 => return Landing::NoJump,
                None => {
                    return match self.target.image_at(at) {
                        Some(_) => Landing::SameModule,
                        None => Landing::Unbacked,
                    }
                }
            };
            let image = self.target.image_at(next);
            let read = self.target.read(next, HOP_BYTES);
            if let Some(image) = image.filter(|i| i.base != self.mapped.base) {
                let returns = read.is_some_and(|c| api::is_early_return(&c));
                if !returns && (self.limits.over)().is_some() {
                    return Landing::Unchecked { path: image.path };
                }
                return Landing::Module {
                    intact: self.intact(&image, next),
                    returns,
                    path: image.path,
                };
            }
            let Some(read) = read else {
                return Landing::Unbacked;
            };
            (at, code) = (next, read);
        }
        Landing::Unresolved
    }

    fn pointer(&self, slot: u64, wide: bool) -> Option<u64> {
        if wide {
            let b = self.target.read(slot, 8)?;
            Some(u64::from_le_bytes(b.try_into().ok()?))
        } else {
            let b = self.target.read(slot, 4)?;
            Some(u64::from(u32::from_le_bytes(b.try_into().ok()?)))
        }
    }

    /// Whether the code at `at` equals the file of `image`; `None` when that
    /// cannot be told.
    fn intact(&self, image: &Mapped, at: u64) -> Option<bool> {
        let (stamp, _) =
            pe::stamp_and_exports(&self.target.read(image.base, HEADER_BYTES)?).ok()?;
        let file = is_local_path(&image.path)
            .then(|| self.files.read(&image.path))
            .flatten()?;
        let info = pe::parse_any(&file).ok()?;
        if info.stamp != stamp {
            return None;
        }
        let rva = u32::try_from(at.checked_sub(image.base)?).ok()?;
        let Some(want) = pe::expected_range(&file, &info, rva, LANDING_BYTES, image.base) else {
            return Some(false); // not code of that file
        };
        let now = self.target.read(at, LANDING_BYTES)?;
        Some(want.first_difference(&now).is_none())
    }
}

/// Images (by base) whose file has a watched name but that `listed`, the loader
/// list, does not contain: unlinked from it, past its limit, or with an
/// unreadable entry. The kernel's path stands in for the loader's.
pub fn unlisted(
    images: &[u64],
    listed: &[(String, u64)],
    target: &dyn Target,
) -> Vec<(String, u64)> {
    let known: HashSet<u64> = listed.iter().map(|(_, b)| *b).collect();
    images
        .iter()
        .filter(|b| !known.contains(b))
        .filter_map(|b| target.image_at(*b))
        .filter(|m| is_watched(&file_name(&m.path)))
        .map(|m| (m.path, m.base))
        .collect()
}

/// What is left to compare once the unlisted modules are known, `(listed,
/// unlisted)`. `checked`: the listed ones were compared already. A process that
/// hides `amsi.dll` is compared as if it were listed.
#[allow(clippy::type_complexity)]
pub fn after_unlisted(
    checked: bool,
    listed: Vec<(String, u64)>,
    unlisted: Vec<(String, u64)>,
) -> (Vec<(String, u64)>, Vec<(String, u64)>) {
    if checked {
        (Vec::new(), unlisted)
    } else if api::loads_amsi(unlisted.iter().map(|(p, _)| p.as_str())) {
        (listed, unlisted)
    } else {
        (Vec::new(), Vec::new())
    }
}

/// The signal about too many system copies, for the module with the most.
fn crowd(system: &[Selected]) -> Option<Tampered> {
    let copies = |name: &str| system.iter().filter(|m| m.name == name).count();
    let (module, _) = api::WATCHED.iter().max_by_key(|(name, _)| copies(name))?;
    let first = system.iter().find(|m| m.name == *module)?;
    Some(Tampered {
        function: api::copies_of(module),
        module: first.mapped.path.clone(),
        expected: None,
        offset: 0,
        actual: Vec::new(),
        wow64: false,
        verdict: Verdict::Tampered {
            patch: api::MANY_COPIES,
            target_module: None,
        },
        copies: Some(copies(module)),
    })
}

fn functions_of(module: &str) -> impl Iterator<Item = &'static str> + '_ {
    api::WATCHED
        .iter()
        .filter(move |(m, _)| *m == module)
        .map(|(_, f)| *f)
}

/// Whether an image in a process started at `start` may have been loaded
/// before its file was `changed`, so that another build is what an update
/// leaves behind. All processes share the `ntdll.dll` the kernel mapped at
/// boot. Another module counts as loaded when the process started: when it
/// really was is not known.
fn may_predate(module: &str, start: u64, booted: u64, changed: u64) -> bool {
    let loaded = if module == "ntdll.dll" {
        start.min(booted)
    } else {
        start
    };
    changed.saturating_add(CLOCK_SLACK) >= loaded
}

/// First difference between two build stamps, and both: time stamp, image size
/// and checksum, four bytes each, as in the header.
fn stamp_difference(file: ImageStamp, memory: ImageStamp) -> (usize, Option<Vec<u8>>, Vec<u8>) {
    let bytes = |s: ImageStamp| {
        [s.time_date_stamp, s.size_of_image, s.checksum]
            .map(u32::to_le_bytes)
            .concat()
    };
    let (file, memory) = (bytes(file), bytes(memory));
    let at = file.iter().zip(&memory).position(|(a, b)| a != b);
    (at.unwrap_or(0), Some(file), memory)
}

fn is_watched(name: &str) -> bool {
    api::WATCHED.iter().any(|(m, _)| *m == name)
}

/// First difference between the headers in the file and in memory, with some
/// bytes of both from there on.
fn header_difference(
    file: Option<&[u8]>,
    memory: Option<&[u8]>,
) -> (usize, Option<Vec<u8>>, Vec<u8>) {
    let window =
        |b: &[u8], at: usize| -> Vec<u8> { b.iter().skip(at).take(SHOWN_BYTES).copied().collect() };
    let at = match (file, memory) {
        (Some(f), Some(m)) => f.iter().zip(m).position(|(a, b)| a != b).unwrap_or(0),
        _ => 0,
    };
    (
        at,
        file.map(|f| window(f, at)),
        memory.map(|m| window(m, at)).unwrap_or_default(),
    )
}

/// A drive-letter path. Device and UNC paths are not opened: the agent runs as
/// SYSTEM and must not authenticate to a host a process chose.
fn is_local_path(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() > 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
}

/// `stamp`: of the loaded image; `None` when its header is damaged. The file is
/// then taken for the one that was loaded. Always for every watched function,
/// whatever the caller compares or the process calls the module.
fn load_image(mapped: &Mapped, stamp: Option<ImageStamp>, files: &dyn Files) -> Image {
    let file = is_local_path(&mapped.path)
        .then(|| files.read(&mapped.path))
        .flatten();
    let Some(file) = file else {
        return Image::Unreadable;
    };
    let Ok(info) = pe::parse_any(&file) else {
        return Image::Unreadable;
    };
    let functions = api::WATCHED.iter().map(|(_, f)| *f);
    if stamp.is_some_and(|s| s != info.stamp) {
        let rva = |f: &'static str| pe::export_rva(&file, &info, f).map(|rva| (f, rva));
        return Image::Updated(info.stamp, functions.filter_map(rva).collect());
    }
    let expected = |f: &'static str| match pe::find_export(&file, &info, f) {
        Export::Rva(rva) => {
            match pe::expected_range(&file, &info, rva, api::prologue_len(f), mapped.base) {
                Some(bytes) => Expected::At(rva, bytes),
                None => Expected::Missing,
            }
        }
        Export::Forwarded => Expected::Forwarded,
        Export::Missing => Expected::Missing,
    };
    let expected = functions.map(|f| (f, expected(f))).collect();
    Image::Functions(info.stamp, expected)
}

/// The export directory of a mapped image, as far as it can be read.
fn read_directory(target: &dyn Target, base: u64, (rva, size): (u32, u32)) -> Vec<u8> {
    let size = (size as usize).min(MAX_EXPORT_DIR);
    let mut out = Vec::new();
    while out.len() < size {
        let len = (size - out.len()).min(READ_CHUNK);
        let address = base
            .checked_add(u64::from(rva))
            .and_then(|a| a.checked_add(out.len() as u64));
        match address.and_then(|a| target.read(a, len)) {
            Some(part) => out.extend(part),
            None => break,
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use super::*;
    use crate::collectors::win_api_integrity::HookTrust;
    use crate::selfprotect::process_integrity::pe::fixtures::build;

    const AMSI: &str = r"C:\Windows\System32\amsi.dll";
    const NTDLL: &str = r"C:\Windows\System32\ntdll.dll";
    const EDR: &str = r"C:\Program Files\VendorEDR\hook64.dll";
    const AMSI_BASE: u64 = 0x7ffa_1000_0000;
    const NTDLL_BASE: u64 = 0x7ffa_2000_0000;
    const EDR_BASE: u64 = 0x7ffa_3000_0000;
    /// RVAs of the exports and of a padding stub in the synthetic images.
    const FIRST: u32 = 0x1100;
    const SECOND: u32 = 0x1200;

    const WOW: &str = r"C:\Windows\SysWOW64\ntdll.dll";

    /// A PE32 ntdll.dll with an absolute address in EtwEventWrite.
    fn ntdll32() -> Vec<u8> {
        let mut file = build(&code(), &[(0x104, 3)], &[("EtwEventWrite", FIRST)]);
        let opt = 0x84 + 20;
        file[opt..opt + 2].copy_from_slice(&0x10bu16.to_le_bytes());
        file[opt + 28..opt + 32].copy_from_slice(&0x1000_0000u32.to_le_bytes());
        let dirs = file[opt + 112..opt + 160].to_vec();
        file[opt + 96..opt + 144].copy_from_slice(&dirs);
        file
    }

    fn code() -> Vec<u8> {
        // Distinct bytes that decode neither as a jump nor as a return.
        (0..0x2000u32).map(|i| 0x40 + (i % 13) as u8).collect()
    }

    /// Like the loader: headers, sections at their RVAs, relocations applied.
    fn map(file: &[u8], base: u64) -> Vec<u8> {
        let info = pe::parse_any(file).unwrap();
        let mut image = vec![0u8; 0x6000];
        image[..0x400].copy_from_slice(&file[..0x400]);
        for s in &info.sections {
            let (va, raw, n) = (
                s.virtual_address as usize,
                s.raw_ptr as usize,
                s.raw_size as usize,
            );
            image[va..va + n].copy_from_slice(&file[raw..raw + n]);
        }
        let text = info.text().unwrap();
        let mapped = pe::expected_text(file, &info, text, base).unwrap();
        image[0x1000..0x1000 + mapped.bytes.len()].copy_from_slice(&mapped.bytes);
        image
    }

    /// `(base, bytes, image path)`; no path: private memory.
    type Region = (u64, Vec<u8>, Option<String>);

    #[derive(Default)]
    struct World {
        memory: RefCell<Vec<Region>>,
        disk: HashMap<String, Vec<u8>>,
        trusted: Option<HookTrust>,
        /// Time of every file, and of the boot.
        changed: Option<u64>,
        booted: u64,
        disk_reads: Cell<usize>,
        /// Flip a byte of every read at this address.
        flicker: Cell<Option<u64>>,
    }

    impl Target for World {
        fn read(&self, address: u64, len: usize) -> Option<Vec<u8>> {
            let mut memory = self.memory.borrow_mut();
            let (base, bytes, _) = memory
                .iter_mut()
                .find(|(b, m, _)| address >= *b && address - *b < m.len() as u64)?;
            let o = (address - *base) as usize;
            let out = bytes.get(o..o + len)?.to_vec();
            if self.flicker.get() == Some(address) {
                bytes[o] ^= 0xff;
            }
            Some(out)
        }

        fn image_at(&self, address: u64) -> Option<Mapped> {
            let memory = self.memory.borrow();
            let (base, _, path) = memory
                .iter()
                .find(|(b, m, _)| address >= *b && address - *b < m.len() as u64)?;
            Some(Mapped {
                path: path.clone()?,
                base: *base,
            })
        }
    }

    impl Files for World {
        fn read(&self, path: &str) -> Option<Rc<Vec<u8>>> {
            self.disk_reads.set(self.disk_reads.get() + 1);
            self.disk.get(path).cloned().map(Rc::new)
        }
        fn trust(&self, path: &str, intact: Option<bool>) -> HookTrust {
            if path == EDR && intact == Some(true) {
                self.trusted.unwrap_or(HookTrust::Untrusted)
            } else {
                HookTrust::Untrusted
            }
        }
        fn is_system(&self, path: &str) -> bool {
            api::is_system_module(path, "c:\\windows\\")
        }
        fn changed_at(&self, _: &str) -> Option<u64> {
            self.changed
        }
        fn booted_at(&self) -> u64 {
            self.booted
        }
    }

    impl World {
        fn load(&mut self, path: &str, base: u64, file: Vec<u8>) {
            let image = map(&file, base);
            self.memory
                .borrow_mut()
                .push((base, image, Some(path.into())));
            self.disk.insert(path.into(), file);
        }

        fn write(&self, address: u64, bytes: &[u8]) {
            let mut memory = self.memory.borrow_mut();
            let (base, m, _) = memory
                .iter_mut()
                .find(|(b, m, _)| address >= *b && address - *b < m.len() as u64)
                .unwrap();
            let o = (address - *base) as usize;
            m[o..o + bytes.len()].copy_from_slice(bytes);
        }
    }

    /// A process with amsi.dll and ntdll.dll, relocated, and an EDR module.
    fn world() -> World {
        let mut w = World::default();
        // A DIR64 field that starts inside the compared bytes of AmsiScanBuffer.
        w.load(
            AMSI,
            AMSI_BASE,
            build(&code(), &[(0x108, 10)], &[("AmsiScanBuffer", FIRST)]),
        );
        w.load(
            NTDLL,
            NTDLL_BASE,
            build(
                &code(),
                &[(0x104, 3), (0, 0)],
                &[("EtwEventWrite", FIRST), ("NtTraceEvent", SECOND)],
            ),
        );
        w.load(EDR, EDR_BASE, build(&code(), &[], &[("Hook", FIRST)]));
        w
    }

    fn modules() -> Vec<(String, u64)> {
        // Loader paths only name the module; their directory is not used.
        vec![
            (r"\\evil\share\AMSI.dll".into(), AMSI_BASE),
            (r"C:\Windows\SYSTEM32\ntdll.dll".into(), NTDLL_BASE),
            (EDR.into(), EDR_BASE),
        ]
    }

    fn subject() -> Subject<'static> {
        Subject {
            pid: 4242,
            start: 99,
            name: "powershell.exe",
            exe: Some(r"C:\powershell.exe".into()),
            trigger: None,
        }
    }

    fn limits(findings: usize) -> Limits<'static> {
        Limits {
            findings,
            over: &|| None,
        }
    }

    fn run(c: &mut Checker, w: &World) -> Vec<DetectionData> {
        c.check(&subject(), &modules(), w, w, limits(16))
            .into_iter()
            .map(|(_, d)| d)
            .collect()
    }

    fn count(c: &Checker, label: &str) -> u64 {
        c.counters().get(label).copied().unwrap_or(0)
    }

    fn jmp_rel32(from: u64, to: u64) -> Vec<u8> {
        let d = to.wrapping_sub(from + 5) as u32;
        [&[0xE9][..], &d.to_le_bytes()].concat()
    }

    fn mov_rax_jmp(to: u64) -> Vec<u8> {
        [&[0x48, 0xB8][..], &to.to_le_bytes(), &[0xFF, 0xE0]].concat()
    }

    #[test]
    fn clean_relocated_modules_give_no_finding_and_files_are_read_once() {
        let (w, mut c) = (world(), Checker::default());
        assert!(run(&mut c, &w).is_empty());
        assert!(run(&mut c, &w).is_empty());
        assert_eq!(count(&c, "functions"), 6);
        assert_eq!(count(&c, "processes"), 2);
        assert_eq!(w.disk_reads.get(), 2, "cached");
        assert_eq!(c.counters().len(), 2, "{:?}", c.counters());
    }

    #[test]
    fn each_patched_function_is_reported_once_per_generation() {
        let (w, mut c) = (world(), Checker::default());
        w.write(
            AMSI_BASE + u64::from(FIRST),
            &[0xB8, 0x57, 0x00, 0x07, 0x80, 0xC3],
        );
        w.write(NTDLL_BASE + u64::from(SECOND) + 20, &[0xCC]);
        let found = run(&mut c, &w);
        let ids: Vec<_> = found
            .iter()
            .map(|d| (d.rule_id.as_str(), d.evidence["patch"].as_str().unwrap()))
            .collect();
        assert_eq!(
            ids,
            [
                ("evasion.amsi_patched", "early_return"),
                ("evasion.etw_patched", "modified")
            ]
        );
        assert_eq!(found[0].evidence["module"], AMSI, "the kernel's path");
        assert_eq!(found[0].evidence["process_start_time"], 99);
        assert_eq!(found[1].evidence["function"], "NtTraceEvent");
        assert_eq!(found[1].evidence["first_difference"], 20);
        // Changing the patch again is not a new finding.
        w.write(AMSI_BASE + u64::from(FIRST), &[0xC3]);
        assert!(run(&mut c, &w).is_empty());
        // Another generation of the PID is; exited ones are forgotten.
        let next = Subject {
            start: 100,
            ..subject()
        };
        assert_eq!(c.check(&next, &modules(), &w, &w, limits(16)).len(), 2);
        c.end_sweep(&[(4242, 100)].into());
        assert_eq!(c.seen.len(), 2);
    }

    #[test]
    fn findings_past_the_budget_come_with_the_next_scan() {
        let (w, mut c) = (world(), Checker::default());
        w.write(AMSI_BASE + u64::from(FIRST), &[0xC3]);
        w.write(NTDLL_BASE + u64::from(FIRST), &[0xC3]);
        assert_eq!(c.check(&subject(), &modules(), &w, &w, limits(1)).len(), 1);
        assert_eq!(c.check(&subject(), &modules(), &w, &w, limits(1)).len(), 1);
        assert!(run(&mut c, &w).is_empty());
    }

    #[test]
    fn a_product_hook_is_excused_through_its_stub() {
        let (mut w, mut c) = (world(), Checker::default());
        w.trusted = Some(HookTrust::Product);
        // Function -> private stub near it -> product module.
        let stub = AMSI_BASE + 0x10_0000;
        w.memory.borrow_mut().push((stub, vec![0u8; 64], None));
        w.write(stub, &mov_rax_jmp(EDR_BASE + u64::from(FIRST)));
        let at = AMSI_BASE + u64::from(FIRST);
        w.write(at, &jmp_rel32(at, stub));
        assert!(run(&mut c, &w).is_empty());
        assert_eq!(count(&c, "hooks_excused"), 1);

        // The same hook, but the product's code was overwritten.
        w.write(EDR_BASE + u64::from(FIRST) + 4, &[0xCC]);
        let found = run(&mut c, &w);
        assert_eq!(found[0].evidence["patch"], "jump_to_module");
        assert_eq!(found[0].evidence["jump_target_module"], EDR);
    }

    #[test]
    fn jumping_to_a_return_in_a_trusted_module_is_a_patch() {
        let mut w = World::default();
        let mut text = code();
        text[0x300] = 0xC3;
        w.load(
            AMSI,
            AMSI_BASE,
            build(&code(), &[], &[("AmsiScanBuffer", FIRST)]),
        );
        w.load(EDR, EDR_BASE, build(&text, &[], &[]));
        w.trusted = Some(HookTrust::Product);
        w.write(
            AMSI_BASE + u64::from(FIRST),
            &mov_rax_jmp(EDR_BASE + 0x1300),
        );
        let found = run(&mut Checker::default(), &w);
        assert_eq!(found[0].evidence["patch"], "jump_to_return");
        // A jump into its data is not code of the file.
        w.write(
            AMSI_BASE + u64::from(FIRST),
            &mov_rax_jmp(EDR_BASE + 0x3100),
        );
        let found = run(&mut Checker::default(), &w);
        assert_eq!(found[0].evidence["patch"], "jump_to_module");
    }

    #[test]
    fn jumps_that_end_nowhere_good() {
        let at = NTDLL_BASE + u64::from(FIRST);
        let case = |bytes: &[u8], prepare: &dyn Fn(&World)| {
            let w = world();
            prepare(&w);
            w.write(at, bytes);
            let found = run(&mut Checker::default(), &w);
            assert_eq!(found.len(), 1);
            found[0].evidence["patch"].as_str().unwrap().to_string()
        };
        let none = |_: &World| {};
        let private = 0x1_0000u64;
        let shellcode = |w: &World| {
            let code = vec![0x55u8; 64];
            w.memory.borrow_mut().push((private, code, None));
        };
        assert_eq!(
            case(&mov_rax_jmp(private), &shellcode),
            "jump_to_unbacked_memory"
        );
        assert_eq!(
            case(&mov_rax_jmp(0xdead_0000), &none),
            "jump_to_unbacked_memory",
            "nothing mapped there"
        );
        assert_eq!(
            case(&jmp_rel32(at, at + 0x500), &none),
            "jump_inside_module"
        );
        assert_eq!(case(&[0xEB, 0xFE], &none), "jump_unresolved", "a circle");
        assert_eq!(
            case(&[0xFF, 0x25, 0, 0, 0, 0x7F], &none),
            "jump_unresolved",
            "pointer not readable"
        );
    }

    #[test]
    fn a_context_signal_does_not_hide_a_later_patch() {
        let (mut w, mut c) = (world(), Checker::default());
        w.trusted = Some(HookTrust::System);
        let at = AMSI_BASE + u64::from(FIRST);
        w.write(at, &mov_rax_jmp(EDR_BASE + u64::from(FIRST)));
        let found = run(&mut c, &w);
        assert_eq!(found[0].evidence["patch"], "jump_to_system_module");
        w.write(at, &[0xC3]);
        assert_eq!(run(&mut c, &w)[0].evidence["patch"], "early_return");
    }

    #[test]
    fn an_updated_file_is_counted_and_only_obvious_patches_are_reported() {
        let (mut w, mut c) = (world(), Checker::default());
        // The update moved the function and has another build stamp.
        let mut newer = build(&code()[5..], &[], &[("AmsiScanBuffer", 0x1500)]);
        newer[0x84 + 4] = 0x77;
        w.disk.insert(AMSI.into(), newer);
        assert!(run(&mut c, &w).is_empty(), "different bytes are no finding");
        assert_eq!(count(&c, "image_updated"), 1);
        // A change that only the original could prove stays unreported.
        let at = AMSI_BASE + u64::from(FIRST);
        w.write(at, &[0xCC]);
        assert!(run(&mut c, &w).is_empty());
        w.write(at, &[0x31, 0xC0, 0xC3]);
        let found = run(&mut c, &w);
        assert_eq!(found[0].evidence["patch"], "early_return");
        assert!(found[0].evidence["expected"].is_null());
    }

    #[test]
    fn a_forged_header_does_not_hide_the_usual_patches() {
        let (w, mut c) = (world(), Checker::default());
        w.write(AMSI_BASE + 0x84 + 4, &[1, 2, 3, 4]);
        w.write(AMSI_BASE + u64::from(FIRST), &mov_rax_jmp(0xdead_0000));
        let found = run(&mut c, &w);
        assert_eq!(found[0].evidence["patch"], "jump_to_unbacked_memory");
    }

    #[test]
    fn what_cannot_be_compared_is_counted_not_reported() {
        // The file is gone; it is looked for again after the sweep.
        let (mut w, mut c) = (world(), Checker::default());
        let file = w.disk.remove(AMSI).unwrap();
        assert!(run(&mut c, &w).is_empty());
        assert_eq!(count(&c, "file_unreadable"), 1);
        w.disk.insert(AMSI.into(), file);
        c.end_sweep(&HashSet::new());
        assert!(run(&mut c, &w).is_empty());
        assert_eq!(count(&c, "file_unreadable"), 1);

        // The process exited between the module list and the reads.
        let mut c = Checker::default();
        w.memory.borrow_mut().clear();
        assert!(run(&mut c, &w).is_empty());
        assert_eq!(count(&c, "module_not_mapped"), 2);

        // Changing while it is read.
        let (w, mut c) = (world(), Checker::default());
        let at = AMSI_BASE + u64::from(FIRST);
        w.write(at, &[0x01]);
        w.flicker.set(Some(at));
        assert!(run(&mut c, &w).is_empty());
        assert_eq!(count(&c, "unstable"), 1);

        // Forwarded and missing exports.
        let (mut w, mut c) = (World::default(), Checker::default());
        w.load(
            NTDLL,
            NTDLL_BASE,
            build(&code(), &[], &[("EtwEventWrite", 0x3010)]),
        );
        assert!(run(&mut c, &w).is_empty());
        assert_eq!(count(&c, "export_forwarded"), 1);
        assert_eq!(count(&c, "export_missing"), 1);
    }

    #[test]
    fn remote_and_device_paths_are_never_opened() {
        for path in [r"\\evil\share\amsi.dll", r"\Device\Mup\evil\amsi.dll", ""] {
            let (mut w, mut c) = (World::default(), Checker::default());
            w.load(
                path,
                AMSI_BASE,
                build(&code(), &[], &[("AmsiScanBuffer", FIRST)]),
            );
            assert!(run(&mut c, &w).is_empty());
            assert_eq!(w.disk_reads.get(), 0, "{path}");
            assert_eq!(count(&c, "file_unreadable"), 1);
        }
    }

    #[test]
    fn thirty_two_bit_modules_are_compared_and_their_hooks_followed() {
        let base = 0x7700_0000u64;
        let mut w = World::default();
        w.load(WOW, base, ntdll32());
        let list = [(r"C:\Windows\System32\ntdll.dll".to_string(), base)];
        let mut c = Checker::default();
        assert!(c.check(&subject(), &list, &w, &w, limits(16)).is_empty());
        assert_eq!(count(&c, "functions"), 2);
        // jmp dword [disp32]: absolute in 32-bit code.
        w.memory
            .borrow_mut()
            .push((0x5000, 0x6000u32.to_le_bytes().to_vec(), None));
        w.write(base + u64::from(FIRST), &[0xFF, 0x25, 0x00, 0x50, 0, 0]);
        let (_, d) = &c.check(&subject(), &list, &w, &w, limits(16))[0];
        assert_eq!(d.evidence["patch"], "jump_to_unbacked_memory");
        assert_eq!(d.evidence["wow64"], true);
        assert_eq!(d.evidence["module"], WOW);
    }

    #[test]
    fn unrelated_modules_cost_nothing() {
        let (w, mut c) = (world(), Checker::default());
        let list = [(EDR.to_string(), EDR_BASE)];
        assert!(c.check(&subject(), &list, &w, &w, limits(16)).is_empty());
        assert_eq!(w.disk_reads.get(), 0);
        assert_eq!(count(&c, "functions"), 0);
    }

    fn patches(found: &[DetectionData]) -> Vec<(&str, &str)> {
        found
            .iter()
            .map(|d| {
                (
                    d.evidence["function"].as_str().unwrap(),
                    d.evidence["patch"].as_str().unwrap(),
                )
            })
            .collect()
    }

    #[test]
    fn wiping_the_header_is_reported_and_does_not_hide_the_patch() {
        // The reviewer's case: `MZ` gone, then the classic patch.
        for wipe in [2usize, 0x400] {
            let (w, mut c) = (world(), Checker::default());
            w.write(AMSI_BASE, &vec![0u8; wipe]);
            w.write(AMSI_BASE + u64::from(FIRST), &[0x31, 0xC0, 0xC3]);
            let found = run(&mut c, &w);
            assert_eq!(
                patches(&found),
                [
                    ("amsi.dll image header", "header_damaged"),
                    ("AmsiScanBuffer", "early_return")
                ]
            );
            assert_eq!(found[0].rule_id, "evasion.amsi_patched");
            assert_eq!(found[0].evidence["first_difference"], 0);
            assert_eq!(
                found[0].evidence["expected"].as_str().unwrap()[..4],
                *"4d5a"
            );
            assert_eq!(found[0].evidence["actual"].as_str().unwrap()[..4], *"0000");
            assert!(found[1].evidence["expected"].is_string());
            assert_eq!(count(&c, "header_damaged"), 1);
            assert!(run(&mut c, &w).is_empty(), "once per generation");
        }
    }

    #[test]
    fn a_damaged_header_alone_is_one_finding_with_the_functions_compared() {
        let (w, mut c) = (world(), Checker::default());
        w.write(NTDLL_BASE + 0x80, b"XX"); // the PE signature
        let found = run(&mut c, &w);
        assert_eq!(
            patches(&found),
            [("ntdll.dll image header", "header_damaged")]
        );
        assert_eq!(found[0].rule_id, "evasion.etw_patched");
        assert_eq!(found[0].evidence["first_difference"], 0x80);
        assert_eq!(count(&c, "functions"), 3, "relocations still applied");
    }

    #[test]
    fn a_header_that_cannot_be_read_is_damaged_only_while_the_code_can() {
        let split = |keep_code: bool| {
            let (w, mut c) = (world(), Checker::default());
            {
                let mut memory = w.memory.borrow_mut();
                let amsi = memory.iter().position(|m| m.0 == AMSI_BASE).unwrap();
                let (base, bytes, path) = memory.remove(amsi);
                // Known to the kernel, but the first page yields nothing.
                memory.push((base, vec![0; 0x10], path.clone()));
                if keep_code {
                    memory.push((base + 0x1000, bytes[0x1000..].to_vec(), path));
                }
            }
            let found = run(&mut c, &w).len();
            (found, count(&c, "header_damaged"), count(&c, "read_failed"))
        };
        assert_eq!(split(true), (1, 1, 0));
        assert_eq!(split(false), (0, 0, 1), "the process went away");
    }

    #[test]
    fn a_damaged_header_is_reported_without_a_file() {
        let (mut w, mut c) = (world(), Checker::default());
        w.disk.remove(AMSI);
        w.write(AMSI_BASE, &[0, 0]);
        let found = run(&mut c, &w);
        assert_eq!(
            patches(&found),
            [("amsi.dll image header", "header_damaged")]
        );
        assert!(found[0].evidence["expected"].is_null());
        assert_eq!(count(&c, "file_unreadable"), 1);
    }

    #[test]
    fn a_forged_stamp_with_a_damaged_export_table_is_reported() {
        let (w, mut c) = (world(), Checker::default());
        w.write(AMSI_BASE + 0x84 + 4, &[1, 2, 3, 4]);
        w.write(AMSI_BASE + 0x3000, &[0; 0x400]);
        w.write(AMSI_BASE + u64::from(FIRST), &[0xC3]);
        let found = run(&mut c, &w);
        assert_eq!(
            patches(&found),
            [
                ("AmsiScanBuffer", "early_return"),
                ("amsi.dll image header", "export_table_damaged")
            ]
        );
        assert_eq!(count(&c, "export_table_damaged"), 1);
        // Neither side has the function: nothing to say, but counted.
        let (mut w, mut c) = (World::default(), Checker::default());
        w.load(AMSI, AMSI_BASE, build(&code(), &[], &[("Other", FIRST)]));
        w.write(AMSI_BASE + 0x84 + 4, &[1, 2, 3, 4]);
        assert!(run(&mut c, &w).is_empty());
        assert_eq!(count(&c, "export_missing"), 1);
    }

    /// `n` clean copies of amsi.dll from a user's directory, listed first.
    fn with_copies(w: &mut World, n: u64) -> Vec<(String, u64)> {
        let mut list = Vec::new();
        for i in 0..n {
            let (path, base) = (
                format!(r"C:\Users\bob\{i}\amsi.dll"),
                0x1_0000_0000 + (i << 20),
            );
            w.load(
                &path,
                base,
                build(&code(), &[], &[("AmsiScanBuffer", FIRST)]),
            );
            list.push((path, base));
        }
        list.extend(modules());
        list
    }

    #[test]
    fn many_copies_neither_hide_the_real_module_nor_cost_without_limit() {
        let (mut w, mut c) = (world(), Checker::default());
        let list = with_copies(&mut w, 100);
        w.write(AMSI_BASE + u64::from(FIRST), &[0xC3]);
        let found = c.check(&subject(), &list, &w, &w, limits(16));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].1.evidence["module"], AMSI);
        assert_eq!(count(&c, "modules_over_limit"), 1);
        // Reported, so the copies are not even looked at.
        assert_eq!(w.disk_reads.get(), 2);
        // Nothing found: the limit bounds what is read.
        let (mut w, mut c) = (world(), Checker::default());
        let list = with_copies(&mut w, 100);
        assert!(c.check(&subject(), &list, &w, &w, limits(16)).is_empty());
        assert_eq!(w.disk_reads.get(), 2 + MAX_OTHER_MODULES);
    }

    #[test]
    fn the_window_over_too_many_copies_reaches_every_one() {
        let (mut w, mut c) = (world(), Checker::default());
        let list = with_copies(&mut w, 30);
        w.write(list[25].1 + u64::from(FIRST), &[0xC3]);
        let scans = (1..=30).find(|_| !c.check(&subject(), &list, &w, &w, limits(16)).is_empty());
        assert!(scans.is_some_and(|n| n > 1), "{scans:?}");
        // The same for views of the real file, which all count as system.
        let (w, mut c) = (world(), Checker::default());
        let file = w.disk[AMSI].clone();
        let mut list = modules();
        for i in 0..40u64 {
            let base = 0x2_0000_0000 + (i << 20);
            w.memory
                .borrow_mut()
                .push((base, map(&file, base), Some(AMSI.into())));
            list.insert(0, ("amsi.dll".into(), base));
        }
        w.write(AMSI_BASE + u64::from(FIRST), &[0x31, 0xC0, 0xC3]);
        let hit = (1..=45).any(|_| {
            c.check(&subject(), &list, &w, &w, limits(16))
                .iter()
                .any(|(_, d)| d.evidence["patch"] == "early_return")
        });
        assert!(hit);
    }

    #[test]
    fn without_time_left_only_the_system_modules_are_compared() {
        let (mut w, mut c) = (world(), Checker::default());
        let list = with_copies(&mut w, 5);
        w.write(AMSI_BASE + u64::from(FIRST), &[0xC3]);
        let none_left = Limits {
            findings: 16,
            over: &|| Some("process_time_used_up"),
        };
        let found = c.check(&subject(), &list, &w, &w, none_left);
        assert_eq!(found.len(), 1);
        assert_eq!(count(&c, "process_time_used_up"), 0, "nothing was left out");
        let (mut w, mut c) = (world(), Checker::default());
        let list = with_copies(&mut w, 5);
        assert!(c.check(&subject(), &list, &w, &w, none_left).is_empty());
        assert_eq!(count(&c, "process_time_used_up"), 1);
        assert_eq!(count(&c, "functions"), 3);
        assert_eq!(w.disk_reads.get(), 2);
    }

    #[test]
    fn a_hook_that_could_not_be_verified_in_time_is_context_then_judged() {
        let (mut w, mut c) = (world(), Checker::default());
        w.trusted = Some(HookTrust::Untrusted);
        w.write(
            AMSI_BASE + u64::from(FIRST),
            &mov_rax_jmp(EDR_BASE + u64::from(FIRST)),
        );
        let late = Limits {
            findings: 16,
            over: &|| Some("process_time_used_up"),
        };
        let found = c.check(&subject(), &modules(), &w, &w, late);
        assert_eq!(found[0].1.evidence["patch"], "jump_target_unchecked");
        assert_eq!(found[0].1.confidence, 45);
        assert_eq!(run(&mut c, &w)[0].evidence["patch"], "jump_to_module");
    }

    #[test]
    fn modules_missing_from_the_loader_list_are_compared() {
        let (w, mut c) = (world(), Checker::default());
        let images = [AMSI_BASE, NTDLL_BASE, EDR_BASE, 0xdead_0000];
        assert!(unlisted(&images, &modules(), &w).is_empty());
        // amsi.dll unlinked: the sweep's condition fails on the list alone.
        let listed = modules().split_off(1);
        let hidden = unlisted(&images, &listed, &w);
        assert_eq!(hidden, [(AMSI.to_string(), AMSI_BASE)]);
        let rest = after_unlisted(false, listed.clone(), hidden.clone());
        assert_eq!(rest, (listed.clone(), hidden.clone()), "ntdll.dll as well");
        w.write(AMSI_BASE + u64::from(FIRST), &[0xC3]);
        w.write(NTDLL_BASE + u64::from(FIRST), &[0xC3]);
        assert_eq!(c.check(&subject(), &rest.0, &w, &w, limits(16)).len(), 1);
        let hidden_found = c.check_rest(&subject(), &rest.1, &w, &w, limits(16));
        assert_eq!(hidden_found.len(), 1);
        // Already compared: only the hidden ones are left.
        assert_eq!(
            after_unlisted(true, listed.clone(), hidden.clone()),
            (vec![], hidden)
        );
        // A destroyed loader list hides nothing.
        let all = unlisted(&images, &[], &w);
        assert_eq!(all.len(), 2);
        assert_eq!(after_unlisted(false, vec![], all).1.len(), 2);
        // A hidden ntdll.dll without any amsi.dll is no reason to look.
        let ntdll = vec![(NTDLL.to_string(), NTDLL_BASE)];
        assert_eq!(after_unlisted(false, listed, ntdll), (vec![], vec![]));
    }

    fn other_process() -> Subject<'static> {
        Subject {
            pid: 5151,
            ..subject()
        }
    }

    #[test]
    fn one_process_cannot_remove_a_function_from_the_shared_cache() {
        let etw = NTDLL_BASE + u64::from(FIRST);
        let trace = NTDLL_BASE + u64::from(SECOND);
        let check = |c: &mut Checker, s: &Subject<'_>, list: &[(String, u64)], w: &World| {
            let found = c.check(s, list, w, w, limits(16));
            found.into_iter().map(|(_, d)| d).collect::<Vec<_>>()
        };
        // Evicted after EtwEventWrite was reported, then rebuilt by a scan of
        // the same process, which compares only NtTraceEvent.
        let (a, mut c) = (world(), Checker::default());
        a.write(etw, &[0xC3]);
        assert_eq!(check(&mut c, &subject(), &modules(), &a).len(), 1);
        c.images.clear();
        assert!(check(&mut c, &subject(), &modules(), &a).is_empty());
        let b = world();
        b.write(etw, &[0xC3]);
        b.write(trace, &[0xC3]);
        let found = check(&mut c, &other_process(), &modules(), &b);
        assert_eq!(
            patches(&found),
            [
                ("EtwEventWrite", "early_return"),
                ("NtTraceEvent", "early_return")
            ]
        );
        assert_eq!(count(&c, "export_missing"), 0);

        // Never written: the first scan went through the damaged header.
        let (a, mut c) = (world(), Checker::default());
        a.write(etw, &[0xC3]);
        a.write(NTDLL_BASE, &[0, 0]);
        assert_eq!(check(&mut c, &subject(), &modules(), &a).len(), 2);
        a.write(NTDLL_BASE, b"MZ");
        assert!(check(&mut c, &subject(), &modules(), &a).is_empty());
        assert_eq!(check(&mut c, &other_process(), &modules(), &b).len(), 2);
        assert_eq!(count(&c, "export_missing"), 0);

        // The process lists ntdll.dll under the name of the other module.
        let (a, mut c) = (world(), Checker::default());
        let forged = [("amsi.dll".to_string(), NTDLL_BASE)];
        assert!(check(&mut c, &subject(), &forged, &a).is_empty());
        assert_eq!(count(&c, "export_missing"), 1);
        assert_eq!(check(&mut c, &other_process(), &modules(), &b).len(), 2);
        assert_eq!(count(&c, "export_missing"), 1);
    }

    /// A process with `n` views of one file, of which one is patched.
    struct Views {
        n: u64,
        image: Vec<u8>,
        path: &'static str,
        patched: u64,
    }

    impl Views {
        const FIRST_BASE: u64 = 0x1_0000_0000;

        fn list(&self) -> Vec<(String, u64)> {
            (0..self.n)
                .map(|i| ("amsi.dll".into(), Self::FIRST_BASE + (i << 20)))
                .collect()
        }
        fn at(&self, address: u64) -> Option<(u64, usize)> {
            let offset = address.checked_sub(Self::FIRST_BASE)?;
            let (view, offset) = (offset >> 20, (offset & 0xf_ffff) as usize);
            (view < self.n && offset < self.image.len()).then_some((view, offset))
        }
    }

    impl Target for Views {
        fn read(&self, address: u64, len: usize) -> Option<Vec<u8>> {
            let (view, offset) = self.at(address)?;
            let mut out = self.image.get(offset..offset + len)?.to_vec();
            if view == self.patched && offset == FIRST as usize {
                out[0] = 0xC3;
            }
            Some(out)
        }
        fn image_at(&self, address: u64) -> Option<Mapped> {
            let (view, _) = self.at(address)?;
            Some(Mapped {
                path: self.path.into(),
                base: Self::FIRST_BASE + (view << 20),
            })
        }
    }

    #[test]
    fn thousands_of_copies_are_all_reached_in_as_few_scans_as_possible() {
        const N: u64 = 3000;
        for (path, limit) in [
            (AMSI, MAX_SYSTEM_MODULES as u64),
            (r"C:\Users\bob\amsi.dll", MAX_OTHER_MODULES as u64),
        ] {
            let file = build(&code(), &[], &[("AmsiScanBuffer", FIRST)]);
            let mut w = World::default();
            w.disk.insert(path.into(), file.clone());
            for patched in [0, 17, N - 1] {
                let views = Views {
                    n: N,
                    image: map(&file, Views::FIRST_BASE),
                    path,
                    patched,
                };
                let (list, mut c) = (views.list(), Checker::default());
                // Another process that does the same does not disturb it, nor
                // does the second pass of the same scan.
                let clean = Views {
                    patched: u64::MAX,
                    image: views.image.clone(),
                    ..views
                };
                let scans = (1..=N).find(|_| {
                    c.check(&other_process(), &list[..40], &clean, &w, limits(16));
                    c.check_rest(&subject(), &list[..40], &clean, &w, limits(16));
                    c.check(&subject(), &list, &views, &w, limits(16))
                        .iter()
                        .any(|(_, d)| d.evidence["patch"] == "early_return")
                });
                assert_eq!(scans, Some(patched / limit + 1), "{path} {patched}");
                assert!(scans.unwrap() <= N.div_ceil(limit));
            }
        }
    }

    #[test]
    fn a_window_that_ran_out_of_time_does_not_skip_copies() {
        let (mut w, mut c) = (world(), Checker::default());
        let list = with_copies(&mut w, 30);
        w.write(list[0].1 + u64::from(FIRST), &[0xC3]);
        let none_left = Limits {
            findings: 16,
            over: &|| Some("sweep_time_used_up"),
        };
        for _ in 0..3 {
            assert!(c.check(&subject(), &list, &w, &w, none_left).is_empty());
        }
        assert_eq!(c.check(&subject(), &list, &w, &w, limits(16)).len(), 1);
        assert_eq!(c.windows.len(), 1);
        c.end_sweep(&HashSet::new());
        assert!(c.windows.is_empty());
    }

    const MINUTE: u64 = 60 * 10_000_000;

    /// amsi.dll with a forged stamp whose export leads to clean code.
    fn forged_build(changed: Option<u64>) -> World {
        let mut w = world();
        w.changed = changed;
        w.write(AMSI_BASE + 0x84 + 4, &[1, 2, 3, 4]);
        w.write(AMSI_BASE + 0x3100, &0x1500u32.to_le_bytes());
        w.write(AMSI_BASE + u64::from(FIRST), &[0xC3]);
        w
    }

    #[test]
    fn a_build_that_no_update_explains_leaves_a_context_signal() {
        let s = Subject {
            start: 1000 * MINUTE,
            ..subject()
        };
        let check = |c: &mut Checker, w: &World| c.check(&s, &modules(), w, w, limits(16));
        let (w, mut c) = (forged_build(Some(900 * MINUTE)), Checker::default());
        let found = check(&mut c, &w);
        assert_eq!(found.len(), 1);
        let d = &found[0].1;
        assert_eq!(d.rule_id, "evasion.amsi_patched");
        assert_eq!(d.evidence["patch"], "build_mismatch");
        assert_eq!(d.evidence["function"], "amsi.dll image header");
        assert_eq!(d.evidence["actual"].as_str().unwrap()[..8], *"01020304");
        assert!(d.confidence < 50);
        assert!(check(&mut c, &w).is_empty(), "once");
        // It does not hide a real finding, and is not added to one.
        w.write(AMSI_BASE + 0x1500, &[0xC3]);
        let found = check(&mut c, &w);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].1.evidence["patch"], "early_return");
        assert_eq!(check(&mut Checker::default(), &w).len(), 1);

        // Replaced after the process started, or about then: an update.
        for changed in [Some(2000 * MINUTE), Some(995 * MINUTE)] {
            let mut c = Checker::default();
            assert!(check(&mut c, &forged_build(changed)).is_empty());
            assert_eq!(count(&c, "image_updated"), 1);
        }
        let mut c = Checker::default();
        assert!(check(&mut c, &forged_build(None)).is_empty());
        assert_eq!(count(&c, "file_time_unknown"), 1);
    }

    #[test]
    fn ntdll_is_as_old_as_the_boot() {
        // Replaced after boot, before the process: still the old image.
        let (boot, start) = (1000 * MINUTE, 5000 * MINUTE);
        assert!(may_predate("ntdll.dll", start, boot, 3000 * MINUTE));
        assert!(!may_predate("amsi.dll", start, boot, 3000 * MINUTE));
        assert!(!may_predate("ntdll.dll", start, boot, 900 * MINUTE));
        assert!(may_predate("amsi.dll", start, boot, u64::MAX));
    }

    #[test]
    fn a_second_32_bit_view_with_the_addresses_of_the_first_is_no_patch() {
        let (first, second) = (0x7700_0000u64, 0x0500_0000u64);
        let mut w = World::default();
        w.load(WOW, first, ntdll32());
        let bytes = w.memory.borrow()[0].1.clone();
        w.memory
            .borrow_mut()
            .push((second, bytes, Some(WOW.to_uppercase().replace("C:", "c:"))));
        w.disk
            .insert(w.memory.borrow()[1].2.clone().unwrap(), ntdll32());
        let listed = [(NTDLL.to_string(), first)];
        let hidden = [(NTDLL.to_string(), second)];
        let check = |w: &World| {
            let mut c = Checker::default();
            c.note_loaded(&listed, w, w);
            let mut found = c.check(&subject(), &listed, w, w, limits(16));
            found.extend(c.check_rest(&subject(), &hidden, w, w, limits(16)));
            let found: Vec<_> = found.into_iter().map(|(_, d)| d).collect();
            (found, count(&c, "relocated_elsewhere"))
        };
        assert!(check(&w).0.is_empty());
        assert_eq!(check(&w).1, 1);
        // Any other change next to the address is one.
        let at = second + u64::from(FIRST);
        let old = Target::read(&w, at + 12, 1).unwrap();
        w.write(at + 12, &[0xCC]);
        assert_eq!(patches(&check(&w).0), [("EtwEventWrite", "modified")]);
        w.write(at + 12, &old);
        // So is an address that leads to no other view of the file, here in
        // the module that is really used.
        let address = first + u64::from(FIRST) + 4;
        let value = u32::from_le_bytes(Target::read(&w, address, 4).unwrap().try_into().unwrap());
        w.write(address, &value.wrapping_sub(0x10_0000).to_le_bytes());
        let (found, _) = check(&w);
        assert_eq!(patches(&found), [("EtwEventWrite", "modified")]);
        w.write(address, &value.to_le_bytes());
        // Another file at that base does not explain it either.
        w.memory.borrow_mut()[0].2 = Some(EDR.into());
        let found = Checker::default().check_rest(&subject(), &hidden, &w, &w, limits(16));
        assert_eq!(found.len(), 1);
    }

    #[test]
    fn the_real_ntdll_is_never_excused_by_a_second_view() {
        // The real function points into a second view of the file, where the
        // code behind the address is patched.
        let (real, second) = (0x7700_0000u64, 0x0500_0000u64);
        let mut w = World::default();
        w.load(WOW, real, ntdll32());
        let copy = map(&ntdll32(), second);
        w.memory.borrow_mut().push((second, copy, Some(WOW.into())));
        w.write(second + 0x1800, &[0xC3]);
        let function = u64::from(FIRST);
        let redirected = Target::read(&w, second + function, 16).unwrap();
        w.write(real + function, &redirected);
        let entry = |base| [(NTDLL.to_string(), base)];
        let etw = |found: Vec<(Severity, DetectionData)>| {
            let found: Vec<_> = found.into_iter().map(|(_, d)| d).collect();
            assert_eq!(patches(&found), [("EtwEventWrite", "modified")]);
            assert!(found[0].confidence >= 50);
        };

        let mut c = Checker::default();
        etw(c.check(&subject(), &entry(real), &w, &w, limits(16)));
        assert_eq!(count(&c, "relocated_elsewhere"), 0);

        // The process forges its loader list as well: the second view is
        // listed, the real one is not. Another process gives it away.
        let mut c = Checker::default();
        let mut other = World::default();
        other.load(WOW, real, ntdll32());
        c.note_loaded(&entry(second), &w, &w);
        c.note_loaded(&entry(real), &other, &other);
        assert!(c
            .check(&subject(), &entry(second), &w, &w, limits(16))
            .is_empty());
        etw(c.check_rest(&subject(), &entry(real), &w, &w, limits(16)));
        assert_eq!(count(&c, "relocated_elsewhere"), 0);
    }

    #[test]
    fn a_starved_window_leaves_one_context_signal() {
        const N: u64 = 2000;
        let file = build(&code(), &[], &[("AmsiScanBuffer", FIRST)]);
        let mut w = World::default();
        w.disk.insert(AMSI.into(), file.clone());
        let views = Views {
            n: N,
            image: map(&file, Views::FIRST_BASE),
            path: AMSI,
            patched: N - 1,
        };
        let all = views.list();
        let limit = MAX_SYSTEM_MODULES;
        // Before each scan as many new views as one scan compares, all in
        // front of the patched one.
        let mut c = Checker::default();
        let mut found = Vec::new();
        for scan in 1..=100 {
            let mut list = all[..scan * limit].to_vec();
            list.push(all[N as usize - 1].clone());
            found.extend(c.check(&subject(), &list, &views, &w, limits(16)));
            // The second pass does not repeat it.
            found.extend(c.check_rest(&subject(), &list, &views, &w, limits(16)));
        }
        assert_eq!(found.len(), 1, "the patch is out of reach");
        let d = &found[0].1;
        assert_eq!(d.rule_id, "evasion.amsi_patched");
        assert_eq!(d.evidence["patch"], "many_copies");
        assert_eq!(d.evidence["function"], "amsi.dll image copies");
        assert_eq!(d.evidence["copies"], limit + 1);
        assert!(d.confidence < 50);
        assert_eq!(count(&c, "many_copies"), 1);
        assert_eq!(count(&c, "patched"), 0);

        // The limit itself is no reason, and a full budget only delays it.
        let mut c = Checker::default();
        let check = |c: &mut Checker, n: usize, budget: usize| {
            c.check(&subject(), &all[..n], &views, &w, limits(budget))
                .len()
        };
        assert_eq!(check(&mut c, limit, 16), 0);
        assert_eq!(check(&mut c, limit + 1, 0), 0);
        assert_eq!(check(&mut c, limit + 1, 16), 1);
        // Copies from elsewhere are no system modules.
        let (mut w, mut c) = (world(), Checker::default());
        let list = with_copies(&mut w, 40);
        assert!(c.check(&subject(), &list, &w, &w, limits(16)).is_empty());
    }

    #[test]
    fn neither_signal_stands_in_for_the_other() {
        // Too many copies, each with a build that no update explains.
        let mut w = World {
            changed: Some(900 * MINUTE),
            ..World::default()
        };
        let file = build(&code(), &[], &[("AmsiScanBuffer", FIRST)]);
        w.disk.insert(AMSI.into(), file.clone());
        let mut image = map(&file, Views::FIRST_BASE);
        image[0x84 + 4] = 0x77;
        let views = Views {
            n: 17,
            image,
            path: AMSI,
            patched: u64::MAX,
        };
        let s = Subject {
            start: 1000 * MINUTE,
            ..subject()
        };
        let mut c = Checker::default();
        let found = c.check(&s, &views.list(), &views, &w, limits(16));
        let found: Vec<_> = found.into_iter().map(|(_, d)| d).collect();
        assert_eq!(
            patches(&found),
            [
                ("amsi.dll image header", "build_mismatch"),
                ("amsi.dll image copies", "many_copies")
            ]
        );
    }
}
