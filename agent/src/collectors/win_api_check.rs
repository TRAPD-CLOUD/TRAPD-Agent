//! Compares the AMSI/ETW entry points of one process with the files on disk.
//!
//! The flow behind `win_api_integrity`, over two traits so that it runs on
//! every CI host against synthetic images: [`Target`] reads the process,
//! [`Files`] reads the disk and answers trust questions. Nothing here writes.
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
/// Largest export directory read from a process (ntdll's is below 100 KiB).
const MAX_EXPORT_DIR: usize = 256 * 1024;
/// One page of a mapped image holds its headers.
const HEADER_BYTES: usize = 4096;
/// Unit of the reads of an export directory.
const READ_CHUNK: usize = 4096;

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
    Functions(HashMap<&'static str, Expected>),
    /// The file belongs to another build than the loaded image.
    Updated,
    Unreadable,
}

/// A reported function: `(pid, start, function, alert)`.
type SeenKey = (i32, u64, &'static str, bool);

#[derive(Debug, Clone, Default)]
pub struct Checker {
    images: HashMap<(String, u64, ImageStamp), Image>,
    seen: HashSet<SeenKey>,
    counters: BTreeMap<&'static str, u64>,
}

struct Tampered {
    function: &'static str,
    module: String,
    expected: Option<Vec<u8>>,
    offset: usize,
    actual: Vec<u8>,
    wow64: bool,
    verdict: Verdict,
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
        self.images.retain(|_, i| matches!(i, Image::Functions(_)));
    }

    /// New findings for one process, each function once per process
    /// generation, at most `budget`. `modules`: `(loader path, base)`.
    pub fn check(
        &mut self,
        subject: &Subject<'_>,
        modules: &[(String, u64)],
        target: &dyn Target,
        files: &dyn Files,
        budget: usize,
    ) -> Vec<(Severity, DetectionData)> {
        self.count("processes");
        let mut out = Vec::new();
        for (loader_path, base) in modules {
            let name = file_name(loader_path);
            for t in self.module(&name, *base, target, files) {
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
                };
                let Some((severity, mut det)) = api::detection(&facts, &t.verdict) else {
                    continue;
                };
                // A context signal must not hide a later real patch.
                let alert = det.confidence >= 50;
                let key = (subject.pid, subject.start, t.function, alert);
                if !api::admit(&mut self.seen, key, out.len(), budget, MAX_SEEN) {
                    continue;
                }
                self.count("patched");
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
        }
        out
    }

    fn module(
        &mut self,
        name: &str,
        base: u64,
        target: &dyn Target,
        files: &dyn Files,
    ) -> Vec<Tampered> {
        let functions = || {
            api::WATCHED
                .iter()
                .filter(|(m, _)| *m == name)
                .map(|(_, f)| *f)
        };
        if functions().next().is_none() {
            return Vec::new();
        }
        let Some(mapped) = target.image_at(base).filter(|m| m.base == base) else {
            self.count("module_not_mapped");
            return Vec::new();
        };
        let Some((stamp, exports)) = target
            .read(base, HEADER_BYTES)
            .and_then(|h| pe::stamp_and_exports(&h).ok())
        else {
            self.count("read_failed");
            return Vec::new();
        };
        let image = self.image(&mapped, stamp, functions().collect(), files);
        let ctx = Module {
            mapped: &mapped,
            stamp,
            target,
            files,
        };
        let functions: Vec<_> = functions().collect();
        let mut out = Vec::new();
        match image {
            Image::Functions(expected) => {
                for f in functions {
                    self.count("functions");
                    match expected.get(f) {
                        Some(Expected::At(rva, want)) => {
                            out.extend(self.compare(&ctx, f, *rva, want));
                        }
                        Some(Expected::Forwarded) => self.count("export_forwarded"),
                        Some(Expected::Missing) | None => self.count("export_missing"),
                    }
                }
            }
            Image::Updated | Image::Unreadable => {
                self.count(if matches!(image, Image::Updated) {
                    "image_updated"
                } else {
                    "file_unreadable"
                });
                let directory = read_directory(target, base, exports);
                for f in functions {
                    let Export::Rva(rva) = pe::find_mapped_export(&directory, exports, stamp, f)
                    else {
                        continue;
                    };
                    out.extend(self.recognise(&ctx, f, rva));
                }
            }
        }
        out
    }

    /// What the file behind `mapped` prescribes, from the cache if possible.
    fn image(
        &mut self,
        mapped: &Mapped,
        stamp: ImageStamp,
        functions: Vec<&'static str>,
        files: &dyn Files,
    ) -> Image {
        let key = (mapped.path.to_ascii_lowercase(), mapped.base, stamp);
        if let Some(known) = self.images.get(&key) {
            return known.clone();
        }
        let image = load_image(mapped, stamp, functions, files);
        if self.images.len() >= MAX_CACHE {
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
}

impl Module<'_> {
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
                return Landing::Module {
                    intact: self.intact(&image, next),
                    returns: read.is_some_and(|c| api::is_early_return(&c)),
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

/// A drive-letter path. Device and UNC paths are not opened: the agent runs as
/// SYSTEM and must not authenticate to a host a process chose.
fn is_local_path(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() > 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
}

fn load_image(
    mapped: &Mapped,
    stamp: ImageStamp,
    functions: Vec<&'static str>,
    files: &dyn Files,
) -> Image {
    let file = is_local_path(&mapped.path)
        .then(|| files.read(&mapped.path))
        .flatten();
    let Some(file) = file else {
        return Image::Unreadable;
    };
    let Ok(info) = pe::parse_any(&file) else {
        return Image::Unreadable;
    };
    if info.stamp != stamp {
        return Image::Updated;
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
    Image::Functions(functions.into_iter().map(|f| (f, expected(f))).collect())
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

    fn run(c: &mut Checker, w: &World) -> Vec<DetectionData> {
        c.check(&subject(), &modules(), w, w, 16)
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
        assert_eq!(c.check(&next, &modules(), &w, &w, 16).len(), 2);
        c.end_sweep(&[(4242, 100)].into());
        assert_eq!(c.seen.len(), 2);
    }

    #[test]
    fn findings_past_the_budget_come_with_the_next_scan() {
        let (w, mut c) = (world(), Checker::default());
        w.write(AMSI_BASE + u64::from(FIRST), &[0xC3]);
        w.write(NTDLL_BASE + u64::from(FIRST), &[0xC3]);
        assert_eq!(c.check(&subject(), &modules(), &w, &w, 1).len(), 1);
        assert_eq!(c.check(&subject(), &modules(), &w, &w, 1).len(), 1);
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
        const WOW: &str = r"C:\Windows\SysWOW64\ntdll.dll";
        let base = 0x7700_0000u64;
        let mut file = build(&code(), &[(0x104, 3)], &[("EtwEventWrite", FIRST)]);
        let opt = 0x84 + 20;
        file[opt..opt + 2].copy_from_slice(&0x10bu16.to_le_bytes());
        file[opt + 28..opt + 32].copy_from_slice(&0x1000_0000u32.to_le_bytes());
        let dirs = file[opt + 112..opt + 160].to_vec();
        file[opt + 96..opt + 144].copy_from_slice(&dirs);
        let mut w = World::default();
        w.load(WOW, base, file);
        let list = [(r"C:\Windows\System32\ntdll.dll".to_string(), base)];
        let mut c = Checker::default();
        assert!(c.check(&subject(), &list, &w, &w, 16).is_empty());
        assert_eq!(count(&c, "functions"), 2);
        // jmp dword [disp32]: absolute in 32-bit code.
        w.memory
            .borrow_mut()
            .push((0x5000, 0x6000u32.to_le_bytes().to_vec(), None));
        w.write(base + u64::from(FIRST), &[0xFF, 0x25, 0x00, 0x50, 0, 0]);
        let (_, d) = &c.check(&subject(), &list, &w, &w, 16)[0];
        assert_eq!(d.evidence["patch"], "jump_to_unbacked_memory");
        assert_eq!(d.evidence["wow64"], true);
        assert_eq!(d.evidence["module"], WOW);
    }

    #[test]
    fn unrelated_modules_cost_nothing() {
        let (w, mut c) = (world(), Checker::default());
        let list = [(EDR.to_string(), EDR_BASE)];
        assert!(c.check(&subject(), &list, &w, &w, 16).is_empty());
        assert_eq!(w.disk_reads.get(), 0);
        assert_eq!(count(&c, "functions"), 0);
    }
}
