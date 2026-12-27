//! Every rule id the agent source can put on a finding must be in
//! `sensor-rules.json`. A missing one is stamped `signal` by
//! [`super::classify`], and the backend honours that: the rule never alerts,
//! whatever its catalog says.
//!
//! The source is read as tokens, not compiled, so the Windows collectors are
//! checked on Linux as well. Test code, comments and attributes are skipped.
//!
//! Found: every string literal shaped like a rule id in a family the table
//! knows, and in any family a literal assigned to `rule_id` or to a constant
//! with `RULE` in its name. Not found: an id of a new family that only reaches
//! `rule_id` through a function argument.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use proc_macro2::{Delimiter, TokenStream, TokenTree};

use super::{lookup, table};

/// Ids built at run time: the literal in the source and what it expands to.
const FORMATTED: &[(&str, &[&str])] = &[(
    "injection.{tag}_runtime",
    &["injection.ld_preload_runtime", "injection.ld_audit_runtime"],
)];

/// Rule ids that need no entry, because no finding with them reaches
/// [`super::classify`] or because it is not meant to alert.
const NO_ENTRY_NEEDED: &[(&str, &str)] = &[
    (
        "agent.liveness_echo",
        "answer to a heartbeat challenge; the backend consumes it and never stores a signal",
    ),
    (
        "ransomware.{}",
        "names the indicator of a ransomware event for local prevention, not a detection",
    ),
    (
        "creds.private_key_read",
        "sensitive_files::inspect_sensitive_access has no caller: never emitted",
    ),
    (
        "creds.sensitive_file_access",
        "sensitive_files::inspect_sensitive_access has no caller: never emitted",
    ),
];

#[derive(Default)]
struct Scan {
    ids: BTreeSet<String>,
    /// Files of `#[cfg(test)] mod name;`: (`#[path]` if any, module name).
    test_modules: Vec<(Option<String>, String)>,
}

fn is_punct(t: Option<&TokenTree>, c: char) -> bool {
    matches!(t, Some(TokenTree::Punct(p)) if p.as_char() == c)
}

fn ident(t: Option<&TokenTree>) -> Option<String> {
    match t {
        Some(TokenTree::Ident(i)) => Some(i.to_string()),
        _ => None,
    }
}

fn group(t: Option<&TokenTree>, delimiter: Delimiter) -> Option<Vec<TokenTree>> {
    match t {
        Some(TokenTree::Group(g)) if g.delimiter() == delimiter => {
            Some(g.stream().into_iter().collect())
        }
        _ => None,
    }
}

/// Text of a string literal. Escapes stay as written: no rule id has one.
fn text(t: &TokenTree) -> Option<String> {
    let TokenTree::Literal(l) = t else {
        return None;
    };
    let l = l.to_string();
    let (start, end) = (l.find('"')?, l.rfind('"')?);
    (start < end).then(|| l[start + 1..end].to_string())
}

/// `cfg(test)` or `cfg(all(.., test, ..))`: absent from every shipped build.
fn is_test_only(attribute: &[TokenTree]) -> bool {
    fn requires_test(predicate: &[TokenTree]) -> bool {
        predicate
            .split(|t| is_punct(Some(t), ','))
            .any(|p| match ident(p.first()).as_deref() {
                Some("test") => p.len() == 1,
                Some("all") => group(p.get(1), Delimiter::Parenthesis)
                    .is_some_and(|inner| requires_test(&inner)),
                _ => false,
            })
    }
    ident(attribute.first()).as_deref() == Some("cfg")
        && group(attribute.get(1), Delimiter::Parenthesis).is_some_and(|p| requires_test(&p))
}

/// Index after the item or field that starts at `i`.
fn skip_item(t: &[TokenTree], mut i: usize) -> usize {
    const ITEM: &[&str] = &[
        "async", "const", "enum", "extern", "fn", "impl", "let", "mod", "pub", "static", "struct",
        "trait", "type", "unsafe", "use",
    ];
    let item = ident(t.get(i)).is_some_and(|w| ITEM.contains(&w.as_str()));
    while i < t.len() {
        let end = group(t.get(i), Delimiter::Brace).is_some()
            || is_punct(t.get(i), ';')
            || (!item && is_punct(t.get(i), ','));
        i += 1;
        if end {
            break;
        }
    }
    i
}

/// `family.name`, lower case; `{..}` placeholders of a format string allowed.
fn is_rule_shaped(s: &str) -> bool {
    let Some((family, name)) = s.split_once('.') else {
        return false;
    };
    let word = |s: &str, extra: &str| {
        !s.is_empty()
            && s.chars().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || extra.contains(c)
            })
    };
    word(family, "") && word(name, "{}.")
}

fn in_known_family(s: &str) -> bool {
    let family = |id: &str| id.split('.').next().map(str::to_string);
    table().iter().any(|e| family(&e.id) == family(s))
}

fn first_text(t: &[TokenTree]) -> Option<String> {
    t.iter().find_map(|t| match t {
        TokenTree::Group(g) => first_text(&g.stream().into_iter().collect::<Vec<_>>()),
        other => text(other),
    })
}

impl Scan {
    fn source(&mut self, source: &str) {
        let tokens: TokenStream = source.parse().expect("Rust source");
        self.tokens(&tokens.into_iter().collect::<Vec<_>>());
    }

    fn tokens(&mut self, t: &[TokenTree]) {
        let mut i = 0;
        while i < t.len() {
            if is_punct(t.get(i), '#') {
                let inner = is_punct(t.get(i + 1), '!');
                let at = i + 1 + usize::from(inner);
                if let Some(attribute) = group(t.get(at), Delimiter::Bracket) {
                    i = at + 1;
                    if is_test_only(&attribute) {
                        if inner {
                            return;
                        }
                        i = self.skip_test_item(t, i);
                    }
                    continue;
                }
            }
            // `rule_id: "..."` and `const ..RULE..: &str = "..."`: any family.
            let named = match ident(t.get(i)) {
                Some(n) if n == "rule_id" && is_punct(t.get(i + 1), ':') => Some(','),
                Some(n) if n == "const" || n == "static" => ident(t.get(i + 1))
                    .filter(|n| n.contains("RULE"))
                    .map(|_| ';'),
                _ => None,
            };
            if let Some(end) = named {
                let value = t[i..]
                    .split(|t| is_punct(Some(t), end))
                    .next()
                    .unwrap_or_default();
                self.ids
                    .extend(first_text(value).filter(|s| is_rule_shaped(s)));
            }
            match &t[i] {
                TokenTree::Group(g) => {
                    self.tokens(&g.stream().into_iter().collect::<Vec<_>>());
                }
                other => self
                    .ids
                    .extend(text(other).filter(|s| is_rule_shaped(s) && in_known_family(s))),
            }
            i += 1;
        }
    }

    /// Skip what a test-only attribute applies to; remember a module file.
    fn skip_test_item(&mut self, t: &[TokenTree], mut i: usize) -> usize {
        let mut path = None;
        while is_punct(t.get(i), '#') {
            let Some(attribute) = group(t.get(i + 1), Delimiter::Bracket) else {
                break;
            };
            if ident(attribute.first()).as_deref() == Some("path") {
                path = first_text(&attribute);
            }
            i += 2;
        }
        let end = skip_item(t, i);
        let item = &t[i..end];
        if is_punct(item.last(), ';') {
            if let Some(m) = item
                .iter()
                .position(|t| ident(Some(t)).as_deref() == Some("mod"))
            {
                if let Some(name) = ident(item.get(m + 1)) {
                    self.test_modules.push((path, name));
                }
            }
        }
        end
    }
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    for entry in entries {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Rule id -> files that name it, over the agent and its crates.
fn agent_rule_ids() -> BTreeMap<String, BTreeSet<PathBuf>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    rust_files(&root.join("agent/src"), &mut files);
    for krate in std::fs::read_dir(root.join("crates")).expect("crates") {
        let src = krate.expect("crate").path().join("src");
        if src.is_dir() {
            rust_files(&src, &mut files);
        }
    }
    let mut test_only = Vec::new();
    let mut found = Vec::new();
    for file in files {
        let source = std::fs::read_to_string(&file).expect("source file");
        let mut scan = Scan::default();
        scan.source(&source);
        let parent = file.parent().expect("parent");
        let stem = file.file_stem().expect("stem");
        let children = if ["mod", "lib", "main"].iter().any(|s| stem == *s) {
            parent.to_path_buf()
        } else {
            parent.join(stem)
        };
        for (path, name) in scan.test_modules {
            match path {
                Some(p) => test_only.push(parent.join(p)),
                None => {
                    test_only.push(children.join(format!("{name}.rs")));
                    test_only.push(children.join(name));
                }
            }
        }
        found.push((file, scan.ids));
    }
    let mut ids: BTreeMap<String, BTreeSet<PathBuf>> = BTreeMap::new();
    for (file, file_ids) in found {
        if test_only.iter().any(|t| file.starts_with(t)) {
            continue;
        }
        let shown = file.strip_prefix(&root).unwrap_or(&file).to_path_buf();
        for id in file_ids {
            ids.entry(id).or_default().insert(shown.clone());
        }
    }
    ids
}

/// The ids behind one literal: itself, its known expansions, or the fixed part
/// of a format string, which only a `family.` entry can cover.
fn expand(literal: &str) -> Vec<String> {
    if let Some((_, ids)) = FORMATTED.iter().find(|(l, _)| *l == literal) {
        return ids.iter().map(|s| s.to_string()).collect();
    }
    let fixed = literal.split('{').next().unwrap_or(literal);
    vec![fixed.to_string()]
}

#[test]
fn every_rule_id_in_the_agent_source_is_in_the_table() {
    let ids = agent_rule_ids();
    // The scan reaches Linux-only, Windows-only and shared code.
    for (id, file) in [
        ("memory.memfd_exec", "agent/src/collectors/linux/memscan.rs"),
        (
            "selfprotect.etw_session_stopped",
            "agent/src/collectors/windows/etw.rs",
        ),
        (
            "selfprotect.service_start_type_changed",
            "agent/src/selfprotect/restart_forensics.rs",
        ),
        (
            "antiforensics.history_cleared",
            "crates/trapd-detection/src/fs_rules.rs",
        ),
    ] {
        assert!(
            ids.get(id).is_some_and(|f| f.contains(Path::new(file))),
            "{id} not found in {file}: the scan is broken"
        );
    }
    let missing: Vec<String> = ids
        .iter()
        .filter(|(id, _)| !NO_ENTRY_NEEDED.iter().any(|(n, _)| n == id))
        .filter(|(id, _)| expand(id).iter().any(|id| lookup(id).is_none()))
        .map(|(id, files)| format!("{id} ({files:?})"))
        .collect();
    assert!(
        missing.is_empty(),
        "not in sensor-rules.json, so they can never alert:\n{}",
        missing.join("\n")
    );
    for (id, _) in NO_ENTRY_NEEDED {
        assert!(ids.contains_key(*id), "{id}: stale exception");
    }
    for (literal, _) in FORMATTED {
        assert!(ids.contains_key(*literal), "{literal}: stale expansion");
    }
}

#[test]
fn the_scan_reads_shipped_code_of_every_platform_and_no_test_code() {
    let mut scan = Scan::default();
    scan.source(
        r##"
        //! selfprotect.in_a_doc_comment
        // "selfprotect.in_a_comment"
        #[doc = "selfprotect.in_an_attribute"]
        pub const NEW_RULE_ID: &str = "newfamily.constant";
        const FILE: &str = "queue.journal";
        #[cfg(windows)]
        fn windows() { report("selfprotect.windows_argument", r"selfprotect.raw"); }
        fn literal() -> D { D { rule_id: "otherfamily.field".into(), dedup: "selfprotect.key:1" } }
        fn formatted() -> D { D { rule_id: format!("newfamily.{x}"), title: "a.b" } }
        #[cfg(any(test, windows))]
        fn also_shipped() { json!({ "a": ["selfprotect.in_a_macro"] }); }
        #[cfg(not(test))]
        fn not_test() { x("selfprotect.not_test"); }
        #[cfg(test)]
        fn helper<A, B>() { x("selfprotect.test_helper"); }
        struct S { #[cfg(test)] a: u8, b: u8 }
        #[cfg(all(test, unix))]
        #[path = "x_tests.rs"]
        mod unix_tests;
        #[cfg(test)]
        mod more;
        #[cfg(test)]
        mod tests { const RULE: &str = "selfprotect.in_tests"; }
        fn after() { x("selfprotect.after_tests"); }
        "##,
    );
    let ids: Vec<&str> = scan.ids.iter().map(String::as_str).collect();
    assert_eq!(
        ids,
        [
            "newfamily.constant",
            "newfamily.{x}",
            "otherfamily.field",
            "selfprotect.after_tests",
            "selfprotect.in_a_macro",
            "selfprotect.not_test",
            "selfprotect.raw",
            "selfprotect.windows_argument",
        ]
    );
    assert_eq!(
        scan.test_modules,
        [
            (Some("x_tests.rs".to_string()), "unix_tests".to_string()),
            (None, "more".to_string()),
        ]
    );
    let mut whole_file = Scan::default();
    whole_file.source("#![cfg(test)]\nconst RULE: &str = \"selfprotect.x\";");
    assert!(whole_file.ids.is_empty());
}
