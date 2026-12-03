//! `cargo xtask module-deps [agent/src]` — module dependency check.
//!
//! Scans every `.rs` file below `agent/src/<module>/` (or `<module>.rs`) for
//! `crate::<other>` references (comment lines are ignored, `crate::{a, b}`
//! groups are expanded), prints the module graph with reference counts and
//! the strongly connected components (cycles), and fails when one of the
//! foundation modules in [`ALLOWED`] references a module outside its
//! allowlist. They are meant to move into their own crates, so they must not
//! depend on anything above them. (`paths` and `winacl` already did: they live
//! in `crates/trapd-platform`, where the crate boundary enforces this.)
//!
//! Plain text scan, no parsing and no dependencies: `crate::x` inside a
//! string literal would count too, which is fine for a guard rail.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Foundation modules and the modules they may reference.
/// `config` is a known leftover: `http::tls_pin::signed_pins` loads the
/// persisted signed config for the pin high-water logic (`config` also uses
/// `http`, so that pair is still a cycle).
const ALLOWED: &[(&str, &[&str])] = &[("http", &["config"])];

type Graph = BTreeMap<String, BTreeMap<String, usize>>;

pub fn run(args: &[String]) -> ExitCode {
    let root = args
        .first()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("agent/src"));
    let graph = match scan(&root) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("module-deps: {e}");
            return ExitCode::from(2);
        }
    };
    for (from, to) in &graph {
        let edges: Vec<String> = to.iter().map(|(m, n)| format!("{m}({n})")).collect();
        println!("{from} -> {}", edges.join(" "));
    }
    println!("\ncycles (informational):");
    for scc in cycles(&graph) {
        println!("  {}", scc.join(" <-> "));
    }
    let mut failed = false;
    for (module, allowed) in ALLOWED {
        for target in graph.get(*module).into_iter().flat_map(|t| t.keys()) {
            if !allowed.contains(&target.as_str()) {
                eprintln!(
                    "FAIL: `{module}` must not reference `crate::{target}` (allowed: {allowed:?})"
                );
                failed = true;
            }
        }
    }
    if failed {
        ExitCode::FAILURE
    } else {
        println!("\nok: foundation modules stay inside their allowlist");
        ExitCode::SUCCESS
    }
}

fn scan(root: &Path) -> Result<Graph, String> {
    let mut files = Vec::new();
    collect(root, &mut files).map_err(|e| format!("{}: {e}", root.display()))?;
    let mut modules = BTreeSet::new();
    for f in &files {
        modules.insert(module_of(root, f));
    }
    let mut graph = Graph::new();
    for f in &files {
        let from = module_of(root, f);
        let text = std::fs::read_to_string(f).map_err(|e| format!("{}: {e}", f.display()))?;
        for line in text.lines().filter(|l| !l.trim_start().starts_with("//")) {
            for to in references(line) {
                if to != from && modules.contains(&to) {
                    *graph
                        .entry(from.clone())
                        .or_default()
                        .entry(to)
                        .or_default() += 1;
                }
            }
        }
    }
    Ok(graph)
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            collect(&path, out)?;
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

fn module_of(root: &Path, file: &Path) -> String {
    let first = file
        .strip_prefix(root)
        .ok()
        .and_then(|p| p.components().next())
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .unwrap_or_default();
    first.trim_end_matches(".rs").to_string()
}

/// Top-level module names referenced as `crate::name` or `crate::{name, ..}`.
fn references(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = line;
    while let Some(i) = rest.find("crate::") {
        let before = rest[..i].chars().last();
        rest = &rest[i + "crate::".len()..];
        if before.is_some_and(|c| c.is_alphanumeric() || c == '_') {
            continue;
        }
        if let Some(group) = rest.strip_prefix('{') {
            // Split the group at top-level commas; nested groups stay inside an item.
            let (mut depth, mut item) = (0usize, String::new());
            for c in group.chars() {
                match c {
                    '{' => depth += 1,
                    '}' if depth == 0 => break,
                    '}' => depth -= 1,
                    ',' if depth == 0 => {
                        out.extend(ident(item.trim()));
                        item.clear();
                        continue;
                    }
                    _ => {}
                }
                item.push(c);
            }
            out.extend(ident(item.trim()));
        } else if let Some(name) = ident(rest) {
            out.push(name);
        }
    }
    out
}

fn ident(s: &str) -> Option<String> {
    let name: String = s
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    (!name.is_empty()).then_some(name)
}

/// Strongly connected components with more than one module (Tarjan).
fn cycles(graph: &Graph) -> Vec<Vec<String>> {
    struct State<'a> {
        graph: &'a Graph,
        index: BTreeMap<&'a str, usize>,
        low: BTreeMap<&'a str, usize>,
        stack: Vec<&'a str>,
        on: BTreeSet<&'a str>,
        out: Vec<Vec<String>>,
    }
    fn visit<'a>(s: &mut State<'a>, v: &'a str) {
        let n = s.index.len();
        s.index.insert(v, n);
        s.low.insert(v, n);
        s.stack.push(v);
        s.on.insert(v);
        for w in s.graph.get(v).into_iter().flat_map(|t| t.keys()) {
            let w = w.as_str();
            if !s.index.contains_key(w) {
                visit(s, w);
                let l = s.low[v].min(s.low[w]);
                s.low.insert(v, l);
            } else if s.on.contains(w) {
                let l = s.low[v].min(s.index[w]);
                s.low.insert(v, l);
            }
        }
        if s.low[v] == s.index[v] {
            let mut comp = Vec::new();
            while let Some(w) = s.stack.pop() {
                s.on.remove(w);
                comp.push(w.to_string());
                if w == v {
                    break;
                }
            }
            if comp.len() > 1 {
                comp.sort();
                s.out.push(comp);
            }
        }
    }
    let mut s = State {
        graph,
        index: BTreeMap::new(),
        low: BTreeMap::new(),
        stack: Vec::new(),
        on: BTreeSet::new(),
        out: Vec::new(),
    };
    for v in graph.keys() {
        if !s.index.contains_key(v.as_str()) {
            visit(&mut s, v);
        }
    }
    s.out
}

#[cfg(test)]
mod tests {
    use super::references;

    #[test]
    fn finds_plain_and_grouped_references() {
        assert_eq!(references("use crate::paths::x;"), ["paths"]);
        assert_eq!(
            references("use crate::{collectors::Collector, config::A, schema::E};"),
            ["collectors", "config", "schema"]
        );
        assert!(references("let x = my_crate::paths::y;").is_empty());
    }
}
