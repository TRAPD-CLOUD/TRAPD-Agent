//! Credentials inside a Unix argument vector.
//!
//! The Linux collectors ship a command line as evidence. A credential that a
//! program takes as an argument is replaced by [`MARKER`]; the program, the
//! flag and every other argument stay, so a rule still matches what was run.
//! Only the value is replaced, never the name that announced it.
//!
//! Recognised, in an argument vector and inside the script of `sh -c`:
//! - a credential option with its value: `--password=<v>`, `--password <v>`,
//!   also single-dash (`-pass <v>`) and any name ending in `password`,
//!   `passwd`, `passphrase`, `secret`, `token`, `apikey` or `api-key`/`_key`
//!   of those (`--db-password`, `--client-secret`, `--github-token`);
//! - the attached password of the MySQL/MariaDB clients (`-p<v>`) and of
//!   `sshpass -p <v>`;
//! - `user:password` after `curl -u`/`--user` and in URL userinfo
//!   (`scheme://user:password@host`);
//! - an assignment whose name names a secret (`PGPASSWORD=<v>`,
//!   `API_TOKEN=<v>`);
//! - an `Authorization:` header value after its scheme.
//!
//! Not a general secret scanner: a positional password that no flag
//! announces (`htpasswd -b file user <v>`) is not recognised. A flag that
//! only asks for a prompt (`psql --password db`) is read as taking a value,
//! so the next argument is replaced too: losing a database name is the
//! cheaper error. Pure; allocation-free when nothing matches.

use std::borrow::Cow;
use std::ops::Range;

pub use crate::redact::MARKER;

/// Name suffixes (lower case, `_` read as `-`) of options and variables
/// whose value is a credential.
const SECRET_SUFFIXES: [&str; 9] = [
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "apikey",
    "api-key",
    "secret-key",
    "secret-access-key",
];

/// Short options that carry a password in their next argument (OpenSSL,
/// several CLIs).
const SECRET_SHORT: [&str; 4] = ["pass", "passin", "passout", "pw"];

/// MySQL-family clients take the password attached to `-p`.
const MYSQL_FAMILY: [&str; 9] = [
    "mysql",
    "mysqldump",
    "mysqladmin",
    "mysqlimport",
    "mysqlshow",
    "mysqlcheck",
    "mariadb",
    "mariadb-dump",
    "mariadb-admin",
];

const SHELLS: [&str; 7] = ["sh", "bash", "dash", "zsh", "ksh", "ash", "busybox"];

/// Cheap prefilter: every rule needs one of these (ASCII, case-insensitive).
const HINTS: [&[u8]; 10] = [
    b"pass", b"pw", b"secret", b"token", b"key", b"auth", b"://", b"-p", b"-u",
    // curl groups short options: `-su user:pass` holds none of the above.
    b"curl",
];

fn basename(arg: &str) -> &str {
    arg.rsplit('/').next().unwrap_or(arg)
}

fn normalised(name: &str) -> String {
    name.to_ascii_lowercase().replace('_', "-")
}

pub(crate) fn is_secret_name(name: &str) -> bool {
    let name = normalised(name);
    !name.starts_with("no-") && SECRET_SUFFIXES.iter().any(|s| name.ends_with(s))
}

/// The option name of `--name`, `--name=v`, `-name`; `None` for a plain
/// argument or a lone `-`/`--`.
fn option_name(arg: &str) -> Option<(&str, Option<usize>)> {
    let body = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-'))?;
    let (name, value_at) = match body.find('=') {
        Some(eq) => (&body[..eq], Some(arg.len() - body.len() + eq + 1)),
        None => (body, None),
    };
    (!name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
    .then_some((name, value_at))
}

/// Long credential options that always take a value, per program. For these
/// the next word is the value even when it starts with `-`; elsewhere a
/// following option may mean the flag takes none (`psql --password -h db`).
const REQUIRED_VALUE: &[(&str, &[&str])] = &[(
    "wget",
    &[
        "--password",
        "--http-password",
        "--ftp-password",
        "--proxy-password",
    ],
)];

/// curl short options that take a value (`curl --manual`); the others are
/// flags and may be grouped in front of one (`-su user:pass`).
const CURL_SHORT_WITH_VALUE: &str = "AbcCdDeEFHKmoPQrTtuUwxXyYz";

/// In a short-option group of curl, the credential option (`u`, `U` or `H`)
/// and its byte offset, if no other value-taking option comes first.
fn curl_value_option(arg: &str) -> Option<(char, usize)> {
    let group = arg.strip_prefix('-').filter(|g| !g.starts_with('-'))?;
    for (i, c) in group.char_indices() {
        if CURL_SHORT_WITH_VALUE.contains(c) {
            return matches!(c, 'u' | 'U' | 'H').then_some((c, i + 1));
        }
        if !c.is_ascii_alphanumeric() {
            return None;
        }
    }
    None
}

fn requires_value(program: &str, option: &str) -> bool {
    REQUIRED_VALUE
        .iter()
        .any(|(p, opts)| *p == program && opts.contains(&option))
}

fn is_credential_option(name: &str, double_dash: bool) -> bool {
    is_secret_name(name)
        || (!double_dash && SECRET_SHORT.iter().any(|s| name.eq_ignore_ascii_case(s)))
}

/// The part after `user:` in `user:password`, if there is a colon.
fn after_colon(value: &str) -> Option<usize> {
    value
        .find(':')
        .map(|c| c + 1)
        .filter(|&at| at < value.len())
}

/// The password of URL userinfo: `scheme://user:password@...`.
/// The userinfo password of every URL in `arg`.
fn url_passwords(arg: &str) -> impl Iterator<Item = Range<usize>> + '_ {
    arg.match_indices("://").filter_map(|(scheme_end, _)| {
        let start = scheme_end + 3;
        let rest = &arg[start..];
        let authority_end = rest.find(['/', '?', '#', ' ']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        let at = authority.rfind('@')?;
        let colon = authority[..at].find(':')?;
        (colon + 1 < at).then(|| start + colon + 1..start + at)
    })
}

/// `NAME=value` with a name that names a secret.
fn assignment_value(arg: &str) -> Option<usize> {
    let eq = arg.find('=')?;
    let name = &arg[..eq];
    let valid = !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    (valid && is_secret_name(name) && eq + 1 < arg.len()).then_some(eq + 1)
}

/// `NAME=value` in front of a command: a shell variable assignment.
fn is_env_assignment(arg: &str) -> bool {
    arg.find('=').is_some_and(|eq| {
        let name = &arg[..eq];
        !name.is_empty()
            && !name.starts_with(|c: char| c.is_ascii_digit())
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    })
}

/// `Authorization: <scheme> <credential>`: the credential.
fn authorization_value(arg: &str) -> Option<usize> {
    let colon = arg.find(':')?;
    let name = arg[..colon].trim();
    if !(name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || is_secret_name(name))
    {
        return None;
    }
    let value = arg[colon + 1..].trim_start();
    let value_at = arg.len() - value.len();
    // Keep a scheme word (`Bearer`, `Basic`) when one precedes the credential.
    let skip = match value.find(' ') {
        Some(sp) if is_scheme(&value[..sp]) => sp + 1,
        _ => 0,
    };
    (value_at + skip < arg.len()).then_some(value_at + skip)
}

/// `Authorization:` (or a secret-named header) with its value in the next word.
fn is_header_name(word: &str) -> bool {
    word.strip_suffix(':').is_some_and(|name| {
        name.eq_ignore_ascii_case("authorization")
            || name.eq_ignore_ascii_case("proxy-authorization")
            || (!name.starts_with('-') && is_secret_name(name))
    })
}

/// An HTTP auth scheme in front of a credential. Only known names: an
/// all-letters credential must not be mistaken for a scheme and kept.
pub(crate) fn is_scheme(word: &str) -> bool {
    [
        "basic",
        "bearer",
        "digest",
        "token",
        "negotiate",
        "ntlm",
        "aws4-hmac-sha256",
        "apikey",
    ]
    .iter()
    .any(|s| word.eq_ignore_ascii_case(s))
}

/// Wrapper flags whose value is the next word (`sudo -u root`, `nice -n 5`).
fn wrapper_flag_takes_value(wrapper: &str, flag: &str) -> bool {
    let flags: &[&str] = match wrapper {
        "sudo" => &[
            "-u", "-g", "-C", "-h", "-U", "-r", "-t", "-p", "-D", "-R", "-T",
        ],
        "doas" => &["-u", "-C"],
        "env" => &["-u", "-C", "-S", "--unset", "--chdir", "--split-string"],
        "nice" => &["-n", "--adjustment"],
        _ => &[],
    };
    flags.contains(&flag)
}

/// Commands that run the word after them (and their flags) as the program.
const WRAPPERS: &[&str] = &[
    "exec", "command", "builtin", "nohup", "setsid", "sudo", "doas", "env", "nice", "time",
];

/// Shell reserved words after which a new command starts.
const SHELL_KEYWORDS: &[&str] = &[
    "if", "then", "else", "elif", "while", "until", "do", "!", "{", "time",
];

/// Index of the program an argument vector runs, past wrappers (`env`,
/// `sudo -u root`, `nice -n 5`), their flags and environment assignments.
fn program_index(args: &[&str]) -> Option<usize> {
    let mut wrapper = "";
    let mut i = 0;
    while let Some(a) = args.get(i) {
        let name = basename(a);
        if WRAPPERS.contains(&name) {
            wrapper = name;
            i += 1;
        } else if !wrapper.is_empty() && a.starts_with('-') && a.len() > 1 {
            i += if wrapper_flag_takes_value(wrapper, a) {
                2
            } else {
                1
            };
        } else if !wrapper.is_empty() && is_env_assignment(a) {
            i += 1;
        } else {
            return Some(i);
        }
    }
    None
}

/// One finding: argument index and the byte range inside it to replace.
type Finding = (usize, Range<usize>);

/// Ranges to redact in a list of arguments that form one or more commands.
/// `quoted` arguments may still carry their shell quotes; a closing quote is
/// kept out of a range that runs to the end.
/// `script` is true for the words of a shell script, where an unquoted `;`,
/// `|`, `&&` … ends a command; in an argument vector they are plain data.
fn scan(args: &[&str], script: bool, findings: &mut Vec<Finding>) {
    // Checked on the raw word: a quoted `';'` is data in a script too.
    let boundary = |w: &str| script && is_separator(w);
    let mut program = "";
    let mut command_start = true;
    let mut wrapped = false;
    let mut wrapper = "";
    // After `--` a command takes no more options: `grep -- --password f`.
    let mut options_done = false;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i];
        let bare = unquote(arg);
        if boundary(arg) {
            command_start = true;
            options_done = false;
            i += 1;
            continue;
        }
        if command_start && !is_env_assignment(bare) {
            // A reserved word (`if mysql …`, `then curl …`) opens a command
            // without being one; the program is the word after it.
            if SHELL_KEYWORDS.contains(&bare) {
                i += 1;
                continue;
            }
            // `exec mysql …`, `sudo -E mysql …`: a wrapper runs the next word;
            // its own flags (without values) are skipped too.
            if WRAPPERS.contains(&basename(bare)) {
                wrapper = basename(bare);
                wrapped = true;
                i += 1;
                continue;
            }
            if wrapped && bare.starts_with('-') && bare.len() > 1 {
                i += if wrapper_flag_takes_value(wrapper, bare) {
                    2
                } else {
                    1
                };
                continue;
            }
            wrapped = false;
            program = basename(bare);
            command_start = false;
        }
        // Assignments and options are matched on the unquoted word
        // (`'-pSecret'` reaches the program as `-pSecret`); `inner` maps a
        // range back into `arg` and keeps a closing quote out of it.
        let off = (arg.len() - bare.len()).min(1);
        let inner = |at: usize| (i, off + at..off + bare.len());
        for r in url_passwords(arg) {
            findings.push((i, r));
        }
        if let Some(at) = assignment_value(bare) {
            findings.push(inner(at));
        } else if let Some(at) = authorization_value(bare) {
            findings.push(inner(at));
        } else if is_header_name(bare) {
            // A header split into words (a joined line, an unquoted script):
            // `Authorization: Bearer <v>`; keep a scheme word, take the next.
            // Empty words come from runs of spaces in a joined line.
            let word = |from: usize| (from..args.len()).find(|&k| !args[k].is_empty());
            let mut v = word(i + 1);
            if let Some(k) = v.filter(|&k| is_scheme(args[k])) {
                if let Some(n) = word(k + 1).filter(|&n| !boundary(args[n])) {
                    v = Some(n);
                }
            }
            if let Some(v) = v.filter(|&v| !boundary(args[v])) {
                findings.push((v, 0..args[v].len()));
                i = v + 1;
                continue;
            }
        }
        let mysql = MYSQL_FAMILY.contains(&program);
        if options_done {
        } else if bare == "--" && !command_start {
            options_done = true;
        } else if (mysql || program == "sshpass") && bare.starts_with("-p") && bare.len() > 2 {
            findings.push(inner(2));
        } else if program == "sshpass" && arg == "-p" {
            if let Some(next) = args.get(i + 1).filter(|n| !boundary(n)) {
                findings.push((i + 1, 0..next.len()));
                i += 2;
                continue;
            }
        } else if let Some((letter, at)) = (program == "curl")
            .then(|| curl_value_option(bare))
            .flatten()
        {
            // `-u user:pass`, `-uuser:pass`, `-su user:pass`, `-sHAuthorization: …`
            let rest = &bare[at + 1..];
            if letter == 'H' {
                if let Some(v) = authorization_value(rest) {
                    findings.push(inner(at + 1 + v));
                }
            } else if !rest.is_empty() {
                if let Some(v) = after_colon(rest) {
                    findings.push(inner(at + 1 + v));
                }
            } else if let Some(v) = args
                .get(i + 1)
                .filter(|n| !boundary(n))
                .and_then(|n| after_colon(n))
            {
                findings.push((i + 1, v..args[i + 1].len()));
                i += 2;
                continue;
            }
        } else if program == "curl" && matches!(bare, "--user" | "--proxy-user") {
            if let Some(at) = args
                .get(i + 1)
                .filter(|n| !boundary(n))
                .and_then(|n| after_colon(n))
            {
                findings.push((i + 1, at..args[i + 1].len()));
                i += 2;
                continue;
            }
        } else if let Some((name, value_at)) = option_name(bare) {
            // `--from-literal=password=<v>`: an assignment as the value.
            if let Some(v) = value_at.and_then(|at| assignment_value(&bare[at..]).map(|v| at + v)) {
                findings.push(inner(v));
            } else if is_credential_option(name, bare.starts_with("--")) {
                match value_at {
                    Some(at) if at < bare.len() => findings.push(inner(at)),
                    Some(_) => {}
                    None => {
                        if let Some(next) = args.get(i + 1).filter(|n| {
                            !boundary(n) && (!n.starts_with('-') || requires_value(program, bare))
                        }) {
                            findings.push((i + 1, 0..next.len()));
                            i += 2;
                            continue;
                        }
                    }
                }
            }
        }
        i += 1;
    }
}

/// Bodies of the command substitutions `$(…)` and `` `…` `` in one shell
/// word, outermost only. Text in single quotes is literal and skipped.
fn substitutions(word: &str) -> Vec<Range<usize>> {
    let b = word.as_bytes();
    let mut out = Vec::new();
    let (mut i, mut single, mut double) = (0, false, false);
    while i < b.len() {
        match b[i] {
            b'\\' if !single => i += 1,
            // An apostrophe inside double quotes is literal.
            b'\'' if !double => single = !single,
            b'"' if !single => double = !double,
            b'$' if !single && b.get(i + 1) == Some(&b'(') => {
                let mut depth = 1;
                let mut j = i + 2;
                while j < b.len() && depth > 0 {
                    match b[j] {
                        b'(' => depth += 1,
                        b')' => depth -= 1,
                        _ => {}
                    }
                    j += 1;
                }
                let end = if depth == 0 { j - 1 } else { b.len() };
                out.push(i + 2..end);
                i = j;
                continue;
            }
            b'`' if !single => {
                let end = word[i + 1..].find('`').map_or(b.len(), |e| i + 1 + e);
                out.push(i + 1..end);
                i = end + 1;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    out
}

/// A command boundary word of a shell script (`shell_words` emits these).
fn is_separator(word: &str) -> bool {
    matches!(word, ";" | "\n" | "|" | "||" | "&" | "&&" | "(" | ")" | "`")
}

fn unquote(arg: &str) -> &str {
    for q in ['\'', '"'] {
        if let Some(inner) = arg.strip_prefix(q).and_then(|a| a.strip_suffix(q)) {
            return inner;
        }
    }
    arg
}

/// Split a shell script into words; quotes and backslash escapes keep
/// whitespace inside a word and stay part of it. `;`, newline, `|`, `&` and
/// the subshell parentheses and backticks outside quotes are words of their
/// own.
fn shell_words(script: &str) -> Vec<Range<usize>> {
    let mut words = Vec::new();
    let mut start: Option<usize> = None;
    let mut quote: Option<char> = None;
    let mut chars = script.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            } else if c == '\\' && q == '"' {
                chars.next();
            }
            continue;
        }
        match c {
            '\\' => {
                start.get_or_insert(at);
                chars.next();
            }
            '\'' | '"' => {
                quote = Some(c);
                start.get_or_insert(at);
            }
            ';' | '\n' | '|' | '&' | '(' | ')' | '`' => {
                if let Some(s) = start.take() {
                    words.push(s..at);
                }
                let end = match chars.peek() {
                    Some(&(n, next)) if next == c && matches!(c, '|' | '&') => {
                        chars.next();
                        n + 1
                    }
                    _ => at + 1,
                };
                words.push(at..end);
            }
            c if c.is_whitespace() => {
                if let Some(s) = start.take() {
                    words.push(s..at);
                }
            }
            _ => {
                start.get_or_insert(at);
            }
        }
    }
    if let Some(s) = start {
        words.push(s..script.len());
    }
    words
}

/// Ranges to redact in a shell script (the argument of `sh -c`).
fn scan_script(script: &str) -> Vec<Range<usize>> {
    scan_script_nested(script, 0)
}

/// Command substitutions nest at most this deep before the rest of a word
/// is left to the outer scan.
const MAX_SUBSTITUTION_DEPTH: usize = 4;

fn scan_script_nested(script: &str, depth: usize) -> Vec<Range<usize>> {
    let words = shell_words(script);
    // A double-quoted word stays one word, but `$(…)` and `` `…` `` inside it
    // still run as commands: scan their bodies as scripts of their own.
    let mut nested = Vec::new();
    if depth < MAX_SUBSTITUTION_DEPTH {
        for w in &words {
            for body in substitutions(&script[w.clone()]) {
                let base = w.start + body.start;
                nested.extend(
                    scan_script_nested(&script[base..w.start + body.end], depth + 1)
                        .into_iter()
                        .map(|r| base + r.start..base + r.end),
                );
            }
        }
    }
    let texts: Vec<&str> = words.iter().map(|r| &script[r.clone()]).collect();
    // `sh -c 'mysql -p…'` inside a script: the quoted operand is a script too.
    if depth < MAX_SUBSTITUTION_DEPTH {
        for k in 0..texts.len().saturating_sub(2) {
            let flag = unquote(texts[k + 1]);
            let is_c_group = flag.len() > 1
                && flag.starts_with('-')
                && !flag.starts_with("--")
                && flag[1..].bytes().all(|b| b.is_ascii_alphabetic())
                && flag[1..].contains('c');
            if !(SHELLS.contains(&basename(unquote(texts[k]))) && is_c_group) {
                continue;
            }
            let operand = texts[k + 2];
            let inner = unquote(operand);
            let base = words[k + 2].start + (operand.len() - inner.len()).min(1);
            nested.extend(
                scan_script_nested(inner, depth + 1)
                    .into_iter()
                    .map(|r| base + r.start..base + r.end),
            );
        }
    }
    let mut findings = Vec::new();
    scan(&texts, true, &mut findings);
    findings
        .into_iter()
        .map(|(i, r)| {
            let word = texts[i];
            let (mut start, mut end) = (r.start, r.end);
            // Keep the quotes around a quoted value: `'v'` becomes `'MARKER'`.
            if end == word.len() && end > start + 1 {
                let last = word.as_bytes()[end - 1];
                if last == b'\'' || last == b'"' {
                    let opened = word[..end - 1].bytes().filter(|&b| b == last).count() % 2 == 1;
                    if opened {
                        end -= 1;
                        if word.as_bytes()[start] == last && end > start + 1 {
                            start += 1;
                        }
                    }
                }
            }
            words[i].start + start..words[i].start + end
        })
        .chain(nested)
        .collect()
}

fn replace(text: &str, mut ranges: Vec<Range<usize>>) -> Cow<'_, str> {
    if ranges.is_empty() {
        return Cow::Borrowed(text);
    }
    ranges.sort_by_key(|r| (r.start, std::cmp::Reverse(r.end)));
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    for r in ranges {
        if r.start < copied || r.start >= r.end {
            continue;
        }
        out.push_str(&text[copied..r.start]);
        out.push_str(MARKER);
        copied = r.end;
    }
    out.push_str(&text[copied..]);
    Cow::Owned(out)
}

fn may_hold_secret(arg: &str) -> bool {
    let bytes = arg.as_bytes();
    HINTS
        .iter()
        .any(|h| bytes.windows(h.len()).any(|w| w.eq_ignore_ascii_case(h)))
}

/// `args` with credential values replaced by [`MARKER`]; each element is
/// borrowed when nothing in it matched. The vector keeps its length, so the
/// argument boundaries stay as the program received them.
pub fn args<'a>(args: &[&'a str]) -> Vec<Cow<'a, str>> {
    let mut out = credential_args(args);
    // `pwsh -Command "$Password = 'x'"`, also behind a shell
    // (`bash -c "pwsh -c '…'"`): PowerShell syntax in every argument.
    if args
        .iter()
        .any(|a| crate::redact_ps::mentions_powershell(a))
    {
        for arg in &mut out {
            if let Cow::Owned(clean) = crate::redact_ps::redact(arg) {
                *arg = Cow::Owned(clean);
            }
        }
    }
    // Base64 blobs whose decoded text holds a credential, all arguments
    // sharing one work budget.
    // Blobs that cannot be checked are kept: the command line is the only
    // copy of the evidence, and padding must not erase it.
    let mut budget = crate::redact_blob::WORK_BUDGET;
    for arg in &mut out {
        if let Cow::Owned(clean) =
            crate::redact_blob::mask(arg, &mut budget, crate::redact_blob::Unchecked::Keep)
        {
            *arg = Cow::Owned(clean);
        }
    }
    out
}

fn credential_args<'a>(args: &[&'a str]) -> Vec<Cow<'a, str>> {
    let mut out: Vec<Cow<'a, str>> = args.iter().map(|a| Cow::Borrowed(*a)).collect();
    if !args.iter().any(|a| may_hold_secret(a)) {
        return out;
    }
    let mut findings = Vec::new();
    scan(args, false, &mut findings);
    let mut per_arg: Vec<Vec<Range<usize>>> = vec![Vec::new(); args.len()];
    for (i, r) in findings {
        per_arg[i].push(r);
    }
    // `sh -c '<script>'`: the script is one argument holding commands.
    // `env sh -c …`, `sudo -u x bash -c …`: the shell may sit behind wrappers.
    let prog = program_index(args);
    let shell = prog.is_some_and(|p| SHELLS.contains(&basename(args[p])));
    if let (true, Some(prog)) = (shell, prog) {
        // `-c` may sit anywhere in an option group (`-ce`, `-ec`); the script
        // is the first operand after the options, skipping `-o name` values.
        if let Some(c) = args.iter().skip(prog + 1).position(|a| {
            a.len() > 1
                && a.starts_with('-')
                && !a.starts_with("--")
                && a[1..].bytes().all(|b| b.is_ascii_alphabetic())
                && a[1..].contains('c')
        }) {
            let mut at = prog + 1 + c + 1;
            while let Some(a) = args.get(at) {
                if *a == "-o" || *a == "+o" {
                    at += 2;
                } else if (a.starts_with('-') || a.starts_with('+')) && a.len() > 1 && *a != "--" {
                    at += 1;
                } else {
                    if *a == "--" {
                        at += 1;
                    }
                    break;
                }
            }
            if let Some(script) = args.get(at) {
                // Read as a script, not as one word: a leading assignment
                // would otherwise swallow every command after it.
                per_arg[at] = scan_script(script);
            }
        }
    }
    // `python3 -c '<code>'`, `perl -e '<code>'`: the operand is source code,
    // not shell words; an assignment in it (`token=0; print(1)`) is code.
    let mut inline_source = None;
    if let (false, Some(prog)) = (shell, prog) {
        let name = basename(args[prog]);
        if ["python", "perl", "ruby", "node", "php"]
            .iter()
            .any(|i| name.starts_with(i))
        {
            if let Some(f) = args
                .iter()
                .skip(prog + 1)
                .position(|a| matches!(*a, "-c" | "-e" | "-E" | "-r"))
            {
                let at = prog + 1 + f + 1;
                if at < args.len() {
                    per_arg[at].clear();
                    inline_source = Some(at);
                }
            }
        }
    }
    for (i, ranges) in per_arg.into_iter().enumerate() {
        if let Cow::Owned(clean) = replace(args[i], ranges) {
            out[i] = Cow::Owned(clean);
        }
    }
    if let Some(at) = inline_source {
        out[at] = source(args[at]);
    }
    out
}

/// Inline source of a non-shell interpreter (`python3 -c`, `perl -e`, …):
/// no shell syntax applies, so only language-neutral credentials are
/// redacted: URL userinfo passwords and `Authorization:` header values.
/// Option-like text in string literals stays as it is.
pub fn source(text: &str) -> Cow<'_, str> {
    if !may_hold_secret(text) {
        return Cow::Borrowed(text);
    }
    let mut ranges = Vec::new();
    let mut at = 0;
    for part in text.split(['"', '\'', '`', '\n']) {
        // Byte offsets come from the separators themselves: whitespace may
        // be wider than one byte (U+00A0, U+3000).
        let mut word_at = 0;
        for (sep_at, sep) in part
            .match_indices(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | ',' | ';'))
            .chain(std::iter::once((part.len(), "")))
        {
            for r in url_passwords(&part[word_at..sep_at]) {
                ranges.push(at + word_at + r.start..at + word_at + r.end);
            }
            word_at = sep_at + sep.len();
        }
        let lower = part.to_ascii_lowercase();
        if let Some(h) = lower.find("authorization:") {
            let h = lower[..h].strip_suffix("proxy-").map_or(h, str::len);
            if let Some(v) = authorization_value(&part[h..]) {
                ranges.push(at + h + v..at + part.len());
            }
        }
        at += part.len() + 1;
    }
    replace(text, ranges)
}

/// A shell script (an inline `-c` program, a decoded payload), with the
/// credentials of the commands in it replaced.
pub fn script(text: &str) -> Cow<'_, str> {
    if !may_hold_secret(text) {
        return Cow::Borrowed(text);
    }
    replace(text, scan_script(text))
}

/// A command line already joined with single spaces (no argument boundaries
/// known), redacted as if each space separated an argument.
pub fn joined(cmdline: &str) -> Cow<'_, str> {
    let parts: Vec<&str> = cmdline.split(' ').collect();
    let clean = args(&parts);
    let mut line = if clean.iter().all(|c| matches!(c, Cow::Borrowed(_))) {
        Cow::Borrowed(cmdline)
    } else {
        Cow::Owned(clean.join(" "))
    };
    // PowerShell statements span spaces (`$Password = 'x'`): read them on
    // the whole line, not per fragment.
    if crate::redact_ps::mentions_powershell(cmdline) {
        if let Cow::Owned(clean) = crate::redact_ps::redact(&line) {
            line = Cow::Owned(clean);
        }
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    // Synthetic placeholder values only.
    const S: &str = "Syn7hetic-Value";

    fn red(argv: &[&str]) -> Vec<String> {
        args(argv).into_iter().map(Cow::into_owned).collect()
    }

    fn line(argv: &[&str]) -> String {
        red(argv).join(" ")
    }

    #[test]
    fn credential_options_lose_only_their_value() {
        let cases: &[(&[&str], &str)] = &[
            (
                &["app", "--password", S, "-v"],
                "app --password ***redacted*** -v",
            ),
            (
                &["app", &format!("--password={S}")],
                "app --password=***redacted***",
            ),
            (
                &["app", "--db-password", S],
                "app --db-password ***redacted***",
            ),
            (
                &["app", "--client_secret", S],
                "app --client_secret ***redacted***",
            ),
            (
                &["gh", "--github-token", S],
                "gh --github-token ***redacted***",
            ),
            (&["app", "--api-key", S], "app --api-key ***redacted***"),
            (
                &[
                    "kubectl",
                    "create",
                    "secret",
                    "generic",
                    "x",
                    &format!("--from-literal=password={S}"),
                ],
                "kubectl create secret generic x --from-literal=password=***redacted***",
            ),
            (
                &["env", &format!("AWS_SECRET_ACCESS_KEY={S}"), "aws"],
                "env AWS_SECRET_ACCESS_KEY=***redacted*** aws",
            ),
            (
                &["openssl", "enc", "-pass", &format!("pass:{S}")],
                "openssl enc -pass ***redacted***",
            ),
            (
                &["wget", &format!("--http-password={S}"), "u"],
                "wget --http-password=***redacted*** u",
            ),
        ];
        for (argv, expected) in cases {
            assert_eq!(line(argv), *expected, "{argv:?}");
        }
    }

    #[test]
    fn flags_without_a_value_and_lookalikes_are_kept() {
        for argv in [
            &["psql", "--no-password", "-h", "db"][..],
            &["app", "--token-file", "/etc/app/token"],
            &["app", "--password", "-v"],
            &["app", "--password="],
            &[
                "aws",
                "secretsmanager",
                "get-secret-value",
                "--secret-id",
                "prod/db",
            ],
            &["ls", "-la", "/etc/passwd"],
            &["grep", "-r", "password", "."],
            &["cat", "/proc/self/environ"],
            &["mysql", "-p", "db"],
            &["ssh", "-p", "2222", "host"],
            &["git", "clone", "https://github.com/org/repo.git"],
        ] {
            assert_eq!(red(argv), argv, "{argv:?}");
        }
    }

    #[test]
    fn mysql_and_sshpass_passwords_are_replaced() {
        assert_eq!(
            line(&["/usr/bin/mysql", "-u", "root", &format!("-p{S}"), "db"]),
            "/usr/bin/mysql -u root -p***redacted*** db"
        );
        assert_eq!(
            line(&["mysqldump", &format!("-p{S}"), "db"]),
            "mysqldump -p***redacted*** db"
        );
        assert_eq!(
            line(&["sshpass", "-p", S, "ssh", "host"]),
            "sshpass -p ***redacted*** ssh host"
        );
        // Other programs keep `-p<value>` (a port, a path, a pid).
        assert_eq!(line(&["ps", "-p1234"]), "ps -p1234");
    }

    #[test]
    fn userinfo_curl_user_assignments_and_headers() {
        assert_eq!(
            line(&["curl", "-u", &format!("admin:{S}"), "https://h/"]),
            "curl -u admin:***redacted*** https://h/"
        );
        assert_eq!(
            line(&[
                "git",
                "clone",
                &format!("https://deploy:{S}@git.example/r.git")
            ]),
            "git clone https://deploy:***redacted***@git.example/r.git"
        );
        assert_eq!(
            line(&["env", &format!("PGPASSWORD={S}"), "psql"]),
            "env PGPASSWORD=***redacted*** psql"
        );
        assert_eq!(
            line(&[
                "curl",
                "-H",
                &format!("Authorization: Bearer {S}"),
                "https://h/"
            ]),
            "curl -H Authorization: Bearer ***redacted*** https://h/"
        );
        assert_eq!(
            line(&["curl", "-H", &format!("X-Api-Key: {S}"), "https://h/"]),
            "curl -H X-Api-Key: ***redacted*** https://h/"
        );
        // A user name alone has nothing to hide.
        assert_eq!(
            line(&["curl", "-u", "admin", "https://h/"]),
            "curl -u admin https://h/"
        );
        assert_eq!(line(&["export", "PATH=/usr/bin"]), "export PATH=/usr/bin");
    }

    #[test]
    fn shell_scripts_are_scanned_inside_their_argument() {
        let script = format!("mysql -uroot -p{S} db < x.sql && curl -u a:{S} https://h/");
        assert_eq!(
            red(&["/bin/sh", "-c", &script])[2],
            "mysql -uroot -p***redacted*** db < x.sql && curl -u a:***redacted*** https://h/"
        );
        let script = format!("PGPASSWORD='{S}' psql -h db; echo done");
        assert_eq!(
            red(&["bash", "-lc", &script])[2],
            "PGPASSWORD='***redacted***' psql -h db; echo done"
        );
        // A plain script keeps every byte.
        let plain = "for f in *.log; do gzip \"$f\"; done";
        assert_eq!(red(&["sh", "-c", plain])[2], plain);
    }

    #[test]
    fn joined_lines_are_redacted_word_by_word() {
        let input = format!("mysql -uroot -p{S} db");
        assert_eq!(joined(&input), "mysql -uroot -p***redacted*** db");
        assert!(matches!(joined("ls -la /tmp"), Cow::Borrowed(_)));
    }

    #[test]
    fn scripts_are_redacted_command_by_command() {
        let decoded = format!("curl -s -H 'Authorization: Bearer {S}' https://h/x | sh");
        assert_eq!(
            script(&decoded),
            "curl -s -H 'Authorization: Bearer ***redacted***' https://h/x | sh"
        );
        assert!(matches!(script("id; uname -a"), Cow::Borrowed(_)));
    }

    #[test]
    fn untouched_arguments_stay_borrowed() {
        let out = args(&["curl", "-u", "a:b", "https://h/"]);
        assert!(matches!(out[0], Cow::Borrowed(_)));
        assert!(matches!(out[2], Cow::Owned(_)));
        assert!(args(&["ls", "-l"])
            .iter()
            .all(|c| matches!(c, Cow::Borrowed(_))));
    }

    #[test]
    fn curl_user_without_other_hints_is_redacted() {
        let out = args(&["curl", "-u", "admin:Syn7hetic", "localhost"]);
        assert!(!out[2].contains("Syn7hetic"), "{out:?}");
        assert!(out[2].starts_with("admin:"));
    }

    #[test]
    fn curl_attached_user_is_redacted() {
        let out = args(&["curl", "-uadmin:Syn7hetic", "https://h/"]);
        assert!(!out[1].contains("Syn7hetic"), "{out:?}");
        assert!(out[1].starts_with("-uadmin:"));
        let out = args(&["curl", "-Uproxy:Syn7hetic", "https://h/"]);
        assert!(!out[1].contains("Syn7hetic"), "{out:?}");
    }

    #[test]
    fn dash_leading_value_of_a_required_option_is_redacted() {
        let out = args(&["wget", "--password", "-Syn7hetic", "https://h/"]);
        assert_eq!(out[2], "***redacted***");
        // A valueless flag keeps the next option.
        assert_eq!(args(&["psql", "--password", "-h", "db"])[2], "-h");
    }

    #[test]
    fn curl_grouped_short_options_are_redacted() {
        let out = args(&["curl", "-su", "admin:Syn7hetic", "https://h/"]);
        assert_eq!(out[2], "admin:***redacted***");
        let out = args(&["curl", "-sHAuthorization: Bearer Syn7hetic", "h"]);
        assert!(!out[1].contains("Syn7hetic"), "{out:?}");
        assert_eq!(
            args(&["curl", "-suadmin:Syn7hetic"])[1],
            "-suadmin:***redacted***"
        );
        // A value-taking option first: `-o` takes `u…` as its file name.
        assert_eq!(args(&["curl", "-ou:x", "h"])[1], "-ou:x");
    }

    #[test]
    fn source_redacts_only_language_neutral_credentials() {
        let code = "print('--password=example'); u = 'https://app:Syn7hetic@h/x'";
        assert_eq!(
            source(code),
            "print('--password=example'); u = 'https://app:***redacted***@h/x'"
        );
        let code = "fetch(u, {headers: {'Authorization': 'Bearer Syn7hetic'}})";
        assert_eq!(
            source(code),
            code,
            "split header name and value are not one header line"
        );
        let code = "h = {'x': 'Authorization: Bearer Syn7hetic'}";
        assert_eq!(
            source(code),
            "h = {'x': 'Authorization: Bearer ***redacted***'}"
        );
    }

    #[test]
    fn subshells_and_substitutions_are_scanned() {
        for s in [
            "(mysql -pSyn7hetic db)",
            "echo $(mysql -pSyn7hetic -e 'select 1')",
        ] {
            let out = script(s);
            assert!(!out.contains("Syn7hetic"), "{s} -> {out}");
        }
    }

    #[test]
    fn no_options_after_the_option_terminator() {
        let argv = ["grep", "--", "--password", "report.sql"];
        assert_eq!(args(&argv)[3], "report.sql");
        assert_eq!(
            script("grep -- -pfoo x; mysql -pSyn7hetic db"),
            "grep -- -pfoo x; mysql -p***redacted*** db"
        );
    }

    #[test]
    fn separators_in_an_argument_vector_are_data() {
        let argv = ["printf", "%s", ";", "mysql", "-pnot-a-password"];
        assert_eq!(args(&argv)[4], "-pnot-a-password");
        // Quoted in a script, `;` is data as well.
        assert_eq!(
            script("printf %s ';' mysql -pnotsecret"),
            "printf %s ';' mysql -pnotsecret"
        );
    }

    #[test]
    fn curl_attached_authorization_header_is_redacted() {
        let out = args(&["curl", "-HAuthorization: Bearer Syn7hetic", "localhost"]);
        assert!(!out[1].contains("Syn7hetic"), "{out:?}");
        assert!(out[1].starts_with("-HAuthorization: Bearer "), "{out:?}");
    }

    #[test]
    fn separators_are_never_option_values() {
        let s = "psql --password; curl -u admin:Syn7hetic https://h/";
        let out = script(s);
        assert!(!out.contains("Syn7hetic"), "{out}");
        assert!(out.starts_with("psql --password; curl -u admin:"), "{out}");
    }

    #[test]
    fn quoted_assignments_are_redacted() {
        for s in [
            "env 'PGPASSWORD=Syn7hetic' psql",
            "env \"PGPASSWORD=Syn7hetic\" psql",
        ] {
            let out = script(s);
            assert!(!out.contains("Syn7hetic"), "{s} -> {out}");
            assert_eq!(out.matches(['\'', '"']).count(), 2, "{out}");
        }
    }

    #[test]
    fn commands_after_shell_keywords_are_scanned() {
        for s in [
            "if mysql -pSyn7hetic db; then echo ok; fi",
            "true; then sshpass -pSyn7hetic ssh h",
            "while mysql -pSyn7hetic -e 'select 1'; do sleep 1; done",
            "! mysql -pSyn7hetic db",
        ] {
            let out = script(s);
            assert!(!out.contains("Syn7hetic"), "{s} -> {out}");
        }
    }

    #[test]
    fn shell_option_groups_with_c_anywhere_find_the_script() {
        for argv in [
            &["bash", "-ce", "mysql -pSyn7hetic db"][..],
            &["bash", "-ec", "mysql -pSyn7hetic db"],
            &["sh", "-c", "-e", "mysql -pSyn7hetic db"],
            &["bash", "-c", "-o", "pipefail", "mysql -pSyn7hetic db"],
            &["bash", "-xc", "--", "mysql -pSyn7hetic db"],
        ] {
            let out = args(argv);
            assert!(
                out.iter().all(|a| !a.contains("Syn7hetic")),
                "{argv:?} -> {out:?}"
            );
        }
        // A shell without -c keeps its file operand untouched.
        let out = args(&["bash", "-e", "deploy.sh"]);
        assert_eq!(out[2], "deploy.sh");
    }

    #[test]
    fn escaped_whitespace_stays_in_the_word() {
        for s in [
            "mysql -pSyn7hetic\\ Value db",
            "tool --password=\"Syn7hetic \\\" Value\" run",
        ] {
            let out = script(s);
            assert!(
                !out.contains("Syn7hetic") && !out.contains("Value"),
                "{s} -> {out}"
            );
        }
    }

    #[test]
    fn quoted_credential_options_in_scripts_are_redacted() {
        for s in [
            "mysql '-pSyn7hetic' db",
            "mysql \"-pSyn7hetic\" db",
            "tool '--password=Syn7hetic' run",
            "curl '-uadmin:Syn7hetic' https://h/",
        ] {
            let out = script(s);
            assert!(!out.contains("Syn7hetic"), "{s} -> {out}");
            assert_eq!(out.matches('\'').count(), s.matches('\'').count(), "{out}");
        }
    }

    #[test]
    fn newlines_separate_script_commands() {
        let out = script("echo ready\nmysql -pSyn7hetic db");
        assert!(!out.contains("Syn7hetic"), "{out}");
        assert!(out.starts_with("echo ready\nmysql -p"));
    }

    #[test]
    fn source_offsets_survive_multibyte_whitespace() {
        let text = "x =\u{3000}\u{a0}'https://u:Syn7hetic@h/' # \u{3000}ok";
        let out = source(text);
        assert!(!out.contains("Syn7hetic"), "{out}");
        assert!(out.contains("https://u:"), "{out}");
        assert!(out.ends_with("@h/' # \u{3000}ok"), "{out}");
    }

    #[test]
    fn command_substitution_in_double_quotes_is_scanned() {
        let out = args(&[
            "sh",
            "-c",
            "echo \"$(mysql -pSyn7hetic db)\" `curl -u u:Syn7hetic h`",
        ]);
        assert!(!out.join(" ").contains("Syn7hetic"), "{out:?}");
        let lit = args(&["sh", "-c", "echo '$(not run)' done"]);
        assert_eq!(lit[2], "echo '$(not run)' done");
    }

    #[test]
    fn apostrophe_in_double_quotes_keeps_substitution_scanned() {
        let out = args(&["sh", "-c", "echo \"it's $(mysql -pSyn7hetic db)\""]);
        assert!(!out.join(" ").contains("Syn7hetic"), "{out:?}");
    }

    #[test]
    fn every_url_in_inline_source_is_redacted() {
        let out = source("a=\"https://public/\"; b=\"https://u:Syn7hetic@h/\"");
        assert!(!out.contains("Syn7hetic"), "{out}");
        assert!(out.contains("https://public/"), "{out}");
    }

    #[test]
    fn leading_plain_assignments_do_not_hide_the_program() {
        let out = script("MYSQL_HOST=db mysql -pSyn7hetic db");
        assert!(!out.contains("Syn7hetic"), "{out}");
        assert!(out.contains("MYSQL_HOST=db"));
    }

    #[test]
    fn shell_scripts_behind_wrappers_are_scanned() {
        for argv in [
            vec!["env", "sh", "-c", "mysql -pSyn7hetic db"],
            vec!["env", "A=1", "bash", "-c", "mysql -pSyn7hetic db"],
            vec!["sudo", "-u", "root", "sh", "-ec", "mysql -pSyn7hetic db"],
            vec!["nice", "-n", "5", "/bin/sh", "-c", "mysql -pSyn7hetic db"],
        ] {
            let out = args(&argv).join(" ");
            assert!(!out.contains("Syn7hetic"), "{out}");
            assert!(out.contains("mysql -p"), "{out}");
        }
        // A wrapper running a non-shell keeps its `-c` operand.
        let out = args(&["env", "python3", "-c", "print('-pkeep')"]).join(" ");
        assert!(out.contains("-c print('-pkeep')"), "{out}");
    }

    #[test]
    fn nested_shell_scripts_are_scanned() {
        for argv in [
            vec!["sh", "-c", "sh -c 'mysql -pSyn7hetic db'"],
            vec!["bash", "-c", "echo ok; bash -ec \"mysql -pSyn7hetic db\""],
            vec!["sh", "-c", "sh -c 'sh -c \"mysql -pSyn7hetic db\"'"],
        ] {
            let out = args(&argv).join(" ");
            assert!(!out.contains("Syn7hetic"), "{out}");
            assert!(out.contains("mysql -p"), "{out}");
        }
        // Plain words after a nested `sh -c` stay as they are.
        let out = args(&["sh", "-c", "sh -c 'echo keep-c'"]).join(" ");
        assert_eq!(out, "sh -c sh -c 'echo keep-c'");
    }

    #[test]
    fn interpreter_inline_code_is_read_as_source() {
        let code = "token=0; print(123)";
        assert_eq!(args(&["python3", "-c", code])[2], code);
        assert_eq!(args(&["perl", "-e", code])[2], code);
        // Language-neutral credentials in the source are still redacted.
        let out = args(&["python3", "-c", "u='https://u:Syn7hetic@h/'"]).join(" ");
        assert!(!out.contains("Syn7hetic"), "{out}");
        // Other arguments of the interpreter keep the argv rules.
        let out = args(&["python3", "app.py", "--password=Syn7hetic"]).join(" ");
        assert!(!out.contains("Syn7hetic"), "{out}");
    }

    /// Adversarial inputs: the secret never survives, nothing panics.
    #[test]
    fn adversarial_inputs_never_leak_the_value() {
        let argvs: Vec<Vec<String>> = vec![
            vec!["mysql".into(), format!("-p{S}")],
            vec![
                "curl".into(),
                "-H".into(),
                format!("Authorization: Bearer {S}"),
            ],
            vec!["sudo".into(), "-E".into(), "mysql".into(), format!("-p{S}")],
            vec!["/opt/x/bin/mariadb".into(), format!("-p{S}")],
            vec!["app".into(), format!("--PASSWORD={S}")],
            vec!["app".into(), format!("--Db_Password={S}")],
            vec!["app".into(), "--token".into(), S.into()],
            vec!["curl".into(), "-H".into(), format!("Authorization: {S}")],
            vec![
                "git".into(),
                "clone".into(),
                format!("https://u:{S}@h/r.git"),
            ],
            vec!["x".into(), format!("a=https://u:{S}@h/,https://v:{S}@g/")],
            vec!["env".into(), format!("MYSQL_PWD_TOKEN={S}"), "x".into()],
            vec!["curl".into(), "-sSfu".into(), format!("me:{S}"), "h".into()],
            vec![
                "curl".into(),
                "-H".into(),
                format!("authorization:   Bearer {S}"),
            ],
            vec![
                "curl".into(),
                "--header".into(),
                format!("X-Api-Token: {S}"),
            ],
            vec!["sh".into(), "-c".into(), format!("mysql -p{S} db")],
            vec![
                "bash".into(),
                "-ec".into(),
                format!("x=1; PGPASSWORD={S} psql"),
            ],
            vec!["sh".into(), "-c".into(), format!("echo `mysql -p{S}`")],
            vec![
                "sh".into(),
                "-c".into(),
                format!("a && (curl -u u:{S} h) | b"),
            ],
            vec![
                "sh".into(),
                "-c".into(),
                format!("if true; then sshpass -p {S} ssh h; fi"),
            ],
            vec!["sh".into(), "-c".into(), format!("mysql -p'{S}' db")],
            vec!["sh".into(), "-c".into(), format!("app --password \"{S}\"")],
        ];
        for argv in &argvs {
            let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
            let out = line(&refs);
            assert!(!out.contains(S), "{argv:?} -> {out}");
            // Joined, argument boundaries are lost; scripts then read as argv.
            if argv[0] != "sh" && argv[0] != "bash" {
                assert!(!joined(&argv.join(" ")).contains(S), "joined {argv:?}");
            }
        }
        for text in [
            format!("mysql -p{S}\nls"),
            format!("echo \"$(echo \"$(mysql -p{S})\")\""),
            format!("PASSWORD={S} ./run"),
            format!("exec mysql -p{S} db"),
            format!("sudo -u admin nice -n 10 mysql -p{S} db"),
            format!("sudo -E nohup /usr/bin/mysql -p{S} db"),
            format!("curl -H Authorization: Bearer {S} h"),
        ] {
            assert!(!script(&text).contains(S), "{text}");
        }
        // Malformed shell must not panic and must not leak.
        for text in [
            "'unterminated --password x".to_string(),
            "\"$(((((".to_string(),
            "`".to_string(),
            "\\".to_string(),
            format!("{}mysql -p{S}", "$(".repeat(64)),
            "--password".to_string(),
            "a\u{00a0}--password\u{3000}x é".to_string(),
        ] {
            let _ = script(&text);
            let _ = source(&text);
            let _ = joined(&text);
        }
        assert!(!script(&format!("{}mysql -p{S}", "$(".repeat(64))).contains(S));
        // An all-letters credential is no auth scheme.
        assert_eq!(
            joined("curl -H Authorization: Synthetic h"),
            "curl -H Authorization: ***redacted*** h"
        );
    }

    fn b64(bytes: &[u8]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    #[test]
    fn cmd_line_blob_holding_a_credential_is_masked() {
        // TRAPD-Agent#423.
        let blob = b64(format!("curl -u admin:{S} https://h/x").as_bytes());
        let script = format!("echo {blob} | base64 -d | sh");
        let out = red(&["bash", "-c", &script]);
        let clean = b64(format!("curl -u admin:{MARKER} https://h/x").as_bytes());
        assert_eq!(out[2], format!("echo {clean} | base64 -d | sh"));
        let line = format!("bash -c echo {blob}|base64 -d|sh");
        let out = joined(&line);
        assert!(!out.contains(&blob), "{out}");
    }

    #[test]
    fn cmd_line_harmless_blob_and_hash_stay() {
        let blob = b64(b"uname -a; id; ls -la /tmp");
        let hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let script = format!("echo {blob} | base64 -d | sh; echo {hash}");
        let argv = ["sh", "-c", &script];
        assert_eq!(red(&argv), argv.map(String::from).to_vec());
    }

    #[test]
    fn pwsh_command_credentials_are_redacted() {
        let out = red(&[
            "/usr/bin/pwsh",
            "-NoProfile",
            "-Command",
            &format!("$Password = '{S}'; $p = ConvertTo-SecureString '{S}' -AsPlainText -Force; iwr https://h -Headers @{{Authorization='Bearer {S}'}}"),
        ]);
        assert!(!out[3].contains(S), "{}", out[3]);
        assert!(
            out[3].contains("$Password = '") && out[3].contains("Bearer "),
            "{}",
            out[3]
        );
        // Not PowerShell: an assignment in Python source stays.
        let argv = ["python3", "-c", "password = 'x' if a else None"];
        assert_eq!(red(&argv)[2], argv[2]);
    }

    #[test]
    fn pwsh_behind_a_shell_and_in_a_joined_line_is_redacted() {
        let out = red(&["bash", "-c", &format!("pwsh -c \"$Password = '{S}'\"")]);
        assert!(!out[2].contains(S), "{}", out[2]);
        let line = format!("pwsh -NoProfile -Command $Password = '{S}'; Connect-X");
        let out = joined(&line);
        assert!(!out.contains(S) && out.contains("$Password = '"), "{out}");
    }
}
