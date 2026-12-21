//! Secrets that must not leave the host inside a command line.
//!
//! A command line is evidence and ships as observed, with one exception: an
//! argument that is a credential by the syntax of the program it is passed to.
//! Only that argument is replaced by [`MARKER`]; the program, verb, account
//! name and switches stay, so a rule can still match what was run.
//!
//! Covered: the password of `net user <name> <password> [/add ...]` (also
//! `net1`, `net users`, a full image path, `/domain`, quoted arguments, and the
//! same command inside a quoted argument such as `cmd /c "net user ..."`).
//! Also covered, by the shared modules: PowerShell assignments, headers and
//! `ConvertTo-SecureString` literals ([`crate::redact_ps`]) and Base64 blobs
//! that decode to a credential ([`crate::redact_blob`]).
//! Not a general secret scanner: other tools that take a password on the
//! command line are not recognised.
//!
//! Pure and allocation-free when nothing matches.

use std::borrow::Cow;
use std::ops::Range;

/// Replacement for a redacted argument (same marker as the redacted
/// environment values of the Linux collector).
pub const MARKER: &str = "***redacted***";

/// Quoted arguments are searched for a nested command to this depth
/// (`cmd /c "powershell -c \"net user ...\""` is rare; the bound keeps the
/// work linear in the input).
const MAX_NESTING: u8 = 2;

struct Token<'a> {
    /// Byte range in the scanned text, quotes included.
    range: Range<usize>,
    raw: &'a str,
    /// A line break outside quotes: ends the arguments of a command.
    line_break: bool,
}

impl Token<'_> {
    fn value(&self) -> Cow<'_, str> {
        if self.raw.contains('"') {
            Cow::Owned(self.raw.replace('"', ""))
        } else {
            Cow::Borrowed(self.raw)
        }
    }

    /// The text between the quotes of a fully quoted argument.
    fn quoted_inner(&self) -> Option<&str> {
        let inner = self.raw.strip_prefix('"')?.strip_suffix('"')?;
        (!inner.contains('"')).then_some(inner)
    }
}

/// Whitespace-separated arguments; double quotes keep whitespace inside one.
/// In a shell command body (`shell`), unquoted `&` and `|` (also doubled)
/// and the command-group parentheses are tokens of their own even without
/// surrounding whitespace, as cmd splits commands there, and `^` escapes the next character. Elsewhere they
/// are literal: an argument vector or a program's own command line may
/// carry them inside a password.
fn tokenize(text: &str, shell: bool) -> Vec<Token<'_>> {
    let mut tokens = Vec::new();
    let mut start: Option<usize> = None;
    let mut quoted = false;
    let mut escaped = false;
    // Backslashes directly before the current character. Outside a shell an
    // odd run escapes a quote (Windows argument parsing): `"a\" b"` is one
    // argument.
    let mut backslashes = 0usize;
    let mut chars = text.char_indices().peekable();
    fn push<'a>(tokens: &mut Vec<Token<'a>>, text: &'a str, range: Range<usize>, line_break: bool) {
        tokens.push(Token {
            raw: &text[range.clone()],
            range,
            line_break,
        });
    }
    while let Some((at, c)) = chars.next() {
        let run = backslashes;
        backslashes = if c == '\\' { backslashes + 1 } else { 0 };
        if escaped {
            escaped = false;
            start.get_or_insert(at);
            continue;
        }
        if c == '"' && (shell || run.is_multiple_of(2)) {
            quoted = !quoted;
        }
        if shell && !quoted && c == '^' {
            escaped = true;
            start.get_or_insert(at);
            continue;
        }
        if shell && !quoted && (c == '(' || c == ')') {
            if let Some(s) = start.take() {
                push(&mut tokens, text, s..at, false);
            }
            push(&mut tokens, text, at..at + 1, false);
            continue;
        }
        if shell && !quoted && (c == '&' || c == '|') {
            if let Some(s) = start.take() {
                push(&mut tokens, text, s..at, false);
            }
            let end = match chars.peek() {
                Some(&(next_at, next)) if next == c => {
                    chars.next();
                    next_at + 1
                }
                _ => at + 1,
            };
            push(&mut tokens, text, at..end, false);
            continue;
        }
        if c.is_whitespace() && !quoted {
            if let Some(s) = start.take() {
                push(&mut tokens, text, s..at, false);
            }
            if c == '\n' || c == '\r' {
                push(&mut tokens, text, at..at + c.len_utf8(), true);
            }
        } else if start.is_none() {
            start = Some(at);
        }
    }
    if let Some(s) = start {
        push(&mut tokens, text, s..text.len(), false);
    }
    tokens
}

/// `net`, `net1`, with or without a path and `.exe`.
fn is_net(value: &str) -> bool {
    let name = value.rsplit(['\\', '/']).next().unwrap_or(value);
    let name = name
        .get(name.len().saturating_sub(4)..)
        .filter(|ext| ext.eq_ignore_ascii_case(".exe"))
        .map_or(name, |_| &name[..name.len() - 4]);
    name.eq_ignore_ascii_case("net") || name.eq_ignore_ascii_case("net1")
}

/// `cmd`, with or without a path and `.exe`.
/// A launcher's quoted operand read again as a command line. Escaped quotes
/// inside it (`"\"C:\\Program Files\\t.exe\" --password x"`) are decoded
/// for the scan and encoded again in the result.
fn nested_operand(token: &Token<'_>, arg: &str, depth: u8) -> Option<String> {
    if token.quoted_inner().is_some() {
        return match credential_line(arg, depth + 1, false) {
            Cow::Owned(c) => Some(c),
            Cow::Borrowed(_) => None,
        };
    }
    let inner = token.raw.strip_prefix('"')?.strip_suffix('"')?;
    let decoded = inner.replace("\\\"", "\"");
    match credential_line(&decoded, depth + 1, false) {
        Cow::Owned(c) => Some(format!("\"{}\"", c.replace('"', "\\\""))),
        Cow::Borrowed(_) => None,
    }
}

/// Programs whose quoted operand is itself a command line (`schtasks /tr
/// "…"`, `runas /user:x "…"`). Only their operands are read again as a
/// command; an interpreter's inline source (`python -c "…"`) is not.
fn launches_command(program: &str) -> bool {
    matches!(
        program,
        "cmd"
            | "start"
            | "runas"
            | "schtasks"
            | "at"
            | "psexec"
            | "psexec64"
            | "paexec"
            | "wmic"
            | "sc"
    )
}

fn is_cmd(value: &str) -> bool {
    let name = value.rsplit(['\\', '/']).next().unwrap_or(value);
    name.eq_ignore_ascii_case("cmd") || name.eq_ignore_ascii_case("cmd.exe")
}

/// `/c`, `/k` or `/r`: the rest of the line is the command to run.
fn is_cmd_run_switch(value: &str) -> bool {
    ["/c", "/k", "/r"]
        .iter()
        .any(|switch| value.eq_ignore_ascii_case(switch))
}

fn ends_command(token: &Token<'_>) -> bool {
    token.line_break || matches!(token.raw, "&" | "&&" | "|" | "||" | "(" | ")")
}

fn collect(text: &str, offset: usize, depth: u8, shell: bool, secrets: &mut Vec<Range<usize>>) {
    let tokens = tokenize(text, shell);
    let mut i = 0;
    while i < tokens.len() {
        let token = &tokens[i];
        let user_verb = tokens.get(i + 1).is_some_and(|verb| {
            let verb = verb.value();
            verb.eq_ignore_ascii_case("user") || verb.eq_ignore_ascii_case("users")
        });
        if user_verb && is_net(&token.value()) {
            // `net user <name> <password>`: switches may stand anywhere, the
            // first plain argument is the account, every further one is taken
            // as the password (`*` asks for it interactively).
            i += 2;
            let mut plain = 0;
            while i < tokens.len() && !ends_command(&tokens[i]) {
                let argument = &tokens[i];
                if !argument.value().starts_with('/') {
                    plain += 1;
                    if plain >= 2 && argument.value() != "*" {
                        secrets.push(offset + argument.range.start..offset + argument.range.end);
                    }
                }
                i += 1;
            }
            continue;
        }
        if depth < MAX_NESTING && is_cmd(&token.value()) {
            // `cmd [switches] /c <command>`: cmd takes the rest of the line
            // as the command and may strip its outer quotes, leaving quotes
            // inside it as they are. Tokenising the whole line pairs the
            // outer quotes with the inner ones, so the rest is scanned on its
            // own, once as written and once without the outer pair.
            let run = tokens[i + 1..]
                .iter()
                .take_while(|t| !ends_command(t))
                .position(|t| is_cmd_run_switch(t.raw));
            if let Some(rest) = run.and_then(|at| tokens.get(i + at + 2)) {
                let start = rest.range.start;
                let tail = &text[start..];
                collect(tail, offset + start, depth + 1, true, secrets);
                if let (Some(stripped), Some(close)) = (tail.strip_prefix('"'), tail.rfind('"')) {
                    if close > 0 {
                        collect(
                            &stripped[..close - 1],
                            offset + start + 1,
                            depth + 1,
                            true,
                            secrets,
                        );
                    }
                }
                return;
            }
        }
        if depth < MAX_NESTING {
            if let Some(inner) = token.quoted_inner() {
                if inner.contains(char::is_whitespace) {
                    collect(
                        inner,
                        offset + token.range.start + 1,
                        depth + 1,
                        shell,
                        secrets,
                    );
                }
            }
        }
        i += 1;
    }
}

/// `cmdline` with credential arguments replaced by [`MARKER`]. Borrowed when
/// there is nothing to redact.
pub fn command_line(cmdline: &str) -> Cow<'_, str> {
    let mut line = net_user(cmdline);
    if crate::redact_ps::mentions_powershell(cmdline) {
        if let Cow::Owned(clean) = crate::redact_ps::redact(&line) {
            line = Cow::Owned(clean);
        }
    }
    if let Cow::Owned(clean) = credential_line(&line, 0, false) {
        line = Cow::Owned(clean);
    }
    let mut budget = crate::redact_blob::WORK_BUDGET;
    if let Cow::Owned(clean) =
        crate::redact_blob::mask(&line, &mut budget, crate::redact_blob::Unchecked::Keep)
    {
        line = Cow::Owned(clean);
    }
    line
}

/// Credential arguments that are not tied to `net user` (`--password=`,
/// `-H "Authorization: Bearer …"`, `-u user:pw`, URL userinfo, secret
/// environment assignments): the argument-vector rules of
/// [`crate::redact_unix::args`], applied to the Windows tokens of the line.
/// A fully quoted argument that holds a nested command (`cmd /c "…"`) is
/// read again as a command line, to [`MAX_NESTING`].
fn credential_line(line: &str, depth: u8, shell: bool) -> Cow<'_, str> {
    // A program's own command line keeps `&`, `|` and parentheses literal
    // (they may be part of a password); only a cmd body splits there.
    let mut tokens = tokenize(line, shell);
    // `cmd /c "<body>"`: cmd drops the first and the last quote of the body,
    // so quotes inside it (`-H "Authorization: …"`) do not end it. Read the
    // body as its own command line, in shell mode.
    let mut body: Option<Range<usize>> = None;
    if depth < MAX_NESTING {
        // `cmd` must be the program of its command (first token or right
        // after a separator) and only switches may stand before `/c`; a data
        // value that happens to read `cmd` starts no shell.
        let run_switch = (0..tokens.len())
            .find(|&c| is_cmd(&tokens[c].value()) && (c == 0 || ends_command(&tokens[c - 1])))
            .and_then(|c| {
                (c + 1..tokens.len())
                    .take_while(|&k| tokens[k].value().starts_with('/'))
                    .find(|&k| is_cmd_run_switch(&tokens[k].value()))
            });
        if let Some(k) = run_switch {
            if let Some(next) = tokens.get(k + 1) {
                let rest = next.range.start..line.trim_end().len();
                let text = &line[rest.clone()];
                // cmd strips the first quote and the last one; text after
                // the last quote (`> out.txt`) stays outside the body.
                body = Some(match text.rfind('"') {
                    Some(last) if last > 0 && text.starts_with('"') => {
                        rest.start + 1..rest.start + last
                    }
                    _ => rest,
                });
                tokens.truncate(k + 1);
            }
        }
    }
    let mut out = String::new();
    let mut copied = 0;
    // Each command between separators (`&&`, `|`, a line break) is scanned on
    // its own, so the program of one does not decide the rules of the next.
    for segment in tokens.split(ends_command) {
        // The argument each token stands for: a fully quoted one without its quotes.
        let spans: Vec<Range<usize>> = segment
            .iter()
            .map(|t| match t.quoted_inner() {
                Some(_) => t.range.start + 1..t.range.end - 1,
                None => t.range.clone(),
            })
            .collect();
        // The Unix rules name programs bare (`curl`); a Windows program token
        // carries a path and `.exe`. Only the program is matched by its bare
        // name, and that name is never written back.
        let args: Vec<&str> = spans
            .iter()
            .enumerate()
            .map(|(i, r)| {
                let arg = &line[r.clone()];
                if i > 0 {
                    return arg;
                }
                let name = arg.rsplit(['\\', '/']).next().unwrap_or(arg);
                match name.len().checked_sub(4) {
                    Some(cut)
                        if name.is_char_boundary(cut)
                            && name[cut..].eq_ignore_ascii_case(".exe") =>
                    {
                        &name[..cut]
                    }
                    _ => arg,
                }
            })
            .collect();
        // Windows file names are case-insensitive: `CURL.EXE` is `curl`.
        let lowered = args.first().map(|p| p.to_ascii_lowercase());
        let args: Vec<&str> = match &lowered {
            Some(p) if p != args[0] => std::iter::once(p.as_str())
                .chain(args[1..].iter().copied())
                .collect(),
            _ => args,
        };
        // PowerShell arguments are script source; `redact_ps` owns them.
        if matches!(args.first(), Some(&("powershell" | "pwsh"))) {
            continue;
        }
        let clean = crate::redact_unix::args(&args);
        for (i, ((token, span), cleaned)) in segment.iter().zip(&spans).zip(clean).enumerate() {
            let replacement = match cleaned {
                Cow::Owned(c) if i > 0 || c != args[0] => Some(c),
                Cow::Owned(_) => None,
                Cow::Borrowed(arg)
                    if depth < MAX_NESTING
                        && i > 0
                        && launches_command(args[0])
                        && arg.contains(char::is_whitespace) =>
                {
                    nested_operand(token, arg, depth)
                }
                Cow::Borrowed(_) => None,
            };
            if let Some(r) = replacement {
                out.push_str(&line[copied..span.start]);
                out.push_str(&r);
                copied = span.end;
            }
        }
    }
    if let Some(body) = body {
        if let Cow::Owned(clean) = credential_line(&line[body.clone()], depth + 1, true) {
            out.push_str(&line[copied..body.start]);
            out.push_str(&clean);
            copied = body.end;
        }
    }
    if copied == 0 {
        return Cow::Borrowed(line);
    }
    out.push_str(&line[copied..]);
    Cow::Owned(out)
}

/// The password of `net user <name> <password>`.
fn net_user(cmdline: &str) -> Cow<'_, str> {
    // Every covered syntax contains this verb; most command lines do not.
    if !cmdline
        .as_bytes()
        .windows(4)
        .any(|w| w.eq_ignore_ascii_case(b"user"))
    {
        return Cow::Borrowed(cmdline);
    }
    let mut secrets = Vec::new();
    collect(cmdline, 0, 0, false, &mut secrets);
    if secrets.is_empty() {
        return Cow::Borrowed(cmdline);
    }
    // The two readings of a `cmd /c` line can find the same argument.
    secrets.sort_by_key(|r| (r.start, std::cmp::Reverse(r.end)));
    let mut out = String::with_capacity(cmdline.len());
    let mut copied = 0;
    for secret in secrets {
        if secret.start < copied {
            continue;
        }
        out.push_str(&cmdline[copied..secret.start]);
        out.push_str(MARKER);
        copied = secret.end;
    }
    out.push_str(&cmdline[copied..]);
    Cow::Owned(out)
}

/// An argument vector joined to one command line, with credential arguments
/// replaced. Arguments that contain whitespace or are empty are quoted, so
/// the boundaries the program received survive the join (`net user "John
/// Doe" /delete` names one account, not an account and a password).
pub fn argv<S: AsRef<str>>(args: &[S]) -> String {
    let mut line = String::new();
    for (index, arg) in args.iter().enumerate() {
        let arg = arg.as_ref();
        if index > 0 {
            line.push(' ');
        }
        if arg.is_empty() || (arg.contains(char::is_whitespace) && !arg.contains('"')) {
            line.push('"');
            line.push_str(arg);
            line.push('"');
        } else {
            line.push_str(arg);
        }
    }
    match command_line(&line) {
        Cow::Borrowed(_) => line,
        Cow::Owned(clean) => clean,
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn credential_arguments_outside_net_user() {
        let cases = [
            (
                r#"curl.exe  -s -m 1 -H "Authorization: Bearer Syn7hetic" http://127.0.0.1:9/"#,
                r#"curl.exe  -s -m 1 -H "Authorization: Bearer ***redacted***" http://127.0.0.1:9/"#,
            ),
            (
                r#"C:\Windows\System32\where.exe  /q --password=Syn7hetic"#,
                r#"C:\Windows\System32\where.exe  /q --password=***redacted***"#,
            ),
            (
                r#""C:\WINDOWS\system32\cmd.exe" /c "C:\Windows\System32\where.exe /q --password=Syn7hetic""#,
                r#""C:\WINDOWS\system32\cmd.exe" /c "C:\Windows\System32\where.exe /q --password=***redacted***""#,
            ),
            (
                r#"cmd.exe /c "curl -s -H "Authorization: Bearer Syn7hetic" http://h""#,
                r#"cmd.exe /c "curl -s -H "Authorization: Bearer ***redacted***" http://h""#,
            ),
            (
                "curl.exe -u admin:Syn7hetic https://h/",
                "curl.exe -u admin:***redacted*** https://h/",
            ),
            (
                "git.exe clone https://u:Syn7hetic@h/r",
                "git.exe clone https://u:***redacted***@h/r",
            ),
            // Review findings on #431: only the program is matched bare,
            // a direct command line keeps `(`/`&` literal, and each command
            // of a cmd body is scanned on its own.
            (
                "curl.exe https://u:Syn7hetic@h/tool.exe",
                "curl.exe https://u:***redacted***@h/tool.exe",
            ),
            (
                r"curl.exe -u DOMAIN\admin:Syn7hetic https://h/",
                r"curl.exe -u DOMAIN\admin:***redacted*** https://h/",
            ),
            (
                "tool.exe --password abc(def)ghi",
                "tool.exe --password ***redacted***",
            ),
            (
                "curl.exe --data cmd --data /c -u admin:Syn7hetic https://h/",
                "curl.exe --data cmd --data /c -u admin:***redacted*** https://h/",
            ),
            (
                r#"schtasks.exe /create /tr "curl.exe -u admin:Syn7hetic https://h/""#,
                r#"schtasks.exe /create /tr "curl.exe -u admin:***redacted*** https://h/""#,
            ),
            (
                r#"cmd.exe /s /c "curl.exe -u admin:Syn7hetic https://h/" > out.txt"#,
                r#"cmd.exe /s /c "curl.exe -u admin:***redacted*** https://h/" > out.txt"#,
            ),
            (
                r#"schtasks.exe /create /tr "\"C:\Program Files\T\tool.exe\" --password Syn7hetic" /sc daily"#,
                r#"schtasks.exe /create /tr "\"C:\Program Files\T\tool.exe\" --password ***redacted***" /sc daily"#,
            ),
            (
                "CURL.EXE -u admin:Syn7hetic https://h/",
                "CURL.EXE -u admin:***redacted*** https://h/",
            ),
            (
                r#"tool.exe --password "abc\" def""#,
                "tool.exe --password ***redacted***",
            ),
            (
                r#"cmd.exe /c "echo ready && curl.exe -u admin:Syn7hetic https://h/""#,
                r#"cmd.exe /c "echo ready && curl.exe -u admin:***redacted*** https://h/""#,
            ),
        ];
        for (input, want) in cases {
            assert_eq!(command_line(input), want, "{input}");
        }
    }

    #[test]
    fn plain_command_lines_stay_borrowed() {
        for line in [
            r#""C:\Program Files\App\app.exe" /S /D=C:\x"#,
            r#"cmd.exe /c "dir C:\Users && echo done""#,
            "powershell.exe -NoProfile -File C:\\x.ps1",
            r#"python.exe -c "token=0; print(token)""#,
            "powershell.exe -Command Connect-X -Password $cred.Password",
        ] {
            assert!(matches!(command_line(line), Cow::Borrowed(_)), "{line}");
        }
    }
    use super::*;

    fn redacted(cmdline: &str) -> String {
        command_line(cmdline).into_owned()
    }

    #[test]
    fn net_user_password_is_replaced_and_the_rest_is_kept() {
        for (input, expected) in [
            (
                "net user trapdsvc P@ssw0rd!23 /add",
                "net user trapdsvc ***redacted*** /add",
            ),
            (
                r"C:\Windows\system32\net1 user trapdsvc P@ssw0rd!23 /add",
                r"C:\Windows\system32\net1 user trapdsvc ***redacted*** /add",
            ),
            (
                r#""C:\Windows\System32\NET.EXE"  USER  svc pw /ADD /domain"#,
                r#""C:\Windows\System32\NET.EXE"  USER  svc ***redacted*** /ADD /domain"#,
            ),
            (
                "net1.exe users svc /add pw /domain",
                "net1.exe users svc /add ***redacted*** /domain",
            ),
            (
                r#"net user "John Doe" "pass word" /add /comment:"temp account""#,
                r#"net user "John Doe" ***redacted*** /add /comment:"temp account""#,
            ),
            // A password change has the same shape without `/add`.
            ("net user admin N3w!", "net user admin ***redacted***"),
            ("net user svc \"\" /add", "net user svc ***redacted*** /add"),
        ] {
            assert_eq!(redacted(input), expected, "{input}");
        }
    }

    #[test]
    fn commands_without_a_password_are_untouched() {
        for input in [
            "net user",
            "net user trapdsvc",
            "net user trapdsvc /delete",
            "net user trapdsvc * /add",
            "net user trapdsvc /active:no /domain",
            "net localgroup administrators trapdsvc /add",
            "net use Z: \\\\srv\\share",
            "netsh user a b",
            r"C:\tools\internet.exe user a b",
            "whoami /user",
            "",
        ] {
            assert!(
                matches!(command_line(input), Cow::Borrowed(_)),
                "{input} must not be changed"
            );
        }
    }

    #[test]
    fn a_nested_command_is_redacted_in_place() {
        assert_eq!(
            redacted(r#"cmd.exe /c "net user svc Secret1 /add""#),
            r#"cmd.exe /c "net user svc ***redacted*** /add""#
        );
        assert_eq!(
            redacted(
                r#"cmd /c "whoami & net user svc Secret1 /add & net localgroup administrators svc /add""#
            ),
            r#"cmd /c "whoami & net user svc ***redacted*** /add & net localgroup administrators svc /add""#
        );
        assert_eq!(
            redacted("powershell -c net user svc Secret1 /add"),
            "powershell -c net user svc ***redacted*** /add"
        );
    }

    #[test]
    fn arguments_of_the_next_line_are_not_taken_as_a_password() {
        assert_eq!(
            redacted("net user svc\r\nGet-Process lsass"),
            "net user svc\r\nGet-Process lsass"
        );
    }

    #[test]
    fn every_further_plain_argument_is_treated_as_secret() {
        assert_eq!(
            redacted("net user svc pass word /add"),
            "net user svc ***redacted*** ***redacted*** /add"
        );
    }

    #[test]
    fn non_ascii_and_unbalanced_input_never_panics() {
        for input in [
            "net user jörg pässwörd /add",
            "net user \"unterminated secret",
            "net\u{a0}user\u{2003}a\u{2003}b",
            "\"net user a b",
            "user\"\"\"",
        ] {
            let out = redacted(input);
            assert!(!out.contains("pässwörd"), "{out}");
        }
        assert_eq!(
            redacted("net user jörg pässwörd /add"),
            "net user jörg ***redacted*** /add"
        );
        assert_eq!(
            redacted("net user \"unterminated secret"),
            "net user \"unterminated secret"
        );
    }

    #[test]
    fn a_password_inside_a_cmd_wrapper_with_inner_quotes_is_replaced() {
        for (input, expected) in [
            (
                r#"cmd.exe /d /s /c "net user svc "Secret pass" /add""#,
                r#"cmd.exe /d /s /c "net user svc ***redacted*** /add""#,
            ),
            (
                r#"C:\Windows\system32\cmd.exe /c "C:\Windows\system32\net.exe" user svc pw /add"#,
                r#"C:\Windows\system32\cmd.exe /c "C:\Windows\system32\net.exe" user svc ***redacted*** /add"#,
            ),
            (
                r#"cmd /C "net user svc pw /add""#,
                r#"cmd /C "net user svc ***redacted*** /add""#,
            ),
        ] {
            assert_eq!(redacted(input), expected, "{input}");
        }
        assert_eq!(
            redacted(r#"cmd.exe /d /s /c "whoami&net user svc Secret1 /add""#),
            r#"cmd.exe /d /s /c "whoami&net user svc ***redacted*** /add""#
        );
        assert_eq!(
            redacted("cmd /c net user svc pw&&whoami"),
            "cmd /c net user svc ***redacted***&&whoami"
        );
        assert_eq!(
            redacted(r#"cmd.exe /d /s /c "(net user svc Secret1 /add)""#),
            r#"cmd.exe /d /s /c "(net user svc ***redacted*** /add)""#
        );
        assert_eq!(
            redacted("cmd /c (whoami)&(net user svc pw)"),
            "cmd /c (whoami)&(net user svc ***redacted***)"
        );
        // Outside a shell body ( and & are part of the argument.
        assert_eq!(
            argv(&["net", "user", "svc", "(pw)"]),
            "net user svc ***redacted***"
        );
        assert_eq!(
            redacted("net user svc P@ss&word /add"),
            "net user svc ***redacted*** /add"
        );
        assert_eq!(
            redacted("echo a^&net user svc pw"),
            "echo a^&net user svc pw"
        );
        // No credential: unchanged.
        let plain = r#"cmd.exe /c "net user "John Doe" /delete""#;
        assert_eq!(redacted(plain), plain);
    }

    #[test]
    fn argv_keeps_argument_boundaries() {
        assert_eq!(
            argv(&["net", "user", "John Doe", "/delete"]),
            r#"net user "John Doe" /delete"#
        );
        assert_eq!(
            argv(&["net", "user", "John Doe", "two words", "/add"]),
            r#"net user "John Doe" ***redacted*** /add"#
        );
        assert_eq!(
            argv(&["net", "user", "svc", "P@ss&word", "/add"]),
            "net user svc ***redacted*** /add"
        );
        assert_eq!(argv(&["svc.exe", ""]), r#"svc.exe """#);
        assert_eq!(argv::<&str>(&[]), "");
    }

    #[test]
    fn powershell_command_lines_are_redacted() {
        // TRAPD-Agent#423.
        use base64::Engine as _;
        let secret = "Syn7hetic-Value";
        let line = format!(
            r#"powershell.exe -c "$Password = '{secret}'; ConvertTo-SecureString '{secret}' -AsPlainText -Force""#
        );
        let out = redacted(&line);
        assert!(!out.contains(secret), "{out}");
        let script: Vec<u8> = format!("$token = '{secret}'")
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let blob = base64::engine::general_purpose::STANDARD.encode(script);
        let clean: Vec<u8> = format!("$token = '{MARKER}'")
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let clean = base64::engine::general_purpose::STANDARD.encode(clean);
        assert_eq!(
            redacted(&format!("powershell -NoP -EncodedCommand {blob}")),
            format!("powershell -NoP -EncodedCommand {clean}")
        );
        // A secret environment assignment behind cmd (#430).
        assert_eq!(
            redacted("cmd /c set password=x && echo done"),
            format!("cmd /c set password={MARKER} && echo done")
        );
        let harmless = "powershell -c Get-ChildItem C:\\Users -Recurse";
        assert_eq!(redacted(harmless), harmless);
    }
}
