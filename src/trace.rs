//! File accesses that failed in the sandbox (`fs.trace`).
//!
//! In the sandbox, the command runs under `strace`, whose output is piped to
//! `donjon __trace`: thousands of failed lookups per second are reduced to
//! one line per path, program and error. On the host, `donjon log --files`
//! keeps the two kinds worth reading: a path that exists on the host but not
//! in the sandbox, and an access the sandbox refused.

use crate::journal::Clock;
use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::path::Path;

/// Arguments of strace in front of the command: failed file system calls of
/// the whole process tree, with times, the paths of descriptors and the name
/// of each program.
pub fn strace(me: &str, out: &str) -> Vec<String> {
    let mut v: Vec<String> = ["strace", "-f", "-qq", "-Z", "-ttt", "-y", "-Y"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    v.extend(["-e".into(), "trace=%file".into()]);
    v.extend(["-o".into(), format!("|{me} __trace {out}"), "--".into()]);
    v
}

/// Paths where a failed lookup says nothing: the store is the same on both
/// sides, and `/proc` is the sandbox's own.
fn ignored(path: &[u8]) -> bool {
    path.starts_with(b"/nix/store/") || path.starts_with(b"/proc/") || path == b"/proc"
}

const KEPT: [&str; 5] = ["ENOENT", "ENOTDIR", "EACCES", "EROFS", "EPERM"];
const REFUSED: [&str; 3] = ["EACCES", "EROFS", "EPERM"];
/// Distinct entries kept for a session; the rest is counted as dropped.
const MAX_ENTRIES: usize = 50_000;
/// Bytes of reduced trace read back on the host. The file is the sandbox's to
/// write, so its size is not trusted: a minute of a real Electron application
/// reduces to about 230 kB, so a few MiB is already far more than a session
/// produces.
pub const MAX_TRACE: usize = 4 << 20;
/// Calls waiting for their `<... resumed>` line.
const MAX_PENDING: usize = 4_096;

#[derive(Debug, PartialEq, Clone)]
struct Call {
    time: u64,
    program: String,
    syscall: String,
    error: String,
    path: Vec<u8>,
}

/// A C string as strace prints it, up to its closing quote. Returns the bytes
/// and what follows the quote.
fn quoted(text: &str) -> Option<(Vec<u8>, &str)> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => return Some((out, &text[i + 1..])),
            b'\\' => {
                i += 1;
                let c = *bytes.get(i)?;
                match c {
                    b'n' => out.push(b'\n'),
                    b't' => out.push(b'\t'),
                    b'r' => out.push(b'\r'),
                    b'v' => out.push(0x0b),
                    b'f' => out.push(0x0c),
                    b'0'..=b'7' => {
                        let mut value = 0u32;
                        let mut digits = 0;
                        while digits < 3 && bytes.get(i).is_some_and(|b| (b'0'..=b'7').contains(b))
                        {
                            value = value * 8 + u32::from(bytes[i] - b'0');
                            i += 1;
                            digits += 1;
                        }
                        out.push(value as u8);
                        continue;
                    }
                    other => out.push(other),
                }
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    None
}

/// Lexical normalisation: no `.`, `..` or doubled slash.
fn normalise(path: &[u8]) -> Vec<u8> {
    let mut parts: Vec<&[u8]> = Vec::new();
    for part in path.split(|b| *b == b'/') {
        match part {
            b"" | b"." => {}
            b".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    let mut out = Vec::new();
    for p in parts {
        out.push(b'/');
        out.extend_from_slice(p);
    }
    if out.is_empty() {
        out.push(b'/');
    }
    out
}

/// The path a call was about: its first string argument, relative to the
/// directory descriptor strace decoded in front of it.
fn path_of(args: &str) -> Option<Vec<u8>> {
    let (base, rest) = match args.find('"') {
        Some(0) => ("", &args[1..]),
        Some(i) => {
            // `AT_FDCWD</dir>, "` or `7</dir>, "`
            let prefix = args[..i].strip_suffix(", ")?;
            let open = prefix.find('<')?;
            (prefix[open + 1..].strip_suffix('>')?, &args[i + 1..])
        }
        None => return None,
    };
    let (path, _) = quoted(rest)?;
    if path.first() == Some(&b'/') {
        return Some(normalise(&path));
    }
    if !base.starts_with('/') {
        return None;
    }
    let mut full = base.as_bytes().to_vec();
    full.push(b'/');
    full.extend_from_slice(&path);
    Some(normalise(&full))
}

/// Reader of the strace output. A call interrupted by another process comes
/// in two lines (`<unfinished ...>` then `<... resumed>`), joined here.
#[derive(Default)]
struct Parser {
    pending: BTreeMap<String, String>,
}

impl Parser {
    fn line(&mut self, line: &str) -> Option<Call> {
        // `PID<program> TIME call(args) = -1 ERROR (text)`
        let digits = line.find(|c: char| !c.is_ascii_digit())?;
        let (pid, rest) = line.split_at(digits);
        let (program, rest) = match rest.strip_prefix('<') {
            Some(named) => {
                let end = named.find("> ")?;
                (&named[..end], &named[end + 1..])
            }
            None => ("", rest),
        };
        let rest = rest.trim_start();
        let (time, call) = rest.split_once(' ')?;
        let time: u64 = time.split('.').next()?.parse().ok()?;
        if let Some(start) = call.strip_suffix(" <unfinished ...>") {
            // A call whose process was killed never resumes: without a bound
            // its start line would stay in the map for the whole session.
            if self.pending.len() < MAX_PENDING || self.pending.contains_key(pid) {
                self.pending.insert(pid.to_string(), start.to_string());
            }
            return None;
        }
        let joined;
        let call = match call.strip_prefix("<... ") {
            Some(resumed) => {
                let (_, end) = resumed.split_once(" resumed>")?;
                joined = format!("{}{end}", self.pending.remove(pid)?);
                joined.as_str()
            }
            None => call,
        };
        let result = call.rfind(" = -1 ")?;
        let error = call[result + 6..].split(' ').next()?;
        if !KEPT.contains(&error) {
            return None;
        }
        let (syscall, args) = call[..result].split_once('(')?;
        let path = path_of(args)?;
        if ignored(&path) {
            return None;
        }
        Some(Call {
            time,
            program: program.to_string(),
            syscall: syscall.to_string(),
            error: error.to_string(),
            path,
        })
    }
}

/// One line of the reduced trace: a path, a program and an error.
#[derive(Debug, PartialEq, Clone)]
struct Entry {
    first: u64,
    last: u64,
    count: u64,
    error: String,
    syscall: String,
    program: String,
    path: Vec<u8>,
}

/// Printable form of a field: the file is read on the host and shown in a
/// terminal.
fn escape(bytes: &[u8]) -> String {
    let mut out = String::new();
    for &b in bytes {
        if b == b'\\' || !(0x20..0x7f).contains(&b) {
            out.push_str(&format!("\\x{b:02x}"));
        } else {
            out.push(b as char);
        }
    }
    out
}

fn unescape(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            let hex = text.get(i + 2..i + 4)?;
            if bytes.get(i + 1) != Some(&b'x') {
                return None;
            }
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 4;
        } else if (0x20..0x7f).contains(&bytes[i]) {
            out.push(bytes[i]);
            i += 1;
        } else {
            return None;
        }
    }
    Some(out)
}

#[derive(Default)]
struct Tally {
    entries: BTreeMap<(Vec<u8>, String, String), Entry>,
    dropped: u64,
}

impl Tally {
    fn add(&mut self, c: Call) {
        let key = (c.path.clone(), c.program.clone(), c.error.clone());
        if let Some(e) = self.entries.get_mut(&key) {
            e.count += 1;
            e.last = c.time;
            return;
        }
        if self.entries.len() >= MAX_ENTRIES {
            self.dropped += 1;
            return;
        }
        self.entries.insert(
            key,
            Entry {
                first: c.time,
                last: c.time,
                count: 1,
                error: c.error,
                syscall: c.syscall,
                program: c.program,
                path: c.path,
            },
        );
    }

    fn text(&self) -> String {
        let mut out = String::new();
        for e in self.entries.values() {
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                e.first,
                e.last,
                e.count,
                e.error,
                e.syscall,
                escape(e.program.as_bytes()),
                escape(&e.path)
            ));
        }
        if self.dropped > 0 {
            out.push_str(&format!("dropped\t{}\n", self.dropped));
        }
        out
    }
}

fn save(tally: &Tally, out: &str) {
    // Replaced in one step: a reader never sees half a file.
    let tmp = format!("{out}.tmp");
    if std::fs::write(&tmp, tally.text()).is_ok() {
        let _ = std::fs::rename(&tmp, out);
    }
}

/// `donjon __trace OUT`, in the sandbox: reads the strace output on its
/// standard input until the traced programs are gone.
pub fn filter(args: &[String]) -> Result<i32, String> {
    let [out] = args else {
        return Err("internal usage: __trace OUT".into());
    };
    let (mut parser, mut tally) = (Parser::default(), Tally::default());
    let mut saved = std::time::Instant::now();
    let mut dirty = false;
    save(&tally, out);
    for line in std::io::stdin().lock().split(b'\n').flatten() {
        if let Some(call) = parser.line(&String::from_utf8_lossy(&line)) {
            tally.add(call);
            dirty = true;
        }
        // The session may be killed: what is known is written as it goes.
        if dirty && saved.elapsed().as_secs() >= 2 {
            save(&tally, out);
            saved = std::time::Instant::now();
            dirty = false;
        }
    }
    save(&tally, out);
    let _ = std::io::stdout().flush();
    Ok(0)
}

fn plain(field: &str) -> bool {
    !field.is_empty()
        && field.len() <= 64
        && field.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The start of the file, up to `MAX_TRACE` and to a line boundary, so that a
/// line cut in two is dropped rather than parsed in part.
fn bounded(text: &str) -> &str {
    if text.len() <= MAX_TRACE {
        return text;
    }
    match text.as_bytes()[..MAX_TRACE]
        .iter()
        .rposition(|b| *b == b'\n')
    {
        Some(end) => &text[..end],
        None => "",
    }
}

/// The reduced trace, written by the sandbox: nothing in it is trusted.
fn read(text: &str) -> (Vec<Entry>, u64) {
    let mut entries = Vec::new();
    let mut dropped = 0;
    let mut over = 0;
    for line in bounded(text).lines() {
        let f: Vec<&str> = line.split('\t').collect();
        match f.as_slice() {
            ["dropped", n] => dropped = n.parse().unwrap_or(0),
            [first, last, count, error, syscall, program, path] => {
                let (Ok(first), Ok(last), Ok(count)) = (first.parse(), last.parse(), count.parse())
                else {
                    continue;
                };
                let (Some(program), Some(path)) = (unescape(program), unescape(path)) else {
                    continue;
                };
                if !plain(error) || !plain(syscall) || path.first() != Some(&b'/') {
                    continue;
                }
                if entries.len() >= MAX_ENTRIES {
                    over += 1;
                    continue;
                }
                entries.push(Entry {
                    first,
                    last,
                    count,
                    error: error.to_string(),
                    syscall: syscall.to_string(),
                    program: String::from_utf8_lossy(&program).into_owned(),
                    path,
                });
            }
            _ => {}
        }
    }
    (entries, dropped + over)
}

struct Row {
    first: u64,
    count: u64,
    programs: Vec<String>,
    detail: String,
}

fn rows(entries: &[&Entry], with_error: bool) -> Vec<(String, Row)> {
    let mut by_path: BTreeMap<&[u8], Row> = BTreeMap::new();
    for e in entries {
        let row = by_path.entry(&e.path).or_insert(Row {
            first: e.first,
            count: 0,
            programs: Vec::new(),
            detail: if with_error {
                format!("{} {}", e.error, e.syscall)
            } else {
                String::new()
            },
        });
        row.first = row.first.min(e.first);
        row.count += e.count;
        if !e.program.is_empty() && !row.programs.contains(&e.program) {
            row.programs.push(e.program.clone());
        }
    }
    let mut out: Vec<(String, Row)> = by_path
        .into_iter()
        .map(|(path, row)| (escape(path), row))
        .collect();
    out.sort_by(|a, b| (a.1.first, &a.0).cmp(&(b.1.first, &b.0)));
    out
}

fn table(title: &str, rows: Vec<(String, Row)>, clock: &Clock, out: &mut String) {
    if rows.is_empty() {
        return;
    }
    out.push_str(&format!("  {title}\n"));
    for (path, row) in rows {
        let mut line = format!("    {}  {:>5}  {path}", clock.time(row.first), row.count);
        if !row.detail.is_empty() {
            line.push_str(&format!("  {}", row.detail));
        }
        if !row.programs.is_empty() {
            let shown: Vec<String> = row
                .programs
                .iter()
                .take(3)
                .map(|p| escape(p.as_bytes()))
                .collect();
            let more = if row.programs.len() > 3 { ", …" } else { "" };
            line.push_str(&format!("  ({}{more})", shown.join(", ")));
        }
        out.push_str(&line);
        out.push('\n');
    }
}

/// What `donjon log --files` shows for a session. `on_host` tells whether a
/// path exists on the host.
pub fn render(text: &str, clock: &Clock, on_host: &dyn Fn(&Path) -> bool) -> String {
    use std::os::unix::ffi::OsStrExt;
    let (entries, dropped) = read(text);
    let refused: Vec<&Entry> = entries
        .iter()
        .filter(|e| REFUSED.contains(&e.error.as_str()))
        .collect();
    let hidden: Vec<&Entry> = entries
        .iter()
        .filter(|e| !REFUSED.contains(&e.error.as_str()))
        .filter(|e| on_host(Path::new(std::ffi::OsStr::from_bytes(&e.path))))
        .collect();
    let mut out = String::new();
    table(
        "Asked for, hidden from the sandbox (present on the host)",
        rows(&hidden, false),
        clock,
        &mut out,
    );
    table("Refused", rows(&refused, true), clock, &mut out);
    if out.is_empty() {
        out.push_str("  No hidden path asked for, no access refused.\n");
    }
    if dropped > 0 {
        out.push_str(&format!(
            "  ({dropped} more calls not kept: too many distinct paths)\n"
        ));
    }
    out
}

/// Existence on the host, without following a link.
pub fn on_host(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const UTC: Clock = Clock { offset: 0 };

    fn parse(lines: &[&str]) -> Vec<Call> {
        let mut p = Parser::default();
        lines.iter().filter_map(|l| p.line(l)).collect()
    }

    #[test]
    fn reads_a_failed_call_with_its_program() {
        let c = parse(&[
            r#"9<hyperhq.bin> 1797511715.993826 openat(AT_FDCWD</home/u>, "/etc/machine-id", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)"#,
        ]);
        assert_eq!(
            c,
            [Call {
                time: 1_797_511_715,
                program: "hyperhq.bin".into(),
                syscall: "openat".into(),
                error: "ENOENT".into(),
                path: b"/etc/machine-id".to_vec(),
            }]
        );
    }

    #[test]
    fn relative_paths_start_from_the_decoded_directory() {
        let c = parse(&[
            r#"12 1.5 openat(AT_FDCWD</work/p>, "../secret/./key", O_RDONLY) = -1 ENOENT (x)"#,
            r#"12 2.5 newfstatat(7</data>, "f", 0x7ffe, 0) = -1 EACCES (Permission denied)"#,
            r#"12 3.5 access("/etc/shadow", R_OK) = -1 ENOENT (x)"#,
            r#"12 4.5 openat(AT_FDCWD, "unknown-base", O_RDONLY) = -1 ENOENT (x)"#,
        ]);
        let paths: Vec<&[u8]> = c.iter().map(|c| c.path.as_slice()).collect();
        assert_eq!(
            paths,
            [&b"/work/secret/key"[..], b"/data/f", b"/etc/shadow"]
        );
        assert_eq!(c[1].error, "EACCES");
    }

    #[test]
    fn joins_a_call_interrupted_by_another_process() {
        let c = parse(&[
            r#"7<a> 1.0 openat(AT_FDCWD</>, "/etc/shadow", O_RDONLY <unfinished ...>"#,
            r#"8<b> 1.1 access("/etc/sudoers", R_OK) = -1 ENOENT (x)"#,
            r#"7<a> 1.2 <... openat resumed>) = -1 ENOENT (x)"#,
        ]);
        assert_eq!(c.len(), 2);
        assert_eq!(
            (c[1].program.as_str(), c[1].path.as_slice()),
            ("a", &b"/etc/shadow"[..])
        );
        assert_eq!(c[1].syscall, "openat");
    }

    #[test]
    fn skips_what_says_nothing() {
        assert!(parse(&[
            r#"1 1.0 openat(AT_FDCWD</>, "/nix/store/x/lib/libz.so", O_RDONLY) = -1 ENOENT (x)"#,
            r#"1 1.0 readlink("/proc/1/exe", 0x1, 10) = -1 EACCES (x)"#,
            r#"1 1.0 mkdir("/home/u/.cache", 0700) = -1 EEXIST (File exists)"#,
            r#"1 1.0 openat(AT_FDCWD</>, "/etc/hosts", O_RDONLY) = 3</etc/hosts>"#,
            "1 1.0 +++ exited with 0 +++",
            "garbage",
        ])
        .is_empty());
    }

    #[test]
    fn strace_escapes_are_decoded_and_never_reach_the_terminal() {
        let c = parse(&[r#"1 1.0 access("/tmp/a\"b\33[31m\n\\", F_OK) = -1 ENOENT (x)"#]);
        assert_eq!(c[0].path, b"/tmp/a\"b\x1b[31m\n\\");
        let shown = escape(&c[0].path);
        assert_eq!(shown, r#"/tmp/a"b\x1b[31m\x0a\x5c"#);
        assert_eq!(unescape(&shown).unwrap(), c[0].path);
        assert!(unescape("/tmp/\u{1b}").is_none());
    }

    fn tally(lines: &[&str]) -> String {
        let mut t = Tally::default();
        for c in parse(lines) {
            t.add(c);
        }
        t.text()
    }

    #[test]
    fn repeated_calls_become_one_line() {
        let text = tally(&[
            r#"1<a> 10.0 access("/etc/localtime", F_OK) = -1 ENOENT (x)"#,
            r#"1<a> 11.0 access("/etc/localtime", F_OK) = -1 ENOENT (x)"#,
            r#"1<a> 15.0 openat(AT_FDCWD</>, "/etc/localtime", O_RDONLY) = -1 ENOENT (x)"#,
        ]);
        assert_eq!(text, "10\t15\t3\tENOENT\taccess\ta\t/etc/localtime\n");
    }

    #[test]
    fn shows_hidden_paths_and_refusals_only() {
        let text = tally(&[
            r#"1<app> 60.0 access("/etc/machine-id", F_OK) = -1 ENOENT (x)"#,
            r#"2<helper> 61.0 access("/etc/machine-id", F_OK) = -1 ENOENT (x)"#,
            r#"1<app> 62.0 access("/etc/does-not-exist", F_OK) = -1 ENOENT (x)"#,
            r#"1<app> 63.0 openat(AT_FDCWD</>, "/data/f", O_WRONLY|O_CREAT, 0666) = -1 EROFS (Read-only file system)"#,
        ]);
        let out = render(&text, &UTC, &|p| p == Path::new("/etc/machine-id"));
        assert_eq!(
            out,
            "  Asked for, hidden from the sandbox (present on the host)\n\
             \x20   00:01:00      2  /etc/machine-id  (app, helper)\n\
             \x20 Refused\n\
             \x20   00:01:03      1  /data/f  EROFS openat  (app)\n"
        );
        assert_eq!(
            render("", &UTC, &|_| true),
            "  No hidden path asked for, no access refused.\n"
        );
    }

    #[test]
    fn a_forged_trace_cannot_inject_anything() {
        let forged = "1\t2\t3\tENOENT\topenat\tp\t/etc/x\u{1b}[2J\n\
                      1\t2\t3\tE\u{1b}\topenat\tp\t/etc/y\n\
                      1\t2\t3\tENOENT\topenat\tp\trelative\n\
                      not a line\n\
                      1\t2\t3\tENOENT\topenat\tp\\x1bq\t/etc/z\n";
        let out = render(forged, &UTC, &|_| true);
        assert!(!out.contains('\u{1b}'));
        assert!(out.contains("/etc/z  (p\\x1bq)"));
        assert_eq!(out.lines().count(), 2);
    }

    #[test]
    fn a_trace_with_more_entries_than_the_cap_counts_the_rest_as_dropped() {
        let line = "1\t2\t3\tENOENT\topenat\tp\t/etc/a\n";
        let text = line.repeat(MAX_ENTRIES + 10);
        let (entries, dropped) = read(&text);
        assert_eq!(entries.len(), MAX_ENTRIES);
        assert_eq!(dropped, 10);
        let out = render(&text, &UTC, &|_| false);
        assert!(out.contains("(10 more calls not kept"));
    }

    #[test]
    fn what_is_past_the_size_cap_is_ignored_and_no_half_line_is_parsed() {
        let kept = "1\t2\t3\tENOENT\topenat\tp\t/etc/kept\n";
        let cut = "1\t2\t3\tENOENT\topenat\tp\t/etc/cut-off\n";
        // The cap falls 20 bytes into the last line, which is dropped whole.
        let pad = MAX_TRACE - kept.len() - 20;
        let text = format!("{}\n{kept}{cut}", "x".repeat(pad - 1));
        assert!(text.len() > MAX_TRACE);
        let (entries, dropped) = read(&text);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, b"/etc/kept");
        assert_eq!(dropped, 0);
        assert_eq!(read(&"y".repeat(MAX_TRACE + 1)).0.len(), 0);
    }

    #[test]
    fn calls_that_never_resume_do_not_fill_the_pending_map() {
        let mut p = Parser::default();
        for pid in 0..MAX_PENDING + 100 {
            let line =
                format!(r#"{pid}<a> 1.0 openat(AT_FDCWD</>, "/etc/x", O_RDONLY <unfinished ...>"#);
            assert!(p.line(&line).is_none());
        }
        assert_eq!(p.pending.len(), MAX_PENDING);
        // A call still in the map resumes as before.
        let c = p
            .line(r#"0<a> 1.2 <... openat resumed>) = -1 ENOENT (x)"#)
            .unwrap();
        assert_eq!(c.path, b"/etc/x");
    }

    #[test]
    fn strace_runs_in_front_of_the_command() {
        let a = strace("/run/donjon/donjon", "/run/donjon/trace/1-2.trace");
        assert_eq!(a.first().unwrap(), "strace");
        assert!(a.contains(&"|/run/donjon/donjon __trace /run/donjon/trace/1-2.trace".to_string()));
        assert_eq!(a.last().unwrap(), "--");
    }
}
