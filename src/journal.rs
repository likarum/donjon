//! Session logs, as `donjon log` shows them. The proxy writes one file per
//! session, one line per event: `TIME KIND DETAIL`, where `TIME` is in seconds
//! since the epoch and `KIND` is `START`, `OK`, `DENIED`, `FAILED` or `END`.

use std::collections::BTreeMap;
use std::path::PathBuf;

/// Offset of the local time zone, to print times the way the user's clock
/// shows them.
pub struct Clock {
    /// Seconds east of UTC.
    pub offset: i64,
}

fn parse_offset(text: &str) -> Option<i64> {
    let t = text.trim();
    let sign = match t.chars().next()? {
        '+' => 1,
        '-' => -1,
        _ => return None,
    };
    let digits = t.get(1..5)?;
    if t.len() != 5 || !digits.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let (h, m): (i64, i64) = (digits[..2].parse().ok()?, digits[2..].parse().ok()?);
    Some(sign * (h * 3600 + m * 60))
}

impl Clock {
    /// The standard library has no time zone: `date` gives the offset, and
    /// times are printed in UTC when it cannot.
    pub fn local() -> Self {
        let offset = std::process::Command::new("date")
            .arg("+%z")
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()
            .and_then(|o| parse_offset(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or(0);
        Clock { offset }
    }

    fn parts(&self, t: u64) -> (i64, i64, i64, i64, i64, i64) {
        let local = t as i64 + self.offset;
        let (days, rem) = (local.div_euclid(86_400), local.rem_euclid(86_400));
        // Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = yoe + era * 400 + i64::from(month <= 2);
        (year, month, day, rem / 3600, rem % 3600 / 60, rem % 60)
    }

    pub fn time(&self, t: u64) -> String {
        let (_, _, _, h, m, s) = self.parts(t);
        format!("{h:02}:{m:02}:{s:02}")
    }

    pub fn date_time(&self, t: u64) -> String {
        let (y, mo, d, h, m, s) = self.parts(t);
        format!("{y:04}-{mo:02}-{d:02} {h:02}:{m:02}:{s:02}")
    }
}

pub fn duration(seconds: u64) -> String {
    match seconds {
        s if s < 120 => format!("{s} s"),
        s if s < 7200 => format!("{} min {:02} s", s / 60, s % 60),
        s if s < 172_800 => format!("{} h {:02} min", s / 3600, s % 3600 / 60),
        s => format!("{} days", s / 86_400),
    }
}

/// One session, as read from its log file.
pub struct Session {
    /// Start time, from the file name.
    pub started: Option<u64>,
    pub text: String,
    /// Whether the donjon process of the session still exists.
    pub alive: bool,
    /// Recording of the session (`net.record`), when the file exists.
    pub record: Option<PathBuf>,
    /// File accesses of the session (`fs.trace`), already laid out.
    pub files: Option<String>,
}

/// What `donjon log` shows of each session.
#[derive(Clone, Copy, PartialEq)]
pub enum View {
    /// One line per target.
    Summary,
    /// Every connection, in order.
    Detail,
    /// The file accesses instead of the connections.
    Files,
}

/// `TIME KIND DETAIL`; logs written before 0.5.0 have no time.
fn parse_line(line: &str) -> Option<(Option<u64>, &str, &str)> {
    let (first, rest) = line.split_once(' ').unwrap_or((line, ""));
    if first.is_empty() {
        return None;
    }
    match first.parse::<u64>() {
        Ok(t) => {
            let (kind, detail) = rest.split_once(' ').unwrap_or((rest, ""));
            (!kind.is_empty()).then_some((Some(t), kind, detail))
        }
        Err(_) => Some((None, first, rest)),
    }
}

const KINDS: [(&str, &str); 3] = [
    ("DENIED", "Denied"),
    ("FAILED", "Failed"),
    ("OK", "Allowed"),
];
/// Width of `HH:MM:SS → HH:MM:SS`.
const SPAN: usize = 19;

struct Tally {
    count: usize,
    first: Option<u64>,
    last: Option<u64>,
}

fn span(clock: &Clock, first: Option<u64>, last: Option<u64>) -> String {
    match (first, last) {
        (Some(a), Some(b)) if a != b => format!("{} → {}", clock.time(a), clock.time(b)),
        (Some(a), _) => clock.time(a),
        _ => String::new(),
    }
}

fn render_session(
    s: &Session,
    index: usize,
    total: usize,
    now: u64,
    clock: &Clock,
    view: View,
) -> String {
    let events: Vec<(Option<u64>, &str, &str)> = s.text.lines().filter_map(parse_line).collect();
    let find = |kind: &str| events.iter().find(|e| e.1 == kind);
    let end = find("END");
    let state = match (end, s.alive) {
        (Some(e), _) => format!("exit {}", e.2),
        (None, true) => "running".to_string(),
        (None, false) => "interrupted".to_string(),
    };
    let finished = match (end, s.alive) {
        (Some(e), _) => e.0,
        (None, true) => Some(now),
        (None, false) => None,
    };
    let mut head = format!("── Session {index} of {total} ");
    if let Some(t) = s.started {
        head.push_str(&format!("── {} ", clock.date_time(t)));
        if let Some(f) = finished {
            head.push_str(&format!("── {} ", duration(f.saturating_sub(t))));
        }
    }
    head.push_str(&format!("── {state}"));
    let mut out = format!("{head}\n");
    if let Some(start) = find("START").filter(|e| !e.2.is_empty()) {
        out.push_str(&format!("  command    {}\n", start.2));
    }
    if let Some(r) = &s.record {
        out.push_str(&format!("  recording  {}\n", r.display()));
    }

    if view == View::Files {
        match &s.files {
            Some(files) => out.push_str(files),
            None => out.push_str("  No file trace (fs.trace).\n"),
        }
        return out;
    }
    if s.files.is_some() {
        out.push_str("  files      traced (--files)\n");
    }

    let connections: Vec<&(Option<u64>, &str, &str)> = events
        .iter()
        .filter(|e| KINDS.iter().any(|(k, _)| *k == e.1))
        .collect();
    if connections.is_empty() {
        out.push_str("  No connection.\n");
        return out;
    }
    if view == View::Detail {
        for (time, kind, target) in connections {
            let at = time.map(|t| clock.time(t)).unwrap_or_default();
            out.push_str(&format!("    {at:<8}  {kind:<6}  {target}\n"));
        }
        return out;
    }
    for (kind, title) in KINDS {
        let mut targets: BTreeMap<&str, Tally> = BTreeMap::new();
        for (time, _, target) in connections.iter().filter(|e| e.1 == kind) {
            let tally = targets.entry(target).or_insert(Tally {
                count: 0,
                first: *time,
                last: *time,
            });
            tally.count += 1;
            tally.last = *time;
        }
        if targets.is_empty() {
            continue;
        }
        out.push_str(&format!("  {title}\n"));
        let mut rows: Vec<(&str, Tally)> = targets.into_iter().collect();
        rows.sort_by_key(|(target, tally)| (tally.first, *target));
        for (target, tally) in rows {
            let when = span(clock, tally.first, tally.last);
            out.push_str(&format!(
                "    {when:<SPAN$}  {:>4}  {target}\n",
                tally.count
            ));
        }
    }
    out
}

/// The sessions, oldest first, separated by a blank line. With `detail`,
/// every connection in order instead of one line per target.
pub fn render(sessions: &[Session], now: u64, clock: &Clock, view: View) -> String {
    let total = sessions.len();
    let blocks: Vec<String> = sessions
        .iter()
        .enumerate()
        .map(|(i, s)| render_session(s, i + 1, total, now, clock, view))
        .collect();
    blocks.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    const PARIS: Clock = Clock { offset: 3600 };
    // 2026-12-17 09:42:11 UTC
    const T: u64 = 1_797_500_531;

    fn session(text: &str, alive: bool) -> Session {
        Session {
            started: Some(T),
            text: text.into(),
            alive,
            record: None,
            files: None,
        }
    }

    #[test]
    fn times_follow_the_local_offset() {
        assert_eq!(PARIS.date_time(T), "2026-12-17 10:42:11");
        assert_eq!(Clock { offset: 0 }.date_time(T), "2026-12-17 09:42:11");
        assert_eq!(
            Clock { offset: -18_000 }.date_time(0),
            "1969-12-31 19:00:00"
        );
        assert_eq!(
            Clock { offset: 0 }.date_time(951_782_400),
            "2000-02-29 00:00:00"
        );
        assert_eq!(parse_offset("+0100\n"), Some(3600));
        assert_eq!(parse_offset("-0530"), Some(-19_800));
        assert_eq!(parse_offset("CET"), None);
    }

    #[test]
    fn a_finished_session_shows_its_command_duration_and_targets() {
        let text = format!(
            "{T} START steam-run game\n{a} OK api.example.com:443\n{b} DENIED t.example.net:443 (domain not in the list)\n{c} OK api.example.com:443\n{d} END 0\n",
            a = T + 2,
            b = T + 3,
            c = T + 50,
            d = T + 55
        );
        let out = render(&[session(&text, false)], T + 100, &PARIS, View::Summary);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(
            lines[0],
            "── Session 1 of 1 ── 2026-12-17 10:42:11 ── 55 s ── exit 0"
        );
        assert_eq!(lines[1], "  command    steam-run game");
        assert_eq!(lines[2], "  Denied");
        assert_eq!(
            lines[3],
            "    10:42:14                1  t.example.net:443 (domain not in the list)"
        );
        assert_eq!(lines[4], "  Allowed");
        assert_eq!(
            lines[5],
            "    10:42:13 → 10:43:01     2  api.example.com:443"
        );
    }

    #[test]
    fn detail_lists_every_connection_in_order() {
        let text = format!(
            "{T} START shell\n{a} OK a.example.com:443\n{b} DENIED b.example.com:443 (x)\n",
            a = T + 1,
            b = T + 2
        );
        let out = render(&[session(&text, true)], T + 30, &PARIS, View::Detail);
        assert!(out.starts_with("── Session 1 of 1 ── 2026-12-17 10:42:11 ── 30 s ── running\n"));
        assert!(out.contains("    10:42:12  OK      a.example.com:443\n"));
        assert!(out.contains("    10:42:13  DENIED  b.example.com:443 (x)\n"));
    }

    #[test]
    fn a_session_without_an_end_is_running_or_interrupted() {
        let text = format!("{T} START shell\n");
        let out = render(&[session(&text, false)], T + 9, &PARIS, View::Summary);
        assert_eq!(
            out,
            "── Session 1 of 1 ── 2026-12-17 10:42:11 ── interrupted\n  command    shell\n  No connection.\n"
        );
    }

    #[test]
    fn sessions_are_numbered_and_separated() {
        let out = render(
            &[session("", false), session("", false)],
            T,
            &PARIS,
            View::Summary,
        );
        assert!(out.contains("── Session 1 of 2 "));
        assert!(out.contains("\n\n── Session 2 of 2 "));
    }

    #[test]
    fn the_file_view_replaces_the_connections() {
        let text = format!("{T} START shell\n{a} OK a.example.com:443\n", a = T + 1);
        let mut traced = session(&text, true);
        traced.files = Some("  Refused\n    10:42:12      1  /data/f\n".into());
        let out = render(&[traced, session(&text, true)], T + 5, &PARIS, View::Files);
        assert!(out.contains("  command    shell\n  Refused\n    10:42:12      1  /data/f\n"));
        assert!(out.contains("  No file trace (fs.trace).\n"));
        assert!(!out.contains("a.example.com"));
    }

    #[test]
    fn logs_without_times_are_still_read() {
        let out = render(
            &[session(
                "OK a.example.com:443\nOK a.example.com:443\n",
                false,
            )],
            T,
            &PARIS,
            View::Summary,
        );
        assert!(out.contains("  Allowed\n"));
        assert!(out.contains("     2  a.example.com:443\n"));
    }
}
