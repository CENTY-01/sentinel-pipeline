//! log_parser.rs — parses Apache/nginx "combined" format access log
//! lines into a structured `LogEntry`, with no external dependencies
//! (no regex crate — this is a small hand-rolled parser tuned to the
//! exact format `generate_log.rb` emits):
//!
//!   203.0.113.45 - - [19/Aug/2026:10:15:32 +0000] "GET /login HTTP/1.1" 401 512 "-" "UA"

#[derive(Debug, Clone)]
pub struct LogEntry {
    pub ip: String,
    pub timestamp: i64, // seconds since an arbitrary epoch for this log (relative ordering only)
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub status: u16,
}

/// Parses `dd/Mon/yyyy:HH:MM:SS +ZZZZ` into a monotonically increasing
/// integer number of seconds within the day (good enough for windowing
/// within a single day of synthetic logs; ignores the +ZZZZ offset,
/// which is constant in this dataset).
fn parse_timestamp(raw: &str) -> Option<i64> {
    // raw like: 19/Aug/2026:10:15:32 +0000
    let colon_time = raw.split(':').collect::<Vec<_>>();
    // colon_time = ["19/Aug/2026", "10", "15", "32 +0000"]
    if colon_time.len() < 4 {
        return None;
    }
    let hh: i64 = colon_time[1].parse().ok()?;
    let mm: i64 = colon_time[2].parse().ok()?;
    let ss_and_tz = colon_time[3];
    let ss: i64 = ss_and_tz.split_whitespace().next()?.parse().ok()?;

    // day is embedded in colon_time[0] as dd/Mon/yyyy — parse the day too
    // so the window logic is correct even for multi-day logs.
    let date_parts: Vec<&str> = colon_time[0].split('/').collect();
    let day: i64 = date_parts.first()?.parse().ok()?;

    Some(day * 86_400 + hh * 3600 + mm * 60 + ss)
}

pub fn parse_line(line: &str) -> Option<LogEntry> {
    // IP: everything up to first space
    let mut rest = line;
    let sp = rest.find(' ')?;
    let ip = rest[..sp].to_string();
    rest = &rest[sp + 1..];

    // Skip "- - "
    let ident_end = rest.find('[')?;
    rest = &rest[ident_end..];

    // Timestamp inside [ ... ]
    if !rest.starts_with('[') {
        return None;
    }
    let close = rest.find(']')?;
    let ts_raw = &rest[1..close];
    let timestamp = parse_timestamp(ts_raw)?;
    rest = &rest[close + 1..];

    // Request line inside " ... "
    let q1 = rest.find('"')?;
    rest = &rest[q1 + 1..];
    let q2 = rest.find('"')?;
    let request = &rest[..q2];
    rest = &rest[q2 + 1..];

    let mut req_parts = request.split_whitespace();
    let method = req_parts.next()?.to_string();
    let full_path = req_parts.next()?.to_string();

    let (path, query) = match full_path.find('?') {
        Some(idx) => (full_path[..idx].to_string(), Some(full_path[idx + 1..].to_string())),
        None => (full_path, None),
    };

    // status is the first token after the closing quote
    let status_str = rest.split_whitespace().next()?;
    let status: u16 = status_str.parse().ok()?;

    Some(LogEntry {
        ip,
        timestamp,
        method,
        path,
        query,
        status,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_normal_line() {
        let line = r#"198.51.100.10 - - [19/Aug/2026:19:22:15 +0000] "GET /search?q=shoes HTTP/1.1" 304 4790 "-" "Mozilla/5.0""#;
        let e = parse_line(line).expect("should parse");
        assert_eq!(e.ip, "198.51.100.10");
        assert_eq!(e.method, "GET");
        assert_eq!(e.path, "/search");
        assert_eq!(e.query.as_deref(), Some("q=shoes"));
        assert_eq!(e.status, 304);
    }

    #[test]
    fn parses_login_failure() {
        let line = r#"203.0.113.10 - - [19/Aug/2026:10:00:01 +0000] "POST /login HTTP/1.1" 401 512 "-" "curl/8.4.0""#;
        let e = parse_line(line).expect("should parse");
        assert_eq!(e.path, "/login");
        assert_eq!(e.status, 401);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_line("not a log line").is_none());
    }
}
