//! engine.rs — the actual detection engine. Groups parsed log entries by
//! IP, then fans work out across a small thread pool: each thread owns a
//! slice of IPs and evaluates every rule against just that IP's entries
//! (both threshold/sliding-window rules and pattern rules), producing
//! `Alert`s that are merged back on the main thread.

use crate::log_parser::LogEntry;
use crate::rules::{Rule, RuleKind};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::thread;

#[derive(Debug, Clone)]
pub struct Alert {
    pub rule_id: String,
    pub severity: String,
    pub description: String,
    pub ip: String,
    pub match_count: usize,
    pub first_seen: i64,
    pub last_seen: i64,
    pub sample_path: String,
}

/// Groups entries by IP, preserving chronological order within each group
/// (the input is assumed sorted by timestamp already, which the Ruby
/// generator guarantees, but we sort defensively regardless).
fn group_by_ip(entries: &[LogEntry]) -> HashMap<String, Vec<&LogEntry>> {
    let mut map: HashMap<String, Vec<&LogEntry>> = HashMap::new();
    for e in entries {
        map.entry(e.ip.clone()).or_default().push(e);
    }
    for v in map.values_mut() {
        v.sort_by_key(|e| e.timestamp);
    }
    map
}

fn matches_threshold_criteria(
    e: &LogEntry,
    path_prefix: &Option<String>,
    statuses: &Option<Vec<u16>>,
) -> bool {
    let path_ok = match path_prefix {
        Some(p) => e.path.starts_with(p.as_str()),
        None => true,
    };
    let status_ok = match statuses {
        Some(list) => list.contains(&e.status),
        None => true,
    };
    path_ok && status_ok
}

/// Sliding-window evaluation: for a chronologically sorted slice of a
/// single IP's matching entries, finds the first window (of length
/// `window_seconds`) containing at least `threshold` entries. Returns
/// that window's stats if found.
fn find_threshold_breach(
    matching: &[&LogEntry],
    window_seconds: i64,
    threshold: usize,
) -> Option<(usize, i64, i64)> {
    if matching.len() < threshold {
        return None;
    }

    // Two-pointer sliding window over the (already time-sorted) matches.
    let mut left = 0usize;
    for right in 0..matching.len() {
        while matching[right].timestamp - matching[left].timestamp > window_seconds {
            left += 1;
        }
        let count = right - left + 1;
        if count >= threshold {
            return Some((count, matching[left].timestamp, matching[right].timestamp));
        }
    }
    None
}

/// Evaluates every rule against a single IP's entries, returning any
/// alerts produced.
fn evaluate_ip(ip: &str, entries: &[&LogEntry], rules: &[Rule]) -> Vec<Alert> {
    let mut alerts = Vec::new();

    for rule in rules {
        match &rule.kind {
            RuleKind::Threshold { path_prefix, statuses, window_seconds, threshold } => {
                let matching: Vec<&&LogEntry> = entries
                    .iter()
                    .filter(|e| matches_threshold_criteria(e, path_prefix, statuses))
                    .collect();
                let matching: Vec<&LogEntry> = matching.into_iter().copied().collect();

                if let Some((count, first, last)) =
                    find_threshold_breach(&matching, *window_seconds, *threshold)
                {
                    alerts.push(Alert {
                        rule_id: rule.id.clone(),
                        severity: rule.severity.clone(),
                        description: rule.description.clone(),
                        ip: ip.to_string(),
                        match_count: count,
                        first_seen: first,
                        last_seen: last,
                        sample_path: matching.first().map(|e| e.path.clone()).unwrap_or_default(),
                    });
                }
            }
            RuleKind::Pattern { query_contains } => {
                let matches: Vec<&&LogEntry> = entries
                    .iter()
                    .filter(|e| {
                        e.query
                            .as_ref()
                            .map(|q| query_contains.iter().any(|p| q.contains(p.as_str())))
                            .unwrap_or(false)
                    })
                    .collect();

                if !matches.is_empty() {
                    let first = matches.iter().map(|e| e.timestamp).min().unwrap();
                    let last = matches.iter().map(|e| e.timestamp).max().unwrap();
                    alerts.push(Alert {
                        rule_id: rule.id.clone(),
                        severity: rule.severity.clone(),
                        description: rule.description.clone(),
                        ip: ip.to_string(),
                        match_count: matches.len(),
                        first_seen: first,
                        last_seen: last,
                        sample_path: matches.first().map(|e| e.path.clone()).unwrap_or_default(),
                    });
                }
            }
        }
    }

    alerts
}

/// Runs detection across all entries using `num_threads` worker threads,
/// each owning a disjoint slice of IPs. Returns all alerts, sorted by
/// severity rank then by match_count descending.
pub fn run_detection(entries: &[LogEntry], rules: &[Rule], num_threads: usize) -> Vec<Alert> {
    let grouped = group_by_ip(entries);
    let ips: Vec<String> = grouped.keys().cloned().collect();

    let num_threads = num_threads.max(1).min(ips.len().max(1));
    let chunk_size = (ips.len() + num_threads - 1) / num_threads.max(1);

    // Wrap shared read-only data in Arc so every worker thread can borrow
    // it without copying; grouped IP -> entries map is cloned once into
    // an Arc<HashMap<...>> of owned LogEntry vectors up front, since the
    // original slice `entries` cannot outlive this function's stack frame
    // across a 'static thread::spawn boundary.
    let owned_groups: HashMap<String, Vec<LogEntry>> = grouped
        .into_iter()
        .map(|(ip, refs)| (ip, refs.into_iter().cloned().collect()))
        .collect();
    let owned_groups = Arc::new(owned_groups);
    let rules = Arc::new(rules.to_vec());
    let results = Arc::new(Mutex::new(Vec::new()));

    let mut handles = Vec::new();

    for chunk in ips.chunks(chunk_size.max(1)) {
        let chunk_ips: Vec<String> = chunk.to_vec();
        let groups = Arc::clone(&owned_groups);
        let rules = Arc::clone(&rules);
        let results = Arc::clone(&results);

        let handle = thread::spawn(move || {
            let mut local_alerts = Vec::new();
            for ip in &chunk_ips {
                if let Some(ip_entries) = groups.get(ip) {
                    let refs: Vec<&LogEntry> = ip_entries.iter().collect();
                    local_alerts.extend(evaluate_ip(ip, &refs, &rules));
                }
            }
            let mut guard = results.lock().expect("results mutex poisoned");
            guard.extend(local_alerts);
        });

        handles.push(handle);
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }

    let mut all_alerts = Arc::try_unwrap(results)
        .expect("results Arc still has other owners")
        .into_inner()
        .expect("results mutex poisoned");

    all_alerts.sort_by(|a, b| {
        severity_rank(&b.severity)
            .cmp(&severity_rank(&a.severity))
            .then(b.match_count.cmp(&a.match_count))
    });

    all_alerts
}

fn severity_rank(s: &str) -> u8 {
    match s {
        "critical" => 3,
        "high" => 2,
        "medium" => 1,
        _ => 0,
    }
}
