//! main.rs — Sentinel detection engine entry point.
//!
//! Build: cargo build --release
//! Run:   ./target/release/sentinel-engine <log_path> <rules_path> <alerts_out_path>

mod engine;
mod log_parser;
mod rules;

use engine::Alert;
use std::env;
use std::fs;
use std::process;
use std::time::Instant;

fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn write_alerts_json(path: &str, alerts: &[Alert], total_lines: usize, parsed_lines: usize, elapsed_ms: f64, threads: usize) -> std::io::Result<()> {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"meta\": {\n");
    out.push_str("    \"stage\": \"rust-engine\",\n");
    out.push_str(&format!("    \"total_lines\": {},\n", total_lines));
    out.push_str(&format!("    \"parsed_lines\": {},\n", parsed_lines));
    out.push_str(&format!("    \"unparsed_lines\": {},\n", total_lines - parsed_lines));
    out.push_str(&format!("    \"threads_used\": {},\n", threads));
    out.push_str(&format!("    \"elapsed_ms\": {:.3},\n", elapsed_ms));
    out.push_str(&format!("    \"alert_count\": {}\n", alerts.len()));
    out.push_str("  },\n");
    out.push_str("  \"alerts\": [\n");

    for (i, a) in alerts.iter().enumerate() {
        out.push_str("    {\n");
        out.push_str(&format!("      \"rule_id\": \"{}\",\n", json_escape(&a.rule_id)));
        out.push_str(&format!("      \"severity\": \"{}\",\n", a.severity));
        out.push_str(&format!("      \"description\": \"{}\",\n", json_escape(&a.description)));
        out.push_str(&format!("      \"ip\": \"{}\",\n", a.ip));
        out.push_str(&format!("      \"match_count\": {},\n", a.match_count));
        out.push_str(&format!("      \"first_seen\": {},\n", a.first_seen));
        out.push_str(&format!("      \"last_seen\": {},\n", a.last_seen));
        out.push_str(&format!("      \"sample_path\": \"{}\"\n", json_escape(&a.sample_path)));
        out.push_str(if i + 1 < alerts.len() { "    },\n" } else { "    }\n" });
    }

    out.push_str("  ]\n");
    out.push_str("}\n");

    fs::write(path, out)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let log_path = args.get(1).cloned().unwrap_or_else(|| "../data/access.log".to_string());
    let rules_path = args.get(2).cloned().unwrap_or_else(|| "../data/rules.json".to_string());
    let out_path = args.get(3).cloned().unwrap_or_else(|| "../data/alerts.json".to_string());

    let raw = match fs::read_to_string(&log_path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("[rust-engine] ERROR: could not read {}: {}", log_path, e);
            process::exit(1);
        }
    };

    let rule_set = match rules::load_rules(&rules_path) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("[rust-engine] ERROR: could not load rules from {}: {}", rules_path, e);
            process::exit(1);
        }
    };

    let lines: Vec<&str> = raw.lines().filter(|l| !l.is_empty()).collect();
    let total_lines = lines.len();

    let start = Instant::now();

    let entries: Vec<log_parser::LogEntry> =
        lines.iter().filter_map(|l| log_parser::parse_line(l)).collect();
    let parsed_lines = entries.len();

    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).min(8);
    let alerts = engine::run_detection(&entries, &rule_set, threads);

    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;

    if let Err(e) = write_alerts_json(&out_path, &alerts, total_lines, parsed_lines, elapsed_ms, threads) {
        eprintln!("[rust-engine] ERROR: could not write {}: {}", out_path, e);
        process::exit(1);
    }

    println!(
        "[rust-engine] Parsed {}/{} lines using {} rules across {} threads in {:.2} ms",
        parsed_lines,
        total_lines,
        rule_set.len(),
        threads,
        elapsed_ms
    );
    println!("[rust-engine] Raised {} alert(s) -> {}", alerts.len(), out_path);

    let critical = alerts.iter().filter(|a| a.severity == "critical").count();
    let high = alerts.iter().filter(|a| a.severity == "high").count();
    if critical > 0 || high > 0 {
        println!("[rust-engine]   {} critical, {} high severity", critical, high);
    }
}
