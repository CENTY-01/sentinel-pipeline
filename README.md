# Sentinel — a 5-language intrusion detection pipeline

Same five languages as before (Ruby, C++, Rust, Java, JavaScript), but
this time **Ruby and Rust do the heavy lifting**, while C++, Java, and
JS play small, focused supporting roles.

```
        RUBY (heavy)                  RUST (heavy)
  ┌───────────────────────┐    ┌────────────────────────┐
  │ generate_log.rb        │    │ log_parser.rs           │
  │ rule_dsl.rb (DSL)       │--->│ rules.rs                │
  │ rules/*.rb (rules)      │    │ engine.rs (multi-thread) │
  │ compile_rules.rb        │    │ main.rs                 │
  │ post_alerts.rb          │    └────────────────────────┘
  │ generate_report.rb      │              |
  └───────────────────────┘              v
         |            ^          data/alerts.json
         v            |                   |
  data/access.log  data/report.md         |
  data/rules.json                          v
         ^                          ┌─────────────┐
         |                          │ JAVA (light) │
  ┌──────────────┐                  │ AlertDispatcher│
  │ C++ (light)   │                  │ store/filter  │
  │ logcheck.cpp  │                  └─────────────┘
  │ pre-flight    │                          |
  │ FNV hash+sanity│                          v
  └──────────────┘                  ┌───────────────┐
                                     │ JS (light)     │
                                     │ serve.js       │
                                     │ index.html     │
                                     └───────────────┘
```

## Why each language, and how big its role is

| Language | Role | Size | What it does |
|---|---|---|---|
| **Ruby** | Rule authoring DSL, log generation, orchestration, reporting | **Heavy** | A real internal DSL (`rule "..." do ... end`) for writing detection rules, a synthetic attack-log generator, compiles rules to JSON, posts results over HTTP, renders a Markdown incident report |
| **Rust** | Detection engine | **Heavy** | Multi-module crate: hand-rolled log parser, rule model + JSON loader, multithreaded sliding-window/pattern detection engine, unit-tested |
| **C++** | Pre-flight check | Light | One file: FNV-1a checksum + a cheap malformed-line heuristic, run before the expensive Rust pass |
| **Java** | Alert storage service | Light | One file: JDK's built-in `HttpServer`, in-memory store, filter by severity — no frameworks |
| **JavaScript** | Dashboard | Light | A ~15-line static file server + one HTML file with vanilla JS `fetch` — no build step, no npm deps |

**No external dependencies anywhere** — every JSON producer/consumer
hand-rolls its own minimal parsing, so the whole thing builds and runs
fully offline with nothing but each language's standard toolchain.

## What the pipeline actually detects

The Ruby log generator embeds three realistic attack patterns into an
otherwise normal access log, and the Rust engine (driven by rules
*you* can edit in Ruby) catches all of them:

1. **Brute-force login** — 8+ failed `/login` attempts from one IP within 60s
2. **Directory scanning** — 10+ distinct 404s from one IP within 30s
3. **SQL injection** — query strings containing known injection markers

## Requirements

- Ruby 3.x
- A C++17 compiler (`g++`)
- Rust + Cargo
- JDK 17+
- Node.js 18+ (for global `fetch`, used by `post_alerts.rb`'s Java-side
  counterpart is not needed here — actually only the dashboard uses
  Node; `post_alerts.rb` uses Ruby's own `net/http`)

## Quick start

```bash
chmod +x run_pipeline.sh
./run_pipeline.sh
```

This runs the core chain: Ruby generates the log and compiles the
rules, C++ sanity-checks the log, Rust runs detection, and Ruby
renders `data/report.md`. Open that file to see the results.

### Optional: alert storage + live dashboard

In up to three more terminals:

```bash
# Terminal A — Java alert storage service
cd 04-java-dispatcher
javac AlertDispatcher.java
java AlertDispatcher 8081
```

```bash
# Terminal B — post the Rust engine's alerts into it
cd 01-ruby-core
ruby post_alerts.rb http://localhost:8081 ../data/alerts.json

# then try:
curl http://localhost:8081/alerts
curl http://localhost:8081/alerts/critical
```

```bash
# Terminal C — the dashboard
cd 05-js-dashboard
node serve.js 5173
# open http://localhost:5173
```

## Editing detection rules (no Rust knowledge required)

Rules live in `01-ruby-core/rules/*.rb`, written in the DSL defined by
`01-ruby-core/rule_dsl.rb`. Two shapes are supported:

```ruby
# fires when N matching requests from one IP land in a time window
rule 'my_threshold_rule' do
  match path: '/admin', status: [403]
  window_seconds 60
  threshold 5
  severity 'high'
  description 'Repeated 403s on /admin'
end

# fires immediately whenever a request's query string matches
rule 'my_pattern_rule' do
  query_contains 'some-bad-string', 'another-one'
  severity 'critical'
  description 'Known bad payload in query string'
end
```

Add a file, re-run `ruby compile_rules.rb`, then re-run the Rust engine
— no need to touch `02-rust-engine` at all. The Rust side only needs
to understand the two rule *shapes*, not any specific rule.

## Project layout

```
sentinel/
├── run_pipeline.sh
├── 01-ruby-core/
│   ├── generate_log.rb        # synthetic access log + embedded attacks
│   ├── rule_dsl.rb            # the DSL itself (Rule / RuleSet classes)
│   ├── rules/
│   │   ├── brute_force.rb
│   │   ├── path_scanning.rb
│   │   └── sql_injection.rb
│   ├── compile_rules.rb       # DSL -> data/rules.json
│   ├── post_alerts.rb         # posts alerts.json to the Java service
│   └── generate_report.rb     # alerts.json -> data/report.md
├── 02-rust-engine/
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs
│       ├── log_parser.rs      # hand-rolled log line parser (+ unit tests)
│       ├── rules.rs           # rule model + JSON loader
│       └── engine.rs          # multithreaded detection
├── 03-cpp-precheck/
│   └── logcheck.cpp
├── 04-java-dispatcher/
│   └── AlertDispatcher.java
├── 05-js-dashboard/
│   ├── serve.js
│   └── index.html
└── data/                      # generated at runtime
    ├── access.log
    ├── rules.json
    ├── alerts.json
    └── report.md
```
