#!/usr/bin/env bash
# run_pipeline.sh
#
# Builds and runs the core Sentinel pipeline:
#   Ruby (generate log + compile rules)
#     -> C++ (pre-flight sanity check)
#     -> Rust (detection engine)
#     -> Ruby (Markdown report)
#
# The Java dispatcher and JS dashboard are long-running servers, meant to
# be started separately — see README.md for those commands.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_DIR="$ROOT_DIR/data"
mkdir -p "$DATA_DIR"

echo "=============================================="
echo " Sentinel Pipeline"
echo "=============================================="

echo ""
echo "--- 1/5: Ruby — generate synthetic access log ---"
(cd "$ROOT_DIR/01-ruby-core" && ruby generate_log.rb 4000 "$DATA_DIR/access.log")

echo ""
echo "--- 1/5: Ruby — compile DSL rules to JSON ---"
(cd "$ROOT_DIR/01-ruby-core" && ruby compile_rules.rb "$DATA_DIR/rules.json")

echo ""
echo "--- 2/5: C++ — pre-flight sanity check ---"
(cd "$ROOT_DIR/03-cpp-precheck" && \
  g++ -std=c++17 -O2 -Wall -Wextra -o logcheck logcheck.cpp && \
  ./logcheck "$DATA_DIR/access.log")

echo ""
echo "--- 3/5: Rust — build & run detection engine ---"
(cd "$ROOT_DIR/02-rust-engine" && \
  cargo build --release --quiet && \
  ./target/release/sentinel-engine "$DATA_DIR/access.log" "$DATA_DIR/rules.json" "$DATA_DIR/alerts.json")

echo ""
echo "--- 1/5: Ruby — generate Markdown report ---"
(cd "$ROOT_DIR/01-ruby-core" && ruby generate_report.rb "$DATA_DIR/alerts.json" "$DATA_DIR/report.md")

echo ""
echo "=============================================="
echo " Core pipeline complete."
echo "   Alerts:  $DATA_DIR/alerts.json"
echo "   Report:  $DATA_DIR/report.md"
echo ""
echo " Optional next steps:"
echo "   Terminal A: cd 04-java-dispatcher && javac AlertDispatcher.java && java AlertDispatcher 8081"
echo "   Terminal B: cd 01-ruby-core && ruby post_alerts.rb http://localhost:8081 ../data/alerts.json"
echo "   Terminal C: cd 05-js-dashboard && node serve.js 5173   # then open http://localhost:5173"
echo "=============================================="
