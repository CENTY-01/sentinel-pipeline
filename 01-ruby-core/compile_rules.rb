#!/usr/bin/env ruby
# frozen_string_literal: true
#
# compile_rules.rb — loads every rule in rules/*.rb (written using the
# DSL in rule_dsl.rb) and compiles them to data/rules.json, which the
# Rust engine reads. This keeps rule *authoring* pleasant (Ruby DSL)
# while keeping the detection *engine* fast and safe (Rust), with a
# plain JSON contract between them.

require 'json'
require_relative 'rule_dsl'

RULES_DIR = File.expand_path('rules', __dir__)
OUTPUT_PATH = ARGV[0] || File.expand_path('../data/rules.json', __dir__)

ruleset = load_rule_files(RULES_DIR)

if ruleset.rules.empty?
  warn '[ruby-core] WARNING: no rules were loaded — check rules/*.rb'
  exit 1
end

Dir.mkdir(File.dirname(OUTPUT_PATH)) unless Dir.exist?(File.dirname(OUTPUT_PATH))
File.write(OUTPUT_PATH, JSON.pretty_generate(ruleset.to_h))

puts "[ruby-core] Compiled #{ruleset.rules.size} rules -> #{OUTPUT_PATH}"
ruleset.rules.each do |r|
  h = r.to_h
  puts "  - #{h[:id].ljust(24)} [#{h[:type]}, #{h[:severity]}]"
end
