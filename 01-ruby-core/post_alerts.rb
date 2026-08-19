#!/usr/bin/env ruby
# frozen_string_literal: true
#
# post_alerts.rb — reads data/alerts.json (written by the Rust engine)
# and POSTs the alert list to the Java AlertDispatcher service, using
# only Ruby's standard library (net/http + json — no gems needed).
#
# Usage: ruby post_alerts.rb [dispatcher_base_url] [alerts_json_path]

require 'json'
require 'net/http'
require 'uri'

BASE_URL = ARGV[0] || 'http://localhost:8081'
ALERTS_PATH = ARGV[1] || File.expand_path('../data/alerts.json', __dir__)

unless File.exist?(ALERTS_PATH)
  warn "[ruby-core] ERROR: #{ALERTS_PATH} not found — run the Rust engine first"
  exit 1
end

report = JSON.parse(File.read(ALERTS_PATH))
alerts = report['alerts'] || []

if alerts.empty?
  puts '[ruby-core] No alerts to post — nothing to do.'
  exit 0
end

uri = URI.join(BASE_URL, '/alerts')

begin
  response = Net::HTTP.post(uri, alerts.to_json, 'Content-Type' => 'application/json')
rescue Errno::ECONNREFUSED
  warn "[ruby-core] ERROR: could not connect to dispatcher at #{BASE_URL}."
  warn '[ruby-core] Make sure the Java AlertDispatcher is running (see 04-java-dispatcher).'
  exit 1
end

if response.code.to_i.between?(200, 299)
  body = JSON.parse(response.body)
  puts "[ruby-core] Posted #{alerts.size} alert(s) to #{uri} -> dispatcher now holds #{body['total']} total"
else
  warn "[ruby-core] ERROR: dispatcher returned HTTP #{response.code}: #{response.body}"
  exit 1
end
