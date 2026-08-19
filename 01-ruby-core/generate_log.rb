#!/usr/bin/env ruby
# frozen_string_literal: true
#
# generate_log.rb — synthesizes a web server access log (Apache/nginx
# "combined" format) with realistic baseline traffic PLUS three kinds of
# deliberately injected attacks, so the Rust engine has real signal to
# detect:
#
#   1. Brute-force login attempts  (many 401s on /login from one IP, fast)
#   2. Directory/path scanning     (many distinct 404s from one IP, fast)
#   3. SQL injection attempts      (malicious query strings on any request)
#
# Usage: ruby generate_log.rb [normal_requests] [output_path]

require 'time'

NORMAL_REQUESTS = (ARGV[0] || 4000).to_i
OUTPUT_PATH = ARGV[1] || File.expand_path('../data/access.log', __dir__)

NORMAL_PATHS = [
  '/', '/index.html', '/about', '/products', '/products/42', '/cart',
  '/checkout', '/api/v1/users', '/api/v1/orders', '/static/app.js',
  '/static/style.css', '/images/logo.png', '/blog/how-we-built-this',
  '/contact', '/search?q=shoes'
].freeze

SCAN_PATHS = [
  '/.env', '/.git/config', '/wp-admin', '/wp-login.php', '/admin/config.php',
  '/phpmyadmin', '/.aws/credentials', '/config.yml', '/backup.sql',
  '/server-status', '/.ssh/id_rsa', '/vendor/.env', '/debug', '/console',
  '/actuator/env', '/api/../../etc/passwd'
].freeze

SQLI_PAYLOADS = [
  "' OR '1'='1", "1' UNION SELECT username,password FROM users--",
  "admin'--", "' OR 1=1--", "1; DROP TABLE users;--",
  "' UNION SELECT NULL,NULL,NULL--"
].freeze

USER_AGENTS = [
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15',
  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36',
  'curl/8.4.0',
  'python-requests/2.31.0'
].freeze

def random_normal_ip
  "198.51.100.#{rand(2..250)}"
end

def random_attacker_ip
  # small fixed pool so attacks visibly cluster on a handful of IPs
  ["203.0.113.#{rand(10..15)}", "203.0.113.#{rand(80..83)}", "192.0.2.#{rand(60..64)}"].sample
end

def fmt_time(t)
  t.strftime('%d/%b/%Y:%H:%M:%S %z')
end

def log_line(ip, time, method, path, status, size, ua)
  %(#{ip} - - [#{fmt_time(time)}] "#{method} #{path} HTTP/1.1" #{status} #{size} "-" "#{ua}")
end

events = []
base_time = Time.new(2026, 8, 19, 0, 0, 0, '+00:00')

# --- Baseline normal traffic, spread across the day ---
NORMAL_REQUESTS.times do
  t = base_time + rand(0..86_399)
  events << {
    time: t,
    line: log_line(
      random_normal_ip, t, 'GET', NORMAL_PATHS.sample,
      [200, 200, 200, 200, 304, 404].sample, rand(200..15_000), USER_AGENTS.sample
    )
  }
end

# --- Attack 1: brute-force login bursts (3 separate attacker IPs) ---
3.times do
  attacker_ip = random_attacker_ip
  burst_start = base_time + rand(0..80_000)
  attempts = rand(12..25)
  attempts.times do |i|
    t = burst_start + (i * rand(1..4)) # tight burst: a few seconds apart
    events << {
      time: t,
      line: log_line(attacker_ip, t, 'POST', '/login', 401, 512, 'curl/8.4.0')
    }
  end
end

# --- Attack 2: directory/path scanning bursts (3 separate attacker IPs) ---
3.times do
  attacker_ip = random_attacker_ip
  burst_start = base_time + rand(0..80_000)
  SCAN_PATHS.shuffle.each_with_index do |path, i|
    t = burst_start + (i * rand(1..3))
    events << {
      time: t,
      line: log_line(attacker_ip, t, 'GET', path, 404, rand(150..400), 'python-requests/2.31.0')
    }
  end
end

# --- Attack 3: SQL injection attempts scattered through the day ---
14.times do
  t = base_time + rand(0..86_399)
  ip = random_attacker_ip
  path = "/search?q=#{SQLI_PAYLOADS.sample}"
  events << {
    time: t,
    line: log_line(ip, t, 'GET', path, [200, 500].sample, rand(200..2000), USER_AGENTS.sample)
  }
end

events.sort_by! { |e| e[:time] }

Dir.mkdir(File.dirname(OUTPUT_PATH)) unless Dir.exist?(File.dirname(OUTPUT_PATH))

File.open(OUTPUT_PATH, 'w') do |f|
  events.each { |e| f.puts(e[:line]) }
end

puts "[ruby-core] Generated #{events.size} log lines (#{NORMAL_REQUESTS} baseline + attacks) -> #{OUTPUT_PATH}"
puts '[ruby-core] Injected: 3 brute-force bursts, 3 path-scanning bursts, 14 SQLi attempts'
