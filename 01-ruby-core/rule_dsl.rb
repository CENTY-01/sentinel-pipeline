# frozen_string_literal: true
#
# rule_dsl.rb — a small internal DSL for writing detection rules.
#
# Two rule "shapes" are supported:
#
#   pattern rules   — fire immediately whenever a single log line matches
#                      (e.g. a SQL injection payload in the query string)
#
#   threshold rules — fire when N matching lines from the SAME IP occur
#                      within a sliding time window (e.g. brute force)
#
# Rules are written using the DSL in rules/*.rb (see that directory), then
# compiled to plain JSON by compile_rules.rb so the Rust engine — which
# has no Ruby runtime — can consume them without needing to parse Ruby.

class Rule
  # Note: window_seconds, threshold, query_contains, severity, and
  # description are deliberately NOT in attr_reader — those names are
  # also used below as DSL setter methods (e.g. `severity 'high'` inside
  # a rule block). validate!/to_h read the underlying @ivars directly.
  attr_reader :id, :type, :path_prefix, :statuses

  def initialize(id)
    @id = id
    @type = nil
    @severity = 'medium'
    @description = ''
    @path_prefix = nil
    @statuses = nil
    @window_seconds = nil
    @threshold = nil
    @query_contains = nil
  end

  # --- DSL methods, called from within a `rule "id" do ... end` block ---

  def match(path: nil, status: nil)
    @type = 'threshold'
    @path_prefix = path
    @statuses = Array(status) if status
  end

  def query_contains(*patterns)
    @type = 'pattern'
    @query_contains = patterns
  end

  def window_seconds(seconds)
    @window_seconds = seconds
  end

  def threshold(count)
    @threshold = count
  end

  def severity(level)
    @severity = level.to_s
  end

  def description(text)
    @description = text
  end

  # --- validation + serialization ---

  def validate!
    raise "Rule '#{id}' has no type — call `match` or `query_contains`" if type.nil?

    if type == 'threshold'
      raise "Rule '#{id}': threshold rules need `window_seconds`" unless @window_seconds
      raise "Rule '#{id}': threshold rules need `threshold`" unless @threshold
    end

    if type == 'pattern' && (@query_contains.nil? || @query_contains.empty?)
      raise "Rule '#{id}': pattern rules need at least one `query_contains` value"
    end
  end

  def to_h
    base = {
      id: id,
      type: type,
      severity: @severity,
      description: @description
    }

    if type == 'threshold'
      base[:path_prefix] = path_prefix
      base[:statuses] = statuses
      base[:window_seconds] = @window_seconds
      base[:threshold] = @threshold
    else
      base[:query_contains] = @query_contains
    end

    base
  end
end

class RuleSet
  attr_reader :rules

  def initialize
    @rules = []
  end

  def rule(id, &block)
    r = Rule.new(id)
    r.instance_eval(&block)
    r.validate!
    @rules << r
  end

  def to_h
    { rules: rules.map(&:to_h) }
  end
end

# Loads every *.rb file in `dir`, evaluating each inside a fresh RuleSet
# (using `rule "..." do ... end` at the top level of those files), and
# returns the merged RuleSet.
def load_rule_files(dir)
  merged = RuleSet.new

  Dir.glob(File.join(dir, '*.rb')).sort.each do |file|
    merged.instance_eval(File.read(file), file)
  end

  merged
end
