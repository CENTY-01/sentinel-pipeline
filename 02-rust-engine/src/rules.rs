//! rules.rs — the rule model shared by the engine, plus a small
//! hand-rolled JSON parser to load `data/rules.json` (compiled from the
//! Ruby DSL). No external crates — this keeps the engine dependency-free
//! and buildable fully offline.

use std::collections::HashMap;
use std::fs;

#[derive(Debug, Clone)]
pub enum RuleKind {
    /// Fires when `threshold` matching entries from the same IP occur
    /// within `window_seconds`.
    Threshold {
        path_prefix: Option<String>,
        statuses: Option<Vec<u16>>,
        window_seconds: i64,
        threshold: usize,
    },
    /// Fires immediately whenever a line's query string contains any of
    /// these substrings.
    Pattern { query_contains: Vec<String> },
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub id: String,
    pub severity: String,
    pub description: String,
    pub kind: RuleKind,
}

// --- minimal JSON parsing (object/array/string/number/null only) ---

#[derive(Debug, Clone)]
enum Json {
    Object(HashMap<String, Json>),
    Array(Vec<Json>),
    Str(String),
    Num(f64),
    Null,
}

struct Parser<'a> {
    chars: std::iter::Peekable<std::str::Chars<'a>>,
}

impl<'a> Parser<'a> {
    fn new(s: &'a str) -> Self {
        Parser { chars: s.chars().peekable() }
    }

    fn skip_ws(&mut self) {
        while matches!(self.chars.peek(), Some(c) if c.is_whitespace()) {
            self.chars.next();
        }
    }

    fn parse_value(&mut self) -> Result<Json, String> {
        self.skip_ws();
        match self.chars.peek() {
            Some('{') => self.parse_object(),
            Some('[') => self.parse_array(),
            Some('"') => self.parse_string().map(Json::Str),
            Some('n') => {
                for _ in 0..4 {
                    self.chars.next();
                }
                Ok(Json::Null)
            }
            Some(_) => self.parse_number(),
            None => Err("unexpected EOF".into()),
        }
    }

    fn parse_object(&mut self) -> Result<Json, String> {
        self.chars.next();
        let mut map = HashMap::new();
        loop {
            self.skip_ws();
            if self.chars.peek() == Some(&'}') {
                self.chars.next();
                break;
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.chars.next() != Some(':') {
                return Err("expected ':'".into());
            }
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.chars.peek() {
                Some(',') => {
                    self.chars.next();
                }
                Some('}') => {
                    self.chars.next();
                    break;
                }
                _ => return Err("expected ',' or '}'".into()),
            }
        }
        Ok(Json::Object(map))
    }

    fn parse_array(&mut self) -> Result<Json, String> {
        self.chars.next();
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if self.chars.peek() == Some(&']') {
                self.chars.next();
                break;
            }
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.chars.peek() {
                Some(',') => {
                    self.chars.next();
                }
                Some(']') => {
                    self.chars.next();
                    break;
                }
                _ => return Err("expected ',' or ']'".into()),
            }
        }
        Ok(Json::Array(items))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.skip_ws();
        if self.chars.next() != Some('"') {
            return Err("expected opening quote".into());
        }
        let mut s = String::new();
        loop {
            match self.chars.next() {
                Some('"') => break,
                Some('\\') => {
                    if let Some(n) = self.chars.next() {
                        s.push(n);
                    }
                }
                Some(c) => s.push(c),
                None => return Err("unterminated string".into()),
            }
        }
        Ok(s)
    }

    fn parse_number(&mut self) -> Result<Json, String> {
        let mut s = String::new();
        while let Some(&c) = self.chars.peek() {
            if c.is_ascii_digit() || c == '-' || c == '.' {
                s.push(c);
                self.chars.next();
            } else {
                break;
            }
        }
        s.parse::<f64>().map(Json::Num).map_err(|e| e.to_string())
    }
}

impl Json {
    fn as_object(&self) -> Option<&HashMap<String, Json>> {
        if let Json::Object(m) = self { Some(m) } else { None }
    }
    fn as_array(&self) -> Option<&Vec<Json>> {
        if let Json::Array(a) = self { Some(a) } else { None }
    }
    fn as_str(&self) -> Option<&str> {
        if let Json::Str(s) = self { Some(s) } else { None }
    }
    fn as_num(&self) -> Option<f64> {
        if let Json::Num(n) = self { Some(*n) } else { None }
    }
}

fn u16_array(j: &Json) -> Option<Vec<u16>> {
    j.as_array().map(|a| a.iter().filter_map(|v| v.as_num()).map(|n| n as u16).collect())
}

fn string_array(j: &Json) -> Option<Vec<String>> {
    j.as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
}

pub fn load_rules(path: &str) -> Result<Vec<Rule>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("could not read {}: {}", path, e))?;
    let mut parser = Parser::new(&text);
    let root = parser.parse_value()?;
    let root_obj = root.as_object().ok_or("root is not an object")?;
    let rules_json = root_obj.get("rules").and_then(Json::as_array).ok_or("missing 'rules' array")?;

    let mut rules = Vec::new();

    for item in rules_json {
        let obj = item.as_object().ok_or("rule entry is not an object")?;
        let id = obj.get("id").and_then(Json::as_str).ok_or("rule missing 'id'")?.to_string();
        let rtype = obj.get("type").and_then(Json::as_str).ok_or("rule missing 'type'")?;
        let severity = obj.get("severity").and_then(Json::as_str).unwrap_or("medium").to_string();
        let description = obj.get("description").and_then(Json::as_str).unwrap_or("").to_string();

        let kind = match rtype {
            "threshold" => {
                let path_prefix = obj.get("path_prefix").and_then(Json::as_str).map(str::to_string);
                let statuses = obj.get("statuses").and_then(u16_array);
                let window_seconds = obj
                    .get("window_seconds")
                    .and_then(Json::as_num)
                    .ok_or_else(|| format!("rule '{}': missing window_seconds", id))? as i64;
                let threshold = obj
                    .get("threshold")
                    .and_then(Json::as_num)
                    .ok_or_else(|| format!("rule '{}': missing threshold", id))? as usize;

                RuleKind::Threshold { path_prefix, statuses, window_seconds, threshold }
            }
            "pattern" => {
                let query_contains = obj
                    .get("query_contains")
                    .and_then(string_array)
                    .ok_or_else(|| format!("rule '{}': missing query_contains", id))?;
                RuleKind::Pattern { query_contains }
            }
            other => return Err(format!("rule '{}': unknown type '{}'", id, other)),
        };

        rules.push(Rule { id, severity, description, kind });
    }

    Ok(rules)
}
