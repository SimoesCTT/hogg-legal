//! Minimal JSON value, parser and serializer (std only).
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    pub fn obj(pairs: Vec<(&str, Json)>) -> Json {
        let mut m = BTreeMap::new();
        for (k, v) in pairs { m.insert(k.to_string(), v); }
        Json::Obj(m)
    }
    pub fn s(v: &str) -> Json { Json::Str(v.to_string()) }
    pub fn n(v: i64) -> Json { Json::Num(v as f64) }
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self { Json::Obj(m) => m.get(key), _ => None }
    }
    pub fn get_mut(&mut self, key: &str) -> Option<&mut Json> {
        match self { Json::Obj(m) => m.get_mut(key), _ => None }
    }
    pub fn set(&mut self, key: &str, v: Json) {
        if let Json::Obj(m) = self { m.insert(key.to_string(), v); }
    }
    pub fn as_str(&self) -> &str {
        match self { Json::Str(s) => s, _ => "" }
    }
    pub fn field(&self, key: &str) -> &str {
        self.get(key).map(|v| v.as_str()).unwrap_or("")
    }
    pub fn field_i64(&self, key: &str) -> i64 {
        match self.get(key) { Some(Json::Num(n)) => *n as i64, _ => 0 }
    }
    pub fn field_bool(&self, key: &str) -> bool {
        matches!(self.get(key), Some(Json::Bool(true)))
    }
    pub fn as_arr(&self) -> &[Json] {
        match self { Json::Arr(a) => a, _ => &[] }
    }
    pub fn to_string_pretty(&self) -> String { self.write(0) }
    fn write(&self, indent: usize) -> String {
        match self {
            Json::Null => "null".into(),
            Json::Bool(b) => b.to_string(),
            Json::Num(n) => {
                if n.fract() == 0.0 && n.abs() < 9e15 { format!("{}", *n as i64) }
                else { format!("{}", n) }
            }
            Json::Str(s) => quote(s),
            Json::Arr(a) => {
                if a.is_empty() { return "[]".into(); }
                let pad = "  ".repeat(indent + 1);
                let close = "  ".repeat(indent);
                let items: Vec<String> = a.iter().map(|v| format!("{}{}", pad, v.write(indent + 1))).collect();
                format!("[\n{}\n{}]", items.join(",\n"), close)
            }
            Json::Obj(m) => {
                if m.is_empty() { return "{}".into(); }
                let pad = "  ".repeat(indent + 1);
                let close = "  ".repeat(indent);
                let items: Vec<String> = m.iter()
                    .map(|(k, v)| format!("{}{}: {}", pad, quote(k), v.write(indent + 1))).collect();
                format!("{{\n{}\n{}}}", items.join(",\n"), close)
            }
        }
    }
    pub fn parse(text: &str) -> Result<Json, String> {
        let chars: Vec<char> = text.chars().collect();
        let mut p = Parser { chars, pos: 0 };
        p.ws();
        let v = p.value()?;
        p.ws();
        if p.pos != p.chars.len() { return Err("trailing characters in JSON".into()); }
        Ok(v)
    }
}

fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

struct Parser { chars: Vec<char>, pos: usize }
impl Parser {
    fn ws(&mut self) {
        while self.pos < self.chars.len() && self.chars[self.pos].is_whitespace() { self.pos += 1; }
    }
    fn peek(&self) -> Result<char, String> {
        self.chars.get(self.pos).copied().ok_or_else(|| "unexpected end of JSON".to_string())
    }
    fn value(&mut self) -> Result<Json, String> {
        match self.peek()? {
            '{' => {
                self.pos += 1; self.ws();
                let mut m = BTreeMap::new();
                if self.peek()? == '}' { self.pos += 1; return Ok(Json::Obj(m)); }
                loop {
                    self.ws();
                    let key = match self.value()? { Json::Str(s) => s, _ => return Err("object key must be string".into()) };
                    self.ws();
                    if self.peek()? != ':' { return Err("expected ':'".into()); }
                    self.pos += 1; self.ws();
                    let v = self.value()?;
                    m.insert(key, v);
                    self.ws();
                    match self.peek()? {
                        ',' => { self.pos += 1; }
                        '}' => { self.pos += 1; break; }
                        c => return Err(format!("expected ',' or '}}', got '{}'", c)),
                    }
                }
                Ok(Json::Obj(m))
            }
            '[' => {
                self.pos += 1; self.ws();
                let mut a = Vec::new();
                if self.peek()? == ']' { self.pos += 1; return Ok(Json::Arr(a)); }
                loop {
                    self.ws();
                    a.push(self.value()?);
                    self.ws();
                    match self.peek()? {
                        ',' => { self.pos += 1; }
                        ']' => { self.pos += 1; break; }
                        c => return Err(format!("expected ',' or ']', got '{}'", c)),
                    }
                }
                Ok(Json::Arr(a))
            }
            '"' => Ok(Json::Str(self.string()?)),
            't' => { self.lit("true")?; Ok(Json::Bool(true)) }
            'f' => { self.lit("false")?; Ok(Json::Bool(false)) }
            'n' => { self.lit("null")?; Ok(Json::Null) }
            _ => self.number(),
        }
    }
    fn lit(&mut self, s: &str) -> Result<(), String> {
        for c in s.chars() {
            if self.peek()? != c { return Err(format!("invalid literal, expected {}", s)); }
            self.pos += 1;
        }
        Ok(())
    }
    fn string(&mut self) -> Result<String, String> {
        if self.peek()? != '"' { return Err("expected string".into()); }
        self.pos += 1;
        let mut out = String::new();
        loop {
            let c = self.peek()?;
            self.pos += 1;
            match c {
                '"' => break,
                '\\' => {
                    let e = self.peek()?; self.pos += 1;
                    match e {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'b' => out.push('\u{0008}'),
                        'f' => out.push('\u{000c}'),
                        'u' => {
                            let mut code = 0u32;
                            for _ in 0..4 {
                                let h = self.peek()?; self.pos += 1;
                                code = code * 16 + h.to_digit(16).ok_or("bad \\u escape")?;
                            }
                            // Surrogate pair
                            if (0xD800..0xDC00).contains(&code)
                                && self.chars.get(self.pos) == Some(&'\\')
                                && self.chars.get(self.pos + 1) == Some(&'u') {
                                self.pos += 2;
                                let mut lo = 0u32;
                                for _ in 0..4 {
                                    let h = self.peek()?; self.pos += 1;
                                    lo = lo * 16 + h.to_digit(16).ok_or("bad \\u escape")?;
                                }
                                code = 0x10000 + ((code - 0xD800) << 10) + lo.saturating_sub(0xDC00);
                            }
                            out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                        }
                        _ => return Err("bad escape".into()),
                    }
                }
                c => out.push(c),
            }
        }
        Ok(out)
    }
    fn number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        while self.pos < self.chars.len()
            && matches!(self.chars[self.pos], '-' | '+' | '.' | 'e' | 'E' | '0'..='9') {
            self.pos += 1;
        }
        if start == self.pos { return Err("invalid JSON value".into()); }
        let text: String = self.chars[start..self.pos].iter().collect();
        text.parse::<f64>().map(Json::Num).map_err(|_| "invalid number".to_string())
    }
}
