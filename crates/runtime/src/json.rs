//! JSON files people read: a domain's run cases, a store in the `json` format, and the views beside a
//! store. The snapshot format's own reader takes canonical bytes only, and these files are indented.
//! Numbers must be whole, and a mapping names each field once.

use pgc_ri2_snapshot_format::{canonical_value, Map, Value};

/// Read a file somebody wrote, such as a domain's run cases. A field whose value is `null` is left
/// out, so a reader finds nothing there.
pub fn read(text: &str) -> Result<Value, String> {
    start(text, false)
}

/// Read a file the runtime wrote. It writes no `null`, so a file that holds one is refused.
pub fn read_whole(text: &str) -> Result<Value, String> {
    start(text, true)
}

/// A value as indented JSON. Each field of a mapping takes a line, and so does each mapping or list
/// in a list. A list of plain values stays on one line.
pub fn indented(v: &Value) -> String {
    let mut out = String::new();
    write(v, 0, &mut out);
    out.push('\n');
    out
}

fn write(v: &Value, depth: usize, out: &mut String) {
    let line = |v: &Value| String::from_utf8_lossy(&canonical_value(v).unwrap_or_default()).into_owned();
    let mut rows = |ends: [char; 2], rows: Vec<(String, &Value)>| {
        out.push(ends[0]);
        for (i, (name, x)) in rows.into_iter().enumerate() {
            out.push_str(if i == 0 { "\n" } else { ",\n" });
            out.push_str(&"  ".repeat(depth + 1));
            out.push_str(&name);
            write(x, depth + 1, out);
        }
        out.push('\n');
        out.push_str(&"  ".repeat(depth));
        out.push(ends[1]);
    };
    match v {
        Value::Map(m) if !m.0.is_empty() => rows(['{', '}'], m.0.iter().map(|(k, x)| (format!("{}: ", line(&Value::Str(k.clone()))), x)).collect()),
        Value::List(l) if l.iter().any(|x| matches!(x, Value::Map(_) | Value::List(_))) => rows(['[', ']'], l.iter().map(|x| (String::new(), x)).collect()),
        other => out.push_str(&line(other)),
    }
}

fn start(text: &str, whole: bool) -> Result<Value, String> {
    let mut r = Reader { b: text.as_bytes(), at: 0, whole };
    let v = r.value()?.ok_or("the file holds only null")?;
    r.space();
    if r.at != r.b.len() {
        return Err(format!("unexpected text at byte {}", r.at));
    }
    Ok(v)
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
    /// Refuse a `null` rather than leave its field out.
    whole: bool,
}

impl Reader<'_> {
    fn space(&mut self) {
        while self.b.get(self.at).is_some_and(|c| c.is_ascii_whitespace()) {
            self.at += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.space();
        self.b.get(self.at).copied()
    }

    fn eat(&mut self, c: u8) -> Result<(), String> {
        if self.peek() == Some(c) {
            self.at += 1;
            Ok(())
        } else {
            Err(format!("expected `{}` at byte {}", c as char, self.at))
        }
    }

    fn word(&mut self, w: &str) -> bool {
        if self.b[self.at..].starts_with(w.as_bytes()) {
            self.at += w.len();
            true
        } else {
            false
        }
    }

    /// One value, or `None` for `null`.
    fn value(&mut self) -> Result<Option<Value>, String> {
        match self.peek().ok_or("the file ends early")? {
            b'{' => {
                self.at += 1;
                let mut m = Map::default();
                if self.peek() == Some(b'}') {
                    self.at += 1;
                    return Ok(Some(Value::Map(m)));
                }
                loop {
                    self.space();
                    let k = self.text()?;
                    self.eat(b':')?;
                    if m.contains(&k) {
                        return Err(format!("a mapping names `{k}` twice, before byte {}", self.at));
                    }
                    if let Some(v) = self.value()? {
                        m.0.push((k, v));
                    }
                    match self.peek() {
                        Some(b',') => self.at += 1,
                        Some(b'}') => {
                            self.at += 1;
                            return Ok(Some(Value::Map(m)));
                        }
                        _ => return Err(format!("expected `,` or `}}` at byte {}", self.at)),
                    }
                }
            }
            b'[' => {
                self.at += 1;
                let mut l = Vec::new();
                if self.peek() == Some(b']') {
                    self.at += 1;
                    return Ok(Some(Value::List(l)));
                }
                loop {
                    l.push(self.value()?.ok_or("a list holds null")?);
                    match self.peek() {
                        Some(b',') => self.at += 1,
                        Some(b']') => {
                            self.at += 1;
                            return Ok(Some(Value::List(l)));
                        }
                        _ => return Err(format!("expected `,` or `]` at byte {}", self.at)),
                    }
                }
            }
            b'"' => Ok(Some(Value::Str(self.text()?))),
            b't' if self.word("true") => Ok(Some(Value::Bool(true))),
            b'f' if self.word("false") => Ok(Some(Value::Bool(false))),
            b'n' if !self.whole && self.word("null") => Ok(None),
            b'-' | b'0'..=b'9' => {
                let start = self.at;
                self.at += 1;
                while self.b.get(self.at).is_some_and(u8::is_ascii_digit) {
                    self.at += 1;
                }
                let s = std::str::from_utf8(&self.b[start..self.at]).unwrap();
                s.parse().map(|n| Some(Value::Int(n))).map_err(|_| format!("`{s}` is not a whole number in range"))
            }
            c => Err(format!("unexpected `{}` at byte {}", c as char, self.at)),
        }
    }

    fn text(&mut self) -> Result<String, String> {
        self.eat(b'"')?;
        let mut out = Vec::new();
        loop {
            let c = *self.b.get(self.at).ok_or("the file ends inside a text")?;
            self.at += 1;
            match c {
                b'"' => return String::from_utf8(out).map_err(|e| e.to_string()),
                b'\\' => {
                    let e = *self.b.get(self.at).ok_or("the file ends inside an escape")?;
                    self.at += 1;
                    let ch = match e {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => self.unicode()?,
                        _ => return Err(format!("unknown escape at byte {}", self.at)),
                    };
                    out.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes());
                }
                _ => out.push(c),
            }
        }
    }

    fn unicode(&mut self) -> Result<char, String> {
        let hex = |r: &mut Self| -> Result<u32, String> {
            let s = r.b.get(r.at..r.at + 4).ok_or("a short \\u escape")?;
            r.at += 4;
            u32::from_str_radix(std::str::from_utf8(s).map_err(|e| e.to_string())?, 16).map_err(|e| e.to_string())
        };
        let hi = hex(self)?;
        let code = if (0xd800..0xdc00).contains(&hi) {
            if !self.word("\\u") {
                return Err("a lone surrogate".into());
            }
            let lo = hex(self)?;
            0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00)
        } else {
            hi
        };
        char::from_u32(code).ok_or_else(|| "an escape that names no character".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_indented_value_reads_back_the_same() {
        let map = |rows: Vec<(&str, Value)>| Value::Map(Map(rows.into_iter().map(|(k, v)| (k.to_string(), v)).collect()));
        let v = map(vec![
            ("text", Value::Str("a \"b\"\n\\ é \u{1}".into())),
            ("plain", Value::List(vec![Value::Int(-1), Value::Int(2)])),
            ("rows", Value::List(vec![map(vec![("yes", Value::Bool(true))]), Value::List(vec![]), map(vec![])])),
            ("nothing", map(vec![])),
        ]);
        let text = indented(&v);
        assert!(text.contains("\n  \"plain\": [-1,2],\n  \"rows\": [\n    {\n      \"yes\": true\n    },\n    [],\n    {}\n  ],\n"), "{text}");
        assert_eq!(read_whole(&text).unwrap(), v);
        assert_eq!(read(&text).unwrap(), v);
    }

    #[test]
    fn a_reader_refuses_a_field_named_twice_and_a_null_the_runtime_never_writes() {
        assert!(read(r#"{"a": 1, "a": 1}"#).unwrap_err().contains("names `a` twice"));
        assert!(read(r#"{"a": null, "b": 1}"#).unwrap().get("a").is_none());
        assert!(read_whole(r#"{"a": null, "b": 1}"#).is_err());
        assert!(read_whole("{} {}").is_err());
    }
}
