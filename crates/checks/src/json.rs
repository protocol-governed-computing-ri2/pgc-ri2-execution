//! Read an ordinary JSON file, such as a domain's run cases, into the format's `Value`. The format's
//! own reader takes canonical bytes only, and a case file is indented. A field whose value is
//! `null` is left out, so a reader finds nothing there. Numbers must be whole.

use pgc_ri2_snapshot_format::{Map, Value};

pub fn read(text: &str) -> Result<Value, String> {
    let mut r = Reader { b: text.as_bytes(), at: 0 };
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
                    if let Some(v) = self.value()? {
                        m.insert(k, v);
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
            b'n' if self.word("null") => Ok(None),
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
