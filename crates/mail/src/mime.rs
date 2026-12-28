//! Just enough of the message format (RFC 5322) and MIME (RFC 2045 to 2047) to show a message's
//! headers and plain text, and to compose a plain-text message.

use crate::{b64, Account};

/// One message or one part of it: its headers, unfolded, and its raw body.
pub struct Part {
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

pub fn parse(raw: &[u8]) -> Part {
    let (head, body) = split_head(raw);
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in String::from_utf8_lossy(head).split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.starts_with([' ', '\t']) {
            if let Some(last) = headers.last_mut() {
                last.1.push(' ');
                last.1.push_str(line.trim());
            }
        } else if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    Part { headers, body: body.to_vec() }
}

/// Split at the first blank line.
fn split_head(raw: &[u8]) -> (&[u8], &[u8]) {
    for (i, w) in raw.windows(2).enumerate() {
        if w == b"\n\n" {
            return (&raw[..i], &raw[i + 2..]);
        }
        if w == b"\n\r" && raw.get(i + 2) == Some(&b'\n') {
            return (&raw[..i], &raw[i + 3..]);
        }
    }
    (raw, &[])
}

impl Part {
    /// A header's value, with encoded words decoded. Empty when the part has no such header.
    pub fn header(&self, name: &str) -> String {
        self.raw_header(name).map(decode_words).unwrap_or_default()
    }

    fn raw_header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    /// The media type, lower case, and its parameters. A part with no `Content-Type` is plain text.
    pub fn content_type(&self) -> (String, Vec<(String, String)>) {
        let raw = self.raw_header("content-type").unwrap_or("text/plain; charset=us-ascii");
        let mut parts = raw.split(';');
        let kind = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        let params = parts
            .filter_map(|p| p.split_once('='))
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().trim_matches('"').to_string()))
            .collect();
        (kind, params)
    }

    fn param(&self, name: &str) -> Option<String> {
        self.content_type().1.into_iter().find(|(k, _)| k == name).map(|(_, v)| v)
    }

    fn is_attachment(&self) -> bool {
        let disposition = self.raw_header("content-disposition").unwrap_or("").to_ascii_lowercase();
        disposition.starts_with("attachment") || (!self.content_type().0.starts_with("text/") && !self.content_type().0.starts_with("multipart/"))
    }

    /// The parts of a multipart body.
    fn parts(&self) -> Vec<Part> {
        let Some(boundary) = self.param("boundary") else { return vec![] };
        let delimiter = format!("--{boundary}");
        let text = &self.body;
        let mut out = Vec::new();
        let mut starts = Vec::new();
        let mut at = 0;
        while let Some(i) = find(&text[at..], delimiter.as_bytes()) {
            starts.push(at + i);
            at += i + delimiter.len();
        }
        for pair in starts.windows(2) {
            let mut start = pair[0] + delimiter.len();
            if text[start..].starts_with(b"--") {
                break;
            }
            while start < pair[1] && (text[start] == b'\r' || text[start] == b'\n') {
                start += 1;
                if text[start - 1] == b'\n' {
                    break;
                }
            }
            let mut end = pair[1];
            if end > start && text[end - 1] == b'\n' {
                end -= 1;
            }
            if end > start && text[end - 1] == b'\r' {
                end -= 1;
            }
            out.push(parse(&text[start..end]));
        }
        out
    }

    /// The first plain-text part that is no attachment, decoded.
    pub fn plain_text(&self) -> Option<String> {
        let (kind, _) = self.content_type();
        if kind.starts_with("multipart/") {
            return self.parts().iter().find_map(Part::plain_text);
        }
        if kind != "text/plain" || self.raw_header("content-disposition").is_some_and(|d| d.to_ascii_lowercase().starts_with("attachment")) {
            return None;
        }
        let bytes = match self.raw_header("content-transfer-encoding").map(|e| e.trim().to_ascii_lowercase()).as_deref() {
            Some("base64") => b64::decode(&self.body).unwrap_or_default(),
            Some("quoted-printable") => quoted_printable(&self.body, false),
            _ => self.body.clone(),
        };
        Some(charset(&bytes, &self.param("charset").unwrap_or_default()).replace("\r\n", "\n").trim_end_matches('\n').to_string())
    }

    /// Whether any part is an attachment.
    pub fn has_attachment(&self) -> bool {
        if self.content_type().0.starts_with("multipart/") {
            return self.parts().iter().any(Part::has_attachment);
        }
        self.is_attachment()
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Decode quoted-printable. In a header's encoded word, `_` stands for a space.
fn quoted_printable(b: &[u8], header: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'=' if b.get(i + 1) == Some(&b'\r') && b.get(i + 2) == Some(&b'\n') => i += 3,
            b'=' if b.get(i + 1) == Some(&b'\n') => i += 2,
            b'=' => match b.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()) {
                Some(v) => {
                    out.push(v);
                    i += 3;
                }
                None => {
                    out.push(b'=');
                    i += 1;
                }
            },
            b'_' if header => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// Bytes in a charset, as text. UTF-8 and ASCII decode as UTF-8; the Latin charsets map each byte
/// to its code point; any other decodes as UTF-8, replacing what does not fit.
fn charset(bytes: &[u8], name: &str) -> String {
    match name.to_ascii_lowercase().as_str() {
        "iso-8859-1" | "latin1" | "windows-1252" => bytes.iter().map(|b| *b as char).collect(),
        _ => String::from_utf8_lossy(bytes).to_string(),
    }
}

/// Decode every encoded word, `=?charset?B|Q?text?=`, in a header value.
fn decode_words(v: &str) -> String {
    let mut out = String::new();
    let mut rest = v;
    let mut last_was_word = false;
    while let Some(start) = rest.find("=?") {
        let (before, after) = rest.split_at(start);
        let word = after[2..].splitn(3, '?').collect::<Vec<_>>();
        let decoded = if word.len() == 3 {
            word[2].find("?=").map(|end| {
                let (cs, enc, text) = (word[0], word[1], &word[2][..end]);
                let bytes = match enc.to_ascii_uppercase().as_str() {
                    "B" => b64::decode(text.as_bytes()).unwrap_or_default(),
                    _ => quoted_printable(text.as_bytes(), true),
                };
                (charset(&bytes, cs), 2 + cs.len() + 1 + enc.len() + 1 + end + 2)
            })
        } else {
            None
        };
        match decoded {
            Some((text, len)) => {
                // white space between two encoded words is dropped
                if !(last_was_word && before.trim().is_empty()) {
                    out.push_str(before);
                }
                out.push_str(&text);
                rest = &after[len..];
                last_was_word = true;
            }
            None => {
                out.push_str(before);
                out.push_str("=?");
                rest = &after[2..];
                last_was_word = false;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Encode a header value as one encoded word when it holds anything beyond printable ASCII.
fn encode_word(v: &str) -> String {
    if v.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        v.to_string()
    } else {
        format!("=?UTF-8?B?{}?=", b64::encode(v.as_bytes()))
    }
}

/// A plain-text message from the account to `to`, under `message_id`. The server adds the date.
pub fn compose(account: &Account, to: &[String], subject: &str, text: &str, message_id: &str) -> Vec<u8> {
    let mut m = String::new();
    m.push_str(&format!("From: {} <{}>\r\n", encode_word(&account.name), account.address));
    m.push_str(&format!("To: {}\r\n", to.join(", ")));
    m.push_str(&format!("Subject: {}\r\n", encode_word(subject)));
    m.push_str(&format!("Message-ID: {message_id}\r\n"));
    m.push_str("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n");
    let body = b64::encode(text.replace("\r\n", "\n").replace('\n', "\r\n").as_bytes());
    for chunk in body.as_bytes().chunks(76) {
        m.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        m.push_str("\r\n");
    }
    m.into_bytes()
}
