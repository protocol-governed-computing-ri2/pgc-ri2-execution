//! The IMAP client: only the commands the platform needs (RFC 9051, and RFC 3501 for Gmail).

use crate::{io_failure, Account, Failure, Stream, Summary};
use std::io::{BufRead, BufReader, Write};

pub struct Session {
    r: BufReader<Box<dyn Stream>>,
    tag: u32,
}

/// One parsed item of a server response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Item {
    Atom(String),
    Bytes(Vec<u8>),
    List(Vec<Item>),
}

impl Item {
    fn atom(&self) -> Option<&str> {
        match self {
            Item::Atom(a) => Some(a),
            _ => None,
        }
    }
}

/// Quote a string for IMAP.
pub fn quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

impl Session {
    /// Read the greeting and log in.
    pub fn open(stream: Box<dyn Stream>, account: &Account) -> Result<Session, Failure> {
        let mut s = Session { r: BufReader::new(stream), tag: 0 };
        let greeting = s.response()?;
        if !greeting.starts_with(b"* OK") && !greeting.starts_with(b"* PREAUTH") {
            return Err(Failure::Unreachable(format!("the server greeted with {}", String::from_utf8_lossy(&greeting))));
        }
        match s.command(&format!("LOGIN {} {}", quote(&account.address), quote(&account.password))) {
            Err(Failure::Unreachable(why)) if why.starts_with("NO") => Err(Failure::CredentialsRejected),
            Err(e) => Err(e),
            Ok(_) => Ok(s),
        }
    }

    /// Open a folder to read only.
    pub fn examine(&mut self, folder: &str) -> Result<(), Failure> {
        self.command(&format!("EXAMINE {}", quote(folder))).map(|_| ())
    }

    /// Open a folder to change flags.
    pub fn select(&mut self, folder: &str) -> Result<(), Failure> {
        self.command(&format!("SELECT {}", quote(folder))).map(|_| ())
    }

    /// The UIDs a search finds.
    pub fn search(&mut self, criteria: &str) -> Result<Vec<u64>, Failure> {
        let lines = self.command(&format!("UID SEARCH {criteria}"))?;
        Ok(lines
            .iter()
            .filter_map(|l| l.strip_prefix(b"* SEARCH"))
            .flat_map(|rest| String::from_utf8_lossy(rest).split_whitespace().filter_map(|n| n.parse().ok()).collect::<Vec<u64>>())
            .collect())
    }

    /// The summary of each message, without changing any flag.
    pub fn summaries(&mut self, uids: &[u64]) -> Result<Vec<Summary>, Failure> {
        if uids.is_empty() {
            return Ok(vec![]);
        }
        let set = uids.iter().map(u64::to_string).collect::<Vec<_>>().join(",");
        let lines = self.command(&format!("UID FETCH {set} (UID FLAGS BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE CONTENT-TYPE)])"))?;
        let mut out = Vec::new();
        for f in lines.iter().filter_map(|l| fetch(l)) {
            let uid = f.uid.ok_or_else(|| Failure::Unreachable("the server gave a message without its UID".into()))?;
            let m = crate::mime::parse(&f.body.unwrap_or_default());
            out.push(Summary {
                uid,
                from: m.header("from"),
                subject: m.header("subject"),
                date: m.header("date"),
                seen: f.flags.iter().any(|x| x.eq_ignore_ascii_case("\\Seen")),
                flagged: f.flags.iter().any(|x| x.eq_ignore_ascii_case("\\Flagged")),
                attachment: m.content_type().0 == "multipart/mixed",
            });
        }
        Ok(out)
    }

    /// One message whole, and its seen and flagged state, without changing any flag.
    pub fn whole(&mut self, uid: u64) -> Result<(Vec<u8>, bool, bool), Failure> {
        let lines = self.command(&format!("UID FETCH {uid} (UID FLAGS BODY.PEEK[])"))?;
        let f = lines.iter().filter_map(|l| fetch(l)).find(|f| f.uid == Some(uid)).ok_or(Failure::NotFound)?;
        let has = |x: &str| f.flags.iter().any(|g| g.eq_ignore_ascii_case(x));
        Ok((f.body.clone().unwrap_or_default(), has("\\Seen"), has("\\Flagged")))
    }

    /// The flags of one message.
    pub fn flags(&mut self, uid: u64) -> Result<Vec<String>, Failure> {
        let lines = self.command(&format!("UID FETCH {uid} (UID FLAGS)"))?;
        lines.iter().filter_map(|l| fetch(l)).find(|f| f.uid == Some(uid)).map(|f| f.flags).ok_or(Failure::NotFound)
    }

    /// Set or clear one flag.
    pub fn store(&mut self, uid: u64, flag: &str, set: bool) -> Result<(), Failure> {
        self.command(&format!("UID STORE {uid} {}FLAGS.SILENT ({flag})", if set { "+" } else { "-" })).map(|_| ())
    }

    /// Log out, ignoring the answer: the call's work is done.
    pub fn logout(mut self) {
        let _ = self.command("LOGOUT");
    }

    /// Send one command and gather its untagged responses. A `NO` or `BAD` answer fails as
    /// `Unreachable`, carrying the answer.
    fn command(&mut self, cmd: &str) -> Result<Vec<Vec<u8>>, Failure> {
        self.tag += 1;
        let tag = format!("a{}", self.tag);
        let w = self.r.get_mut();
        w.write_all(format!("{tag} {cmd}\r\n").as_bytes()).and_then(|_| w.flush()).map_err(io_failure)?;
        let mut untagged = Vec::new();
        loop {
            let line = self.response()?;
            if let Some(rest) = line.strip_prefix(format!("{tag} ").as_bytes()) {
                let rest = String::from_utf8_lossy(rest).to_string();
                return if rest.starts_with("OK") { Ok(untagged) } else { Err(Failure::Unreachable(rest)) };
            }
            untagged.push(line);
        }
    }

    /// One whole response: a line, with every literal it announces read into it.
    fn response(&mut self) -> Result<Vec<u8>, Failure> {
        let mut out = Vec::new();
        loop {
            let mut line = Vec::new();
            let n = self.r.read_until(b'\n', &mut line).map_err(io_failure)?;
            if n == 0 {
                return Err(Failure::Unreachable("the server closed the connection".into()));
            }
            out.extend_from_slice(&line);
            let trimmed = trim_crlf(&line);
            let Some(size) = literal_size(trimmed) else {
                let len = trim_crlf(&out).len();
                out.truncate(len);
                return Ok(out);
            };
            let mut literal = vec![0; size];
            std::io::Read::read_exact(&mut self.r, &mut literal).map_err(io_failure)?;
            out.extend_from_slice(&literal);
        }
    }
}

fn trim_crlf(b: &[u8]) -> &[u8] {
    let mut end = b.len();
    while end > 0 && (b[end - 1] == b'\n' || b[end - 1] == b'\r') {
        end -= 1;
    }
    &b[..end]
}

/// The size a line's closing `{n}` announces.
fn literal_size(line: &[u8]) -> Option<usize> {
    let open = line.strip_suffix(b"}")?;
    let at = open.iter().rposition(|c| *c == b'{')?;
    std::str::from_utf8(&open[at + 1..]).ok()?.parse().ok()
}

/// What one `FETCH` response says.
#[derive(Default)]
struct Fetched {
    uid: Option<u64>,
    flags: Vec<String>,
    body: Option<Vec<u8>>,
}

/// Parse `* <n> FETCH (...)`.
fn fetch(line: &[u8]) -> Option<Fetched> {
    let rest = line.strip_prefix(b"* ")?;
    let sp = rest.iter().position(|c| *c == b' ')?;
    let rest = rest[sp + 1..].strip_prefix(b"FETCH ")?;
    let (item, _) = parse(rest, 0).ok()?;
    let Item::List(items) = item else { return None };
    let mut f = Fetched::default();
    for pair in items.chunks(2) {
        let [key, value] = pair else { break };
        let key = key.atom().unwrap_or("").to_ascii_uppercase();
        match (key.as_str(), value) {
            ("UID", Item::Atom(n)) => f.uid = n.parse().ok(),
            ("FLAGS", Item::List(flags)) => f.flags = flags.iter().filter_map(|x| x.atom().map(String::from)).collect(),
            (k, Item::Bytes(b)) if k.starts_with("BODY[") => f.body = Some(b.clone()),
            _ => {}
        }
    }
    Some(f)
}

/// Parse one item at `at`: an atom, a quoted string, a literal or a parenthesized list.
pub fn parse(b: &[u8], mut at: usize) -> Result<(Item, usize), String> {
    while b.get(at) == Some(&b' ') {
        at += 1;
    }
    match b.get(at) {
        None => Err("the response ends early".into()),
        Some(b'(') => {
            let mut items = Vec::new();
            at += 1;
            loop {
                while b.get(at) == Some(&b' ') {
                    at += 1;
                }
                match b.get(at) {
                    Some(b')') => return Ok((Item::List(items), at + 1)),
                    None => return Err("a list does not close".into()),
                    _ => {
                        let (item, next) = parse(b, at)?;
                        items.push(item);
                        at = next;
                    }
                }
            }
        }
        Some(b'"') => {
            let mut out = Vec::new();
            at += 1;
            loop {
                match b.get(at) {
                    None => return Err("a quoted string does not close".into()),
                    Some(b'\\') => {
                        out.push(*b.get(at + 1).ok_or("a quoted string ends in an escape")?);
                        at += 2;
                    }
                    Some(b'"') => return Ok((Item::Bytes(out), at + 1)),
                    Some(c) => {
                        out.push(*c);
                        at += 1;
                    }
                }
            }
        }
        Some(b'{') => {
            let close = b[at..].iter().position(|c| *c == b'}').ok_or("a literal's size does not close")? + at;
            let n: usize = std::str::from_utf8(&b[at + 1..close]).map_err(|e| e.to_string())?.parse().map_err(|_| "a literal's size is no number")?;
            let start = close + 1 + if b[close + 1..].starts_with(b"\r\n") { 2 } else { 1 };
            let end = start + n;
            if end > b.len() {
                return Err("a literal runs past the response".into());
            }
            Ok((Item::Bytes(b[start..end].to_vec()), end))
        }
        Some(_) => {
            // an atom runs to a space or a closing parenthesis, and keeps a bracketed section whole
            let start = at;
            let mut depth = 0;
            while let Some(&c) = b.get(at) {
                match c {
                    b'[' => depth += 1,
                    b']' => depth -= 1,
                    b' ' | b')' | b'(' if depth == 0 => break,
                    _ => {}
                }
                at += 1;
            }
            let atom = String::from_utf8_lossy(&b[start..at]).to_string();
            Ok((if atom.eq_ignore_ascii_case("NIL") { Item::Bytes(vec![]) } else { Item::Atom(atom) }, at))
        }
    }
}
