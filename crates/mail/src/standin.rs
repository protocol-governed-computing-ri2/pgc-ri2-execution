//! A stand-in mail server for run cases and component checks (platform ledger C6-6).
//!
//! It serves one mailbox on `127.0.0.1`, over plain TCP: IMAP on one port and SMTP on another. It
//! answers exactly the commands this crate's client sends, so a run case exercises the same client
//! code a real server does. The mailbox lives in memory. Mail sent through it lands in its `Sent`
//! folder.

use crate::imap::{parse, Item};
use crate::{b64, Account};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

/// One stored message.
#[derive(Clone, Debug)]
pub struct Stored {
    pub uid: u64,
    pub raw: Vec<u8>,
    pub seen: bool,
    pub flagged: bool,
}

/// The mailbox the stand-in serves.
#[derive(Clone, Debug, Default)]
pub struct Mailbox {
    pub address: String,
    pub password: String,
    pub inbox: Vec<Stored>,
    pub sent: Vec<Stored>,
}

/// How the stand-in behaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// It answers every command.
    Answers,
    /// It takes each connection and never answers, so every call times out.
    Silent,
    /// It answers every command, and takes each message it is sent, then breaks off before it
    /// acknowledges it, so a send is uncertain though the message went (SF-04).
    LosesAck,
}

pub struct StandIn {
    pub imap: String,
    pub smtp: String,
    pub mailbox: Arc<Mutex<Mailbox>>,
}

/// One message as a person reads it: its `From`, `To`, `Subject` and `Date` headers, and its
/// plain text. The drive's stand-in uses it to write the mail it sent where people can read it.
pub fn read_letter(raw: &[u8]) -> [String; 5] {
    let m = crate::mime::parse(raw);
    [m.header("from"), m.header("to"), m.header("subject"), m.header("date"), m.plain_text().unwrap_or_default()]
}

/// The folder where the stand-in keeps sent mail.
pub const SENT: &str = "Sent";

impl StandIn {
    /// Start serving `mailbox` on two free ports of `127.0.0.1`.
    pub fn start(mailbox: Mailbox, mode: Mode) -> std::io::Result<StandIn> {
        let mailbox = Arc::new(Mutex::new(mailbox));
        let imap = TcpListener::bind("127.0.0.1:0")?;
        let smtp = TcpListener::bind("127.0.0.1:0")?;
        let out = StandIn { imap: imap.local_addr()?.to_string(), smtp: smtp.local_addr()?.to_string(), mailbox: mailbox.clone() };
        for (listener, imap_side) in [(imap, true), (smtp, false)] {
            let mailbox = mailbox.clone();
            std::thread::spawn(move || {
                for conn in listener.incoming().flatten() {
                    let mailbox = mailbox.clone();
                    std::thread::spawn(move || {
                        if mode == Mode::Silent {
                            let mut sink = [0u8; 1024];
                            let mut c = conn;
                            while matches!(c.read(&mut sink), Ok(n) if n > 0) {}
                            return;
                        }
                        let _ = if imap_side { serve_imap(conn, &mailbox) } else { serve_smtp(conn, &mailbox, mode) };
                    });
                }
            });
        }
        Ok(out)
    }

    /// The account that reaches this stand-in.
    pub fn account(&self, name: &str) -> Account {
        let m = self.mailbox.lock().expect("the stand-in's mailbox");
        Account { name: name.into(), address: m.address.clone(), password: m.password.clone(), imap: self.imap.clone(), smtp: self.smtp.clone(), tls: false, sent: SENT.into() }
    }
}

/// A message in the stand-in's inbox, built from its parts. With `attachment`, the message is
/// `multipart/mixed` and carries a small file after its text.
pub fn letter(from: &str, to: &str, subject: &str, date: &str, text: Option<&str>, attachment: bool) -> Vec<u8> {
    let mut m = format!("From: {from}\r\nTo: {to}\r\nSubject: {subject}\r\nDate: {date}\r\nMIME-Version: 1.0\r\n");
    let body = |t: Option<&str>| match t {
        Some(t) => format!("Content-Type: text/plain; charset=utf-8\r\n\r\n{}\r\n", t.replace('\n', "\r\n")),
        None => "Content-Type: text/html; charset=utf-8\r\n\r\n<p>html only</p>\r\n".to_string(),
    };
    if attachment {
        m.push_str("Content-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n--b1\r\n");
        m.push_str(&body(text));
        m.push_str("--b1\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"a.bin\"\r\nContent-Transfer-Encoding: base64\r\n\r\nAAEC\r\n--b1--\r\n");
    } else {
        m.push_str(&body(text));
    }
    m.into_bytes()
}

fn serve_imap(conn: TcpStream, mailbox: &Arc<Mutex<Mailbox>>) -> std::io::Result<()> {
    let mut w = conn.try_clone()?;
    let mut r = BufReader::new(conn);
    w.write_all(b"* OK stand-in ready\r\n")?;
    let mut folder: Option<String> = None;
    let mut logged_in = false;
    loop {
        let mut line = String::new();
        if r.read_line(&mut line)? == 0 {
            return Ok(());
        }
        let line = line.trim_end().to_string();
        let (tag, rest) = line.split_once(' ').unwrap_or((&line, ""));
        let (cmd, args) = rest.split_once(' ').unwrap_or((rest, ""));
        let cmd = cmd.to_ascii_uppercase();
        let mut out = String::new();
        let mut m = mailbox.lock().expect("the stand-in's mailbox");
        let status = match cmd.as_str() {
            "LOGIN" => {
                let items = words(args);
                if items.len() == 2 && items[0] == m.address && items[1] == m.password {
                    logged_in = true;
                    "OK LOGIN completed".to_string()
                } else {
                    "NO [AUTHENTICATIONFAILED] Invalid credentials".to_string()
                }
            }
            "LOGOUT" => {
                w.write_all(format!("* BYE\r\n{tag} OK LOGOUT completed\r\n").as_bytes())?;
                return Ok(());
            }
            _ if !logged_in => "NO not logged in".to_string(),
            "EXAMINE" | "SELECT" => {
                let name = words(args).into_iter().next().unwrap_or_default();
                if name == "INBOX" || name == SENT {
                    let n = if name == "INBOX" { m.inbox.len() } else { m.sent.len() };
                    out.push_str(&format!("* {n} EXISTS\r\n"));
                    folder = Some(name);
                    "OK completed".to_string()
                } else {
                    "NO no such folder".to_string()
                }
            }
            "UID" => {
                let Some(f) = folder.clone() else {
                    w.write_all(format!("{tag} BAD no folder\r\n").as_bytes())?;
                    continue;
                };
                let held = if f == "INBOX" { &mut m.inbox } else { &mut m.sent };
                let (sub, args) = args.split_once(' ').unwrap_or((args, ""));
                match sub.to_ascii_uppercase().as_str() {
                    "SEARCH" => {
                        let found: Vec<String> = if args.eq_ignore_ascii_case("ALL") {
                            held.iter().map(|s| s.uid.to_string()).collect()
                        } else {
                            let id = words(args).pop().unwrap_or_default();
                            held.iter().filter(|s| crate::mime::parse(&s.raw).header("message-id") == id).map(|s| s.uid.to_string()).collect()
                        };
                        out.push_str(&format!("* SEARCH {}\r\n", found.join(" ")).replace("SEARCH \r", "SEARCH\r"));
                        "OK completed".to_string()
                    }
                    "FETCH" => {
                        let (set, items) = args.split_once(' ').unwrap_or((args, ""));
                        let uids: Vec<u64> = set.split(',').filter_map(|n| n.parse().ok()).collect();
                        for (i, s) in held.iter().enumerate().filter(|(_, s)| uids.contains(&s.uid)) {
                            let mut part = format!("* {} FETCH (UID {} FLAGS ({}{})", i + 1, s.uid, if s.seen { "\\Seen" } else { "" },
                                if s.flagged { if s.seen { " \\Flagged" } else { "\\Flagged" } } else { "" });
                            let section = if items.contains("BODY.PEEK[]") {
                                Some(("BODY[]", s.raw.clone()))
                            } else if items.contains("HEADER.FIELDS") {
                                Some(("BODY[HEADER.FIELDS (FROM SUBJECT DATE CONTENT-TYPE)]", header_fields(&s.raw)))
                            } else {
                                None
                            };
                            let mut bytes = Vec::new();
                            if let Some((name, body)) = section {
                                part.push_str(&format!(" {name} {{{}}}\r\n", body.len()));
                                bytes.extend_from_slice(part.as_bytes());
                                bytes.extend_from_slice(&body);
                            } else {
                                bytes.extend_from_slice(part.as_bytes());
                            }
                            bytes.extend_from_slice(b")\r\n");
                            out.push_str(&String::from_utf8_lossy(&bytes));
                        }
                        "OK completed".to_string()
                    }
                    "STORE" => {
                        let mut it = args.splitn(3, ' ');
                        let (uid, how, flag) = (it.next().unwrap_or(""), it.next().unwrap_or(""), it.next().unwrap_or(""));
                        let set = how.starts_with('+');
                        match held.iter_mut().find(|s| s.uid.to_string() == uid) {
                            Some(s) => {
                                if flag.contains("\\Seen") {
                                    s.seen = set;
                                }
                                if flag.contains("\\Flagged") {
                                    s.flagged = set;
                                }
                                "OK completed".to_string()
                            }
                            None => "NO no such message".to_string(),
                        }
                    }
                    _ => "BAD unknown UID command".to_string(),
                }
            }
            _ => "BAD unknown command".to_string(),
        };
        drop(m);
        w.write_all(out.as_bytes())?;
        w.write_all(format!("{tag} {status}\r\n").as_bytes())?;
    }
}

/// The quoted or atom words of an argument list.
fn words(args: &str) -> Vec<String> {
    let b = args.as_bytes();
    let mut at = 0;
    let mut out = Vec::new();
    while at < b.len() {
        match parse(b, at) {
            Ok((Item::Bytes(v), next)) => {
                out.push(String::from_utf8_lossy(&v).to_string());
                at = next;
            }
            Ok((Item::Atom(a), next)) => {
                out.push(a);
                at = next;
            }
            Ok((_, next)) => at = next,
            Err(_) => break,
        }
    }
    out
}

/// The From, Subject, Date and Content-Type lines of a message's header, and a blank line.
fn header_fields(raw: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(raw);
    let head = text.split("\r\n\r\n").next().unwrap_or("");
    let mut out = String::new();
    let mut keep = false;
    for line in head.split("\r\n") {
        if !line.starts_with([' ', '\t']) {
            let name = line.split(':').next().unwrap_or("").to_ascii_lowercase();
            keep = ["from", "subject", "date", "content-type"].contains(&name.as_str());
        }
        if keep {
            out.push_str(line);
            out.push_str("\r\n");
        }
    }
    out.push_str("\r\n");
    out.into_bytes()
}

fn serve_smtp(conn: TcpStream, mailbox: &Arc<Mutex<Mailbox>>, mode: Mode) -> std::io::Result<()> {
    let mut w = conn.try_clone()?;
    let mut r = BufReader::new(conn);
    w.write_all(b"220 stand-in ready\r\n")?;
    let mut authed = false;
    loop {
        let mut line = String::new();
        if r.read_line(&mut line)? == 0 {
            return Ok(());
        }
        let line = line.trim_end();
        let upper = line.to_ascii_uppercase();
        if upper.starts_with("EHLO") {
            w.write_all(b"250-stand-in\r\n250 AUTH PLAIN\r\n")?;
        } else if let Some(token) = line.strip_prefix("AUTH PLAIN ") {
            let decoded = b64::decode(token.as_bytes()).unwrap_or_default();
            let parts: Vec<&[u8]> = decoded.split(|c| *c == 0).collect();
            let m = mailbox.lock().expect("the stand-in's mailbox");
            authed = parts.len() == 3 && parts[1] == m.address.as_bytes() && parts[2] == m.password.as_bytes();
            w.write_all(if authed { b"235 accepted\r\n" } else { b"535 rejected\r\n" })?;
        } else if upper.starts_with("MAIL FROM") || upper.starts_with("RCPT TO") {
            w.write_all(if authed { b"250 ok\r\n" } else { b"530 authenticate first\r\n" })?;
        } else if upper == "DATA" {
            w.write_all(b"354 go ahead\r\n")?;
            let mut raw = Vec::new();
            loop {
                let mut l = Vec::new();
                if r.read_until(b'\n', &mut l)? == 0 {
                    return Ok(());
                }
                if l == b".\r\n" {
                    break;
                }
                raw.extend_from_slice(l.strip_prefix(b".").unwrap_or(&l));
            }
            let mut m = mailbox.lock().expect("the stand-in's mailbox");
            let uid = m.sent.len() as u64 + 1;
            m.sent.push(Stored { uid, raw, seen: true, flagged: false });
            if mode == Mode::LosesAck {
                return Ok(());
            }
            w.write_all(b"250 queued\r\n")?;
        } else if upper == "QUIT" {
            w.write_all(b"221 bye\r\n")?;
            return Ok(());
        } else {
            w.write_all(b"502 not implemented\r\n")?;
        }
    }
}
