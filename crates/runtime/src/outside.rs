//! The mailbox a side effect reaches when its `effect` names `reaches: mail_server` (platform
//! ledger C6-3). It turns the platform doors' canonical JSON into calls on `pgc-ri2-mail`.
//!
//! **A query** is `{"asks": "list" | "open", "request": {...}}`, from `PBCS_OBSERVE_EXTERNAL`. The
//! answer is `{"outcome": ..., "outputs": {...}}`: `answered` with the outputs, or a failure word with
//! none.
//!
//! **An entry** is `{"entry": {"asks": "mark" | "send", "request": {...}}, "intent": <id>, "key": <key>}`,
//! from `PBCS_MUTATE_EXTERNAL`. It gives the status the host's `target_append` gives: 0 changed, 1
//! refused, 2 unknown, 3 unchanged.
//!
//! A sent message carries the message id `<pgc-<key>@pgc-ri2.local>`, from the first 32 characters of
//! the entry's key (D131). The mailbox sends nothing when its sent folder already holds that id, and
//! the runtime looks for it there when it reconciles an intent.

use pgc_ri2_host::Outside;
use pgc_ri2_mail::{Account, Failure, Flag, MailServer, Message, Summary};
use pgc_ri2_snapshot_format::{canonical_value, from_canonical, Map, Value};
use std::path::Path;

/// One page holds this many messages.
pub const PAGE: usize = 50;

pub struct Mailbox {
    pub server: MailServer,
}

impl Mailbox {
    /// Open the mailbox its secrets file declares.
    pub fn open(secrets: &Path) -> Result<Mailbox, String> {
        Ok(Mailbox { server: MailServer::new(Account::read(secrets)?) })
    }
}

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

fn map(pairs: Vec<(&str, Value)>) -> Value {
    let mut m = Map::default();
    for (k, v) in pairs {
        m.insert(k.to_string(), v);
    }
    Value::Map(m)
}

fn answer(outcome: &str, outputs: Value) -> Vec<u8> {
    canonical_value(&map(vec![("outcome", s(outcome)), ("outputs", outputs)])).expect("an answer is canonical")
}

fn failed(f: &Failure) -> Vec<u8> {
    answer(f.word(), map(vec![]))
}

fn summary(m: &Summary) -> Value {
    map(vec![
        ("message", s(&m.uid.to_string())),
        ("from", s(&m.from)),
        ("subject", s(&m.subject)),
        ("date", s(&m.date)),
        ("seen", Value::Bool(m.seen)),
        ("flagged", Value::Bool(m.flagged)),
        ("attachment", Value::Bool(m.attachment)),
    ])
}

fn opened(m: &Message) -> Value {
    map(vec![
        ("message", s(&m.uid.to_string())),
        ("from", s(&m.from)),
        ("to", s(&m.to)),
        ("subject", s(&m.subject)),
        ("date", s(&m.date)),
        ("text", s(m.text.as_deref().unwrap_or(""))),
        ("has_text", Value::Bool(m.text.is_some())),
        ("seen", Value::Bool(m.seen)),
        ("flagged", Value::Bool(m.flagged)),
        ("attachment", Value::Bool(m.attachment)),
    ])
}

/// A request's text field, trimmed.
fn field<'a>(request: &'a Value, name: &str) -> &'a str {
    request.str_at(&[name]).unwrap_or("").trim()
}

/// A message id as the person gave it. Anything but a whole number names no message.
fn uid(request: &Value) -> Option<u64> {
    field(request, "message").parse().ok()
}

/// The flag and the state a mark asks for.
fn mark_of(request: &Value) -> Option<(Flag, bool)> {
    match field(request, "mark") {
        "read" => Some((Flag::Seen, true)),
        "unread" => Some((Flag::Seen, false)),
        "flagged" => Some((Flag::Flagged, true)),
        "unflagged" => Some((Flag::Flagged, false)),
        _ => None,
    }
}

/// The message id a send under `key` carries.
pub fn message_id(key: &str) -> String {
    format!("<pgc-{}@pgc-ri2.local>", &key[..key.len().min(32)])
}

impl Outside for Mailbox {
    fn observe(&mut self, query: &[u8]) -> Result<Vec<u8>, String> {
        let q = from_canonical(query).map_err(|r| format!("the query is no canonical JSON: {}", r.0))?;
        let request = q.get("request").cloned().unwrap_or(map(vec![]));
        match q.str_at(&["asks"]) {
            Some("list") => {
                let page = match field(&request, "page") {
                    "" => 1,
                    p => match p.parse::<usize>() {
                        Ok(n) if n >= 1 => n,
                        _ => return Ok(failed(&Failure::NotFound)),
                    },
                };
                Ok(match self.server.list(page, PAGE) {
                    Ok((rows, more)) => answer("answered", map(vec![("messages", Value::List(rows.iter().map(summary).collect())), ("more", Value::Bool(more))])),
                    Err(f) => failed(&f),
                })
            }
            Some("open") => Ok(match uid(&request).ok_or(Failure::NotFound).and_then(|u| self.server.open(u)) {
                Ok(m) => answer("answered", opened(&m)),
                Err(f) => failed(&f),
            }),
            other => Err(format!("a mail server answers list and open, not {other:?}")),
        }
    }

    fn mutate(&mut self, line: &[u8]) -> u32 {
        let Ok(v) = from_canonical(line) else { return 1 };
        let (Some(entry), Some(key)) = (v.get("entry"), v.str_at(&["key"])) else { return 1 };
        let request = entry.get("request").cloned().unwrap_or(map(vec![]));
        let status = |r: Result<bool, Failure>| match r {
            Ok(true) => 0,
            Ok(false) => 3,
            Err(Failure::Uncertain(_)) => 2,
            Err(_) => 1,
        };
        match entry.str_at(&["asks"]) {
            Some("mark") => match (uid(&request), mark_of(&request)) {
                (Some(u), Some((flag, set))) => status(self.server.mark(u, flag, set)),
                _ => 1,
            },
            Some("send") => {
                let to: Vec<String> = field(&request, "to").split(',').map(|a| a.trim().to_string()).filter(|a| !a.is_empty()).collect();
                let id = message_id(key);
                if to.is_empty() {
                    return 1;
                }
                // a send whose key the sent folder already holds went out before a stop (SF-03). A
                // lost answer says nothing, so it gives unknown; any other failure lets the send
                // itself say what the server refuses
                match self.server.sent_holds(&id) {
                    Ok(true) => return 3,
                    Err(Failure::Uncertain(_)) => return 2,
                    _ => {}
                }
                status(self.server.send(&to, field(&request, "subject"), request.str_at(&["text"]).unwrap_or(""), &id).map(|_| true))
            }
            _ => 1,
        }
    }
}

/// Whether the mailbox holds what an open intent asked for: `Some(true)` when it does,
/// `Some(false)` when it does not, and `None` when nobody can say now. The intent keeps only the
/// entry's `asks` and key (SF-06). The sent folder answers for a send, by the key's message id. A mark
/// repeats safely, and its intent keeps no message, so it stays open until its run asks again, and the
/// mailbox then checks the flag itself.
pub fn holds(mailbox: &Mailbox, asks: Option<&str>, key: &str) -> Option<bool> {
    match asks {
        Some("send") => mailbox.server.sent_holds(&message_id(key)).ok(),
        Some("mark") => None,
        _ => Some(false),
    }
}

/// The address and password every stand-in mailbox takes (C6-6).
pub const STAND_IN_ADDRESS: &str = "owner@example.org";
pub const STAND_IN_PASSWORD: &str = "stand-in-password";

/// Start a stand-in mail server holding the mailbox a run case or an input set gives, and give the
/// account that reaches it.
///
/// `given` holds `inbox`, a list of messages, each with `from`, `to`, `subject`, `date`, `text`
/// (absent for a message with no plain-text part), and `seen`, `flagged` and `attachment` (each
/// false when absent). It may hold `server`: `answers` (the default), `closed`, which no connection
/// reaches, or `rejects`, which refuses the password.
pub fn stand_in(given: &Value) -> Result<(pgc_ri2_mail::standin::StandIn, Account), String> {
    use pgc_ri2_mail::standin::{letter, Mailbox as Box_, Mode, StandIn, Stored};
    let flag = |m: &Value, k: &str| matches!(m.get(k), Some(Value::Bool(true)));
    let text = |m: &Value, k: &str| m.str_at(&[k]).unwrap_or("").to_string();
    let inbox = given.get("inbox").map(Value::list).unwrap_or(&[]).iter().enumerate().map(|(i, m)| Stored {
        uid: i as u64 + 1,
        raw: letter(&text(m, "from"), &text(m, "to"), &text(m, "subject"), &text(m, "date"), m.str_at(&["text"]), flag(m, "attachment")),
        seen: flag(m, "seen"),
        flagged: flag(m, "flagged"),
    }).collect();
    let mailbox = Box_ { address: STAND_IN_ADDRESS.into(), password: STAND_IN_PASSWORD.into(), inbox, sent: vec![] };
    let mode = if given.str_at(&["server"]) == Some("loses_ack") { Mode::LosesAck } else { Mode::Answers };
    let s = StandIn::start(mailbox, mode).map_err(|e| format!("the stand-in did not start: {e}"))?;
    let mut account = s.account("Owner");
    match given.str_at(&["server"]).unwrap_or("answers") {
        "answers" | "loses_ack" => {}
        "closed" => {
            account.imap = "127.0.0.1:1".into();
            account.smtp = "127.0.0.1:1".into();
        }
        "rejects" => account.password = "not-the-password".into(),
        other => return Err(format!("a stand-in server answers, loses each acknowledgement, is closed or rejects, not {other:?}")),
    }
    Ok((s, account))
}

/// What a stand-in mailbox holds now: each inbox message's `seen` and `flagged`, by its id, and how
/// many messages it sent.
pub fn stand_in_state(s: &pgc_ri2_mail::standin::StandIn) -> Value {
    let m = s.mailbox.lock().expect("the stand-in's mailbox");
    let inbox = m.inbox.iter().map(|x| map(vec![("message", Value::Str(x.uid.to_string())), ("seen", Value::Bool(x.seen)), ("flagged", Value::Bool(x.flagged))])).collect();
    map(vec![("inbox", Value::List(inbox)), ("sent", Value::Int(m.sent.len() as i64))])
}
