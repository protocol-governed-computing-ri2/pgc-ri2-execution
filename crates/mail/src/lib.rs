//! RI-2 mail: the one way the platform reaches a mail server (platform ledger C6-3).
//!
//! **A mailbox is one account at one mail server.** The platform reads it over IMAP and sends from
//! it over SMTP. The account's details come from a secrets file the person writes once, at first
//! start (C6-4). The file stays out of every snapshot, ledger, request and record.
//!
//! The crate offers four operations, the ones the platform's doors take:
//!
//! | Operation | Protocol | Does |
//! |---|---|---|
//! | `list` | IMAP | Lists one page of the inbox, newest first, without changing any flag |
//! | `open` | IMAP | Reads one message whole, without changing any flag |
//! | `mark` | IMAP | Sets or clears one flag, and says whether the flag changed |
//! | `send` | SMTP | Sends plain text, with a message id the platform chose |
//!
//! Every call opens its own connection, and stops after the deadline the platform's environment
//! profile names (B-6). The crate also holds a stand-in mail server (`standin`), which run cases and
//! component checks use in place of a real one (C6-6).

mod b64;
mod imap;
mod mime;
mod smtp;
pub mod standin;

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// The deadline for one call to a mail server (platform ledger B-6).
pub const DEADLINE: Duration = Duration::from_secs(30);

/// One mailbox, as the secrets file declares it.
#[derive(Clone, Debug)]
pub struct Account {
    pub name: String,
    pub address: String,
    pub password: String,
    /// The IMAP server, as `host:port`.
    pub imap: String,
    /// The SMTP server, as `host:port`.
    pub smtp: String,
    /// True when both servers take TLS from the first byte. The stand-in takes plain TCP.
    pub tls: bool,
    /// The folder where the server keeps sent mail.
    pub sent: String,
}

const KEYS: [&str; 7] = ["name", "address", "password", "imap", "smtp", "tls", "sent"];

impl Account {
    /// Read a secrets file: one `key = value` line for each of the seven keys, and nothing else.
    pub fn read(path: &Path) -> Result<Account, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("the mailbox is not set up: {}: {e}", path.display()))?;
        Account::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Account, String> {
        let mut found = std::collections::BTreeMap::new();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let (k, v) = line.split_once(" = ").ok_or_else(|| "each line must read `key = value`".to_string())?;
            if !KEYS.contains(&k) {
                return Err(format!("`{k}` is no key a secrets file holds"));
            }
            if found.insert(k.to_string(), v.to_string()).is_some() {
                return Err(format!("`{k}` appears twice"));
            }
        }
        let get = |k: &str| found.get(k).cloned().ok_or_else(|| format!("the secrets file has no `{k}`"));
        let tls = match get("tls")?.as_str() {
            "yes" => true,
            "no" => false,
            other => return Err(format!("`tls` is yes or no, not {other:?}")),
        };
        Ok(Account { name: get("name")?, address: get("address")?, password: get("password")?, imap: get("imap")?, smtp: get("smtp")?, tls, sent: get("sent")? })
    }

    /// The secrets file's text for this account.
    pub fn text(&self) -> String {
        format!(
            "name = {}\naddress = {}\npassword = {}\nimap = {}\nsmtp = {}\ntls = {}\nsent = {}\n",
            self.name, self.address, self.password, self.imap, self.smtp, if self.tls { "yes" } else { "no" }, self.sent
        )
    }

    /// An account at Gmail, reached with an app password.
    pub fn gmail(name: &str, address: &str, password: &str) -> Account {
        Account {
            name: name.into(),
            address: address.into(),
            password: password.chars().filter(|c| !c.is_whitespace()).collect(),
            imap: "imap.gmail.com:993".into(),
            smtp: "smtp.gmail.com:465".into(),
            tls: true,
            sent: "[Gmail]/Sent Mail".into(),
        }
    }
}

/// Why a call to the mail server failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The server refused the address and password.
    CredentialsRejected,
    /// The server could not be reached, or broke off before the call did anything.
    Unreachable(String),
    /// The server gave no answer before the deadline.
    TimedOut,
    /// The message the call names is not in the mailbox.
    NotFound,
    /// The call may have changed the mailbox, and the server's answer does not say.
    Uncertain(String),
}

impl Failure {
    /// The outcome word the platform's doors give for this failure.
    pub fn word(&self) -> &'static str {
        match self {
            Failure::CredentialsRejected => "credentials_rejected",
            Failure::Unreachable(_) => "unreachable",
            Failure::TimedOut => "timed_out",
            Failure::NotFound => "not_found",
            Failure::Uncertain(_) => "unknown",
        }
    }
}

/// One row of an inbox page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    pub uid: u64,
    pub from: String,
    pub subject: String,
    pub date: String,
    pub seen: bool,
    pub flagged: bool,
    pub attachment: bool,
}

/// One message, opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub uid: u64,
    pub from: String,
    pub to: String,
    pub subject: String,
    pub date: String,
    /// The plain text, or `None` when the message has no plain-text part.
    pub text: Option<String>,
    pub seen: bool,
    pub flagged: bool,
    pub attachment: bool,
}

/// A flag the platform may set or clear.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flag {
    Seen,
    Flagged,
}

impl Flag {
    fn imap(self) -> &'static str {
        match self {
            Flag::Seen => "\\Seen",
            Flag::Flagged => "\\Flagged",
        }
    }
}

/// A mail server, reached with one account.
pub struct MailServer {
    pub account: Account,
    pub deadline: Duration,
}

impl MailServer {
    pub fn new(account: Account) -> MailServer {
        MailServer { account, deadline: DEADLINE }
    }

    /// One page of the inbox, newest first, and whether more pages follow. Pages count from 1. Page 1
    /// of an empty inbox is empty; any later page past the last message is no such page.
    pub fn list(&self, page: usize, per_page: usize) -> Result<(Vec<Summary>, bool), Failure> {
        let mut s = self.imap()?;
        s.examine("INBOX")?;
        let mut uids = s.search("ALL")?;
        uids.sort_unstable_by(|a, b| b.cmp(a));
        let start = page.saturating_sub(1) * per_page;
        if page > 1 && start >= uids.len() {
            s.logout();
            return Err(Failure::NotFound);
        }
        let chosen: Vec<u64> = uids.iter().skip(start).take(per_page).copied().collect();
        let more = uids.len() > start + chosen.len();
        let mut rows = s.summaries(&chosen)?;
        s.logout();
        rows.sort_unstable_by(|a, b| b.uid.cmp(&a.uid));
        Ok((rows, more))
    }

    /// Open one message of the inbox. Leaves its flags as they were.
    pub fn open(&self, uid: u64) -> Result<Message, Failure> {
        let mut s = self.imap()?;
        s.examine("INBOX")?;
        let (raw, seen, flagged) = s.whole(uid)?;
        s.logout();
        let m = mime::parse(&raw);
        Ok(Message {
            uid,
            from: m.header("from"),
            to: m.header("to"),
            subject: m.header("subject"),
            date: m.header("date"),
            text: m.plain_text(),
            seen,
            flagged,
            attachment: m.has_attachment(),
        })
    }

    /// Set or clear one flag on one message of the inbox. Gives true when the flag changed, and
    /// false when the message already had the state asked for.
    pub fn mark(&self, uid: u64, flag: Flag, set: bool) -> Result<bool, Failure> {
        let mut s = self.imap()?;
        s.select("INBOX")?;
        let flags = s.flags(uid)?;
        if flags.iter().any(|f| f.eq_ignore_ascii_case(flag.imap())) == set {
            s.logout();
            return Ok(false);
        }
        s.store(uid, flag.imap(), set).map_err(|e| match e {
            Failure::TimedOut | Failure::Unreachable(_) => Failure::Uncertain("the server broke off while it changed the flag".into()),
            other => other,
        })?;
        s.logout();
        Ok(true)
    }

    /// Send plain text to every address in `to`, under the message id the caller chose.
    pub fn send(&self, to: &[String], subject: &str, text: &str, message_id: &str) -> Result<(), Failure> {
        let message = mime::compose(&self.account, to, subject, text, message_id);
        smtp::send(self, to, &message)
    }

    /// Whether the sent folder holds a message with this message id.
    pub fn sent_holds(&self, message_id: &str) -> Result<bool, Failure> {
        let mut s = self.imap()?;
        s.examine(&self.account.sent.clone())?;
        let found = s.search(&format!("HEADER Message-ID {}", imap::quote(message_id)))?;
        s.logout();
        Ok(!found.is_empty())
    }

    /// Whether one message of the inbox has the state asked for.
    pub fn has_flag(&self, uid: u64, flag: Flag) -> Result<bool, Failure> {
        let mut s = self.imap()?;
        s.examine("INBOX")?;
        let flags = s.flags(uid)?;
        s.logout();
        Ok(flags.iter().any(|f| f.eq_ignore_ascii_case(flag.imap())))
    }

    fn imap(&self) -> Result<imap::Session, Failure> {
        let stream = connect(&self.account.imap, self.account.tls, self.deadline)?;
        imap::Session::open(stream, &self.account)
    }
}

/// A byte stream to a server, plain or under TLS.
pub(crate) trait Stream: Read + Write + Send {}
impl<T: Read + Write + Send> Stream for T {}

/// Connect to `host:port`, under TLS when `tls` holds, with every read and write bound by `deadline`.
pub(crate) fn connect(at: &str, tls: bool, deadline: Duration) -> Result<Box<dyn Stream>, Failure> {
    let addr = at
        .to_socket_addrs()
        .map_err(|e| Failure::Unreachable(format!("{at}: {e}")))?
        .next()
        .ok_or_else(|| Failure::Unreachable(format!("{at} names no address")))?;
    let tcp = TcpStream::connect_timeout(&addr, deadline).map_err(|e| match e.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => Failure::TimedOut,
        _ => Failure::Unreachable(format!("{at}: {e}")),
    })?;
    tcp.set_read_timeout(Some(deadline)).and_then(|_| tcp.set_write_timeout(Some(deadline))).map_err(|e| Failure::Unreachable(e.to_string()))?;
    if !tls {
        return Ok(Box::new(tcp));
    }
    let host = at.rsplit_once(':').map(|(h, _)| h).unwrap_or(at).to_string();
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| Failure::Unreachable(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(host).map_err(|e| Failure::Unreachable(e.to_string()))?;
    let conn = rustls::ClientConnection::new(Arc::new(config), name).map_err(|e| Failure::Unreachable(e.to_string()))?;
    Ok(Box::new(rustls::StreamOwned::new(conn, tcp)))
}

/// Map an I/O error on an open connection to a failure.
pub(crate) fn io_failure(e: std::io::Error) -> Failure {
    match e.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => Failure::TimedOut,
        _ => Failure::Unreachable(e.to_string()),
    }
}

#[cfg(test)]
mod tests;
