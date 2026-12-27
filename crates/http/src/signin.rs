//! Sign-in by link (`pgc-ri2-execution/ARCHITECTURE.md` §9). A person gives their email address, the server
//! mails a one-time link to it through the mailbox `--signin-mail` names, and only opening the link
//! starts a session. A link works once, within fifteen minutes. A session lasts until the person
//! signs out or the server stops, and the browser holds only its random identifier.
//!
//! On a test drive, `--outbox` names the sent file of the stand-in mail server that carries the
//! links, and the server shows it at `/outbox`, so a person whose address has no real mailbox still
//! reaches their link. A real deployment gives no `--outbox`.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use pgc_ri2_mail::{Account, MailServer};

/// How long a sign-in link works.
const LINK_LASTS: Duration = Duration::from_secs(15 * 60);

pub(crate) struct Door {
    mail: MailServer,
    base: String,
    /// The stand-in's sent file, shown at `/outbox` on a test drive.
    pub(crate) outbox: Option<PathBuf>,
    /// Each link not yet opened: its token, the address it went to, where it leads, and when.
    pending: RefCell<HashMap<String, (String, String, Instant)>>,
    /// Each open session: its identifier, and the address it proved.
    sessions: RefCell<HashMap<String, String>>,
    /// Each address that signed in since the server started, or that an owner added on the People
    /// and roles page: the rows of that page.
    known: RefCell<std::collections::BTreeSet<String>>,
}

impl Door {
    pub(crate) fn open(secrets: &Path, port: u16, outbox: Option<PathBuf>) -> Result<Door, String> {
        let account = Account::read(secrets)?;
        Ok(Door {
            mail: MailServer::new(account),
            base: format!("http://127.0.0.1:{port}"),
            outbox,
            pending: RefCell::new(HashMap::new()),
            sessions: RefCell::new(HashMap::new()),
            known: RefCell::new(std::collections::BTreeSet::new()),
        })
    }

    /// Mail a one-time sign-in link to `address`, which leads to `next` once opened.
    pub(crate) fn send_link(&self, address: &str, next: &str) -> Result<(), String> {
        let token = random()?;
        let link = format!("{}/signin?token={token}", self.base);
        let text = format!(
            "Open this link to sign in as {address}:\n\n{link}\n\nThe link works once, within 15 minutes. \
             If you did not ask to sign in, ignore this email."
        );
        self.mail
            .send(&[address.to_string()], "Your sign-in link", &text, &format!("<signin-{token}@127.0.0.1>"))
            .map_err(|f| format!("the sign-in mail did not go: {}", f.word()))?;
        self.pending.borrow_mut().insert(token, (address.to_string(), next.to_string(), Instant::now()));
        Ok(())
    }

    /// Open a link: a new session's identifier, the address it proves, and where it leads, when the
    /// link is one the server sent, unopened and within its time.
    pub(crate) fn redeem(&self, token: &str) -> Result<Option<(String, String, String)>, String> {
        let Some((address, next, made)) = self.pending.borrow_mut().remove(token) else { return Ok(None) };
        if made.elapsed() > LINK_LASTS {
            return Ok(None);
        }
        let session = random()?;
        self.sessions.borrow_mut().insert(session.clone(), address.clone());
        self.know(&address);
        Ok(Some((session, address, next)))
    }

    /// The address a session proves, when the session is open.
    pub(crate) fn who(&self, session: &str) -> Option<String> {
        self.sessions.borrow().get(session).cloned()
    }

    /// Add an address to the rows of the People and roles page.
    pub(crate) fn know(&self, address: &str) {
        self.known.borrow_mut().insert(address.to_string());
    }

    pub(crate) fn known(&self) -> Vec<String> {
        self.known.borrow().iter().cloned().collect()
    }

    pub(crate) fn end(&self, session: &str) {
        self.sessions.borrow_mut().remove(session);
    }
}

/// True when a sign-in name is an email address: one `@`, with text on both sides and no space.
pub(crate) fn is_address(name: &str) -> bool {
    let mut parts = name.split('@');
    matches!((parts.next(), parts.next(), parts.next()), (Some(a), Some(b), None) if !a.is_empty() && b.contains('.') && !name.contains(char::is_whitespace))
}

/// 32 random bytes from the operating system, in hexadecimal.
fn random() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut bytes)).map_err(|e| format!("no randomness for a sign-in link: {e}"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgc_ri2_mail::standin::{read_letter, Mailbox, Mode, StandIn};

    #[test]
    fn a_link_signs_its_address_in_once() {
        let mailbox = Mailbox { address: "door@example.org".into(), password: "pw".into(), inbox: vec![], sent: vec![] };
        let server = StandIn::start(mailbox, Mode::Answers).unwrap();
        let secrets = std::env::temp_dir().join(format!("pgc-signin-{}.secrets", std::process::id()));
        std::fs::write(&secrets, server.account("Door").text()).unwrap();
        let door = Door::open(&secrets, 7999, None).unwrap();
        door.send_link("gomer.adams@omnibachi.org", "/domain?ns=web_wallet").unwrap();
        let raw = server.mailbox.lock().unwrap().sent[0].raw.clone();
        let [_, to, subject, _, text] = read_letter(&raw);
        assert!(to.contains("gomer.adams@omnibachi.org") && subject == "Your sign-in link");
        let token = text.split("token=").nth(1).unwrap().split_whitespace().next().unwrap().to_string();
        assert!(door.redeem("forged").unwrap().is_none());
        let (session, address, next) = door.redeem(&token).unwrap().unwrap();
        assert_eq!((address.as_str(), next.as_str()), ("gomer.adams@omnibachi.org", "/domain?ns=web_wallet"));
        assert_eq!(door.who(&session).as_deref(), Some("gomer.adams@omnibachi.org"));
        // the link works once
        assert!(door.redeem(&token).unwrap().is_none());
        door.end(&session);
        assert!(door.who(&session).is_none());
        let _ = std::fs::remove_file(secrets);
    }

    #[test]
    fn only_an_email_address_signs_in() {
        assert!(is_address("isha.adams@omnibachi.org"));
        assert!(!is_address("contacts administrator"));
        assert!(!is_address("a@b"));
        assert!(!is_address("a b@c.org"));
    }
}
