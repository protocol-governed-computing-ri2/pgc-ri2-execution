//! `stand-in <mailbox.json> --secrets <file> [--sent <sent.json>]`: serve a stand-in mail server
//! until stopped (C6-6).
//!
//! It starts the stand-in on two free ports of `127.0.0.1`, holding the mailbox the file gives, in
//! the form run cases name a `mailbox`'s `given`. It writes the secrets file that reaches it, so a
//! runtime or the web edge can run a domain's mail operations offline. It refuses to overwrite a
//! secrets file that already exists.
//!
//! With `--sent`, it serves a test drive: each message sent to the mailbox's own address also lands
//! in its inbox, unread, and after each send it rewrites the sent file with every message it sent,
//! each with its sender, recipient, subject, date and text, so people can read every notice.


use pgc_ri2_runtime::json;
use pgc_ri2_runtime::outside::stand_in;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;

const USAGE: &str = "usage: stand-in <mailbox.json> --secrets <file> [--sent <sent.json>]";

fn main() {
    if let Err(e) = go() {
        eprintln!("refused: {e}");
        std::process::exit(2);
    }
}

fn go() -> Result<(), String> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let (mailbox, flag, secrets, sent) = match a.as_slice() {
        [m, f, s] => (m.clone(), f.clone(), s.clone(), None),
        [m, f, s, g, w] if g == "--sent" => (m.clone(), f.clone(), s.clone(), Some(w.clone())),
        _ => return Err(USAGE.into()),
    };
    if flag != "--secrets" {
        return Err(USAGE.into());
    }
    let text = std::fs::read_to_string(&mailbox).map_err(|e| format!("{mailbox}: {e}"))?;
    let given = json::read(&text).map_err(|e| format!("{mailbox}: {e}"))?;
    let (server, account) = stand_in(&given)?;
    let path = std::path::Path::new(&secrets);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(|e| format!("{secrets}: {e}"))?;
    f.write_all(account.text().as_bytes()).map_err(|e| e.to_string())?;
    println!("stand-in serving IMAP at {} and SMTP at {}; secrets in {secrets}", server.imap, server.smtp);
    let Some(sent) = sent else {
        loop {
            std::thread::park();
        }
    };
    write_sent(&sent, &[])?;
    let mut seen = 0;
    loop {
        std::thread::sleep(std::time::Duration::from_millis(250));
        let mut m = server.mailbox.lock().map_err(|_| "the stand-in's mailbox is poisoned".to_string())?;
        if m.sent.len() == seen {
            continue;
        }
        for i in seen..m.sent.len() {
            let raw = m.sent[i].raw.clone();
            let [_, to, ..] = pgc_ri2_mail::standin::read_letter(&raw);
            if to.to_lowercase().contains(&m.address.to_lowercase()) {
                let uid = m.inbox.iter().map(|x| x.uid).max().unwrap_or(0) + 1;
                m.inbox.push(pgc_ri2_mail::standin::Stored { uid, raw, seen: false, flagged: false });
            }
        }
        seen = m.sent.len();
        let letters: Vec<[String; 5]> = m.sent.iter().map(|x| pgc_ri2_mail::standin::read_letter(&x.raw)).collect();
        drop(m);
        write_sent(&sent, &letters)?;
    }
}

/// Write every message the stand-in sent, oldest first, as indented JSON.
fn write_sent(path: &str, letters: &[[String; 5]]) -> Result<(), String> {
    let q = |s: &str| {
        let mut o = String::from("\"");
        for c in s.chars() {
            match c {
                '"' => o.push_str("\\\""),
                '\\' => o.push_str("\\\\"),
                '\n' => o.push_str("\\n"),
                '\r' => {}
                '\t' => o.push_str("\\t"),
                c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
                c => o.push(c),
            }
        }
        o.push('"');
        o
    };
    let rows: Vec<String> = letters.iter().map(|[from, to, subject, date, text]| format!(
        "  {{\n    \"from\": {},\n    \"to\": {},\n    \"subject\": {},\n    \"date\": {},\n    \"text\": {}\n  }}",
        q(from), q(to), q(subject), q(date), q(text))).collect();
    let body = if rows.is_empty() { "[]\n".to_string() } else { format!("[\n{}\n]\n", rows.join(",\n")) };
    let next = format!("{path}.next");
    std::fs::write(&next, body).map_err(|e| format!("{next}: {e}"))?;
    std::fs::rename(&next, path).map_err(|e| format!("{path}: {e}"))
}
