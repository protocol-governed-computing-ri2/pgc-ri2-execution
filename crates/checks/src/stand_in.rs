//! `stand-in <mailbox.json> --secrets <file>`: serve a stand-in mail server until stopped (C6-6).
//!
//! It starts the stand-in on two free ports of `127.0.0.1`, holding the mailbox the file gives, in
//! the form run cases name a `mailbox`'s `given`. It writes the secrets file that reaches it, so a
//! runtime or the web edge can run a domain's mail operations offline. It refuses to overwrite a
//! secrets file that already exists.

mod json;

use pgc_ri2_runtime::outside::stand_in;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;

const USAGE: &str = "usage: stand-in <mailbox.json> --secrets <file>";

fn main() {
    if let Err(e) = go() {
        eprintln!("refused: {e}");
        std::process::exit(2);
    }
}

fn go() -> Result<(), String> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let [mailbox, flag, secrets] = <[String; 3]>::try_from(a).map_err(|_| USAGE)?;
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
    loop {
        std::thread::park();
    }
}
