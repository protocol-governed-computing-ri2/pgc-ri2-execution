//! The SMTP client: one message per connection, with `AUTH PLAIN` (RFC 5321, RFC 4954).

use crate::{b64, connect, io_failure, Failure, MailServer};
use std::io::{BufRead, BufReader, Write};

/// Send `message` to `to`. A failure before the message's final dot is certain. After it, a lost
/// answer is `Uncertain`, because the server may have taken the message.
pub fn send(server: &MailServer, to: &[String], message: &[u8]) -> Result<(), Failure> {
    let a = &server.account;
    let mut r = BufReader::new(connect(&a.smtp, a.tls, server.deadline)?);
    expect(&mut r, 220)?;
    say(&mut r, "EHLO localhost")?;
    expect(&mut r, 250)?;
    let token = b64::encode(format!("\0{}\0{}", a.address, a.password).as_bytes());
    say(&mut r, &format!("AUTH PLAIN {token}"))?;
    match reply(&mut r)? {
        (235, _) => {}
        (535, _) | (534, _) => return Err(Failure::CredentialsRejected),
        (code, text) => return Err(Failure::Unreachable(format!("{code} {text}"))),
    }
    say(&mut r, &format!("MAIL FROM:<{}>", a.address))?;
    expect(&mut r, 250)?;
    for rcpt in to {
        say(&mut r, &format!("RCPT TO:<{rcpt}>"))?;
        match reply(&mut r)? {
            (250, _) | (251, _) => {}
            (code, text) => return Err(Failure::Unreachable(format!("the server refused {rcpt}: {code} {text}"))),
        }
    }
    say(&mut r, "DATA")?;
    expect(&mut r, 354)?;
    let mut body = Vec::with_capacity(message.len() + 8);
    for line in message.split(|c| *c == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.starts_with(b".") {
            body.push(b'.');
        }
        body.extend_from_slice(line);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(b".\r\n");
    let w = r.get_mut();
    w.write_all(&body).and_then(|_| w.flush()).map_err(io_failure)?;
    match reply(&mut r) {
        Ok((250, _)) => {}
        Ok((code, text)) if (500..600).contains(&code) => return Err(Failure::Unreachable(format!("{code} {text}"))),
        Ok((code, text)) => return Err(Failure::Uncertain(format!("{code} {text}"))),
        Err(e) => return Err(Failure::Uncertain(format!("{e:?}"))),
    }
    let _ = say(&mut r, "QUIT");
    Ok(())
}

fn say(r: &mut BufReader<Box<dyn crate::Stream>>, line: &str) -> Result<(), Failure> {
    let w = r.get_mut();
    w.write_all(format!("{line}\r\n").as_bytes()).and_then(|_| w.flush()).map_err(io_failure)
}

/// One reply, which may span several lines: its code and the text of its last line.
fn reply(r: &mut BufReader<Box<dyn crate::Stream>>) -> Result<(u16, String), Failure> {
    loop {
        let mut line = String::new();
        if r.read_line(&mut line).map_err(io_failure)? == 0 {
            return Err(Failure::Unreachable("the server closed the connection".into()));
        }
        let code = line.get(..3).and_then(|c| c.parse().ok()).ok_or_else(|| Failure::Unreachable(format!("the server said {line:?}")))?;
        if line.as_bytes().get(3) != Some(&b'-') {
            return Ok((code, line.get(4..).unwrap_or("").trim_end().to_string()));
        }
    }
}

fn expect(r: &mut BufReader<Box<dyn crate::Stream>>, want: u16) -> Result<(), Failure> {
    match reply(r)? {
        (code, _) if code == want => Ok(()),
        (code, text) => Err(Failure::Unreachable(format!("expected {want}, got {code} {text}"))),
    }
}
