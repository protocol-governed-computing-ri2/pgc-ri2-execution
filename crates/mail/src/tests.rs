use crate::standin::{letter, Mailbox, Mode, StandIn, Stored};
use crate::{b64, Account, Failure, Flag, MailServer};
use std::time::Duration;

fn mailbox(n: u64) -> Mailbox {
    let inbox = (1..=n)
        .map(|uid| Stored {
            uid,
            raw: letter(&format!("Sender {uid} <s{uid}@example.org>"), "me@example.org", &format!("Subject {uid}"), "Mon, 2 Mar 2026 10:00:00 +0000", Some(&format!("Body {uid}")), uid == 2),
            seen: uid == 1,
            flagged: false,
        })
        .collect();
    Mailbox { address: "me@example.org".into(), password: "secret".into(), inbox, sent: vec![] }
}

fn server(m: Mailbox) -> (StandIn, MailServer) {
    let s = StandIn::start(m, Mode::Answers).expect("the stand-in starts");
    let server = MailServer::new(s.account("Me"));
    (s, server)
}

#[test]
fn base64_round_trips() {
    for s in ["", "a", "ab", "abc", "abcd", "\0me@example.org\0secret"] {
        assert_eq!(b64::decode(b64::encode(s.as_bytes()).as_bytes()).unwrap(), s.as_bytes());
    }
}

#[test]
fn a_page_lists_the_newest_first_and_says_more_exist() {
    let (_s, m) = server(mailbox(3));
    let (rows, more) = m.list(1, 2).unwrap();
    assert_eq!(rows.iter().map(|r| r.uid).collect::<Vec<_>>(), vec![3, 2]);
    assert!(more);
    assert_eq!(rows[0].subject, "Subject 3");
    assert!(rows[1].attachment && !rows[0].attachment);
    let (rows, more) = m.list(2, 2).unwrap();
    assert_eq!(rows.iter().map(|r| r.uid).collect::<Vec<_>>(), vec![1]);
    assert!(!more && rows[0].seen);
}

#[test]
fn an_empty_inbox_lists_nothing() {
    let (_s, m) = server(mailbox(0));
    assert_eq!(m.list(1, 50).unwrap(), (vec![], false));
}

#[test]
fn a_page_past_the_last_message_is_no_such_page() {
    let (_s, m) = server(mailbox(2));
    assert_eq!(m.list(2, 50), Err(Failure::NotFound));
    let (_s, m) = server(mailbox(0));
    assert_eq!(m.list(2, 50), Err(Failure::NotFound));
}

#[test]
fn opening_shows_the_text_and_changes_no_flag() {
    let (s, m) = server(mailbox(2));
    let msg = m.open(2).unwrap();
    assert_eq!((msg.subject.as_str(), msg.text.as_deref(), msg.attachment, msg.seen), ("Subject 2", Some("Body 2"), true, false));
    assert!(!s.mailbox.lock().unwrap().inbox[1].seen);
    assert_eq!(m.open(9), Err(Failure::NotFound));
}

#[test]
fn a_message_with_no_plain_text_says_so() {
    let mut b = mailbox(0);
    b.inbox.push(Stored { uid: 1, raw: letter("a@example.org", "me@example.org", "html", "today", None, false), seen: false, flagged: false });
    let (_s, m) = server(b);
    assert_eq!(m.open(1).unwrap().text, None);
}

#[test]
fn marking_changes_a_flag_once() {
    let (s, m) = server(mailbox(2));
    assert_eq!(m.mark(2, Flag::Seen, true), Ok(true));
    assert_eq!(m.mark(2, Flag::Seen, true), Ok(false));
    assert!(s.mailbox.lock().unwrap().inbox[1].seen);
    assert_eq!(m.mark(1, Flag::Flagged, true), Ok(true));
    assert_eq!(m.mark(1, Flag::Flagged, false), Ok(true));
    assert_eq!(m.mark(7, Flag::Seen, true), Err(Failure::NotFound));
}

#[test]
fn sending_lands_in_sent_under_its_message_id() {
    let (s, m) = server(mailbox(0));
    m.send(&["you@example.org".into()], "Héllo", ".leading dot\nsecond line", "<pgc-1-abc@pgc-ri2.local>").unwrap();
    assert!(m.sent_holds("<pgc-1-abc@pgc-ri2.local>").unwrap());
    assert!(!m.sent_holds("<pgc-2-abc@pgc-ri2.local>").unwrap());
    let sent = crate::mime::parse(&s.mailbox.lock().unwrap().sent[0].raw);
    assert_eq!(sent.header("subject"), "Héllo");
    assert_eq!(sent.plain_text().as_deref(), Some(".leading dot\nsecond line"));
}

#[test]
fn a_wrong_password_is_rejected_on_both_protocols() {
    let (s, _) = server(mailbox(1));
    let mut a = s.account("Me");
    a.password = "wrong".into();
    let m = MailServer::new(a);
    assert_eq!(m.list(1, 50), Err(Failure::CredentialsRejected));
    assert_eq!(m.send(&["x@example.org".into()], "s", "t", "<i@x>"), Err(Failure::CredentialsRejected));
}

#[test]
fn a_closed_port_is_unreachable_and_a_silent_server_times_out() {
    let mut a = Account::gmail("Me", "me@example.org", "secret");
    a.imap = "127.0.0.1:1".into();
    assert!(matches!(MailServer::new(a).list(1, 50), Err(Failure::Unreachable(_))));
    let s = StandIn::start(mailbox(1), Mode::Silent).unwrap();
    let m = MailServer { account: s.account("Me"), deadline: Duration::from_millis(300) };
    assert_eq!(m.list(1, 50), Err(Failure::TimedOut));
}

#[test]
fn encoded_words_and_multipart_text_decode() {
    let raw = b"Subject: =?UTF-8?B?SMOpbGxv?= =?UTF-8?Q?_w=C3=B6rld?=\r\nContent-Type: multipart/alternative; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\ncaf=E9 =\r\nnoir\r\n--x\r\nContent-Type: text/html\r\n\r\n<p>x</p>\r\n--x--\r\n";
    let p = crate::mime::parse(raw);
    assert_eq!(p.header("subject"), "Héllo wörld");
    assert_eq!(p.plain_text().as_deref(), Some("café noir"));
    assert!(!p.has_attachment());
}

#[test]
fn a_secrets_file_reads_back_what_it_wrote() {
    let a = Account::gmail("Bachi Peachy", "bachi.peachy@omnibachi.org", "abcd efgh ijkl mnop");
    assert_eq!(a.password, "abcdefghijklmnop");
    let b = Account::parse(&a.text()).unwrap();
    assert_eq!((b.address, b.imap, b.tls, b.sent), (a.address.clone(), a.imap.clone(), true, "[Gmail]/Sent Mail".to_string()));
    assert!(Account::parse("name = x\n").is_err());
    assert!(Account::parse(&format!("{}extra = 1\n", a.text())).is_err());
}
