//! `serve <snapshot> --data <dir> --evidence <dir> --fuel <units> [--port <n>]`:
//! the interaction boundary for people, over HTTP (C7-1).
//!
//! The server listens on 127.0.0.1 only, as the platform's interaction binding requires
//! (`reach: this_host_only`). The front page offers one form per operation the snapshot's execution
//! plan serves. A person gives their name, which the platform takes on trust (C7-2), and each entry
//! the intent declares. The server runs the request through the runtime, which writes the execution
//! record, and shows the outcome, the refusal or the outputs, and the path the run took. A list of
//! numbers is drawn as a chart, marking its largest value. The page loads nothing from the network
//! and runs no script.
//!
//! **A domain that keeps each caller's records gets a page per person,** `/home?caller=<name>`. The
//! server builds it from the snapshot alone, and holds no code for any one domain:
//!
//! - each operation that finds the caller's account, takes no input and only reads is a view. The
//!   page runs every view for the caller and shows what it gives as a table, or its refusal;
//! - every other operation is a form that carries the caller's name, and its answer links back to
//!   the page.
//!
//! Every view and every form runs a declared operation through the runtime, so the page reaches the
//! records only as the operation's own rules allow.
//!
//! **A domain that reaches a mailbox gets a mail page** (platform ledger C6-3, C6-4). The server
//! finds the mailbox's secrets file in the snapshot's plan, and each operation's role by what its
//! side effect `asks`: `list`, `open`, `mark` or `send`.
//!
//! - At first start the secrets file is missing, so the front page asks for the person's name, Gmail
//!   address and app password, and writes the file, readable by its owner alone. The values never
//!   enter a request, a record or the snapshot.
//! - Gmail takes only an app password, 16 letters, so the page refuses any other password and
//!   says where to make one.
//! - When the inbox cannot be listed, the page offers to set the mailbox up again, which deletes
//!   the secrets file.
//! - After that, the front page is the inbox: one page of messages, newest first, each linking to
//!   the message. A message shows its text and a form for each mark. A form sends a message.
//! - Every view and every form runs a declared operation through the runtime, with the name the
//!   person gave as the caller.
//!
//! The server answers only a request whose `Host` names this server, and takes a post only when its
//! `Origin`, if any, is this server. So a page on another site can't make a browser run an
//! operation here.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

use pgc_ri2_host::Host;
use pgc_ri2_mail::Account;
use pgc_ri2_runtime::{reconcile, serve, Places, Ran, Snapshot};
use pgc_ri2_snapshot_format::{Map, Value};

const USAGE: &str = "usage: serve <snapshot> --data <dir> --evidence <dir> --fuel <units> [--port <n>]";

struct Edge {
    port: u16,
    snap: Snapshot,
    host: Host,
    places: Places,
    evidence: PathBuf,
    fuel: u64,
}

fn main() {
    std::process::exit(match go() {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("refused: {e}");
            2
        }
    });
}

fn go() -> Result<(), String> {
    let a: Vec<String> = pgc_ri2_runtime::take_trust(std::env::args().skip(1).collect())?;
    let (mut plain, mut flags) = (Vec::new(), HashMap::new());
    let mut i = 0;
    while i < a.len() {
        if let Some(f) = a[i].strip_prefix("--") {
            flags.insert(f.to_string(), a.get(i + 1).ok_or(USAGE)?.clone());
            i += 2;
        } else {
            plain.push(a[i].clone());
            i += 1;
        }
    }
    let [snapshot] = <[String; 1]>::try_from(plain).map_err(|_| USAGE)?;
    let flag = |k: &str| flags.get(k).cloned().ok_or(USAGE.to_string());
    if let Some(k) = flags.keys().find(|k| !["data", "evidence", "fuel", "port"].contains(&k.as_str())) {
        return Err(format!("--{k} is not a flag of serve. {USAGE}"));
    }
    let port: u16 = flags.get("port").map(|p| p.parse().map_err(|e| format!("--port: {e}"))).transpose()?.unwrap_or(7879);
    let edge = Edge {
        port,
        snap: Snapshot::open_complete(&PathBuf::from(&snapshot))?,
        host: Host::default(),
        places: Places { data: flag("data")?.into() },
        evidence: flag("evidence")?.into(),
        fuel: flag("fuel")?.parse().map_err(|e| format!("--fuel: {e}"))?,
    };
    for id in reconcile(&edge.snap, &edge.places.data)? {
        println!("reconciled intent {id}");
    }
    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| format!("cannot listen on 127.0.0.1:{port}: {e}"))?;
    println!("serving snapshot {} at http://127.0.0.1:{port}/", edge.snap.identity);
    for stream in listener.incoming().flatten() {
        let _ = handle(&edge, stream);
    }
    Ok(())
}

/// Read one request: the method, the target, the head and the body.
fn read_request(stream: &mut TcpStream) -> std::io::Result<(String, String, String, String)> {
    let mut data = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = stream.read(&mut buf)?;
        data.extend_from_slice(&buf[..n]);
        if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&data[..end]).to_string();
            let length = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0))).unwrap_or(0);
            while data.len() < end + 4 + length.min(65_536) {
                let n = stream.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                data.extend_from_slice(&buf[..n]);
            }
            let mut first = head.split_whitespace();
            let (method, target) = (first.next().unwrap_or("").to_string(), first.next().unwrap_or("/").to_string());
            let body = String::from_utf8_lossy(&data[end + 4..]).to_string();
            return Ok((method, target, head, body));
        }
        if n == 0 || data.len() > 65_536 {
            return Ok((String::new(), String::new(), String::new(), String::new()));
        }
    }
}

/// Whether a request comes from this server's own pages: its `Host` names this server, and a post's
/// `Origin`, when it has one, is this server.
fn own(edge: &Edge, method: &str, head: &str) -> bool {
    let ours = [format!("127.0.0.1:{}", edge.port), format!("localhost:{}", edge.port)];
    let header = |name: &str| head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim().to_string())
    });
    let host_ok = header("host").is_some_and(|h| ours.contains(&h));
    let origin_ok = method != "POST" || header("origin").is_none_or(|o| ours.iter().any(|h| o == format!("http://{h}")));
    host_ok && origin_ok
}

fn handle(edge: &Edge, mut stream: TcpStream) -> std::io::Result<()> {
    let (method, target, head, body) = read_request(&mut stream)?;
    let (status, page) = if !own(edge, &method, &head) {
        ("403 Forbidden", layout("Not allowed", "<p>This server answers only its own pages.</p>"))
    } else { match (method.as_str(), target.split_once('?').map_or(target.as_str(), |(p, _)| p)) {
        ("GET", "/") if mail_ops(edge).is_some() => ("200 OK", inbox(edge, &param(&target, "page"))),
        ("POST", "/setup") if mail_ops(edge).is_some() => ("200 OK", setup(edge, &form(&body))),
        ("POST", "/reset") if mail_ops(edge).is_some() => ("200 OK", reset(edge)),
        ("GET", "/message") if mail_ops(edge).is_some_and(|m| m.open.is_some()) => ("200 OK", message(edge, &param(&target, "message"))),
        ("GET", "/") => ("200 OK", front(edge)),
        ("GET", "/home") => ("200 OK", home(edge, &decode(target.split_once("caller=").map_or("", |(_, c)| c.split('&').next().unwrap_or(""))))),
        ("POST", "/run") => ("200 OK", run(edge, &form(&body))),
        ("GET", _) | ("POST", _) => ("404 Not Found", layout("Not found", "<p>No such page. <a href=\"/\">Back</a></p>")),
        _ => ("405 Method Not Allowed", layout("Not allowed", "<p>The boundary answers GET and POST.</p>")),
    } };
    let head = format!("HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", page.len());
    stream.write_all(head.as_bytes())?;
    stream.write_all(page.as_bytes())
}

/// One parameter of a target's query string, decoded.
fn param(target: &str, name: &str) -> String {
    target.split_once('?').map_or("", |(_, q)| q).split('&').find_map(|kv| kv.split_once('=').filter(|(k, _)| *k == name).map(|(_, v)| decode(v))).unwrap_or_default()
}

/// The operations a mail page runs, by what each asks the mailbox, when the snapshot reaches one.
struct MailOps {
    list: String,
    open: Option<String>,
    mark: Option<String>,
    send: Option<String>,
    /// The actor the list operation declares, which every mail operation runs as. A domain that
    /// declares none runs as the name in the secrets file.
    actor: Option<String>,
    secrets: PathBuf,
}

fn mail_ops(edge: &Edge) -> Option<MailOps> {
    let secrets = edge.snap.mailbox(&edge.places.data)?;
    let ops = edge.snap.operations();
    let find = |asks: &str| ops.iter().find(|o| o.asks.as_deref() == Some(asks));
    let list = find("list")?;
    let other = |asks: &str| find(asks).map(|o| o.operation.clone());
    Some(MailOps { list: list.operation.clone(), open: other("open"), mark: other("mark"), send: other("send"), actor: list.actors.first().cloned(), secrets })
}

/// The first-start form: the person's name, Gmail address and app password.
fn setup_form(note: &str) -> String {
    layout("Set up your mailbox", &format!("{note}<p class=\"lead\">Give these once. The platform keeps them in a secrets file on this machine, readable by you alone, and never in a request, a record or the snapshot.</p>\
<form method=\"post\" action=\"/setup\"><label>Your name<input name=\"name\" required autocomplete=\"name\"></label>\
<label>Gmail address<input name=\"address\" type=\"email\" required autocomplete=\"email\"></label>\
<label>App password<input name=\"password\" type=\"password\" required autocomplete=\"off\"><small>16 letters from https://myaccount.google.com/apppasswords, which needs 2-Step Verification on. Your regular Gmail password does not work here. IMAP must be on in Gmail's settings.</small></label>\
<button>Save</button></form>"))
}

fn setup(edge: &Edge, fields: &[(String, String)]) -> String {
    let ops = mail_ops(edge).expect("the route checks for a mailbox");
    if ops.secrets.exists() {
        return layout("Set up your mailbox", "<p class=\"bad\">The mailbox is already set up. Delete its secrets file to set it up again.</p><p><a href=\"/\">Inbox</a></p>");
    }
    let get = |k: &str| fields.iter().find(|(n, _)| n == k).map(|(_, v)| v.trim().to_string()).unwrap_or_default();
    let (name, address, password) = (get("name"), get("address"), get("password"));
    if name.is_empty() || !address.contains('@') || password.is_empty() || [&name, &address, &password].iter().any(|v| v.contains('\n')) {
        return setup_form("<p class=\"bad\">Give a name, a Gmail address and an app password.</p>");
    }
    let account = Account::gmail(&name, &address, &password);
    if account.password.len() != 16 || !account.password.chars().all(|c| c.is_ascii_alphabetic()) {
        return setup_form("<p class=\"bad\">Gmail takes an app password: 16 letters, which Google shows in groups of four. Your regular Gmail password does not work here. Make one at https://myaccount.google.com/apppasswords.</p>");
    }
    match write_secrets(&ops.secrets, &account.text()) {
        Ok(()) => layout("Mailbox set up", "<p class=\"says\">The mailbox is set up.</p><p><a href=\"/\">Open your inbox</a></p>"),
        Err(e) => layout("Set up your mailbox", &format!("<p class=\"bad\">The secrets file could not be written: {}</p>", esc(&e))),
    }
}

/// Delete the secrets file, so the next page asks for the mailbox again.
fn reset(edge: &Edge) -> String {
    let ops = mail_ops(edge).expect("the route checks for a mailbox");
    match std::fs::remove_file(&ops.secrets) {
        Ok(()) => setup_form("<p class=\"says\">The saved mailbox is deleted.</p>"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => setup_form(""),
        Err(e) => layout("Set up your mailbox", &format!("<p class=\"bad\">The secrets file could not be deleted: {}</p>", esc(&e.to_string()))),
    }
}

/// The form that sets the mailbox up again.
fn set_up_again() -> String {
    "<form method=\"post\" action=\"/reset\" class=\"inline\"><button>Set up again</button></form><p class=\"lead\">This deletes the saved name, address and app password.</p>".into()
}

/// Write the secrets file, readable and writable by its owner alone.
fn write_secrets(path: &std::path::Path, text: &str) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::create_dir_all(path.parent().expect("a secrets file sits in a folder")).map_err(|e| e.to_string())?;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(|e| e.to_string())?;
    f.write_all(text.as_bytes()).map_err(|e| e.to_string())
}

/// The person's name from the secrets file, or none before first start.
fn owner(ops: &MailOps) -> Option<String> {
    Account::read(&ops.secrets).ok().map(|a| a.name)
}

/// Who a mail operation runs as: the declared actor, or else the person's name.
fn runs_as(ops: &MailOps, name: &str) -> String {
    ops.actor.clone().unwrap_or_else(|| name.to_string())
}

fn says(ran: &Ran) -> String {
    format!("<p class=\"says\">{}</p>", esc(ran.says.as_deref().or(ran.failure.as_deref()).unwrap_or(&words(&ran.outcome))))
}

fn flag(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::Bool(true)))
}

/// One form that runs a mail operation as the owner.
fn mail_form(operation: &str, caller: &str, hidden: &[(&str, &str)], fields: &str, button: &str, class: &str) -> String {
    let hidden: String = hidden.iter().map(|(k, v)| format!("<input type=\"hidden\" name=\"in.{}\" value=\"{}\">", esc(k), esc(v))).collect();
    format!("<form method=\"post\" action=\"/run\" class=\"{class}\"><input type=\"hidden\" name=\"operation\" value=\"{}\"><input type=\"hidden\" name=\"caller\" value=\"{}\">{hidden}{fields}<button>{}</button></form>",
            esc(operation), esc(caller), esc(button))
}

/// The inbox: one page of messages, newest first, and the form that sends a message.
fn inbox(edge: &Edge, page: &str) -> String {
    let ops = mail_ops(edge).expect("the route checks for a mailbox");
    let Some(name) = owner(&ops) else { return setup_form("") };
    let caller = runs_as(&ops, &name);
    let mut request = Map::default();
    request.insert("page".into(), Value::Str(page.to_string()));
    let mut body = format!("<p class=\"lead\">{}</p>", esc(&name));
    match serve(&edge.snap, &edge.host, &edge.places, &edge.evidence, &ops.list, &caller, &request, edge.fuel, &HashMap::new()) {
        Ok((ran, _)) if ran.result_class == "accepted" => {
            let out = ran.path.iter().rev().find(|s| s.outputs.get("messages").is_some()).map(|s| s.outputs.clone()).unwrap_or_default();
            let messages = out.get("messages").and_then(Value::as_list).unwrap_or(&[]);
            if messages.is_empty() {
                body.push_str("<p class=\"lead\">The inbox is empty.</p>");
            } else {
                let rows: String = messages.iter().map(|m| {
                    let s = |k: &str| m.str_at(&[k]).unwrap_or("").to_string();
                    let marks = [(!flag(m.get("seen")), "unread"), (flag(m.get("flagged")), "flagged"), (flag(m.get("attachment")), "attachment")]
                        .iter().filter(|(on, _)| *on).map(|(_, w)| *w).collect::<Vec<_>>().join(" · ");
                    let weight = if flag(m.get("seen")) { "" } else { " class=\"unread\"" };
                    let subject = esc(&Some(s("subject")).filter(|x| !x.is_empty()).unwrap_or_else(|| "(no subject)".into()));
                    // a domain that cannot open a message yet shows its subject without a link
                    let subject = if ops.open.is_some() { format!("<a href=\"/message?message={}\">{subject}</a>", query(&s("message"))) } else { subject };
                    format!("<tr{weight}><td>{}</td><td>{subject}<br><small>{}</small></td><td><small>{}</small></td></tr>",
                            esc(&s("from")), esc(&marks), esc(&s("date")))
                }).collect();
                body.push_str(&format!("<div class=\"scroll\"><table><tr><th>From</th><th>Subject</th><th>Date</th></tr>{rows}</table></div>"));
            }
            let n: usize = page.parse().unwrap_or(1).max(1);
            let mut nav = Vec::new();
            if n > 1 {
                nav.push(format!("<a href=\"/?page={}\">Newer</a>", n - 1));
            }
            if flag(out.get("more")) {
                nav.push(format!("<a href=\"/?page={}\">Older</a>", n + 1));
            }
            if !nav.is_empty() {
                body.push_str(&format!("<p>Page {n} · {}</p>", nav.join(" · ")));
            }
        }
        Ok((ran, _)) => {
            body.push_str(&says(&ran));
            body.push_str(&set_up_again());
        }
        Err(e) => body.push_str(&format!("<p class=\"bad\">The run stopped: {}</p>", esc(&e))),
    }
    let fields = "<label>To<input name=\"in.to\" required><small>One or more addresses, separated by commas</small></label><label>Subject<input name=\"in.subject\"></label><label>Text<textarea name=\"in.text\" rows=\"6\"></textarea></label>";
    if let Some(send) = &ops.send {
        body.push_str(&format!("<h2>Send a message</h2>{}", mail_form(send, &caller, &[], fields, "Send", "")));
    }
    layout("Inbox", &body)
}

/// One message, and a form for each mark.
fn message(edge: &Edge, id: &str) -> String {
    let ops = mail_ops(edge).expect("the route checks for a mailbox");
    let open = ops.open.clone().expect("the route checks for an open operation");
    let Some(name) = owner(&ops) else { return setup_form("") };
    let caller = runs_as(&ops, &name);
    let mut request = Map::default();
    request.insert("message".into(), Value::Str(id.to_string()));
    let mut body = String::from("<p><a href=\"/\">Inbox</a></p>");
    match serve(&edge.snap, &edge.host, &edge.places, &edge.evidence, &open, &caller, &request, edge.fuel, &HashMap::new()) {
        Ok((ran, _)) if ran.result_class == "accepted" => {
            let out = ran.path.iter().rev().find(|s| s.outputs.get("subject").is_some()).map(|s| s.outputs.clone()).unwrap_or_default();
            let s = |k: &str| out.get(k).and_then(Value::as_str).unwrap_or("").to_string();
            body.push_str(&format!("<h2>{}</h2><p><span class=\"k\">From</span>{}</p><p><span class=\"k\">To</span>{}</p><p><span class=\"k\">Date</span>{}</p>",
                                   esc(&Some(s("subject")).filter(|x| !x.is_empty()).unwrap_or_else(|| "(no subject)".into())), esc(&s("from")), esc(&s("to")), esc(&s("date"))));
            if flag(out.get("has_text")) {
                body.push_str(&format!("<pre>{}</pre>", esc(&s("text"))));
            } else {
                body.push_str("<p class=\"says\">This message has no plain text, so the page cannot show it yet.</p>");
            }
            if flag(out.get("attachment")) {
                body.push_str("<p class=\"lead\">It carries an attachment, which this page does not show.</p>");
            }
            let marks = [(!flag(out.get("seen")), "read"), (flag(out.get("seen")), "unread"), (!flag(out.get("flagged")), "flagged"), (flag(out.get("flagged")), "unflagged")];
            let forms: String = match &ops.mark {
                Some(mark) => marks.iter().filter(|(offer, _)| *offer).map(|(_, m)| mail_form(mark, &caller, &[("message", id), ("mark", m)], "", &format!("Mark {m}"), "inline")).collect(),
                None => String::new(),
            };
            body.push_str(&format!("<div class=\"marks\">{forms}</div>"));
        }
        Ok((ran, _)) => body.push_str(&says(&ran)),
        Err(e) => body.push_str(&format!("<p class=\"bad\">The run stopped: {}</p>", esc(&e))),
    }
    layout("Message", &body)
}

fn decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => match u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("zz"), 16) {
                Ok(b) => {
                    out.push(b);
                    i += 3;
                }
                Err(_) => {
                    out.push(b'%');
                    i += 1;
                }
            },
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn form(body: &str) -> Vec<(String, String)> {
    body.split('&').filter(|p| !p.is_empty()).map(|p| {
        let (k, v) = p.split_once('=').unwrap_or((p, ""));
        (decode(k), decode(v))
    }).collect()
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn words(s: &str) -> String {
    let t = s.replace('_', " ");
    let mut c = t.chars();
    c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
}

/// The query string that opens `caller`'s page.
fn query(caller: &str) -> String {
    caller.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

/// One value as table text. A digest shows its first 12 characters.
fn cell(v: &Value) -> String {
    match v {
        Value::Str(s) if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) => format!("{}…", &s[..12]),
        Value::Str(s) => esc(s),
        Value::Int(n) => n.to_string(),
        Value::Bool(b) => (if *b { "holds" } else { "fails" }).to_string(),
        Value::List(l) => l.iter().map(cell).collect::<Vec<_>>().join(", "),
        Value::Map(m) => m.0.iter().map(|(_, x)| cell(x)).collect::<Vec<_>>().join(" "),
    }
}

/// The records a step gives, as a table: one row per record, one column per field, `id` first.
fn table(records: &[Value]) -> String {
    if records.is_empty() {
        return "<p class=\"lead\">None yet.</p>".into();
    }
    let mut cols: Vec<String> = Vec::new();
    for r in records {
        for (k, _) in r.as_map().map(|m| m.0.as_slice()).unwrap_or(&[]) {
            if !cols.contains(k) {
                cols.push(k.clone());
            }
        }
    }
    cols.sort_by_key(|c| c != "id");
    let head: String = cols.iter().map(|c| format!("<th>{}</th>", esc(&words(c)))).collect();
    let rows: String = records.iter().map(|r| format!("<tr>{}</tr>", cols.iter().map(|c| format!("<td>{}</td>", r.get(c).map(cell).unwrap_or_default())).collect::<String>())).collect();
    format!("<div class=\"scroll\"><table><tr>{head}</tr>{rows}</table></div>")
}

/// The operation's public name as a heading: `address_book.list_contacts` reads "List contacts".
fn titled(operation: &str) -> String {
    words(operation.rsplit('.').next().unwrap_or(operation))
}

/// A person's page: every view, run for the caller, then a form for every other operation.
fn home(edge: &Edge, caller: &str) -> String {
    if caller.trim().is_empty() {
        return layout("Your page", "<p class=\"bad\">Give your name first. <a href=\"/\">Back</a></p>");
    }
    let ops: Vec<_> = edge.snap.operations().into_iter().filter(|o| o.account).collect();
    let mut body = format!("<p class=\"lead\">Signed in as <strong>{}</strong>, a name the platform takes on trust. <a href=\"/\">Change</a></p>", esc(caller));
    for op in ops.iter().filter(|o| o.reads_only && o.inputs.is_empty()) {
        body.push_str(&format!("<section><h2>{}</h2>", esc(&titled(&op.operation))));
        match serve(&edge.snap, &edge.host, &edge.places, &edge.evidence, &op.operation, caller, &Map::default(), edge.fuel, &HashMap::new()) {
            Ok((ran, _)) if ran.result_class == "accepted" => {
                let given = ran.path.iter().rev().find_map(|s| s.outputs.get("records").and_then(Value::as_list).map(<[Value]>::to_vec));
                body.push_str(&table(&given.unwrap_or_default()));
            }
            Ok((ran, _)) => body.push_str(&format!("<p class=\"says\">{}</p>", esc(ran.says.as_deref().or(ran.failure.as_deref()).unwrap_or(&ran.outcome)))),
            Err(e) => body.push_str(&format!("<p class=\"bad\">The run stopped: {}</p>", esc(&e))),
        }
        body.push_str("</section>");
    }
    for op in ops.iter().filter(|o| !(o.reads_only && o.inputs.is_empty())) {
        let fields: String = op.inputs.iter().map(|(input, hint)| format!(
            "<label>{}<input name=\"in.{}\"><small>{}</small></label>", esc(&words(input)), esc(input), esc(hint))).collect();
        body.push_str(&format!(
            "<form method=\"post\" action=\"/run\"><h2>{}</h2><input type=\"hidden\" name=\"operation\" value=\"{}\"><input type=\"hidden\" name=\"caller\" value=\"{}\">{fields}<button>{}</button></form>",
            esc(&titled(&op.operation)), esc(&op.operation), esc(caller), esc(&titled(&op.operation))
        ));
    }
    layout("Your page", &body)
}

fn front(edge: &Edge) -> String {
    let mut body = String::from("<p class=\"lead\">Each form runs one operation through the sealed snapshot. Your name is taken on trust.</p>");
    if edge.snap.operations().iter().any(|o| o.account) {
        body.push_str("<form method=\"get\" action=\"/home\"><h2>Open your page</h2><label>Your name<input name=\"caller\" required autocomplete=\"off\"></label><button>Open</button></form>");
    }
    for op in edge.snap.operations() {
        let list = format!("actors-{}", esc(&op.operation));
        let options: String = op.actors.iter().map(|a| format!("<option value=\"{}\">", esc(a))).collect();
        let named = if op.actors.is_empty() { String::new() } else {
            format!("<small>Declared: {}</small>", op.actors.iter().map(|a| esc(a)).collect::<Vec<_>>().join(", "))
        };
        let mut fields = format!("<label>Your name<input name=\"caller\" required list=\"{list}\" autocomplete=\"off\">{named}</label><datalist id=\"{list}\">{options}</datalist>");
        for (input, hint) in &op.inputs {
            fields.push_str(&format!("<label>{}<input name=\"in.{}\"><small>{}</small></label>", esc(&words(input)), esc(input), esc(hint)));
        }
        body.push_str(&format!(
            "<form method=\"post\" action=\"/run\"><h2>{}</h2><input type=\"hidden\" name=\"operation\" value=\"{}\">{fields}<button>Run</button></form>",
            esc(&op.operation), esc(&op.operation)
        ));
    }
    if edge.snap.operations().is_empty() {
        body.push_str("<p>This snapshot serves no operation.</p>");
    }
    layout("Run an operation", &body)
}

fn run(edge: &Edge, fields: &[(String, String)]) -> String {
    let get = |k: &str| fields.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone()).unwrap_or_default();
    let operation = get("operation");
    let mut request = Map::default();
    for (k, v) in fields {
        if let Some(name) = k.strip_prefix("in.") {
            request.insert(name.to_string(), Value::Str(v.clone()));
        }
    }
    let result = serve(&edge.snap, &edge.host, &edge.places, &edge.evidence, &operation, &get("caller"), &request, edge.fuel, &HashMap::new());
    let body = match result {
        Ok((ran, record)) => shown(&ran, &record),
        Err(e) => format!("<p class=\"bad\">The run stopped: {}</p>", esc(&e)),
    };
    let back = if let Some(m) = mail_ops(edge) {
        let id = fields.iter().find(|(k, _)| k == "in.message").map(|(_, v)| v.clone()).filter(|_| m.mark.as_deref() == Some(operation.as_str()));
        match id {
            Some(id) => format!("<p><a href=\"/message?message={}\">Back to the message</a> · <a href=\"/\">Inbox</a></p>", query(&id)),
            None => "<p><a href=\"/\">Inbox</a></p>".to_string(),
        }
    } else if edge.snap.operations().iter().any(|o| o.operation == operation && o.account) {
        format!("<p><a href=\"/home?caller={}\">Back to your page</a></p>", query(&get("caller")))
    } else {
        "<p><a href=\"/\">Run another</a></p>".to_string()
    };
    layout(&operation, &format!("{body}{back}"))
}

/// Each record of a response, one line each: its identifier, then each field it shows.
fn record_rows(items: &[Value]) -> String {
    let plain = |v: &Value| match v {
        Value::Str(t) => t.clone(),
        Value::Int(n) => n.to_string(),
        Value::Bool(b) => if *b { "yes".into() } else { "no".into() },
        _ => String::new(),
    };
    items.iter().map(|item| {
        let fields = item.get("record").unwrap_or(item).as_map().cloned().unwrap_or_default();
        let id = item.str_at(&["id"]).map(|i| format!("<strong>{}</strong> · ", esc(i))).unwrap_or_default();
        let shown: Vec<String> = fields.0.iter().map(|(f, v)| format!("{}: {}", esc(&words(f)), esc(&plain(v)))).collect();
        format!("<p class=\"list\">{id}{}</p>", shown.join(" · "))
    }).collect()
}

fn shown(ran: &Ran, record: &str) -> String {
    let mut out = format!(
        "<p class=\"outcome {}\"><strong>{}</strong> · {}</p>",
        esc(&ran.result_class), esc(&words(&ran.outcome)), esc(&ran.result_class)
    );
    if let Some(says) = &ran.says {
        out.push_str(&format!("<p class=\"says\">{}</p>", esc(says)));
    }
    if let Some(why) = &ran.failure {
        out.push_str(&format!("<p class=\"bad\">The run stopped: {}</p>", esc(why)));
    }
    // the public response, as the egress declares it, and nothing else (H5)
    {
        for (k, v) in &ran.response.0 {
            match v {
                Value::List(items) if items.iter().all(|x| matches!(x, Value::Int(_))) => {
                    let nums: Vec<i64> = items.iter().map(|x| if let Value::Int(n) = x { *n } else { 0 }).collect();
                    out.push_str(&format!("<h3>{} <small>{} numbers</small></h3>{}", esc(&words(k)), nums.len(), chart(&nums)));
                    out.push_str(&format!("<p class=\"list\">{}</p>", nums.iter().map(i64::to_string).collect::<Vec<_>>().join(", ")));
                }
                Value::Int(n) => out.push_str(&format!("<p><span class=\"k\">{}</span> {n}</p>", esc(&words(k)))),
                Value::Str(s) => out.push_str(&format!("<p><span class=\"k\">{}</span> {}</p>", esc(&words(k)), esc(s))),
                Value::Bool(b) => out.push_str(&format!("<p><span class=\"k\">{}</span> {}</p>", esc(&words(k)), if *b { "yes" } else { "no" })),
                Value::Map(_) => out.push_str(&format!("<h3>{}</h3>{}", esc(&words(k)), record_rows(std::slice::from_ref(v)))),
                Value::List(items) => out.push_str(&format!("<h3>{} <small>{}</small></h3>{}", esc(&words(k)), items.len(), record_rows(items))),
            }
        }
    }
    let steps: String = ran.path.iter().map(|s| format!(
        "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
        esc(s.contract.split("::").nth(1).unwrap_or(&s.contract)), esc(&s.outcome),
        s.module.as_ref().map(|m| format!("{}… · {} fuel", esc(&m[..m.len().min(12)]), s.fuel)).unwrap_or_default()
    )).collect();
    if !steps.is_empty() {
        out.push_str(&format!("<details><summary>The path</summary><table><tr><th>Step</th><th>Outcome</th><th>Module</th></tr>{steps}</table></details>"));
    }
    out.push_str(&format!("<p class=\"record\">Execution record {}…</p>", &record[..16]));
    out
}

/// A line chart of the numbers, marking the largest.
fn chart(nums: &[i64]) -> String {
    let (w, h, pad) = (640.0, 220.0, 24.0);
    let max = *nums.iter().max().unwrap_or(&1) as f64;
    let n = nums.len().max(2) as f64;
    let x = |i: usize| pad + (w - 2.0 * pad) * i as f64 / (n - 1.0);
    let y = |v: i64| h - pad - (h - 2.0 * pad) * (v as f64 / max.max(1.0));
    let points: Vec<String> = nums.iter().enumerate().map(|(i, v)| format!("{:.1},{:.1}", x(i), y(*v))).collect();
    let top = nums.iter().position(|v| *v as f64 == max).unwrap_or(0);
    format!(
        "<svg viewBox=\"0 0 {w} {h}\" role=\"img\" aria-label=\"chart\"><polyline points=\"{}\"/><circle cx=\"{:.1}\" cy=\"{:.1}\" r=\"5\"/><text x=\"{:.1}\" y=\"{:.1}\">largest {}</text></svg>",
        points.join(" "), x(top), y(nums[top]), (x(top) + 8.0).min(w - 120.0), (y(nums[top]) + 4.0).max(14.0), nums[top]
    )
}

fn layout(title: &str, body: &str) -> String {
    format!(r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{t}</title><style>
:root{{--bg:#fbfbf9;--fg:#1d1d1b;--muted:#6b6b66;--line:#d9d8d2;--card:#fff;--accent:#2f6f5e;--bad:#a33a2a}}
@media (prefers-color-scheme:dark){{:root{{--bg:#151514;--fg:#ecebe6;--muted:#9a9993;--line:#34332f;--card:#1e1e1c;--accent:#7cc2ad;--bad:#e08a7c}}}}
body{{background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,sans-serif;margin:0;padding:24px 16px}}main{{max-width:720px;margin:0 auto}}
h1{{font-size:1.4rem;margin:0 0 16px}}h2{{font-size:1.1rem;margin:0 0 12px}}h3{{font-size:1rem;margin:20px 0 8px}}small{{color:var(--muted);font-weight:normal}}
form{{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:16px;margin:16px 0}}label{{display:block;margin:0 0 12px}}
input,textarea{{display:block;width:100%;box-sizing:border-box;margin-top:4px;padding:8px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg);font:inherit}}
button{{background:var(--accent);color:var(--bg);border:0;border-radius:6px;padding:8px 18px;font:inherit;cursor:pointer}}
.lead,.record{{color:var(--muted)}}.outcome{{font-size:1.2rem}}.refused strong,.bad{{color:var(--bad)}}.accepted strong{{color:var(--accent)}}.says{{font-size:1.1rem}}
.list{{color:var(--muted);font-size:.9rem;overflow-wrap:anywhere}}.k{{color:var(--muted);margin-right:8px}}
svg{{width:100%;height:auto;background:var(--card);border:1px solid var(--line);border-radius:8px}}polyline{{fill:none;stroke:var(--accent);stroke-width:2}}circle{{fill:var(--bad)}}text{{fill:var(--fg);font:12px system-ui,sans-serif}}
section{{margin:16px 0 24px}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px;font:inherit}}
.marks{{display:flex;flex-wrap:wrap;gap:8px}}form.inline{{display:inline;padding:0;border:0;margin:0;background:none}}tr.unread td{{font-weight:600}}.scroll{{overflow-x:auto}}table{{border-collapse:collapse;width:100%;font-size:.9rem}}td,th{{text-align:left;padding:4px 8px;border-bottom:1px solid var(--line)}}a{{color:var(--accent)}}
</style></head><body><main><h1>{t}</h1>{body}</main></body></html>"#, t = esc(title))
}
