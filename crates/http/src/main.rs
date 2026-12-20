//! `serve <snapshot>... --data <dir> --evidence <dir> --fuel <units> [--port <n>] [--federation <manifest snapshot>]`:
//! the system's web interface for people, over HTTP (C7-1).
//!
//! **One server, one front door, separate domains.** The server takes the sealed release of each
//! domain it serves. Each domain keeps its own snapshot, store and authority; the server only routes
//! each request to the domain whose operation it names. It changes no store: it refuses to start on a
//! store that activation has not brought in line with its release (decision 7).
//!
//! **Every page comes from the declarations.** The server holds no code for any one domain:
//!
//! - **Sign in.** A person gives their name, which the platform takes on trust until a domain adds
//!   login (C7-2). A browser cookie keeps it. A person signs in with their email address; a member of
//!   staff with the name their role declares, such as `contacts administrator`.
//! - **The splash page** lists each domain the server serves, with the first sentence its profile
//!   states, and anyone may read it.
//! - **A domain's page** lists each of its operations whose own authorization admits that name.
//! - **An operation's form** draws a control per entry the intent declares: a yes or no entry is a
//!   Yes/No choice set to its declared default, a required entry is marked, and each carries the
//!   ingress's description.
//! - **The result** shows the outcome, the egress's message and the public response, and names the
//!   execution record. A refusal shows the rule's message.
//! - **A domain's views,** the files the platform writes beside its store, open read-only to a name
//!   that may list the domain's records.
//!
//! **A federation lets one domain ask another.** With `--federation`, the server serves only the
//! releases the sealed manifest pins, and an ask step reaches each interactive service the manifest
//! permits. With no manifest every ask step ends in `no_reply`. Between requests the server relays
//! what the manifest permits between the members it serves, raises each member's due time events and
//! delivers each member's trail, so one server runs the whole federation (decision 9, D139).
//!
//! **A person signs in once** (D138). A member whose actor declares `signs_in_through`, another
//! member's service, signs people in through it. When a person opens that member's pages, the server
//! asks that service with the person's sign-in name, on the member's behalf and under the manifest's
//! permit, and the member sees the person only under the reference the reply gives: its own reference
//! for them. A person the
//! service does not know reaches the member with no name. A name an actor of the member declares,
//! such as `wallet operator`, reaches it unchanged.
//!
//! **A link joins the members of a federation across processes** (D135, SF-13). With `--peers
//! <member>=<port>,...`, the server serves one member from its own data folder, and each peer is a
//! server on another port of this host. A peer posts to `/federation/inbox` an item of its outbox: an
//! event a subscription lists, a request the manifest permits, or a reply to one. It posts to
//! `/federation/ask` an interactive request. The link key in `platform/links/<peer>.key`, in this
//! member's own data folder, signs every post and every answer with HMAC-SHA-256; the server refuses
//! any post without a valid signature, and any item the manifest does not permit between the two.
//! Between requests the server raises its due time events, delivers its trail, and offers each
//! outbox item a peer has not taken. The link carries no TLS, so it stays on this host.
//!
//! The runtime judges every request: the page only offers what the declarations allow. The server
//! listens on 127.0.0.1 only (`reach: this_host_only`), answers only a request whose `Host` names
//! it, and takes a post only when its `Origin`, if any, is this server. The page loads nothing from
//! the network and runs no script.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::rc::Rc;
use std::time::Duration;

use pgc_ri2_host::Host;
use pgc_ri2_host::keyed_hash;
use pgc_ri2_runtime::{answer, clock_ms, deliver, federated, inbox, manifest_of, outbox, raise_due, readiness, recover, relay_with, serve, Places, Ran, Snapshot};
use pgc_ri2_snapshot_format::{canonical, from_canonical, Map, Value};

#[path = "../../checks/src/json.rs"]
mod json;

const USAGE: &str = "usage: serve <snapshot>... --data <dir> --evidence <dir> --fuel <units> [--port <n>] [--federation <manifest snapshot> [--peers <member>=<port>,...]]";

struct Edge {
    port: u16,
    domains: Vec<Snapshot>,
    host: Host,
    places: Places,
    evidence: PathBuf,
    fuel: u64,
    /// The link to the federation's other members, when the server serves one member (D135).
    link: Option<Rc<Link>>,
    /// The sealed federation manifest's declaration, when the server runs under one.
    manifest: Option<Value>,
}

/// What a route answers: its status, any extra header, and the page.
struct Answer {
    status: &'static str,
    headers: Vec<String>,
    page: String,
}

fn page(status: &'static str, title: &str, body: &str) -> Answer {
    Answer { status, headers: Vec::new(), page: layout(title, body) }
}

fn redirect(to: &str, cookie: Option<String>) -> Answer {
    let mut headers = vec![format!("Location: {to}")];
    if let Some(c) = cookie {
        headers.push(format!("Set-Cookie: {c}"));
    }
    Answer { status: "303 See Other", headers, page: String::new() }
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
    if plain.is_empty() {
        return Err(USAGE.into());
    }
    let flag = |k: &str| flags.get(k).cloned().ok_or(USAGE.to_string());
    if let Some(k) = flags.keys().find(|k| !["data", "evidence", "fuel", "port", "federation", "peers"].contains(&k.as_str())) {
        return Err(format!("--{k} is not a flag of serve. {USAGE}"));
    }
    let port: u16 = flags.get("port").map(|p| p.parse().map_err(|e| format!("--port: {e}"))).transpose()?.unwrap_or(7879);
    let mut places = Places { data: flag("data")?.into(), ask: None };
    let mut domains = Vec::new();
    for dir in &plain {
        let snap = Snapshot::open_complete(&PathBuf::from(dir))?;
        // the server changes no store: each release serves only a store activation brought in line (decision 7)
        for r in readiness(&snap, &places.data)? {
            if let Some((ns, kind, outcome)) = r.calls.iter().find(|(_, _, o)| o != "ready") {
                return Err(format!("the store of {ns} is not ready for {}: activation gives {outcome} for {kind}. Run: activate {dir} --data {} --expect {ns}={}",
                    snap.identity, places.data.display(), r.revision));
            }
        }
        for line in recover(&snap, &places.data, &PathBuf::from(flag("evidence")?))? {
            println!("{line}");
        }
        println!("serving snapshot {}", snap.identity);
        domains.push(snap);
    }
    let (evidence, fuel): (PathBuf, u64) = (flag("evidence")?.into(), flag("fuel")?.parse().map_err(|e| format!("--fuel: {e}"))?);
    let mut link = None;
    let manifest = flags.get("federation").map(|m| manifest_of(&PathBuf::from(m))).transpose()?;
    match (flags.get("federation"), flags.get("peers")) {
        (Some(m), Some(peers)) => {
            let [snap] = domains.as_slice() else { return Err(format!("a server on a link serves one member, and was given {}", domains.len())) };
            let l = Rc::new(Link::open(&PathBuf::from(m), snap, &places.data, peers)?);
            places.ask = Some(Link::asker(&l));
            println!("linked as {} to {} under the federation manifest {m}", l.me, l.peers.iter().map(|(n, p, _)| format!("{n} at port {p}")).collect::<Vec<_>>().join(", "));
            link = Some(l);
        }
        (Some(m), None) => {
            places.ask = Some(federated(&PathBuf::from(m), &domains.iter().collect::<Vec<_>>(), &places.data, &evidence, fuel)?);
            println!("asking under the federation manifest {m}");
        }
        (None, Some(_)) => return Err(format!("--peers needs --federation. {USAGE}")),
        (None, None) => {}
    }
    let edge = Edge { port, domains, host: Host::default(), places, evidence, fuel, link, manifest };
    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| format!("cannot listen on 127.0.0.1:{port}: {e}"))?;
    println!("at http://127.0.0.1:{port}/");
    if edge.link.is_none() && edge.manifest.is_none() {
        for stream in listener.incoming().flatten() {
            let _ = handle(&edge, stream);
        }
        return Ok(());
    }
    // under a manifest the server works the trails between requests: on a link it never waits on a
    // peer while a peer waits on it for longer than one post's wait; alone it runs every member
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = handle(&edge, stream);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                match edge.link.clone() {
                    Some(link) => pump(&edge, &link),
                    None => pump_all(&edge),
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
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

fn header(head: &str, name: &str) -> Option<String> {
    head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim().to_string())
    })
}

/// Whether a request comes from this server's own pages: its `Host` names this server, and a post's
/// `Origin`, when it has one, is this server.
fn own(edge: &Edge, method: &str, head: &str) -> bool {
    let ours = [format!("127.0.0.1:{}", edge.port), format!("localhost:{}", edge.port)];
    let host_ok = header(head, "host").is_some_and(|h| ours.contains(&h));
    let origin_ok = method != "POST" || header(head, "origin").is_none_or(|o| ours.iter().any(|h| o == format!("http://{h}")));
    host_ok && origin_ok
}

/// The signed-in name, from the browser's cookie.
/// True when a name is a domain's: one this server serves.
fn is_member(edge: &Edge, name: &str) -> bool {
    edge.domains.iter().filter_map(namespace_of).any(|ns| ns == name)
}

fn who(head: &str) -> String {
    header(head, "cookie").and_then(|c| c.split(';').find_map(|p| p.trim().strip_prefix("who=").map(decode))).unwrap_or_default()
}

fn handle(edge: &Edge, mut stream: TcpStream) -> std::io::Result<()> {
    let (method, target, head, body) = read_request(&mut stream)?;
    let path = target.split_once('?').map_or(target.as_str(), |(p, _)| p);
    let name = who(&head);
    let given = (method == "POST" && path == "/signin").then(|| form(&body).into_iter().find(|(k, _)| k == "name").map(|(_, v)| v.trim().to_string()).unwrap_or_default());
    let answer = if !own(edge, &method, &head) {
        page("403 Forbidden", "Not allowed", "<p>This server answers only its own pages.</p>")
    } else if let Some(link) = edge.link.as_ref().filter(|_| method == "POST" && path.starts_with("/federation/")) {
        federation(edge, link, path, &head, &body)
    } else if let Some(member) = [Some(name.as_str()), given.as_deref()].into_iter().flatten().find(|n| is_member(edge, n)).filter(|_| path != "/signout") {
        // a member's name is the platform's to give, to a request it relays; no person signs in with it (SF-11)
        page("403 Forbidden", "Not allowed", &format!("<p><em>{}</em> names a domain. A person signs in with their own name, and only the platform acts for a domain.</p>\
            <form method=\"post\" action=\"/signout\"><button>Sign out</button></form>", esc(member)))
    } else {
        match (method.as_str(), path) {
            ("POST", "/signin") => {
                let given = form(&body).into_iter().find(|(k, _)| k == "name").map(|(_, v)| v.trim().to_string()).unwrap_or_default();
                if given.is_empty() { redirect("/", None) } else { redirect("/", Some(format!("who={}; Path=/; SameSite=Strict; HttpOnly", encode(&given)))) }
            }
            ("POST", "/signout") => redirect("/", Some("who=; Path=/; SameSite=Strict; HttpOnly; Max-Age=0".into())),
            ("GET", "/") => page("200 OK", "The domains", &splash(edge, &name)),
            (_, _) if name.is_empty() => page("200 OK", "Welcome", &sign_in()),
            ("GET", "/domain") => domain_page(edge, &name, &param(&target, "ns")),
            ("GET", "/op") => operation_form(edge, &name, &param(&target, "name")),
            ("POST", "/op") => run(edge, &name, &form(&body)),
            ("GET", "/view") => view(edge, &name, &param(&target, "domain"), &param(&target, "file")),
            ("GET", _) | ("POST", _) => page("404 Not Found", "Not found", "<p>No such page. <a href=\"/\">Back to the domains</a></p>"),
            _ => page("405 Method Not Allowed", "Not allowed", "<p>This server answers GET and POST.</p>"),
        }
    };
    let mut head = format!("HTTP/1.1 {}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n", answer.status, answer.page.len());
    for h in &answer.headers {
        head.push_str(h);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(answer.page.as_bytes())
}

fn sign_in() -> String {
    "<p class=\"lead\">Sign in with your email address. Staff sign in with their role's name, such as <em>contacts administrator</em>. \
     Until login arrives, the service takes the name on trust.</p>\
     <form method=\"post\" action=\"/signin\"><label>Your email address or role<input name=\"name\" required autocomplete=\"email\"></label><button>Sign in</button></form>".into()
}

/// A domain's namespace as a heading: `web_contacts` becomes "Web contacts".
fn domain_title(ns: &str) -> String {
    words(ns)
}

/// An operation's public name as a title: `contacts.change_email` becomes "Change email".
fn titled(public: &str) -> String {
    words(public.rsplit('.').next().unwrap_or(public))
}

/// The view files the platform writes beside a domain's store.
fn views_of(edge: &Edge, ns: &str) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(edge.places.data.join(ns)).map(|d| d.flatten()
        .filter_map(|e| e.file_name().to_str().map(String::from))
        .filter(|f| f.ends_with(".json") && f != "records.json")
        .map(|f| f.trim_end_matches(".json").to_string()).collect()).unwrap_or_default();
    out.sort();
    out
}

/// A domain's namespace, from the operations its release serves.
fn namespace_of(snap: &Snapshot) -> Option<String> {
    snap.operations().first().map(|o| o.namespace.clone())
}

/// What a domain is for, in one sentence: the first sentence its profile's `subjects` states.
fn purpose_of(snap: &Snapshot, ns: &str) -> String {
    let subjects = snap.subjects(ns).unwrap_or("");
    match subjects.find(". ") { Some(i) => subjects[..=i].to_string(), None => subjects.to_string() }
}

/// The splash page: each domain the server serves, with what it is for, and the way in. Anyone may
/// read it; a domain's own page asks for a name.
fn splash(edge: &Edge, name: &str) -> String {
    let mut body = if name.is_empty() {
        "<p class=\"lead\">Choose a domain. Each asks you to sign in first.</p>".to_string()
    } else {
        format!("<p class=\"lead\">Signed in as <strong>{}</strong>. Choose a domain.</p><form class=\"inline\" method=\"post\" action=\"/signout\"><button>Sign out</button></form>", esc(name))
    };
    for snap in &edge.domains {
        let Some(ns) = namespace_of(snap) else { continue };
        body.push_str(&format!("<section><h2><a href=\"/domain?ns={}\">{}</a></h2><p>{}</p></section>", encode(&ns), esc(&domain_title(&ns)), esc(&purpose_of(snap, &ns))));
    }
    body
}

/// One domain's page: each operation whose own authorization admits the name, and the views a name
/// that may list its records reads.
fn domain_page(edge: &Edge, name: &str, ns: &str) -> Answer {
    match edge.domains.iter().find(|s| namespace_of(s).as_deref() == Some(ns)) {
        Some(snap) => page("200 OK", &domain_title(ns), &home(edge, snap, name)),
        None => page("404 Not Found", "Not found", "<p>This server serves no such domain. <a href=\"/\">Back to the domains</a></p>"),
    }
}

fn home(edge: &Edge, snap: &Snapshot, signed_in: &str) -> String {
    let mut body = format!("<p class=\"lead\">Signed in as <strong>{}</strong>. <a href=\"/\">All domains</a></p><form class=\"inline\" method=\"post\" action=\"/signout\"><button>Sign out</button></form>", esc(signed_in));
    let name = caller_at(edge, snap, signed_in);
    let name = name.as_str();
    {
        let ops: Vec<_> = snap.operations().into_iter().filter(|o| snap.admits(&o.operation, name)).collect();
        let Some(ns) = namespace_of(snap) else { return body };
        body.push_str(&format!("<section><h2>{}</h2>", esc(&domain_title(&ns))));
        if ops.is_empty() {
            body.push_str("<p class=\"lead\">Your name may call no operation here.</p>");
        }
        for o in &ops {
            body.push_str(&format!("<p><a href=\"/op?name={}\">{}</a></p>", encode(&o.operation), esc(&titled(&o.operation))));
        }
        if ops.iter().any(|o| o.lists) {
            for f in views_of(edge, &ns) {
                body.push_str(&format!("<p><a href=\"/view?domain={}&file={}\">The {} database</a> <small>read-only</small></p>", encode(&ns), encode(&f), esc(&f)));
            }
        }
        body.push_str("</section>");
    }
    body
}

/// The domain that serves an operation, by its public name.
fn domain_of<'a>(edge: &'a Edge, public: &str) -> Option<&'a Snapshot> {
    edge.domains.iter().find(|s| s.operations().iter().any(|o| o.operation == public))
}

fn operation_form(edge: &Edge, signed_in: &str, public: &str) -> Answer {
    let Some(snap) = domain_of(edge, public) else { return page("404 Not Found", "Not found", "<p>No domain here serves that operation. <a href=\"/\">Back</a></p>") };
    let name = caller_at(edge, snap, signed_in);
    let name = name.as_str();
    let op = snap.operations().into_iter().find(|o| o.operation == public).expect("the domain serves it");
    if !snap.admits(public, name) {
        return page("200 OK", &titled(public), "<p class=\"bad\">Your name may not call this operation.</p><p><a href=\"/\">Back to the domains</a></p>");
    }
    page("200 OK", &titled(public), &form_of(&op, &[]))
}

/// An operation's form: one typed control per declared entry.
fn form_of(op: &pgc_ri2_runtime::Operation, given: &[(String, String)]) -> String {
    let mut fields = String::new();
    for f in &op.fields {
        let prior = given.iter().find(|(k, _)| k == &format!("in.{}", f.name)).map(|(_, v)| v.clone());
        let label = format!("{}{}", esc(&words(&f.name)), if f.required { " <small>required</small>" } else { "" });
        let hint = if f.hint.is_empty() { String::new() } else { format!("<small>{}</small>", esc(&f.hint)) };
        if f.holds == "yes_no" {
            let yes = prior.as_deref().map_or(f.when_empty == Some(Value::Bool(true)), |v| v == "true");
            fields.push_str(&format!("<label>{label}<select name=\"in.{n}\"><option value=\"false\"{no}>No</option><option value=\"true\"{yes}>Yes</option></select>{hint}</label>",
                n = esc(&f.name), no = if yes { "" } else { " selected" }, yes = if yes { " selected" } else { "" }));
        } else {
            fields.push_str(&format!("<label>{label}<input name=\"in.{n}\" value=\"{v}\"{r}>{hint}</label>",
                n = esc(&f.name), v = esc(prior.as_deref().unwrap_or("")), r = if f.required { " required" } else { "" }));
        }
    }
    format!("<form method=\"post\" action=\"/op\"><input type=\"hidden\" name=\"operation\" value=\"{}\">{fields}<button>{}</button></form><p><a href=\"/\">Back to the domains</a></p>",
        esc(&op.operation), esc(&titled(&op.operation)))
}

fn run(edge: &Edge, signed_in: &str, fields: &[(String, String)]) -> Answer {
    let public = fields.iter().find(|(k, _)| k == "operation").map(|(_, v)| v.clone()).unwrap_or_default();
    let Some(snap) = domain_of(edge, &public) else { return page("404 Not Found", "Not found", "<p>No domain here serves that operation. <a href=\"/\">Back</a></p>") };
    let name = caller_at(edge, snap, signed_in);
    let name = name.as_str();
    let mut request = pgc_ri2_snapshot_format::Map::default();
    for (k, v) in fields {
        if let Some(input) = k.strip_prefix("in.") {
            request.insert(input.to_string(), Value::Str(v.clone()));
        }
    }
    let body = match serve(snap, &edge.host, &edge.places, &edge.evidence, &public, name, &request, edge.fuel, &HashMap::new()) {
        Ok((ran, record)) => {
            let again = snap.operations().into_iter().find(|o| o.operation == public).map(|o| form_of(&o, fields)).unwrap_or_default();
            format!("{}<h3>Run it again</h3>{again}", shown(&ran, &record))
        }
        Err(e) => format!("<p class=\"bad\">The request could not run: {}</p><p><a href=\"/\">Back to the domains</a></p>", esc(&e)),
    };
    page("200 OK", &titled(&public), &body)
}

/// What a run gave: its outcome, the egress's message, and the public response.
fn shown(ran: &Ran, record: &str) -> String {
    let mut out = format!("<p class=\"outcome {}\"><strong>{}</strong></p>", esc(&ran.result_class), esc(&words(&ran.outcome)));
    if let Some(says) = &ran.says {
        out.push_str(&format!("<p class=\"says\">{}</p>", esc(says)));
    }
    if let Some(why) = &ran.failure {
        out.push_str(&format!("<p class=\"bad\">The service could not finish: {}</p>", esc(why)));
    }
    if ran.replay_of.is_some() {
        out.push_str("<p class=\"lead\">This repeats an earlier request: nothing changed.</p>");
    }
    for (k, v) in &ran.response.0 {
        out.push_str(&match v {
            Value::List(items) => format!("<h3>{} <small>{}</small></h3>{}", esc(&words(k)), items.len(), table(items)),
            Value::Map(_) => format!("<h3>{}</h3>{}", esc(&words(k)), table(std::slice::from_ref(v))),
            other => format!("<p><span class=\"k\">{}</span> {}</p>", esc(&words(k)), esc(&plain(other))),
        });
    }
    out.push_str(&format!("<p class=\"record\"><small>Execution record {}</small></p>", esc(record)));
    out
}

fn plain(v: &Value) -> String {
    match v {
        Value::Str(t) => t.clone(),
        Value::Int(n) => n.to_string(),
        Value::Bool(b) => if *b { "Yes".into() } else { "No".into() },
        _ => String::new(),
    }
}

/// Records as a table: one row each, a column per field, the identifier first when it has one.
fn table(items: &[Value]) -> String {
    let rows: Vec<(Option<String>, pgc_ri2_snapshot_format::Map)> = items.iter()
        .map(|i| (i.str_at(&["id"]).map(String::from), i.get("record").unwrap_or(i).as_map().cloned().unwrap_or_default())).collect();
    let mut cols: Vec<String> = Vec::new();
    for (_, r) in &rows {
        for (k, _) in &r.0 {
            if !cols.contains(k) {
                cols.push(k.clone());
            }
        }
    }
    let with_id = rows.iter().any(|(id, _)| id.is_some());
    let mut out = String::from("<div class=\"scroll\"><table><tr>");
    if with_id {
        out.push_str("<th>Id</th>");
    }
    for c in &cols {
        out.push_str(&format!("<th>{}</th>", esc(&words(c))));
    }
    out.push_str("</tr>");
    for (id, r) in &rows {
        out.push_str("<tr>");
        if with_id {
            out.push_str(&format!("<td>{}</td>", esc(id.as_deref().unwrap_or(""))));
        }
        for c in &cols {
            out.push_str(&format!("<td>{}</td>", esc(&r.get(c).map(plain).unwrap_or_default())));
        }
        out.push_str("</tr>");
    }
    out.push_str("</table></div>");
    out
}

/// A domain's view, read-only, for a name that may list the domain's records.
fn view(edge: &Edge, signed_in: &str, ns: &str, file: &str) -> Answer {
    let allowed = edge.domains.iter().any(|s| { let name = caller_at(edge, s, signed_in); s.operations().iter().any(|o| o.namespace == ns && o.lists && s.admits(&o.operation, &name)) });
    if !allowed || !views_of(edge, ns).iter().any(|f| f == file) {
        return page("200 OK", "Not available", "<p class=\"bad\">Your name may not read this view.</p><p><a href=\"/\">Back to the domains</a></p>");
    }
    let path = edge.places.data.join(ns).join(format!("{file}.json"));
    let text = std::fs::read(&path).unwrap_or_default();
    let parsed = json_of(&text);
    let mut body = format!("<p class=\"lead\">The platform rewrites this view after each commit. The record store stays the truth.</p>");
    for (kind, records) in parsed.as_map().map(|m| m.0.clone()).unwrap_or_default() {
        let rows: Vec<Value> = records.as_map().map(|m| m.0.iter().map(|(k, r)| {
            let mut rec = r.as_map().cloned().unwrap_or_default();
            rec.0.insert(0, ("key".into(), Value::Str(k.clone())));
            Value::Map(rec)
        }).collect()).unwrap_or_default();
        body.push_str(&format!("<h3>{} <small>{}</small></h3>{}", esc(&words(&kind)), rows.len(), table(&rows)));
    }
    body.push_str("<p><a href=\"/\">Back to the domains</a></p>");
    page("200 OK", &format!("The {file} database"), &body)
}

/// A view file's JSON. A view is indented for people, so the checks' JSON reader reads it.
fn json_of(bytes: &[u8]) -> Value {
    json::read(&String::from_utf8_lossy(bytes)).unwrap_or(Value::Map(pgc_ri2_snapshot_format::Map::default()))
}

/// One parameter of a target's query string, decoded.
fn param(target: &str, name: &str) -> String {
    target.split_once('?').map_or("", |(_, q)| q).split('&').find_map(|kv| kv.split_once('=').filter(|(k, _)| *k == name).map(|(_, v)| decode(v))).unwrap_or_default()
}

/// Text as a URL or cookie value: every byte but letters, digits and `-_.` written as `%XX`.
fn encode(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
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

fn layout(title: &str, body: &str) -> String {
    format!(r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{t}</title><style>
:root{{--bg:#fbfbf9;--fg:#1d1d1b;--muted:#6b6b66;--line:#d9d8d2;--card:#fff;--accent:#2f6f5e;--bad:#a33a2a}}
@media (prefers-color-scheme:dark){{:root{{--bg:#151514;--fg:#ecebe6;--muted:#9a9993;--line:#34332f;--card:#1e1e1c;--accent:#7cc2ad;--bad:#e08a7c}}}}
body{{background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,sans-serif;margin:0;padding:24px 16px}}main{{max-width:720px;margin:0 auto}}
h1{{font-size:1.4rem;margin:0 0 16px}}h2{{font-size:1.1rem;margin:0 0 12px}}h3{{font-size:1rem;margin:20px 0 8px}}small{{color:var(--muted);font-weight:normal}}
form{{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:16px;margin:16px 0}}label{{display:block;margin:0 0 12px}}
input,textarea,select{{display:block;width:100%;box-sizing:border-box;margin-top:4px;padding:8px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg);font:inherit}}
button{{background:var(--accent);color:var(--bg);border:0;border-radius:6px;padding:8px 18px;font:inherit;cursor:pointer}}
.lead,.record{{color:var(--muted)}}.outcome{{font-size:1.2rem}}.refused strong,.bad{{color:var(--bad)}}.accepted strong{{color:var(--accent)}}.says{{font-size:1.1rem}}
.list{{color:var(--muted);font-size:.9rem;overflow-wrap:anywhere}}.k{{color:var(--muted);margin-right:8px}}
svg{{width:100%;height:auto;background:var(--card);border:1px solid var(--line);border-radius:8px}}polyline{{fill:none;stroke:var(--accent);stroke-width:2}}circle{{fill:var(--bad)}}text{{fill:var(--fg);font:12px system-ui,sans-serif}}
section{{margin:16px 0 24px}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px;font:inherit}}
.marks{{display:flex;flex-wrap:wrap;gap:8px}}form.inline{{display:inline;padding:0;border:0;margin:0;background:none}}tr.unread td{{font-weight:600}}.scroll{{overflow-x:auto}}table{{border-collapse:collapse;width:100%;font-size:.9rem}}td,th{{text-align:left;padding:4px 8px;border-bottom:1px solid var(--line)}}a{{color:var(--accent)}}
</style></head><body><main><h1>{t}</h1>{body}</main></body></html>"#, t = esc(title))
}

/// The link to the other members of a federation over HTTP (D135, SF-13): this server serves one
/// member, `me`, and each peer listens on a port of this host. A link key in the member's own data
/// folder, `platform/links/<peer>.key`, signs every request and every answer across the link.
struct Link {
    me: String,
    decl: Value,
    peers: Vec<(String, u16, Vec<u8>)>,
    /// Each outbox item a peer has taken, as `<recipient> <event_id>`, so the pump offers it once.
    pushed: RefCell<BTreeSet<String>>,
}

/// The header that names the sending member, and the one that carries the body's keyed hash.
const FROM: &str = "x-pgc-from";
const SIGNED: &str = "x-pgc-link";

impl Link {
    fn open(manifest: &PathBuf, snap: &Snapshot, data: &PathBuf, peers: &str) -> Result<Link, String> {
        let me = namespace_of(snap).ok_or("the release names no domain")?;
        let decl = manifest_of(manifest)?;
        let pinned = decl.at(&["members"]).map(Value::list).unwrap_or(&[]).iter().any(|m| m.str_at(&["seal"]) == Some(snap.identity.as_str()));
        if !pinned {
            return Err(format!("the federation manifest pins no member whose seal is {}", snap.identity));
        }
        let mut out = Vec::new();
        for p in peers.split(',').filter(|p| !p.is_empty()) {
            let (ns, port) = p.split_once('=').ok_or_else(|| format!("--peers takes <member>=<port>, and got {p}"))?;
            let port: u16 = port.parse().map_err(|e| format!("--peers {p}: {e}"))?;
            let path = data.join("platform").join("links").join(format!("{ns}.key"));
            let key = std::fs::read_to_string(&path).map_err(|e| format!("the link key {}: {e}", path.display()))
                .and_then(|t| pgc_ri2_host::secret_from_hex(&t).map_err(|e| format!("the link key {}: {e}", path.display())))?;
            out.push((ns.to_string(), port, key));
        }
        Ok(Link { me, decl, peers: out, pushed: RefCell::new(BTreeSet::new()) })
    }

    fn key_of(&self, peer: &str) -> Option<&Vec<u8>> {
        self.peers.iter().find(|(n, _, _)| n == peer).map(|(_, _, k)| k)
    }

    /// Send one signed post to a peer, and give the answer's status and body once its signature holds.
    fn post(&self, peer: &str, path: &str, body: &[u8], wait: Duration) -> Result<(u16, String), String> {
        let (_, port, key) = self.peers.iter().find(|(n, _, _)| n == peer).ok_or_else(|| format!("{peer} is no peer of this link"))?;
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], *port));
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).map_err(|e| format!("{peer} at {addr}: {e}"))?;
        stream.set_read_timeout(Some(wait)).map_err(|e| e.to_string())?;
        let head = format!("POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{FROM}: {}\r\n{SIGNED}: {}\r\nConnection: close\r\n\r\n",
            body.len(), self.me, keyed_hash(key, body));
        stream.write_all(head.as_bytes()).and_then(|_| stream.write_all(body)).map_err(|e| format!("{peer}: {e}"))?;
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).map_err(|e| format!("{peer} gave no answer: {e}"))?;
        let end = answer.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(|| format!("{peer} gave no HTTP answer"))?;
        let head = String::from_utf8_lossy(&answer[..end]).to_string();
        let body = &answer[end + 4..];
        if header(&head, SIGNED).as_deref() != Some(keyed_hash(key, body).as_str()) {
            return Err(format!("{peer}'s answer carries no valid signature"));
        }
        let status = head.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
        Ok((status, String::from_utf8_lossy(body).to_string()))
    }

    /// The asker across the link: an ask step reaches a peer's interactive service when the
    /// manifest permits the caller and the contract, and the peer answers within the wait.
    fn asker(link: &Rc<Link>) -> pgc_ri2_runtime::Asker {
        let link = link.clone();
        Rc::new(move |caller: &str, contract: &str, takes: &Map| {
            let permitted = link.decl.at(&["requests"]).map(Value::list).unwrap_or(&[]).iter()
                .any(|p| p.str_at(&["caller"]) == Some(caller) && p.str_at(&["contract"]) == Some(contract));
            let provider = contract.split("::").next().unwrap_or("");
            if !permitted || caller != link.me || link.key_of(provider).is_none() {
                return None;
            }
            let body = canonical(&map(vec![("contract", Value::Str(contract.into())), ("takes", Value::Map(takes.clone()))])).ok()?;
            let (status, answer) = link.post(provider, "/federation/ask", &body, Duration::from_secs(30)).ok()?;
            let v = from_canonical(answer.as_bytes()).ok().filter(|_| status == 200)?;
            Some((v.str_at(&["outcome"])?.to_string(), v.get("gives").and_then(Value::as_map).cloned().unwrap_or_default()))
        })
    }
}

/// Answer a peer's post on the link: `/federation/inbox` takes one outbox item into this member's
/// trail, and `/federation/ask` runs one interactive service path for the peer. Each answer is signed.
fn federation(edge: &Edge, link: &Link, path: &str, head: &str, body: &str) -> Answer {
    let from = header(head, FROM).unwrap_or_default();
    let signed = |status: &'static str, text: String| {
        let sig = link.key_of(&from).map(|k| keyed_hash(k, text.as_bytes())).unwrap_or_default();
        Answer { status, headers: vec![format!("{SIGNED}: {sig}")], page: text }
    };
    let Some(key) = link.key_of(&from) else { return signed("403 Forbidden", format!("refused: {from:?} is no peer of this link")) };
    if header(head, SIGNED).as_deref() != Some(keyed_hash(key, body.as_bytes()).as_str()) {
        return signed("403 Forbidden", "refused: the post carries no valid signature from its sender".into());
    }
    let Ok(v) = from_canonical(body.as_bytes()) else { return signed("400 Bad Request", "refused: the body is no canonical JSON".into()) };
    let snap = &edge.domains[0];
    match path {
        "/federation/inbox" => match inbox(&link.decl, &edge.places, &link.me, &from, &v, clock_ms()) {
            Ok(said) => signed("200 OK", said.into()),
            Err(e) => signed("403 Forbidden", format!("refused: {e}")),
        },
        "/federation/ask" => {
            let contract = v.str_at(&["contract"]).unwrap_or("").to_string();
            let permitted = link.decl.at(&["requests"]).map(Value::list).unwrap_or(&[]).iter()
                .any(|p| p.str_at(&["caller"]) == Some(from.as_str()) && p.str_at(&["contract"]) == Some(contract.as_str()));
            if !permitted || contract.split("::").next() != Some(link.me.as_str()) {
                return signed("403 Forbidden", format!("refused: the manifest permits {from} no ask of {contract}"));
            }
            let takes = v.get("takes").and_then(Value::as_map).cloned().unwrap_or_default();
            let places = Places { data: edge.places.data.clone(), ask: None };
            let reply = match answer(snap, &edge.host, &places, &edge.evidence, edge.fuel, &link.me, &from, &contract, &takes) {
                Ok(Some((outcome, gives))) => map(vec![("gives", Value::Map(gives)), ("outcome", Value::Str(outcome))]),
                Ok(None) => Value::Map(Map::default()),
                Err(e) => return signed("403 Forbidden", format!("refused: {e}")),
            };
            signed("200 OK", String::from_utf8_lossy(&canonical(&reply).unwrap_or_default()).to_string())
        }
        _ => signed("404 Not Found", "refused: the link answers /federation/inbox and /federation/ask".into()),
    }
}

/// What the server does between requests on a link: it raises the member's due time events,
/// delivers its trail, and offers each outbox item a peer has not taken yet.
/// The name a member sees for a signed-in person (D138). A member whose actor signs people in
/// through another member's service sees a person only under the reference that service gives it,
/// and a person the service does not know under no name. A name the member's actors declare reaches
/// it as given.
fn caller_at(edge: &Edge, snap: &Snapshot, signed_in: &str) -> String {
    let (Some(ns), Some(contract)) = (namespace_of(snap), snap.signs_in_through()) else { return signed_in.to_string() };
    let declared = snap.declares_actor(signed_in);
    if declared || signed_in.is_empty() {
        return signed_in.to_string();
    }
    let takes = Map(vec![("name".to_string(), Value::Str(signed_in.to_string()))]);
    match edge.places.ask.as_ref().and_then(|ask| ask(&ns, &contract, &takes)) {
        Some((_, gives)) => gives.get("reference").and_then(Value::as_str).unwrap_or("").to_string(),
        None => String::new(),
    }
}

/// One server under a manifest runs every member it serves: it relays what the manifest permits,
/// then raises each member's due time events and delivers each member's trail (D139).
fn pump_all(edge: &Edge) {
    let Some(decl) = edge.manifest.as_ref() else { return };
    if let Err(e) = relay_with(decl, &edge.places, clock_ms()) {
        println!("relay stopped: {e}");
    }
    for snap in &edge.domains {
        let Some(ns) = namespace_of(snap) else { continue };
        let _ = raise_due(snap, &edge.places, &ns, clock_ms());
        match deliver(snap, &edge.host, &edge.places, &edge.evidence, edge.fuel, &HashMap::new(), &ns) {
            Ok(done) => {
                for (ran, record) in done {
                    println!("delivered to {}: {} ({}) · record {record}", ran.workflow, ran.outcome, ran.result_class);
                }
            }
            Err(e) => println!("delivery stopped: {e}"),
        }
    }
}

fn pump(edge: &Edge, link: &Link) {
    let snap = &edge.domains[0];
    let _ = raise_due(snap, &edge.places, &link.me, clock_ms());
    match deliver(snap, &edge.host, &edge.places, &edge.evidence, edge.fuel, &HashMap::new(), &link.me) {
        Ok(done) => {
            for (ran, record) in done {
                println!("delivered to {}: {} ({}) · record {record}", ran.workflow, ran.outcome, ran.result_class);
            }
        }
        Err(e) => println!("delivery stopped: {e}"),
    }
    let Ok(items) = outbox(&link.decl, &edge.places, &link.me) else { return };
    for item in items {
        let (to, id) = (item.str_at(&["to"]).unwrap_or("").to_string(), item.str_at(&["entry", "event_id"]).unwrap_or("").to_string());
        let tag = format!("{to} {id}");
        if link.pushed.borrow().contains(&tag) {
            continue;
        }
        let Ok(body) = canonical(&item) else { continue };
        match link.post(&to, "/federation/inbox", &body, Duration::from_secs(2)) {
            Ok((200, said)) => {
                println!("linked to {to}: {id} {said}");
                link.pushed.borrow_mut().insert(tag);
            }
            Ok((_, said)) => {
                println!("linked to {to}: {id} {said}");
                link.pushed.borrow_mut().insert(tag);
            }
            Err(e) => println!("link to {to} waits: {e}"),
        }
    }
}

fn map(pairs: Vec<(&str, Value)>) -> Value {
    Value::Map(Map(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect()))
}
