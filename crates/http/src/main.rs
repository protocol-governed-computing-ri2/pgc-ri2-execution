//! `serve --deployment <file> --node <name>`, or `serve <snapshot>... --data <dir> --evidence <dir> --fuel <units> [--port <n>] [--guide <text file>] [--federation <manifest snapshot>]`:
//! the system's web interface for people, over HTTP (C7-1).
//!
//! **One server, one front door, separate domains.** The server takes the sealed release of each
//! domain it serves. Each domain keeps its own snapshot, store and authority; the server only routes
//! each request to the domain whose operation it names. It changes no store: it refuses to start on a
//! store that activation has not brought in line with its release (decision 7).
//!
//! **Every page comes from the declarations.** The server holds no code for any one domain:
//!
//! - **Sign in by link.** A person gives their email address, and the server mails a one-time link
//!   to it through the mailbox `--signin-mail` names. Opening the link starts a session, and the
//!   browser's cookie holds only the session's random identifier (D153). A server with no
//!   `--signin-mail` signs no one in. On a test drive, `--outbox` shows the letters its stand-in
//!   sent. An optional guide shows operator-supplied text.
//! - **The splash page** lists each domain the server serves, with the first sentence its profile
//!   states, and anyone may read it.
//! - **A domain's page** lists each of its operations whose command grant admits that person. An
//!   operation only another member starts has no command grant, so no page offers it.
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
//! **A person signs in once** (D138). A member may identify its people through another member's
//! service, as its identification says. When a person opens that member's pages, the server asks that
//! service about the address the person proved, on the member's behalf and under the manifest's
//! permit. The member sees the person only under the reference the reply gives: its own reference
//! for them. A person the service does not know reaches the member with no name and nothing proved,
//! so they start nothing there.
//!
//! **A person acts in each role they hold.** For a domain that declares roles, the server reads the
//! roles the signed-in person holds from the domain's store, as the owner assigned them with
//! `roles assign`. It offers each operation the person may call as themselves or in one of those
//! roles. A run in a role names the person by their sign-in name, and the page says which role acted.
//!
//! **One command starts a node.** `--deployment` names the file that says which members each node runs,
//! and where (`deployment`). The node opens the release of each of its members by the seal the manifest
//! pins. Between requests it relays among its own members, raises their due time events, delivers
//! their trails, and offers each outbox item to the member on another node that waits for it.
//!
//! **A link joins members on different nodes** (`link`). It has an address of its own, takes only TLS,
//! and knows each caller by the caller's member key. A peer posts to `/federation/inbox` an item of its outbox: an event a
//! subscription lists, a request the manifest permits, or a reply to one. It posts to
//! `/federation/ask` an interactive request. The server refuses any item the manifest does not
//! permit between the two. The pages never answer a link, and the link never shows a page.
//!
//! The runtime judges every request: the page only offers what the declarations allow. The server
//! listens on this host only, answers only a request whose `Host` names
//! it, and takes a post only when its `Origin`, if any, is this server. The page loads nothing from
//! the network and runs no script.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use pgc_ri2_host::Host;
use pgc_ri2_runtime::deployment::{Deployment, Pages};
use pgc_ri2_runtime::link::Link;
use pgc_ri2_runtime::{answer, clock_ms, deliver, federated, inbox, manifest_of, narrowed, outbox, raise_due, readiness, recover, relay_with, serve, Places, Snapshot};
use pgc_ri2_snapshot_format::{canonical, from_canonical, Map, Value};

#[path = "../../checks/src/json.rs"]
mod json;
mod pages;
mod people;
mod signin;
mod web;

const USAGE: &str = "usage: serve --deployment <file> --node <name>, or serve <snapshot>... --data <dir> --evidence <dir> --fuel <units> [--port <n>] [--guide <text file>] [--signin-mail <mailbox secrets> [--outbox <sent file>]] [--federation <manifest snapshot>]";

struct Edge {
    port: u16,
    /// Optional plain-text operator instructions, never a source of actions.
    guide: Option<String>,
    domains: Vec<Snapshot>,
    host: Host,
    places: Places,
    evidence: PathBuf,
    fuel: u64,
    /// The link to the members on other nodes, when another node runs one.
    link: Option<Rc<Link>>,
    /// The sealed manifest's declaration, when the server runs under one.
    manifest: Option<Value>,
    /// The door that mails each sign-in link and keeps each session. A server without one signs
    /// no one in, and serves only what members send it.
    door: Option<signin::Door>,
}

/// What a route answers: its status, any extra header, and the page.
struct Answer {
    status: &'static str,
    headers: Vec<String>,
    page: String,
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
    let (served, pages) = match flags.get("deployment") {
        Some(file) => {
            let node = flags.get("node").filter(|_| plain.is_empty() && flags.len() == 2).ok_or(USAGE)?;
            node_of(&Deployment::read(&PathBuf::from(file), node)?)?
        }
        None => named(&plain, &flags)?,
    };
    let Served { domains, places, evidence, fuel, link, manifest, link_at } = served;
    let door = pages.as_ref().and_then(|p| p.signin_mail.as_ref().map(|m| signin::Door::open(m, p.address.port(), p.outbox.clone()))).transpose()?;
    let guide = pages.as_ref().and_then(|p| p.guide.as_ref()).map(|file| std::fs::read_to_string(file)
        .map_err(|e| format!("cannot read guide {}: {e}", file.display()))).transpose()?;
    let edge = Edge { port: pages.as_ref().map_or(0, |p| p.address.port()), guide, domains, host: Host::default(), places, evidence, fuel, link, manifest, door };
    let bind = |at: std::net::SocketAddr| TcpListener::bind(at).map_err(|e| format!("cannot listen on {at}: {e}"));
    let links = link_at.map(bind).transpose()?;
    let shown = pages.as_ref().map(|p| bind(p.address)).transpose()?;
    if let Some(at) = link_at {
        println!("linked at {at}");
    }
    match &pages {
        Some(p) => println!("at http://127.0.0.1:{}/", p.address.port()),
        None => println!("up, with no pages"),
    }
    let _ = std::io::stdout().flush();
    if let (None, None, Some(listener)) = (&edge.link, &edge.manifest, &shown) {
        for stream in listener.incoming().flatten() {
            let _ = handle(&edge, stream);
        }
        return Ok(());
    }
    // under a manifest the server works the trails between requests: it never waits on a peer
    // while a peer waits on it for longer than one post's wait
    for l in links.iter().chain(&shown) {
        l.set_nonblocking(true).map_err(|e| e.to_string())?;
    }
    loop {
        let mut served = false;
        if let Some((stream, _)) = shown.as_ref().and_then(|l| l.accept().ok()) {
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = handle(&edge, stream);
            served = true;
        }
        if let (Some((stream, from_at)), Some(link)) = (links.as_ref().and_then(|l| l.accept().ok()), edge.link.as_ref()) {
            let _ = stream.set_nonblocking(false);
            match link.take(stream) {
                Ok((from, me, mut stream)) => {
                    let _ = federation(&edge, link, &from, &me, &mut stream);
                    stream.conn.send_close_notify();
                    let _ = stream.flush();
                }
                Err(e) => println!("refused a connection from {}: {e}", from_at.ip()),
            }
            served = true;
        }
        if !served {
            pump(&edge);
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// What the server runs, however the command names it.
struct Served {
    domains: Vec<Snapshot>,
    places: Places,
    evidence: PathBuf,
    fuel: u64,
    link: Option<Rc<Link>>,
    manifest: Option<Value>,
    link_at: Option<std::net::SocketAddr>,
}

/// Bring each release the server runs to where it may serve. The server changes no store, so each
/// release serves only a store that activation brought in line (decision 7).
fn ready(snap: &Snapshot, data: &Path, evidence: &Path) -> Result<(), String> {
    for r in readiness(snap, data)? {
        if let Some((ns, kind, outcome)) = r.calls.iter().find(|(_, _, o)| o != "ready") {
            return Err(format!("the store of {ns} is not ready for {}: activation gives {outcome} for {kind}. Run: activate {} --data {} --expect {ns}={}",
                snap.identity, snap.dir.display(), data.display(), r.revision));
        }
    }
    for line in recover(snap, data, evidence)? {
        println!("{line}");
    }
    println!("serving snapshot {}", snap.identity);
    Ok(())
}

/// A node of a deployment.
fn node_of(dep: &Deployment) -> Result<(Served, Option<Pages>), String> {
    let (here, domains) = (&dep.here, dep.members()?);
    if domains.is_empty() {
        return Err(format!("node {} runs no member, so it has nothing to serve", here.name));
    }
    // the keys come first: a node that lacks one says so before it opens a store
    let link = Link::open(dep, &domains)?.map(Rc::new);
    for snap in &domains {
        ready(snap, &here.data, &here.evidence)?;
    }
    pgc_ri2_runtime::runs_as(&here.name)?;
    println!("node {} of {} runs {}", here.name, dep.name, here.members.join(", "));
    let ask = dep.asker(&domains, link.as_ref())?;
    Ok((Served {
        domains, places: Places { data: here.data.clone(), ask: Some(ask) }, evidence: here.evidence.clone(), fuel: here.fuel,
        link, manifest: Some(dep.decl.clone()), link_at: here.link,
    }, here.pages.clone()))
}

/// The releases the command names, on this machine alone.
fn named(plain: &[String], flags: &HashMap<String, String>) -> Result<(Served, Option<Pages>), String> {
    if plain.is_empty() {
        return Err(USAGE.into());
    }
    let flag = |k: &str| flags.get(k).cloned().ok_or(USAGE.to_string());
    if let Some(k) = flags.keys().find(|k| !["data", "evidence", "fuel", "port", "federation", "guide", "signin-mail", "outbox"].contains(&k.as_str())) {
        return Err(format!("--{k} is not a flag of serve. {USAGE}"));
    }
    let port: u16 = flags.get("port").map(|p| p.parse().map_err(|e| format!("--port: {e}"))).transpose()?.unwrap_or(7879);
    let mut places = Places { data: flag("data")?.into(), ask: None };
    let (evidence, fuel): (PathBuf, u64) = (flag("evidence")?.into(), flag("fuel")?.parse().map_err(|e| format!("--fuel: {e}"))?);
    let mut domains = Vec::new();
    for dir in plain {
        let snap = Snapshot::open_complete(&PathBuf::from(dir))?;
        ready(&snap, &places.data, &evidence)?;
        domains.push(snap);
    }
    let manifest = flags.get("federation").map(|m| manifest_of(&PathBuf::from(m))).transpose()?;
    if let Some(m) = flags.get("federation") {
        places.ask = Some(federated(&PathBuf::from(m), &domains.iter().collect::<Vec<_>>(), &places.data, &evidence, fuel)?);
        println!("asking under the manifest {m}");
    }
    if flags.contains_key("outbox") && !flags.contains_key("signin-mail") {
        return Err(format!("--outbox needs --signin-mail. {USAGE}"));
    }
    let path = |k: &str| flags.get(k).map(PathBuf::from);
    let pages = Pages { address: (std::net::Ipv4Addr::LOCALHOST, port).into(), signin_mail: path("signin-mail"), outbox: path("outbox"), guide: path("guide") };
    Ok((Served { domains, places, evidence, fuel, link: None, manifest, link_at: None }, Some(pages)))
}

/// Read one request: the method, the target, the head and the body.
fn read_request(stream: &mut impl Read) -> std::io::Result<(String, String, String, String)> {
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

/// True when a name is a domain's: one this server serves, or one that runs on another node.
fn is_member(edge: &Edge, name: &str) -> bool {
    edge.link.as_ref().is_some_and(|l| l.reaches(name)) || edge.domains.iter().filter_map(namespace_of).any(|ns| ns == name)
}

/// The browser's session identifier, from its cookie.
fn session(head: &str) -> String {
    header(head, "cookie").and_then(|c| c.split(';').find_map(|p| p.trim().strip_prefix("session=").map(decode))).unwrap_or_default()
}

/// The signed-in address: the one the browser's session proved by a sign-in link.
fn who(edge: &Edge, head: &str) -> String {
    let id = session(head);
    edge.door.as_ref().filter(|_| !id.is_empty()).and_then(|d| d.who(&id)).unwrap_or_default()
}

fn handle(edge: &Edge, mut stream: impl Read + Write) -> std::io::Result<()> {
    let (method, target, head, body) = read_request(&mut stream)?;
    let path = target.split_once('?').map_or(target.as_str(), |(p, _)| p);
    let name = who(edge, &head);
    if method == "POST" && path == "/signout" {
        if let Some(door) = edge.door.as_ref() {
            door.end(&session(&head));
        }
    }
    let given = (method == "POST" && path == "/signin").then(|| form(&body).into_iter().find(|(k, _)| k == "name").map(|(_, v)| v.trim().to_string()).unwrap_or_default());
    let page = |status, title: &str, body: &str| pages::page(edge, "", "", status, title, body);
    let answer = if !own(edge, &method, &head) {
        page("403 Forbidden", "Not allowed", "<p>This server answers only its own pages.</p>")
    } else if let Some(member) = [Some(name.as_str()), given.as_deref()].into_iter().flatten().find(|n| is_member(edge, n)).filter(|_| path != "/signout") {
        // a member's name is the platform's to give, to a request it relays; no person signs in with it (SF-11)
        page("403 Forbidden", "Not allowed", &format!("<p><em>{}</em> names a domain. A person signs in with their own name, and only the platform acts for a domain.</p>\
            <form method=\"post\" action=\"/signout\"><button>Sign out</button></form>", esc(member)))
    } else {
        pages::route(edge, &name, &method, &target, &body, given.as_deref())
    };
    let mut head = format!("HTTP/1.1 {}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n", answer.status, answer.page.len());
    for h in &answer.headers {
        head.push_str(h);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(answer.page.as_bytes())
}

/// A domain's namespace, from the operations its release serves.
fn namespace_of(snap: &Snapshot) -> Option<String> {
    snap.operations().first().map(|o| o.namespace.clone())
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

/// Answer the member `from`, which reached this node's member `me` over the link: `/federation/inbox`
/// takes one outbox item into `me`'s trail, and `/federation/ask` runs one interactive service path.
fn federation(edge: &Edge, link: &Link, from: &str, me: &str, stream: &mut (impl Read + Write)) -> std::io::Result<()> {
    let (method, path, _, body) = read_request(stream)?;
    let (status, text) = linked(edge, link, from, me, if method == "POST" { &path } else { "" }, &body);
    stream.write_all(format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}", text.len()).as_bytes())?;
    stream.flush()
}

fn linked(edge: &Edge, link: &Link, from: &str, me: &str, path: &str, body: &str) -> (&'static str, String) {
    let refused = |why: String| ("403 Forbidden", format!("refused: {why}"));
    let Some(snap) = edge.domains.iter().find(|s| namespace_of(s).as_deref() == Some(me)) else { return refused(format!("{me} does not run here")) };
    let Some(decl) = edge.manifest.as_ref() else { return refused("the node runs under no manifest".into()) };
    let Ok(v) = from_canonical(body.as_bytes()) else { return ("400 Bad Request", "refused: the body is no canonical JSON".into()) };
    match path {
        "/federation/inbox" => match inbox(decl, &edge.places, me, from, &v, clock_ms()) {
            Ok(said) => ("200 OK", said.into()),
            Err(e) => refused(e),
        },
        "/federation/ask" => {
            let contract = v.str_at(&["contract"]).unwrap_or("").to_string();
            if !link.permits(from, &contract) || contract.split("::").next() != Some(me) {
                return refused(format!("the manifest permits {from} no ask of {contract}"));
            }
            let takes = v.get("takes").and_then(Value::as_map).cloned().unwrap_or_default();
            let places = Places { data: edge.places.data.clone(), ask: None };
            let reply = match answer(snap, &edge.host, &places, &edge.evidence, edge.fuel, me, from, &contract, &takes) {
                Ok(Some((outcome, gives))) => map(vec![("gives", Value::Map(gives)), ("outcome", Value::Str(outcome))]),
                Ok(None) => Value::Map(Map::default()),
                Err(e) => return refused(e),
            };
            ("200 OK", String::from_utf8_lossy(&canonical(&reply).unwrap_or_default()).to_string())
        }
        _ => ("404 Not Found", "refused: the link takes a post to /federation/inbox or /federation/ask".into()),
    }
}

/// What the server does between requests: it relays what the manifest permits among the members it
/// runs, raises each one's due time events, delivers each one's trail (D139), and offers each outbox
/// item to the member on another node that has not taken it yet.
fn pump(edge: &Edge) {
    let Some(decl) = edge.manifest.as_ref() else { return };
    let mine: Vec<String> = edge.domains.iter().filter_map(namespace_of).collect();
    if let Err(e) = relay_with(&narrowed(decl, &mine), &edge.places, clock_ms()) {
        println!("relay stopped: {e}");
    }
    for (snap, ns) in edge.domains.iter().zip(&mine) {
        let _ = raise_due(snap, &edge.places, ns, clock_ms());
        match deliver(snap, &edge.host, &edge.places, &edge.evidence, edge.fuel, &HashMap::new(), ns) {
            Ok(done) => {
                for (ran, record) in done {
                    println!("delivered to {}: {} ({}) · record {record}", ran.workflow, ran.outcome, ran.result_class);
                }
            }
            Err(e) => println!("delivery stopped: {e}"),
        }
    }
    let Some(link) = edge.link.as_ref() else { return };
    for me in &mine {
        for item in outbox(decl, &edge.places, me).unwrap_or_default() {
            let (to, id) = (item.str_at(&["to"]).unwrap_or("").to_string(), item.str_at(&["entry", "event_id"]).unwrap_or("").to_string());
            let tag = format!("{to} {id}");
            if !link.reaches(&to) || link.taken.borrow().contains(&tag) {
                continue;
            }
            let Ok(body) = canonical(&item) else { continue };
            match link.post(me, &to, "/federation/inbox", &body, Duration::from_secs(2)) {
                Ok((_, said)) => {
                    println!("linked to {to}: {id} {said}");
                    link.taken.borrow_mut().insert(tag);
                }
                Err(e) if e.ends_with(" rests") => {}
                Err(e) => println!("link to {to} waits: {e}"),
            }
        }
    }
}

fn map(pairs: Vec<(&str, Value)>) -> Value {
    Value::Map(Map(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect()))
}
