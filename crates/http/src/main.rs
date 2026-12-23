//! `serve <snapshot>... --data <dir> --evidence <dir> --fuel <units> [--port <n>] [--guide <text file>] [--federation <manifest snapshot>]`:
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
//! - **A domain's page** lists each of its operations whose command grant admits that name.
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
//! service does not know reaches the member with no name. A name an actor of the member declares
//! reaches it unchanged.
//!
//! **A person acts in each role they hold.** For a domain that declares roles, the server reads the
//! roles the signed-in person holds from the domain's store, as the owner assigned them with
//! `roles assign`. It offers each operation the person may call as themselves or in one of those
//! roles. A run in a role names the person by their sign-in name, and the page says which role acted.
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
use pgc_ri2_runtime::{answer, clock_ms, deliver, federated, inbox, manifest_of, outbox, raise_due, readiness, recover, relay_with, serve, Places, Snapshot};
use pgc_ri2_snapshot_format::{canonical, from_canonical, Map, Value};

#[path = "../../checks/src/json.rs"]
mod json;
mod pages;
mod people;
mod signin;
mod web;

const USAGE: &str = "usage: serve <snapshot>... --data <dir> --evidence <dir> --fuel <units> [--port <n>] [--guide <text file>] [--signin-mail <mailbox secrets> [--outbox <sent file>]] [--federation <manifest snapshot> [--peers <member>=<port>,...]]";

struct Edge {
    port: u16,
    /// Optional plain-text operator instructions, never a source of actions.
    guide: Option<String>,
    domains: Vec<Snapshot>,
    host: Host,
    places: Places,
    evidence: PathBuf,
    fuel: u64,
    /// The link to the federation's other members, when the server serves one member (D135).
    link: Option<Rc<Link>>,
    /// The sealed federation manifest's declaration, when the server runs under one.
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
    if plain.is_empty() {
        return Err(USAGE.into());
    }
    let flag = |k: &str| flags.get(k).cloned().ok_or(USAGE.to_string());
    if let Some(k) = flags.keys().find(|k| !["data", "evidence", "fuel", "port", "federation", "peers", "guide", "signin-mail", "outbox"].contains(&k.as_str())) {
        return Err(format!("--{k} is not a flag of serve. {USAGE}"));
    }
    let port: u16 = flags.get("port").map(|p| p.parse().map_err(|e| format!("--port: {e}"))).transpose()?.unwrap_or(7879);
    let guide = flags.get("guide").map(|file| std::fs::read_to_string(file)
        .map_err(|e| format!("cannot read guide {file}: {e}"))).transpose()?;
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
    let door = match (flags.get("signin-mail"), flags.get("outbox")) {
        (Some(m), outbox) => Some(signin::Door::open(&PathBuf::from(m), port, outbox.map(PathBuf::from))?),
        (None, Some(_)) => return Err(format!("--outbox needs --signin-mail. {USAGE}")),
        (None, None) => None,
    };
    let edge = Edge { port, guide, domains, host: Host::default(), places, evidence, fuel, link, manifest, door };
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

/// True when a name is a domain's: one this server serves.
fn is_member(edge: &Edge, name: &str) -> bool {
    edge.domains.iter().filter_map(namespace_of).any(|ns| ns == name)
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
    } else if let Some(link) = edge.link.as_ref().filter(|_| method == "POST" && path.starts_with("/federation/")) {
        federation(edge, link, path, &head, &body)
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
