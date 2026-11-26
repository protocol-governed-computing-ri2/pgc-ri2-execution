//! `serve <snapshot> --state <dir> --evidence <dir> --fuel <units> [--port <n>]`:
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
//! The server answers only a request whose `Host` names this server, and takes a post only when its
//! `Origin`, if any, is this server. So a page on another site can't make a browser run an
//! operation here.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

use pgc_ri2_host::Host;
use pgc_ri2_runtime::{reconcile, serve, Places, Ran, Snapshot};
use pgc_ri2_snapshot_format::{Map, Value};

const USAGE: &str = "usage: serve <snapshot> --state <dir> --evidence <dir> --fuel <units> [--port <n>]";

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
    let a: Vec<String> = std::env::args().skip(1).collect();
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
    if let Some(k) = flags.keys().find(|k| !["state", "evidence", "fuel", "port"].contains(&k.as_str())) {
        return Err(format!("--{k} is not a flag of serve. {USAGE}"));
    }
    let port: u16 = flags.get("port").map(|p| p.parse().map_err(|e| format!("--port: {e}"))).transpose()?.unwrap_or(7879);
    let edge = Edge {
        port,
        snap: Snapshot::open(&PathBuf::from(&snapshot))?,
        host: Host::default(),
        places: Places { state: flag("state")?.into() },
        evidence: flag("evidence")?.into(),
        fuel: flag("fuel")?.parse().map_err(|e| format!("--fuel: {e}"))?,
    };
    for id in reconcile(&edge.snap, &edge.places.state)? {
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
    let back = if edge.snap.operations().iter().any(|o| o.operation == operation && o.account) {
        format!("<p><a href=\"/home?caller={}\">Back to your page</a></p>", query(&get("caller")))
    } else {
        "<p><a href=\"/\">Run another</a></p>".to_string()
    };
    layout(&operation, &format!("{body}{back}"))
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
    if let Some(last) = ran.path.iter().rev().find(|s| s.component.is_some() && !s.outputs.0.is_empty()) {
        for (k, v) in &last.outputs.0 {
            match v {
                Value::List(items) if items.iter().all(|x| matches!(x, Value::Int(_))) => {
                    let nums: Vec<i64> = items.iter().map(|x| if let Value::Int(n) = x { *n } else { 0 }).collect();
                    out.push_str(&format!("<h3>{} <small>{} numbers</small></h3>{}", esc(&words(k)), nums.len(), chart(&nums)));
                    out.push_str(&format!("<p class=\"list\">{}</p>", nums.iter().map(i64::to_string).collect::<Vec<_>>().join(", ")));
                }
                Value::Int(n) => out.push_str(&format!("<p><span class=\"k\">{}</span> {n}</p>", esc(&words(k)))),
                Value::Str(s) => out.push_str(&format!("<p><span class=\"k\">{}</span> {}</p>", esc(&words(k)), esc(s))),
                _ => {}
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
input{{display:block;width:100%;box-sizing:border-box;margin-top:4px;padding:8px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg);font:inherit}}
button{{background:var(--accent);color:var(--bg);border:0;border-radius:6px;padding:8px 18px;font:inherit;cursor:pointer}}
.lead,.record{{color:var(--muted)}}.outcome{{font-size:1.2rem}}.refused strong,.bad{{color:var(--bad)}}.accepted strong{{color:var(--accent)}}.says{{font-size:1.1rem}}
.list{{color:var(--muted);font-size:.9rem;overflow-wrap:anywhere}}.k{{color:var(--muted);margin-right:8px}}
svg{{width:100%;height:auto;background:var(--card);border:1px solid var(--line);border-radius:8px}}polyline{{fill:none;stroke:var(--accent);stroke-width:2}}circle{{fill:var(--bad)}}text{{fill:var(--fg);font:12px system-ui,sans-serif}}
section{{margin:16px 0 24px}}.scroll{{overflow-x:auto}}table{{border-collapse:collapse;width:100%;font-size:.9rem}}td,th{{text-align:left;padding:4px 8px;border-bottom:1px solid var(--line)}}a{{color:var(--accent)}}
</style></head><body><main><h1>{t}</h1>{body}</main></body></html>"#, t = esc(title))
}
