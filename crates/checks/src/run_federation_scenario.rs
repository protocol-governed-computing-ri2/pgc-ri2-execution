//! `run-federation-scenario <manifest snapshot> <scenario.json> --data <dir> --evidence <dir> --fuel <units> [--vary <way>]`:
//! replay a federation's scenario across its members, in one process, and write its report.
//!
//! - **The manifest names every member.** The tool reads the manifest from its sealed, accepted
//!   snapshot, and opens each member's release by the seal the manifest pins, from the manifest's own
//!   store. It opens each release once, and reads no folder to find a member.
//! - **Each step is one request, and what crosses after it.** The tool runs the step through the
//!   runtime's own door, as `run` does. It then relays, as `relay` does, and delivers to each
//!   subscriber, caller and provider the manifest names, as `deliver` does. It repeats the relay and
//!   the deliveries until a round delivers nothing, at most five rounds, so a request and its reply
//!   both settle within the step. Each member asks under the manifest, so an ask step reaches each
//!   interactive service the manifest permits.
//! - **A step names what it expects.** `expect` is the step's outcome. `then` lists each delivery the
//!   relay causes, as an operation and its outcome, and an empty list says nothing crosses. `domain`
//!   names the member that serves the operation, when its public name starts with another word. `as`
//!   keeps the step's `id` output, and `@<name>` in a later request gives it back. `role` names the
//!   role the caller acts in. `signed_in`, in place of `caller`, names a person by the address they
//!   signed in with, and the step reaches the member under the member's own reference for them, as a
//!   page does. A `caller` is a person whom the member knows by that same address.
//! - **The owner assigns each role first.** An `assign` step has the owner, `by`, give `principal`
//!   the role it names in `domain`, before any request acts in it.
//! - **The data folder starts empty.** The tool refuses a data folder that holds records. It then
//!   activates each member's release on its empty store, as a release does (decision 7).
//!
//! **`--vary` changes only what the runtime chooses for itself,** so the same story has to leave the same
//! records (RT-5). After the last step it lets a long time pass, so each open deadline comes due. The ways:
//!
//! | Way | What changes |
//! |---|---|
//! | `plain` | Nothing. The other ways are held against it |
//! | `turned` | The members take their deliveries in the opposite order |
//! | `repeated` | Every relay runs twice, and every event a trail holds is delivered again after each round |
//! | `late` | One member alone takes its deliveries in each round, and the clock notices each deadline days later |
//!
//! It then prints `final records: <digest>`, over every record each member's store holds.
//!
//! It writes `<data>/SCENARIO_REPORT.md`, one row per step and one per delivery, each with its
//! execution record. The report is a view. The records in the evidence folder stay the truth. It
//! prints `<n> steps, <m> deliveries, every expectation met`, and exits 1 at the first expectation a
//! step misses.

mod given;
mod json;

use pgc_ri2_host::Host;
use pgc_ri2_runtime::records::RecordStore;
use pgc_ri2_runtime::{activate, clock_ms, deliver, deliver_again, federated, manifest_of, person_at, raise_due, recover, relay, serve_identified, Caller, Places, Snapshot};
use pgc_ri2_snapshot_format::{canonical_value, digest, names, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

const USAGE: &str = "usage: run-federation-scenario <manifest snapshot> <scenario.json> --data <dir> --evidence <dir> --fuel <units> [--vary plain|turned|repeated|late]";
const DAY: i64 = 86_400_000;

fn main() {
    std::process::exit(match go() {
        Ok(true) => 0,
        Ok(false) => 1,
        Err(e) => {
            eprintln!("refused: {e}");
            2
        }
    });
}

fn text(v: &Value, key: &str) -> String {
    v.str_at(&[key]).unwrap_or("").to_string()
}

/// The path from `from` to `to`, both folders, for a link in the report.
fn relative(from: &Path, to: &Path) -> String {
    let (a, b) = (from.canonicalize().unwrap_or(from.to_path_buf()), to.canonicalize().unwrap_or(to.to_path_buf()));
    let (a, b): (Vec<_>, Vec<_>) = (a.components().collect(), b.components().collect());
    let common = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let mut parts: Vec<String> = std::iter::repeat_n("..".to_string(), a.len() - common).collect();
    parts.extend(b[common..].iter().map(|c| c.as_os_str().to_string_lossy().into_owned()));
    if parts.is_empty() { ".".into() } else { parts.join("/") }
}

fn row(cells: [&str; 4], record: &str, link: &str) -> String {
    format!("| {} | {} | {} | {} | [{}…]({link}/{record}.json) |", cells[0], cells[1], cells[2], cells[3], &record[..record.len().min(12)])
}

/// The identity of every event a trail entry holds, at any depth.
fn event_ids(v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::Map(m) => {
            for (k, x) in &m.0 {
                match x {
                    Value::Str(id) if k == "event_id" => { out.insert(id.clone()); }
                    _ => event_ids(x, out),
                }
            }
        }
        Value::List(l) => l.iter().for_each(|x| event_ids(x, out)),
        _ => (),
    }
}

fn go() -> Result<bool, String> {
    let a: Vec<String> = pgc_ri2_runtime::take_trust(std::env::args().skip(1).collect())?;
    let (mut plain, mut flags) = (Vec::new(), HashMap::new());
    let mut i = 0;
    while i < a.len() {
        if let Some(flag) = a[i].strip_prefix("--") {
            flags.insert(flag.to_string(), a.get(i + 1).ok_or(USAGE)?.clone());
            i += 2;
        } else {
            plain.push(a[i].clone());
            i += 1;
        }
    }
    if let Some(k) = flags.keys().find(|k| !["data", "evidence", "fuel", "vary"].contains(&k.as_str())) {
        return Err(format!("--{k} is not a flag of run-federation-scenario. {USAGE}"));
    }
    let [manifest, scenario] = <[String; 2]>::try_from(plain).map_err(|_| USAGE)?;
    let flag = |k: &str| flags.get(k).cloned().ok_or(USAGE.to_string());
    let (manifest, data, evidence) = (PathBuf::from(manifest), PathBuf::from(flag("data")?), PathBuf::from(flag("evidence")?));
    let fuel = flag("fuel")?.parse::<u64>().map_err(|e| format!("--fuel: {e}"))?;
    let vary = flags.get("vary").map(String::as_str);
    if vary.is_some_and(|w| !["plain", "turned", "repeated", "late"].contains(&w)) {
        return Err(format!("--vary names no way. {USAGE}"));
    }
    let story = json::read(&std::fs::read_to_string(&scenario).map_err(|e| format!("{scenario}: {e}"))?).map_err(|e| format!("{scenario}: {e}"))?;
    let holds = std::fs::read_dir(&data).into_iter().flatten().flatten().any(|e| e.path().join("domain.db").exists());
    if holds {
        println!("refused: {} holds records already. A scenario starts from an empty data folder", data.display());
        return Ok(false);
    }
    std::fs::create_dir_all(&data).map_err(|e| format!("{}: {e}", data.display()))?;

    // each member's release, opened once, by the seal the manifest pins
    let decl = manifest_of(&manifest)?;
    let (_, _, store) = names::placed(&manifest)?;
    let mut members: BTreeMap<String, Snapshot> = BTreeMap::new();
    for m in decl.at(&["members"]).map(Value::list).unwrap_or(&[]) {
        members.insert(text(m, "domain"), Snapshot::open_complete(&names::locate(&store, &text(m, "seal"))?)?);
    }
    let mut places: BTreeMap<String, Places> = BTreeMap::new();
    for (m, snap) in &members {
        activate(snap, &data, &HashMap::new())?;
        let ask = federated(&manifest, &[snap], &data, &evidence, fuel)?;
        places.insert(m.clone(), Places { data: data.clone(), ask: Some(ask) });
        recover(snap, &data, &evidence)?;
    }
    let mut subscribers: BTreeSet<String> = decl.at(&["subscriptions"]).map(Value::list).unwrap_or(&[]).iter().map(|s| text(s, "subscriber")).collect();
    for r in decl.at(&["requests"]).map(Value::list).unwrap_or(&[]) {
        subscribers.insert(text(r, "caller"));
        subscribers.insert(text(r, "contract").split("::").next().unwrap_or("").to_string());
    }

    let mut order: Vec<&String> = subscribers.iter().collect();
    if vary == Some("turned") {
        order.reverse();
    }
    let host = Host::default();
    // what crosses at `now`: relay, then deliver to each member the manifest names, until quiet
    let settle = |now: i64| -> Result<Vec<(String, String, String)>, String> {
        let (late, twice) = (vary == Some("late"), vary == Some("repeated"));
        // a late member waits its turn, so quiet means that each has had one
        let turn = if late { order.len().max(1) } else { 1 };
        let (mut got, mut quiet) = (Vec::new(), 0);
        for round in 0..5 * turn {
            for _ in 0..if twice { 2 } else { 1 } {
                relay(&manifest, &Places { data: data.clone(), ask: None }, now)?;
            }
            let before = got.len();
            for (_, sub) in order.iter().enumerate().filter(|(i, _)| !late || round % turn == *i) {
                let (Some(snap), Some(at)) = (members.get(*sub), places.get(*sub)) else { return Err(format!("the manifest names {sub}, which is no member")) };
                raise_due(snap, at, sub, now)?;
                for (ran, record) in deliver(snap, &host, at, &evidence, fuel, &HashMap::new(), sub)? {
                    let op = format!("{sub}.{}", ran.workflow.split_once("::DBWF_").map(|(_, w)| w.to_lowercase()).unwrap_or_default());
                    got.push((op, ran.outcome.clone(), record));
                }
                if twice {
                    let mut ids = BTreeSet::new();
                    RecordStore::open(data.join(sub).join("domain.db"))?.every_entry().iter().for_each(|e| event_ids(e, &mut ids));
                    for id in ids {
                        // an identity an entry only cites belongs to another member's trail
                        match deliver_again(snap, at, sub, &id) {
                            Err(e) if !e.starts_with("no trail holds") => return Err(e),
                            _ => (),
                        }
                    }
                }
            }
            quiet = if got.len() == before { quiet + 1 } else { 0 };
            if quiet == turn {
                break;
            }
        }
        Ok(got)
    };
    let link = relative(&data, &evidence);
    let (mut kept, mut rows, mut crossed) = (HashMap::new(), Vec::new(), 0);
    let steps = story.at(&["steps"]).map(Value::list).unwrap_or(&[]);
    for (n, step) in steps.iter().enumerate().map(|(i, s)| (i + 1, s)) {
        if let Some(role) = step.str_at(&["assign"]) {
            // the owner gives a person a role before the requests that act in it
            let domain = text(step, "domain");
            let Some(snap) = members.get(&domain) else {
                println!("refused: step {n} assigns a role in {domain}, and the manifest lists no member {domain}");
                return Ok(false);
            };
            let record = given::assign(snap, &data, &evidence, &domain, step).map_err(|e| format!("step {n}: {e}"))?;
            rows.push(row([&n.to_string(), &text(step, "by"), &format!("assign {role} to {} in {domain}", text(step, "principal")), "assigned"], &record, &link));
            continue;
        }
        let operation = text(step, "operation");
        let domain = step.str_at(&["domain"]).map(String::from).unwrap_or_else(|| operation.split('.').next().unwrap_or("").to_string());
        let (Some(snap), Some(at)) = (members.get(&domain), places.get(&domain)) else {
            println!("refused: step {n} runs {operation}, and the manifest lists no member {domain}");
            return Ok(false);
        };
        // a yes or no value goes as `true` or `false`, the text the runtime reads as one
        let mut request = Map::default();
        for (k, v) in step.get("request").and_then(Value::as_map).map(|m| m.0.clone()).unwrap_or_default() {
            let given = match &v {
                Value::Str(s) => match s.strip_prefix('@') {
                    Some(name) => kept.get(name).cloned().ok_or_else(|| format!("step {n}: @{name} names no earlier step's `as`"))?,
                    None => s.clone(),
                },
                Value::Bool(b) => b.to_string(),
                Value::Int(i) => i.to_string(),
                other => return Err(format!("step {n}: the request's {k} is {other:?}, and a request holds text or yes or no")),
            };
            request.insert(k, Value::Str(given));
        }
        // a person who signed in reaches a member as the member knows them (D138)
        let caller = match (step.str_at(&["signed_in"]), step.str_at(&["role"])) {
            (Some(s), Some(role)) => Caller::signed_in(s, Some(role)),
            (Some(s), None) => person_at(snap, at, s),
            (None, _) => given::acting(&text(step, "caller"), step),
        };
        let ((ran, record), _) = serve_identified(snap, &host, at, &evidence, &operation, &caller, &request, fuel, &HashMap::new(), None)?;
        let who = given::shown(&step.str_at(&["signed_in"]).map(String::from).unwrap_or_else(|| text(step, "caller")), step);
        rows.push(row([&n.to_string(), &who, &format!("`{operation}`"), &ran.outcome], &record, &link));
        if ran.outcome != text(step, "expect") {
            println!("step {n}: {operation} gave {}, and the scenario expects {}", ran.outcome, text(step, "expect"));
            return Ok(false);
        }
        if let Some(name) = step.str_at(&["as"]) {
            let Some(id) = ran.response.get("id").and_then(Value::as_str) else {
                println!("step {n}: {operation} gives no id to keep as {name}");
                return Ok(false);
            };
            kept.insert(name.to_string(), id.to_string());
        }
        let mut got: Vec<(String, String)> = Vec::new();
        for (op, outcome, record) in settle(clock_ms())? {
            rows.push(row(["", "relayed", &format!("`{op}`"), &outcome], &record, &link));
            got.push((op, outcome));
        }
        crossed += got.len();
        let mut want: Vec<(String, String)> = step.get("then").map(Value::list).unwrap_or(&[]).iter().map(|t| (text(t, "operation"), text(t, "outcome"))).collect();
        let mut seen = got.clone();
        want.sort();
        seen.sort();
        if seen != want {
            println!("step {n}: the relay caused {got:?}, and the scenario expects {want:?}");
            return Ok(false);
        }
    }
    let report = format!("# The {} scenario\n\n{}\n\n| Step | Caller | Operation | Outcome | Record |\n| --- | --- | --- | --- | --- |\n{}\n",
        text(&story, "federation"), text(&story, "about"), rows.join("\n"));
    std::fs::write(data.join("SCENARIO_REPORT.md"), report).map_err(|e| e.to_string())?;
    println!("{} steps, {crossed} deliveries, every expectation met", steps.len());
    if vary.is_some() {
        let after = settle(clock_ms() + if vary == Some("late") { 47 } else { 40 } * DAY)?;
        println!("{} deadlines and what followed them: {}", after.len(), after.iter().map(|(op, outcome, _)| format!("{op} {outcome}")).collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>().join(", "));
        let mut held = Map::default();
        for m in members.keys() {
            held.insert(m.clone(), Value::Map(RecordStore::open(data.join(m).join("domain.db"))?.part("records")));
        }
        let bytes = canonical_value(&Value::Map(held)).map_err(|r| r.0)?;
        std::fs::write(data.join("FINAL_RECORDS.json"), &bytes).map_err(|e| e.to_string())?;
        println!("final records: {}", digest(&bytes));
    }
    Ok(true)
}
