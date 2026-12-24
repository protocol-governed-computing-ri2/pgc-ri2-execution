//! `run-federation-scenario <manifest snapshot> <scenario.json> --data <dir> --evidence <dir> --fuel <units>`:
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
//!   page does.
//! - **The owner assigns each role first.** An `assign` step has the owner, `by`, give `principal`
//!   the role it names in `domain`, before any request acts in it.
//! - **The data folder starts empty.** The tool refuses a data folder that holds records. It then
//!   activates each member's release on its empty store, as a release does (decision 7).
//!
//! It writes `<data>/SCENARIO_REPORT.md`, one row per step and one per delivery, each with its
//! execution record. The report is a view. The records in the evidence folder stay the truth. It
//! prints `<n> steps, <m> deliveries, every expectation met`, and exits 1 at the first expectation a
//! step misses.

mod json;

use pgc_ri2_host::Host;
use pgc_ri2_runtime::{acting_as, activate, clock_ms, deliver, federated, manifest_of, person_at, raise_due, recover, relay, roles, serve_identified, Places, Snapshot};
use pgc_ri2_snapshot_format::{names, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

const USAGE: &str = "usage: run-federation-scenario <manifest snapshot> <scenario.json> --data <dir> --evidence <dir> --fuel <units>";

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
    if let Some(k) = flags.keys().find(|k| !["data", "evidence", "fuel"].contains(&k.as_str())) {
        return Err(format!("--{k} is not a flag of run-federation-scenario. {USAGE}"));
    }
    let [manifest, scenario] = <[String; 2]>::try_from(plain).map_err(|_| USAGE)?;
    let flag = |k: &str| flags.get(k).cloned().ok_or(USAGE.to_string());
    let (manifest, data, evidence) = (PathBuf::from(manifest), PathBuf::from(flag("data")?), PathBuf::from(flag("evidence")?));
    let fuel = flag("fuel")?.parse::<u64>().map_err(|e| format!("--fuel: {e}"))?;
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

    let host = Host::default();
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
            let done = roles::assign(snap, &data, &evidence, &domain, &text(step, "by"), &text(step, "principal"), role)?;
            if done.outcome == "refused" {
                return Err(format!("step {n}: {domain} refused to assign {role}: {}", done.says));
            }
            rows.push(row([&n.to_string(), &text(step, "by"), &format!("assign {role} to {} in {domain}", text(step, "principal")), "assigned"], &done.record, &link));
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
        let role = step.str_at(&["role"]);
        let caller = match (step.str_at(&["signed_in"]), role) {
            (Some(s), Some(_)) => s.to_string(),
            (Some(s), None) => person_at(snap, at, s),
            (None, _) => text(step, "caller"),
        };
        let acting = match role { Some(r) => acting_as(&caller, r), None => caller.clone() };
        let ((ran, record), _) = serve_identified(snap, &host, at, &evidence, &operation, &acting, &request, fuel, &HashMap::new(), None)?;
        let who = step.str_at(&["signed_in"]).map(String::from).unwrap_or_else(|| text(step, "caller"));
        let who = match role { Some(r) => format!("{who}, as {r}"), None => who };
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
        // what crosses after the step: relay, then deliver to each member the manifest names, until quiet
        let mut got: Vec<(String, String)> = Vec::new();
        for _ in 0..5 {
            relay(&manifest, &Places { data: data.clone(), ask: None }, clock_ms())?;
            let before = got.len();
            for sub in &subscribers {
                let (Some(snap), Some(at)) = (members.get(sub), places.get(sub)) else { return Err(format!("the manifest names {sub}, which is no member")) };
                raise_due(snap, at, sub, clock_ms())?;
                for (ran, record) in deliver(snap, &host, at, &evidence, fuel, &HashMap::new(), sub)? {
                    let op = format!("{sub}.{}", ran.workflow.split_once("::DBWF_").map(|(_, w)| w.to_lowercase()).unwrap_or_default());
                    rows.push(row(["", "relayed", &format!("`{op}`"), &ran.outcome], &record, &link));
                    got.push((op, ran.outcome.clone()));
                }
            }
            if got.len() == before {
                break;
            }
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
    Ok(true)
}
