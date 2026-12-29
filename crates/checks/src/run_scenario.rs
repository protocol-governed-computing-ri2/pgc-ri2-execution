//! `run-scenario <snapshot> <scenario.json> --data <dir> --evidence <dir> --fuel <units>`: replay a
//! domain's scenario into a data folder, so its records stay on disk for people to inspect.
//!
//! A scenario is a story in requests. Each step names its `caller`, its public `operation`, its
//! `request` and the outcome it must `expect`. A step that names `as` keeps the identifier its run
//! gives, and later requests write `@name` for it, as run cases do. Each step runs through the
//! runtime's own door, so it leaves its execution record in the evidence folder, and the scheduler
//! then delivers the events the step's run announced.
//!
//! Each caller has signed in. The owner assigns each role first. An `assign` step has the owner, `by`,
//! give `principal` the role it names, before any request acts in it. A step's `role` names the role
//! its caller acts in. A step that names a `path` comes from another member, whose request or reply
//! starts the run through that path. `known_as` is the reference that the member which signs people in
//! gives for the caller.
//!
//! A step that names `time` lets time pass instead: `+<seconds>` past the clock. The scheduler raises
//! each time event due by then, and the listener delivers it. A step that names `delivers` lists the
//! outcomes of the runs the scheduler started after it, in order, and the tool refuses any other.
//! Each run the scheduler starts counts toward the operations and outcomes the scenario reaches.
//!
//! The tool refuses a domain whose folder under the data folder already holds a file: a scenario
//! starts from an empty store, and the tool never removes one. It refuses a step that ends in another outcome than it
//! expects. It refuses a scenario that leaves an operation of the snapshot unexercised, so every
//! capability the domain offers runs at least once. It reports each declared outcome no step
//! reached, and refuses nothing for those.
//!
//! It writes `SCENARIO_REPORT.md` beside the records: one row per step, with its caller, operation,
//! request, outcome and a link to its execution record; how many records of each type the store
//! holds; and the coverage. The report is a view for people. The execution records in the evidence
//! folder stay the truth, named by their digests. Delete the report any time; a replay writes it
//! again.

mod given;

use pgc_ri2_host::Host;
use pgc_ri2_runtime::records::RecordStore;
use pgc_ri2_runtime::storage::Store;
use pgc_ri2_runtime::{activate, clock_ms, deliver, json, raise_due, recover, Places, Ran, Snapshot};
use pgc_ri2_snapshot_format::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

const USAGE: &str = "usage: run-scenario <snapshot> <scenario.json> --data <dir> --evidence <dir> --fuel <units>";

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

fn read_json(path: &Path) -> Result<Value, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    json::read(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// The request with each `@name` replaced by the identifier the step named `as: name` was given.
fn resolve(v: &Value, ids: &HashMap<String, String>) -> Result<Value, String> {
    Ok(match v {
        Value::Str(s) if s.contains('@') => Value::Str(s.split('/').map(|p| match p.strip_prefix('@') {
            Some(name) => ids.get(name).cloned().ok_or_else(|| format!("@{name} names no earlier step's `as`")),
            None => Ok(p.to_string()),
        }).collect::<Result<Vec<_>, _>>()?.join("/")),
        Value::Map(m) => Value::Map(Map(m.0.iter().map(|(k, x)| resolve(x, ids).map(|r| (k.clone(), r))).collect::<Result<_, _>>()?)),
        other => other.clone(),
    })
}

fn go() -> Result<bool, String> {
    let a: Vec<String> = std::env::args().skip(1).collect();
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
    let [snapshot, scenario] = <[String; 2]>::try_from(plain).map_err(|_| USAGE)?;
    if let Some(k) = flags.keys().find(|k| !["data", "evidence", "fuel"].contains(&k.as_str())) {
        return Err(format!("--{k} is not a flag of run-scenario. {USAGE}"));
    }
    let flag = |k: &str| flags.get(k).cloned().ok_or(USAGE.to_string());
    let snap = Snapshot::open_complete(&PathBuf::from(snapshot))?;
    let places = Places::of(&snap, &PathBuf::from(flag("data")?), None)?;
    let evidence = PathBuf::from(flag("evidence")?);
    let fuel = flag("fuel")?.parse::<u64>().map_err(|e| format!("--fuel: {e}"))?;
    let story = read_json(Path::new(&scenario))?;
    let domain = story.str_at(&["domain"]).ok_or("the scenario names no `domain`")?;
    let store = places.store(domain);
    if std::fs::read_dir(&store.folder).is_ok_and(|mut d| d.next().is_some()) {
        return Err(format!("{} already holds what earlier runs kept, and a scenario starts from an empty store", store.folder.display()));
    }
    std::fs::create_dir_all(&store.folder).map_err(|e| e.to_string())?;
    for line in recover(&snap, &places.data, &evidence)? {
        println!("{line}");
    }

    // activation establishes each record type in the new store before the first request
    for (ns, kind, outcome) in activate(&snap, &places.data, &HashMap::new())? {
        println!("activation: {ns} {kind} {outcome}");
    }
    let operations = snap.operations();
    let mut rows: Vec<String> = Vec::new();
    let mut reached: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut ids: HashMap<String, String> = HashMap::new();
    let steps = story.get("steps").map(Value::list).unwrap_or(&[]);
    for (n, s) in steps.iter().enumerate() {
        let n = n + 1;
        // a time step: the scheduler raises what is due by then, and the listener delivers it
        if let Some(t) = s.str_at(&["time"]) {
            let secs = t.strip_prefix('+').and_then(|x| x.parse::<i64>().ok()).ok_or_else(|| format!("step {n}: time {t} is not +<seconds>"))?;
            let raised = raise_due(&snap, &places, domain, clock_ms() + secs * 1000)?;
            let delivered = deliver(&snap, &Host::default(), &places, &evidence, fuel, &HashMap::new(), domain)?;
            println!("step {n}: {secs} seconds pass: {raised} time events");
            rows.push(format!("| {n} | (time) | {secs} seconds pass | {raised} time events | {} | | |", cell(&then(&delivered))));
            if !delivers_as_expected(n, s, &delivered, &mut reached, &mut rows, &store, domain, &story, &snap.identity)? {
                return Ok(false);
            }
            continue;
        }
        if let Some(role) = s.str_at(&["assign"]) {
            let record = given::assign(&snap, &places.data, &evidence, domain, s).map_err(|e| format!("step {n}: {e}"))?;
            let (by, principal) = (s.str_at(&["by"]).unwrap_or(""), s.str_at(&["principal"]).unwrap_or(""));
            println!("step {n}: {by} gives {principal} the role {role}");
            rows.push(format!("| {n} | {by} | (role) | assign {role} to {principal} | assigned | | {} |", record_link(&store.folder, &evidence, &record)));
            continue;
        }
        let caller = s.str_at(&["caller"]).ok_or_else(|| format!("step {n} names no caller"))?;
        let public = s.str_at(&["operation"]).ok_or_else(|| format!("step {n} names no operation"))?;
        let want = s.str_at(&["expect"]).ok_or_else(|| format!("step {n} expects no outcome"))?;
        let request = match resolve(s.get("request").unwrap_or(&Value::Map(Map::default())), &ids)? {
            Value::Map(m) => m,
            _ => return Err(format!("step {n}: its request is not a mapping")),
        };
        let places = Places { ask: given::sign_in_stand_in(&snap, s), ..places.clone() };
        let ((ran, record), delivered) = given::send(&snap, &Host::default(), &places, &evidence, public, caller, s, &request, fuel, &HashMap::new(), None)?;
        let who = given::shown(caller, s);
        println!("step {n}: {public} by {who}: {} ({}) · record {record}", ran.outcome, ran.result_class);
        let sent: Vec<String> = request.0.iter().map(|(k, v)| format!("{k}={}", v.as_str().unwrap_or(""))).collect();
        rows.push(format!("| {n} | {} | `{public}` | {} | {}{}{} | {} | {} |", if who.is_empty() { "(no name)" } else { &who },
            cell(&sent.join(", ")), ran.outcome, ran.says.as_ref().map(|w| format!(": {}", cell(w))).unwrap_or_default(),
            if delivered.is_empty() { String::new() } else { format!("; {}", cell(&then(&delivered))) }, ran.result_class,
            record_link(&store.folder, &evidence, &record)));
        if ran.outcome != want {
            println!("FAIL step {n} ends in {}, and expects {want}{}", ran.outcome,
                     ran.says.as_ref().map(|w| format!(": {w}")).unwrap_or_default());
            let verdict = format!("**Stopped at step {n}:** it ended in `{}`, and the scenario expects `{want}`.", ran.outcome);
            report(&store, domain, &story, &snap.identity, &rows, &[], &verdict)?;
            return Ok(false);
        }
        reached.entry(public.to_string()).or_default().insert(ran.outcome.clone());
        if !delivers_as_expected(n, s, &delivered, &mut reached, &mut rows, &store, domain, &story, &snap.identity)? {
            return Ok(false);
        }
        if let Some(name) = s.str_at(&["as"]) {
            let step = ran.path.iter().rev().find(|p| p.outputs.get("id").and_then(Value::as_str).is_some())
                .ok_or_else(|| format!("step {n} names `as: {name}`, and its run gives no id"))?;
            for (k, v) in &step.outputs.0 {
                if let Some(id) = v.as_str() {
                    ids.insert(if k == "id" { name.to_string() } else { format!("{name}.{k}") }, id.to_string());
                }
            }
        }
    }

    // every operation runs; every outcome no step reached is reported
    let unexercised: Vec<&str> = operations.iter().map(|o| o.operation.as_str()).filter(|o| !reached.contains_key(*o)).collect();
    let (mut total, mut got) = (0, 0);
    let mut coverage = Vec::new();
    for o in &operations {
        let seen = reached.get(&o.operation).cloned().unwrap_or_default();
        for outcome in &o.outcomes {
            total += 1;
            if seen.contains(outcome) {
                got += 1;
            } else {
                println!("not reached: {} {outcome}", o.operation);
                coverage.push(format!("- Not reached: `{}` {outcome}", o.operation));
            }
        }
    }
    let exercised = format!("operations: {} of {} exercised", operations.len() - unexercised.len(), operations.len());
    let outcomes = format!("outcomes: {got} of {total} reached");
    println!("{exercised}");
    println!("{outcomes}");
    coverage.insert(0, format!("- {}{}", exercised[..1].to_uppercase(), &exercised[1..]));
    coverage.insert(1, format!("- {}{}", outcomes[..1].to_uppercase(), &outcomes[1..]));
    if !unexercised.is_empty() {
        println!("FAIL the scenario never runs {}", unexercised.join(", "));
        let verdict = format!("**Incomplete:** the scenario never runs {}.", unexercised.join(", "));
        report(&store, domain, &story, &snap.identity, &rows, &coverage, &verdict)?;
        return Ok(false);
    }
    report(&store, domain, &story, &snap.identity, &rows, &coverage, "**Complete:** every operation ran at least once.")?;
    println!("{} steps, every operation exercised; the records stay in {}", steps.len(), places.data.join(domain).display());
    Ok(true)
}

/// What the scheduler's runs after a step gave: each operation and its outcome.
fn then(delivered: &[(Ran, String)]) -> String {
    let each: Vec<String> = delivered.iter().map(|(d, _)| format!("then {} {}", d.operation, d.outcome)).collect();
    each.join(", ")
}

/// Count each run the scheduler started after step `n` as reached, and check the outcomes the step
/// names in `delivers`, in order. On a mismatch it writes the report and gives false.
#[allow(clippy::too_many_arguments)]
fn delivers_as_expected(n: usize, s: &Value, delivered: &[(Ran, String)], reached: &mut BTreeMap<String, BTreeSet<String>>, rows: &mut [String],
    store: &Store, domain: &str, story: &Value, snapshot: &str) -> Result<bool, String> {
    for (d, _) in delivered {
        reached.entry(d.operation.clone()).or_default().insert(d.outcome.clone());
    }
    let Some(want) = s.get("delivers").map(Value::list) else { return Ok(true) };
    let got: Vec<&str> = delivered.iter().map(|(d, _)| d.outcome.as_str()).collect();
    let want: Vec<&str> = want.iter().filter_map(Value::as_str).collect();
    if got == want {
        return Ok(true);
    }
    println!("FAIL step {n}: the scheduler's runs end in [{}], and the step delivers [{}]", got.join(", "), want.join(", "));
    let verdict = format!("**Stopped at step {n}:** the scheduler's runs ended in [{}], and the scenario expects [{}].", got.join(", "), want.join(", "));
    report(store, domain, story, snapshot, rows, &[], &verdict)?;
    Ok(false)
}

/// A link from the report to an execution record.
fn record_link(store: &Path, evidence: &Path, record: &str) -> String {
    format!("[{}…]({})", &record[..record.len().min(12)], link(store, &evidence.join(format!("{record}.json"))))
}

/// Text fit for one table cell: no pipe, no new line.
fn cell(s: &str) -> String {
    s.replace('|', "/").replace('\n', " ")
}

/// The path from folder `from` to file `to`, relative, so the report's links work wherever the
/// workspace sits.
fn link(from: &Path, to: &Path) -> String {
    let (Ok(a), Ok(b)) = (std::fs::canonicalize(from), std::fs::canonicalize(to)) else { return to.display().to_string() };
    let (a, b): (Vec<_>, Vec<_>) = (a.components().collect(), b.components().collect());
    let common = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let mut out: Vec<String> = vec!["..".to_string(); a.len() - common];
    out.extend(b[common..].iter().map(|c| c.as_os_str().to_string_lossy().into_owned()));
    out.join("/")
}

/// Write `SCENARIO_REPORT.md` into the domain's folder: the steps, the records the store holds, and
/// the coverage.
fn report(store: &Store, domain: &str, story: &Value, snapshot: &str, rows: &[String], coverage: &[String], verdict: &str) -> Result<(), String> {
    let mut held = Vec::new();
    if store.exists() {
        let opened = RecordStore::open(store.clone())?;
        let v = opened.whole().clone();
        if let Some(Value::Map(types)) = v.get("records") {
            for (kind, table) in &types.0 {
                let n = table.as_map().map(|m| m.0.len()).unwrap_or(0);
                held.push(format!("| `{kind}` | {n} |"));
            }
        }
        held.push(format!("| request log entries | {} |", opened.request_log().len()));
    }
    let text = format!("# Scenario report · `{domain}`

{}

{verdict}

Generated by `run-scenario` on snapshot `{snapshot}`. Nobody edits it, and a replay writes it again.
Each record link opens the run's execution record in the evidence folder. Those records are the
truth, named by their digests.

## Steps

| # | Caller | Operation | Request | Outcome | Result | Record |
|---|---|---|---|---|---|---|
{}

## What the store holds

| Record type | Records |
|---|---|
{}

## Coverage

{}
", story.str_at(&["about"]).unwrap_or(""), rows.join("\n"), held.join("\n"), coverage.join("\n"));
    std::fs::create_dir_all(&store.folder).map_err(|e| e.to_string())?;
    std::fs::write(store.folder.join("SCENARIO_REPORT.md"), text).map_err(|e| e.to_string())
}
