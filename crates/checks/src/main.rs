//! `check-component`: the component checks (D20). It runs one component against its declaration,
//! read from a sealed snapshot. It writes one record, named by its digest. The record's consequence
//! is `admitted` when every check holds, and `refused_by_rule` otherwise. The detail of each run is a
//! captured input: the tool writes it to its own file in the evidence folder, named by its digest, and
//! the record lists that digest (3e §5.3). The generator writes a runtime binding only from an
//! admitted record, and construction never reads it (D20, AI-15).
//!
//! A transform runs every run case that reaches it: a case reaches it when it runs the transform's
//! workflow, and no rule stops it first (`stops_at` is empty). A side effect runs the input sets its owner gives, each on fresh scratch
//! stores, through the platform capability that serves its import (D23):
//!
//! - **through the effect component** (`mutate_external`), against a scratch log and place;
//! - **through either door to a mail server**, when its `effect` reaches `mail_server`, against a
//!   scratch log and a stand-in mail server that holds the set's `mailbox` (C6-6). The set's
//!   `after`, when given, is what the stand-in must hold afterwards ([`mail_sets`]);
//! - **through the keyed-hash component** (`keyed_hash`), with the stand-in secret, so the set states
//!   the exact hashes it expects. No reply may hold the secret (C14);
//! - **through the store component** (`store_records`), against a scratch record store that holds the
//!   set's `store`, for the set's `caller`, in the scope a run gives that caller. The run commits when
//!   its reply names a declared outcome, and the store must then hold exactly the set's `after`. A set
//!   that names `outputs` must get exactly those outputs.
//!
//! The six checks:
//!
//! | Check | Holds when |
//! |---|---|
//! | interface | The component exports the core-module interface (D22), and every reply is canonical JSON with a declared outcome and that outcome's declared outputs |
//! | imports | The component imports only what its declaration names, each as `pgc.<name>`. `none` allows nothing |
//! | budget | Every run replies before its fuel runs out |
//! | determinism | A deterministic component gives identical bytes, and writes identical lines, when run twice on one request |
//! | cases | Every run gives the outcome its case or input set expects. An effect writes one intent and one receipt, and the place holds the entry once exactly when the receipt says `mutated`. A store side effect leaves exactly the store its set expects |
//! | identity | The record names the component by its digest, a planted component differs from it, and the platform's component is the one its `PBCS` binds |

mod json;
mod mail_sets;

use pgc_ri2_host::{secret_from_hex, Component, Door, Effects, Host, Keyed, Records, Run, Target, STAND_IN_SECRET};
use pgc_ri2_runtime::{scope_for, Snapshot};
use pgc_ri2_snapshot_format::{accept, canonical, canonical_value, digest, from_canonical, Map, Value};
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const USAGE: &str = "usage: check-component <snapshot> <workflow> <component> <component.wasm> <cases.json> \
--fuel <units> --evidence <dir> [--planted <planted.json> <planted.wasm>] [--platform <identity> <effect.wasm> --inputs <input_sets.json>]";
const CHECKS: [&str; 6] = ["interface", "imports", "budget", "determinism", "cases", "identity"];

struct Args {
    snapshot: PathBuf,
    workflow: String,
    component: String,
    module: PathBuf,
    cases: PathBuf,
    fuel: u64,
    evidence: PathBuf,
    planted: Option<(PathBuf, PathBuf)>,
    platform: Option<(String, PathBuf)>,
    inputs: Option<PathBuf>,
}

fn main() {
    std::process::exit(match check() {
        Ok(true) => 0,
        Ok(false) => 1,
        Err(e) => {
            eprintln!("refused: {e}");
            2
        }
    });
}

fn args() -> Result<Args, String> {
    let a: Vec<String> = pgc_ri2_runtime::take_trust(std::env::args().skip(1).collect())?;
    let (mut fuel, mut evidence, mut planted, mut platform, mut inputs, mut plain) = (None, None, None, None, None, Vec::new());
    let mut i = 0;
    let next = |i: usize| a.get(i).cloned().ok_or(USAGE.to_string());
    while i < a.len() {
        match a[i].as_str() {
            "--fuel" => {
                fuel = Some(next(i + 1)?.parse::<u64>().map_err(|e| format!("--fuel: {e}"))?);
                i += 2;
            }
            "--evidence" => {
                evidence = Some(PathBuf::from(next(i + 1)?));
                i += 2;
            }
            "--planted" => {
                planted = Some((PathBuf::from(next(i + 1)?), PathBuf::from(next(i + 2)?)));
                i += 3;
            }
            "--platform" => {
                platform = Some((next(i + 1)?, PathBuf::from(next(i + 2)?)));
                i += 3;
            }
            "--inputs" => {
                inputs = Some(PathBuf::from(next(i + 1)?));
                i += 2;
            }
            _ => {
                plain.push(a[i].clone());
                i += 1;
            }
        }
    }
    let [snapshot, workflow, component, module, cases] = <[String; 5]>::try_from(plain).map_err(|_| USAGE)?;
    Ok(Args {
        snapshot: snapshot.into(),
        workflow,
        component,
        module: module.into(),
        cases: cases.into(),
        fuel: fuel.ok_or(USAGE)?,
        evidence: evidence.ok_or(USAGE)?,
        planted,
        platform,
        inputs,
    })
}

/// One artifact of the snapshot, by identity, checked against the root.
fn artifact(snapshot: &Path, identity: &str) -> Result<(Option<String>, Value), String> {
    let leaf = accept::leaf(snapshot, identity)?;
    let value = from_canonical(&leaf.bytes).map_err(|r| format!("{identity}: {}", r.0))?;
    Ok((leaf.kind, value))
}

fn read_file(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn read_json(path: &Path) -> Result<Value, String> {
    let text = String::from_utf8(read_file(path)?).map_err(|e| format!("{}: {e}", path.display()))?;
    json::read(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// The workflow outcomes each outcome of `contract` leads to.
fn leads_to(steps: &[Value], contract: &str) -> Vec<(String, Vec<String>)> {
    fn ends(steps: &[Value], next: &Value, depth: usize, out: &mut Vec<String>) {
        if let Some(end) = next.str_at(&["end"]) {
            if !out.iter().any(|e| e == end) {
                out.push(end.to_string());
            }
        } else if let (Some(c), true) = (next.as_str(), depth < steps.len()) {
            for on in step_of(steps, c).map(|s| s.get("on").map(Value::list).unwrap_or(&[])).unwrap_or(&[]) {
                ends(steps, on.get("next").unwrap_or(&Value::List(vec![])), depth + 1, out);
            }
        }
    }
    let Some(step) = step_of(steps, contract) else { return Vec::new() };
    step.get("on").map(Value::list).unwrap_or(&[]).iter().filter_map(|on| {
        let outcome = on.str_at(&["outcome"])?.to_string();
        let mut out = Vec::new();
        ends(steps, on.get("next")?, 0, &mut out);
        Some((outcome, out))
    }).collect()
}

fn step_of<'a>(steps: &'a [Value], contract: &str) -> Option<&'a Value> {
    steps.iter().find(|s| s.str_at(&["contract"]) == Some(contract))
}

/// Whether `value` holds what a declared output says it holds.
fn holds(value: &Value, declared: &Value) -> bool {
    let one = |v: &Value, kind: Option<&str>| match kind {
        Some("number") => matches!(v, Value::Int(_)),
        Some("text") => matches!(v, Value::Str(_)),
        Some("yes_no") => matches!(v, Value::Bool(_)),
        Some("mapping") => matches!(v, Value::Map(_)),
        _ => false,
    };
    match declared.str_at(&["holds"]) {
        Some("list") => value.as_list().is_some_and(|l| l.iter().all(|v| one(v, declared.str_at(&["of"])))),
        kind => one(value, kind),
    }
}

fn map(pairs: Vec<(&str, Value)>) -> Value {
    let mut m = Map::default();
    for (k, v) in pairs {
        m.insert(k.to_string(), v);
    }
    Value::Map(m)
}

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

/// What the checks found, check by check.
#[derive(Default)]
struct Found(Vec<(&'static str, String)>);

impl Found {
    fn add(&mut self, check: &'static str, detail: String) {
        self.0.push((check, detail));
    }
}

/// A fresh scratch folder for one run's stores.
fn scratch() -> Result<PathBuf, String> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!("pgc-check-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir)
}

/// The lines a store wrote, each parsed. A line that is not canonical JSON reads as nothing.
fn lines(bytes: &[u8]) -> Vec<Option<Value>> {
    std::str::from_utf8(bytes).map(|t| t.lines().map(|l| from_canonical(l.as_bytes()).ok()).collect()).unwrap_or_default()
}

/// Check a reply against the declaration: canonical, a declared outcome, its declared outputs.
/// Gives the reply when it can be read.
fn judge_reply(found: &mut Found, label: &str, bytes: &[u8], outcomes: &[Value]) -> Option<(String, Map)> {
    let reply = match from_canonical(bytes) {
        Ok(v) => v,
        Err(r) => {
            found.add("interface", format!("{label}: the reply is not canonical JSON: {}", r.0));
            return None;
        }
    };
    let outcome = reply.str_at(&["outcome"]).unwrap_or("").to_string();
    let Some(declared) = outcomes.iter().find(|o| o.str_at(&["outcome"]) == Some(&outcome)) else {
        found.add("interface", format!("{label}: the reply names outcome `{outcome}`, which the declaration does not"));
        return None;
    };
    let outputs = reply.get("outputs").map(Value::map).cloned().unwrap_or_default();
    let wanted = declared.get("outputs").map(Value::map).cloned().unwrap_or_default();
    for (name, d) in &wanted.0 {
        match outputs.get(name) {
            Some(v) if !holds(v, d) => found.add("interface", format!("{label}: output `{name}` does not hold what the declaration says")),
            None if d.get("required") == Some(&Value::Bool(true)) => found.add("interface", format!("{label}: required output `{name}` is missing")),
            _ => {}
        }
    }
    for name in outputs.keys().filter(|k| !wanted.contains(k)) {
        found.add("interface", format!("{label}: output `{name}` is not declared for `{outcome}`"));
    }
    Some((outcome, outputs))
}

/// The first run's reply, or the finding that stopped it.
/// How many times longer a measuring run makes each text input, and how many times over it hands
/// back each record a list gives (B1).
const SCALE: u64 = 8;

/// The request with each text input and each list `SCALE` times as long: a text's first character
/// repeated before it, and a list's items repeated in turn. A run on it mostly keeps the outcome the
/// set expects, as names, addresses and numbers stay valid.
fn lengthened(request: &[u8]) -> Result<Vec<u8>, String> {
    fn longer(v: &Value) -> Value {
        match v {
            Value::Str(t) => match t.chars().next() {
                Some(c) => Value::Str(c.to_string().repeat(t.chars().count() * (SCALE as usize - 1)) + t),
                None => Value::Str(String::new()),
            },
            Value::List(l) => Value::List((0..SCALE).flat_map(|_| l.iter().map(longer)).collect()),
            Value::Map(m) => Value::Map(Map(m.0.iter().map(|(k, v)| (k.clone(), longer(v))).collect())),
            other => other.clone(),
        }
    }
    canonical_value(&longer(&from_canonical(request).map_err(|r| r.0)?)).map_err(|r| r.0)
}

/// The outcome a reply names, or none.
fn outcome_of(reply: &[u8]) -> String {
    from_canonical(reply).ok().and_then(|r| r.str_at(&["outcome"]).map(String::from)).unwrap_or_default()
}

/// One measuring run: how it was scaled, its outcome, and the fuel, records and request bytes it
/// took. A run that gives no reply measures nothing.
fn scaled(by: &str, run: &Run, records: u64, bytes: usize) -> Option<Value> {
    match run {
        Run::Reply { fuel, bytes: reply } => Some(map(vec![("by", s(by)), ("outcome", s(&outcome_of(reply))), ("fuel", Value::Int(*fuel as i64)),
            ("records", Value::Int(records as i64)), ("bytes", Value::Int(bytes as i64))])),
        _ => None,
    }
}

/// What a run's fuel is measured against (B1): the records the store handed back, the bytes of the
/// request and of every store reply, and the measuring runs beside it. The generator works out the binding's costs from them.
fn measured(fuel: u64, records: u64, bytes: usize, reply: &[u8], scaled: Vec<Option<Value>>) -> Vec<(&'static str, Value)> {
    vec![("outcome", s(&outcome_of(reply))), ("fuel", Value::Int(fuel as i64)), ("records", Value::Int(records as i64)), ("bytes", Value::Int(bytes as i64)),
         ("scaled", Value::List(scaled.into_iter().flatten().collect()))]
}

fn replied(found: &mut Found, label: &str, run: Run, fuel: u64) -> Option<(Vec<u8>, u64)> {
    match run {
        Run::Reply { bytes, fuel } => Some((bytes, fuel)),
        Run::OutOfFuel => {
            found.add("budget", format!("{label}: the fuel ran out after {fuel} units"));
            None
        }
        Run::Trap(e) => {
            found.add("cases", format!("{label}: the component stopped with a trap: {e}"));
            None
        }
    }
}

fn check() -> Result<bool, String> {
    let a = args()?;
    let started = Instant::now();
    let snapshot = pgc_ri2_runtime::verified(&a.snapshot)?;
    let (kind, artifact_value) = artifact(&a.snapshot, &a.component)?;
    let kind = kind.unwrap_or_default();
    let side_effect = match kind.as_str() {
        "domain_capability_transform" | "platform_capability_transform" => false,
        "domain_capability_side_effect" if a.platform.is_some() && a.inputs.is_some() => true,
        "domain_capability_side_effect" => return Err(format!("{} is a side effect: give --platform and --inputs", a.component)),
        other => return Err(format!("{} is a {other}, which is no component", a.component)),
    };
    let (_, workflow) = artifact(&a.snapshot, &a.workflow)?;
    let declaration = artifact_value.get("declaration").ok_or("the component declares nothing")?;
    let realizes = declaration.str_at(&["realizes"]).ok_or("the component realizes no contract")?;
    let outcomes = declaration.get("outcomes").map(Value::list).unwrap_or(&[]);
    let steps = workflow.at(&["declaration", "steps"]).map(Value::list).unwrap_or(&[]);
    let leads = leads_to(steps, realizes);
    if leads.is_empty() {
        return Err(format!("{} has no step for {realizes}", a.workflow));
    }

    let host = Host::default();
    let bytes = read_file(&a.module)?;
    let module_digest = digest(&bytes);
    let component = host.load(&bytes).map_err(|e| format!("{}: {e}", a.module.display()))?;
    let planted = match &a.planted {
        Some((file, wasm)) => {
            let bytes = read_file(wasm)?;
            Some((read_json(file)?, digest(&bytes), host.load(&bytes).map_err(|e| format!("{}: {e}", wasm.display()))?))
        }
        None => None,
    };
    let mut serves = String::new();
    let platform = match &a.platform {
        Some((identity, wasm)) => {
            let bytes = read_file(wasm)?;
            let (_, pbcs) = artifact(&a.snapshot, identity)?;
            // The platform execution runtime binding names the component behind the capability (D41).
            // Its identity carries the capability's name, and its `capability` field must agree.
            let perb = identity.replacen("::PBCS_", "::PERB_", 1);
            let (_, binding) = artifact(&a.snapshot, &perb)?;
            if binding.str_at(&["declaration", "capability"]) != Some(identity.as_str()) {
                return Err(format!("{perb} binds {}, not {identity}", binding.str_at(&["declaration", "capability"]).unwrap_or("nothing")));
            }
            let bound = binding.str_at(&["declaration", "component", "digest"]).unwrap_or("").to_string();
            serves = pbcs.str_at(&["declaration", "serves"]).unwrap_or("").to_string();
            Some((digest(&bytes), host.load(&bytes).map_err(|e| format!("{}: {e}", wasm.display()))?, identity.clone(), bound))
        }
        None => None,
    };

    let mut found = Found::default();
    let allowed: Vec<String> = match declaration.get("imports") {
        Some(Value::Str(x)) if x == "none" => Vec::new(),
        Some(v) => v.strs().iter().map(|w| format!("pgc.{w}")).collect(),
        None => Vec::new(),
    };
    let mut modules: Vec<(&str, &Component)> = vec![("the component", &component)];
    if let Some((_, d, c)) = &planted {
        modules.push(("the planted component", c));
        if *d == module_digest {
            found.add("identity", "the planted component is the component itself".into());
        }
    }
    for (name, c) in &modules {
        for v in c.interface() {
            found.add("interface", format!("{name} {v}"));
        }
        for i in c.imports().into_iter().filter(|i| !allowed.contains(i)) {
            found.add("imports", format!("{name} imports {i}, which the declaration does not name"));
        }
    }
    if let Some((d, p, identity, bound)) = &platform {
        for v in p.interface() {
            found.add("interface", format!("the platform's component {v}"));
        }
        if d != bound {
            found.add("identity", format!("the platform's component is {d}, and {identity} binds {bound}"));
        }
    }

    let deterministic = declaration.str_at(&["determinism"]) == Some("deterministic");
    let mut captured = Vec::new();
    let (ran, of) = if side_effect && serves == "store_records" {
        let (platform_digest, platform, _, _) = platform.as_ref().expect("a side effect has a platform component");
        store_sets(&a, &host, &component, platform, platform_digest, &module_digest, outcomes, deterministic, &mut found, &mut captured)?
    } else if side_effect && serves == "keyed_hash" {
        let (platform_digest, platform, _, _) = platform.as_ref().expect("a side effect has a platform component");
        keyed_sets(&a, &host, &component, platform, platform_digest, &module_digest, outcomes, deterministic, &mut found, &mut captured)?
    } else if side_effect && declaration.str_at(&["effect", "reaches"]) == Some("mail_server") {
        let (platform_digest, platform, _, _) = platform.as_ref().expect("a side effect has a platform component");
        mail_sets::run(&a, &host, &component, platform, platform_digest, &serves, &module_digest, outcomes, &mut found, &mut captured)?
    } else if side_effect {
        let (platform_digest, platform, _, _) = platform.as_ref().expect("a side effect has a platform component");
        let sets = read_json(a.inputs.as_ref().expect("a side effect has input sets"))?;
        if sets.str_at(&["component"]) != Some(a.component.as_str()) {
            return Err(format!("the input sets are for {}, not {}", sets.str_at(&["component"]).unwrap_or("nothing"), a.component));
        }
        let sets = sets.get("input_sets").map(Value::list).unwrap_or(&[]).to_vec();
        for set in &sets {
            let name = set.str_at(&["name"]).unwrap_or("an input set").to_string();
            let request = canonical_value(set.get("inputs").unwrap_or(&Value::Map(Map::default()))).map_err(|r| format!("{name}: {}", r.0))?;
            let refuses = set.str_at(&["place"]) == Some("refuses");
            let once = |request: &[u8]| -> Result<(Run, (Vec<u8>, Vec<u8>)), String> {
                let dir = scratch()?;
                let place = dir.join("place");
                let effects = Effects { platform: platform.clone(), serves: serves.clone(), log: dir.join("intents_and_receipts"), target: Target::File(place.clone()), target_refuses: refuses };
                let run = host.run_effect(&component, request, a.fuel, &effects);
                let stores = (read_file(&effects.log).unwrap_or_default(), read_file(&place).unwrap_or_default());
                let _ = std::fs::remove_dir_all(&dir);
                Ok((run, stores))
            };
            let runs = vec![once(&request)?, once(&request)?];
            let long = lengthened(&request)?;
            let by_bytes = scaled("bytes", &once(&long)?.0, 0, long.len());
            let mut runs = runs;
            let (second, second_stores) = runs.pop().unwrap();
            let (first, first_stores) = runs.pop().unwrap();
            let Some((reply, fuel)) = replied(&mut found, &name, first, a.fuel) else { continue };
            if deterministic && (!matches!(&second, Run::Reply { bytes, .. } if *bytes == reply) || second_stores != first_stores) {
                found.add("determinism", format!("{name}: a second run gave different bytes or wrote different lines"));
            }
            captured.push(map(vec![
                ("input_set", s(&name)),
                ("module", s(&module_digest)),
                ("platform", s(platform_digest)),
                ("request", s(&digest(&request))),
                ("reply", s(&digest(&reply))),
                ("log", s(&digest(&first_stores.0))),
                ("place", s(&digest(&first_stores.1))),
            ].into_iter().chain(measured(fuel, 0, request.len(), &reply, vec![by_bytes])).collect()));
            let Some((outcome, _)) = judge_reply(&mut found, &name, &reply, outcomes) else { continue };
            let expected = set.str_at(&["expect"]).unwrap_or("");
            if outcome != expected {
                found.add("cases", format!("{name}: expects `{expected}`, the component gave `{outcome}`"));
            }
            let entry = from_canonical(&request).map_err(|r| r.0)?;
            let (log, place) = (lines(&first_stores.0), lines(&first_stores.1));
            let intent_ok = log.first().and_then(|l| l.as_ref()).is_some_and(|l| l.str_at(&["record"]) == Some("intent") && l.get("entry") == Some(&entry));
            let receipt = log.get(1).and_then(|l| l.as_ref()).filter(|l| l.str_at(&["record"]) == Some("receipt") && l.get("intent") == Some(&Value::Int(1)));
            if log.len() != 2 || !intent_ok || receipt.is_none() {
                found.add("cases", format!("{name}: the log does not hold one intent for the entry and its receipt"));
                continue;
            }
            let mutated = receipt.and_then(|r| r.str_at(&["outcome"])) == Some("mutated");
            let held = place.len() == 1 && place[0].as_ref().is_some_and(|l| l.get("entry") == Some(&entry) && l.get("intent") == Some(&Value::Int(1)));
            if mutated != held || (mutated && place.len() != 1) || (!mutated && !place.is_empty()) {
                found.add("cases", format!("{name}: the receipt says {}, and the place holds {} lines", if mutated { "mutated" } else { "not mutated" }, place.len()));
            }
            println!("{name}: {outcome}, receipt {}, {fuel} fuel", if mutated { "mutated" } else { "not_mutated" });
        }
        let n = sets.len();
        (captured.len(), n)
    } else {
        let cases = read_json(&a.cases)?;
        // a case reaches the transform when it runs the transform's workflow and no rule stops it
        let reached: Vec<Value> = cases.get("run_cases").map(Value::list).unwrap_or(&[]).iter()
            .filter(|c| c.get("stops_at").is_none() && c.str_at(&["workflow"]) == Some(a.workflow.as_str())).cloned().collect();
        let mut ran = 0;
        for case in &reached {
            let number = match case.get("case") { Some(Value::Int(n)) => *n, _ => return Err("a run case without a number".into()) };
            let label = format!("case {number}");
            let expect = case.get("expect").ok_or_else(|| format!("{label} expects nothing"))?;
            let (request, comp, used) = if case.str_at(&["runs_against"]) == Some("a planted defect") {
                match &planted {
                    Some((p, d, c)) if p.get("case") == Some(&Value::Int(number)) => {
                        (p.get("request").cloned().unwrap_or(Value::Map(Map::default())), c, d.clone())
                    }
                    _ => {
                        found.add("cases", format!("{label} runs against a planted defect, and no planted component for it was given"));
                        continue;
                    }
                }
            } else {
                (case.get("request").cloned().unwrap_or(Value::Map(Map::default())), &component, module_digest.clone())
            };
            let request = canonical_value(&request).map_err(|r| format!("{label}: {}", r.0))?;
            ran += 1;
            let first = host.run(comp, &request, a.fuel);
            let second = host.run(comp, &request, a.fuel);
            let long = lengthened(&request)?;
            let by_bytes = scaled("bytes", &host.run(comp, &long, a.fuel), 0, long.len());
            let Some((reply, fuel)) = replied(&mut found, &label, first, a.fuel) else { continue };
            if deterministic && !matches!(&second, Run::Reply { bytes, .. } if *bytes == reply) {
                found.add("determinism", format!("{label}: a second run gave different bytes"));
            }
            captured.push(map(vec![
                ("case", Value::Int(number)),
                ("module", s(&used)),
                ("request", s(&digest(&request))),
                ("reply", s(&digest(&reply))),
            ].into_iter().chain(measured(fuel, 0, request.len(), &reply, vec![by_bytes])).collect()));
            let Some((outcome, outputs)) = judge_reply(&mut found, &label, &reply, outcomes) else { continue };
            let ends = leads.iter().find(|(o, _)| *o == outcome).map(|(_, e)| e.clone()).unwrap_or_default();
            let expected = expect.str_at(&["outcome"]).unwrap_or("");
            if !ends.iter().any(|e| e == expected) {
                found.add("cases", format!("{label}: expects `{expected}`; outcome `{outcome}` leads to {}", ends.join(", ")));
            }
            if let Some(gives) = expect.get("gives") {
                if !outputs.0.iter().any(|(_, v)| v == gives) {
                    found.add("cases", format!("{label}: no output equals what the case gives"));
                }
            }
            println!("{label}: {outcome} → {expected}, {fuel} fuel");
        }
        (ran, reached.len())
    };

    let passed = found.0.is_empty();
    // each run's detail is a captured input, held in its own file and named by its digest (3e §5.3)
    std::fs::create_dir_all(&a.evidence).map_err(|e| e.to_string())?;
    let captured = captured.into_iter().map(|detail| {
        let bytes = canonical(&map(vec![("captured_input", detail)])).map_err(|r| r.0)?;
        let id = digest(&bytes);
        std::fs::write(a.evidence.join(format!("{id}.json")), &bytes).map_err(|e| e.to_string())?;
        Ok(s(&id))
    }).collect::<Result<Vec<Value>, String>>()?;
    let authority = |v: &Value| s(v.str_at(&["envelope", "governance", "authority"]).unwrap_or(""));
    let results = CHECKS.iter().map(|c| {
        let v: Vec<Value> = found.0.iter().filter(|(k, _)| k == c).map(|(_, d)| s(d)).collect();
        map(vec![("rule", s(c)), ("result", s(if v.is_empty() { "holds" } else { "violated" })), ("violations", Value::List(v))])
    }).collect();
    let record = map(vec![
        ("determinative", map(vec![
            ("record_type", s("component_check")),
            ("consequence", s(if passed { "admitted" } else { "refused_by_rule" })),
            ("governing_ref", s(&a.component)),
            ("subject_ref", s(&module_digest)),
            ("input_ref", s(&snapshot.identity)),
            ("closure", Value::List(vec![
                map(vec![("element", s(&a.component)), ("authority", authority(&artifact_value))]),
                map(vec![("element", s(&a.workflow)), ("authority", authority(&workflow))]),
            ])),
            ("rules_supplied", Value::List(CHECKS.iter().map(|c| s(c)).collect())),
            ("results", Value::List(results)),
            ("resulting_state", s(if passed { "bindable" } else { "not_bindable" })),
            ("captured_inputs", Value::List(captured)),
        ])),
        ("observational", map(vec![
            ("occurred_at", s(&now_utc())),
            ("duration", s(&format!("{}ms", started.elapsed().as_millis()))),
            ("node", s("local")),
            ("recorder", s("component_checks")),
        ])),
    ]);
    let bytes = canonical(&record).map_err(|r| r.0)?;
    let id = digest(&bytes);
    std::fs::create_dir_all(&a.evidence).map_err(|e| e.to_string())?;
    std::fs::write(a.evidence.join(format!("{id}.json")), &bytes).map_err(|e| e.to_string())?;

    for (check, detail) in &found.0 {
        println!("{check}: {detail}");
    }
    let what = if side_effect { "input sets" } else { "cases that reach it" };
    println!("{}: {} of {} checks hold; {ran} of {of} {what} ran",
        a.component, CHECKS.iter().filter(|c| !found.0.iter().any(|(k, _)| k == *c)).count(), CHECKS.len());
    if let Some((d, _, identity, _)) = &platform {
        println!("platform component {d} ({identity})");
    }
    println!("component {module_digest}: {}", if passed { "passed, bindable" } else { "failed, not bindable" });
    println!("record {id}");
    Ok(passed)
}

/// Run a store side effect's input sets, each twice on a fresh scratch store that holds the set's
/// `store`, in the scope a run gives the set's `caller`. Gives how many sets ran, of how many.
#[allow(clippy::too_many_arguments)]
/// Run a keyed-hash side effect on each input set, twice, through the platform's keyed-hash component
/// with the stand-in secret (C14). Each run must give the outcome, and the outputs, its set expects.
/// No reply may hold the secret.
#[allow(clippy::too_many_arguments)]
fn keyed_sets(a: &Args, host: &Host, component: &Component, platform: &Component, platform_digest: &str, module_digest: &str,
    outcomes: &[Value], deterministic: bool, found: &mut Found, captured: &mut Vec<Value>) -> Result<(usize, usize), String> {
    let sets = read_json(a.inputs.as_ref().expect("a side effect has input sets"))?;
    if sets.str_at(&["component"]) != Some(a.component.as_str()) {
        return Err(format!("the input sets are for {}, not {}", sets.str_at(&["component"]).unwrap_or("nothing"), a.component));
    }
    let sets = sets.get("input_sets").map(Value::list).unwrap_or(&[]).to_vec();
    let keyed = Keyed { platform: platform.clone(), secret: Rc::new(secret_from_hex(STAND_IN_SECRET)?) };
    let mut ran = 0;
    for set in &sets {
        let name = set.str_at(&["name"]).unwrap_or("an input set").to_string();
        let request = canonical_value(set.get("inputs").unwrap_or(&Value::Map(Map::default()))).map_err(|r| format!("{name}: {}", r.0))?;
        let first = host.run_with_secret(component, &request, a.fuel, &keyed);
        let second = host.run_with_secret(component, &request, a.fuel, &keyed);
        let long = lengthened(&request)?;
        let by_bytes = scaled("bytes", &host.run_with_secret(component, &long, a.fuel, &keyed), 0, long.len());
        let Some((reply, fuel)) = replied(found, &name, first, a.fuel) else { continue };
        ran += 1;
        if deterministic && !matches!(&second, Run::Reply { bytes, .. } if *bytes == reply) {
            found.add("determinism", format!("{name}: a second run gave different bytes"));
        }
        if String::from_utf8_lossy(&reply).contains(STAND_IN_SECRET) {
            found.add("cases", format!("{name}: the reply holds the secret"));
        }
        captured.push(map(vec![
            ("input_set", s(&name)),
            ("module", s(module_digest)),
            ("platform", s(platform_digest)),
            ("request", s(&digest(&request))),
            ("reply", s(&digest(&reply))),
        ].into_iter().chain(measured(fuel, 0, request.len(), &reply, vec![by_bytes])).collect()));
        let Some((outcome, outputs)) = judge_reply(found, &name, &reply, outcomes) else { continue };
        let expected = set.str_at(&["expect"]).unwrap_or("");
        if outcome != expected {
            found.add("cases", format!("{name}: expects `{expected}`, the component gave `{outcome}`"));
        }
        if let Some(want) = set.get("outputs") {
            if canonical_value(want).ok() != canonical_value(&Value::Map(outputs)).ok() {
                found.add("cases", format!("{name}: the outputs differ from the ones the set expects"));
            }
        }
        println!("{name}: {outcome}, {fuel} fuel");
    }
    Ok((ran, sets.len()))
}

fn store_sets(a: &Args, host: &Host, component: &Component, platform: &Component, platform_digest: &str, module_digest: &str,
    outcomes: &[Value], deterministic: bool, found: &mut Found, captured: &mut Vec<Value>) -> Result<(usize, usize), String> {
    let snap = Snapshot::open(&a.snapshot)?;
    let sets = read_json(a.inputs.as_ref().expect("a side effect has input sets"))?;
    if sets.str_at(&["component"]) != Some(a.component.as_str()) {
        return Err(format!("the input sets are for {}, not {}", sets.str_at(&["component"]).unwrap_or("nothing"), a.component));
    }
    let sets = sets.get("input_sets").map(Value::list).unwrap_or(&[]).to_vec();
    let declared = |o: &str| outcomes.iter().any(|d| d.str_at(&["outcome"]) == Some(o));
    let mut ran = 0;
    for set in &sets {
        let name = set.str_at(&["name"]).unwrap_or("an input set").to_string();
        let caller = set.str_at(&["caller"]).ok_or_else(|| format!("{name}: names no caller"))?;
        let request = canonical_value(set.get("inputs").unwrap_or(&Value::Map(Map::default()))).map_err(|r| format!("{name}: {}", r.0))?;
        let before = match set.get("store") {
            Some(v) => Some(canonical_value(v).map_err(|r| format!("{name}: {}", r.0))?),
            None => None,
        };
        let after = canonical_value(set.get("after").ok_or_else(|| format!("{name}: names no store after"))?).map_err(|r| format!("{name}: {}", r.0))?;
        // one run on a fresh store; `repeat` hands back each listed record that many times (B1)
        let once = |request: &[u8], repeat: u64, stretch: u64| -> Result<(Run, Vec<u8>, u64, u64), String> {
            let dir = scratch()?;
            let path = dir.join("records.json");
            if let Some(b) = &before {
                pgc_ri2_runtime::records::RecordStore::begin(&path, b)?;
            }
            let scope = Rc::new(RefCell::new(scope_for(&snap, &a.workflow, path.clone(), caller, Some(secret_from_hex(STAND_IN_SECRET)?))?));
            scope.borrow_mut().repeat = repeat;
            scope.borrow_mut().stretch = stretch;
            let records: Rc<RefCell<dyn Records>> = scope.clone();
            let handed = Rc::new(std::cell::Cell::new(0));
            let run = host.run_with_store(component, request, a.fuel, &Door { platform: platform.clone(), records, per_record: 0, per_byte: 0, ceiling: a.fuel, handed: handed.clone() });
            if let Run::Reply { bytes, .. } = &run {
                if from_canonical(bytes).ok().and_then(|r| r.str_at(&["outcome"]).map(String::from)).is_some_and(|o| declared(&o)) && scope.borrow().check().is_ok() {
                    scope.borrow_mut().store.commit()?;
                }
            }
            let returned = scope.borrow().returned();
            let stored = std::fs::read(&path).unwrap_or_default();
            let _ = std::fs::remove_dir_all(&dir);
            Ok((run, stored, returned, handed.get()))
        };
        // a run's bytes are its request's and every store reply's (B1)
        let (first, first_store, returned, handed) = once(&request, 1, 1)?;
        let (second, second_store, _, _) = once(&request, 1, 1)?;
        let (wide, _, wide_records, wide_handed) = once(&request, SCALE, 1)?;
        let long = lengthened(&request)?;
        let (longer, _, long_records, long_handed) = once(&long, 1, 1)?;
        let (fuller, _, full_records, full_handed) = once(&request, 1, SCALE)?;
        let by = vec![scaled("records", &wide, wide_records, request.len() + wide_handed as usize),
                      scaled("bytes", &longer, long_records, long.len() + long_handed as usize),
                      scaled("bytes", &fuller, full_records, request.len() + full_handed as usize)];
        let Some((reply, fuel)) = replied(found, &name, first, a.fuel) else { continue };
        ran += 1;
        if deterministic && (!matches!(&second, Run::Reply { bytes, .. } if *bytes == reply) || second_store != first_store) {
            found.add("determinism", format!("{name}: a second run gave different bytes or left a different store"));
        }
        captured.push(map(vec![
            ("input_set", s(&name)),
            ("module", s(module_digest)),
            ("platform", s(platform_digest)),
            ("request", s(&digest(&request))),
            ("store", s(&digest(before.as_deref().unwrap_or_default()))),
            ("reply", s(&digest(&reply))),
            ("after", s(&digest(&first_store))),
        ].into_iter().chain(measured(fuel, returned, request.len() + handed as usize, &reply, by)).collect()));
        let Some((outcome, outputs)) = judge_reply(found, &name, &reply, outcomes) else { continue };
        let expected = set.str_at(&["expect"]).unwrap_or("");
        if outcome != expected {
            found.add("cases", format!("{name}: expects `{expected}`, the component gave `{outcome}`"));
        }
        if let Some(want) = set.get("outputs") {
            if canonical_value(want).ok() != canonical_value(&Value::Map(outputs)).ok() {
                found.add("cases", format!("{name}: the outputs differ from the ones the set expects"));
            }
        }
        if first_store != after {
            found.add("cases", format!("{name}: the store after the run differs from the one the set expects: {}", String::from_utf8_lossy(&first_store)));
        }
        println!("{name}: {outcome}, {fuel} fuel");
    }
    Ok((ran, sets.len()))
}

/// The current time in UTC, as `YYYY-MM-DDTHH:MM:SSZ`. An observational field, so nothing reads it.
fn now_utc() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3_600, rem % 3_600 / 60, rem % 60)
}
