//! `check-component`: the component checks (D20). It runs one component against its declaration,
//! read from a sealed snapshot, and against the domain's run cases that reach it. It writes one
//! record, named by its digest, and construction binds the component only when a passing record
//! names its digest.
//!
//! The six checks:
//!
//! | Check | Holds when |
//! |---|---|
//! | interface | The module exports the core-module interface (D22), and every reply is canonical JSON with a declared outcome and that outcome's declared outputs |
//! | imports | The module imports only what its declaration names. `none` allows nothing |
//! | budget | Every run replies before its fuel runs out |
//! | determinism | A deterministic component gives identical bytes when run twice on one request |
//! | cases | Every case the component reaches replies with an outcome that leads, through the workflow, to the case's outcome, and gives what the case gives |
//! | identity | The record names the module by its digest, and a planted module differs from it |
//!
//! A case reaches the component when no rule stops it first (`stops_at` is empty). The runtime
//! checks what a case shows at the interaction boundary.

mod json;

use pgc_ri2_host::{Component, Host, Run};
use pgc_ri2_snapshot_format::{accept, canonical, digest, from_canonical, Map, Value};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const USAGE: &str = "usage: check-component <snapshot> <workflow> <component> <module.wasm> <cases.json> \
--fuel <units> --evidence <dir> [--planted <planted.json> <planted.wasm>]";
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
    let a: Vec<String> = std::env::args().skip(1).collect();
    let (mut fuel, mut evidence, mut planted, mut plain) = (None, None, None, Vec::new());
    let mut i = 0;
    while i < a.len() {
        match a[i].as_str() {
            "--fuel" => {
                fuel = Some(a.get(i + 1).ok_or(USAGE)?.parse::<u64>().map_err(|e| format!("--fuel: {e}"))?);
                i += 2;
            }
            "--evidence" => {
                evidence = Some(PathBuf::from(a.get(i + 1).ok_or(USAGE)?));
                i += 2;
            }
            "--planted" => {
                planted = Some((PathBuf::from(a.get(i + 1).ok_or(USAGE)?), PathBuf::from(a.get(i + 2).ok_or(USAGE)?)));
                i += 3;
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
        _ => false,
    };
    match declared.str_at(&["holds"]) {
        Some("list") => value.as_list().is_some_and(|l| l.iter().all(|v| one(v, declared.str_at(&["of"])))),
        kind => one(value, kind),
    }
}

struct Finding {
    check: &'static str,
    detail: String,
}

fn check() -> Result<bool, String> {
    let a = args()?;
    let started = Instant::now();
    let snapshot = accept::check(&a.snapshot)?;
    let (kind, transform) = artifact(&a.snapshot, &a.component)?;
    if kind.as_deref() != Some("domain_capability_transform") && kind.as_deref() != Some("platform_capability_transform") {
        return Err(format!("{} is a {}; the host runs transforms only, and side effects wait for their host functions",
            a.component, kind.unwrap_or_default()));
    }
    let (_, workflow) = artifact(&a.snapshot, &a.workflow)?;
    let declaration = transform.get("declaration").ok_or("the component declares nothing")?;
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

    let mut found: Vec<Finding> = Vec::new();
    let mut add = |check: &'static str, detail: String| found.push(Finding { check, detail });

    let allowed: Vec<&str> = match declaration.get("imports") {
        Some(Value::Str(s)) if s == "none" => Vec::new(),
        Some(v) => v.strs(),
        None => Vec::new(),
    };
    let mut modules: Vec<(&str, &Component)> = vec![("the module", &component)];
    if let Some((_, d, c)) = &planted {
        modules.push(("the planted module", c));
        if *d == module_digest {
            add("identity", "the planted module is the module itself".into());
        }
    }
    for (name, c) in &modules {
        for v in c.interface() {
            add("interface", format!("{name} {v}"));
        }
        for i in c.imports().into_iter().filter(|i| !allowed.contains(&i.as_str())) {
            add("imports", format!("{name} imports {i}, which the declaration does not name"));
        }
    }

    let cases = read_json(&a.cases)?;
    let deterministic = declaration.str_at(&["determinism"]) == Some("deterministic");
    let mut captured = Vec::new();
    let mut ran = 0;
    let reached: Vec<&Value> = cases.get("run_cases").map(Value::list).unwrap_or(&[]).iter()
        .filter(|c| c.get("stops_at").is_none()).collect();
    for case in &reached {
        let number = match case.get("case") { Some(Value::Int(n)) => *n, _ => return Err("a run case without a number".into()) };
        let expect = case.get("expect").ok_or_else(|| format!("case {number} expects nothing"))?;
        let (request, comp, used) = if case.str_at(&["runs_against"]) == Some("a planted defect") {
            match &planted {
                Some((p, d, c)) if p.get("case") == Some(&Value::Int(number)) => {
                    (p.get("request").cloned().unwrap_or(Value::Map(Map::default())), c, d.clone())
                }
                _ => {
                    add("cases", format!("case {number} runs against a planted defect, and no planted module for it was given"));
                    continue;
                }
            }
        } else {
            (case.get("request").cloned().unwrap_or(Value::Map(Map::default())), &component, module_digest.clone())
        };
        let request = canonical(&request).map_err(|r| format!("case {number}: {}", r.0))?;
        ran += 1;
        let first = host.run(comp, &request, a.fuel);
        let second = host.run(comp, &request, a.fuel);
        let (reply, fuel) = match first {
            Run::Reply { bytes, fuel } => (bytes, fuel),
            Run::OutOfFuel => {
                add("budget", format!("case {number}: the fuel ran out after {} units", a.fuel));
                continue;
            }
            Run::Trap(e) => {
                add("cases", format!("case {number}: the component stopped with a trap: {e}"));
                continue;
            }
        };
        if deterministic && !matches!(&second, Run::Reply { bytes, .. } if *bytes == reply) {
            add("determinism", format!("case {number}: a second run gave different bytes"));
        }
        let mut entry = Map::default();
        entry.insert("case".into(), Value::Int(number));
        entry.insert("module".into(), Value::Str(used));
        entry.insert("request".into(), Value::Str(digest(&request)));
        entry.insert("reply".into(), Value::Str(digest(&reply)));
        entry.insert("fuel".into(), Value::Int(fuel as i64));
        captured.push(Value::Map(entry));

        let reply = match from_canonical(&reply) {
            Ok(v) => v,
            Err(r) => {
                add("interface", format!("case {number}: the reply is not canonical JSON: {}", r.0));
                continue;
            }
        };
        let outcome = reply.str_at(&["outcome"]).unwrap_or("");
        let Some(declared) = outcomes.iter().find(|o| o.str_at(&["outcome"]) == Some(outcome)) else {
            add("interface", format!("case {number}: the reply names outcome `{outcome}`, which the declaration does not"));
            continue;
        };
        let outputs = reply.get("outputs").map(Value::map).cloned().unwrap_or_default();
        let wanted = declared.get("outputs").map(Value::map).cloned().unwrap_or_default();
        for (name, d) in &wanted.0 {
            match outputs.get(name) {
                Some(v) if !holds(v, d) => add("interface", format!("case {number}: output `{name}` does not hold what the declaration says")),
                None if d.get("required") == Some(&Value::Bool(true)) => add("interface", format!("case {number}: required output `{name}` is missing")),
                _ => {}
            }
        }
        for name in outputs.keys().filter(|k| !wanted.contains(k)) {
            add("interface", format!("case {number}: output `{name}` is not declared for `{outcome}`"));
        }
        let ends = leads.iter().find(|(o, _)| o == outcome).map(|(_, e)| e.clone()).unwrap_or_default();
        let expected = expect.str_at(&["outcome"]).unwrap_or("");
        if !ends.iter().any(|e| e == expected) {
            add("cases", format!("case {number}: expects `{expected}`; outcome `{outcome}` leads to {}", ends.join(", ")));
        }
        if let Some(gives) = expect.get("gives") {
            if !outputs.0.iter().any(|(_, v)| v == gives) {
                add("cases", format!("case {number}: no output equals what the case gives"));
            }
        }
        println!("case {number}: {outcome} → {expected}, {fuel} fuel");
    }

    let passed = found.is_empty();
    let s = |x: &str| Value::Str(x.to_string());
    let map = |pairs: Vec<(&str, Value)>| {
        let mut m = Map::default();
        for (k, v) in pairs {
            m.insert(k.to_string(), v);
        }
        Value::Map(m)
    };
    let authority = |v: &Value| s(v.str_at(&["envelope", "governance", "authority"]).unwrap_or(""));
    let results = CHECKS.iter().map(|c| {
        let v: Vec<Value> = found.iter().filter(|f| f.check == *c).map(|f| s(&f.detail)).collect();
        map(vec![("rule", s(c)), ("result", s(if v.is_empty() { "holds" } else { "violated" })), ("violations", Value::List(v))])
    }).collect();
    let record = map(vec![
        ("determinative", map(vec![
            ("record_type", s("conformance")),
            ("consequence", s(if passed { "passed" } else { "failed" })),
            ("governing_ref", s(&a.component)),
            ("subject_ref", s(&module_digest)),
            ("input_ref", s(&snapshot.identity)),
            ("closure", Value::List(vec![
                map(vec![("element", s(&a.component)), ("authority", authority(&transform))]),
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

    for f in &found {
        println!("{}: {}", f.check, f.detail);
    }
    println!("{}: {} of {} checks hold; {ran} of {} cases that reach it ran",
        a.component, CHECKS.iter().filter(|c| !found.iter().any(|f| f.check == **c)).count(), CHECKS.len(), reached.len());
    println!("module {module_digest}: {}", if passed { "passed, bindable" } else { "failed, not bindable" });
    println!("record {id}");
    Ok(passed)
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
