//! The RI-2 runtime. It runs one request through a sealed snapshot's execution plan (D21, D25). The
//! plan holds every operation, workflow, step, input, handler and route as integer addresses, and
//! the runtime dispatches by address. It reads names only at the edges, through the addresses
//! projection: the request's field names, a module's canonical JSON, a rule's text, the debug log
//! and the record.
//!
//! - **Every input the intent declares is present.** An entry the person leaves empty arrives as
//!   empty text.
//! - **The authorization runs first,** when the operation's plan entry names one.
//! - **A check step** evaluates the domain constitution's rules the plan lists, in the shared
//!   condition language.
//! - **A component step** runs the module the plan names, loaded from the module store by digest.
//!   A step whose component has no module is a refusal: its binding did not resolve (`3d` §6).
//! - **A side effect** reaches the world only through the platform's effect module (D23). The log
//!   lives at `<state>/platform/intents_and_receipts`, and the bound place at
//!   `<state>/<namespace>/<place>`.
//!
//! Before any run, the runtime reconciles every intent that has no receipt. Each run writes two
//! lines to the platform debug log (D18), which is never evidence, and one execution record.

use pgc_ri2_conditions::{eval, from_value, parse, text_of, truth, Ctx, Env, V};
use pgc_ri2_host::{Component, Effects, Host, Run};
use pgc_ri2_snapshot_format::{accept, canonical, canonical_value, digest, from_canonical, Map, Value};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub struct Snapshot {
    pub identity: String,
    /// The profile the snapshot claims.
    pub claimed: String,
    artifacts: HashMap<String, Value>,
    plan: Value,
    names: HashMap<i64, String>,
    words: HashMap<String, i64>,
}

/// An operation the plan serves, and the inputs a person enters for it.
pub struct Operation {
    pub operation: String,
    /// Each input, with how the ingress describes it.
    pub inputs: Vec<(String, String)>,
}

/// Where a run reads modules and keeps state.
pub struct Places {
    pub modules: PathBuf,
    pub state: PathBuf,
}

/// One step of a run's path.
pub struct Step {
    pub contract: String,
    pub component: Option<String>,
    pub module: Option<String>,
    pub outcome: String,
    pub fuel: u64,
    pub outputs: Map,
}

/// What a run gave.
pub struct Ran {
    pub operation: String,
    pub outcome: String,
    pub result_class: String,
    /// The rule that refused the request, if one did.
    pub refused_by: Option<String>,
    pub says: Option<String>,
    pub rules: Vec<(String, bool)>,
    pub path: Vec<Step>,
    pub workflow: String,
    pub request_digest: String,
}

fn int(v: Option<&Value>) -> i64 {
    if let Some(Value::Int(n)) = v { *n } else { 0 }
}

impl Snapshot {
    /// Read a snapshot after acceptance checks 1 to 5, with its addresses and its execution plan.
    pub fn open(dir: &Path) -> Result<Snapshot, String> {
        let checked = accept::check(dir)?;
        let artifacts = accept::artifacts(dir)?.into_iter().collect();
        let projection = |name: &str| -> Result<Value, String> {
            let leaf = accept::leaf(dir, name).map_err(|e| format!("{e}; the claimed profile must select the {name} projection (D21)"))?;
            from_canonical(&leaf.bytes).map_err(|r| format!("{name}: {}", r.0))
        };
        let plan = projection("execution_plan")?;
        let mut names = HashMap::new();
        let mut words = HashMap::new();
        for row in projection("addresses")?.list() {
            let (a, n) = (int(row.get("address")), row.str_at(&["name"]).unwrap_or("").to_string());
            if row.str_at(&["range"]) == Some("word") {
                words.insert(n.clone(), a);
            }
            names.insert(a, n);
        }
        Ok(Snapshot { identity: checked.identity, claimed: checked.claimed, artifacts, plan, names, words })
    }

    fn name(&self, a: i64) -> Result<&str, String> {
        self.names.get(&a).map(String::as_str).ok_or_else(|| format!("the plan names address {a}, which the addresses projection lacks"))
    }

    fn artifact(&self, a: i64) -> Result<&Value, String> {
        let n = self.name(a)?;
        self.artifacts.get(n).ok_or_else(|| format!("the snapshot holds no {n}"))
    }

    /// Each operation the plan serves, with each input its intent declares and how the ingress
    /// describes it, for the interaction boundary.
    pub fn operations(&self) -> Vec<Operation> {
        let mut out = Vec::new();
        for o in self.plan.get("operations").map(Value::list).unwrap_or(&[]) {
            let (Ok(operation), Some(w)) = (self.name(int(o.get("operation"))), self.workflows().iter().find(|w| int(w.get("workflow")) == int(o.get("workflow")))) else { continue };
            let ingress = self.artifact(int(o.get("ingress"))).ok();
            let inputs = w.get("inputs").map(Value::list).unwrap_or(&[]).iter().filter_map(|i| self.name(int(Some(i))).ok()).map(|name| {
                let hint = ingress.and_then(|g| g.at(&["declaration", "normalization"])).map(Value::list).unwrap_or(&[]).iter()
                    .find(|n| n.str_at(&["input"]) == Some(name)).and_then(|n| n.str_at(&["from"])).unwrap_or("").to_string();
                (name.to_string(), hint)
            }).collect();
            out.push(Operation { operation: operation.to_string(), inputs });
        }
        out
    }

    fn workflows(&self) -> &[Value] {
        self.plan.get("workflows").map(Value::list).unwrap_or(&[])
    }
}

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

fn map(pairs: Vec<(&str, Value)>) -> Value {
    let mut m = Map::default();
    for (k, v) in pairs {
        m.insert(k.to_string(), v);
    }
    Value::Map(m)
}

/// Evaluate one rule's expression with these names bound. A fault is an error, never a pass.
fn holds(expr: &str, names: Vec<(String, V)>) -> Result<bool, String> {
    let node = parse(expr).map_err(|e| format!("{expr}: {e}"))?;
    let ctx = Ctx::new(names, V::Map(Rc::new(Vec::new())));
    truth(eval(&node, &Rc::new(Env::Nil), &ctx)?)
}

/// Evaluate a `says` expression to its text.
fn said(expr: &str) -> Option<String> {
    parse(expr).and_then(|n| eval(&n, &Rc::new(Env::Nil), &Ctx::new(Vec::new(), V::Map(Rc::new(Vec::new()))))).ok().map(|v| text_of(&v))
}

/// Load a module from the store by its digest, and refuse bytes whose digest differs.
fn module(host: &Host, store: &Path, digest_named: &str) -> Result<Component, String> {
    let path = store.join(format!("{digest_named}.wasm"));
    let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    if digest(&bytes) != digest_named {
        return Err(format!("{} holds a module whose digest is {}", path.display(), digest(&bytes)));
    }
    host.load(&bytes)
}

fn now_ms() -> String {
    let d = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let (secs, ms) = (d.as_secs() as i64, d.subsec_millis());
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{ms:03}Z", rem / 3_600, rem % 3_600 / 60, rem % 60)
}

/// The platform's debug log (D18): append one line, and keep only the newest lines it declares.
fn debug_line(snap: &Snapshot, state: &Path, line: &str) -> Result<(), String> {
    let keeps = snap.artifacts.values().find(|v| v.str_at(&["envelope", "kind"]) == Some("debug_log"))
        .map(|v| int(v.at(&["declaration", "kept", "keeps_lines"])) as usize).filter(|n| *n > 0);
    let Some(keeps) = keeps else { return Ok(()) };
    let path = state.join("platform").join("debug_log");
    std::fs::create_dir_all(path.parent().unwrap()).map_err(|e| e.to_string())?;
    let mut lines: Vec<String> = std::fs::read_to_string(&path).unwrap_or_default().lines().map(String::from).collect();
    lines.push(line.to_string());
    let start = lines.len().saturating_sub(keeps);
    std::fs::write(&path, lines[start..].join("\n") + "\n").map_err(|e| e.to_string())
}

/// Every place a step of the plan writes to, under `state`.
fn places(snap: &Snapshot, state: &Path) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    for w in snap.workflows() {
        let ns = snap.name(int(w.get("workflow")))?.split("::").next().unwrap_or("").to_string();
        for step in w.get("steps").map(Value::list).unwrap_or(&[]) {
            let place = int(step.at(&["handler", "place"]));
            if place != 0 {
                out.push(state.join(&ns).join(snap.name(place)?));
            }
        }
    }
    Ok(out)
}

/// Write a receipt for every intent the log holds without one. The intent's entry is `mutated`
/// when a place the plan writes to holds a line that carries the intent's id, and `not_mutated`
/// otherwise. Gives the intents it reconciled.
pub fn reconcile(snap: &Snapshot, state: &Path) -> Result<Vec<i64>, String> {
    let log = state.join("platform").join("intents_and_receipts");
    let lines: Vec<Value> = std::fs::read_to_string(&log).unwrap_or_default().lines()
        .map(|l| from_canonical(l.as_bytes()).map_err(|r| format!("{}: {}", log.display(), r.0))).collect::<Result<_, _>>()?;
    let receipted: Vec<i64> = lines.iter().filter(|l| l.str_at(&["record"]) == Some("receipt")).map(|l| int(l.get("intent"))).collect();
    let held: Vec<i64> = places(snap, state)?.iter().flat_map(|p| std::fs::read_to_string(p).unwrap_or_default().lines().map(String::from).collect::<Vec<_>>())
        .filter_map(|l| from_canonical(l.as_bytes()).ok()).map(|v| int(v.get("intent"))).collect();
    let mut done = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        let id = (i + 1) as i64;
        if l.str_at(&["record"]) == Some("intent") && !receipted.contains(&id) {
            let outcome = if held.contains(&id) { "mutated" } else { "not_mutated" };
            let receipt = canonical(&map(vec![("intent", Value::Int(id)), ("outcome", s(outcome)), ("reconciled", Value::Bool(true)), ("record", s("receipt"))])).map_err(|r| r.0)?;
            let mut f = std::fs::OpenOptions::new().append(true).open(&log).map_err(|e| e.to_string())?;
            f.write_all(&receipt).and_then(|_| f.write_all(b"\n")).map_err(|e| e.to_string())?;
            done.push(id);
        }
    }
    Ok(done)
}

/// Run one request through the plan. `overrides` replaces the module of a component, for a planted
/// defect.
#[allow(clippy::too_many_arguments)]
pub fn run(snap: &Snapshot, host: &Host, places_at: &Places, public: &str, caller: &str, request: &Map, fuel: u64, overrides: &HashMap<String, Component>) -> Result<Ran, String> {
    // the edge: the public name becomes its address
    let op = *snap.words.get(public).ok_or_else(|| format!("the plan serves no operation {public}"))?;
    let entry = snap.plan.get("operations").map(Value::list).unwrap_or(&[]).iter().find(|o| int(o.get("operation")) == op)
        .ok_or_else(|| format!("the plan serves no operation {public}"))?;
    let wf_addr = int(entry.get("workflow"));
    let workflow = snap.workflows().iter().find(|w| int(w.get("workflow")) == wf_addr).ok_or_else(|| format!("no workflow serves {public}"))?;
    let ns = snap.name(wf_addr)?.split("::").next().unwrap_or("").to_string();
    let class_of = |outcome: i64| workflow.get("classes").map(Value::list).unwrap_or(&[]).iter()
        .find(|c| int(c.get("outcome")) == outcome).map(|c| snap.name(int(c.get("class"))).unwrap_or("").to_string()).unwrap_or_default();

    let mut request = request.clone();
    for w in workflow.get("inputs").map(Value::list).unwrap_or(&[]) {
        let name = snap.name(int(Some(w)))?.to_string();
        if request.get(&name).is_none() {
            request.insert(name, Value::Str(String::new()));
        }
    }
    let request_digest = digest(&canonical_value(&Value::Map(request.clone())).map_err(|r| r.0)?);
    let mut ran = Ran { operation: public.into(), outcome: String::new(), result_class: String::new(), refused_by: None, says: None,
        rules: Vec::new(), path: Vec::new(), workflow: snap.name(wf_addr)?.to_string(), request_digest };

    // the authorization, before the entries
    let auth = int(entry.get("authorization"));
    if auth != 0 {
        let ingress = snap.artifact(auth)?;
        let rule = format!("{}#authorization", snap.name(auth)?);
        let actor = V::Map(Rc::new(vec![("name".into(), V::Str(caller.into()))]));
        let ok = holds(ingress.str_at(&["declaration", "authorization", "when"]).unwrap_or("false"), vec![("actor".into(), actor)]).map_err(|e| format!("{rule}: {e}"))?;
        ran.rules.push((rule.clone(), ok));
        if !ok {
            ran.outcome = "refused".into();
            ran.result_class = snap.words.get("refused").map(|a| class_of(*a)).unwrap_or_default();
            ran.refused_by = Some(rule);
            ran.says = ingress.str_at(&["declaration", "authorization", "refuses_with"]).map(String::from);
            return Ok(ran);
        }
    }

    let steps = workflow.get("steps").map(Value::list).unwrap_or(&[]);
    let mut results: HashMap<i64, Map> = HashMap::new();
    let mut at = int(workflow.get("first"));
    for _ in 0..=steps.len() {
        let step = steps.iter().find(|s| int(s.get("contract")) == at).ok_or_else(|| format!("the plan has no step for address {at}"))?;
        let contract_name = snap.name(at)?.to_string();
        let mut inputs = Map::default();
        for i in step.get("inputs").map(Value::list).unwrap_or(&[]) {
            let (name, from, field) = (snap.name(int(i.get("input")))?, int(i.get("from")), snap.name(int(i.get("field")))?);
            let value = if from == 0 { request.get(field).cloned() } else { results.get(&from).and_then(|m| m.get(field)).cloned() };
            if let Some(v) = value {
                inputs.insert(name.to_string(), v);
            }
        }
        let handler = step.get("handler").ok_or("a step without a handler")?;
        let (outcome, outputs, mut record) = if let Some(rules) = handler.get("check") {
            let mut outcome = "passed".to_string();
            for r in rules.list() {
                let constitution = snap.artifact(int(r.get("constitution")))?;
                let condition = snap.name(int(r.get("condition")))?;
                let cond = constitution.at(&["declaration", "conditions"]).map(Value::list).unwrap_or(&[]).iter()
                    .find(|c| c.str_at(&["condition"]) == Some(condition)).ok_or_else(|| format!("no condition {condition}"))?;
                let row = constitution.at(&["declaration", "enforcement"]).map(Value::list).unwrap_or(&[]).iter()
                    .find(|x| x.str_at(&["refuses_when"]) == Some(condition)).and_then(|x| x.str_at(&["requirement"])).unwrap_or(condition);
                let rule = format!("{}#{row}", snap.name(int(r.get("constitution")))?);
                let names = inputs.0.iter().map(|(k, v)| (k.clone(), from_value(v))).collect();
                let ok = holds(cond.str_at(&["check"]).unwrap_or("false"), names).map_err(|e| format!("{rule}: {e}"))?;
                ran.rules.push((rule.clone(), ok));
                if !ok && outcome == "passed" {
                    outcome = "refused".into();
                    ran.refused_by = Some(rule);
                    ran.says = said(cond.str_at(&["says"]).unwrap_or("''"));
                }
            }
            let outputs = if outcome == "passed" { inputs.clone() } else { Map::default() };
            (outcome, outputs, Step { contract: contract_name.clone(), component: None, module: None, outcome: String::new(), fuel: 0, outputs: Map::default() })
        } else {
            let component_addr = int(handler.get("component"));
            if component_addr == 0 {
                return Err(format!("no component realizes {contract_name}"));
            }
            let component = snap.name(component_addr)?.to_string();
            let bound = handler.str_at(&["module"]).unwrap_or("").to_string();
            if bound.is_empty() && !overrides.contains_key(&component) {
                return Err(format!("{component} has no runtime binding, so the plan names no module for it (3d §6)"));
            }
            let module_now = match overrides.get(&component) {
                Some(c) => c.clone(),
                None => module(host, &places_at.modules, &bound)?,
            };
            let request_bytes = canonical_value(&Value::Map(inputs.clone())).map_err(|r| r.0)?;
            let run = match handler.get("effect") {
                Some(effect) => {
                    let effects = Effects {
                        platform: module(host, &places_at.modules, effect.str_at(&["module"]).unwrap_or(""))?,
                        log: places_at.state.join("platform").join("intents_and_receipts"),
                        target: places_at.state.join(&ns).join(snap.name(int(handler.get("place")))?),
                        target_refuses: false,
                    };
                    for p in [&effects.log, &effects.target] {
                        std::fs::create_dir_all(p.parent().unwrap()).map_err(|e| e.to_string())?;
                    }
                    host.run_effect(&module_now, &request_bytes, fuel, &effects)
                }
                None => host.run(&module_now, &request_bytes, fuel),
            };
            let (bytes, used) = match run {
                Run::Reply { bytes, fuel } => (bytes, fuel),
                Run::OutOfFuel => return Err(format!("{component} ran out of fuel")),
                Run::Trap(e) => return Err(format!("{component} stopped with a trap: {e}")),
            };
            let reply = from_canonical(&bytes).map_err(|r| format!("{component}: {}", r.0))?;
            let outcome = reply.str_at(&["outcome"]).unwrap_or("").to_string();
            let outputs = reply.get("outputs").map(Value::map).cloned().unwrap_or_default();
            let shown = if overrides.contains_key(&component) { format!("planted, in place of {bound}") } else { bound };
            (outcome, outputs, Step { contract: contract_name.clone(), component: Some(component), module: Some(shown), outcome: String::new(), fuel: used, outputs: Map::default() })
        };
        // the edge: the outcome a handler names becomes its address, and routing is by address
        let routed = snap.words.get(&outcome).and_then(|o| step.get("on").map(Value::list).unwrap_or(&[]).iter().find(|r| int(r.get("outcome")) == *o))
            .ok_or_else(|| format!("{contract_name} gave outcome {outcome}, which its step does not route"))?;
        record.outcome = outcome;
        record.outputs = outputs.clone();
        ran.path.push(record);
        results.insert(at, outputs);
        let end = int(routed.get("end"));
        if end != 0 {
            ran.outcome = snap.name(end)?.to_string();
            ran.result_class = class_of(end);
            return Ok(ran);
        }
        at = int(routed.get("next"));
    }
    Err("the workflow did not end".into())
}

/// Run one request end to end: debug log, the run, and its execution record. Gives the run and
/// the record's identity.
#[allow(clippy::too_many_arguments)]
pub fn serve(snap: &Snapshot, host: &Host, places_at: &Places, evidence: &Path, public: &str, caller: &str, request: &Map, fuel: u64, overrides: &HashMap<String, Component>) -> Result<(Ran, String), String> {
    let started = Instant::now();
    debug_line(snap, &places_at.state, &format!("{} run_start {public}", now_ms()))?;
    let ran = run(snap, host, places_at, public, caller, request, fuel, overrides);
    match &ran {
        Ok(r) => debug_line(snap, &places_at.state, &format!("{} run_end {public} {} {}", now_ms(), r.outcome, r.result_class))?,
        Err(e) => debug_line(snap, &places_at.state, &format!("{} run_end {public} error {e}", now_ms()))?,
    }
    let ran = ran?;
    let results = ran.rules.iter().map(|(rule, ok)| map(vec![("rule", s(rule)), ("result", s(if *ok { "holds" } else { "violated" })), ("violations", Value::List(Vec::new()))])).collect();
    let path = ran.path.iter().map(|p| {
        let mut m = vec![("contract", s(&p.contract)), ("outcome", s(&p.outcome))];
        if let (Some(c), Some(d)) = (&p.component, &p.module) {
            m.push(("component", s(c)));
            m.push(("module", s(d)));
            m.push(("fuel", Value::Int(p.fuel as i64)));
        }
        map(m)
    }).collect();
    let record = map(vec![
        ("determinative", map(vec![
            ("record_type", s("execution")),
            ("consequence", s(&ran.result_class)),
            ("governing_ref", s(&ran.workflow)),
            ("subject_ref", s(&ran.request_digest)),
            ("input_ref", s(&snap.identity)),
            ("closure", Value::List(Vec::new())),
            ("rules_supplied", Value::List(ran.rules.iter().map(|(r, _)| s(r)).collect())),
            ("results", Value::List(results)),
            ("resulting_state", s(&ran.outcome)),
            ("captured_inputs", Value::List(Vec::new())),
            ("path", Value::List(path)),
        ])),
        ("observational", map(vec![
            ("occurred_at", s(&now_ms())),
            ("duration", s(&format!("{}ms", started.elapsed().as_millis()))),
            ("node", s("local")),
            ("recorder", s("runtime")),
        ])),
    ]);
    let bytes = canonical(&record).map_err(|r| r.0)?;
    let id = digest(&bytes);
    std::fs::create_dir_all(evidence).map_err(|e| e.to_string())?;
    std::fs::write(evidence.join(format!("{id}.json")), &bytes).map_err(|e| e.to_string())?;
    Ok((ran, id))
}
