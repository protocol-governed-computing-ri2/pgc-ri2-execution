//! The RI-2 runtime (step 9a). It runs one request through a sealed snapshot, by name: the
//! ingress's authorization, then the workflow's steps, each with the inputs its step declares
//! (EX-7, D24), each routed by its outcome to the next step or to the workflow's end. A later step
//! (9b, D21) replaces the names with the snapshot's tokenized plan.
//!
//! - **Every input the intent declares is present.** An entry the person leaves empty arrives as
//!   empty text.
//! - **A check step** (a contract that `blocks: [check]`) evaluates the domain constitution's rules
//!   for the operation, in the shared condition language.
//! - **A component step** runs the transform or side effect that realizes the contract, with the
//!   module its runtime binding names, loaded from the module store by digest.
//! - **A side effect** reaches the world only through the platform (D23). Its host function
//!   `pgc.<name>` is the platform capability `platform::PBCS_<NAME>_V0`, whose binding names the
//!   effect module. The log lives at `<state>/platform/intents_and_receipts`, and the bound place at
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
    artifacts: HashMap<String, Value>,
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

impl Snapshot {
    /// Read a snapshot after acceptance checks 1 to 5.
    pub fn open(dir: &Path) -> Result<Snapshot, String> {
        let checked = accept::check(dir)?;
        let artifacts = accept::artifacts(dir)?.into_iter().collect();
        Ok(Snapshot { identity: checked.identity, artifacts })
    }

    fn get(&self, identity: &str) -> Result<&Value, String> {
        self.artifacts.get(identity).ok_or_else(|| format!("the snapshot holds no {identity}"))
    }

    /// Every artifact of `kind`, in identity order.
    fn of_kind(&self, kind: &str) -> Vec<(&String, &Value)> {
        let mut found: Vec<_> = self.artifacts.iter().filter(|(_, v)| v.str_at(&["envelope", "kind"]) == Some(kind)).collect();
        found.sort_by(|a, b| a.0.cmp(b.0));
        found
    }

    /// The one artifact of `kind` whose declaration field `field` equals `value`.
    fn one(&self, kind: &str, field: &str, value: &str) -> Result<(&String, &Value), String> {
        let found: Vec<_> = self.of_kind(kind).into_iter().filter(|(_, v)| v.str_at(&["declaration", field]) == Some(value)).collect();
        match found.as_slice() {
            [one] => Ok(*one),
            _ => Err(format!("the snapshot holds {} {kind} artifacts whose {field} is {value}, and the runtime needs exactly one", found.len())),
        }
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
    let keeps = snap.of_kind("debug_log").first().and_then(|(_, v)| v.at(&["declaration", "kept", "keeps_lines"]))
        .and_then(|v| if let Value::Int(n) = v { Some(*n as usize) } else { None });
    let Some(keeps) = keeps else { return Ok(()) };
    let path = state.join("platform").join("debug_log");
    std::fs::create_dir_all(path.parent().unwrap()).map_err(|e| e.to_string())?;
    let mut lines: Vec<String> = std::fs::read_to_string(&path).unwrap_or_default().lines().map(String::from).collect();
    lines.push(line.to_string());
    let start = lines.len().saturating_sub(keeps);
    std::fs::write(&path, lines[start..].join("\n") + "\n").map_err(|e| e.to_string())
}

/// The bound places of every runtime binding the snapshot holds, by namespace.
fn places(snap: &Snapshot, state: &Path) -> Vec<PathBuf> {
    snap.of_kind("runtime_binding").iter().filter_map(|(id, v)| {
        let ns = id.split("::").next()?;
        Some(state.join(ns).join(v.str_at(&["declaration", "place"])?))
    }).collect()
}

/// Write a receipt for every intent the log holds without one. The intent's entry is `mutated`
/// when a bound place holds a line that carries the intent's id, and `not_mutated` otherwise.
/// Gives the intents it reconciled.
pub fn reconcile(snap: &Snapshot, state: &Path) -> Result<Vec<i64>, String> {
    let log = state.join("platform").join("intents_and_receipts");
    let lines: Vec<Value> = std::fs::read_to_string(&log).unwrap_or_default().lines()
        .map(|l| from_canonical(l.as_bytes()).map_err(|r| format!("{}: {}", log.display(), r.0))).collect::<Result<_, _>>()?;
    let receipted: Vec<i64> = lines.iter().filter(|l| l.str_at(&["record"]) == Some("receipt"))
        .filter_map(|l| if let Some(Value::Int(n)) = l.get("intent") { Some(*n) } else { None }).collect();
    let held: Vec<i64> = places(snap, state).iter().flat_map(|p| std::fs::read_to_string(p).unwrap_or_default().lines().map(String::from).collect::<Vec<_>>())
        .filter_map(|l| from_canonical(l.as_bytes()).ok()).filter_map(|v| if let Some(Value::Int(n)) = v.get("intent") { Some(*n) } else { None }).collect();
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

/// Run one request. `overrides` replaces the bound module of a component, for a planted defect.
#[allow(clippy::too_many_arguments)]
pub fn run(snap: &Snapshot, host: &Host, places_at: &Places, public: &str, caller: &str, request: &Map, fuel: u64, overrides: &HashMap<String, Component>) -> Result<Ran, String> {
    let (ingress_id, ingress) = snap.one("transport_ingress", "operation_identity", public)?;
    let intent = ingress.str_at(&["declaration", "intent"]).ok_or("the ingress names no intent")?;
    let (_, egress) = snap.one("transport_egress", "operation_identity", public)?;
    let (workflow_id, workflow) = snap.one("workflow", "intent", intent)?;
    let operation = snap.get(intent)?.str_at(&["declaration", "operation"]).unwrap_or("").to_string();
    let ns = workflow_id.split("::").next().unwrap_or("").to_string();
    let class_of = |outcome: &str| egress.at(&["declaration", "result_classes"]).map(Value::list).unwrap_or(&[]).iter()
        .find(|c| c.str_at(&["outcome"]) == Some(outcome)).and_then(|c| c.str_at(&["result_class"])).unwrap_or("").to_string();
    // An entry the person leaves empty arrives as empty text: every input the intent declares is present.
    let mut request = request.clone();
    for name in snap.get(intent)?.at(&["declaration", "inputs"]).and_then(Value::as_map).map(|m| m.keys().map(String::from).collect::<Vec<_>>()).unwrap_or_default() {
        if request.get(&name).is_none() {
            request.insert(name, Value::Str(String::new()));
        }
    }
    let request = &request;
    let request_digest = digest(&canonical_value(&Value::Map(request.clone())).map_err(|r| r.0)?);
    let mut ran = Ran { operation: public.into(), outcome: String::new(), result_class: String::new(), refused_by: None, says: None,
        rules: Vec::new(), path: Vec::new(), workflow: workflow_id.clone(), request_digest };

    // the authorization, before the entries
    if let Some(when) = ingress.str_at(&["declaration", "authorization", "when"]) {
        let actor = V::Map(Rc::new(vec![("name".into(), V::Str(caller.into()))]));
        let rule = format!("{ingress_id}#authorization");
        let ok = holds(when, vec![("actor".into(), actor)]).map_err(|e| format!("{rule}: {e}"))?;
        ran.rules.push((rule.clone(), ok));
        if !ok {
            ran.outcome = "refused".into();
            ran.result_class = class_of("refused");
            ran.refused_by = Some(rule);
            ran.says = ingress.str_at(&["declaration", "authorization", "refuses_with"]).map(String::from);
            return Ok(ran);
        }
    }

    let steps = workflow.at(&["declaration", "steps"]).map(Value::list).unwrap_or(&[]);
    let mut results: HashMap<String, Map> = HashMap::new();
    let mut at = steps.first().and_then(|s| s.str_at(&["contract"])).ok_or("the workflow has no step")?.to_string();
    for _ in 0..=steps.len() {
        let step = steps.iter().find(|s| s.str_at(&["contract"]) == Some(at.as_str())).ok_or_else(|| format!("the workflow has no step for {at}"))?;
        let mut inputs = Map::default();
        for i in step.get("inputs").map(Value::list).unwrap_or(&[]) {
            let (name, from, field) = (i.str_at(&["input"]).unwrap_or(""), i.str_at(&["from"]).unwrap_or(""), i.str_at(&["field"]).unwrap_or(""));
            let value = if from == "request" { request.get(field).cloned() } else { results.get(from).and_then(|m| m.get(field)).cloned() };
            if let Some(v) = value {
                inputs.insert(name.to_string(), v);
            }
        }
        let contract = snap.get(&at)?;
        let checks = contract.at(&["declaration", "blocks"]).map(Value::strs).unwrap_or_default().contains(&"check");
        let (outcome, outputs, step_record) = if checks {
            let mut outcome = "passed".to_string();
            for (dpcn, c) in snap.of_kind("domain_constitution").into_iter().filter(|(id, _)| id.starts_with(&format!("{ns}::"))) {
                for cond in c.at(&["declaration", "conditions"]).map(Value::list).unwrap_or(&[]) {
                    if cond.str_at(&["over"]) != Some("request") || cond.str_at(&["operation"]) != Some(operation.as_str()) {
                        continue;
                    }
                    let name = cond.str_at(&["condition"]).unwrap_or("");
                    let row = c.at(&["declaration", "enforcement"]).map(Value::list).unwrap_or(&[]).iter()
                        .find(|r| r.str_at(&["refuses_when"]) == Some(name)).and_then(|r| r.str_at(&["requirement"])).unwrap_or(name);
                    let rule = format!("{dpcn}#{row}");
                    let names = inputs.0.iter().map(|(k, v)| (k.clone(), from_value(v))).collect();
                    let ok = holds(cond.str_at(&["check"]).unwrap_or("false"), names).map_err(|e| format!("{rule}: {e}"))?;
                    ran.rules.push((rule.clone(), ok));
                    if !ok && outcome == "passed" {
                        outcome = "refused".into();
                        ran.refused_by = Some(rule);
                        let says = cond.str_at(&["says"]).unwrap_or("''");
                        let text = parse(says).and_then(|n| eval(&n, &Rc::new(Env::Nil), &Ctx::new(Vec::new(), V::Map(Rc::new(Vec::new())))));
                        ran.says = text.ok().map(|v| text_of(&v));
                    }
                }
            }
            let outputs = if outcome == "passed" { inputs.clone() } else { Map::default() };
            (outcome, outputs, Step { contract: at.clone(), component: None, module: None, outcome: String::new(), fuel: 0, outputs: Map::default() })
        } else {
            let (component_id, component) = ["domain_capability_transform", "domain_capability_side_effect"].iter()
                .find_map(|k| snap.one(k, "realizes", &at).ok()).ok_or_else(|| format!("no component realizes {at}"))?;
            let (_, binding) = snap.one("runtime_binding", "capability", component_id)?;
            let bound = binding.str_at(&["declaration", "component", "digest"]).ok_or("the binding names no digest")?.to_string();
            let module_now = match overrides.get(component_id) {
                Some(c) => c.clone(),
                None => module(host, &places_at.modules, &bound)?,
            };
            let request_bytes = canonical_value(&Value::Map(inputs.clone())).map_err(|r| r.0)?;
            let run = if component.str_at(&["envelope", "kind"]) == Some("domain_capability_side_effect") {
                let imports = component.at(&["declaration", "imports"]).map(Value::strs).unwrap_or_default();
                let [import] = imports.as_slice() else { return Err(format!("{component_id} imports {} host functions; the runtime links one", imports.len())) };
                let pbcs = format!("platform::PBCS_{}_V0", import.to_uppercase());
                let effect_digest = snap.get(&pbcs)?.str_at(&["declaration", "binding", "component"]).ok_or("the PBCS binds no module")?.to_string();
                let place = binding.str_at(&["declaration", "place"]).ok_or("the binding names no place")?;
                let effects = Effects {
                    platform: module(host, &places_at.modules, &effect_digest)?,
                    log: places_at.state.join("platform").join("intents_and_receipts"),
                    target: places_at.state.join(&ns).join(place),
                    target_refuses: false,
                };
                for p in [&effects.log, &effects.target] {
                    std::fs::create_dir_all(p.parent().unwrap()).map_err(|e| e.to_string())?;
                }
                host.run_effect(&module_now, &request_bytes, fuel, &effects)
            } else {
                host.run(&module_now, &request_bytes, fuel)
            };
            let (bytes, used) = match run {
                Run::Reply { bytes, fuel } => (bytes, fuel),
                Run::OutOfFuel => return Err(format!("{component_id} ran out of fuel")),
                Run::Trap(e) => return Err(format!("{component_id} stopped with a trap: {e}")),
            };
            let reply = from_canonical(&bytes).map_err(|r| format!("{component_id}: {}", r.0))?;
            let outcome = reply.str_at(&["outcome"]).unwrap_or("").to_string();
            let outputs = reply.get("outputs").map(Value::map).cloned().unwrap_or_default();
            (outcome, outputs, Step { contract: at.clone(), component: Some(component_id.clone()), module: Some(if overrides.contains_key(component_id) { format!("planted, in place of {bound}") } else { bound.clone() }), outcome: String::new(), fuel: used, outputs: Map::default() })
        };
        let declared = contract.at(&["declaration", "outcomes"]).map(Value::list).unwrap_or(&[]).iter().any(|o| o.str_at(&["outcome"]) == Some(outcome.as_str()));
        if !declared {
            return Err(format!("{at} gave outcome {outcome}, which its contract does not declare"));
        }
        ran.path.push(Step { outcome: outcome.clone(), outputs: outputs.clone(), ..step_record });
        results.insert(at.clone(), outputs);
        let next = step.get("on").map(Value::list).unwrap_or(&[]).iter().find(|o| o.str_at(&["outcome"]) == Some(outcome.as_str()))
            .and_then(|o| o.get("next")).ok_or_else(|| format!("{at} routes no outcome {outcome}"))?;
        if let Some(end) = next.str_at(&["end"]) {
            ran.outcome = end.to_string();
            ran.result_class = class_of(end);
            return Ok(ran);
        }
        at = next.as_str().ok_or("a next that is neither a contract nor an end")?.to_string();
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
