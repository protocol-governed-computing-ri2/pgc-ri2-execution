//! The RI-2 runtime. It runs one request through a sealed snapshot's execution plan (D21, D25). The
//! plan holds every operation, workflow, step, input, handler and route as integer addresses, and
//! the runtime dispatches by address. It reads names only at the edges, through the addresses
//! projection: the request's field names, a component's canonical JSON, a rule's text, the debug log
//! and the record.
//!
//! - **The runtime checks the plan when it opens the snapshot.** It refuses a plan with a missing
//!   field, an address the addresses projection lacks, a route to no step, or a step no route
//!   reaches (EX-5, EX-14). After that check, every read of the plan finds what it reads.
//! - **Every input the intent declares is present.** An entry the person leaves empty arrives as
//!   empty text. The runtime refuses a request that carries a field the intent never declares.
//! - **The authorization runs first,** when the operation's plan entry names one.
//! - **The caller's account comes next,** when the ingress names an `account`. The runtime finds it
//!   by the name the caller gives, never by an identifier in the request. A caller with no account
//!   is refused, unless the ingress admits one because the operation creates the account.
//! - **Record authorization runs before any step,** when the ingress names `on_record` (G3). Each
//!   record the request names must belong to the caller's account. An unknown record gets the same
//!   refusal as another account's record.
//! - **A store side effect reaches the domain's records only through the platform's store component,**
//!   and through the run's [`records::Scope`]: the caller's records, and only the declared types and
//!   fields. The run keeps one store at `<state>/<namespace>/records.json`. It commits the store when
//!   the run ends in a declared outcome, and a refusal or a closure failure commits nothing.
//! - **A check step** evaluates the domain constitution's rules the plan lists, in the shared
//!   condition language.
//! - **A component step** runs the component the plan names, loaded from the snapshot's component leaf
//!   and checked against the digest its binding names.
//! - **A keyed-hash side effect reaches the domain's secret only through the platform's keyed-hash
//!   component** (C14). The runtime reads the secret from `<state>/platform/secrets/<namespace>.secret`, which the
//!   build writes, and hands it to the host, never to a component. A run whose domain has no secret
//!   stops with a closure failure.
//! - **A side effect** reaches the world only through the platform's doors (D23): the effect component
//!   to change it, the observing component to read it. The log lives at
//!   `<state>/platform/intents_and_receipts`. The side effect's `effect` names what its place
//!   `reaches`. A local place is the file `<state>/<namespace>/<place>`. A mail server is the mailbox
//!   its secrets file `<state>/<namespace>/<place>.secrets` declares ([`outside`]).
//! - **A run that cannot go on stops with a closure failure** (EN-9): a component that runs out of
//!   fuel where its step routes no `budget_exhausted`, a trap, an outcome its step does not route, a
//!   step with no component, or a rule that faults. The run still writes a full record (EV-3).
//!
//! **The record holds no content (C-5).** It keeps each request entry, and the caller, as a captured
//! input named by its digest, [`captured_input`], and never writes the value. A checker that knows a
//! value can match it; a reader of the record learns nothing from it (EV-18).
//!
//! Before any run, the runtime reconciles every intent that has no receipt. Each run writes two
//! lines to the platform debug log (D18), which is never evidence, and one execution record.

pub mod address;
pub mod outside;
pub mod records;

use pgc_ri2_conditions::{eval, evaluator, from_value, parse, text_of, truth, Ctx, Env, V};
use pgc_ri2_host::{secret_from_hex, Component, Door, Effects, Host, Keyed, Run, Target};
use pgc_ri2_snapshot_format::{accept, canonical, canonical_value, digest, from_canonical, signature, Map, Value};

/// The operator's public key this node trusts, from `--trust <public key file>`.
static TRUST: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Take `--trust <public key file>` out of a binary's arguments, and trust the key it holds. Each
/// binary calls it first, and parses the rest as before.
pub fn take_trust(args: Vec<String>) -> Result<Vec<String>, String> {
    let mut rest = Vec::new();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        if a == "--trust" {
            let file = it.next().ok_or("--trust needs a public key file")?;
            let key = signature::read_public(Path::new(&file))?;
            TRUST.set(key).map_err(|_| "--trust is given twice".to_string())?;
        } else {
            rest.push(a);
        }
    }
    Ok(rest)
}

/// Acceptance checks 1 to 5, and the operator's signature when the claimed profile asks for one
/// (A-7, A-15): every node verifies the signed snapshot before it runs anything from it.
pub fn verified(dir: &Path) -> Result<accept::Checked, String> {
    let checked = accept::check(dir)?;
    if signature::required(&checked.profile) {
        let trusted = TRUST.get().ok_or_else(|| format!("{} asks for a signed snapshot: give --trust <public key file>", checked.claimed))?;
        signature::verify(dir, trusted)?;
    }
    Ok(checked)
}
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// The first word address. Identities take the addresses below it (D21).
const WORDS: i64 = 100_001;

/// The outcome a step may route when its component runs out of fuel (P13).
const BUDGET_EXHAUSTED: &str = "budget_exhausted";

/// The imports a domain side effect may name, each served by one platform capability (D23, M6).
const MUTATE_EXTERNAL: &str = "mutate_external";
const OBSERVE_EXTERNAL: &str = "observe_external";
const STORE_RECORDS: &str = "store_records";
const KEYED_HASH: &str = "keyed_hash";

/// The file that holds a domain's secret, under the runtime's data folder (C14-2). The platform
/// holds it in its own folder, apart from the domain's places, so no place can share its name.
pub fn secret_path(state: &Path, namespace: &str) -> PathBuf {
    state.join("platform").join("secrets").join(format!("{namespace}.secret"))
}

pub struct Snapshot {
    pub identity: String,
    /// The folder the snapshot was accepted from. The runtime loads each component from its component
    /// leaf here, and from nowhere else (RP2).
    pub dir: PathBuf,
    /// The profile the snapshot claims.
    pub claimed: String,
    artifacts: HashMap<String, Value>,
    plan: Value,
    names: HashMap<i64, String>,
    words: HashMap<String, i64>,
}

/// An operation the plan serves, and what a person enters for it.
pub struct Operation {
    pub operation: String,
    /// Each input, with how the ingress describes it.
    pub inputs: Vec<(String, String)>,
    /// The name each actor declared in the operation's namespace is called by.
    pub actors: Vec<String>,
    /// True when the ingress finds the caller's account, so the operation acts on the caller's own
    /// records.
    pub account: bool,
    /// True when its intent declares no change, so a run of it only reads.
    pub reads_only: bool,
    /// The outcomes its workflow declares, in order.
    pub outcomes: Vec<String>,
    /// What its side effect asks an outside system, when it reaches one: `list`, `open`, `mark` or
    /// `send`.
    pub asks: Option<String>,
}

/// Where a run keeps its data. Components come only from the snapshot's component leaves.
pub struct Places {
    pub data: PathBuf,
}

/// One step of a run's path.
#[derive(Default)]
pub struct Step {
    pub contract: String,
    pub component: Option<String>,
    pub module: Option<String>,
    /// The platform effect component a side effect ran through (D23).
    pub effect_module: Option<String>,
    pub outcome: String,
    pub fuel: u64,
    pub outputs: Map,
    /// Why the run stopped at this step, for a closure failure.
    pub stopped: Option<String>,
    /// Where the run went next: the next step, `end:<outcome>`, or `stopped`.
    pub continuation: String,
}

/// The event that starts a run, and the event path its ingress takes it through (paper 05,
/// section 2.2).
pub struct Cause {
    /// The event as the trail holds it, inside its envelope.
    pub event: Value,
    /// The ingress's event path: the event, the standing policy that authorizes the run, and how
    /// each input comes from what the event carries.
    pub path: Value,
}

/// What a delivery commits beside its run (paper 04, section 7.3).
pub struct Delivery {
    pub workflow: String,
    pub event_id: String,
    pub partition: i64,
    /// The partition key: the identifier of the event's subject, or its own `event_id`.
    pub key: String,
    /// Where the cursor stands after this event, or none for an event an operator released.
    pub cursor_to: Option<i64>,
    pub attempt: i64,
    pub attempts: i64,
    /// The events the cursor passes that wait behind a parked event with the same key, as
    /// `(key, event_id)`.
    pub held: Vec<(String, String)>,
}

/// What a run gave.
pub struct Ran {
    pub operation: String,
    pub outcome: String,
    pub result_class: String,
    /// The rule that refused the request, if one did.
    pub refused_by: Option<String>,
    pub says: Option<String>,
    /// Why the run could not go on, for a closure failure (EN-9).
    pub failure: Option<String>,
    pub rules: Vec<(String, bool)>,
    pub path: Vec<Step>,
    pub workflow: String,
    /// Every artifact the run read its rules or its steps from.
    pub closure: BTreeSet<String>,
    pub request_digest: String,
    /// The request as the run read it: every declared input, an empty one as empty text.
    pub request: Map,
    /// The digest of the operation, the caller and the request together.
    pub interaction_digest: String,
    /// Each event the run announced (O-4), as `{event, carries}`, by event identity.
    pub announced: Vec<Value>,
}

fn int(v: Option<&Value>) -> i64 {
    if let Some(Value::Int(n)) = v { *n } else { 0 }
}

fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key).map(Value::list).unwrap_or(&[])
}

fn is_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Snapshot {
    /// Read a snapshot after acceptance checks 1 to 5, with its addresses and its execution plan,
    /// and check the plan.
    /// Open a snapshot to run requests: only a complete snapshot runs, one whose every member holds
    /// its policy, behavior and binding (D41). A component check reads a snapshot before its binding
    /// part exists, so it opens it with `open`.
    pub fn open_complete(dir: &Path) -> Result<Snapshot, String> {
        let snap = Snapshot::open(dir)?;
        let root = from_canonical(&std::fs::read(dir.join("root.json")).map_err(|e| e.to_string())?).map_err(|r| r.0)?;
        if !pgc_ri2_snapshot_format::complete(&root) {
            let held: Vec<String> = pgc_ri2_snapshot_format::parts_of(&root).into_iter().map(|(m, p)| format!("{m}.{p}")).collect();
            return Err(format!("the snapshot is not complete: it holds {}, and only a snapshot whose every member holds policy, behavior and binding runs", held.join(", ")));
        }
        Ok(snap)
    }

    pub fn open(dir: &Path) -> Result<Snapshot, String> {
        let checked = verified(dir)?;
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
        let snap = Snapshot { identity: checked.identity, dir: dir.to_path_buf(), claimed: checked.claimed, artifacts, plan, names, words };
        snap.check_plan().map_err(|e| format!("the execution plan does not hold: {e}"))?;
        snap.requirements_met(&Host::default())?;
        Ok(snap)
    }

    fn name(&self, a: i64) -> Result<&str, String> {
        self.names.get(&a).map(String::as_str).ok_or_else(|| format!("the plan names address {a}, which the addresses projection lacks"))
    }

    fn artifact(&self, a: i64) -> Result<&Value, String> {
        let n = self.name(a)?;
        self.artifacts.get(n).ok_or_else(|| format!("the snapshot holds no {n}"))
    }

    /// The structural check of the plan (EX-5, EX-14): every field present, every address known,
    /// every route to a step of the same workflow, and every step reached from the first.
    /// The record type an object type's records are kept under, and the field that names their owner.
    fn object_type(&self, identity: &str) -> Result<(String, Option<String>), String> {
        let a = self.artifacts.get(identity).ok_or_else(|| format!("the snapshot holds no object type {identity}"))?;
        if a.str_at(&["envelope", "kind"]) != Some("object_type") {
            return Err(format!("{identity} is not an object type"));
        }
        let object = a.str_at(&["declaration", "object"]).ok_or_else(|| format!("{identity} names no object"))?;
        Ok((object.to_string(), a.str_at(&["declaration", "object_owner"]).map(String::from)))
    }

    /// Every record type the namespace declares: its object types and its link types.
    fn record_types(&self, ns: &str) -> Result<HashMap<String, records::RecordType>, String> {
        let mut out = HashMap::new();
        let prefix = format!("{ns}::");
        for (id, a) in self.artifacts.iter().filter(|(id, _)| id.starts_with(&prefix)) {
            match a.str_at(&["envelope", "kind"]) {
                Some("object_type") => {
                    let (object, owner) = self.object_type(id)?;
                    let declared = list(a.get("declaration").unwrap_or(&Value::Int(0)), "fields");
                    let name = |f: &Value| f.str_at(&["name"]).map(String::from);
                    let fields = declared.iter().filter_map(name).collect();
                    let required = declared.iter().filter(|f| f.get("required") == Some(&Value::Bool(true))).filter_map(name).collect();
                    let unique = declared.iter().filter_map(|f| Some((name(f)?, f.str_at(&["unique_within"])?.to_string()))).collect();
                    // an identity of named fields, and how two identities compare (S1)
                    let identity = match a.at(&["declaration", "identified_by"]) {
                        Some(Value::List(l)) => l.iter().filter_map(Value::as_str).map(String::from).collect(),
                        _ => Vec::new(),
                    };
                    let loose = a.str_at(&["declaration", "same_when"]) == Some("ignoring_case_and_repeated_spaces");
                    let keyed = a.str_at(&["declaration", "identified_by"]) == Some("keyed_address");
                    let numbered = declared.iter().filter_map(|f| Some((name(f)?, f.get("numbered_within")?.list().iter().filter_map(Value::as_str).map(String::from).collect()))).collect();
                    out.insert(object, records::RecordType { fields, owner, ends: None, required, unique, identity, loose, cardinality: None, keyed, numbered });
                }
                Some("link_type") => {
                    let link = a.str_at(&["declaration", "link"]).ok_or_else(|| format!("{id} names no link"))?;
                    let end = |k: &str| a.str_at(&["declaration", k]).ok_or_else(|| format!("{id} names no {k}")).and_then(|t| self.object_type(t)).map(|(o, _)| o);
                    let (from, to) = (end("from")?, end("to")?);
                    let fields = vec![from.clone(), to.clone()];
                    let cardinality = a.str_at(&["declaration", "cardinality"]).map(String::from);
                    out.insert(link.to_string(), records::RecordType { required: fields.clone(), fields, ends: Some((from, to)), cardinality, ..Default::default() });
                }
                _ => {}
            }
        }
        Ok(out)
    }

    /// The changes a run of `workflow` may make (K2, K5), from the `affects` of its intent. An object type
    /// changes by its declared transition: one with no `from` creates a record, one that keeps its
    /// state updates it, and one into a final state removes it. A record that keeps its lifecycle in
    /// a field stays, and a transition into a final state updates it. A link type is created when the
    /// intent `adds` it, and removed when the intent `ends` it. An intent with no `affects` grants
    /// nothing, so its run only reads. A run reads each type its intent affects or `reads`, and no
    /// other (M5).
    fn grant(&self, workflow: &str) -> Result<records::Grant, String> {
        let wf = *self.ids_of(workflow).ok_or_else(|| format!("the plan holds no workflow {workflow}"))?;
        let entry = self.workflows().into_iter().find(|w| int(w.get("workflow")) == wf).ok_or_else(|| format!("the plan holds no workflow {workflow}"))?;
        let intent = format!("the intent of {workflow}");
        let declared = self.artifact(int(entry.get("workflow")))?;
        let mut grant = records::Grant::new();
        for a in declared.at(&["declaration", "intent", "affects"]).map(Value::list).unwrap_or(&[]) {
            let target = a.str_at(&["target"]).ok_or_else(|| format!("{intent} affects no target"))?;
            let t = self.artifacts.get(target).ok_or_else(|| format!("the snapshot holds no {target}"))?;
            let change = match t.str_at(&["envelope", "kind"]) {
                Some("object_type") => {
                    let to = a.str_at(&["to"]).ok_or_else(|| format!("{intent} changes {target} to no state"))?;
                    let finals = t.at(&["declaration", "lifecycle", "final"]).map(Value::list).unwrap_or(&[]);
                    let kept_in_field = t.at(&["declaration", "fields"]).map(Value::list).unwrap_or(&[])
                        .iter().any(|f| f.str_at(&["role"]) == Some("lifecycle"));
                    match a.str_at(&["from"]) {
                        None => "create",
                        Some(from) if from == to => "update",
                        Some(_) if finals.iter().any(|f| f.as_str() == Some(to)) && !kept_in_field => "remove",
                        Some(_) => "update",
                    }
                }
                Some("link_type") => match a.str_at(&["link"]) {
                    Some("adds") => "create",
                    Some("ends") => "remove",
                    _ => return Err(format!("{intent} changes the link {target}, and says neither adds nor ends")),
                },
                _ => return Err(format!("{intent} affects {target}, which is no object or link type")),
            };
            let name = t.str_at(&["declaration", "object"]).or_else(|| t.str_at(&["declaration", "link"]))
                .ok_or_else(|| format!("{target} names no record type"))?;
            grant.insert((name.to_string(), change));
            grant.insert((name.to_string(), "read"));
        }
        for r in declared.at(&["declaration", "intent", "reads"]).map(Value::list).unwrap_or(&[]) {
            let target = r.as_str().ok_or_else(|| format!("{intent} reads no identity"))?;
            let t = self.artifacts.get(target).ok_or_else(|| format!("the snapshot holds no {target}"))?;
            let name = t.str_at(&["declaration", "object"]).or_else(|| t.str_at(&["declaration", "link"]))
                .ok_or_else(|| format!("{target} names no record type"))?;
            grant.insert((name.to_string(), "read"));
        }
        Ok(grant)
    }

    /// Each event `workflow` names in `announces`, by identity, with the identifier of each record
    /// it carries, from the records the run changed. An event announces only when the run changed
    /// a record of every state it carries. An event that carries nothing announces only when the run
    /// ends in the outcome of its own name, the workflow's success (PGSpec-RI1 D-33, D-77).
    fn announced(&self, workflow: &str, outcome: &str, changed: &[Value]) -> Vec<Value> {
        let mut events: Vec<&str> = self.artifacts.get(workflow).and_then(|w| w.at(&["declaration", "announces"]))
            .map(Value::list).unwrap_or(&[]).iter().filter_map(Value::as_str).collect();
        events.sort();
        let mut out = Vec::new();
        'event: for id in events {
            let Some(a) = self.artifacts.get(id) else { continue };
            let carries_nothing = a.at(&["declaration", "carries"]).and_then(Value::as_map).is_none_or(|m| m.0.is_empty());
            let name = id.rsplit("::").next().unwrap_or(id).trim_start_matches("DBEV_").to_lowercase();
            if carries_nothing && name != outcome {
                continue;
            }
            let mut carried = Vec::new();
            for (state, _) in a.at(&["declaration", "carries"]).and_then(Value::as_map).map(|m| m.0.clone()).unwrap_or_default() {
                match changed.iter().find(|c| c.str_at(&["type"]) == Some(state.as_str())).and_then(|c| c.str_at(&["id"])) {
                    Some(record) => carried.push(map(vec![("record", s(record)), ("state", s(&state))])),
                    None => continue 'event,
                }
            }
            out.push(map(vec![("carries", Value::List(carried)), ("event", s(id))]));
        }
        out
    }

    /// The address of an identity the plan names.
    fn ids_of(&self, identity: &str) -> Option<&i64> {
        self.names.iter().find(|(a, n)| **a < WORDS && n.as_str() == identity).map(|(a, _)| a)
    }

    /// The import a platform capability serves.
    /// Each component leaf's component imports only what this host provides. The components declare what
    /// the snapshot needs of a runtime, and a runtime that lacks an import refuses the snapshot
    /// before anything runs (RP3).
    fn requirements_met(&self, host: &Host) -> Result<(), String> {
        let root = from_canonical(&std::fs::read(self.dir.join("root.json")).map_err(|e| e.to_string())?).map_err(|r| r.0)?;
        for leaf in pgc_ri2_snapshot_format::listed(&root)?.iter().filter(|l| l.str_at(&["type"]) == Some("component")) {
            let name = leaf.str_at(&["name"]).unwrap_or("");
            let bytes = pgc_ri2_snapshot_format::accept::leaf_of(&self.dir, "component", name).map_err(|e| format!("the component leaf of {name}: {e}"))?.bytes;
            unmet(name, &host.load(&bytes)?)?;
        }
        Ok(())
    }

    fn serves(&self, capability: &str) -> Option<&str> {
        self.artifacts.get(capability).and_then(|a| a.str_at(&["declaration", "serves"]))
    }

    fn check_plan(&self) -> Result<(), String> {
        let num = |v: &Value, k: &str, at: &str| -> Result<i64, String> {
            match v.get(k) {
                Some(Value::Int(n)) => Ok(*n),
                _ => Err(format!("{at} has no number {k}")),
            }
        };
        let lst = |v: &'_ Value, k: &str, at: &str| -> Result<Vec<Value>, String> {
            match v.get(k) {
                Some(Value::List(l)) => Ok(l.clone()),
                _ => Err(format!("{at} has no list {k}")),
            }
        };
        let identity = |a: i64, at: &str| -> Result<(), String> {
            if a <= 0 || a >= WORDS {
                return Err(format!("{at} names {a}, which is no identity address"));
            }
            self.artifact(a).map(|_| ()).map_err(|e| format!("{at}: {e}"))
        };
        let word = |a: i64, at: &str| -> Result<(), String> {
            if a < WORDS || self.names.get(&a).is_none_or(|n| self.words.get(n) != Some(&a)) {
                return Err(format!("{at} names {a}, which is no word address"));
            }
            Ok(())
        };
        let optional = |a: i64, at: &str| if a == 0 { Ok(()) } else { identity(a, at) };

        match self.plan.get("debug_log") {
            Some(Value::Int(0)) => {}
            Some(log @ Value::Map(_)) => {
                identity(num(log, "log", "the debug log")?, "the debug log")?;
                if num(log, "keeps", "the debug log")? <= 0 {
                    return Err("the debug log keeps no lines".into());
                }
            }
            _ => return Err("the plan names no debug log, and no 0 for none".into()),
        }

        let mut served = HashSet::new();
        for w in lst(&self.plan, "workflows", "the plan")? {
            let at = format!("workflow {}", num(&w, "workflow", "a workflow")?);
            identity(num(&w, "workflow", &at)?, &at)?;
            served.insert(num(&w, "workflow", &at)?);
            for i in lst(&w, "inputs", &at)? {
                word(int(Some(&i)), &format!("{at} input"))?;
            }
            let steps = lst(&w, "steps", &at)?;
            let contracts: HashSet<i64> = steps.iter().map(|s| int(s.get("contract"))).collect();
            if contracts.len() != steps.len() || steps.is_empty() {
                return Err(format!("{at} has no steps, or two steps for one contract"));
            }
            let first = num(&w, "first", &at)?;
            if !contracts.contains(&first) {
                return Err(format!("{at} starts at {first}, which is none of its steps"));
            }
            let mut next_of: HashMap<i64, Vec<i64>> = HashMap::new();
            for step in &steps {
                let contract = num(step, "contract", &at)?;
                let sat = format!("{at} step {contract}");
                identity(contract, &sat)?;
                for i in lst(step, "inputs", &sat)? {
                    word(num(&i, "input", &sat)?, &sat)?;
                    word(num(&i, "field", &sat)?, &sat)?;
                    let from = num(&i, "from", &sat)?;
                    if from != 0 && !contracts.contains(&from) {
                        return Err(format!("{sat} takes an input from {from}, which is none of its workflow's steps"));
                    }
                }
                let on = lst(step, "on", &sat)?;
                if on.is_empty() {
                    return Err(format!("{sat} routes no outcome"));
                }
                for r in &on {
                    word(num(r, "outcome", &sat)?, &sat)?;
                    match (r.get("next"), r.get("end")) {
                        (Some(Value::Int(n)), None) if contracts.contains(n) => next_of.entry(contract).or_default().push(*n),
                        (None, Some(Value::Int(e))) => word(*e, &sat)?,
                        _ => return Err(format!("{sat} routes an outcome to no step of its workflow and no end")),
                    }
                }
                let handler = step.get("handler").ok_or_else(|| format!("{sat} has no handler"))?;
                match (handler.get("check"), handler.get("component")) {
                    (Some(Value::List(rules)), None) => {
                        for r in rules {
                            let c = num(r, "constitution", &sat)?;
                            identity(c, &sat)?;
                            let condition = num(r, "condition", &sat)?;
                            word(condition, &sat)?;
                            let cname = self.name(condition)?;
                            let constitution = self.artifact(c)?;
                            let found = list(constitution.get("declaration").unwrap_or(&Value::Int(0)), "conditions").iter()
                                .any(|x| x.str_at(&["condition"]) == Some(cname) && x.str_at(&["check"]).is_some());
                            let row = constitution.at(&["declaration", "enforcement"]).map(Value::list).unwrap_or(&[]).iter()
                                .any(|x| x.str_at(&["refuses_when"]) == Some(cname) && x.str_at(&["requirement"]).is_some());
                            if !found || !row {
                                return Err(format!("{sat} runs {cname}, which {} states with no check or no row", self.name(c)?));
                            }
                        }
                    }
                    (None, Some(Value::Int(component))) => {
                        optional(*component, &sat)?;
                        optional(num(handler, "binding", &sat)?, &sat)?;
                        let module = handler.str_at(&["module"]).ok_or_else(|| format!("{sat} names no component, and no empty text for none"))?;
                        if !module.is_empty() && !is_digest(module) {
                            return Err(format!("{sat} names a component that is no digest"));
                        }
                        // a bound component runs on its binding's budget (B1), and an unbound one has none
                        let budget = num(handler, "budget", &sat)?;
                        if module.is_empty() != (budget == 0) || budget < 0 {
                            return Err(format!("{sat} gives its component a budget of {budget}, and a bound component needs at least one unit of fuel"));
                        }
                        if let Some(effect) = handler.get("effect") {
                            identity(num(effect, "capability", &sat)?, &sat)?;
                            if !effect.str_at(&["module"]).is_some_and(is_digest) {
                                return Err(format!("{sat} names an effect component that is no digest"));
                            }
                            // a step without its binding yet names no place
                            let place = num(handler, "place", &sat)?;
                            if place != 0 || !module.is_empty() {
                                word(place, &sat)?;
                            }
                        }
                    }
                    _ => return Err(format!("{sat} has a handler that is neither a check nor a component")),
                }
            }
            for c in lst(&w, "classes", &at)? {
                word(num(&c, "outcome", &at)?, &at)?;
                word(num(&c, "class", &at)?, &at)?;
            }
            let mut reached = HashSet::from([first]);
            let mut todo = vec![first];
            while let Some(s) = todo.pop() {
                for n in next_of.get(&s).into_iter().flatten() {
                    if reached.insert(*n) {
                        todo.push(*n);
                    }
                }
            }
            if let Some(lost) = contracts.iter().find(|c| !reached.contains(c)) {
                return Err(format!("{at} has step {lost}, which no route reaches"));
            }
        }

        for o in lst(&self.plan, "operations", "the plan")? {
            let at = "an operation";
            word(num(&o, "operation", at)?, at)?;
            let ingress = num(&o, "ingress", at)?;
            identity(ingress, at)?;
            optional(num(&o, "egress", at)?, at)?;
            let workflow = num(&o, "workflow", at)?;
            if workflow != 0 && !served.contains(&workflow) {
                return Err(format!("an operation names workflow {workflow}, which the plan does not hold"));
            }
            let auth = num(&o, "authorization", at)?;
            if auth != 0 && auth != ingress {
                return Err("an operation takes its authorization from another ingress".into());
            }
            if auth != 0 && command_path(self.artifact(auth)?).and_then(|c| c.str_at(&["authorization", "when"])).is_none() {
                return Err(format!("{} declares no authorization rule", self.name(auth)?));
            }
            if auth != 0 {
                let a = self.artifact(auth)?;
                let on = command_path(a).and_then(|c| c.at(&["authorization", "on_record"])).map(Value::list).unwrap_or(&[]);
                if let Some(account) = command_path(a).and_then(|c| c.at(&["authorization", "account"])) {
                    self.object_type(account.str_at(&["object_type"]).ok_or("an account names no object type")?)?;
                    if !matches!(account.str_at(&["if_none"]), Some("refuse" | "admit")) || account.str_at(&["field"]).is_none() {
                        return Err(format!("{} names an account with no field, or no if_none of refuse or admit", self.name(auth)?));
                    }
                }
                if !on.is_empty() {
                    if command_path(a).and_then(|c| c.at(&["authorization", "account"])).is_none() {
                        return Err(format!("{} checks records, and names no account", self.name(auth)?));
                    }
                    for r in on {
                        let t = r.str_at(&["object_type"]).ok_or("an on_record entry names no object type")?;
                        if self.object_type(t)?.1.is_none() {
                            return Err(format!("{t} declares no object_owner, so no record of it can be checked"));
                        }
                    }
                }
            }
            for a in lst(&o, "actors", at)? {
                identity(int(Some(&a)), at)?;
            }
        }
        Ok(())
    }

    /// Each operation the plan serves, with each input its intent declares and how the ingress
    /// describes it, and the actors its namespace declares, for the interaction boundary.
    pub fn operations(&self) -> Vec<Operation> {
        let mut out = Vec::new();
        for o in list(&self.plan, "operations") {
            let (Ok(operation), Some(w)) = (self.name(int(o.get("operation"))), self.workflows().iter().find(|w| int(w.get("workflow")) == int(o.get("workflow")))) else { continue };
            let ingress = self.artifact(int(o.get("ingress"))).ok();
            let inputs = list(w, "inputs").iter().filter_map(|i| self.name(int(Some(i))).ok()).map(|name| {
                let hint = ingress.and_then(command_path).and_then(|c| c.at(&["normalization"])).map(Value::list).unwrap_or(&[]).iter()
                    .find(|n| n.str_at(&["input"]) == Some(name)).and_then(|n| n.str_at(&["from"])).unwrap_or("").to_string();
                (name.to_string(), hint)
            }).collect();
            let actors = list(o, "actors").iter().filter_map(|a| self.artifact(int(Some(a))).ok())
                .filter_map(|a| a.str_at(&["declaration", "declared_as"]).map(String::from)).collect();
            let account = self.artifact(int(o.get("authorization"))).is_ok_and(|a| command_path(a).and_then(|c| c.at(&["authorization", "account"])).is_some());
            let reads_only = self.name(int(w.get("workflow"))).and_then(|wf| self.grant(wf)).is_ok_and(|g| g.iter().all(|(_, c)| *c == "read"));
            let asks = list(w, "steps").iter().find_map(|s| self.artifact(int(s.at(&["handler", "component"]))).ok()
                .and_then(|c| c.str_at(&["declaration", "effect", "asks"]).map(String::from)));
            let outcomes = self.name(int(w.get("workflow"))).ok().and_then(|wf| self.artifacts.get(wf))
                .and_then(|a| a.at(&["declaration", "outcomes"])).map(Value::list).unwrap_or(&[])
                .iter().filter_map(|o| o.as_str().map(String::from)).collect();
            out.push(Operation { operation: operation.to_string(), inputs, actors, account, reads_only, outcomes, asks });
        }
        out
    }

    /// The secrets file of the one mailbox a step of the plan reaches, under `state`, when any step
    /// reaches a mail server.
    pub fn mailbox(&self, state: &Path) -> Option<PathBuf> {
        for w in self.workflows() {
            let ns = self.name(int(w.get("workflow"))).ok()?.split("::").next().unwrap_or("").to_string();
            for step in list(w, "steps") {
                let place = int(step.at(&["handler", "place"]));
                if place != 0 && reaches(self, int(step.at(&["handler", "component"]))).ok().as_deref() == Some("mail_server") {
                    return Some(state.join(&ns).join(format!("{}.secrets", self.name(place).ok()?)));
                }
            }
        }
        None
    }

    fn workflows(&self) -> &[Value] {
        list(&self.plan, "workflows")
    }

    /// The authority an artifact names, for the record's closure.
    fn authority(&self, identity: &str) -> String {
        self.artifacts.get(identity).and_then(|a| a.str_at(&["envelope", "governance", "authority"])).unwrap_or("").to_string()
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

/// Refuse a component that imports anything this host does not provide.
fn unmet(name: &str, component: &Component) -> Result<(), String> {
    let missing: Vec<String> = component.imports().into_iter().filter(|i| !pgc_ri2_host::PROVIDES.contains(&i.as_str())).collect();
    if missing.is_empty() {
        return Ok(());
    }
    Err(format!("the snapshot requires {} of a runtime for {name}, and this runtime provides only {}", missing.join(", "), pgc_ri2_host::PROVIDES.join(", ")))
}

/// Load the component a component's leaf holds, and refuse bytes whose digest differs from the one its
/// binding names. Acceptance at `open` checked every listed leaf; this read checks the bytes again.
fn module(host: &Host, snap: &Snapshot, component: &str, digest_named: &str) -> Result<Component, String> {
    // The leaf sits in its system's folder, under the release down the snapshot's chain that first sealed it (D43, D61).
    let bytes = pgc_ri2_snapshot_format::accept::leaf_of(&snap.dir, "component", component).map_err(|_| format!("the snapshot holds no component leaf for {component}"))?.bytes;
    if digest(&bytes) != digest_named {
        return Err(format!("the component leaf of {component} holds bytes with digest {}, and its binding names {digest_named}", digest(&bytes)));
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

/// The platform's debug log (D18): append one line, and keep only the newest lines the plan names.
fn debug_line(snap: &Snapshot, state: &Path, line: &str) -> Result<(), String> {
    let Some(log) = snap.plan.get("debug_log").filter(|v| v.as_map().is_some()) else { return Ok(()) };
    let keeps = int(log.get("keeps")) as usize;
    let path = state.join("platform").join("debug_log");
    std::fs::create_dir_all(path.parent().unwrap()).map_err(|e| e.to_string())?;
    let mut lines: Vec<String> = std::fs::read_to_string(&path).unwrap_or_default().lines().map(String::from).collect();
    lines.push(line.to_string());
    let start = lines.len().saturating_sub(keeps);
    std::fs::write(&path, lines[start..].join("\n") + "\n").map_err(|e| e.to_string())
}

/// What a side effect's place reaches, as its `effect` declares it.
fn reaches(snap: &Snapshot, component: i64) -> Result<String, String> {
    let c = snap.artifact(component)?;
    c.str_at(&["declaration", "effect", "reaches"]).map(String::from)
        .ok_or_else(|| format!("{} declares no outside system its effect reaches", snap.name(component).unwrap_or("its component")))
}

/// The place a side effect is bound to: a local file, or the mailbox its secrets file declares.
fn target_of(snap: &Snapshot, state: &Path, ns: &str, component: i64, place: i64) -> Result<Target, String> {
    let name = snap.name(place)?;
    match reaches(snap, component)?.as_str() {
        "local_place" => Ok(Target::File(state.join(ns).join(name))),
        "mail_server" => {
            let mailbox = outside::Mailbox::open(&state.join(ns).join(format!("{name}.secrets")))?;
            Ok(Target::Outside(Rc::new(RefCell::new(mailbox))))
        }
        other => Err(format!("{} reaches {other}, which this runtime does not reach", snap.name(component)?)),
    }
}

/// Every place a step of the plan changes, under `state`, with what it reaches: `local_place` or
/// `mail_server`.
fn places(snap: &Snapshot, state: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let mut out = Vec::new();
    for w in snap.workflows() {
        let ns = snap.name(int(w.get("workflow")))?.split("::").next().unwrap_or("").to_string();
        for step in list(w, "steps") {
            let place = int(step.at(&["handler", "place"]));
            let capability = snap.name(int(step.at(&["handler", "effect", "capability"]))).unwrap_or("");
            if place != 0 && snap.serves(capability) == Some(MUTATE_EXTERNAL) {
                let r = reaches(snap, int(step.at(&["handler", "component"])))?;
                let at = state.join(&ns).join(snap.name(place)?);
                out.push((r.clone(), if r == "mail_server" { at.with_file_name(format!("{}.secrets", snap.name(place)?)) } else { at }));
            }
        }
    }
    Ok(out)
}

/// Write a receipt for every intent the log holds without one, and give the intents it reconciled.
///
/// - An entry for a local place is `mutated` when a place the plan writes to holds a line that
///   carries the intent's id, and `not_mutated` otherwise.
/// - An entry for a mail server asks that mailbox: a send is `mutated` when the sent folder holds
///   its message id, and a mark when the message has the state it asked for. When the mailbox cannot
///   answer now, the intent stays open for the next start.
pub fn reconcile(snap: &Snapshot, state: &Path) -> Result<Vec<i64>, String> {
    let log = state.join("platform").join("intents_and_receipts");
    let lines: Vec<Value> = std::fs::read_to_string(&log).unwrap_or_default().lines()
        .map(|l| from_canonical(l.as_bytes()).map_err(|r| format!("{}: {}", log.display(), r.0))).collect::<Result<_, _>>()?;
    let receipted: Vec<i64> = lines.iter().filter(|l| l.str_at(&["record"]) == Some("receipt")).map(|l| int(l.get("intent"))).collect();
    let all = places(snap, state)?;
    let held: Vec<i64> = all.iter().filter(|(r, _)| r == "local_place").flat_map(|(_, p)| std::fs::read_to_string(p).unwrap_or_default().lines().map(String::from).collect::<Vec<_>>())
        .filter_map(|l| from_canonical(l.as_bytes()).ok()).map(|v| int(v.get("intent"))).collect();
    let mailboxes: Vec<&PathBuf> = all.iter().filter(|(r, _)| r == "mail_server").map(|(_, p)| p).collect();
    let mut done = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        let id = (i + 1) as i64;
        if l.str_at(&["record"]) == Some("intent") && !receipted.contains(&id) {
            let entry = l.get("entry").cloned().unwrap_or(Value::Map(Map::default()));
            let outcome = if entry.get("asks").is_some() {
                let [secrets] = mailboxes.as_slice() else { continue };
                let Ok(mailbox) = outside::Mailbox::open(secrets) else { continue };
                match outside::holds(&mailbox, &entry, id) {
                    Some(true) => "mutated",
                    Some(false) => "not_mutated",
                    None => continue,
                }
            } else if held.contains(&id) {
                "mutated"
            } else {
                "not_mutated"
            };
            let receipt = canonical(&map(vec![("intent", Value::Int(id)), ("outcome", s(outcome)), ("reconciled", Value::Bool(true)), ("record", s("receipt"))])).map_err(|r| r.0)?;
            let mut f = std::fs::OpenOptions::new().append(true).open(&log).map_err(|e| e.to_string())?;
            f.write_all(&receipt).and_then(|_| f.write_all(b"\n")).map_err(|e| e.to_string())?;
            done.push(id);
        }
    }
    Ok(done)
}

/// End a run with a closure failure: the step it stopped at, and why (EN-9).
fn stop(mut ran: Ran, step: Option<Step>, why: String) -> Ran {
    if let Some(mut step) = step {
        step.stopped = Some(why.clone());
        step.continuation = "stopped".into();
        if step.outcome.is_empty() {
            step.outcome = "none".into();
        }
        ran.path.push(step);
    }
    ran.outcome = "stopped".into();
    ran.result_class = "unavailable".into();
    ran.failure = Some(why);
    ran
}

/// Run one request through the plan. `overrides` replaces the component of a component, for a planted
/// defect. The runtime refuses, with no run, only a request for an operation the plan does not
/// serve. Every other request ends in a run, a refusal or a closure failure.
#[allow(clippy::too_many_arguments)]
/// The run's scope over the domain's records, for the caller.
/// Where the platform keeps the head of a domain's chain of execution records (D52).
pub fn chain_head(state: &Path, ns: &str) -> PathBuf {
    state.join("platform").join("heads").join(format!("{ns}.head"))
}

fn open_scope(snap: &Snapshot, decl: Option<&Value>, state: &Path, workflow: &str, caller: &str) -> Result<records::Scope, String> {
    let ns = workflow.split("::").next().unwrap_or("");
    // the domain's secret, when the platform keeps one for it: a keyed address needs it (D49)
    let path = secret_path(state, ns);
    let secret = match std::fs::read_to_string(&path) {
        Ok(t) => Some(secret_from_hex(&t).map_err(|e| format!("the domain's secret at {}: {e}", path.display()))?),
        Err(_) => None,
    };
    scope_at(snap, decl, state.join(ns).join("records.json"), workflow, caller, secret)
}

/// The scope a run of `workflow` gives `caller` over the store at `path`: the same scope the
/// runtime builds, for the component checks.
pub fn scope_for(snap: &Snapshot, workflow: &str, path: PathBuf, caller: &str, secret: Option<Vec<u8>>) -> Result<records::Scope, String> {
    let wf = *snap.ids_of(workflow).ok_or_else(|| format!("the plan holds no workflow {workflow}"))?;
    let entry = list(&snap.plan, "operations").iter().find(|o| int(o.get("workflow")) == wf)
        .ok_or_else(|| format!("no operation runs {workflow}"))?;
    let auth = int(entry.get("authorization"));
    let decl = if auth != 0 { Some(snap.artifact(auth)?) } else { None };
    scope_at(snap, decl, path, workflow, caller, secret)
}

fn scope_at(snap: &Snapshot, decl: Option<&Value>, path: PathBuf, workflow: &str, caller: &str, secret: Option<Vec<u8>>) -> Result<records::Scope, String> {
    let ns = workflow.split("::").next().unwrap_or("");
    let mut store = records::RecordStore::open(path)?;
    store.secret = secret;
    let account = match decl.and_then(|d| command_path(d).and_then(|c| c.at(&["authorization", "account"]))) {
        Some(a) => {
            let (object, _) = snap.object_type(a.str_at(&["object_type"]).ok_or("the account names no object type")?)?;
            Some((object, a.str_at(&["field"]).ok_or("the account names no field")?.to_string()))
        }
        None => None,
    };
    records::Scope::new(store, snap.record_types(ns)?, account, caller, snap.grant(workflow)?)
}

/// True when the caller's account owns every record the ingress's `on_record` names. An unknown
/// record gives false, the same answer as another account's record.
fn owns_every_record(snap: &Snapshot, decl: &Value, scope: &records::Scope, request: &Map) -> Result<bool, String> {
    if scope.account_id.is_none() {
        return Ok(false);
    }
    for r in command_path(decl).and_then(|c| c.at(&["authorization", "on_record"])).map(Value::list).unwrap_or(&[]) {
        let input = r.str_at(&["input"]).ok_or("an on_record entry names no input")?;
        let (object, _) = snap.object_type(r.str_at(&["object_type"]).ok_or("an on_record entry names no object type")?)?;
        let Some(id) = request.get(input).and_then(Value::as_str) else { return Ok(false) };
        if !scope.reaches_record(&object, id) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// True when the namespace's domain profile asks for a request log. An error when it asks, and the
/// platform keeps none (C13).
fn keeps_request_log(snap: &Snapshot, ns: &str) -> Result<bool, String> {
    let prefix = format!("{ns}::");
    let asks = snap.artifacts.iter().any(|(id, a)| id.starts_with(&prefix) && a.str_at(&["envelope", "kind"]) == Some("domain_profile")
        && a.at(&["declaration", "request_log"]).is_some());
    let kept = snap.artifacts.values().any(|a| a.str_at(&["envelope", "kind"]) == Some("state_and_storage")
        && list(a.get("declaration").unwrap_or(&Value::Int(0)), "stores").iter().any(|st| st.str_at(&["store"]) == Some("request_log")));
    if asks && !kept {
        return Err(format!("{ns} asks for a request log, and the platform keeps none"));
    }
    Ok(asks)
}

/// The command path of an ingress: the one path that holds `command` (T1). It holds the public
/// name, the authorization and the normalization of the entries a caller sends.
/// The values an event carries, as the condition language reads them: each carried record by its
/// name in the event, as its `id` beside the fields the event carries with it.
fn carried(event: &Value) -> Value {
    Value::Map(Map(event.at(&["carries"]).map(Value::list).unwrap_or(&[]).iter().map(|c| {
        let mut fields = vec![("id".to_string(), s(c.str_at(&["record"]).unwrap_or("")))];
        if let Some(f) = c.get("fields") {
            fields.extend(f.map().0.iter().cloned());
        }
        (c.str_at(&["state"]).unwrap_or("").to_string(), Value::Map(Map(fields)))
    }).collect()))
}

/// The standing policy that authorizes a run an event starts (paper 04, section 5). The event path
/// names a row of its own domain's constitution, and the row must authorize the workflow's operation
/// on the event. A row with a condition holds the event to it. The decision joins the run's rules,
/// and a condition that does not hold refuses the run. An error is why the run stops: a policy it
/// cannot read, or an ingress that finds the caller's account, since a run an event starts acts for
/// no caller.
fn standing_policy(snap: &Snapshot, ran: &mut Ran, c: &Cause, intent: &Value, ingress: &str, class_of: &dyn Fn(&str) -> String) -> Result<(), String> {
    let by = c.path.get("authorized_by").ok_or("the event path names no standing policy")?;
    let (cn, req) = (by.str_at(&["constitution"]).unwrap_or(""), by.str_at(&["requirement"]).unwrap_or(""));
    let rule = format!("{cn}#{req}");
    ran.closure.insert(cn.to_string());
    let ing = snap.artifacts.get(ingress).ok_or_else(|| format!("the snapshot holds no {ingress}"))?;
    if command_path(ing).and_then(|p| p.at(&["authorization", "account"])).is_some() {
        return Err(format!("{ingress} finds the caller's account, and a run an event starts acts for no caller"));
    }
    let constitution = snap.artifacts.get(cn).ok_or_else(|| format!("{rule}: the snapshot holds no {cn}"))?;
    let row = constitution.at(&["declaration", "enforcement"]).map(Value::list).unwrap_or(&[]).iter()
        .find(|r| r.str_at(&["requirement"]) == Some(req)).ok_or_else(|| format!("{rule}: {cn} has no such row"))?;
    let event = c.path.str_at(&["event"]).unwrap_or("");
    let (op, on) = (intent.str_at(&["declaration", "intent", "operation"]), snap.artifacts.get(event).and_then(|e| e.str_at(&["declaration", "event"])));
    if op.is_none() || row.str_at(&["authorizes", "operation"]) != op || row.str_at(&["authorizes", "on_event"]) != on {
        return Err(format!("{rule} does not authorize {} on {event}", op.unwrap_or("its operation")));
    }
    let ok = match row.str_at(&["refuses_when"]) {
        None => true,
        Some(name) => {
            let cond = constitution.at(&["declaration", "conditions"]).map(Value::list).unwrap_or(&[]).iter()
                .find(|x| x.str_at(&["condition"]) == Some(name) && x.str_at(&["over"]) == Some("event"))
                .ok_or_else(|| format!("{rule}: {cn} states no condition {name} over the event"))?;
            let check = cond.str_at(&["check"]).ok_or_else(|| format!("{rule} has no check"))?;
            let ok = holds(check, vec![("event".into(), from_value(&carried(&c.event)))]).map_err(|e| format!("{rule} faulted: {e}"))?;
            if !ok {
                ran.says = cond.str_at(&["says"]).and_then(said);
            }
            ok
        }
    };
    ran.rules.push((rule.clone(), ok));
    if !ok {
        ran.outcome = "refused".into();
        ran.result_class = class_of("refused");
        ran.refused_by = Some(rule);
    }
    Ok(())
}

fn command_path(ingress: &Value) -> Option<&Value> {
    ingress.at(&["declaration", "paths"]).map(Value::list).unwrap_or(&[]).iter().find_map(|p| p.get("command"))
}

/// Each event the run announced, inside the envelope the platform declares in its evidence policy
/// (paper 04, section 4). Each carried record keeps the fields its event names, as they stand at
/// commit. A request causes the event of a run it starts, and the run correlates it. An event that
/// starts a run causes that run's event, which keeps the first event's actor and correlation.
fn envelope(snap: &Snapshot, ran: &Ran, store: &records::RecordStore, run_id: &str, at: &str, actor: &str, cause: Option<&Cause>) -> Result<Vec<Value>, String> {
    let from_cause = |key: &str| cause.and_then(|c| c.event.str_at(&[key])).map(String::from);
    let (trigger, causation, initiating, correlation) = match cause {
        Some(_) => ("event", from_cause("event_id").unwrap_or_default(), from_cause("initiating_actor_id").unwrap_or_default(),
                    from_cause("correlation_id").unwrap_or_default()),
        None => ("command", ran.interaction_digest.clone(), actor.to_string(), run_id.to_string()),
    };
    let mut out = Vec::new();
    for a in &ran.announced {
        let event = a.str_at(&["event"]).unwrap_or("").to_string();
        let declared = snap.artifacts.get(&event).ok_or_else(|| format!("the snapshot holds no {event}"))?;
        let mut carries = Vec::new();
        for c in a.at(&["carries"]).map(Value::list).unwrap_or(&[]) {
            let (record, state) = (c.str_at(&["record"]).unwrap_or(""), c.str_at(&["state"]).unwrap_or(""));
            let with: Vec<&str> = declared.at(&["declaration", "carries", state, "with"]).map(Value::list).unwrap_or(&[]).iter().filter_map(Value::as_str).collect();
            let mut item = vec![("record", s(record)), ("state", s(state))];
            if !with.is_empty() {
                let fields = store.get(state, record).ok_or_else(|| format!("{event} carries {state} {record}, which the store does not hold at commit"))?;
                let mut kept = Vec::new();
                for f in with {
                    let v = fields.get(f).cloned().ok_or_else(|| format!("{event} carries the field {f} of {state} {record}, which the record does not hold"))?;
                    kept.push((f, v));
                }
                item.push(("fields", map(kept)));
            }
            carries.push(map(item));
        }
        let carries = Value::List(carries);
        let content = digest(&canonical_value(&carries).map_err(|r| r.0)?);
        let event_id = digest(&canonical_value(&map(vec![("event", s(&event)), ("run", s(run_id))])).map_err(|r| r.0)?);
        out.push(map(vec![
            ("event_id", s(&event_id)),
            ("event", s(&event)),
            ("occurred_at", s(at)),
            ("workflow", s(&ran.workflow)),
            ("run", s(run_id)),
            ("snapshot", s(&snap.identity)),
            ("trigger", s(trigger)),
            ("causation_id", s(&causation)),
            ("initiating_actor_id", s(&initiating)),
            ("correlation_id", s(&correlation)),
            ("content_digest", s(&content)),
            ("carries", carries),
        ]));
    }
    Ok(out)
}

/// Run one request through the plan, then settle its store: a run that ends in a declared outcome
/// keeps its changes, and any other run discards them. When the domain keeps a request log and the
/// run reached the domain, one entry joins the same commit (C-5, C13). The entry names the caller's
/// account, or in a domain with no accounts the digest of the caller's name, the operation, how the run ended, each decision, the records the run changed, the
/// events the run announced, if any, and the request's digest. It holds no content.
#[allow(clippy::too_many_arguments)]
pub fn run(snap: &Snapshot, host: &Host, places_at: &Places, public: &str, caller: &str, request: &Map, fuel: u64, overrides: &HashMap<String, Component>) -> Result<Ran, String> {
    run_with(snap, host, places_at, public, caller, request, fuel, overrides, None, None)
}

/// [`run`], for a request or for an event. A run an event starts commits its delivery record and
/// its cursor with its records and its log entry, whatever its outcome (paper 04, section 7.3).
#[allow(clippy::too_many_arguments)]
fn run_with(snap: &Snapshot, host: &Host, places_at: &Places, public: &str, caller: &str, request: &Map, fuel: u64, overrides: &HashMap<String, Component>,
    cause: Option<&Cause>, delivery: Option<&Delivery>) -> Result<Ran, String> {
    let slot = RefCell::new(None);
    let mut ran = run_steps(snap, host, places_at, public, caller, request, fuel, overrides, &slot, cause)?;
    let ns = ran.workflow.split("::").next().unwrap_or("").to_string();
    let reached = !ran.path.is_empty();
    let log = match keeps_request_log(snap, &ns) {
        Ok(log) => log,
        Err(e) => return Ok(stop(ran, None, e)),
    };
    let mut scope = slot.into_inner();
    if ((reached && log) || delivery.is_some()) && scope.is_none() {
        match open_scope(snap, None, &places_at.data, &ran.workflow, caller) {
            Ok(s) => scope = Some(Rc::new(RefCell::new(s))),
            Err(e) => return Ok(stop(ran, None, format!("the request log: {e}"))),
        }
    }
    // a domain that keeps no records announces only the events that carry nothing
    let Some(scope) = scope else {
        if ran.failure.is_none() && ran.refused_by.is_none() {
            ran.announced = snap.announced(&ran.workflow, &ran.outcome, &[]);
        }
        return Ok(ran);
    };
    let mut sc = scope.borrow_mut();
    // the run's identity: its request, the domain's chain head before it, and the snapshot. A replay
    // of the run from the same state gives the same identity, and the next run a new one
    let previous = std::fs::read_to_string(chain_head(&places_at.data, &ns)).map(|t| t.trim().to_string()).ok();
    let run_id = digest(&canonical_value(&map(vec![("interaction", s(&ran.interaction_digest)), ("snapshot", s(&snap.identity))]
        .into_iter().chain(previous.map(|p| ("previous", s(&p)))).collect())).map_err(|r| r.0)?);
    // a faulty component may break a declared rule that no single command shows; the store commits
    // only when the whole store keeps every rule
    if ran.failure.is_none() && ran.refused_by.is_none() {
        if let Err(e) = sc.check() {
            ran = stop(ran, None, format!("the record store breaks a declared rule: {e}"));
        }
    }
    if ran.failure.is_some() || ran.refused_by.is_some() {
        sc.store.discard();
    } else {
        ran.announced = snap.announced(&ran.workflow, &ran.outcome, &sc.store.changes());
        // each changed record carries its State Atom envelope (paper 03, section 4.5)
        let affects: Vec<Value> = snap.artifacts.get(&ran.workflow).and_then(|w| w.at(&["declaration", "intent", "affects"]))
            .map(|l| l.list().to_vec()).unwrap_or_default();
        let state_of = |kind: &str| affects.iter()
            .find(|a| a.str_at(&["target"]).and_then(|t| t.split_once("::")).and_then(|(_, n)| n.split_once('_')).is_some_and(|(_, n)| n.eq_ignore_ascii_case(kind)))
            .and_then(|a| a.str_at(&["to"])).map(String::from);
        sc.store.stamp(&ran.workflow, &run_id, &snap.identity, state_of);
    }
    if reached && log {
        let at = now_ms();
        let actor = match &sc.account_id {
            Some(account) => account.clone(),
            None => captured_input("caller", &s(caller))?,
        };
        let enveloped = envelope(snap, &ran, &sc.store, &run_id, &at, &actor, cause)?;
        let mut entry = vec![
            ("at", s(&at)),
            ("changed", Value::List(sc.store.changes())),
            ("decisions", Value::List(ran.rules.iter().map(|(r, ok)| map(vec![("holds", Value::Bool(*ok)), ("rule", s(r))])).collect())),
            ("operation", s(public)),
            ("outcome", s(&ran.outcome)),
            ("request", s(&ran.interaction_digest)),
            ("result_class", s(&ran.result_class)),
        ];
        // the events the run announced, so the log's announcing entries are the domain's event ledger
        if !enveloped.is_empty() {
            entry.insert(0, ("announced", Value::List(enveloped)));
        }
        match (&sc.account_id, cause) {
            (Some(account), _) => entry.push(("account", s(account))),
            // a run an event starts names the event
            (None, Some(c)) => entry.push(("event", s(c.event.str_at(&["event_id"]).unwrap_or("")))),
            // a domain with no accounts names who asked by the digest its execution record captures
            (None, None) => entry.push(("caller", s(&captured_input("caller", &s(caller))?))),
        }
        sc.store.append_log(map(entry));
    }
    if let Some(d) = delivery {
        settle_delivery(&mut sc.store, d, &ran, &run_id);
    }
    if let Err(e) = sc.store.commit() {
        drop(sc);
        ran = stop(ran, None, format!("the record store did not commit: {e}"));
    }
    Ok(ran)
}

#[allow(clippy::too_many_arguments)]
fn run_steps(snap: &Snapshot, host: &Host, places_at: &Places, public: &str, caller: &str, request: &Map, fuel: u64, overrides: &HashMap<String, Component>,
    slot: &RefCell<Option<Rc<RefCell<records::Scope>>>>, cause: Option<&Cause>) -> Result<Ran, String> {
    // the edge: the public name becomes its address
    let op = *snap.words.get(public).ok_or_else(|| format!("the plan serves no operation {public}"))?;
    let entry = list(&snap.plan, "operations").iter().find(|o| int(o.get("operation")) == op)
        .ok_or_else(|| format!("the plan serves no operation {public}"))?;
    let wf_addr = int(entry.get("workflow"));
    let workflow = snap.workflows().iter().find(|w| int(w.get("workflow")) == wf_addr).ok_or_else(|| format!("no workflow serves {public}"))?;
    let ns = snap.name(wf_addr)?.split("::").next().unwrap_or("").to_string();
    let class_of = |outcome: &str| snap.words.get(outcome).and_then(|o| list(workflow, "classes").iter().find(|c| int(c.get("outcome")) == *o))
        .and_then(|c| snap.name(int(c.get("class"))).ok()).unwrap_or("").to_string();
    let ingress = snap.name(int(entry.get("ingress")))?.to_string();

    let declared: Vec<String> = list(workflow, "inputs").iter().map(|w| snap.name(int(Some(w))).map(String::from)).collect::<Result<_, _>>()?;
    // an empty entry takes the value its intent declares for it when empty (K4), and otherwise stays empty
    let intent = snap.artifact(wf_addr)?;
    let mut request = request.clone();
    for name in &declared {
        if request.get(name).is_none_or(|v| v.as_str() == Some("")) {
            let when_empty = intent.str_at(&["declaration", "intent", "inputs", name, "when_empty"]).unwrap_or("");
            request.insert(name.clone(), Value::Str(when_empty.to_string()));
        }
    }
    let request_digest = digest(&canonical_value(&Value::Map(request.clone())).map_err(|r| r.0)?);
    // a run an event starts names the event, so each delivery is its own interaction
    let interaction = map(vec![("caller", s(caller)), ("operation", s(public)), ("request", Value::Map(request.clone()))].into_iter()
        .chain(cause.map(|c| ("event", s(c.event.str_at(&["event_id"]).unwrap_or(""))))).collect());
    let interaction_digest = digest(&canonical_value(&interaction).map_err(|r| r.0)?);
    let mut ran = Ran { operation: public.into(), outcome: String::new(), result_class: String::new(), refused_by: None, says: None, failure: None,
        rules: Vec::new(), path: Vec::new(), workflow: snap.name(wf_addr)?.to_string(), closure: BTreeSet::from([ingress.clone(), snap.name(wf_addr)?.to_string()]),
        request_digest, interaction_digest, request: request.clone(), announced: Vec::new() };

    // the authorization, before the entries. A run an event starts has no caller to authorize: the
    // standing policy its event path names authorizes it instead (paper 04, section 5)
    let auth = if cause.is_some() { 0 } else { int(entry.get("authorization")) };
    if let Some(c) = cause {
        if let Err(why) = standing_policy(snap, &mut ran, c, intent, &ingress, &class_of) {
            return Ok(stop(ran, None, why));
        }
        if ran.refused_by.is_some() {
            return Ok(ran);
        }
    }
    if auth != 0 {
        let rule = format!("{ingress}#authorization");
        let decl = snap.artifact(auth)?;
        let when = command_path(decl).and_then(|c| c.str_at(&["authorization", "when"])).ok_or_else(|| format!("{ingress} declares no authorization rule"))?;
        let actor = V::Map(Rc::new(vec![("name".into(), V::Str(caller.into()))]));
        let ok = match holds(when, vec![("actor".into(), actor)]) {
            Ok(ok) => ok,
            Err(e) => return Ok(stop(ran, None, format!("{rule} faulted: {e}"))),
        };
        ran.rules.push((rule.clone(), ok));
        if !ok {
            ran.outcome = "refused".into();
            ran.result_class = class_of("refused");
            ran.refused_by = Some(rule);
            ran.says = command_path(decl).and_then(|c| c.str_at(&["authorization", "refuses_with"])).map(String::from);
            return Ok(ran);
        }
    }

    // the entries: the request carries only what the intent declares
    if let Some(extra) = request.0.iter().map(|(k, _)| k).find(|k| !declared.contains(k)) {
        let rule = format!("{ingress}#normalization");
        ran.rules.push((rule.clone(), false));
        ran.outcome = "refused".into();
        ran.result_class = class_of("refused");
        ran.refused_by = Some(rule);
        ran.says = Some(format!("The request carries {extra}, which this operation does not take."));
        return Ok(ran);
    }

    // the caller's account, found by the caller's name, never by the request; then every record the
    // request names belongs to that account (G3)
    let mut scope: Option<Rc<RefCell<records::Scope>>> = None;
    if auth != 0 {
        let decl = snap.artifact(auth)?;
        if let Some(account) = command_path(decl).and_then(|c| c.at(&["authorization", "account"])) {
            let rule = format!("{ingress}#account");
            let opened = match open_scope(snap, Some(decl), &places_at.data, &ran.workflow, caller) {
                Ok(s) => s,
                Err(e) => return Ok(stop(ran, None, format!("{rule}: {e}"))),
            };
            let ok = opened.account_id.is_some() || account.str_at(&["if_none"]) == Some("admit");
            ran.rules.push((rule.clone(), ok));
            if !ok {
                ran.outcome = "refused".into();
                ran.result_class = class_of("refused");
                ran.refused_by = Some(rule);
                ran.says = command_path(decl).and_then(|c| c.str_at(&["authorization", "refuses_with"])).map(String::from);
                return Ok(ran);
            }
            if command_path(decl).and_then(|c| c.at(&["authorization", "on_record"])).is_some() {
                let rule = format!("{ingress}#on_record");
                let ok = match owns_every_record(snap, decl, &opened, &request) {
                    Ok(ok) => ok,
                    Err(e) => return Ok(stop(ran, None, format!("{rule}: {e}"))),
                };
                ran.rules.push((rule.clone(), ok));
                if !ok {
                    ran.outcome = "refused".into();
                    ran.result_class = class_of("refused");
                    ran.refused_by = Some(rule);
                    ran.says = command_path(decl).and_then(|c| c.str_at(&["authorization", "refuses_with"])).map(String::from);
                    return Ok(ran);
                }
            }
            scope = Some(Rc::new(RefCell::new(opened)));
            *slot.borrow_mut() = scope.clone();
        }
    }

    let steps = list(workflow, "steps");
    let mut results: HashMap<i64, Map> = HashMap::new();
    let mut at = int(workflow.get("first"));
    for _ in 0..=steps.len() {
        let step = steps.iter().find(|s| int(s.get("contract")) == at).ok_or_else(|| format!("the plan has no step for address {at}"))?;
        let contract_name = snap.name(at)?.to_string();
        ran.closure.insert(contract_name.clone());
        let mut record = Step { contract: contract_name.clone(), ..Step::default() };
        let mut inputs = Map::default();
        for i in list(step, "inputs") {
            let (name, from, field) = (snap.name(int(i.get("input")))?, int(i.get("from")), snap.name(int(i.get("field")))?);
            let value = if from == 0 { request.get(field).cloned() } else { results.get(&from).and_then(|m| m.get(field)).cloned() };
            if let Some(v) = value {
                inputs.insert(name.to_string(), v);
            }
        }
        let handler = step.get("handler").ok_or("a step without a handler")?;
        let (outcome, outputs) = if let Some(rules) = handler.get("check") {
            let mut outcome = "passed".to_string();
            for r in rules.list() {
                let constitution_name = snap.name(int(r.get("constitution")))?.to_string();
                ran.closure.insert(constitution_name.clone());
                let constitution = snap.artifact(int(r.get("constitution")))?;
                let condition = snap.name(int(r.get("condition")))?;
                let cond = list(constitution.get("declaration").ok_or("a constitution without a declaration")?, "conditions").iter()
                    .find(|c| c.str_at(&["condition"]) == Some(condition)).ok_or_else(|| format!("{constitution_name} states no condition {condition}"))?;
                let row = constitution.at(&["declaration", "enforcement"]).map(Value::list).unwrap_or(&[]).iter()
                    .find(|x| x.str_at(&["refuses_when"]) == Some(condition)).and_then(|x| x.str_at(&["requirement"]))
                    .ok_or_else(|| format!("{constitution_name} has no row that refuses {condition}"))?;
                let rule = format!("{constitution_name}#{row}");
                let names = inputs.0.iter().map(|(k, v)| (k.clone(), from_value(v))).collect();
                let check = cond.str_at(&["check"]).ok_or_else(|| format!("{rule} has no check"))?;
                let ok = match holds(check, names) {
                    Ok(ok) => ok,
                    Err(e) => return Ok(stop(ran, Some(record), format!("{rule} faulted: {e}"))),
                };
                ran.rules.push((rule.clone(), ok));
                if !ok && outcome == "passed" {
                    outcome = "refused".into();
                    ran.refused_by = Some(rule);
                    ran.says = cond.str_at(&["says"]).and_then(said);
                }
            }
            let outputs = if outcome == "passed" { inputs.clone() } else { Map::default() };
            (outcome, outputs)
        } else {
            let component_addr = int(handler.get("component"));
            if component_addr == 0 {
                return Ok(stop(ran, Some(record), format!("no component realizes {contract_name}")));
            }
            let component = snap.name(component_addr)?.to_string();
            ran.closure.insert(component.clone());
            let binding = int(handler.get("binding"));
            if binding != 0 {
                ran.closure.insert(snap.name(binding)?.to_string());
            }
            record.component = Some(component.clone());
            let bound = handler.str_at(&["module"]).unwrap_or("").to_string();
            if bound.is_empty() && !overrides.contains_key(&component) {
                return Ok(stop(ran, Some(record), format!("{component} has no runtime binding, so the plan names no component for it (3d §6)")));
            }
            record.module = Some(if overrides.contains_key(&component) { format!("planted, in place of {bound}") } else { bound.clone() });
            // the step runs on its binding's budget (B1); the node's fuel is only a ceiling over it
            let budget = int(handler.get("budget")) as u64;
            if budget > fuel {
                return Ok(stop(ran, Some(record), format!("{component} has a budget of {budget} fuel, above this node's ceiling of {fuel}")));
            }
            let fuel = budget;
            let module_now = match overrides.get(&component) {
                Some(c) => c.clone(),
                None => match module(host, snap, &component, &bound) {
                    Ok(m) => m,
                    Err(e) => return Ok(stop(ran, Some(record), e)),
                },
            };
            let request_bytes = canonical_value(&Value::Map(inputs.clone())).map_err(|r| r.0)?;
            let run = match handler.get("effect") {
                Some(effect) => {
                    let capability = snap.name(int(effect.get("capability")))?.to_string();
                    ran.closure.insert(capability.clone());
                    let effect_module = effect.str_at(&["module"]).unwrap_or("").to_string();
                    record.effect_module = Some(effect_module.clone());
                    let platform = match module(host, snap, &capability, &effect_module) {
                        Ok(m) => m,
                        Err(e) => return Ok(stop(ran, Some(record), e)),
                    };
                    match snap.serves(&capability) {
                        Some(door @ (MUTATE_EXTERNAL | OBSERVE_EXTERNAL)) => {
                            let target = match target_of(snap, &places_at.data, &ns, component_addr, int(handler.get("place"))) {
                                Ok(t) => t,
                                Err(e) => return Ok(stop(ran, Some(record), e)),
                            };
                            let effects = Effects {
                                platform,
                                serves: door.to_string(),
                                log: places_at.data.join("platform").join("intents_and_receipts"),
                                target,
                                target_refuses: false,
                            };
                            std::fs::create_dir_all(places_at.data.join("platform")).map_err(|e| e.to_string())?;
                            if let Target::File(p) = &effects.target {
                                std::fs::create_dir_all(p.parent().unwrap()).map_err(|e| e.to_string())?;
                            }
                            host.run_effect(&module_now, &request_bytes, fuel, &effects)
                        }
                        Some(KEYED_HASH) => {
                            let path = secret_path(&places_at.data, &ns);
                            let secret = match std::fs::read_to_string(&path).map_err(|e| e.to_string()).and_then(|t| secret_from_hex(&t)) {
                                Ok(secret) => secret,
                                Err(e) => return Ok(stop(ran, Some(record), format!("the domain's secret at {}: {e}", path.display()))),
                            };
                            host.run_with_secret(&module_now, &request_bytes, fuel, &Keyed { platform, secret: Rc::new(secret) })
                        }
                        Some(STORE_RECORDS) => {
                            if scope.is_none() {
                                match open_scope(snap, None, &places_at.data, &ran.workflow, caller) {
                                    Ok(s) => scope = Some(Rc::new(RefCell::new(s))),
                                    Err(e) => return Ok(stop(ran, Some(record), e)),
                                }
                                *slot.borrow_mut() = scope.clone();
                            }
                            let records: Rc<RefCell<dyn pgc_ri2_host::Records>> = scope.clone().expect("the scope is open");
                            host.run_with_store(&module_now, &request_bytes, fuel, &Door { platform, records })
                        }
                        other => return Ok(stop(ran, Some(record), format!("{capability} serves {}, which this runtime links to nothing", other.unwrap_or("no import")))),
                    }
                }
                None => host.run(&module_now, &request_bytes, fuel),
            };
            match run {
                Run::Reply { bytes, fuel } => {
                    record.fuel = fuel;
                    let reply = match from_canonical(&bytes) {
                        Ok(r) => r,
                        Err(r) => return Ok(stop(ran, Some(record), format!("{component} replied with no canonical JSON: {}", r.0))),
                    };
                    (reply.str_at(&["outcome"]).unwrap_or("").to_string(), reply.get("outputs").and_then(Value::as_map).cloned().unwrap_or_default())
                }
                Run::OutOfFuel => {
                    record.fuel = fuel;
                    (BUDGET_EXHAUSTED.to_string(), Map::default())
                }
                Run::Trap(e) => return Ok(stop(ran, Some(record), format!("{component} stopped with a trap: {e}"))),
            }
        };
        // the edge: the outcome a handler names becomes its address, and routing is by address
        let routed = snap.words.get(&outcome).and_then(|o| list(step, "on").iter().find(|r| int(r.get("outcome")) == *o));
        record.outcome = outcome.clone();
        record.outputs = outputs.clone();
        let Some(routed) = routed else {
            let why = if outcome == BUDGET_EXHAUSTED {
                format!("{} ran out of fuel, and its step routes no {BUDGET_EXHAUSTED}", record.component.clone().unwrap_or_default())
            } else {
                format!("{contract_name} gave outcome {outcome}, which its step does not route")
            };
            return Ok(stop(ran, Some(record), why));
        };
        let end = int(routed.get("end"));
        record.continuation = if end != 0 { format!("end:{}", snap.name(end)?) } else { snap.name(int(routed.get("next")))?.to_string() };
        ran.path.push(record);
        results.insert(at, outputs);
        if end != 0 {
            ran.outcome = snap.name(end)?.to_string();
            ran.result_class = class_of(&ran.outcome);
            // the egress gives the sentence a person sees for this outcome, when it declares one (P-3)
            let egress = int(entry.get("egress"));
            if ran.says.is_none() && egress != 0 {
                ran.says = snap.artifact(egress)?.at(&["declaration", "result_classes"]).map(Value::list).unwrap_or(&[]).iter()
                    .find(|c| c.str_at(&["outcome"]) == Some(ran.outcome.as_str())).and_then(|c| c.str_at(&["says"])).map(String::from);
            }
            // the run ended in a declared outcome; `run` commits its writes, whole
            return Ok(ran);
        }
        at = int(routed.get("next"));
    }
    Ok(stop(ran, None, "the workflow did not end".into()))
}

/// The identity of one captured input: the digest of its name and its value. The record names the
/// input by this identity and never holds the value (C-5, EV-18).
pub fn captured_input(input: &str, value: &Value) -> Result<String, String> {
    Ok(digest(&canonical_value(&map(vec![("input", s(input)), ("value", value.clone())])).map_err(|r| r.0)?))
}

fn list_of(m: &Map, key: &str) -> Vec<Value> {
    m.get(key).map(|v| v.list().to_vec()).unwrap_or_default()
}

fn map_of(m: &Map, key: &str) -> Map {
    m.get(key).and_then(Value::as_map).cloned().unwrap_or_default()
}

/// The listener's bookkeeping for one delivery, staged in its run's own commit (paper 04, section
/// 7.3). A declared outcome, a refusal included, completes the delivery and moves the cursor past
/// the event. A run that stops is a failed attempt. Within the platform's bound the cursor stays,
/// so the listener tries again. At the bound the listener parks the event and moves the cursor past
/// it. The events the cursor passes that wait behind a parked event join that event's holds.
fn settle_delivery(store: &mut records::RecordStore, d: &Delivery, ran: &Ran, run_id: &str) {
    let mut part = store.listener();
    let done = ran.failure.is_none();
    let parks = !done && d.attempt >= d.attempts;
    let outcome = if done { "completed" } else if parks { "parked" } else { "stopped" };
    let mut deliveries = list_of(&part, "deliveries");
    deliveries.push(map(vec![("attempt", Value::Int(d.attempt)), ("event_id", s(&d.event_id)), ("outcome", s(outcome)),
        ("run", s(run_id)), ("workflow", s(&d.workflow))]));
    part.insert("deliveries".into(), Value::List(deliveries));
    if !(done || parks) {
        store.set_listener(part);
        return;
    }
    let mut retry = map_of(&part, "retry");
    let mut waiting = list_of(&retry, &d.workflow);
    waiting.retain(|v| v.as_str() != Some(d.event_id.as_str()));
    let mut parked = list_of(&part, "parked");
    if d.cursor_to.is_some() {
        for (key, id) in &d.held {
            if let Some(Value::Map(p)) = parked.iter_mut().find(|p| p.str_at(&["workflow"]) == Some(d.workflow.as_str()) && p.str_at(&["key"]) == Some(key.as_str())) {
                let mut holds = list_of(p, "holds");
                holds.push(s(id));
                p.insert("holds".into(), Value::List(holds));
            }
        }
    }
    if parks {
        // an event released and parked again keeps the released events behind it
        let holds = if d.cursor_to.is_none() { std::mem::take(&mut waiting) } else { Vec::new() };
        parked.push(map(vec![("event_id", s(&d.event_id)), ("holds", Value::List(holds)), ("key", s(&d.key)),
            ("partition", Value::Int(d.partition)), ("workflow", s(&d.workflow))]));
    }
    retry.insert(d.workflow.clone(), Value::List(waiting));
    part.insert("retry".into(), Value::Map(retry));
    part.insert("parked".into(), Value::List(parked));
    if let Some(c) = d.cursor_to {
        let mut cursors = map_of(&part, "cursors");
        cursors.insert(format!("{}#{}", d.workflow, d.partition), Value::Int(c));
        part.insert("cursors".into(), Value::Map(cursors));
    }
    store.set_listener(part);
}

/// One listening atom: a workflow, the operation its ingress serves, and one event path of that
/// ingress.
struct Listener {
    workflow: String,
    public: String,
    path: Value,
}

/// Every listener of a domain, by workflow and then path, from the sealed ingresses.
fn listeners(snap: &Snapshot, ns: &str) -> Result<Vec<Listener>, String> {
    let mut workflows: Vec<&String> = snap.artifacts.keys().filter(|k| k.starts_with(&format!("{ns}::DBWF_"))).collect();
    workflows.sort();
    let mut out = Vec::new();
    for wf in workflows {
        let Some(ingress) = snap.artifacts[wf].str_at(&["declaration", "ingress"]) else { continue };
        let ing = snap.artifacts.get(ingress).ok_or_else(|| format!("the snapshot holds no {ingress}"))?;
        let paths: Vec<&Value> = ing.at(&["declaration", "paths"]).map(Value::list).unwrap_or(&[]).iter().filter_map(|p| p.get("event")).collect();
        if paths.is_empty() {
            continue;
        }
        let at = *snap.ids_of(ingress).ok_or_else(|| format!("the plan names no address for {ingress}"))?;
        let entry = list(&snap.plan, "operations").iter().find(|o| int(o.get("ingress")) == at)
            .ok_or_else(|| format!("the plan serves no operation through {ingress}"))?;
        let public = snap.name(int(entry.get("operation")))?.to_string();
        out.extend(paths.into_iter().map(|p| Listener { workflow: wf.clone(), public: public.clone(), path: p.clone() }));
    }
    Ok(out)
}

/// The platform's listener settings (C15): its partitions and the attempts a delivery gets.
fn listener_settings(snap: &Snapshot) -> Result<(i64, i64), String> {
    let decl = snap.artifacts.values().find(|a| a.str_at(&["envelope", "kind"]) == Some("listener"))
        .and_then(|a| a.get("declaration")).ok_or("the domain's events start operations, and the snapshot holds no listener (C15)")?;
    let (p, a) = (int(decl.get("partitions")), int(decl.get("attempts")));
    if p < 1 || a < 1 {
        return Err(format!("the listener declares {p} partitions and {a} attempts; each must be at least 1"));
    }
    Ok((p, a))
}

/// The partition key of an event (paper 04, section 7.1): the identifier of the record its event
/// names as `subject`, or its own `event_id` when it names none.
fn key_of(snap: &Snapshot, ev: &Value) -> String {
    let subject = ev.str_at(&["event"]).and_then(|e| snap.artifacts.get(e)).and_then(|e| e.str_at(&["declaration", "subject"]));
    subject.and_then(|sub| ev.at(&["carries"]).map(Value::list).unwrap_or(&[]).iter().find(|c| c.str_at(&["state"]) == Some(sub)))
        .and_then(|c| c.str_at(&["record"])).or_else(|| ev.str_at(&["event_id"])).unwrap_or("").to_string()
}

fn partition_of(key: &str, partitions: i64) -> i64 {
    if partitions == 1 {
        return 0;
    }
    i64::from_str_radix(&digest(key.as_bytes())[..12], 16).unwrap_or(0) % partitions
}

/// The request an event path makes from its event: each input from a record the event carries, as
/// its identifier, or from one of the fields it carries with it (law T2).
fn inputs_of(path: &Value, ev: &Value) -> Result<Map, String> {
    let mut request = Map::default();
    for i in path.at(&["inputs"]).map(Value::list).unwrap_or(&[]) {
        let (input, carried) = (i.str_at(&["input"]).unwrap_or(""), i.str_at(&["carried"]).unwrap_or(""));
        let item = ev.at(&["carries"]).map(Value::list).unwrap_or(&[]).iter().find(|c| c.str_at(&["state"]) == Some(carried))
            .ok_or_else(|| format!("{} carries no {carried}", ev.str_at(&["event"]).unwrap_or("the event")))?;
        let value = match i.str_at(&["field"]) {
            Some(f) => item.at(&["fields", f]).cloned().ok_or_else(|| format!("{} carries no field {f} with {carried}", ev.str_at(&["event"]).unwrap_or("the event")))?,
            None => s(item.str_at(&["record"]).unwrap_or("")),
        };
        request.insert(input.to_string(), value);
    }
    Ok(request)
}

/// The next delivery the listener owes, if any: first an event an operator released, then, for each
/// partition in turn, the first event past the cursor that no delivery has settled. An event whose
/// key a parked event holds waits, and the next delivery records it among that event's holds.
fn next_delivery<'a>(snap: &Snapshot, ls: &'a [Listener], log: &[Value], part: &Map, partitions: i64, attempts: i64) -> Result<Option<(&'a Listener, Value, Delivery)>, String> {
    let deliveries = list_of(part, "deliveries");
    let parked = list_of(part, "parked");
    let find = |id: &str| log.iter().flat_map(|e| e.at(&["announced"]).map(Value::list).unwrap_or(&[]).iter()).find(|ev| ev.str_at(&["event_id"]) == Some(id)).cloned();
    for l in ls {
        let event = l.path.str_at(&["event"]).unwrap_or("");
        let of = |id: &str, outcomes: &[&str]| deliveries.iter().filter(|d| d.str_at(&["workflow"]) == Some(l.workflow.as_str()) && d.str_at(&["event_id"]) == Some(id)
            && d.str_at(&["outcome"]).is_some_and(|o| outcomes.contains(&o))).count() as i64;
        let released = list_of(&map_of(part, "retry"), &l.workflow);
        if let Some(id) = released.first().and_then(Value::as_str) {
            let ev = find(id).ok_or_else(|| format!("the operator released {id}, which the trail does not hold"))?;
            let key = key_of(snap, &ev);
            return Ok(Some((l, ev, Delivery { workflow: l.workflow.clone(), event_id: id.to_string(), partition: partition_of(&key, partitions), key,
                cursor_to: None, attempt: of(id, &["stopped", "parked"]) + 1, attempts, held: Vec::new() })));
        }
        let parked_keys: BTreeSet<&str> = parked.iter().filter(|p| p.str_at(&["workflow"]) == Some(l.workflow.as_str())).filter_map(|p| p.str_at(&["key"])).collect();
        let cursors = map_of(part, "cursors");
        for p in 0..partitions {
            let cursor = int(cursors.get(&format!("{}#{p}", l.workflow))).max(0) as usize;
            let mut held = Vec::new();
            for (idx, entry) in log.iter().enumerate().skip(cursor) {
                for ev in entry.at(&["announced"]).map(Value::list).unwrap_or(&[]).iter().filter(|e| e.str_at(&["event"]) == Some(event)) {
                    let (id, key) = (ev.str_at(&["event_id"]).unwrap_or("").to_string(), key_of(snap, ev));
                    if partition_of(&key, partitions) != p || of(&id, &["completed", "parked"]) > 0 {
                        continue;
                    }
                    if parked_keys.contains(key.as_str()) {
                        held.push((key, id));
                        continue;
                    }
                    let attempt = of(&id, &["stopped"]) + 1;
                    return Ok(Some((l, ev.clone(), Delivery { workflow: l.workflow.clone(), event_id: id, partition: p, key,
                        cursor_to: Some(idx as i64 + 1), attempt, attempts, held })));
                }
            }
        }
    }
    Ok(None)
}

/// The platform scheduler's listener (paper 04, section 7). It delivers every event the domain's
/// trail holds to each operation whose ingress listens for it, one delivery at a time, until it owes
/// none. Each delivery is a run with its own execution record. Gives each run and its record.
#[allow(clippy::too_many_arguments)]
pub fn deliver(snap: &Snapshot, host: &Host, places_at: &Places, evidence: &Path, fuel: u64, overrides: &HashMap<String, Component>, ns: &str) -> Result<Vec<(Ran, String)>, String> {
    let ls = listeners(snap, ns)?;
    if ls.is_empty() {
        return Ok(Vec::new());
    }
    let (partitions, attempts) = listener_settings(snap)?;
    let path = places_at.data.join(ns).join("records.json");
    let mut out = Vec::new();
    loop {
        let store = records::RecordStore::open(path.clone())?;
        let (log, part) = (store.log(), store.listener());
        let before = list_of(&part, "deliveries").len();
        let Some((l, ev, d)) = next_delivery(snap, &ls, &log, &part, partitions, attempts)? else { break };
        drop(store);
        let request = inputs_of(&l.path, &ev)?;
        let caller = ev.str_at(&["initiating_actor_id"]).unwrap_or("").to_string();
        let cause = Cause { event: ev, path: l.path.clone() };
        out.push(serve_with(snap, host, places_at, evidence, &l.public, &caller, &request, fuel, overrides, Some(&cause), Some(&d))?);
        // each delivery commits its record, so the listener never owes the same attempt twice
        if list_of(&records::RecordStore::open(path.clone())?.listener(), "deliveries").len() != before + 1 {
            return Err(format!("the delivery of {} to {} did not commit", d.event_id, d.workflow));
        }
    }
    Ok(out)
}

/// The operator's release of a parked event (E4). The event and the events it holds go to the front
/// of the listener's work for that workflow, in order, and the listener delivers them. A delivery
/// record names the release.
#[allow(clippy::too_many_arguments)]
pub fn release(snap: &Snapshot, host: &Host, places_at: &Places, evidence: &Path, fuel: u64, overrides: &HashMap<String, Component>, ns: &str, event_id: &str) -> Result<Vec<(Ran, String)>, String> {
    let mut store = records::RecordStore::open(places_at.data.join(ns).join("records.json"))?;
    let mut part = store.listener();
    let mut parked = list_of(&part, "parked");
    let at = parked.iter().position(|p| p.str_at(&["event_id"]) == Some(event_id)).ok_or_else(|| format!("no event {event_id} is parked"))?;
    let p = parked.remove(at);
    let workflow = p.str_at(&["workflow"]).unwrap_or("").to_string();
    let mut retry = map_of(&part, "retry");
    let mut waiting = vec![s(event_id)];
    waiting.extend(p.at(&["holds"]).map(Value::list).unwrap_or(&[]).iter().cloned());
    waiting.extend(list_of(&retry, &workflow));
    retry.insert(workflow.clone(), Value::List(waiting));
    let mut deliveries = list_of(&part, "deliveries");
    deliveries.push(map(vec![("attempt", Value::Int(0)), ("event_id", s(event_id)), ("outcome", s("released")), ("run", s("")), ("workflow", s(&workflow))]));
    part.insert("deliveries".into(), Value::List(deliveries));
    part.insert("parked".into(), Value::List(parked));
    part.insert("retry".into(), Value::Map(retry));
    store.set_listener(part);
    store.commit()?;
    deliver(snap, host, places_at, evidence, fuel, overrides, ns)
}

/// A repeat delivery of an event (E2), as a broker that delivers twice would make it. A listener
/// that has settled the event drops the repeat by its delivery key, the workflow and the
/// `event_id`, and a delivery record says so. Gives the number of repeats dropped.
pub fn deliver_again(snap: &Snapshot, places_at: &Places, ns: &str, event_id: &str) -> Result<usize, String> {
    let mut store = records::RecordStore::open(places_at.data.join(ns).join("records.json"))?;
    let ev = store.log().iter().flat_map(|e| e.at(&["announced"]).map(Value::list).unwrap_or(&[]).to_vec()).find(|ev| ev.str_at(&["event_id"]) == Some(event_id))
        .ok_or_else(|| format!("the trail holds no event {event_id}"))?;
    let mut part = store.listener();
    let mut deliveries = list_of(&part, "deliveries");
    let mut dropped = 0;
    for l in listeners(snap, ns)?.iter().filter(|l| l.path.str_at(&["event"]) == ev.str_at(&["event"])) {
        let settled = deliveries.iter().any(|d| d.str_at(&["workflow"]) == Some(l.workflow.as_str()) && d.str_at(&["event_id"]) == Some(event_id)
            && matches!(d.str_at(&["outcome"]), Some("completed") | Some("parked")));
        if settled {
            deliveries.push(map(vec![("attempt", Value::Int(0)), ("event_id", s(event_id)), ("outcome", s("repeat_dropped")), ("run", s("")), ("workflow", s(&l.workflow))]));
            dropped += 1;
        }
    }
    if dropped > 0 {
        part.insert("deliveries".into(), Value::List(deliveries));
        store.set_listener(part);
        store.commit()?;
    }
    Ok(dropped)
}

/// Run one request end to end: debug log, the run, and its execution record. Gives the run and
/// the record's identity. Every run writes a record, whether it ends, is refused or stops. The
/// platform scheduler then delivers each event the domain's trail owes a listener (paper 04,
/// section 7), each delivery a run with its own record.
#[allow(clippy::too_many_arguments)]
pub fn serve(snap: &Snapshot, host: &Host, places_at: &Places, evidence: &Path, public: &str, caller: &str, request: &Map, fuel: u64, overrides: &HashMap<String, Component>) -> Result<(Ran, String), String> {
    Ok(serve_all(snap, host, places_at, evidence, public, caller, request, fuel, overrides)?.0)
}

/// [`serve`] with no delivery after it, so a check sees the request's own run alone.
#[allow(clippy::too_many_arguments)]
pub fn serve_one(snap: &Snapshot, host: &Host, places_at: &Places, evidence: &Path, public: &str, caller: &str, request: &Map, fuel: u64, overrides: &HashMap<String, Component>) -> Result<(Ran, String), String> {
    serve_with(snap, host, places_at, evidence, public, caller, request, fuel, overrides, None, None)
}

/// [`serve`], giving the request's run and record, and each delivery the scheduler made after it.
#[allow(clippy::too_many_arguments)]
pub fn serve_all(snap: &Snapshot, host: &Host, places_at: &Places, evidence: &Path, public: &str, caller: &str, request: &Map, fuel: u64, overrides: &HashMap<String, Component>)
    -> Result<((Ran, String), Vec<(Ran, String)>), String> {
    let served = serve_with(snap, host, places_at, evidence, public, caller, request, fuel, overrides, None, None)?;
    let ns = served.0.workflow.split("::").next().unwrap_or("").to_string();
    let delivered = if ns.is_empty() { Vec::new() } else { deliver(snap, host, places_at, evidence, fuel, overrides, &ns)? };
    Ok((served, delivered))
}

/// [`serve`] for one run, started by a request or by an event, with no delivery after it.
#[allow(clippy::too_many_arguments)]
fn serve_with(snap: &Snapshot, host: &Host, places_at: &Places, evidence: &Path, public: &str, caller: &str, request: &Map, fuel: u64, overrides: &HashMap<String, Component>,
    cause: Option<&Cause>, delivery: Option<&Delivery>) -> Result<(Ran, String), String> {
    let started = Instant::now();
    debug_line(snap, &places_at.data, &format!("{} run_start {public}", now_ms()))?;
    let ran = run_with(snap, host, places_at, public, caller, request, fuel, overrides, cause, delivery);
    match &ran {
        Ok(r) => debug_line(snap, &places_at.data, &format!("{} run_end {public} {} {}{}", now_ms(), r.outcome, r.result_class,
            r.failure.as_ref().map(|f| format!(" error {f}")).unwrap_or_default()))?,
        Err(e) => debug_line(snap, &places_at.data, &format!("{} run_end {public} error {e}", now_ms()))?,
    }
    let ran = ran?;
    let results = ran.rules.iter().map(|(rule, ok)| map(vec![("rule", s(rule)), ("result", s(if *ok { "holds" } else { "violated" })), ("violations", Value::List(Vec::new()))])).collect();
    let path = ran.path.iter().map(|p| {
        let mut m = vec![("step", s(&p.contract)), ("outcome", s(&p.outcome)), ("continuation", s(&p.continuation))];
        if let (Some(c), Some(d)) = (&p.component, &p.module) {
            m.push(("component", s(c)));
            m.push(("module", s(d)));
            m.push(("fuel", Value::Int(p.fuel as i64)));
        }
        if let Some(e) = &p.effect_module {
            m.push(("effect_module", s(e)));
        }
        if let Some(why) = &p.stopped {
            m.push(("stopped", s(why)));
        }
        map(m)
    }).collect();
    let consequence = if ran.failure.is_some() { "refused_closure_failure" } else if ran.refused_by.is_some() { "refused_by_rule" } else { "admitted" };
    let input_ref = format!("{}@{}", ran.request_digest, snap.identity);
    let resulting_state = match (&ran.failure, ran.path.last()) {
        (Some(_), Some(last)) => format!("stopped_at:{}", last.contract),
        (Some(_), None) => "nothing_proceeded".to_string(),
        (None, _) => format!("ended:{}:{}", ran.outcome, ran.result_class),
    };
    let closure = ran.closure.iter().map(|e| map(vec![("element", s(e)), ("authority", s(&snap.authority(e)))])).collect();
    // every entry the run read, and the caller, by digest; never by value
    let mut captured = vec![s(&captured_input("caller", &s(caller))?)];
    for (k, v) in &ran.request.0 {
        captured.push(s(&captured_input(k, v)?));
    }
    // each execution record names the domain's record before it, so a removed record shows (D52).
    // The platform keeps the head of the chain beside the secrets, apart from the domain's places
    let ns = match ran.workflow.split("::").next() { Some(n) if !n.is_empty() => n.to_string(), _ => public.split('.').next().unwrap_or("").to_string() };
    let head = chain_head(&places_at.data, &ns);
    // the domain's first record names none, and leaves the field out: a word such as `none` could be
    // a request's own value, which no record may hold
    let previous = std::fs::read_to_string(&head).map(|t| t.trim().to_string()).ok();
    let record = map(vec![
        ("determinative", map(vec![
            ("record_type", s("execution")),
            ("consequence", s(consequence)),
            ("governing_ref", s(&snap.claimed)),
            ("subject_ref", s(&ran.interaction_digest)),
            ("input_ref", s(&input_ref)),
            ("closure", Value::List(closure)),
            ("rules_supplied", Value::List(ran.rules.iter().map(|(r, _)| s(r)).collect())),
            ("results", Value::List(results)),
            ("resulting_state", s(&resulting_state)),
            ("captured_inputs", Value::List(captured)),
            ("path", Value::List(path)),
            // the path that started the run, and for an event path the event that started it
            ("trigger", s(if cause.is_some() { "event" } else { "command" })),
        ].into_iter()
            .chain(cause.map(|c| ("cause", s(c.event.str_at(&["event_id"]).unwrap_or("")))))
            .chain((!ran.announced.is_empty()).then(|| ("announced", Value::List(ran.announced.clone())))).collect())),
        ("observational", map(vec![
            ("occurred_at", s(&now_ms())),
            ("duration", s(&format!("{}ms", started.elapsed().as_millis()))),
            ("node", s("local")),
            ("recorder", s("runtime")),
            ("environment_readings", Value::List(vec![s(&evaluator())])),
        ].into_iter().chain(previous.map(|p| ("previous", s(&p)))).collect())),
    ]);
    let bytes = canonical(&record).map_err(|r| r.0)?;
    let id = digest(&bytes);
    std::fs::create_dir_all(evidence).map_err(|e| e.to_string())?;
    std::fs::write(evidence.join(format!("{id}.json")), &bytes).map_err(|e| e.to_string())?;
    // the record is written, so it becomes the head of the domain's chain (D52)
    std::fs::create_dir_all(head.parent().unwrap()).map_err(|e| e.to_string())?;
    std::fs::write(&head, &id).map_err(|e| e.to_string())?;
    Ok((ran, id))
}

#[cfg(test)]
mod tests {
    use super::*;

    const WF: i64 = 1;
    const STEP_A: i64 = 3;
    const STEP_B: i64 = 5;
    const DONE: i64 = 100_001;
    const GO: i64 = 100_002;
    const OP: i64 = 100_003;

    fn snap(plan: Value) -> Snapshot {
        let rows = [(1, "d::DBWF_W"), (3, "d::DBCC_A"), (4, "d::DBTI_T"), (5, "d::DBCC_B"), (DONE, "done"), (GO, "go"), (OP, "op")];
        let names: HashMap<i64, String> = rows.iter().map(|(a, n)| (*a, n.to_string())).collect();
        let words = rows.iter().filter(|(a, _)| *a >= WORDS).map(|(a, n)| (n.to_string(), *a)).collect();
        let artifacts = rows.iter().filter(|(a, _)| *a < WORDS).map(|(_, n)| (n.to_string(), map(vec![("declaration", map(vec![]))]))).collect();
        Snapshot { identity: "x".into(), dir: PathBuf::new(), claimed: "platform::PPNP_X".into(), artifacts, plan, names, words }
    }

    fn step(contract: i64, on: Vec<Value>) -> Value {
        map(vec![("contract", Value::Int(contract)), ("inputs", Value::List(vec![])), ("on", Value::List(on)),
            ("handler", map(vec![("component", Value::Int(0)), ("binding", Value::Int(0)), ("module", s("")), ("budget", Value::Int(0))]))])
    }

    fn end(outcome: i64, word: i64) -> Value {
        map(vec![("outcome", Value::Int(outcome)), ("end", Value::Int(word))])
    }

    fn next(outcome: i64, to: i64) -> Value {
        map(vec![("outcome", Value::Int(outcome)), ("next", Value::Int(to))])
    }

    fn plan(steps: Vec<Value>, first: i64) -> Value {
        let op = map(vec![("operation", Value::Int(OP)), ("ingress", Value::Int(4)), ("egress", Value::Int(0)), ("workflow", Value::Int(WF)),
            ("authorization", Value::Int(0)), ("actors", Value::List(vec![]))]);
        let wf = map(vec![("workflow", Value::Int(WF)), ("inputs", Value::List(vec![])), ("first", Value::Int(first)),
            ("steps", Value::List(steps)), ("classes", Value::List(vec![]))]);
        map(vec![("debug_log", Value::Int(0)), ("operations", Value::List(vec![op])), ("workflows", Value::List(vec![wf]))])
    }

    #[test]
    fn a_whole_plan_holds() {
        let p = plan(vec![step(STEP_A, vec![next(GO, STEP_B)]), step(STEP_B, vec![end(GO, DONE)])], STEP_A);
        assert_eq!(snap(p).check_plan(), Ok(()));
    }

    #[test]
    fn a_route_to_no_step_is_refused() {
        let p = plan(vec![step(STEP_A, vec![next(GO, STEP_B)])], STEP_A);
        assert!(snap(p).check_plan().unwrap_err().contains("no step of its workflow"));
    }

    #[test]
    fn a_step_no_route_reaches_is_refused() {
        let p = plan(vec![step(STEP_A, vec![end(GO, DONE)]), step(STEP_B, vec![end(GO, DONE)])], STEP_A);
        assert!(snap(p).check_plan().unwrap_err().contains("which no route reaches"));
    }

    #[test]
    fn an_unknown_word_is_refused() {
        let p = plan(vec![step(STEP_A, vec![end(GO, 100_009)])], STEP_A);
        assert!(snap(p).check_plan().unwrap_err().contains("no word address"));
    }

    #[test]
    fn a_plan_without_its_debug_log_entry_is_refused() {
        let mut p = plan(vec![step(STEP_A, vec![end(GO, DONE)])], STEP_A);
        if let Value::Map(m) = &mut p {
            m.0.retain(|(k, _)| k != "debug_log");
        }
        assert!(snap(p).check_plan().unwrap_err().contains("debug log"));
    }

    #[test]
    fn a_handler_with_a_bad_module_is_refused() {
        let mut s = step(STEP_A, vec![end(GO, DONE)]);
        if let Value::Map(m) = &mut s {
            for (k, v) in m.0.iter_mut() {
                if k == "handler" {
                    *v = map(vec![("component", Value::Int(0)), ("binding", Value::Int(0)), ("module", s_("not a digest")), ("budget", Value::Int(1))]);
                }
            }
        }
        assert!(snap(plan(vec![s], STEP_A)).check_plan().unwrap_err().contains("no digest"));
    }

    fn s_(x: &str) -> Value {
        Value::Str(x.to_string())
    }

    // ---------- record authorization (G3) ----------

    const CONTACT: i64 = 100_004;

    /// A snapshot whose one operation names a contact, under an ingress that checks the record.
    fn guarded(state: &Path) -> (Snapshot, Places) {
        let rows = [(1, "d::DBWF_W"), (3, "d::DBCC_A"), (4, "d::DBTI_T"), (DONE, "done"), (GO, "go"), (OP, "op"), (CONTACT, "contact")];
        let names: HashMap<i64, String> = rows.iter().map(|(a, n)| (*a, n.to_string())).collect();
        let words = rows.iter().filter(|(a, _)| *a >= WORDS).map(|(a, n)| (n.to_string(), *a)).collect();
        let mut artifacts: HashMap<String, Value> = rows.iter().filter(|(a, _)| *a < WORDS).map(|(_, n)| (n.to_string(), map(vec![("declaration", map(vec![]))]))).collect();
        let ot = |object: &str, owner: Option<&str>| {
            let mut d = vec![("object", s(object))];
            if let Some(o) = owner { d.push(("object_owner", s(o))); }
            map(vec![("envelope", map(vec![("kind", s("object_type"))])), ("declaration", map(d))])
        };
        artifacts.insert("d::DPOT_ACCOUNT".into(), ot("account", None));
        artifacts.insert("d::DPOT_CONTACT".into(), ot("contact", Some("account")));
        artifacts.insert("d::DBTI_T".into(), map(vec![("declaration", map(vec![("paths", Value::List(vec![map(vec![("command", map(vec![("authorization", map(vec![
            ("when", s("actor.name != ''")),
            ("refuses_with", s("Not authorized.")),
            ("account", map(vec![("object_type", s("d::DPOT_ACCOUNT")), ("field", s("sign_in_name")), ("if_none", s("refuse"))])),
            ("on_record", Value::List(vec![map(vec![("input", s("contact")), ("object_type", s("d::DPOT_CONTACT"))])])),
        ]))]))])]))]))]));
        let op = map(vec![("operation", Value::Int(OP)), ("ingress", Value::Int(4)), ("egress", Value::Int(0)), ("workflow", Value::Int(WF)),
            ("authorization", Value::Int(4)), ("actors", Value::List(vec![]))]);
        let wf = map(vec![("workflow", Value::Int(WF)), ("inputs", Value::List(vec![Value::Int(CONTACT)])),
            ("first", Value::Int(STEP_A)), ("steps", Value::List(vec![step(STEP_A, vec![end(DONE, GO)])])), ("classes", Value::List(vec![]))]);
        let plan = map(vec![("debug_log", Value::Int(0)), ("operations", Value::List(vec![op])), ("workflows", Value::List(vec![wf]))]);
        let snap = Snapshot { identity: "x".into(), dir: PathBuf::new(), claimed: "platform::PPNP_X".into(), artifacts, plan, names, words };
        (snap, Places { data: state.to_path_buf() })
    }

    /// A component that imports what this host does not provide asks for another runtime (RP3).
    #[test]
    fn a_module_with_an_unknown_import_is_refused() {
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();
        wasm.extend([0x01, 0x04, 0x01, 0x60, 0x00, 0x00]);
        wasm.extend([0x02, 0x10, 0x01, 0x03]);
        wasm.extend(b"pgc");
        wasm.push(0x08);
        wasm.extend(b"teleport");
        wasm.extend([0x00, 0x00]);
        let host = Host::default();
        let why = unmet("d::DBCS_X", &host.load(&wasm).unwrap()).unwrap_err();
        assert!(why.contains("requires pgc.teleport of a runtime for d::DBCS_X"), "{why}");
    }

    /// ann holds account 1 and contact 1. bob holds account 2 and contact 2.
    fn two_accounts(name: &str) -> PathBuf {
        let state = std::env::temp_dir().join(format!("pgc-ri2-guard-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        let mut store = records::RecordStore::open(state.join("d").join("records.json")).unwrap();
        for cmd in [
            r#"{"op":"create","record":{"sign_in_name":"ann"},"type":"account"}"#,
            r#"{"op":"create","record":{"sign_in_name":"bob"},"type":"account"}"#,
            r#"{"op":"create","record":{"account":"1","name":"Carol"},"type":"contact"}"#,
            r#"{"op":"create","record":{"account":"2","name":"Dave"},"type":"contact"}"#,
        ] {
            pgc_ri2_host::Records::call(&mut store, cmd.as_bytes()).unwrap();
        }
        store.commit().unwrap();
        state
    }

    fn ask(state: &Path, caller: &str, contact: &str) -> Ran {
        let (snap, places) = guarded(state);
        let request = Map(vec![("contact".into(), s(contact))]);
        run(&snap, &Host::default(), &places, "op", caller, &request, 1_000_000, &HashMap::new()).unwrap()
    }

    fn refused_before_any_step(r: &Ran) -> bool {
        refused_by(r, "on_record")
    }

    fn refused_by(r: &Ran, rule: &str) -> bool {
        r.outcome == "refused" && r.refused_by.as_deref() == Some(format!("d::DBTI_T#{rule}").as_str()) && r.path.is_empty()
            && r.says.as_deref() == Some("Not authorized.")
    }

    #[test]
    fn the_owner_reaches_their_own_record() {
        let r = ask(&two_accounts("own"), "ann", "1");
        assert!(r.rules.contains(&("d::DBTI_T#on_record".to_string(), true)));
        assert!(r.refused_by.is_none(), "the run goes on to its first step");
    }

    #[test]
    fn another_accounts_record_is_refused_before_any_step() {
        assert!(refused_before_any_step(&ask(&two_accounts("other"), "ann", "2")));
    }

    #[test]
    fn an_unknown_record_gets_the_same_answer() {
        assert!(refused_before_any_step(&ask(&two_accounts("unknown"), "ann", "9")));
    }

    #[test]
    fn a_caller_with_no_account_is_refused() {
        assert!(refused_by(&ask(&two_accounts("nobody"), "carol", "1"), "account"));
    }

    #[test]
    fn a_plan_that_checks_records_of_no_object_type_is_refused() {
        let (mut snap, _) = guarded(&two_accounts("plan"));
        assert!(snap.check_plan().is_ok());
        snap.artifacts.remove("d::DPOT_CONTACT");
        assert!(snap.check_plan().unwrap_err().contains("d::DPOT_CONTACT"));
    }


    // the listener: a parked event holds the later events about its own record, the others flow on,
    // and the operator's release delivers the parked event and then the held ones, in order
    fn event_about(id: &str, record: &str) -> Value {
        map(vec![("event_id", s(id)), ("event", s("d::DBEV_CHANGED")),
            ("carries", Value::List(vec![map(vec![("record", s(record)), ("state", s("thing"))])]))])
    }

    fn ran_that(stopped: bool) -> Ran {
        Ran { operation: "d.act".into(), outcome: "acted".into(), result_class: "accepted".into(), refused_by: None, says: None,
            failure: stopped.then(|| "a step ran out of fuel".to_string()), rules: Vec::new(), path: Vec::new(), workflow: "d::DBWF_ACT".into(),
            closure: BTreeSet::new(), request_digest: String::new(), request: Map::default(), interaction_digest: String::new(), announced: Vec::new() }
    }

    #[test]
    fn a_parked_event_holds_only_its_own_record() {
        let mut snap = snap(map(vec![]));
        snap.artifacts.insert("d::DBEV_CHANGED".into(), map(vec![("declaration", map(vec![("subject", s("thing"))]))]));
        let ls = vec![Listener { workflow: "d::DBWF_ACT".into(), public: "d.act".into(), path: map(vec![("event", s("d::DBEV_CHANGED"))]) }];
        let log: Vec<Value> = [("e1", "1"), ("e2", "1"), ("e3", "2")].iter()
            .map(|(id, r)| map(vec![("announced", Value::List(vec![event_about(id, r)]))])).collect();
        let path = std::env::temp_dir().join(format!("pgc-ri2-listener-{}", std::process::id())).join("records.json");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
        let mut store = records::RecordStore::open(path.clone()).unwrap();
        let next = |store: &records::RecordStore| next_delivery(&snap, &ls, &log, &store.listener(), 1, 1).unwrap().map(|(_, _, d)| d);

        // e1 stops on its only attempt, so it parks and the cursor moves past it
        let d = next(&store).unwrap();
        assert_eq!((d.event_id.as_str(), d.cursor_to, d.attempt), ("e1", Some(1), 1));
        settle_delivery(&mut store, &d, &ran_that(true), "r1");
        // e2 is about the same record, so it waits; e3 flows on, and its delivery records e2's hold
        let d = next(&store).unwrap();
        assert_eq!((d.event_id.as_str(), d.cursor_to), ("e3", Some(3)));
        assert_eq!(d.held, vec![("1".to_string(), "e2".to_string())]);
        settle_delivery(&mut store, &d, &ran_that(false), "r3");
        assert!(next(&store).is_none(), "the listener owes nothing while e1 is parked");
        let parked = list_of(&store.listener(), "parked");
        assert_eq!(parked.len(), 1);
        assert_eq!(parked[0].at(&["holds"]).map(|h| h.list().to_vec()), Some(vec![s("e2")]));

        // the operator's release puts e1 and then e2 first, and each completes in turn
        let mut part = store.listener();
        part.insert("parked".into(), Value::List(Vec::new()));
        let mut retry = Map::default();
        retry.insert("d::DBWF_ACT".into(), Value::List(vec![s("e1"), s("e2")]));
        part.insert("retry".into(), Value::Map(retry));
        store.set_listener(part);
        let d = next(&store).unwrap();
        assert_eq!((d.event_id.as_str(), d.cursor_to, d.attempt), ("e1", None, 2));
        settle_delivery(&mut store, &d, &ran_that(false), "r1b");
        let d = next(&store).unwrap();
        assert_eq!((d.event_id.as_str(), d.cursor_to), ("e2", None));
        settle_delivery(&mut store, &d, &ran_that(false), "r2");
        assert!(next(&store).is_none(), "every event is settled");
        let outcomes: Vec<String> = list_of(&store.listener(), "deliveries").iter().map(|d| format!("{}:{}", d.str_at(&["event_id"]).unwrap(), d.str_at(&["outcome"]).unwrap())).collect();
        assert_eq!(outcomes, ["e1:parked", "e3:completed", "e1:completed", "e2:completed"]);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
