//! What a story or a case gives a domain: its secret, the roles its people hold, who each request
//! comes from, and the member that signs its people in. Each binary uses the part it needs.
#![allow(dead_code)]

use pgc_ri2_host::{Component, Host};
use pgc_ri2_runtime::{clock_ms, deliver, raise_due, roles, secret_path, serve_identified, serve_one, start_as_member, Asker, Caller, Places, Ran, Snapshot};
use pgc_ri2_snapshot_format::{Map, Value};
use std::collections::HashMap;
use std::path::Path;
use std::rc::Rc;

/// One run and its execution record.
pub type Served = (Ran, String);

/// Give the domain the stand-in secret in a case's scratch state, so a keyed-hash side effect gives
/// the hash its case states (C14). No running domain uses this secret.
pub fn stand_in_secret(state: &Path, domain: &str) -> Result<(), String> {
    let path = secret_path(state, domain);
    std::fs::create_dir_all(path.parent().expect("the secret sits in the domain's folder")).map_err(|e| e.to_string())?;
    std::fs::write(&path, pgc_ri2_host::STAND_IN_SECRET).map_err(|e| e.to_string())
}

/// Who a case's domain answers to, when the case leaves that open.
pub const STAKEHOLDER: &str = "stakeholder@example.org";

/// Make `who` the owner and the stakeholder of `domain` in a story's own store, unless somebody is already. A check
/// has no operator and no owner, so the first who acts as the stakeholder takes both places.
pub fn seat(snap: &Snapshot, data: &Path, evidence: &Path, domain: &str, who: &str) -> Result<(), String> {
    let authority = roles::authority_of(domain);
    if !roles::accepts_for(snap, data, &authority, who)? {
        roles::appoint(snap, data, evidence, None, "platform::PPAU_OWNER", who)?;
        roles::appoint(snap, data, evidence, Some(who), &authority, who)?;
    }
    Ok(())
}

/// The stakeholder, the step's `by`, gives its `principal` the role its `assign` names in `domain`. A
/// refusal stops the story. Gives the record the change wrote.
pub fn assign(snap: &Snapshot, data: &Path, evidence: &Path, domain: &str, step: &Value) -> Result<String, String> {
    let text = |k: &str| step.str_at(&[k]).unwrap_or("");
    if step.str_at(&["expect"]) != Some("refused") {
        seat(snap, data, evidence, domain, text("by"))?;
    }
    let done = roles::assign(snap, data, evidence, domain, text("by"), text("principal"), text("assign"))?;
    if done.outcome == "refused" {
        return Err(format!("{domain} refused to assign {}: {}", text("assign"), done.says));
    }
    Ok(done.record)
}

/// Who a step's request comes from. A step that names a `path` comes from the member `name`, whose
/// request or reply that path takes. Any other comes from the person `name`, who signed in, acting in
/// the step's `role` when it names one. A step that says `proves: "nothing"` only states the name.
pub fn acting(name: &str, step: &Value) -> Caller {
    let role = step.str_at(&["role"]).or_else(|| step.str_at(&["acting_as"]));
    if step.str_at(&["path"]).is_some() || step.str_at(&["proves"]) == Some("nothing") { Caller::declared(name, role) } else { Caller::signed_in(name, role) }
}

/// The member that signs a domain's people in, for a check that runs the domain alone (B-4). It knows the
/// caller by the reference the step's `known_as` gives, and knows nobody without one. Every other ask
/// gets no reply.
pub fn sign_in_stand_in(snap: &Snapshot, step: &Value) -> Option<Asker> {
    let contract = snap.signs_in_through()?;
    let reference = step.str_at(&["known_as"]).map(String::from);
    Some(Rc::new(move |_: &str, asked: &str, _: &Map| {
        let gives = reference.iter().map(|r| ("reference".to_string(), Value::Str(r.clone()))).collect();
        (asked == contract).then(|| ("known".to_string(), Map(gives)))
    }))
}

/// Run a step's own request, with no delivery after it.
#[allow(clippy::too_many_arguments)]
pub fn send_one(snap: &Snapshot, host: &Host, places: &Places, evidence: &Path, public: &str, name: &str, step: &Value, request: &Map, fuel: u64, overrides: &HashMap<String, Component>) -> Result<Served, String> {
    match step.str_at(&["path"]) {
        Some(path) => start_as_member(snap, host, places, evidence, public, name, path, request, fuel, overrides),
        None => serve_one(snap, host, places, evidence, public, &acting(name, step), request, fuel, overrides),
    }
}

/// Run a step's request, and then every delivery the scheduler owes, as a running platform does.
#[allow(clippy::too_many_arguments)]
pub fn send(snap: &Snapshot, host: &Host, places: &Places, evidence: &Path, public: &str, name: &str, step: &Value, request: &Map, fuel: u64, overrides: &HashMap<String, Component>, id: Option<&str>) -> Result<(Served, Vec<Served>), String> {
    let Some(path) = step.str_at(&["path"]) else {
        return serve_identified(snap, host, places, evidence, public, &acting(name, step), request, fuel, overrides, id);
    };
    let started = start_as_member(snap, host, places, evidence, public, name, path, request, fuel, overrides)?;
    let ns = started.0.workflow.split("::").next().unwrap_or("").to_string();
    raise_due(snap, places, &ns, clock_ms())?;
    let delivered = deliver(snap, host, places, evidence, fuel, overrides, &ns)?;
    Ok((started, delivered))
}

/// The caller as a report names them.
pub fn shown(name: &str, step: &Value) -> String {
    match step.str_at(&["role"]) {
        Some(role) => format!("{name}, as {role}"),
        None => name.to_string(),
    }
}
