//! The listener (paper 04, sections 5 to 7): what a run an event starts needs, and the platform
//! scheduler that delivers a domain's events to the operations they start.
//!
//! - **A standing policy authorizes each run an event starts.** The ingress's event path names a row
//!   of its own domain's constitution, which must authorize the workflow's operation on the event. A
//!   row with a condition holds the event to it, and the decision joins the run's rules.
//! - **The listener reads the domain's trail with one cursor per listening workflow and partition.**
//!   It delivers in commit order within a partition, and partitions by the identifier of each
//!   event's subject.
//! - **One commit per delivery.** A run an event starts commits its records, its log entry, its
//!   delivery record and its cursor together, in the domain's store.
//! - **A declared outcome completes a delivery, a refusal included.** A run that stops is a failed
//!   attempt. At the platform's bound the listener parks the event, and the later events about the
//!   same record wait behind it. The operator's release delivers them in order.
//! - **A repeat drops by its delivery key,** the workflow and the `event_id`, and a delivery record
//!   says so.

use crate::{command_path, holds, int, list, map, records, s, said, serve_with, Host, Places, Ran, Snapshot};
use pgc_ri2_conditions::from_value;
use pgc_ri2_host::Component;
use pgc_ri2_snapshot_format::{digest, Map, Value};
use std::collections::{BTreeSet, HashMap};
use std::path::Path;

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

/// The values an event carries, as the condition language reads them: each carried record by its
/// name in the event, as its `id` beside the fields the event carries with it.
pub(crate) fn carried(event: &Value) -> Value {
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
pub(crate) fn standing_policy(snap: &Snapshot, ran: &mut Ran, c: &Cause, intent: &Value, ingress: &str, class_of: &dyn Fn(&str) -> String) -> Result<(), String> {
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

pub(crate) fn list_of(m: &Map, key: &str) -> Vec<Value> {
    m.get(key).map(|v| v.list().to_vec()).unwrap_or_default()
}

pub(crate) fn map_of(m: &Map, key: &str) -> Map {
    m.get(key).and_then(Value::as_map).cloned().unwrap_or_default()
}

/// The listener's bookkeeping for one delivery, staged in its run's own commit (paper 04, section
/// 7.3). A declared outcome, a refusal included, completes the delivery and moves the cursor past
/// the event. A run that stops is a failed attempt. Within the platform's bound the cursor stays,
/// so the listener tries again. At the bound the listener parks the event and moves the cursor past
/// it. The events the cursor passes that wait behind a parked event join that event's holds.
pub(crate) fn settle_delivery(store: &mut records::RecordStore, d: &Delivery, ran: &Ran, run_id: &str) {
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
pub(crate) struct Listener {
    pub(crate) workflow: String,
    pub(crate) public: String,
    pub(crate) path: Value,
}

/// Every listener of a domain, by workflow and then path, from the sealed ingresses.
pub(crate) fn listeners(snap: &Snapshot, ns: &str) -> Result<Vec<Listener>, String> {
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
pub(crate) fn listener_settings(snap: &Snapshot) -> Result<(i64, i64), String> {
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
pub(crate) fn key_of(snap: &Snapshot, ev: &Value) -> String {
    let subject = ev.str_at(&["event"]).and_then(|e| snap.artifacts.get(e)).and_then(|e| e.str_at(&["declaration", "subject"]));
    subject.and_then(|sub| ev.at(&["carries"]).map(Value::list).unwrap_or(&[]).iter().find(|c| c.str_at(&["state"]) == Some(sub)))
        .and_then(|c| c.str_at(&["record"])).or_else(|| ev.str_at(&["event_id"])).unwrap_or("").to_string()
}

pub(crate) fn partition_of(key: &str, partitions: i64) -> i64 {
    if partitions == 1 {
        return 0;
    }
    i64::from_str_radix(&digest(key.as_bytes())[..12], 16).unwrap_or(0) % partitions
}

/// The request an event path makes from its event: each input from a record the event carries, as
/// its identifier, or from one of the fields it carries with it (law T2).
pub(crate) fn inputs_of(path: &Value, ev: &Value) -> Result<Map, String> {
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
pub(crate) fn next_delivery<'a>(snap: &Snapshot, ls: &'a [Listener], log: &[Value], part: &Map, partitions: i64, attempts: i64) -> Result<Option<(&'a Listener, Value, Delivery)>, String> {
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

