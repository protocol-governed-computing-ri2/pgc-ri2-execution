//! The listener (`3g` §7): what a run an event starts needs, and the platform
//! scheduler that delivers a domain's events to the operations they start.
//!
//! - **A grant admits each run an event starts.** The workflow's grant set holds one grant for each
//!   path of its ingress, by the path's name. A grant for a request names the member it admits. A
//!   grant with a condition holds the event to it. The decision joins the run's rules.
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
//! - **A join takes an event only when its record stands in a listed state** (`3g` §8).
//!   The listener reads the state from the store at delivery. Any other state settles the delivery
//!   as `not_taken`, with a delivery record and no run.
//! - **Time enters only as a time event the scheduler raises** (`3g` §8.3). Each deadline
//!   path waits for records of one type in one state. When a record has stood there for the path's
//!   seconds, the scheduler adds a time event to the trail, in an entry of its own. Its identity is
//!   the digest of the record type, the record, the state, the time the record entered the state and
//!   the seconds, so raising it again adds nothing. The listener delivers it like any event, and
//!   settles it as `not_taken` when the record has moved on since.
//! - **Another member's event enters only as a relayed event** (`2g` §7). The relay
//!   copies each event the federation's manifest subscribes into the subscriber's trail, in an
//!   entry of its own. A member event path takes it like any event, and the subscriber's own
//!   grant set grants the run.

use crate::{canonical_value, command_grant, holds, int, list, map, records, refusal, s, said, serve_with, Asker, Caller, Host, Places, Ran, Snapshot};
use pgc_ri2_conditions::from_value;
use pgc_ri2_host::Component;
use pgc_ri2_snapshot_format::{digest, Map, Value};
use crate::{iso_of, ms_of};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Instant;

/// The event that starts a run, and the event path its ingress takes it through (`3g` §4).
pub struct Cause {
    /// The event as the trail holds it, inside its envelope.
    pub event: Value,
    /// The ingress's event path: the event, and how each input comes from what the event carries.
    pub path: Value,
    /// The path's name, which its grant shares (T3).
    pub name: String,
}

impl Cause {
    /// True when a time event starts the run, through a deadline path.
    pub fn by_time(&self) -> bool {
        self.event.get("entered_at").is_some()
    }
}

/// What a delivery commits beside its run (`pgc-ri2-execution/ARCHITECTURE.md` §6).
pub struct Delivery {
    pub workflow: String,
    pub event_id: String,
    pub partition: i64,
    /// The partition key: the identifier of the event's subject, or its own `event_id`.
    pub key: String,
    /// Where the cursor stands after this event, as the trail it reads and the position past the
    /// event, or none for an event an operator released.
    pub cursor_to: Option<(String, i64)>,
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

/// The grant that admits a run an event starts. The workflow's grant set holds one grant for each
/// path, and the runtime finds the one that shares the path's name (T3). A grant for a request admits
/// one member, and refuses a request from any other (U2). A grant with a condition holds the event to
/// the condition its constitution states. The decision joins the run's rules as `<binding>#<grant>`.
/// An error is why the run stops: no binding, no grant for the path, or a binding that finds the
/// caller's account, since a run an event starts acts for no caller.
pub(crate) fn standing_policy(snap: &Snapshot, ran: &mut Ran, c: &Cause, security: i64, class_of: &dyn Fn(&str) -> String) -> Result<(), String> {
    if security == 0 {
        return Err(format!("{} has no grant set, so no grant starts it", ran.workflow));
    }
    let binding = snap.name(security)?.to_string();
    let b = snap.artifact(security)?;
    ran.closure.insert(binding.clone());
    if command_grant(b).and_then(|g| g.get("account")).is_some() {
        return Err(format!("{binding} finds the caller's account, and a run an event starts acts for no caller"));
    }
    let grant = b.at(&["declaration", "grants"]).map(Value::list).unwrap_or(&[]).iter().find(|g| g.str_at(&["grant"]) == Some(c.name.as_str()))
        .ok_or_else(|| format!("{binding} grants no run on {}", c.name))?;
    let rule = format!("{binding}#{}", c.name);
    // a request starts the run only for the member its grant names: an actor of kind `member` (U2)
    if let Some(member) = grant.str_at(&["service", "from"]) {
        if snap.actor_kind(member).map(|(_, name)| name).as_deref() != c.event.str_at(&["from"]) {
            ran.says = Some(refusal(b));
            ran.rules.push((rule.clone(), false));
            ran.outcome = "refused".into();
            ran.result_class = class_of("refused");
            ran.refused_by = Some(rule);
            return Ok(());
        }
    }
    let ok = match grant.get("refuses_when") {
        None => true,
        Some(w) => {
            let (cn, name) = (w.str_at(&["constitution"]).unwrap_or(""), w.str_at(&["condition"]).unwrap_or(""));
            ran.closure.insert(cn.to_string());
            let constitution = snap.artifacts.get(cn).ok_or_else(|| format!("{rule}: the snapshot holds no {cn}"))?;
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

/// The listener's bookkeeping for one delivery, staged in its run's own commit (`3g` §7).
/// A declared outcome, a refusal included, completes the delivery and moves the cursor past
/// the event. A run that stops is a failed attempt. Within the platform's bound the cursor stays,
/// so the listener tries again. At the bound the listener parks the event and moves the cursor past
/// it. The events the cursor passes that wait behind a parked event join that event's holds.
pub(crate) fn settle_delivery(store: &mut records::RecordStore, d: &Delivery, ran: &Ran, run_id: &str) {
    let done = ran.failure.is_none();
    let parks = !done && d.attempt >= d.attempts;
    settle(store, d, if done { "completed" } else if parks { "parked" } else { "stopped" }, run_id);
}

/// Stage a delivery's record and move the listener's work on: `completed`, `not_taken`, `parked` or
/// `stopped`. Each but the last settles the event.
pub(crate) fn settle(store: &mut records::RecordStore, d: &Delivery, outcome: &str, run_id: &str) {
    let mut part = store.listener();
    let (done, parks) = (matches!(outcome, "completed" | "not_taken"), outcome == "parked");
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
    if let Some((source, c)) = &d.cursor_to {
        let mut cursors = map_of(&part, "cursors");
        cursors.insert(cursor_key(&d.workflow, d.partition, source), Value::Int(*c));
        part.insert("cursors".into(), Value::Map(cursors));
    }
    store.set_listener(part);
}

/// The key of a listener's cursor: its workflow, its partition and the trail it reads, by place.
pub(crate) fn cursor_key(workflow: &str, partition: i64, source: &str) -> String {
    format!("{workflow}#{partition}#{source}")
}

/// One listening atom: a workflow, the operation its ingress serves, and one event path of that
/// ingress.
pub(crate) struct Listener {
    pub(crate) workflow: String,
    /// The word of the workflow's subdomain, whose database keeps its listener part.
    pub(crate) word: Option<String>,
    pub(crate) public: String,
    /// The path's name in its ingress, which its grant shares (T3).
    pub(crate) name: String,
    pub(crate) path: Value,
    /// True for a deadline path, which time events reach; false for an event path.
    pub(crate) deadline: bool,
    /// The path's kind: `event`, `deadline`, `service` for a relayed request, or `reply` for a
    /// relayed reply.
    pub(crate) kind: &'static str,
}

/// Every listener of a domain, by workflow and then path, from the sealed ingresses.
pub(crate) fn listeners(snap: &Snapshot, ns: &str) -> Result<Vec<Listener>, String> {
    let mut workflows: Vec<&String> = snap.artifacts.keys().filter(|k| k.starts_with(&format!("{ns}::DBWF_"))).collect();
    workflows.sort();
    let mut out = Vec::new();
    for wf in workflows {
        let Some(ingress) = snap.artifacts[wf].str_at(&["declaration", "ingress"]) else { continue };
        let ing = snap.artifacts.get(ingress).ok_or_else(|| format!("the snapshot holds no {ingress}"))?;
        let paths: Vec<(String, Value, &'static str)> = ing.at(&["declaration", "paths"]).map(Value::list).unwrap_or(&[]).iter()
            .filter_map(|p| ["event", "deadline", "service", "reply"].into_iter()
                .find_map(|kind| p.get(kind).map(|e| (p.str_at(&["path"]).unwrap_or("").to_string(), e.clone(), kind)))).collect();
        if paths.is_empty() {
            continue;
        }
        let at = *snap.ids_of(ingress).ok_or_else(|| format!("the plan names no address for {ingress}"))?;
        let entry = list(&snap.plan, "operations").iter().find(|o| int(o.get("ingress")) == at)
            .ok_or_else(|| format!("the plan serves no operation through {ingress}"))?;
        let public = snap.name(int(entry.get("operation")))?.to_string();
        out.extend(paths.into_iter().map(|(name, p, kind)| Listener { workflow: wf.clone(), word: crate::workflow_word(snap, wf), public: public.clone(), name, path: p, deadline: kind == "deadline", kind }));
    }
    Ok(out)
}

/// The platform's listener settings (C15): its partitions and the attempts a delivery gets.
pub(crate) fn listener_settings(snap: &Snapshot) -> Result<(i64, i64), String> {
    let decl = snap.artifacts.values().find(|a| a.str_at(&["envelope", "kind"]) == Some("delivery"))
        .and_then(|a| a.get("declaration")).ok_or("the domain's events start operations, and the snapshot holds no listener (C15)")?;
    let (p, a) = (int(decl.get("partitions")), int(decl.get("attempts")));
    if p < 1 || a < 1 {
        return Err(format!("the listener declares {p} partitions and {a} attempts; each must be at least 1"));
    }
    Ok((p, a))
}

/// The partition key of an event (`pgc-ri2-execution/ARCHITECTURE.md` §6): the identifier of the record its event
/// names as `subject`, or its own `event_id` when it names none. A time event's key is its record.
pub(crate) fn key_of(snap: &Snapshot, ev: &Value) -> String {
    if ev.get("entered_at").is_some() {
        return ev.str_at(&["record"]).unwrap_or("").to_string();
    }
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
/// its identifier, or from one of the fields it carries with it (law T2). A deadline path's request
/// holds the record that waited.
pub(crate) fn inputs_of(path: &Value, ev: &Value) -> Result<Map, String> {
    let mut request = Map::default();
    for i in path.at(&["inputs"]).map(Value::list).unwrap_or(&[]) {
        // a deadline path fills each input with the record that waited (law D1)
        if i.str_at(&["from"]) == Some("record") {
            request.insert(i.str_at(&["input"]).unwrap_or("").to_string(), s(ev.str_at(&["record"]).unwrap_or("")));
            continue;
        }
        // a reply path fills an input with the record the request was about, from the caller's own
        // request entry; a service or reply path fills one with a field the request takes or the reply gives
        if i.str_at(&["from"]) == Some("about") {
            request.insert(i.str_at(&["input"]).unwrap_or("").to_string(), s(ev.str_at(&["about", "record"]).unwrap_or("")));
            continue;
        }
        if let (Some(f), Some(given)) = (i.str_at(&["field"]), ev.get("takes").or_else(|| ev.get("gives"))) {
            let value = given.get(f).cloned().ok_or_else(|| format!("the relayed entry gives no field {f}"))?;
            request.insert(i.str_at(&["input"]).unwrap_or("").to_string(), value);
            continue;
        }
        // a member event path may fill an input with a fixed text
        if let Some(v) = i.get("value") {
            request.insert(i.str_at(&["input"]).unwrap_or("").to_string(), v.clone());
            continue;
        }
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

/// The events one trail entry holds: those its run announced, the time event the scheduler raised
/// in an entry of its own, and the event the relay copied from another member.
pub(crate) fn events_in(entry: &Value) -> Vec<Value> {
    let mut out = entry.at(&["announced"]).map(Value::list).unwrap_or(&[]).to_vec();
    out.extend(entry.get("time_event").cloned());
    out.extend(entry.get("relayed_event").cloned());
    out.extend(entry.get("relayed_request").cloned());
    out.extend(entry.get("relayed_reply").cloned());
    out
}

/// True when an event reaches a listener's path: an event path takes its event, and a deadline path
/// the time events of its record type, state and seconds.
pub(crate) fn reaches(l: &Listener, ev: &Value) -> bool {
    match l.kind {
        "deadline" => ev.get("entered_at").is_some() && ev.str_at(&["record_type"]) == l.path.str_at(&["record"])
            && ev.str_at(&["state"]) == l.path.str_at(&["state"]) && ev.get("after") == l.path.get("after"),
        "service" => ev.get("request").is_some() && ev.str_at(&["request"]) == l.path.str_at(&["contract"]),
        "reply" => ev.get("reply_to").is_some() && ev.str_at(&["contract"]) == l.path.str_at(&["contract"]) && ev.str_at(&["outcome"]) == l.path.str_at(&["outcome"]),
        _ => ev.get("entered_at").is_none() && ev.get("event").is_some() && ev.str_at(&["event"]) == l.path.str_at(&["event"]),
    }
}

/// The record type a record type's identity names: the word the store files its records under.
pub(crate) fn object_of<'a>(snap: &'a Snapshot, record_type: &str) -> Option<&'a str> {
    snap.artifacts.get(record_type).and_then(|a| a.str_at(&["declaration", "object"]))
}

/// The time a record entered its present state: the `at` of the last trail entry that changed it.
pub(crate) fn entered_at(log: &[Value], kind: &str, id: &str) -> Option<String> {
    log.iter().rev().find(|e| e.at(&["changed"]).map(Value::list).unwrap_or(&[]).iter()
        .any(|c| c.str_at(&["type"]) == Some(kind) && c.str_at(&["id"]) == Some(id)))
        .and_then(|e| e.str_at(&["at"])).map(String::from)
}

/// True when the listener takes a delivery. A join takes its event only while the carried record
/// stands in one of the states its `when` lists. A deadline takes its time event only while the
/// record stands in the state it entered at the time the event names. Each reads the store as it
/// stands at delivery.
pub(crate) fn takes(snap: &Snapshot, store: &records::RecordStore, log: &[Value], l: &Listener, ev: &Value) -> Result<bool, String> {
    if l.kind == "reply" && !answers_pending(log, ev) {
        return Ok(false);
    }
    if l.deadline {
        let kind = object_of(snap, l.path.str_at(&["record"]).unwrap_or("")).ok_or("the deadline path names no record type the snapshot holds")?;
        let id = ev.str_at(&["record"]).unwrap_or("");
        return Ok(store.state_of(kind, id).as_deref() == ev.str_at(&["state"]) && entered_at(log, kind, id).as_deref() == ev.str_at(&["entered_at"]));
    }
    let Some(when) = l.path.get("when") else { return Ok(true) };
    let states: Vec<&str> = when.at(&["in"]).map(Value::list).unwrap_or(&[]).iter().filter_map(Value::as_str).collect();
    if l.kind == "reply" {
        // a reply's join waits on the record its request was about, in the caller's own store
        let (kind, id) = (ev.str_at(&["about", "state"]).unwrap_or(""), ev.str_at(&["about", "record"]).unwrap_or(""));
        return Ok(store.state_of(kind, id).is_some_and(|st| states.contains(&st.as_str())));
    }
    let carried = when.str_at(&["carried"]).unwrap_or("");
    let event = ev.str_at(&["event"]).unwrap_or("");
    let of = snap.artifacts.get(event).and_then(|e| e.str_at(&["declaration", "carries", carried, "of"]))
        .ok_or_else(|| format!("{event} declares no {carried} the join waits on"))?;
    let kind = object_of(snap, of).ok_or_else(|| format!("the snapshot holds no {of}"))?;
    let id = ev.at(&["carries"]).map(Value::list).unwrap_or(&[]).iter().find(|c| c.str_at(&["state"]) == Some(carried))
        .and_then(|c| c.str_at(&["record"])).ok_or_else(|| format!("{event} carries no {carried}"))?;
    Ok(store.state_of(kind, id).is_some_and(|st| states.contains(&st.as_str())))
}

/// True when a relayed reply answers the request the caller waits on (decision 4): it comes from the
/// provider its contract names, and it replies to the latest request this trail made about the same
/// record under that contract. A reply to an earlier attempt, after a retry asked again, changes
/// nothing.
pub(crate) fn answers_pending(log: &[Value], ev: &Value) -> bool {
    let contract = ev.str_at(&["contract"]).unwrap_or("");
    if ev.str_at(&["from"]) != contract.split("::").next() {
        return false;
    }
    let record = ev.str_at(&["about", "record"]);
    let latest = log.iter().flat_map(|e| e.at(&["requested"]).map(Value::list).unwrap_or(&[]).to_vec())
        .filter(|r| r.str_at(&["contract"]) == Some(contract) && r.str_at(&["about", "record"]) == record)
        .last().and_then(|r| r.str_at(&["request_id"]).map(String::from));
    latest.is_some() && latest.as_deref() == ev.str_at(&["reply_to"])
}

/// A time event: a record of `record_type` has stood in `state` for `after` seconds since
/// `entered_at`. Its identity is the digest of those five values.
pub(crate) fn time_event(record_type: &str, record: &str, state: &str, entered_at: &str, after: i64) -> Result<Value, String> {
    let facts = vec![("after", Value::Int(after)), ("entered_at", s(entered_at)), ("record", s(record)), ("record_type", s(record_type)), ("state", s(state))];
    let event_id = digest(&pgc_ri2_snapshot_format::canonical_value(&map(facts.clone())).map_err(|r| r.0)?);
    Ok(map(facts.into_iter().chain([("event_id", s(&event_id))]).collect()))
}

/// The platform scheduler's clock (`3g` §8.3). At `now`, in milliseconds, it raises each
/// time event that has come due and that the trail does not hold yet, each in a log entry of its own,
/// committed alone. Only the scheduler reads the clock. Gives the number of events raised.
pub fn raise_due(snap: &Snapshot, places_at: &Places, ns: &str, now: i64) -> Result<usize, String> {
    let ls = listeners(snap, ns)?;
    let deadlines: Vec<&Listener> = ls.iter().filter(|l| l.deadline).collect();
    if deadlines.is_empty() {
        return Ok(0);
    }
    let mut store = records::RecordStore::open(places_at.data.join(ns).join("domain.db"))?;
    // the domain's own trail takes each time event, beside the trails of the runs
    let mut raised: BTreeSet<String> = store.every_entry().iter().filter_map(|e| e.str_at(&["time_event", "event_id"]).map(String::from)).collect();
    let mut count = 0;
    for l in deadlines {
        let record_type = l.path.str_at(&["record"]).unwrap_or("");
        let kind = object_of(snap, record_type).ok_or_else(|| format!("the snapshot holds no {record_type}"))?;
        let (state, after) = (l.path.str_at(&["state"]).unwrap_or(""), int(l.path.get("after")));
        for (id, st) in store.states(kind) {
            let log = store.every_entry();
            let Some(entered) = (st == state).then(|| entered_at(&log, kind, &id)).flatten() else { continue };
            let since = ms_of(&entered).ok_or_else(|| format!("the trail stamps {entered}, which is no time"))?;
            if since + after * 1000 > now {
                continue;
            }
            let ev = time_event(record_type, &id, state, &entered, after)?;
            if !raised.insert(ev.str_at(&["event_id"]).unwrap_or("").to_string()) {
                continue;
            }
            store.append_log(map(vec![("at", s(&iso_of(now))), ("time_event", ev)]));
            store.commit()?;
            count += 1;
        }
    }
    Ok(count)
}

/// The next delivery the listener owes, if any: first an event an operator released, then, for each
/// partition in turn and each trail of the domain, the first event past the cursor that no delivery
/// has settled. An event whose key a parked event holds waits, and the next delivery records it among
/// that event's holds. `part_of` gives each listener's part, which its workflow's subdomain keeps.
pub(crate) fn next_delivery<'a>(snap: &Snapshot, ls: &'a [Listener], trails: &[(String, Vec<Value>)], part_of: &dyn Fn(&Listener) -> Map, partitions: i64, attempts: i64)
    -> Result<Option<(&'a Listener, Value, Delivery)>, String> {
    let find = |id: &str| trails.iter().flat_map(|(_, log)| log.iter().flat_map(events_in)).find(|ev| ev.str_at(&["event_id"]) == Some(id));
    // the paths of one workflow share a cursor, so one scan takes each event for whichever path it reaches
    for paths in ls.chunk_by(|a, b| a.workflow == b.workflow) {
        let l = &paths[0];
        let part = part_of(l);
        let deliveries = list_of(&part, "deliveries");
        let parked = list_of(&part, "parked");
        let of = |id: &str, outcomes: &[&str]| deliveries.iter().filter(|d| d.str_at(&["workflow"]) == Some(l.workflow.as_str()) && d.str_at(&["event_id"]) == Some(id)
            && d.str_at(&["outcome"]).is_some_and(|o| outcomes.contains(&o))).count() as i64;
        let released = list_of(&map_of(&part, "retry"), &l.workflow);
        if let Some(id) = released.first().and_then(Value::as_str) {
            let ev = find(id).ok_or_else(|| format!("the operator released {id}, which no trail holds"))?.clone();
            let key = key_of(snap, &ev);
            let l = paths.iter().find(|l| reaches(l, &ev)).ok_or_else(|| format!("the operator released {id}, and no path of {} takes it", l.workflow))?;
            return Ok(Some((l, ev, Delivery { workflow: l.workflow.clone(), event_id: id.to_string(), partition: partition_of(&key, partitions), key,
                cursor_to: None, attempt: of(id, &["stopped", "parked"]) + 1, attempts, held: Vec::new() })));
        }
        let parked_keys: BTreeSet<&str> = parked.iter().filter(|p| p.str_at(&["workflow"]) == Some(l.workflow.as_str())).filter_map(|p| p.str_at(&["key"])).collect();
        let cursors = map_of(&part, "cursors");
        for p in 0..partitions {
            for (source, log) in trails {
                let cursor = int(cursors.get(&cursor_key(&l.workflow, p, source))).max(0) as usize;
                let mut held = Vec::new();
                for (idx, entry) in log.iter().enumerate().skip(cursor) {
                    for ev in events_in(entry) {
                        let Some(l) = paths.iter().find(|l| reaches(l, &ev)) else { continue };
                        let (id, key) = (ev.str_at(&["event_id"]).unwrap_or("").to_string(), key_of(snap, &ev));
                        if partition_of(&key, partitions) != p || of(&id, &["completed", "not_taken", "parked"]) > 0 {
                            continue;
                        }
                        if parked_keys.contains(key.as_str()) {
                            held.push((key, id));
                            continue;
                        }
                        let attempt = of(&id, &["stopped"]) + 1;
                        return Ok(Some((l, ev, Delivery { workflow: l.workflow.clone(), event_id: id, partition: p, key,
                            cursor_to: Some((source.clone(), idx as i64 + 1)), attempt, attempts, held })));
                    }
                }
            }
        }
    }
    Ok(None)
}

/// The platform scheduler's listener (`3g` §7). It delivers every event the domain's
/// trails hold to each operation whose ingress listens for it, one delivery at a time, until it owes
/// none. Each delivery is a run with its own execution record. Gives each run and its record.
#[allow(clippy::too_many_arguments)]
pub fn deliver(snap: &Snapshot, host: &Host, places_at: &Places, evidence: &Path, fuel: u64, overrides: &HashMap<String, Component>, ns: &str) -> Result<Vec<(Ran, String)>, String> {
    let ls = listeners(snap, ns)?;
    if ls.is_empty() {
        return Ok(Vec::new());
    }
    let (partitions, attempts) = listener_settings(snap)?;
    let path = places_at.data.join(ns).join("domain.db");
    let delivered = |store: &records::RecordStore, l: &Listener| list_of(&store.part_at(&store.place_of(l.word.as_deref()), "listener"), "deliveries").len();
    let mut out = Vec::new();
    loop {
        let mut store = records::RecordStore::open(path.clone())?;
        let trails = store.trails();
        let log: Vec<Value> = trails.iter().flat_map(|(_, l)| l.iter().cloned()).collect();
        let part_of = |l: &Listener| store.part_at(&store.place_of(l.word.as_deref()), "listener");
        let Some((l, ev, d)) = next_delivery(snap, &ls, &trails, &part_of, partitions, attempts)? else { break };
        let before = delivered(&store, l);
        // the listener settles each delivery in the listening workflow's own subdomain
        store.focus(l.word.as_deref());
        // a reply that names no request this domain made is forged: the listener settles it and runs nothing
        let ev = match (l.kind == "reply").then(|| with_about(&log, ev.clone())) {
            None => ev,
            Some(Ok(e)) => e,
            Some(Err(_)) => {
                settle(&mut store, &d, "not_taken", "");
                store.commit()?;
                continue;
            }
        };
        if !takes(snap, &store, &log, l, &ev)? {
            settle(&mut store, &d, "not_taken", "");
            store.commit()?;
            continue;
        }
        drop(store);
        // a relayed request acts for the member that asked, and names a record by that member's reference
        let caller = ev.str_at(&["initiating_actor_id"]).or_else(|| ev.str_at(&["from"])).unwrap_or("").to_string();
        let request = inputs_of(&l.path, &ev)?;
        let request = if l.kind == "service" { resolved(snap, places_at, ns, &l.workflow, &l.path, &caller, request)? } else { request };
        let cause = Cause { event: ev, path: l.path.clone(), name: l.name.clone() };
        out.push(serve_with(snap, host, places_at, evidence, &l.public, &Caller::declared(&caller, None), &request, fuel, overrides, Some(&cause), Some(&d), None)?);
        // each delivery commits its record, so the listener never owes the same attempt twice
        if delivered(&records::RecordStore::open(path.clone())?, l) != before + 1 {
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
    let mut store = records::RecordStore::open(places_at.data.join(ns).join("domain.db"))?;
    let holds = |place: &String| list_of(&store.part_at(place, "listener"), "parked").iter().any(|p| p.str_at(&["event_id"]) == Some(event_id));
    let place = store.places().into_iter().find(holds).ok_or_else(|| format!("no event {event_id} is parked"))?;
    let mut part = store.part_at(&place, "listener");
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
    store.set_part_at(&place, "listener", part);
    store.commit()?;
    deliver(snap, host, places_at, evidence, fuel, overrides, ns)
}

/// A repeat delivery of an event (E2), as a broker that delivers twice would make it. A listener
/// that has settled the event drops the repeat by its delivery key, the workflow and the
/// `event_id`, and a delivery record says so. Gives the number of repeats dropped.
pub fn deliver_again(snap: &Snapshot, places_at: &Places, ns: &str, event_id: &str) -> Result<usize, String> {
    let mut store = records::RecordStore::open(places_at.data.join(ns).join("domain.db"))?;
    let ev = store.every_entry().iter().flat_map(events_in).find(|ev| ev.str_at(&["event_id"]) == Some(event_id))
        .ok_or_else(|| format!("no trail holds the event {event_id}"))?;
    let mut dropped = 0;
    for l in listeners(snap, ns)?.iter().filter(|l| reaches(l, &ev)) {
        let place = store.place_of(l.word.as_deref());
        let mut part = store.part_at(&place, "listener");
        let mut deliveries = list_of(&part, "deliveries");
        let settled = deliveries.iter().any(|d| d.str_at(&["workflow"]) == Some(l.workflow.as_str()) && d.str_at(&["event_id"]) == Some(event_id)
            && matches!(d.str_at(&["outcome"]), Some("completed") | Some("not_taken") | Some("parked")));
        if settled {
            deliveries.push(map(vec![("attempt", Value::Int(0)), ("event_id", s(event_id)), ("outcome", s("repeat_dropped")), ("run", s("")), ("workflow", s(&l.workflow))]));
            part.insert("deliveries".into(), Value::List(deliveries));
            store.set_part_at(&place, "listener", part);
            dropped += 1;
        }
    }
    if dropped > 0 {
        store.commit()?;
    }
    Ok(dropped)
}

/// Start an operation as member `from` does, through the path `path` names, with the inputs a request
/// or a reply of that member would fill (U2). A check uses it in place of the relay: the run goes
/// through the path's own grant, and nothing reaches the listener's bookkeeping. No running platform
/// calls it.
#[allow(clippy::too_many_arguments)]
pub fn start_as_member(snap: &Snapshot, host: &Host, places_at: &Places, evidence: &Path, public: &str, from: &str, path: &str, request: &Map, fuel: u64,
    overrides: &HashMap<String, Component>) -> Result<(Ran, String), String> {
    let ns = snap.operations().iter().find(|o| o.operation == public).map(|o| o.namespace.clone()).ok_or_else(|| format!("the plan serves no operation {public}"))?;
    let l = listeners(snap, &ns)?.into_iter().find(|l| l.public == public && l.name == path && matches!(l.kind, "service" | "reply"))
        .ok_or_else(|| format!("{public} has no path {path} that a member's request or reply starts"))?;
    let contract = l.path.str_at(&["contract"]).unwrap_or("").to_string();
    // each start is a new event, so it names where the domain's store stands
    let db = places_at.data.join(&ns).join("domain.db");
    let sequence = if db.exists() { records::RecordStore::open(db)?.sequence() } else { 0 };
    let facts = vec![("from", s(from)), ("path", s(path)), ("sequence", Value::Int(sequence)), ("takes", Value::Map(request.clone()))];
    let id = digest(&canonical_value(&map(facts)).map_err(|r| r.0)?);
    let mut event = vec![("event_id", s(&id)), ("from", s(from))];
    if l.kind == "service" {
        event.push(("request", s(&contract)));
        if snap.artifacts.get(&contract).and_then(|c| c.str_at(&["declaration", "delivery"])) == Some("interactive") {
            event.push(("interactive", Value::Bool(true)));
        }
    } else {
        event.extend([("contract", s(&contract)), ("outcome", s(l.path.str_at(&["outcome"]).unwrap_or(""))), ("reply_to", s(&id))]);
    }
    let cause = Cause { event: map(event), path: l.path.clone(), name: l.name.clone() };
    serve_with(snap, host, places_at, evidence, public, &Caller::declared(from, None), request, fuel, overrides, Some(&cause), None, None)
}

/// An interactive request (`2g` §7.3): the provider runs its service path for `contract` at
/// once, for the member `from`, and the run gives its reply to the asking step alone. The provider's
/// own grant set grants the run, as for a queued request. The run writes no reply entry, no
/// request binding and no relay envelope, and its execution record keeps its outcome and never the
/// reply's fields. Gives the outcome and only the fields the contract's reply for it gives, or
/// nothing when the run stops or takes longer than `reply_within`.
#[allow(clippy::too_many_arguments)]
pub fn answer(snap: &Snapshot, host: &Host, places_at: &Places, evidence: &Path, fuel: u64, ns: &str, from: &str, contract: &str, takes: &Map)
    -> Result<Option<(String, Map)>, String> {
    let declared = snap.artifacts.get(contract).ok_or_else(|| format!("the snapshot holds no {contract}"))?;
    if declared.str_at(&["declaration", "delivery"]) != Some("interactive") {
        return Err(format!("{contract} is queued, so no step may ask it and wait"));
    }
    let within = int(declared.at(&["declaration", "reply_within"]));
    let l = listeners(snap, ns)?.into_iter().find(|l| l.kind == "service" && l.path.str_at(&["contract"]) == Some(contract))
        .ok_or_else(|| format!("no service path of {ns} takes {contract}"))?;
    let asked = map(vec![("contract", s(contract)), ("from", s(from)), ("takes", Value::Map(takes.clone()))]);
    let id = digest(&canonical_value(&asked).map_err(|r| r.0)?);
    let ev = map(vec![("event_id", s(&id)), ("from", s(from)), ("interactive", Value::Bool(true)), ("request", s(contract)), ("takes", Value::Map(takes.clone()))]);
    let request = resolved(snap, places_at, ns, &l.workflow, &l.path, from, inputs_of(&l.path, &ev)?)?;
    let cause = Cause { event: ev, path: l.path.clone(), name: l.name.clone() };
    let started = Instant::now();
    let (ran, _) = serve_with(snap, host, places_at, evidence, &l.public, &Caller::declared(from, None), &request, fuel, &HashMap::new(), Some(&cause), None, None)?;
    if ran.failure.is_some() || started.elapsed().as_secs() as i64 >= within {
        return Ok(None);
    }
    let gives: Vec<String> = declared.at(&["declaration", "replies"]).map(Value::list).unwrap_or(&[]).iter()
        .find(|r| r.str_at(&["outcome"]) == Some(ran.outcome.as_str())).and_then(|r| r.get("gives")).and_then(Value::as_map)
        .map(|m| m.0.iter().map(|(k, _)| k.clone()).collect()).unwrap_or_default();
    let mut given = Map(ran.response.0.iter().filter(|(k, _)| gives.contains(k)).cloned().collect());
    // a reply that gives `reference` gives the asker its own reference for the one record the run
    // found, and never the record's identity (D138)
    if gives.iter().any(|g| g == "reference") && given.get("reference").is_none() {
        if let Some(id) = found_one(&ran) {
            given.insert("reference".into(), s(&crate::reference(&places_at.data, ns, from, &id)?));
        }
    }
    Ok(Some((ran.outcome.clone(), given)))
}

/// The one record a run's last step found: the record a read gives, or the only record a selection
/// lists.
fn found_one(ran: &Ran) -> Option<String> {
    let out = &ran.path.last()?.outputs;
    if let Some(id) = out.get("record").and_then(|r| r.str_at(&["id"])) {
        return Some(id.to_string());
    }
    match out.get("records").map(Value::list) {
        Some([one]) => one.str_at(&["id"]).map(String::from),
        _ => None,
    }
}

/// A service path's inputs, with each one the request fills from `reference` resolved to the record
/// it names (decision 5): the input's intent declares the record type it references, and the platform
/// finds the record whose reference for the asking member is the one given. A reference that names no
/// record stays as given, so the run finds nothing.
pub(crate) fn resolved(snap: &Snapshot, places_at: &Places, ns: &str, workflow: &str, path: &Value, from: &str, mut request: Map) -> Result<Map, String> {
    for i in path.at(&["inputs"]).map(Value::list).unwrap_or(&[]) {
        if i.str_at(&["field"]) != Some("reference") {
            continue;
        }
        let input = i.str_at(&["input"]).unwrap_or("");
        let Some(of) = snap.artifacts.get(workflow).and_then(|w| w.str_at(&["declaration", "intent", "inputs", input, "of"])) else { continue };
        let (object, _) = snap.record_type(of)?;
        let given = request.get(input).and_then(Value::as_str).unwrap_or("").to_string();
        let store = records::RecordStore::open(places_at.data.join(ns).join("domain.db"))?;
        for (id, _) in store.records_of(&object).0 {
            if crate::reference(&places_at.data, ns, from, &id)? == given {
                request.insert(input.to_string(), s(&id));
                break;
            }
        }
    }
    Ok(request)
}

/// The platform's asker for one host (`2g` §7.3): it lets a caller ask a provider's
/// interactive service only when a permit names the caller and the contract, as the federation
/// manifest's `requests` do, and runs the provider's service path with [`answer`]. Any other ask,
/// and any ask whose provider stops, gets no reply.
pub fn asker(providers: Vec<(String, Snapshot)>, data: PathBuf, evidence: PathBuf, fuel: u64, permits: Vec<(String, String)>) -> Asker {
    let providers = Rc::new(providers);
    Rc::new(move |caller: &str, contract: &str, takes: &Map| {
        if !permits.iter().any(|(c, k)| c == caller && k == contract) {
            return None;
        }
        let ns = contract.split("::").next().unwrap_or("");
        let (_, snap) = providers.iter().find(|(n, _)| n == ns)?;
        let places = Places { data: data.clone(), ask: None };
        answer(snap, &Host::default(), &places, &evidence, fuel, ns, caller, contract, takes).ok().flatten()
    })
}

/// The asker a sealed manifest feeds (`2g` §7.3). It reads the manifest only from
/// its sealed, accepted snapshot, and refuses a caller whose seal the manifest does not pin, so only
/// the pinned release of a member may ask. It opens each provider a permit names from the manifest's
/// own store, by the seal the manifest pins, and lets [`asker`] admit only the manifest's `requests`.
pub fn federated(manifest: &Path, callers: &[&Snapshot], data: &Path, evidence: &Path, fuel: u64) -> Result<Asker, String> {
    use pgc_ri2_snapshot_format::{accept, names};
    accept::check(manifest)?;
    let decl = accept::artifacts(manifest)?.into_iter().map(|(_, a)| a)
        .find(|a| a.str_at(&["envelope", "kind"]) == Some("manifest"))
        .and_then(|a| a.get("declaration").cloned()).ok_or("the snapshot holds no manifest")?;
    let (_, _, store) = names::placed(manifest)?;
    let members: Vec<(String, String)> = decl.at(&["members"]).map(Value::list).unwrap_or(&[]).iter()
        .map(|m| (m.str_at(&["domain"]).unwrap_or("").to_string(), m.str_at(&["seal"]).unwrap_or("").to_string())).collect();
    for snap in callers {
        if !members.iter().any(|(_, seal)| *seal == snap.identity) {
            return Err(format!("the manifest pins no member whose seal is {}", snap.identity));
        }
    }
    let permits: Vec<(String, String)> = decl.at(&["requests"]).map(Value::list).unwrap_or(&[]).iter()
        .map(|r| (r.str_at(&["caller"]).unwrap_or("").to_string(), r.str_at(&["contract"]).unwrap_or("").to_string())).collect();
    let mut providers = Vec::new();
    for ns in permits.iter().map(|(_, k)| k.split("::").next().unwrap_or("").to_string()).collect::<BTreeSet<_>>() {
        let (_, seal) = members.iter().find(|(d, _)| *d == ns).ok_or_else(|| format!("the manifest permits a request of {ns}, which is no member"))?;
        providers.push((ns, Snapshot::open_complete(&names::locate(&store, seal)?)?));
    }
    Ok(asker(providers, data.to_path_buf(), evidence.to_path_buf(), fuel, permits))
}

/// A relayed reply with the record its request was about, which the caller's own trail keeps in the
/// request's entry. The record never left the caller's store.
pub(crate) fn with_about(log: &[Value], reply: Value) -> Result<Value, String> {
    let id = reply.str_at(&["reply_to"]).unwrap_or("").to_string();
    let about = log.iter().flat_map(|e| e.at(&["requested"]).map(Value::list).unwrap_or(&[]).to_vec())
        .find(|r| r.str_at(&["request_id"]) == Some(id.as_str())).and_then(|r| r.get("about").cloned())
        .ok_or_else(|| format!("a reply names request {id}, which this trail never made"))?;
    let mut out = reply.as_map().cloned().unwrap_or_default();
    out.insert("about".into(), about);
    Ok(Value::Map(out))
}

/// The platform's relay (`2g` §7): it reads the manifest only from its sealed,
/// accepted snapshot, and carries what [`relay_with`] says.
pub fn relay(manifest: &Path, places_at: &Places, now: i64) -> Result<Vec<(String, String)>, String> {
    use pgc_ri2_snapshot_format::accept;
    accept::check(manifest)?;
    let decl = accept::artifacts(manifest)?.into_iter().map(|(_, a)| a)
        .find(|a| a.str_at(&["envelope", "kind"]) == Some("manifest"))
        .and_then(|a| a.get("declaration").cloned()).ok_or("the snapshot holds no manifest")?;
    relay_with(&decl, places_at, now)
}

/// What the relay carries under a manifest's declaration: each event a subscription lists, into the
/// subscriber's trail; each service request the manifest permits, from the caller's trail into the
/// provider's, without the record it is about and naming the caller as its sender; and each reply,
/// back into the caller's trail. Each enters in an entry of its own, once. A request that comes again
/// under its identity with other content is refused, and the provider never sees it (decision 3).
/// Gives each copy as `(member, identity)`, and each refusal as `(member, "refused <identity>")`.
pub fn relay_with(decl: &Value, places_at: &Places, now: i64) -> Result<Vec<(String, String)>, String> {
    let members: BTreeSet<&str> = decl.at(&["members"]).map(Value::list).unwrap_or(&[]).iter().filter_map(|m| m.str_at(&["domain"])).collect();
    let mut out = Vec::new();
    for sub in decl.at(&["subscriptions"]).map(Value::list).unwrap_or(&[]) {
        let (publisher, event, subscriber) = (sub.str_at(&["publisher"]).unwrap_or(""), sub.str_at(&["event"]).unwrap_or(""), sub.str_at(&["subscriber"]).unwrap_or(""));
        if !members.contains(publisher) || !members.contains(subscriber) {
            return Err(format!("the manifest subscribes {subscriber} to {publisher}, and one of them is no member"));
        }
        let published: Vec<Value> = records::RecordStore::open(places_at.data.join(publisher).join("domain.db"))?.every_entry().iter()
            .flat_map(|e| e.at(&["announced"]).map(Value::list).unwrap_or(&[]).to_vec())
            .filter(|ev| ev.str_at(&["event"]) == Some(event)).collect();
        if published.is_empty() {
            continue;
        }
        let mut store = records::RecordStore::open(places_at.data.join(subscriber).join("domain.db"))?;
        let mut held: BTreeSet<String> = store.every_entry().iter().flat_map(events_in).filter_map(|ev| ev.str_at(&["event_id"]).map(String::from)).collect();
        for ev in published {
            let id = ev.str_at(&["event_id"]).unwrap_or("").to_string();
            if !held.insert(id.clone()) {
                continue;
            }
            store.append_log(map(vec![("at", s(&iso_of(now))), ("relayed_event", ev)]));
            store.commit()?;
            out.push((subscriber.to_string(), id));
        }
    }
    for permit in decl.at(&["requests"]).map(Value::list).unwrap_or(&[]) {
        let (caller, contract) = (permit.str_at(&["caller"]).unwrap_or(""), permit.str_at(&["contract"]).unwrap_or(""));
        let provider = contract.split("::").next().unwrap_or("");
        if !members.contains(caller) || !members.contains(provider) {
            return Err(format!("the manifest lets {caller} ask {contract}, and {caller} or {provider} is no member"));
        }
        let trail = |m: &str| records::RecordStore::open(places_at.data.join(m).join("domain.db"));
        let entries = |m: &str, key: &str| -> Result<Vec<Value>, String> {
            Ok(trail(m)?.every_entry().iter().flat_map(|e| e.at(&[key]).map(|v| match v { Value::List(l) => l.clone(), one => vec![one.clone()] }).unwrap_or_default())
                .filter(|x| x.str_at(&["contract"]) == Some(contract)).collect())
        };
        // the requests, without the record each is about, into the provider's trail
        let asked: Vec<Value> = entries(caller, "requested")?.into_iter().filter(|r| r.str_at(&["provider"]) == Some(provider)).collect();
        if !asked.is_empty() {
            let mut store = trail(provider)?;
            let held: Vec<Value> = store.every_entry().iter().filter_map(|e| e.get("relayed_request").cloned()).collect();
            for r in asked {
                let id = r.str_at(&["request_id"]).unwrap_or("").to_string();
                let copy = map(vec![("event_id", s(&id)), ("from", s(caller)), ("request", s(contract)), ("takes", r.get("takes").cloned().unwrap_or(Value::Map(Map::default())))]);
                match held.iter().find(|h| h.str_at(&["event_id"]) == Some(id.as_str()) && h.str_at(&["from"]) == Some(caller)) {
                    Some(h) if *h == copy => continue,
                    Some(_) => { out.push((provider.to_string(), format!("refused {id}"))); continue; }
                    None => {}
                }
                store.append_log(map(vec![("at", s(&iso_of(now))), ("relayed_request", copy)]));
                store.commit()?;
                out.push((provider.to_string(), id));
            }
        }
        // the replies, back into the caller's trail
        let replies: Vec<Value> = entries(provider, "replied")?.into_iter().filter(|r| r.str_at(&["to"]) == Some(caller)).collect();
        if !replies.is_empty() {
            let mut store = trail(caller)?;
            let held: BTreeSet<String> = store.every_entry().iter().filter_map(|e| e.at(&["relayed_reply", "event_id"]).and_then(Value::as_str).map(String::from)).collect();
            for r in replies {
                let id = r.str_at(&["reply_id"]).unwrap_or("").to_string();
                if held.contains(&id) {
                    continue;
                }
                let copy = map(vec![("contract", s(contract)), ("event_id", s(&id)), ("from", s(provider)), ("gives", r.get("gives").cloned().unwrap_or(Value::Map(Map::default()))),
                    ("outcome", s(r.str_at(&["outcome"]).unwrap_or(""))), ("reply_to", s(r.str_at(&["reply_to"]).unwrap_or("")))]);
                store.append_log(map(vec![("at", s(&iso_of(now))), ("relayed_reply", copy)]));
                store.commit()?;
                out.push((caller.to_string(), id));
            }
        }
    }
    Ok(out)
}

/// The declaration of the manifest that a sealed, accepted snapshot holds.
pub fn manifest_of(manifest: &Path) -> Result<Value, String> {
    use pgc_ri2_snapshot_format::accept;
    accept::check(manifest)?;
    accept::artifacts(manifest)?.into_iter().map(|(_, a)| a)
        .find(|a| a.str_at(&["envelope", "kind"]) == Some("manifest"))
        .and_then(|a| a.get("declaration").cloned()).ok_or_else(|| "the snapshot holds no manifest".to_string())
}

/// The part of a manifest's declaration that joins only `members` to one another, for a node that relays
/// between the members it runs. What crosses to another node goes over the link.
pub fn narrowed(decl: &Value, members: &[String]) -> Value {
    let runs = |v: Option<&str>| v.is_some_and(|m| members.iter().any(|x| x == m));
    let mut out = decl.as_map().cloned().unwrap_or_default();
    let mut keep = |key: &str, both: &dyn Fn(&Value) -> bool| {
        let kept = decl.at(&[key]).map(Value::list).unwrap_or(&[]).iter().filter(|v| both(v)).cloned().collect();
        out.insert(key.to_string(), Value::List(kept));
    };
    keep("members", &|m| runs(m.str_at(&["domain"])));
    keep("subscriptions", &|s| runs(s.str_at(&["publisher"])) && runs(s.str_at(&["subscriber"])));
    keep("requests", &|r| runs(r.str_at(&["caller"])) && runs(r.str_at(&["contract"]).and_then(|c| c.split("::").next())));
    Value::Map(out)
}

/// Each entry of `log` under `key` whose contract is `contract`, one entry or a list of them.
fn entries_of(log: &[Value], key: &str, contract: &str) -> Vec<Value> {
    log.iter().flat_map(|e| e.at(&[key]).map(|v| match v { Value::List(l) => l.clone(), one => vec![one.clone()] }).unwrap_or_default())
        .filter(|x| x.str_at(&["contract"]) == Some(contract)).collect()
}

/// What member `me` offers its peers across a link (D135): each event a subscription lists that
/// `me` published, each service request `me` made that the manifest permits, without the record it
/// is about, and each reply `me` gave to a permitted request. Each item is `{entry, kind, to}`, where
/// `entry` is the copy [`relay_with`] writes into the receiver's trail.
pub fn outbox(decl: &Value, places_at: &Places, me: &str) -> Result<Vec<Value>, String> {
    let log = records::RecordStore::open(places_at.data.join(me).join("domain.db"))?.every_entry();
    let item = |kind: &str, to: &str, entry: Value| map(vec![("entry", entry), ("kind", s(kind)), ("to", s(to))]);
    let mut out = Vec::new();
    for sub in decl.at(&["subscriptions"]).map(Value::list).unwrap_or(&[]) {
        if sub.str_at(&["publisher"]) != Some(me) {
            continue;
        }
        let event = sub.str_at(&["event"]);
        let to = sub.str_at(&["subscriber"]).unwrap_or("");
        for ev in log.iter().flat_map(|e| e.at(&["announced"]).map(Value::list).unwrap_or(&[]).to_vec()).filter(|ev| ev.str_at(&["event"]) == event) {
            out.push(item("event", to, ev));
        }
    }
    for permit in decl.at(&["requests"]).map(Value::list).unwrap_or(&[]) {
        let (caller, contract) = (permit.str_at(&["caller"]).unwrap_or(""), permit.str_at(&["contract"]).unwrap_or(""));
        let provider = contract.split("::").next().unwrap_or("");
        if caller == me {
            for r in entries_of(&log, "requested", contract).into_iter().filter(|r| r.str_at(&["provider"]) == Some(provider)) {
                let copy = map(vec![("event_id", s(r.str_at(&["request_id"]).unwrap_or(""))), ("from", s(me)), ("request", s(contract)),
                    ("takes", r.get("takes").cloned().unwrap_or(Value::Map(Map::default())))]);
                out.push(item("request", provider, copy));
            }
        }
        if provider == me {
            for r in entries_of(&log, "replied", contract).into_iter().filter(|r| r.str_at(&["to"]) == Some(caller)) {
                let copy = map(vec![("contract", s(contract)), ("event_id", s(r.str_at(&["reply_id"]).unwrap_or(""))), ("from", s(me)),
                    ("gives", r.get("gives").cloned().unwrap_or(Value::Map(Map::default()))), ("outcome", s(r.str_at(&["outcome"]).unwrap_or(""))),
                    ("reply_to", s(r.str_at(&["reply_to"]).unwrap_or("")))]);
                out.push(item("reply", caller, copy));
            }
        }
    }
    Ok(out)
}

/// Take one item that the peer `from` sends member `me` across a link (D135), under the manifest's
/// declaration, as [`relay_with`] takes it on one platform. It refuses an item for another recipient,
/// a sender that is no member, an event no subscription lists, a request or a reply the manifest does
/// not permit between the two, a copy that names another sender, and a request identity that comes
/// again with other content. It gives `admitted` when the entry joins `me`'s trail, and `held` when
/// the trail holds it already.
pub fn inbox(decl: &Value, places_at: &Places, me: &str, from: &str, item: &Value, now: i64) -> Result<&'static str, String> {
    let members: BTreeSet<&str> = decl.at(&["members"]).map(Value::list).unwrap_or(&[]).iter().filter_map(|m| m.str_at(&["domain"])).collect();
    if !members.contains(from) || !members.contains(me) || from == me {
        return Err(format!("{from} is no other member of the federation"));
    }
    if item.str_at(&["to"]) != Some(me) {
        return Err(format!("the item names the recipient {}, and this is {me}", item.str_at(&["to"]).unwrap_or("nobody")));
    }
    let entry = item.get("entry").cloned().ok_or("the item carries no entry")?;
    let id = entry.str_at(&["event_id"]).unwrap_or("").to_string();
    let permits = decl.at(&["requests"]).map(Value::list).unwrap_or(&[]);
    let permitted = |caller: &str, contract: &str| permits.iter().any(|p| p.str_at(&["caller"]) == Some(caller) && p.str_at(&["contract"]) == Some(contract));
    let mut store = records::RecordStore::open(places_at.data.join(me).join("domain.db"))?;
    let log = store.every_entry();
    let (key, held) = match item.str_at(&["kind"]) {
        Some("event") => {
            let listed = decl.at(&["subscriptions"]).map(Value::list).unwrap_or(&[]).iter().any(|sub| sub.str_at(&["publisher"]) == Some(from)
                && sub.str_at(&["subscriber"]) == Some(me) && entry.str_at(&["event"]) == sub.str_at(&["event"]));
            if !listed {
                return Err(format!("the manifest subscribes {me} to no such event of {from}"));
            }
            ("relayed_event", log.iter().flat_map(events_in).any(|ev| ev.str_at(&["event_id"]) == Some(id.as_str())))
        }
        Some("request") => {
            let contract = entry.str_at(&["request"]).unwrap_or("");
            if !permitted(from, contract) || contract.split("::").next() != Some(me) {
                return Err(format!("the manifest permits {from} no request of {contract}"));
            }
            if entry.str_at(&["from"]) != Some(from) {
                return Err(format!("the request names the sender {}, and {from} sent it", entry.str_at(&["from"]).unwrap_or("nobody")));
            }
            match log.iter().filter_map(|e| e.get("relayed_request")).find(|h| h.str_at(&["event_id"]) == Some(id.as_str()) && h.str_at(&["from"]) == Some(from)) {
                Some(h) if *h != entry => return Err(format!("refused {id}: the request identity comes again with other content")),
                found => ("relayed_request", found.is_some()),
            }
        }
        Some("reply") => {
            let contract = entry.str_at(&["contract"]).unwrap_or("");
            if !permitted(me, contract) || contract.split("::").next() != Some(from) {
                return Err(format!("the manifest permits no reply from {from} for {contract}"));
            }
            if entry.str_at(&["from"]) != Some(from) {
                return Err(format!("the reply names the sender {}, and {from} sent it", entry.str_at(&["from"]).unwrap_or("nobody")));
            }
            ("relayed_reply", log.iter().any(|e| e.at(&["relayed_reply", "event_id"]).and_then(Value::as_str) == Some(id.as_str())))
        }
        other => return Err(format!("the item's kind is {other:?}, and a link carries an event, a request or a reply")),
    };
    if held {
        return Ok("held");
    }
    store.append_log(map(vec![("at", s(&iso_of(now))), (key, entry)]));
    store.commit()?;
    Ok("admitted")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn requested(id: &str, record: &str) -> Value {
        map(vec![("requested", Value::List(vec![map(vec![("about", map(vec![("record", s(record)), ("state", s("contact"))])),
            ("contract", s("p::DBSC_NOTICE")), ("request_id", s(id))])]))])
    }

    fn reply(from: &str, to: &str, record: &str) -> Value {
        map(vec![("about", map(vec![("record", s(record)), ("state", s("contact"))])), ("contract", s("p::DBSC_NOTICE")), ("from", s(from)), ("reply_to", s(to))])
    }

    /// The caller takes a reply only from the contract's provider, and only to its latest request
    /// about the record (decision 4, SF-16, SF-18).
    #[test]
    fn only_the_provider_s_reply_to_the_latest_request_is_taken() {
        let log = vec![requested("first", "1"), requested("other", "2"), requested("retry", "1")];
        assert!(answers_pending(&log, &reply("p", "retry", "1")), "the reply to the retry is taken");
        assert!(!answers_pending(&log, &reply("p", "first", "1")), "the earlier attempt's late reply is not");
        assert!(!answers_pending(&log, &reply("q", "retry", "1")), "another member's reply is not");
        assert!(!answers_pending(&log, &reply("p", "forged", "1")), "a reply to no request is not");
        assert!(answers_pending(&log, &reply("p", "other", "2")), "each record keeps its own latest request");
    }
}
