//! `run-state-cases <snapshot> <cases.json> --evidence <dir> --fuel <units>`: run a domain's state
//! cases (SW-nn), each from an empty data folder, through the runtime's own door.
//!
//! A case lists `steps`, then what it `expect`s of the store. A step is one of:
//! - `{"ready": "<outcome>"}`: readiness runs, and each of its `CREATE_RECORD_TYPE` calls gives the outcome;
//! - `{"assign": "<role>", "by": "<owner>", "principal": "<person>"}`: the owner gives a person a role, or
//!   is refused when the step expects `refused`;
//! - a request: its `caller`, `operation`, `request` and the outcome it must `expect`. It may name
//!   `role`, the role its caller acts in; `path`, for a caller who is another member, the path its
//!   request or reply starts the run through; `proves: "nothing"`, for a caller who only states a
//!   name; `known_as`, the reference the member that signs people in gives for the caller; `as`, to keep the identifier its run gives for later
//!   `@name`s; `request_id`, its request identity; `replay: true`, when its run must return an earlier
//!   run's committed outcome; `unchanged: true`, when the store's records must stay as they were;
//!   `response`, the exact public response; `refused_by`, the rule that must refuse the run; `says`,
//!   the sentence the caller must read;
//!   `fails_with`, a text the cause of a stopped run must hold; `shows_only`, the fields a read may
//!   show, so each record its response gives holds no other; `lists`, the records its response gives,
//!   in order, each by the fields it shows; `count`, how many records the response gives; `ids_in_order: true`, when those records are identifiers 1, 2, 3 and on; and `revision`,
//!   the revision its last state step gives;
//! - `{"block": "<name>"}` and `{"unblock": "<name>"}`: put a folder in the way of the file `<name>`
//!   beside the store, and take it away, so a write there fails;
//! - `{"commits": "<how>", "of": "<place>"}`: from here on, a run still reads that place of the store,
//!   and each commit to it fails: before it writes anything when `<how>` is `blocked`, and when it is
//!   `stopped` halfway, with a part of it written. `free` lets commits through again;
//! - `{"repeat": <n>, "step": <request>}`: the request `n` times, each `{n}` in its request's text
//!   replaced by the time's number, from 1;
//! - `{"race": [<first>, <second>]}`: two requests race for the store. The second runs whole just
//!   before the first commits. The first loses the revision check and runs again when the second
//!   moved something it read or changed, and otherwise commits on top of the second. A request in a
//!   step may name `attempts`, how many attempts its run takes;
//!
//! A case's `expect` may name `records`, how many of each type the store holds; `fields`, field values
//! of named records; `revision`, the revisions their envelopes hold; `view`, the keys each view
//! holds for each type; `last_announced`, how many events the last log entry announced; and
//! `last_event_fields`, every field those events carry. A case that names `deterministic: true` runs
//! twice from empty, and the identities of every event it announced must match. Every case runs with
//! the stand-in secret as its domain's secret, as run cases do.

mod given;

use pgc_ri2_host::Host;
use pgc_ri2_runtime::records::RecordStore;
use pgc_ri2_runtime::storage::{Format, Store};
use pgc_ri2_runtime::{activate, json, racing, readiness, Places, Ran, Snapshot};
use pgc_ri2_snapshot_format::{Map, Value};
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;

const USAGE: &str = "usage: run-state-cases <snapshot> <cases.json> --evidence <dir> --fuel <units>";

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

/// The request with each `@name` replaced by the identifier the step named `as: name` was given.
fn resolve(v: &Value, ids: &HashMap<String, String>) -> Result<Value, String> {
    Ok(match v {
        Value::Str(s) if s.starts_with('@') => Value::Str(ids.get(&s[1..]).cloned().ok_or_else(|| format!("{s} names no earlier step's `as`"))?),
        Value::Map(m) => Value::Map(Map(m.0.iter().map(|(k, x)| resolve(x, ids).map(|r| (k.clone(), r))).collect::<Result<_, _>>()?)),
        other => other.clone(),
    })
}

/// A step with each `{n}` in its text replaced by `k`.
fn numbered(v: &Value, k: i64) -> Value {
    match v {
        Value::Str(t) => Value::Str(t.replace("{n}", &k.to_string())),
        Value::Map(m) => Value::Map(Map(m.0.iter().map(|(a, x)| (a.clone(), numbered(x, k))).collect())),
        Value::List(l) => Value::List(l.iter().map(|x| numbered(x, k)).collect()),
        other => other.clone(),
    }
}

struct Ctx {
    snapshot: PathBuf,
    data: PathBuf,
    evidence: PathBuf,
    fuel: u64,
}

/// Make each later commit to `place` fail, `blocked` before it writes or `stopped` halfway, or make
/// commits there `free` again.
fn plant(at: &Store, place: &str, how: &str) -> Result<(), String> {
    let file = at.file(place);
    if !file.is_file() || !["blocked", "stopped", "free"].contains(&how) {
        return Err(format!("commits cannot be `{how}` of `{place}`: {} is no file of the store, or no step says it so", file.display()));
    }
    let says = |e: std::io::Error| format!("{}: {e}", file.display());
    let read_only = |path: &Path, on: bool| {
        let mut mode = std::fs::metadata(path)?.permissions();
        mode.set_readonly(on);
        std::fs::set_permissions(path, mode)
    };
    match at.format {
        // a commit writes a new file beside the old one, then renames it. A read-only folder takes no
        // new file, so the commit fails at once. With the file beside in place already, the commit
        // fills it, and fails at the rename
        Format::Json => {
            let beside = at.folder.join(format!("{}.next", file.file_name().and_then(|n| n.to_str()).unwrap_or("")));
            read_only(&at.folder, false).map_err(says)?;
            if how == "stopped" {
                std::fs::write(&beside, b"").map_err(says)?;
            } else if beside.exists() {
                std::fs::remove_file(&beside).map_err(says)?;
            }
            read_only(&at.folder, how != "free").map_err(says)
        }
        // a commit replaces the rows of one table after another. A read-only database takes none, and
        // a trigger stops the commit when it reaches the trail
        Format::Sqlite => {
            read_only(&file, false).map_err(says)?;
            let trigger = if how == "stopped" { "CREATE TRIGGER planted_stop BEFORE INSERT ON trail BEGIN SELECT RAISE(ABORT, 'a planted stop'); END" } else { "DROP TRIGGER IF EXISTS planted_stop" };
            rusqlite::Connection::open(&file).and_then(|c| c.execute_batch(trigger)).map_err(|e| format!("{}: {e}", file.display()))?;
            read_only(&file, how == "blocked").map_err(says)
        }
    }
}

/// Serve one request step, and give its run.
fn serve(snap: &Snapshot, cx: &Ctx, step: &Value, ids: &HashMap<String, String>) -> Result<Ran, String> {
    let caller = step.str_at(&["caller"]).ok_or("a request step names no caller")?;
    let public = step.str_at(&["operation"]).ok_or("a request step names no operation")?;
    let request = match resolve(step.get("request").unwrap_or(&Value::Map(Map::default())), ids)? {
        Value::Map(m) => m,
        _ => return Err("a step's request is not a mapping".into()),
    };
    let places = Places::of(snap, &cx.data, given::sign_in_stand_in(snap, step))?;
    Ok(given::send(snap, &Host::default(), &places, &cx.evidence, public, caller, step, &request, cx.fuel, &HashMap::new(), step.str_at(&["request_id"]))?.0 .0)
}

/// What a request step's run gave, against what the step expects.
fn judge(step: &Value, ran: &Ran, n: usize, before: &Map, after: &Map, ids: &mut HashMap<String, String>, wrong: &mut Vec<String>) {
    let want = step.str_at(&["expect"]).unwrap_or("");
    if ran.outcome != want {
        wrong.push(format!("step {n} ends in {}{}, and expects {want}", ran.outcome, ran.failure.as_ref().map(|f| format!(" ({f})")).unwrap_or_default()));
    }
    if let Some(rule) = step.str_at(&["refused_by"]) {
        if ran.refused_by.as_deref() != Some(rule) {
            wrong.push(format!("step {n} is refused by {:?}, and expects {rule}", ran.refused_by));
        }
    }
    if let Some(sentence) = step.str_at(&["says"]) {
        if ran.says.as_deref() != Some(sentence) {
            wrong.push(format!("step {n} says {:?}, and expects {sentence:?}", ran.says));
        }
    }
    if let Some(failure) = step.str_at(&["fails_with"]) {
        if !ran.failure.as_ref().is_some_and(|f| f.contains(failure)) {
            wrong.push(format!("step {n} fails with {:?}, and expects {failure}", ran.failure));
        }
    }
    if let Some(Value::Int(times)) = step.get("attempts") {
        if ran.attempts as i64 != *times {
            wrong.push(format!("step {n} takes {} attempts, and expects {times}", ran.attempts));
        }
    }
    if step.get("replay") == Some(&Value::Bool(true)) && ran.replay_of.is_none() {
        wrong.push(format!("step {n} runs again, and expects the earlier run's outcome"));
    }
    if step.get("unchanged") == Some(&Value::Bool(true)) && format!("{before:?}") != format!("{after:?}") {
        wrong.push(format!("step {n} changes the store's records, and expects none changed"));
    }
    // only the public response counts: what a caller sees (H5)
    let given: Vec<Value> = ran.response.get("records").map(|r| r.list().to_vec())
        .or_else(|| ran.response.get("record").map(|r| vec![Value::Map(Map(vec![("record".into(), r.clone())]))])).unwrap_or_default();
    if let Some(want) = step.get("response") {
        if &Value::Map(ran.response.clone()) != want {
            wrong.push(format!("step {n} responds {:?}, and expects {want:?}", ran.response));
        }
    }
    if step.get("ids_in_order") == Some(&Value::Bool(true)) {
        let ids: Vec<String> = given.iter().map(|r| r.str_at(&["id"]).unwrap_or("").to_string()).collect();
        if ids.iter().enumerate().any(|(i, id)| *id != (i + 1).to_string()) {
            wrong.push(format!("step {n} gives identifiers out of creation order"));
        }
    }
    if let Some(want) = step.get("revision") {
        let got = ran.path.iter().rev().find_map(|p| p.outputs.get("revision").cloned());
        if got.as_ref() != Some(want) {
            wrong.push(format!("step {n} gives revision {got:?}, and expects {want:?}"));
        }
    }
    if let Some(allowed) = step.get("shows_only").map(Value::list) {
        for row in &given {
            for (k, _) in row.get("record").and_then(Value::as_map).map(|m| m.0.clone()).unwrap_or_default() {
                if !allowed.contains(&Value::Str(k.clone())) {
                    wrong.push(format!("step {n} shows `{k}`, which it may not"));
                }
            }
        }
    }
    if let Some(want) = step.get("lists") {
        let want = want.list().iter().map(|r| resolve(r, ids)).collect::<Result<Vec<_>, _>>();
        let shown: Vec<Value> = given.iter().filter_map(|r| r.get("record").cloned()).collect();
        if want.as_ref() != Ok(&shown) {
            wrong.push(format!("step {n} lists {shown:?}, and expects {want:?}"));
        }
    }
    if let Some(Value::Int(want)) = step.get("count") {
        if given.len() as i64 != *want {
            wrong.push(format!("step {n} gives {} records, and expects {want}", given.len()));
        }
    }
    if let Some(name) = step.str_at(&["as"]) {
        match ran.path.iter().rev().find_map(|s| s.outputs.get("id").and_then(Value::as_str)) {
            Some(id) => {
                ids.insert(name.to_string(), id.to_string());
            }
            None => wrong.push(format!("step {n} names `as: {name}`, and its run gives no id")),
        }
    }
}

fn run_case(snap: &Snapshot, cx: &Ctx, ns: &str, case: &Value) -> Result<(Vec<String>, Vec<String>), String> {
    let _ = std::fs::remove_dir_all(&cx.data);
    std::fs::create_dir_all(&cx.data).map_err(|e| e.to_string())?;
    given::stand_in_secret(&cx.data, ns)?;
    let at = snap.store(&cx.data, ns)?;
    let open = || RecordStore::open(at.clone());
    let mut ids = HashMap::new();
    let mut wrong = Vec::new();
    for (i, step) in case.get("steps").map(Value::list).unwrap_or(&[]).iter().enumerate() {
        let n = i + 1;
        if let Some(want) = step.str_at(&["ready"]) {
            // the operator activates the release at the revision readiness reports
            let expected = readiness(snap, &cx.data)?.into_iter().map(|r| (r.namespace, r.revision)).collect();
            for (space, kind, outcome) in activate(snap, &cx.data, &expected)? {
                if outcome != want {
                    wrong.push(format!("step {n}: readiness gives {outcome} for {space} {kind}, and expects {want}"));
                }
            }
            continue;
        }
        if step.str_at(&["assign"]).is_some() {
            match (given::assign(snap, &cx.data, &cx.evidence, ns, step), step.str_at(&["expect"])) {
                (Err(_), Some("refused")) => {}
                (Ok(_), Some("refused")) => wrong.push(format!("step {n} assigns the role, and expects a refusal")),
                (done, _) => { done.map_err(|e| format!("step {n}: {e}"))?; }
            }
            continue;
        }
        if let Some(name) = step.str_at(&["block"]) {
            let file = at.folder.join(name);
            if file.is_file() {
                std::fs::remove_file(&file).map_err(|e| e.to_string())?;
            }
            std::fs::create_dir_all(&file).map_err(|e| e.to_string())?;
            continue;
        }
        if let Some(name) = step.str_at(&["unblock"]) {
            std::fs::remove_dir_all(at.folder.join(name)).map_err(|e| e.to_string())?;
            continue;
        }
        if let Some(how) = step.str_at(&["commits"]) {
            plant(&at, step.str_at(&["of"]).unwrap_or(""), how).map_err(|e| format!("step {n}: {e}"))?;
            continue;
        }
        if let (Some(Value::Int(times)), Some(each)) = (step.get("repeat"), step.get("step")) {
            for k in 1..=*times {
                let one = numbered(each, k);
                let before = open()?.part("records");
                let ran = serve(snap, cx, &one, &ids)?;
                judge(&one, &ran, n, &before, &open()?.part("records"), &mut ids, &mut wrong);
            }
            continue;
        }
        let before = open()?.part("records");
        if let Some(pair) = step.get("race").map(Value::list) {
            let [first, second] = pair else { return Err(format!("step {n}: a race names two requests")) };
            let given: Rc<RefCell<Option<Result<Ran, String>>>> = Rc::new(RefCell::new(None));
            let (slot, second_step, ids_now) = (given.clone(), second.clone(), ids.clone());
            let (snapshot, data, evidence, fuel) = (cx.snapshot.clone(), cx.data.clone(), cx.evidence.clone(), cx.fuel);
            let between = Box::new(move || {
                let cx = Ctx { snapshot: snapshot.clone(), data, evidence, fuel };
                let out = Snapshot::open_complete(&snapshot).and_then(|s| serve(&s, &cx, &second_step, &ids_now));
                *slot.borrow_mut() = Some(out);
            });
            let ran = racing(between, || serve(snap, cx, first, &ids))?;
            let second_ran = given.borrow_mut().take().ok_or_else(|| format!("step {n}: the first request never reached a commit, so the second never ran"))??;
            let after = open()?.part("records");
            judge(second, &second_ran, n, &before, &after, &mut ids, &mut wrong);
            judge(first, &ran, n, &before, &after, &mut ids, &mut wrong);
            continue;
        }
        let ran = serve(snap, cx, step, &ids)?;
        let after = open()?.part("records");
        judge(step, &ran, n, &before, &after, &mut ids, &mut wrong);
    }
    let store = open()?;
    let expect = case.get("expect").cloned().unwrap_or(Value::Map(Map::default()));
    let id_of = |name: &str| ids.get(name.trim_start_matches('@')).cloned().unwrap_or_default();
    for (kind, want) in expect.get("records").and_then(Value::as_map).map(|m| m.0.clone()).unwrap_or_default() {
        let held = store.records_of(&kind).0.len() as i64;
        if Some(&Value::Int(held)) != Some(&want) {
            wrong.push(format!("the store holds {held} `{kind}` records, and expects {want:?}"));
        }
    }
    for (kind, named) in expect.get("fields").and_then(Value::as_map).map(|m| m.0.clone()).unwrap_or_default() {
        for (name, fields) in named.as_map().map(|m| m.0.clone()).unwrap_or_default() {
            let record = store.records_of(&kind).get(&id_of(&name)).cloned();
            for (f, v) in fields.as_map().map(|m| m.0.clone()).unwrap_or_default() {
                if record.as_ref().and_then(|r| r.get(&f)) != Some(&v) {
                    wrong.push(format!("{kind} {name} holds {:?} in `{f}`, and expects {v:?}", record.as_ref().and_then(|r| r.get(&f))));
                }
            }
        }
    }
    for (kind, named) in expect.get("revision").and_then(Value::as_map).map(|m| m.0.clone()).unwrap_or_default() {
        for (name, want) in named.as_map().map(|m| m.0.clone()).unwrap_or_default() {
            let held = store.envelope(&kind, &id_of(&name)).and_then(|e| e.get("revision").cloned());
            if held.as_ref() != Some(&want) {
                wrong.push(format!("{kind} {name} is at revision {held:?}, and expects {want:?}"));
            }
        }
    }
    for (file, types) in expect.get("view").and_then(Value::as_map).map(|m| m.0.clone()).unwrap_or_default() {
        let path = cx.data.join(ns).join(format!("{file}.json"));
        let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let view = json::read(&text)?;
        for (kind, keys) in types.as_map().map(|m| m.0.clone()).unwrap_or_default() {
            let held: Vec<Value> = view.get(&kind).and_then(Value::as_map).map(|m| m.0.iter().map(|(k, _)| Value::Str(k.clone())).collect()).unwrap_or_default();
            if Value::List(held.clone()) != keys {
                wrong.push(format!("the view {file} holds {held:?} for `{kind}`, and expects {keys:?}"));
            }
        }
    }
    // the last run's entry is the newest of the domain's request log
    let entries = store.request_log();
    let last = entries.last().cloned().unwrap_or(Value::Map(Map::default()));
    let announced = last.get("announced").map(Value::list).unwrap_or(&[]).to_vec();
    if let Some(Value::Int(want)) = expect.get("last_announced") {
        if announced.len() as i64 != *want {
            wrong.push(format!("the last run announced {} events, and expects {want}", announced.len()));
        }
    }
    if let Some(want) = expect.get("last_event_fields") {
        let mut fields: Vec<String> = announced.iter().flat_map(|e| e.get("carries").map(Value::list).unwrap_or(&[]).to_vec())
            .flat_map(|c| c.get("fields").and_then(Value::as_map).map(|m| m.0.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>()).unwrap_or_default()).collect();
        fields.sort();
        fields.dedup();
        if Value::List(fields.iter().map(|f| Value::Str(f.clone())).collect()) != *want {
            wrong.push(format!("the last run's events carry {fields:?}, and expect {want:?}"));
        }
    }
    let events: Vec<String> = entries.iter().flat_map(|e| e.get("announced").map(Value::list).unwrap_or(&[]).to_vec())
        .filter_map(|a| a.str_at(&["event_id"]).map(String::from)).collect();
    let _ = std::fs::remove_dir_all(&cx.data);
    Ok((wrong, events))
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
    let [snapshot, cases] = <[String; 2]>::try_from(plain).map_err(|_| USAGE)?;
    if let Some(k) = flags.keys().find(|k| !["evidence", "fuel"].contains(&k.as_str())) {
        return Err(format!("--{k} is not a flag of run-state-cases. {USAGE}"));
    }
    let flag = |k: &str| flags.get(k).cloned().ok_or(USAGE.to_string());
    let snap = Snapshot::open_complete(Path::new(&snapshot))?;
    let text = std::fs::read_to_string(&cases).map_err(|e| format!("{cases}: {e}"))?;
    let file = json::read(&text).map_err(|e| format!("{cases}: {e}"))?;
    let ns = file.str_at(&["domain"]).ok_or("the cases name no `domain`")?;
    let cx = Ctx {
        snapshot: PathBuf::from(&snapshot),
        data: std::env::temp_dir().join(format!("pgc-state-cases-{}", std::process::id())),
        evidence: PathBuf::from(flag("evidence")?),
        fuel: flag("fuel")?.parse::<u64>().map_err(|e| format!("--fuel: {e}"))?,
    };
    let (mut ran, mut failed) = (0, 0);
    for case in file.get("cases").map(Value::list).unwrap_or(&[]) {
        let name = case.str_at(&["case"]).unwrap_or("a case");
        if let Some(by) = case.str_at(&["proved_by"]) {
            println!("elsewhere {name}: {by}");
            continue;
        }
        ran += 1;
        let (mut wrong, events) = run_case(&snap, &cx, ns, case)?;
        if case.get("deterministic") == Some(&Value::Bool(true)) {
            let (_, again) = run_case(&snap, &cx, ns, case)?;
            if again != events || events.is_empty() {
                wrong.push(format!("a second run from empty announced {} events with other identities than the first's {}", again.len(), events.len()));
            }
        }
        if wrong.is_empty() {
            println!("ok       {name}: {}", case.str_at(&["about"]).unwrap_or(""));
        } else {
            failed += 1;
            println!("FAILED   {name}: {}", wrong.join("; "));
        }
    }
    println!("\n{ran} cases run, {failed} failed");
    Ok(failed == 0)
}
