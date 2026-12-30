//! `run-cases <snapshot> <cases.json> --evidence <dir> --fuel <units> [--planted <planted.json> <planted.wasm>]...`:
//! run every run case of a domain end to end through the runtime, each on fresh state, and judge
//! what it gave against what the case expects. Each run writes its execution record.
//!
//! A case passes when the run ends in the case's outcome and result class, a rule refuses it
//! exactly when the case says one stops it (`stops_at`), some step gives what the case gives, and
//! the bound places keep one entry when the case keeps the run, and none when it keeps nothing or only a
//! trail entry. The record store holds a domain's records and its request log, and is no bound place.
//! The run must say the words the case shows, and announce the events it names. A planted-defect case runs the planted component
//! in place of the component its file names.
//!
//! **A case of a domain that keeps records** first runs its `given` requests on the same state, each
//! for its own caller, and each must end in the outcome it expects. A request that names `as` keeps
//! the identifier its run gives, and later requests write `@name` for it. A run that creates several
//! records gives each other one's identifier under its type, and later requests write
//! `@name.<type>` for it. Then the case's request
//! runs, and the store must change exactly as the case's `changes` say: a created record holds at
//! least the fields shown, an updated record changes exactly the fields shown, and nothing else
//! changes. A case's `announces` names, in order, each event its run must announce. A case's
//! `delivers` names, in order, the outcome of each run the scheduler starts from the case's own events;
//! the store's changes stay the case's own run's. A case's `gives_each` names, for each field, the values the records a step gives hold,
//! in order. A value `@name` stands for that record's identifier there too. A planted file that names `kills` runs that case again with the planted component, and the
//! case must then fail. When the file names `fails_with`, the failure must show that text, so the
//! runtime's own refusal, not only the case's check, catches the defect. `--planted` may repeat.
//!
//! **Every case runs with the stand-in secret** (`pgc_ri2_host::STAND_IN_SECRET`) as its domain's
//! secret, so a keyed-hash side effect gives the exact hash its case states (C14).
//!
//! **Each caller has signed in,** and commands the operation, acting in the role `acting_as` names. A
//! case or an earlier request that names a `path` comes from another member instead: the run starts
//! through that path, as the member's request or reply starts it (U2). Where the domain signs its
//! people in through another member, a stand-in for that member knows the caller by `known_as`.
//!
//! **A domain that keeps a request log** leaves one entry for each run that reached it. The case's
//! entry names the case's operation and outcome, exactly the records the case changed, and exactly
//! the events its run announced. The log holds no content.
//!
//! **A case whose operation reaches a mail server** names its `mailbox`: the `place` it is bound to,
//! what the mailbox holds `given`, and what it must hold `after`. The run reaches a stand-in mail
//! server that holds the given mailbox, through a secrets file at `<data>/<domain>/<place>.secrets`
//! (C6-6). The execution record must hold none of the mailbox's content and none of the request's
//! values (C6-5).
//!
//! **Every execution record of such a case holds no content (C-5).** Its `captured_inputs` name the
//! caller and each entry sent by digest, and its bytes hold no value the requests sent and no
//! caller's name.
//!
//! It writes one `run_cases` record, named by its digest: the cases file by its sha256, the
//! snapshot, each case's result as the rule `case_<n>`, and the digest of each execution record's
//! determinative part as a captured input. Its consequence is `admitted` when every case holds. Its
//! observational part lists the file of each execution record, because those names hold the run's
//! time. `tools/evidence/registry_to_derivation.py --runs` reads it for the verification measure.

mod given;

use given::stand_in_secret;
use pgc_ri2_host::Host;
use pgc_ri2_runtime::outside::{stand_in, stand_in_state};
use pgc_ri2_runtime::records::RecordStore;
use pgc_ri2_runtime::storage::Store;
use pgc_ri2_runtime::{activate, captured_input, json, roles, deliver, reconcile, Caller, Places, Ran, Snapshot};
use pgc_ri2_snapshot_format::{canonical, digest, from_canonical, Map, Value};
use std::time::Instant;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

const USAGE: &str = "usage: run-cases <snapshot> <cases.json> --evidence <dir> --fuel <units> [--planted <planted.json> <planted.wasm>]...";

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

/// Lines kept in every bound place under `places`: every file outside `platform/`, except the files
/// of a domain's store and a mailbox's secrets file.
fn kept(places: &Places) -> usize {
    let mut n = 0;
    for ns in std::fs::read_dir(&places.data).into_iter().flatten().flatten() {
        if ns.file_name() == "platform" || !ns.path().is_dir() {
            continue;
        }
        let store = places.store(&ns.file_name().to_string_lossy());
        for f in std::fs::read_dir(ns.path()).into_iter().flatten().flatten() {
            if f.path().extension().is_some_and(|e| e == "secrets") || store.keeps(&f.file_name().to_string_lossy()) {
                continue;
            }
            n += std::fs::read_to_string(f.path()).unwrap_or_default().lines().count();
        }
    }
    n
}

fn go() -> Result<bool, String> {
    let a: Vec<String> = pgc_ri2_runtime::take_trust(std::env::args().skip(1).collect())?;
    let (mut plain, mut flags, mut given) = (Vec::new(), HashMap::new(), Vec::new());
    let mut i = 0;
    while i < a.len() {
        match a[i].as_str() {
            "--planted" => {
                given.push((PathBuf::from(a.get(i + 1).ok_or(USAGE)?), PathBuf::from(a.get(i + 2).ok_or(USAGE)?)));
                i += 3;
            }
            f if f.starts_with("--") => {
                flags.insert(f[2..].to_string(), a.get(i + 1).ok_or(USAGE)?.clone());
                i += 2;
            }
            _ => {
                plain.push(a[i].clone());
                i += 1;
            }
        }
    }
    let [snapshot, cases] = <[String; 2]>::try_from(plain).map_err(|_| USAGE)?;
    let flag = |k: &str| flags.get(k).cloned().ok_or(USAGE.to_string());
    let snap = Snapshot::open_complete(&PathBuf::from(snapshot))?;
    let host = Host::default();
    if let Some(k) = flags.keys().find(|k| !["evidence", "fuel"].contains(&k.as_str())) {
        return Err(format!("--{k} is not a flag of run-cases. {USAGE}"));
    }
    let evidence = PathBuf::from(flag("evidence")?);
    let fuel = flag("fuel")?.parse::<u64>().map_err(|e| format!("--fuel: {e}"))?;
    let mut planted = Vec::new();
    for (file, wasm) in given {
        let p = read_json(&file)?;
        let bytes = std::fs::read(&wasm).map_err(|e| format!("{}: {e}", wasm.display()))?;
        let component = p.str_at(&["component"]).ok_or_else(|| format!("{} names no component", file.display()))?.to_string();
        planted.push((p, component, host.load(&bytes)?));
    }
    let started = Instant::now();
    let cases_sha = digest(&std::fs::read(&cases).map_err(|e| format!("{cases}: {e}"))?);
    let cases = read_json(&PathBuf::from(cases))?;
    let (mut results, mut captured, mut files) = (Vec::new(), Vec::new(), Vec::new());
    let all = cases.get("run_cases").map(Value::list).unwrap_or(&[]).to_vec();
    let domain = cases.str_at(&["domain"]).unwrap_or("").to_string();
    // a domain that keeps a request log must leave an entry for each run that reaches it
    let keeps = cases.get("request_log") == Some(&Value::Bool(true));
    let mut passed = 0;
    for case in &all {
        let number = match case.get("case") { Some(Value::Int(n)) => *n, _ => return Err("a run case without a number".into()) };
        let expect = case.get("expect").ok_or_else(|| format!("case {number} expects nothing"))?;
        if case.get("given").is_some_and(|g| g.as_list().is_some()) {
            let (wrong, record) = stateful(&snap, &host, &evidence, fuel, &domain, keeps, case, &HashMap::new())?;
            if let Some(record) = &record {
                captured.push(Value::Str(determination_of(&evidence.join(format!("{record}.json")))?));
                files.push(Value::Str(record.clone()));
            }
            results.push(case_result(number, wrong.clone()));
            let short = record.as_deref().and_then(|r| r.get(..12)).unwrap_or("none").to_string();
            if wrong.is_empty() {
                passed += 1;
                println!("ok   case {number}: {} · record {short}…", expect.str_at(&["outcome"]).unwrap_or(""));
            } else {
                println!("FAIL case {number}: {}", wrong.join("; "));
            }
            continue;
        }
        let mut overrides = HashMap::new();
        let mut request = case.get("request").and_then(Value::as_map).cloned().unwrap_or_default();
        if case.str_at(&["runs_against"]) == Some("a planted defect") {
            match planted.iter().find(|(p, _, _)| p.get("case") == Some(&Value::Int(number))) {
                Some((p, component, module)) => {
                    overrides.insert(component.clone(), module.clone());
                    request = p.get("request").and_then(Value::as_map).cloned().unwrap_or_default();
                }
                _ => {
                    let why = "it runs against a planted defect, and no planted component for it was given".to_string();
                    println!("FAIL case {number}: {why}");
                    results.push(case_result(number, vec![why]));
                    continue;
                }
            }
        }
        let request: Map = Map(request.0.into_iter().filter(|(_, v)| matches!(v, Value::Str(_) | Value::Bool(_))).collect());
        let state = std::env::temp_dir().join(format!("pgc-run-{}-{number}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        std::fs::create_dir_all(&state).map_err(|e| e.to_string())?;
        stand_in_secret(&state, &domain)?;
        // readiness establishes each record type in the empty store, as a release does
        activate(&snap, &state, &HashMap::new())?;
        let lost = set_holdings(&snap, &state, &evidence, &domain, case).map_err(|e| format!("case {number}: {e}"))?;
        for (p, r) in &lost {
            let owner = snap.owner(&domain).unwrap_or_default();
            roles::revoke(&snap, &state, &evidence, &domain, &owner, p, r).map_err(|e| format!("case {number}: {e}"))?;
        }
        let places = Places::of(&snap, &state, given::sign_in_stand_in(&snap, case))?;
        let mailbox = case.get("mailbox").filter(|m| m.as_map().is_some());
        let server = match mailbox {
            Some(m) => {
                let (server, account) = stand_in(m.get("given").unwrap_or(&Value::Map(Map::default())))?;
                let place = m.str_at(&["place"]).ok_or_else(|| format!("case {number}: its mailbox names no place"))?;
                std::fs::create_dir_all(state.join(&domain)).map_err(|e| e.to_string())?;
                std::fs::write(state.join(&domain).join(format!("{place}.secrets")), account.text()).map_err(|e| e.to_string())?;
                Some(server)
            }
            None => None,
        };
        reconcile(&snap, &state)?;
        let result = given::send(&snap, &host, &places, &evidence, text(case, "public_name"), text(case, "caller"), case, &request, fuel, &overrides, None).map(|(own, _)| own);
        let lines = kept(&places);
        let _ = std::fs::remove_dir_all(&state);
        let (ran, record) = match result {
            Ok(x) => x,
            Err(e) => {
                println!("FAIL case {number}: the run stopped: {e}");
                results.push(case_result(number, vec![format!("the run stopped: {e}")]));
                continue;
            }
        };
        let mut wrong = Vec::new();
        let want = expect.str_at(&["outcome"]).unwrap_or("");
        if ran.outcome != want {
            wrong.push(format!("ends in {}, the case expects {want}", ran.outcome));
        }
        let class = expect.str_at(&["result_class"]).unwrap_or("");
        if ran.result_class != class {
            wrong.push(format!("gives class {}, the case expects {class}", ran.result_class));
        }
        if ran.refused_by.as_deref() != case.str_at(&["stops_at"]) {
            wrong.push(format!("refused by {}, the case expects {}", ran.refused_by.as_deref().unwrap_or("nothing"), case.str_at(&["stops_at"]).unwrap_or("nothing")));
        }
        if let Some(gives) = expect.get("gives") {
            // everything the step gives, or one part of it
            if !ran.path.iter().any(|s| s.outputs.0.iter().any(|(_, v)| v == gives) || gives.as_map() == Some(&s.outputs)) {
                wrong.push("no step gives what the case gives".into());
            }
        }
        if let Some(message) = expect.str_at(&["shows", "message"]) {
            if ran.says.as_deref() != Some(message) {
                wrong.push(format!("says {:?}, the case shows {message:?}", ran.says.as_deref().unwrap_or("nothing")));
            }
        }
        if let Some(want) = expect.get("announces").and_then(Value::as_list) {
            let got: Vec<Value> = ran.announced.iter().filter_map(|e| e.get("event").cloned()).collect();
            if got.as_slice() != want {
                wrong.push(format!("announces {} events, and the case expects others", got.len()));
            }
        }
        if let (Some(m), Some(server)) = (mailbox, &server) {
            if let Some(after) = m.get("after") {
                let now = stand_in_state(server);
                for key in ["inbox", "sent"] {
                    if let Some(want) = after.get(key) {
                        if now.get(key) != Some(want) {
                            wrong.push(format!("the mailbox's {key} is not what the case expects after"));
                        }
                    }
                }
            }
            let bytes = std::fs::read_to_string(evidence.join(format!("{record}.json"))).map_err(|e| e.to_string())?;
            let mut content: Vec<String> = request.0.iter().filter_map(|(_, v)| v.as_str().map(String::from)).collect();
            for msg in m.at(&["given", "inbox"]).map(Value::list).unwrap_or(&[]) {
                content.extend(["from", "subject", "text"].iter().filter_map(|k| msg.str_at(&[k]).map(String::from)));
            }
            // a short value counts only as a whole JSON string; a longer one anywhere
            for c in content.iter().map(|c| c.trim()).filter(|c| c.len() >= 3) {
                if bytes.contains(&format!("\"{c}\"")) || (c.len() >= 8 && bytes.contains(c)) {
                    wrong.push(format!("the execution record holds {c:?}, which is content"));
                }
            }
        }
        let keeps = expect.str_at(&["keeps"]).unwrap_or("");
        let want_lines = if keeps.contains("appended") { 1 } else if keeps == "nothing" || keeps.starts_with("only a trail entry") { 0 } else { lines };
        if lines != want_lines {
            wrong.push(format!("the bound places keep {lines} lines, the case keeps {keeps:?}"));
        }
        let short = &record[..12];
        let determination = determination_of(&evidence.join(format!("{record}.json")))?;
        captured.push(Value::Str(determination));
        files.push(Value::Str(record.clone()));
        results.push(case_result(number, wrong.clone()));
        if wrong.is_empty() {
            passed += 1;
            println!("ok   case {number}: {} ({}) · record {short}…", ran.outcome, ran.result_class);
        } else {
            println!("FAIL case {number}: {} · record {short}…", wrong.join("; "));
        }
    }
    let mut ok = passed == all.len();
    for (p, component, module) in &planted {
        if let Some(Value::Int(n)) = p.get("kills") {
            let case = all.iter().find(|c| c.get("case") == Some(&Value::Int(*n))).ok_or_else(|| format!("the planted defect kills case {n}, which the file lacks"))?;
            let overrides = HashMap::from([(component.clone(), module.clone())]);
            let (wrong, _) = stateful(&snap, &host, &evidence, fuel, &domain, keeps, case, &overrides)?;
            let shown = wrong.join("; ");
            let makes = p.str_at(&["makes"]).unwrap_or("");
            if wrong.is_empty() {
                ok = false;
                println!("FAIL the planted defect in {component} ({makes}) passes case {n}");
            } else if p.str_at(&["fails_with"]).is_some_and(|f| !shown.contains(f)) {
                ok = false;
                println!("FAIL the planted defect in {component} ({makes}) fails case {n} without {:?}: {shown}", p.str_at(&["fails_with"]).unwrap_or(""));
            } else {
                println!("ok   the planted defect in {component} fails case {n}: {shown}");
            }
        }
    }
    let s = |x: &str| Value::Str(x.to_string());
    let record = map(vec![
        ("determinative", map(vec![
            ("record_type", s("run_cases")),
            ("consequence", s(if ok { "admitted" } else { "refused_by_rule" })),
            ("governing_ref", s(&snap.claimed)),
            ("subject_ref", s(&cases_sha)),
            ("input_ref", s(&snap.identity)),
            ("closure", Value::List(Vec::new())),
            ("rules_supplied", Value::List(all.iter().map(|c| s(&format!("case_{}", match c.get("case") { Some(Value::Int(n)) => *n, _ => 0 }))).collect())),
            ("results", Value::List(results)),
            ("resulting_state", s(&format!("{passed}_of_{}_pass", all.len()))),
            ("captured_inputs", Value::List(captured)),
        ])),
        ("observational", map(vec![
            ("occurred_at", s(&now_utc())),
            ("duration", s(&format!("{}ms", started.elapsed().as_millis()))),
            ("node", s("local")),
            ("recorder", s("run_cases")),
            ("environment_readings", Value::List(files)),
        ])),
    ]);
    let bytes = canonical(&record).map_err(|r| r.0)?;
    let id = digest(&bytes);
    let part = evidence.join(format!(".{id}.{}.part", std::process::id()));
    std::fs::write(&part, &bytes).map_err(|e| e.to_string())?;
    std::fs::rename(&part, evidence.join(format!("{id}.json"))).map_err(|e| e.to_string())?;
    println!("\n{passed} of {} cases pass their run on snapshot {}…", all.len(), &snap.identity[..12]);
    println!("record {id}");
    Ok(ok)
}

/// Replace each `@name` in `v` with the identifier the earlier request that named `as: name` got.
fn resolve(v: &Value, ids: &HashMap<String, String>) -> Value {
    match v {
        Value::Str(s) if s.contains('@') => Value::Str(s.split('/').map(|p| match p.strip_prefix('@') {
            Some(name) => ids.get(name).cloned().unwrap_or_else(|| p.to_string()),
            None => p.to_string(),
        }).collect::<Vec<_>>().join("/")),
        Value::List(l) => Value::List(l.iter().map(|x| resolve(x, ids)).collect()),
        Value::Map(m) => Value::Map(Map(m.0.iter().map(|(k, x)| (k.clone(), resolve(x, ids))).collect())),
        other => other.clone(),
    }
}

/// The entries of a domain's request log.
fn log_of(at: Store) -> Result<(Vec<Value>, String), String> {
    match RecordStore::open(at) {
        Ok(store) => {
            let log = store.request_log();
            // a carried field is the one value an entry may hold, since its event declares it and a
            // ledger law keeps personal data out of it (`pgc-ri2-execution/ARCHITECTURE.md` §6); the text leaves it out
            let bare: Vec<Value> = log.iter().map(without_carried_fields).collect();
            Ok((log, String::from_utf8_lossy(&canonical(&Value::List(bare)).map_err(|r| r.0)?).into_owned()))
        }
        Err(_) => Ok((Vec::new(), String::new())),
    }
}

/// Each member the log's entries name as a request's `provider`, at any depth.
fn members_named(log: &[Value]) -> Vec<String> {
    fn walk(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Map(m) => for (k, x) in &m.0 {
                match (k.as_str(), x.as_str()) {
                    ("provider", Some(p)) => out.push(p.to_string()),
                    _ => walk(x, out),
                }
            },
            Value::List(l) => l.iter().for_each(|x| walk(x, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    log.iter().for_each(|e| walk(e, &mut out));
    out
}

/// The records a domain's store holds, by type and identifier.
/// The owner assigns each role the case's callers hold when it starts, and each role the case says
/// they lost (`3g` §5). Gives the roles lost, for the owner to revoke before
/// the case's request.
fn set_holdings(snap: &Snapshot, state: &Path, evidence: &Path, domain: &str, case: &Value) -> Result<Vec<(String, String)>, String> {
    let holding = |h: &Value| (h.str_at(&["principal"]).unwrap_or("").to_string(), h.str_at(&["role"]).unwrap_or("").to_string());
    let revoked: Vec<(String, String)> = case.get("revoked").map(Value::list).unwrap_or(&[]).iter().map(holding).collect();
    let holds: Vec<(String, String)> = case.get("holds").map(Value::list).unwrap_or(&[]).iter().map(holding).collect();
    if holds.is_empty() && revoked.is_empty() {
        return Ok(revoked);
    }
    let owner = snap.owner(domain).ok_or_else(|| format!("{domain} names no owner, and its case holds a role"))?;
    for (p, r) in holds.iter().chain(revoked.iter()) {
        roles::assign(snap, state, evidence, domain, &owner, p, r)?;
    }
    Ok(revoked)
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.str_at(&[key]).unwrap_or("")
}

fn records(at: Store) -> Result<Map, String> {
    Ok(RecordStore::open(at)?.whole().get("records").and_then(Value::as_map).cloned().unwrap_or_default())
}

/// Every record that differs between two stores: (type, identifier, change, fields). A created
/// record gives all its fields, an updated one the fields that changed.
fn diff(before: &Map, after: &Map) -> Vec<(String, String, String, Map)> {
    let mut out = Vec::new();
    let types: std::collections::BTreeSet<&String> = before.0.iter().chain(after.0.iter()).map(|(k, _)| k).collect();
    for t in types {
        let b = before.get(t).and_then(Value::as_map).cloned().unwrap_or_default();
        let a = after.get(t).and_then(Value::as_map).cloned().unwrap_or_default();
        for (id, rec) in &a.0 {
            match b.get(id) {
                None => out.push((t.clone(), id.clone(), "created".into(), rec.as_map().cloned().unwrap_or_default())),
                Some(old) if old != rec => {
                    let old = old.as_map().cloned().unwrap_or_default();
                    let changed = rec.as_map().cloned().unwrap_or_default().0.into_iter().filter(|(k, v)| old.get(k) != Some(v)).collect();
                    out.push((t.clone(), id.clone(), "updated".into(), Map(changed)));
                }
                _ => {}
            }
        }
        for (id, _) in b.0.iter().filter(|(id, _)| a.get(id).is_none()) {
            out.push((t.clone(), id.clone(), "removed".into(), Map::default()));
        }
    }
    out
}

/// True when `text` holds `value` as a whole word: no letter, digit or underscore touches either
/// end. So the value `accepted` is found in `"accepted"` and in `was accepted.`, and never inside
/// `participant_accepted` or `unaccepted`.
fn holds_word(text: &str, value: &str) -> bool {
    let part = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
    text.match_indices(value).any(|(at, _)| !part(text[..at].chars().next_back()) && !part(text[at + value.len()..].chars().next()))
}

/// What an execution record shows of content: each value the run was sent, or the caller's name,
/// that its bytes hold, and each entry its `captured_inputs` fail to name by digest.
fn content_in(evidence: &Path, record: &str, caller: &Caller, sent: &Map, ran: &Ran, values: &[String]) -> Result<Vec<String>, String> {
    let bytes = std::fs::read(evidence.join(format!("{record}.json"))).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&bytes);
    // every record names its run's outcome, its result class and the role it acted in, each a word
    // the domain declares, so a value equal to one is vocabulary
    let named = |v: &str| v == ran.outcome || v == ran.result_class || ran.role.as_deref() == Some(v);
    let mut wrong: Vec<String> = values.iter().filter(|v| !named(v) && holds_word(&text, v)).map(|v| format!("record {} holds the content {v:?}", &record[..12])).collect();
    let parsed = from_canonical(&bytes).map_err(|r| r.0)?;
    let captured: Vec<&str> = parsed.at(&["determinative", "captured_inputs"]).map(Value::list).unwrap_or(&[]).iter().filter_map(Value::as_str).collect();
    let mut want = vec![captured_input("caller", &Value::Str(caller.text()))?];
    for (k, v) in &sent.0 {
        want.push(captured_input(k, v)?);
    }
    for d in &want {
        if !captured.contains(&d.as_str()) {
            wrong.push(format!("record {} names an entry it was sent by no digest", &record[..12]));
        }
    }
    if captured.len() != 1 + ran.request.0.len() {
        wrong.push(format!("record {} captures {} inputs, and the run read {}", &record[..12], captured.len(), 1 + ran.request.0.len()));
    }
    Ok(wrong)
}

/// The values a case sends that are content: every entry that is no record identifier, and the name of
/// every person who calls. The names a domain's actors declare are public, a member's among them. Blank
/// and very short values say nothing, so the check skips them.
fn content_of(snap: &Snapshot, case: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut add = |v: &str| {
        let t = v.trim();
        if t.len() >= 3 && !t.starts_with('@') && !out.iter().any(|o| o == t) {
            out.push(t.to_string());
        }
    };
    for r in std::iter::once(case).chain(case.get("given").map(Value::list).unwrap_or(&[]).iter()) {
        if !snap.declares_actor(text(r, "caller")) {
            add(text(r, "caller"));
        }
        for (_, v) in &r.get("request").and_then(Value::as_map).cloned().unwrap_or_default().0 {
            add(v.as_str().unwrap_or(""));
        }
    }
    out
}

/// Run one case of a domain that keeps records: its earlier requests, its request, and the check of
/// what it changed. Gives what went wrong, and the case's execution record.
#[allow(clippy::too_many_arguments)]
fn stateful(snap: &Snapshot, host: &Host, evidence: &Path, fuel: u64, domain: &str, keeps: bool, case: &Value,
    overrides: &HashMap<String, pgc_ri2_host::Component>) -> Result<(Vec<String>, Option<String>), String> {
    let number = match case.get("case") { Some(Value::Int(n)) => *n, _ => 0 };
    let expect = case.get("expect").ok_or("a case expects nothing")?;
    let state = std::env::temp_dir().join(format!("pgc-run-{}-{number}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state);
    std::fs::create_dir_all(&state).map_err(|e| e.to_string())?;
    stand_in_secret(&state, domain)?;
    activate(snap, &state, &HashMap::new())?;
    let revoked = set_holdings(snap, &state, evidence, domain, case).map_err(|e| format!("case {number}: {e}"))?;
    let owner = snap.owner(domain).unwrap_or_default();
    let places = Places::of(snap, &state, given::sign_in_stand_in(snap, case))?;
    let mut ids: HashMap<String, String> = HashMap::new();
    let mut wrong = Vec::new();
    let content = content_of(snap, case);
    let mut reached = 0;
    let strings = |v: Option<&Value>, ids: &HashMap<String, String>| -> Map {
        Map(resolve(v.unwrap_or(&Value::Map(Map::default())), ids).as_map().cloned().unwrap_or_default().0.into_iter().filter(|(_, v)| matches!(v, Value::Str(_) | Value::Bool(_))).collect())
    };
    for (i, g) in case.get("given").map(Value::list).unwrap_or(&[]).iter().enumerate() {
        let (caller, public) = (text(g, "caller"), text(g, "public_name"));
        let sent = strings(g.get("request"), &ids);
        let ((ran, given_record), delivered) = given::send(snap, host, &places, evidence, public, caller, g, &sent, fuel, &HashMap::new(), None)?;
        wrong.extend(content_in(evidence, &given_record, &given::acting(caller, g), &sent, &ran, &content)?);
        // each run an earlier request's event started also reached the domain's log
        reached += usize::from(!ran.path.is_empty()) + delivered.iter().filter(|(d, _)| !d.path.is_empty()).count();
        let want = g.str_at(&["expect"]).unwrap_or("");
        if ran.outcome != want {
            wrong.push(format!("earlier request {} ({public} by {caller}) ends in {}, and expects {want}", i + 1, ran.outcome));
            let _ = std::fs::remove_dir_all(&state);
            return Ok((wrong, None));
        }
        if let Some(name) = g.str_at(&["as"]) {
            let step = ran.path.iter().rev().find(|s| s.outputs.get("id").and_then(Value::as_str).is_some())
                .ok_or_else(|| format!("case {number}: earlier request {} names `as: {name}`, and its run gives no id", i + 1))?;
            // a request that creates several records gives each other one's identifier under its type
            for (k, v) in &step.outputs.0 {
                if let Some(id) = v.as_str() {
                    ids.insert(if k == "id" { name.to_string() } else { format!("{name}.{k}") }, id.to_string());
                }
            }
        }
    }
    // the owner revokes each role the case says its caller lost before its request
    for (p, r) in &revoked {
        roles::revoke(snap, &state, evidence, domain, &owner, p, r).map_err(|e| format!("case {number}: {e}"))?;
    }
    let before = records(places.store(domain))?;
    let (name, public) = (text(case, "caller"), text(case, "public_name"));
    let caller = given::acting(name, case);
    let sent = strings(case.get("request"), &ids);
    // the case checks its own run; the earlier requests above let the scheduler deliver, so the
    // state the case starts from holds what their events started. A case that names `delivers` also
    // lets the scheduler deliver its own events, and checks the outcome of each run they start
    let delivers = expect.get("delivers").map(Value::list);
    let (ran, record) = given::send_one(snap, host, &places, evidence, public, name, case, &sent, fuel, overrides)?;
    // the case's changes are its own run's, so the store is read before the scheduler delivers
    let after = records(places.store(domain))?;
    let delivered = match delivers {
        Some(_) => deliver(snap, host, &places, evidence, fuel, overrides, domain)?,
        None => Vec::new(),
    };
    if let Some(want) = delivers {
        let got: Vec<&str> = delivered.iter().map(|(d, _)| d.outcome.as_str()).collect();
        let want: Vec<&str> = want.iter().filter_map(Value::as_str).collect();
        if got != want {
            wrong.push(format!("its events start runs that end in [{}], and the case delivers [{}]", got.join(", "), want.join(", ")));
        }
    }
    let after_own = delivered.iter().filter(|(d, _)| !d.path.is_empty()).count();
    wrong.extend(content_in(evidence, &record, &caller, &sent, &ran, &content)?);
    let (log, log_text) = log_of(places.store(domain))?;
    let _ = std::fs::remove_dir_all(&state);
    let keeps_log = keeps;
    if keeps_log {
        reached += usize::from(!ran.path.is_empty()) + after_own;
        if log.len() != reached {
            wrong.push(format!("the request log holds {} entries, and {reached} runs reached the domain", log.len()));
        }
        // each entry names its run's outcome and result class, so a value equal to one is vocabulary
        // and a member a request names as its provider is the platform's name for that member
        let members = members_named(&log);
        let named = |v: &str| members.iter().any(|m| m == v)
            || log.iter().any(|e| [e.str_at(&["outcome"]), e.str_at(&["result_class"])].contains(&Some(v)));
        for v in content.iter().filter(|v| !named(v) && holds_word(&log_text, v)) {
            wrong.push(format!("the request log holds the content {v:?}"));
        }
        if !ran.path.is_empty() {
            // the case's own entry comes before the entries of the runs its events started
            let own = log.len().saturating_sub(after_own + 1);
            let last = log.get(own).cloned().unwrap_or(Value::Map(Map::default()));
            if last.str_at(&["operation"]) != Some(public) || last.str_at(&["outcome"]) != Some(ran.outcome.as_str()) {
                wrong.push("the last log entry names another operation or outcome".into());
            }
            // a run a member starts names the request or reply that started it, and any other names who asked
            let named = if case.str_at(&["path"]).is_some() { last.str_at(&["event"]).is_some_and(|e| !e.is_empty()) } else {
                last.get("account").is_some() || last.str_at(&["caller"]) == Some(captured_input("caller", &Value::Str(caller.text()))?.as_str())
            };
            if !named {
                wrong.push("the last log entry names no account, no caller who asked and no event that started the run".into());
            }
            let mut named: Vec<(String, String, String)> = last.get("changed").map(Value::list).unwrap_or(&[]).iter()
                .map(|c| (c.str_at(&["type"]).unwrap_or("").into(), c.str_at(&["id"]).unwrap_or("").into(), c.str_at(&["change"]).unwrap_or("").into())).collect();
            let mut done: Vec<(String, String, String)> = diff(&before, &after).into_iter().map(|(t, id, c, _)| (t, id, c)).collect();
            named.sort();
            done.sort();
            if named != done {
                wrong.push(format!("the log entry names changes {named:?}, and the store shows {done:?}"));
            }
            // the entry keeps the events the run announced, so the log is the domain's event ledger
            // each logged event wraps the run's event in the platform's envelope; the event and the
            // records it carries must match, and check_envelopes.py holds the envelope itself
            let logged: Vec<(String, Vec<(String, String)>)> = last.get("announced").map(Value::list).unwrap_or(&[]).iter().map(event_of).collect();
            let announced: Vec<(String, Vec<(String, String)>)> = ran.announced.iter().map(event_of).collect();
            if logged != announced {
                wrong.push(format!("the log entry names the events {logged:?}, and the run announced {:?}", ran.announced));
            }
        }
    }
    let want = expect.str_at(&["outcome"]).unwrap_or("");
    if ran.outcome != want {
        wrong.push(format!("ends in {}, the case expects {want}{}", ran.outcome, ran.failure.as_ref().map(|f| format!(" ({f})")).unwrap_or_default()));
    }
    let class = expect.str_at(&["result_class"]).unwrap_or("");
    if ran.result_class != class {
        wrong.push(format!("gives class {}, the case expects {class}", ran.result_class));
    }
    if ran.refused_by.as_deref() != case.str_at(&["stops_at"]) {
        wrong.push(format!("refused by {}, the case expects {}", ran.refused_by.as_deref().unwrap_or("nothing"), case.str_at(&["stops_at"]).unwrap_or("nothing")));
    }
    // `announces`: the events the run announced, by identity, in order
    if let Some(want) = expect.get("announces") {
        let got: Vec<Value> = ran.announced.iter().filter_map(|e| e.get("event").cloned()).collect();
        if Some(got.as_slice()) != want.as_list() {
            let names: Vec<&str> = got.iter().filter_map(Value::as_str).collect();
            wrong.push(format!("announces [{}], and the case expects other events", names.join(", ")));
        }
    }
    if let Some(message) = expect.str_at(&["shows", "message"]) {
        if ran.says.as_deref() != Some(message) {
            wrong.push(format!("says {:?}, the case shows {message:?}", ran.says.as_deref().unwrap_or("nothing")));
        }
    }
    if let Some(gives) = expect.get("gives") {
        let gives = canonical(&resolve(gives, &ids)).map_err(|r| r.0)?;
        if !ran.path.iter().any(|s| s.outputs.0.iter().any(|(_, v)| canonical(v).ok().as_ref() == Some(&gives))) {
            wrong.push("no step gives what the case gives".into());
        }
    }
    // `gives_each`: for each field it names, the records a step gives hold exactly these values, in
    // order. It checks a list whose other fields, such as a time, differ from run to run
    if let Some(Value::Map(each)) = expect.get("gives_each").map(|e| resolve(e, &ids)) {
        let holds = |records: &Value| each.0.iter().all(|(field, want)| {
            let got: Vec<Value> = records.as_list().unwrap_or(&[]).iter().map(|r| r.get(field).cloned().unwrap_or(Value::Int(0))).collect();
            Some(got.as_slice()) == want.as_list()
        });
        if !ran.path.iter().any(|s| s.outputs.get("records").is_some_and(holds)) {
            wrong.push(format!("no step gives records whose fields hold {}", String::from_utf8_lossy(&canonical(&Value::Map(each.clone())).map_err(|r| r.0)?)));
        }
    }
    let mut actual = diff(&before, &after);
    for c in expect.get("changes").map(Value::list).unwrap_or(&[]) {
        let c = resolve(c, &ids);
        let (t, change) = (c.str_at(&["type"]).unwrap_or(""), c.str_at(&["change"]).unwrap_or(""));
        let fields = c.get("record").and_then(Value::as_map).cloned().unwrap_or_default();
        let hit = actual.iter().position(|(at, aid, ac, af)| at == t && ac == change && c.str_at(&["id"]).is_none_or(|id| id == aid)
            && match change {
                "created" => fields.0.iter().all(|(k, v)| af.get(k) == Some(v)),
                "updated" => canonical(&Value::Map(fields.clone())).ok() == canonical(&Value::Map(af.clone())).ok(),
                _ => true,
            });
        match hit {
            Some(i) => {
                actual.remove(i);
            }
            None => wrong.push(format!("the store shows no {change} {t} {}", c.str_at(&["id"]).unwrap_or(""))),
        }
    }
    for (t, id, change, _) in actual {
        wrong.push(format!("the store shows {change} {t} {id}, which the case does not name"));
    }
    Ok((wrong, Some(record)))
}

/// The digest of a record's determinative part. Two runs of one determination give the same digest,
/// because the time and the duration sit outside it (EV-6).
fn determination_of(path: &Path) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let record = from_canonical(&bytes).map_err(|r| format!("{}: {}", path.display(), r.0))?;
    let part = record.get("determinative").ok_or_else(|| format!("{} has no determinative part", path.display()))?;
    Ok(digest(&canonical(part).map_err(|r| r.0)?))
}

fn map(pairs: Vec<(&str, Value)>) -> Value {
    let mut m = Map::default();
    for (k, v) in pairs {
        m.insert(k.to_string(), v);
    }
    Value::Map(m)
}

fn case_result(number: i64, wrong: Vec<String>) -> Value {
    map(vec![
        ("rule", Value::Str(format!("case_{number}"))),
        ("result", Value::Str(if wrong.is_empty() { "holds" } else { "violated" }.into())),
        ("violations", Value::List(wrong.into_iter().map(Value::Str).collect())),
    ])
}

/// The current time in UTC, as `YYYY-MM-DDTHH:MM:SSZ`. An observational field, so nothing reads it.
fn now_utc() -> String {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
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
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3_600, rem % 3_600 / 60, rem % 60)
}

/// An announced event as its identity and each record it carries, by state and identifier.
fn event_of(e: &Value) -> (String, Vec<(String, String)>) {
    let carried = e.get("carries").map(Value::list).unwrap_or(&[]).iter()
        .map(|c| (c.str_at(&["state"]).unwrap_or("").to_string(), c.str_at(&["record"]).unwrap_or("").to_string())).collect();
    (e.str_at(&["event"]).unwrap_or("").to_string(), carried)
}

/// A log entry with the field values its announced events carry left out.
fn without_carried_fields(entry: &Value) -> Value {
    let Some(m) = entry.as_map() else { return entry.clone() };
    let mut out = m.clone();
    if let Some(events) = m.get("announced").and_then(Value::as_list) {
        let events = events.iter().map(|e| {
            let Some(em) = e.as_map() else { return e.clone() };
            let mut em = em.clone();
            if let Some(carries) = em.get("carries").and_then(Value::as_list) {
                let carries = carries.iter().map(|c| match c.as_map() {
                    Some(cm) => { let mut cm = cm.clone(); cm.0.retain(|(k, _)| k != "fields"); Value::Map(cm) }
                    None => c.clone(),
                }).collect();
                em.insert("carries".into(), Value::List(carries));
            }
            Value::Map(em)
        }).collect();
        out.insert("announced".into(), Value::List(events));
    }
    Value::Map(out)
}
