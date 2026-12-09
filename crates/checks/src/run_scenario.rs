//! `run-scenario <snapshot> <scenario.json> --data <dir> --evidence <dir> --fuel <units>`: replay a
//! domain's scenario into a data folder, so its records stay on disk for people to inspect.
//!
//! A scenario is a story in requests. Each step names its `caller`, its public `operation`, its
//! `request` and the outcome it must `expect`. A step that names `as` keeps the identifier its run
//! gives, and later requests write `@name` for it, as run cases do. Each step runs through the
//! runtime's own door, so it leaves its execution record in the evidence folder.
//!
//! The tool refuses a domain whose folder under the data folder already holds a file: a scenario
//! starts from an empty store, and the tool never removes one. It refuses a step that ends in another outcome than it
//! expects. It refuses a scenario that leaves an operation of the snapshot unexercised, so every
//! capability the domain offers runs at least once. It reports each declared outcome no step
//! reached, and refuses nothing for those.

mod json;

use pgc_ri2_host::Host;
use pgc_ri2_runtime::{reconcile, serve, Places, Snapshot};
use pgc_ri2_snapshot_format::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

const USAGE: &str = "usage: run-scenario <snapshot> <scenario.json> --data <dir> --evidence <dir> --fuel <units>";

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

/// The request with each `@name` replaced by the identifier the step named `as: name` was given.
fn resolve(v: &Value, ids: &HashMap<String, String>) -> Result<Value, String> {
    Ok(match v {
        Value::Str(s) if s.contains('@') => Value::Str(s.split('/').map(|p| match p.strip_prefix('@') {
            Some(name) => ids.get(name).cloned().ok_or_else(|| format!("@{name} names no earlier step's `as`")),
            None => Ok(p.to_string()),
        }).collect::<Result<Vec<_>, _>>()?.join("/")),
        Value::Map(m) => Value::Map(Map(m.0.iter().map(|(k, x)| resolve(x, ids).map(|r| (k.clone(), r))).collect::<Result<_, _>>()?)),
        other => other.clone(),
    })
}

fn go() -> Result<bool, String> {
    let a: Vec<String> = std::env::args().skip(1).collect();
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
    let [snapshot, scenario] = <[String; 2]>::try_from(plain).map_err(|_| USAGE)?;
    if let Some(k) = flags.keys().find(|k| !["data", "evidence", "fuel"].contains(&k.as_str())) {
        return Err(format!("--{k} is not a flag of run-scenario. {USAGE}"));
    }
    let flag = |k: &str| flags.get(k).cloned().ok_or(USAGE.to_string());
    let snap = Snapshot::open_complete(&PathBuf::from(snapshot))?;
    let places = Places { data: flag("data")?.into() };
    let evidence = PathBuf::from(flag("evidence")?);
    let fuel = flag("fuel")?.parse::<u64>().map_err(|e| format!("--fuel: {e}"))?;
    let story = read_json(Path::new(&scenario))?;
    let domain = story.str_at(&["domain"]).ok_or("the scenario names no `domain`")?;
    let store = places.data.join(domain);
    if std::fs::read_dir(&store).is_ok_and(|mut d| d.next().is_some()) {
        return Err(format!("{} already holds what earlier runs kept, and a scenario starts from an empty store", store.display()));
    }
    for id in reconcile(&snap, &places.data)? {
        println!("reconciled intent {id}");
    }

    let operations = snap.operations();
    let mut reached: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut ids: HashMap<String, String> = HashMap::new();
    let steps = story.get("steps").map(Value::list).unwrap_or(&[]);
    for (n, s) in steps.iter().enumerate() {
        let n = n + 1;
        let caller = s.str_at(&["caller"]).ok_or_else(|| format!("step {n} names no caller"))?;
        let public = s.str_at(&["operation"]).ok_or_else(|| format!("step {n} names no operation"))?;
        let want = s.str_at(&["expect"]).ok_or_else(|| format!("step {n} expects no outcome"))?;
        let request = match resolve(s.get("request").unwrap_or(&Value::Map(Map::default())), &ids)? {
            Value::Map(m) => m,
            _ => return Err(format!("step {n}: its request is not a mapping")),
        };
        let (ran, record) = serve(&snap, &Host::default(), &places, &evidence, public, caller, &request, fuel, &HashMap::new())?;
        println!("step {n}: {public} by {caller}: {} ({}) · record {record}", ran.outcome, ran.result_class);
        if ran.outcome != want {
            println!("FAIL step {n} ends in {}, and expects {want}{}", ran.outcome,
                     ran.says.as_ref().map(|w| format!(": {w}")).unwrap_or_default());
            return Ok(false);
        }
        reached.entry(public.to_string()).or_default().insert(ran.outcome.clone());
        if let Some(name) = s.str_at(&["as"]) {
            let step = ran.path.iter().rev().find(|p| p.outputs.get("id").and_then(Value::as_str).is_some())
                .ok_or_else(|| format!("step {n} names `as: {name}`, and its run gives no id"))?;
            for (k, v) in &step.outputs.0 {
                if let Some(id) = v.as_str() {
                    ids.insert(if k == "id" { name.to_string() } else { format!("{name}.{k}") }, id.to_string());
                }
            }
        }
    }

    // every operation runs; every outcome no step reached is reported
    let unexercised: Vec<&str> = operations.iter().map(|o| o.operation.as_str()).filter(|o| !reached.contains_key(*o)).collect();
    let (mut total, mut got) = (0, 0);
    for o in &operations {
        let seen = reached.get(&o.operation).cloned().unwrap_or_default();
        for outcome in &o.outcomes {
            total += 1;
            if seen.contains(outcome) {
                got += 1;
            } else {
                println!("not reached: {} {outcome}", o.operation);
            }
        }
    }
    println!("operations: {} of {} exercised", operations.len() - unexercised.len(), operations.len());
    println!("outcomes: {got} of {total} reached");
    if !unexercised.is_empty() {
        println!("FAIL the scenario never runs {}", unexercised.join(", "));
        return Ok(false);
    }
    println!("{} steps, every operation exercised; the records stay in {}", steps.len(), places.data.join(domain).display());
    Ok(true)
}
