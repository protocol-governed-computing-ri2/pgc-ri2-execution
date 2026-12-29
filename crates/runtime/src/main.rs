//! `run <snapshot> <operation> (--caller <name> | --signed-in <address>) [--role <role>] --data <dir> --evidence <dir> --fuel <units> [--request <id>] [--federation <manifest snapshot>] [<input>=<value>...]`:
//! reconcile any intent without a receipt, run one request, and print what it gave, and each
//! delivery the platform scheduler made after it. `--request` names the request's identity: a retry
//! under it returns the committed outcome, and other input under it is refused. `--federation` names
//! the sealed manifest that pins the snapshot: an ask step then reaches each interactive service the
//! manifest permits, and with no manifest every ask step ends in `no_reply`. `--role` names the role the
//! caller acts in, which a grant whose actors declare a kind admits only while the caller holds it.
//! `--signed-in` names a person by the address they signed in with. The operator who runs this command
//! on the node speaks for them, so the run takes the address as proved, and reaches the member as a
//! page would: under the member's own reference for them, which `--federation` lets it ask for.
//! `--caller` only states a name, which proves nothing.

use pgc_ri2_host::Host;
use pgc_ri2_runtime::{federated, person_at, recover, serve_identified, Caller, Places, Ran, Snapshot};
use pgc_ri2_snapshot_format::{Map, Value};
use std::collections::HashMap;
use std::path::PathBuf;

const USAGE: &str = "usage: run <snapshot> <operation> (--caller <name> | --signed-in <address>) [--role <role>] --data <dir> --evidence <dir> --fuel <units> [--request <id>] [--federation <manifest snapshot>] [<input>=<value>...]";

fn main() {
    std::process::exit(match go() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("refused: {e}");
            2
        }
    });
}

fn go() -> Result<i32, String> {
    let a: Vec<String> = pgc_ri2_runtime::take_trust(std::env::args().skip(1).collect())?;
    let (mut plain, mut flags, mut request) = (Vec::new(), HashMap::new(), Map::default());
    let mut i = 0;
    while i < a.len() {
        if let Some(flag) = a[i].strip_prefix("--") {
            flags.insert(flag.to_string(), a.get(i + 1).ok_or(USAGE)?.clone());
            i += 2;
        } else if let Some((k, v)) = a[i].split_once('=') {
            request.insert(k.to_string(), Value::Str(v.to_string()));
            i += 1;
        } else {
            plain.push(a[i].clone());
            i += 1;
        }
    }
    let [snapshot, operation] = <[String; 2]>::try_from(plain).map_err(|_| USAGE)?;
    let flag = |k: &str| flags.get(k).cloned().ok_or(USAGE.to_string());
    let snap = Snapshot::open_complete(&PathBuf::from(snapshot))?;
    if let Some(k) = flags.keys().find(|k| !["caller", "signed-in", "role", "data", "evidence", "fuel", "request", "federation"].contains(&k.as_str())) {
        return Err(format!("--{k} is not a flag of run. {USAGE}"));
    }
    let mut places = Places::of(&snap, &PathBuf::from(flag("data")?), None)?;
    let fuel = flag("fuel")?.parse::<u64>().map_err(|e| format!("--fuel: {e}"))?;
    if let Some(m) = flags.get("federation") {
        places.ask = Some(federated(&PathBuf::from(m), &[&snap], &places.data, &PathBuf::from(flag("evidence")?), fuel)?);
    }
    for line in recover(&snap, &places.data, &PathBuf::from(flag("evidence")?))? {
        println!("{line}");
    }
    // a person who signed in reaches a member as the member knows them, as through a page (D138)
    let role = flags.get("role").map(String::as_str);
    let caller = match (flags.get("caller"), flags.get("signed-in")) {
        (Some(name), None) => Caller::declared(name, role),
        // a role names the person by the address they proved, a person by the member's reference
        (None, Some(address)) if role.is_some() => Caller::signed_in(address, role),
        (None, Some(address)) => person_at(&snap, &places, address),
        _ => return Err(format!("give --caller or --signed-in, and not both. {USAGE}")),
    };
    let ((ran, record), delivered) = serve_identified(&snap, &Host::default(), &places, &PathBuf::from(flag("evidence")?), &operation, &caller, &request, fuel, &HashMap::new(),
        flags.get("request").map(String::as_str))?;
    print_run(&ran, &record);
    for (ran, record) in &delivered {
        println!("delivered an event to {}", ran.workflow);
        print_run(ran, record);
    }
    Ok(0)
}

/// What one run gave, and its record.
fn print_run(ran: &Ran, record: &str) {
    println!("{}: {} ({})", ran.operation, ran.outcome, ran.result_class);
    if let Some(first) = &ran.replay_of {
        println!("a retry: the outcome run {first} committed, and nothing changed");
    }
    if let (Some(rule), Some(says)) = (&ran.refused_by, &ran.says) {
        println!("refused by {rule}: {says}");
    }
    if let Some(why) = &ran.failure {
        println!("stopped, a closure failure: {why}");
    }
    for step in &ran.path {
        println!("  {} → {}{}", step.contract, step.outcome, step.module.as_ref().map(|m| format!(", component {}…, {} fuel", &m[..m.len().min(12)], step.fuel)).unwrap_or_default());
    }
    // the public response, as the workflow returns it, and nothing else (H5)
    for (k, v) in &ran.response.0 {
        println!("  {k}: {}", show(v));
    }
    println!("record {record}");
}

fn show(v: &Value) -> String {
    match v {
        Value::Str(s) => s.clone(),
        Value::Int(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::List(l) => format!("[{}]", l.iter().map(show).collect::<Vec<_>>().join(", ")),
        Value::Map(m) => format!("{{{}}}", m.0.iter().map(|(k, v)| format!("{k}: {}", show(v))).collect::<Vec<_>>().join(", ")),
    }
}
