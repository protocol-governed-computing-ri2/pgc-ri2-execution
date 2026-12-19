//! `ready <snapshot> --data <dir>`: readiness at a release (decision 7). For each namespace of the
//! snapshot, it prints the store's revision and the call activation would make for each record
//! type: `CREATE_RECORD_TYPE` for a new type, `UPDATE_RECORD_TYPE` with the platform's migration for
//! a changed one, and `DELETE_RECORD_TYPE` for a type the snapshot no longer seals. It changes no
//! store. The operator reads it, then runs `activate` with the revisions it printed.
//!
//! `ready <snapshot> --data <dir> --type <namespace>.<record type> [--revision <n>]` calls
//! `READ_RECORD_TYPE` instead: the definition and revision the store holds for that type.

use pgc_ri2_runtime::{read_record_type, readiness, Snapshot};
use std::path::PathBuf;

const USAGE: &str = "usage: ready <snapshot> --data <dir> [--type <namespace>.<record type> [--revision <n>]]";

fn main() {
    std::process::exit(match go() {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("refused: {e}");
            2
        }
    });
}

fn go() -> Result<(), String> {
    let a: Vec<String> = pgc_ri2_runtime::take_trust(std::env::args().skip(1).collect())?;
    let (snapshot, rest) = a.split_first().ok_or(USAGE)?;
    let (mut data, mut asked, mut revision) = (None, None, None);
    let mut it = rest.iter();
    while let Some(flag) = it.next() {
        let value = it.next().ok_or(USAGE)?;
        match flag.as_str() {
            "--data" => data = Some(PathBuf::from(value)),
            "--type" => asked = Some(value.split_once('.').ok_or(USAGE)?),
            "--revision" => revision = Some(value.parse::<i64>().map_err(|e| format!("--revision {value}: {e}"))?),
            _ => return Err(USAGE.into()),
        }
    }
    let data = data.ok_or(USAGE)?;
    let snap = Snapshot::open_complete(&PathBuf::from(snapshot))?;
    if let Some((ns, name)) = asked {
        let (outcome, read) = read_record_type(&snap, &data, ns, name, revision)?;
        println!("platform::PBSW_READ_RECORD_TYPE {ns} {name}: {outcome}");
        if let Some(r) = read.get("revision") {
            println!("revision {}", pgc_ri2_runtime::render(r));
            println!("definition {}", pgc_ri2_runtime::render(read.get("definition").unwrap_or(r)));
        }
        return Ok(());
    }

    let mut expect = Vec::new();
    for r in readiness(&snap, &data)? {
        println!("{} store at revision {}", r.namespace, r.revision);
        let mut changes = false;
        for (ns, kind, outcome) in &r.calls {
            let call = pgc_ri2_runtime::type_call(outcome);
            changes |= outcome != "ready";
            println!("{call} {ns} {kind}: {}", if outcome == "ready" { "ready".to_string() } else { format!("activation gives {outcome}") });
        }
        if r.moves {
            println!("the store of {} moves to snapshot {}", r.namespace, snap.identity);
        }
        if changes || r.moves {
            expect.push(format!("--expect {}={}", r.namespace, r.revision));
        }
    }
    if expect.is_empty() {
        println!("ready: nothing to activate");
    } else {
        println!("activate with {}", expect.join(" "));
    }
    Ok(())
}
