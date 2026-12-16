//! `ready <snapshot> --data <dir>`: readiness at a release (decision 3). For each namespace of the
//! snapshot that seals record types, bring the store's record types in line with the snapshot:
//! `CREATE_RECORD_TYPE` for a new type, `UPDATE_RECORD_TYPE` with the platform's migration for a
//! changed one, and `DELETE_RECORD_TYPE` for a type the snapshot no longer seals. It prints each call.
//! A release runs it once, before the first request.

use pgc_ri2_runtime::{ready, Snapshot};
use std::path::PathBuf;

const USAGE: &str = "usage: ready <snapshot> --data <dir>";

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
    let [snapshot, flag, data] = <[String; 3]>::try_from(a).map_err(|_| USAGE)?;
    if flag != "--data" {
        return Err(USAGE.into());
    }
    let snap = Snapshot::open_complete(&PathBuf::from(snapshot))?;
    for (ns, kind, outcome) in ready(&snap, &PathBuf::from(data))? {
        let call = match outcome.as_str() {
            "created" => "platform::PBSW_CREATE_RECORD_TYPE",
            "updated" => "platform::PBSW_UPDATE_RECORD_TYPE",
            "retired" => "platform::PBSW_DELETE_RECORD_TYPE",
            _ => "no call",
        };
        println!("{call} {ns} {kind}: {outcome}");
    }
    Ok(())
}
