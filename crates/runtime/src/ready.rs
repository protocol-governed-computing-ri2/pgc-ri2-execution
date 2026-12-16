//! `ready <snapshot> --data <dir>`: readiness (decision 3). For each namespace of the snapshot that
//! seals record types, call `CREATE_RECORD_TYPE` for each type its store has not established, and
//! print each call. Readiness establishes types only in a store that holds no record. A release
//! runs it once, before the first request.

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
        println!("platform::PBSW_CREATE_RECORD_TYPE {ns} {kind}: {outcome}");
    }
    Ok(())
}
