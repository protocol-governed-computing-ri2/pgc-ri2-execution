//! `activate <snapshot> --data <dir> [--expect <namespace>=<revision>]...`: activation at a release
//! (decision 7). For each namespace of the snapshot, it brings the store's record types in line with
//! the snapshot, and commits once. It checks that the store belongs to the domain, that the release
//! succeeds the one that established each type it changes, and that the store is at the revision
//! the operator approved: the one `ready` printed. A store `--expect` leaves out must be new. It
//! prints each call. A release runs it once, before the first request.

use pgc_ri2_runtime::{activate, type_call, Snapshot};
use std::collections::HashMap;
use std::path::PathBuf;

const USAGE: &str = "usage: activate <snapshot> --data <dir> [--expect <namespace>=<revision>]...";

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
    let (mut data, mut expected) = (None, HashMap::new());
    let mut it = rest.iter();
    while let Some(flag) = it.next() {
        let value = it.next().ok_or(USAGE)?;
        match flag.as_str() {
            "--data" => data = Some(PathBuf::from(value)),
            "--expect" => {
                let (ns, n) = value.split_once('=').ok_or(USAGE)?;
                expected.insert(ns.to_string(), n.parse::<i64>().map_err(|e| format!("--expect {value}: {e}"))?);
            }
            _ => return Err(USAGE.into()),
        }
    }
    let snap = Snapshot::open_complete(&PathBuf::from(snapshot))?;
    for (ns, kind, outcome) in activate(&snap, &data.ok_or(USAGE)?, &expected)? {
        println!("{} {ns} {kind}: {outcome}", type_call(&outcome));
    }
    Ok(())
}
