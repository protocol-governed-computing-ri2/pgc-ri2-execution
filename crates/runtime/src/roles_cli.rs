//! `roles assign|revoke <snapshot> --data <dir> --evidence <dir> --by <owner> <principal> <role>` and
//! `roles held <snapshot> --data <dir> <principal>`: the holdings of a domain's roles
//! (doc/PRINCIPALS_AND_ROLES.md, decision 4). Only the domain owner its authority names assigns or
//! revokes a role. Each change writes a `role_change` record and prints its outcome and the record.

use pgc_ri2_runtime::{roles, Snapshot};
use std::path::PathBuf;

const USAGE: &str = "usage: roles assign|revoke <snapshot> --data <dir> --evidence <dir> --by <owner> <principal> <role>\n       roles held <snapshot> --data <dir> <principal>";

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
    let (verb, rest) = a.split_first().ok_or(USAGE)?;
    let (snapshot, rest) = rest.split_first().ok_or(USAGE)?;
    let (mut data, mut evidence, mut by, mut plain) = (None, None, None, Vec::new());
    let mut it = rest.iter();
    while let Some(x) = it.next() {
        match x.as_str() {
            "--data" => data = Some(PathBuf::from(it.next().ok_or(USAGE)?)),
            "--evidence" => evidence = Some(PathBuf::from(it.next().ok_or(USAGE)?)),
            "--by" => by = Some(it.next().ok_or(USAGE)?.clone()),
            _ => plain.push(x.clone()),
        }
    }
    let snap = Snapshot::open_complete(&PathBuf::from(snapshot))?;
    let ns = snap.operations().first().map(|o| o.namespace.clone()).ok_or("the snapshot serves no operation")?;
    let data = data.ok_or(USAGE)?;
    match (verb.as_str(), plain.as_slice()) {
        ("held", [principal]) => {
            for role in roles::held(&snap, &data, &ns, principal)? {
                println!("{role}");
            }
            Ok(0)
        }
        ("assign" | "revoke", [principal, role]) => {
            let (evidence, by) = (evidence.ok_or(USAGE)?, by.ok_or(USAGE)?);
            let done = if verb == "assign" {
                roles::assign(&snap, &data, &evidence, &ns, &by, principal, role)?
            } else {
                roles::revoke(&snap, &data, &evidence, &ns, &by, principal, role)?
            };
            println!("{ns} {}: {}\nrecord {}", done.outcome, done.says, done.record);
            Ok(if done.outcome == "refused" { 1 } else { 0 })
        }
        _ => Err(USAGE.into()),
    }
}
