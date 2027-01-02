//! Who holds which role (`2e` §3.7, §3.8).
//!
//! - `roles appoint <snapshot> --data <dir> --evidence <dir> [--by <who>] <authority> <principal>`: the role that
//!   accepts for an authority. Whoever accepts for the authority above it appoints. With no `--by`, the operator names
//!   the first owner.
//! - `roles end <snapshot> --data <dir> --evidence <dir> --by <who> <authority>`: that appointment ends.
//! - `roles assign|revoke <snapshot> --data <dir> --evidence <dir> --by <stakeholder> <principal> <role>`: a role of the domain.
//! - `roles held <snapshot> --data <dir> <principal>`: each role the principal holds in the domain, and its stakeholder's.
//!
//! Each change writes a `role_change` record and prints its outcome and the record.

use pgc_ri2_runtime::{roles, Snapshot};
use std::path::PathBuf;

const USAGE: &str = "usage: roles appoint <snapshot> --data <dir> --evidence <dir> [--by <who>] <authority> <principal>\n       roles end <snapshot> --data <dir> --evidence <dir> --by <who> <authority>\n       roles assign|revoke <snapshot> --data <dir> --evidence <dir> --by <stakeholder> <principal> <role>\n       roles held <snapshot> --data <dir> <principal>";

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
    let ns = || snap.operations().first().map(|o| o.namespace.clone()).ok_or("the snapshot serves no operation");
    let data = data.ok_or(USAGE)?;
    match (verb.as_str(), plain.as_slice()) {
        ("appoint" | "end", [authority, who @ ..]) if who.len() == usize::from(verb == "appoint") => {
            let evidence = evidence.ok_or(USAGE)?;
            let done = match who {
                [principal] => roles::appoint(&snap, &data, &evidence, by.as_deref(), authority, principal)?,
                _ => roles::end(&snap, &data, &evidence, &by.ok_or(USAGE)?, authority)?,
            };
            println!("{}: {}\nrecord {}", done.outcome, done.says, done.record);
            Ok(if done.outcome == "refused" { 1 } else { 0 })
        }
        ("held", [principal]) => {
            let ns = ns()?;
            let authority = roles::authority_of(&ns);
            if let Some(role) = snap.accepts_by(&authority).filter(|_| roles::accepts_for(&snap, &data, &authority, principal).unwrap_or(false)) {
                println!("{role} of {authority}");
            }
            for role in roles::held(&snap, &data, &ns, principal)? {
                println!("{role}");
            }
            Ok(0)
        }
        ("assign" | "revoke", [principal, role]) => {
            let (evidence, by, ns) = (evidence.ok_or(USAGE)?, by.ok_or(USAGE)?, ns()?);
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
