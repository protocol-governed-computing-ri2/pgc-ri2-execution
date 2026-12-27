//! The promises an environment profile makes about roles (platform ledger B-4 and B-7), each checked
//! when a process starts. A role is an account or a container, so one machine or many can keep them.
//!
//! | Promise | What a start checks |
//! |---|---|
//! | the worker role never reads the signing key | no signing key sits beside the public key the worker trusts |
//! | the worker role adds evidence, and never changes or removes it | every record on each chain of the worker's domains is there, and its bytes still give its name |
//! | only the boundary role accepts connections from outside | `serve` listens beyond this machine only as the boundary, never as a member on a link |
//! | roles on different nodes talk only over an encrypted link | `serve` names no peer on another node while the link carries no encryption |
//!
//! A process that finds a promise broken refuses to start, and names the promise. A platform whose
//! profile makes no such promise gets no check.

use std::path::Path;

use pgc_ri2_snapshot_format::{digest, from_canonical, signature};

use crate::{Snapshot, TRUST};

pub const NO_SIGNING_KEY: &str = "worker_role_never_reads_signing_key";
pub const EVIDENCE_ONLY_ADDED: &str = "worker_role_adds_evidence_and_never_changes_or_removes_it";
pub const ONLY_BOUNDARY_OUTSIDE: &str = "only_boundary_role_accepts_connections_from_outside";
pub const ENCRYPTED_BETWEEN_NODES: &str = "roles_on_different_nodes_talk_only_over_encrypted_link";

impl Snapshot {
    /// Whether the platform's environment profile makes this promise.
    pub fn promises(&self, promise: &str) -> bool {
        self.artifacts.values().filter(|a| a.str_at(&["envelope", "kind"]) == Some("environment_profile"))
            .any(|a| ["placement", "isolation"].iter().any(|f| a.at(&["declaration", f]).is_some_and(|l| l.strs().contains(&promise))))
    }
}

fn broken(promise: &str, why: String) -> String {
    format!("the platform promises {promise}, and {why}")
}

/// The worker role's folder of trusted keys holds no signing key beside the key it trusts.
pub(crate) fn no_signing_key(snap: &Snapshot) -> Result<(), String> {
    if !snap.promises(NO_SIGNING_KEY) {
        return Ok(());
    }
    let trusted = match TRUST.get() {
        Some((file, _)) => file.clone(),
        None => signature::trusted_key(&pgc_ri2_snapshot_format::names::placed(&snap.dir)?.2, &snap.claimed)?,
    };
    let key = trusted.with_extension("key");
    if key.exists() {
        return Err(broken(NO_SIGNING_KEY, format!("{} holds a signing key where the worker reads: keep it in the signer's folder", key.display())));
    }
    Ok(())
}

/// Every record on the chains of the snapshot's domains is there and unchanged. Each head names the
/// last record, and each record names the one before it, so a changed or removed record shows.
pub fn evidence_whole(snap: &Snapshot, state: &Path, evidence: &Path) -> Result<(), String> {
    if !snap.promises(EVIDENCE_ONLY_ADDED) {
        return Ok(());
    }
    // the platform keeps one head per place, `<domain>.head` or `<domain>.<subdomain>.head`
    let heads = state.join("platform").join("heads");
    let entries = match std::fs::read_dir(&heads) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("{}: {e}", heads.display())),
    };
    let served = crate::namespaces_with_records(snap);
    for entry in entries {
        let name = entry.map_err(|e| e.to_string())?.file_name().to_string_lossy().to_string();
        let Some(place) = name.strip_suffix(".head") else { continue };
        let ns = place.split('.').next().unwrap_or(place);
        if served.iter().any(|s| s == ns) {
            whole(&heads.join(&name), evidence).map_err(|why| broken(EVIDENCE_ONLY_ADDED, format!("the evidence of {place} breaks it: {why}")))?;
        }
    }
    Ok(())
}

fn whole(head: &Path, evidence: &Path) -> Result<(), String> {
    let mut at = match std::fs::read_to_string(head) {
        Ok(t) => Some(t.trim().to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("{}: {e}", head.display())),
    };
    while let Some(id) = at {
        let bytes = std::fs::read(evidence.join(format!("{id}.json"))).map_err(|e| format!("record {id} is missing ({e})"))?;
        if digest(&bytes) != id {
            return Err(format!("record {id} was changed"));
        }
        let record = from_canonical(&bytes).map_err(|r| format!("record {id}: {}", r.0))?;
        at = record.str_at(&["observational", "previous"]).map(String::from);
    }
    Ok(())
}

/// Where a server may listen. An address beyond this machine lets connections in from outside, so
/// only the boundary role takes one, and a member on a link never does. The boundary's pages carry
/// no encryption yet, so it stays on this machine too.
pub fn listens(snap: &Snapshot, address: std::net::IpAddr, on_a_link: bool) -> Result<(), String> {
    if address.is_loopback() {
        return Ok(());
    }
    if on_a_link && snap.promises(ONLY_BOUNDARY_OUTSIDE) {
        return Err(broken(ONLY_BOUNDARY_OUTSIDE, format!("a member on a link would listen on {address}")));
    }
    Err(format!("the server would listen on {address}, beyond this machine, and its pages carry no encryption"))
}

/// Where a peer may be. The link signs each message and encrypts none, so a peer sits on this machine.
pub fn reaches(snap: &Snapshot, peer: &str, address: std::net::IpAddr) -> Result<(), String> {
    if address.is_loopback() {
        return Ok(());
    }
    let why = format!("the link to {peer} at {address} carries no encryption");
    Err(if snap.promises(ENCRYPTED_BETWEEN_NODES) { broken(ENCRYPTED_BETWEEN_NODES, why) } else { why })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_changed_or_a_removed_record_breaks_the_chain() {
        let t = std::env::temp_dir().join(format!("pgc-whole-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&t);
        std::fs::create_dir_all(&t).unwrap();
        let head = t.join("d.head");
        assert!(whole(&head, &t).is_ok(), "a chain nobody started is whole");
        let add = |previous: &str| {
            let text = format!("{{\"observational\":{{{}}}}}", if previous.is_empty() { String::new() } else { format!("\"previous\":\"{previous}\"") });
            let id = digest(text.as_bytes());
            std::fs::write(t.join(format!("{id}.json")), text).unwrap();
            std::fs::write(&head, &id).unwrap();
            id
        };
        let first = add("");
        add(&first);
        assert!(whole(&head, &t).is_ok());
        let at = t.join(format!("{first}.json"));
        std::fs::write(&at, "{\"observational\":{\"x\":1}}").unwrap();
        assert!(whole(&head, &t).unwrap_err().contains("was changed"));
        std::fs::remove_file(&at).unwrap();
        assert!(whole(&head, &t).unwrap_err().contains("is missing"));
        std::fs::remove_dir_all(&t).unwrap();
    }
}
