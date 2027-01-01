//! The promises an environment profile makes about roles (platform ledger B-4 and B-7), each checked
//! when a process starts. A role is an account or a container, so one machine or many can keep them.
//!
//! | Promise | What a start checks |
//! |---|---|
//! | the worker role never reads the signing key | no signing key sits beside the public key the worker trusts |
//! | the worker role adds evidence, and never changes or removes it | every record on each chain of the worker's domains is there, and its bytes still give its name |
//! | only the boundary role accepts connections from outside | a node shows pages only with the boundary role. The link takes only a caller whose key the node holds |
//! | roles on different nodes talk only over an encrypted link | the node holds the key of every member on another node. The link has no way to talk without TLS |
//!
//! A process that finds a promise broken refuses to start, and names the promise. A platform whose
//! profile makes no such promise gets no check.
//!
//! The operating model makes promises too. `operating_model_kept` compares five of its fields with what this
//! runtime does, and refuses a release that declares anything else (D227).

use std::path::Path;

use pgc_ri2_snapshot_format::{digest, from_canonical, signature, Value};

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

/// The fields of the operating model that somebody relies on, each with the values this runtime keeps.
const KEPT: [(&str, &str, &[&str]); 5] = [
    ("placement", "isolation", &["wasm_instance_per_execution"]),
    ("scheduling", "schedule", &["serial_in_each_domain", "serial_one_worker"]),
    ("budget", "budgets", &["deterministic_with_routable_exhaustion"]),
    ("external_effects", "answers_in_evidence", &["identifiers_and_outcomes"]),
    ("evidence_store", "protection", &["hash_chain"]),
];

/// Every operating model the release seals declares only what this runtime keeps. A policy snapshot
/// seals none, so it has nothing to compare.
pub(crate) fn operating_model_kept<'a>(artifacts: impl Iterator<Item = &'a Value>) -> Result<(), String> {
    for a in artifacts.filter(|a| a.str_at(&["envelope", "kind"]) == Some("operating_model")) {
        for (section, field, kept) in KEPT {
            let word = a.str_at(&["declaration", section, field]).unwrap_or("nothing");
            if !kept.contains(&word) {
                return Err(format!("the platform's operating model declares {word} for {section}.{field}, which this runtime does not keep"));
            }
        }
    }
    Ok(())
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

/// Where a node may show pages. Only the boundary role takes connections from outside, so a node without it
/// shows none. The pages carry no encryption yet, so they stay on the node itself.
pub fn pages(snap: &Snapshot, node: &crate::deployment::Node) -> Result<(), String> {
    let boundary = node.roles.iter().any(|r| r == "boundary");
    match &node.pages {
        Some(p) if !boundary => {
            let why = format!("node {} would show pages at {} without the boundary role", node.name, p.address);
            Err(if snap.promises(ONLY_BOUNDARY_OUTSIDE) { broken(ONLY_BOUNDARY_OUTSIDE, why) } else { why })
        }
        Some(p) if !p.address.ip().is_loopback() => Err(format!("node {} would show pages at {}, beyond the node, and its pages carry no encryption", node.name, p.address)),
        None if boundary => Err(format!("node {} takes the boundary role and shows no pages", node.name)),
        _ => Ok(()),
    }
}

/// Why a start stops when a node lacks a key the link needs. Without the key, no encrypted link reaches the member.
pub fn no_key(snap: &Snapshot, why: &str) -> String {
    if snap.promises(ENCRYPTED_BETWEEN_NODES) { broken(ENCRYPTED_BETWEEN_NODES, why.to_string()) } else { why.to_string() }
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

    /// A program may start while a run writes its record. It finds the chain as it was before that record or
    /// after it, and never a head that names nothing.
    #[test]
    fn a_chain_is_whole_while_another_run_writes_its_record() {
        let t = std::env::temp_dir().join(format!("pgc-growing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&t);
        let (head, evidence) = (crate::chain_head(&t, "d", "people"), t.join("evidence"));
        let run = |n: i64| crate::publish(&t, &evidence, "d", "people", crate::map(vec![("n", pgc_ri2_snapshot_format::Value::Int(n))]), vec![]).unwrap();
        run(0);
        let written = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|threads| {
            for _ in 0..4 {
                threads.spawn(|| while !written.load(std::sync::atomic::Ordering::Relaxed) {
                    let id = std::fs::read_to_string(&head).unwrap();
                    assert!(evidence.join(format!("{id}.json")).exists(), "the head names {id:?}");
                });
            }
            (1..200).for_each(|n| { run(n); });
            written.store(true, std::sync::atomic::Ordering::Relaxed);
        });
        assert!(whole(&head, &evidence).is_ok());
        std::fs::remove_dir_all(&t).unwrap();
    }

    /// An operating model that says what the runtime keeps opens, and each false word is refused by name.
    #[test]
    fn the_operating_model_declares_only_what_the_runtime_keeps() {
        let model = |words: [&str; 5]| {
            let sections: Vec<String> = KEPT.iter().zip(words).map(|((s, f, _), w)| format!("\"{s}\":{{\"{f}\":\"{w}\"}}")).collect();
            let mut sections = sections;
            sections.sort();
            from_canonical(format!("{{\"declaration\":{{{}}},\"envelope\":{{\"kind\":\"operating_model\"}}}}", sections.join(",")).as_bytes()).map_err(|r| r.0).unwrap()
        };
        let true_words = KEPT.map(|(_, _, kept)| kept[0]);
        assert!(operating_model_kept([model(true_words)].iter()).is_ok());
        let mut other = true_words;
        other[1] = "serial_one_worker";
        assert!(operating_model_kept([model(other)].iter()).is_ok());
        assert!(operating_model_kept([].iter()).is_ok(), "a policy snapshot seals no operating model");
        for (i, false_word) in ["process", "parallel_several_workers", "none", "whole_answer", "none"].into_iter().enumerate() {
            let mut words = true_words;
            words[i] = false_word;
            let said = operating_model_kept([model(words)].iter()).unwrap_err();
            let (section, field, _) = KEPT[i];
            assert!(said.contains(&format!("{false_word} for {section}.{field}")), "{said}");
        }
    }
}
