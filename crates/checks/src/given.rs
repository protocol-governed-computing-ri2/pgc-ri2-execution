//! What a story or a case gives a domain before its requests: the domain's secret, and the roles its
//! people hold. Each binary uses the part it needs.
#![allow(dead_code)]

use pgc_ri2_runtime::{acting_as, roles, secret_path, Snapshot};
use pgc_ri2_snapshot_format::Value;
use std::path::Path;

/// Give the domain the stand-in secret in a case's scratch state, so a keyed-hash side effect gives
/// the hash its case states (C14). No running domain uses this secret.
pub fn stand_in_secret(state: &Path, domain: &str) -> Result<(), String> {
    let path = secret_path(state, domain);
    std::fs::create_dir_all(path.parent().expect("the secret sits in the domain's folder")).map_err(|e| e.to_string())?;
    std::fs::write(&path, pgc_ri2_host::STAND_IN_SECRET).map_err(|e| e.to_string())
}

/// The owner, the step's `by`, gives its `principal` the role its `assign` names in `domain`. A
/// refusal stops the story. Gives the record the change wrote.
pub fn assign(snap: &Snapshot, data: &Path, evidence: &Path, domain: &str, step: &Value) -> Result<String, String> {
    let text = |k: &str| step.str_at(&[k]).unwrap_or("");
    let done = roles::assign(snap, data, evidence, domain, text("by"), text("principal"), text("assign"))?;
    if done.outcome == "refused" {
        return Err(format!("{domain} refused to assign {}: {}", text("assign"), done.says));
    }
    Ok(done.record)
}

/// The caller a step sends: the person `name`, acting in the role the step names.
pub fn acting(name: &str, step: &Value) -> String {
    match step.str_at(&["role"]) {
        Some(role) => acting_as(name, role),
        None => name.to_string(),
    }
}

/// The caller as a report names them.
pub fn shown(name: &str, step: &Value) -> String {
    match step.str_at(&["role"]) {
        Some(role) => format!("{name}, as {role}"),
        None => name.to_string(),
    }
}
