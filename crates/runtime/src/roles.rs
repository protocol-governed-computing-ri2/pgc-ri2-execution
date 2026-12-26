//! The holdings of a domain's roles (design 2c §9.4). The platform keeps
//! them beside the domain's records, in the store's `roles` part: one entry per principal and role,
//! keyed by the domain's own reference for the principal, so the store holds no name.
//!
//! - **Only the domain owner assigns or revokes.** The domain's authority names its owner (B-2).
//! - **A role is one the domain declares,** an actor of kind `role` (B-4).
//! - **A principal never holds two roles the domain's constitution keeps apart** (B-9).
//! - **Each change, admitted or refused, writes a `role_change` record** into the evidence: who,
//!   which role, by whom, and what it found. A holding lasts until revoked.

use crate::{holding_key, map, now_ms, records, reference, s, Snapshot};
use pgc_ri2_snapshot_format::{canonical, digest, Map, Value};
use std::path::Path;

/// What a role change did: `assigned`, `revoked`, or the refusal, and the record it wrote.
pub struct Changed {
    pub outcome: String,
    pub says: String,
    pub record: String,
}

/// Assign `role` in domain `ns` to `principal`, as `by`.
pub fn assign(snap: &Snapshot, data: &Path, evidence: &Path, ns: &str, by: &str, principal: &str, role: &str) -> Result<Changed, String> {
    change(snap, data, evidence, ns, by, principal, role, true)
}

/// Revoke `role` in domain `ns` from `principal`, as `by`.
pub fn revoke(snap: &Snapshot, data: &Path, evidence: &Path, ns: &str, by: &str, principal: &str, role: &str) -> Result<Changed, String> {
    change(snap, data, evidence, ns, by, principal, role, false)
}

/// The roles `principal` holds in domain `ns`.
pub fn held(snap: &Snapshot, data: &Path, ns: &str, principal: &str) -> Result<Vec<String>, String> {
    let path = data.join(ns).join("domain.db");
    let roles = if path.exists() { records::RecordStore::open(path)?.part("roles") } else { Map::default() };
    let mut out = Vec::new();
    for (role, _) in snap.roles(ns) {
        if roles.get(&holding_key(data, ns, principal, &role)?).is_some() {
            out.push(role);
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn change(snap: &Snapshot, data: &Path, evidence: &Path, ns: &str, by: &str, principal: &str, role: &str, assign: bool) -> Result<Changed, String> {
    let authority = format!("{ns}::DPAU_{}", ns.to_uppercase());
    let declared = snap.roles(ns);
    let path = data.join(ns).join("domain.db");
    let mut store = records::RecordStore::open(path)?;
    let mut roles = store.part("roles");
    let key = holding_key(data, ns, principal, role)?;
    let mut results: Vec<(String, bool)> = Vec::new();
    // each rule in order; the first that fails refuses the change
    let owner_ok = snap.owner(ns).is_some_and(|o| o == by);
    results.push((format!("{authority}#owner"), owner_ok));
    let role_ok = owner_ok && declared.iter().any(|(r, _)| r == role);
    if owner_ok {
        results.push((format!("{authority}#declared_role"), role_ok));
    }
    let mut apart_ok = true;
    if role_ok && assign {
        // each row of the constitution that keeps this role apart from another the principal holds
        for row in snap.separations(ns).into_iter().filter(|r| r.roles.iter().any(|r| r == role)) {
            let mut row_ok = true;
            for other in row.roles.iter().filter(|o| *o != role) {
                row_ok &= roles.get(&holding_key(data, ns, principal, other)?).is_none();
            }
            results.push((row.rule, row_ok));
            apart_ok &= row_ok;
        }
    }
    let admitted = owner_ok && role_ok && apart_ok;
    let (outcome, says) = if !owner_ok {
        ("refused".to_string(), format!("Only the owner of {ns} assigns or revokes its roles."))
    } else if !role_ok {
        ("refused".to_string(), format!("{ns} declares no role {role}."))
    } else if !apart_ok {
        ("refused".to_string(), format!("The principal holds a role {ns} keeps apart from {role}."))
    } else if assign {
        roles.insert(key.clone(), map(vec![("assigned_by", s(&reference(data, ns, "principal", by)?)), ("role", s(role))]));
        ("assigned".to_string(), format!("{role} is assigned."))
    } else if roles.get(&key).is_some() {
        roles.0.retain(|(k, _)| k != &key);
        ("revoked".to_string(), format!("{role} is revoked."))
    } else {
        ("unchanged".to_string(), format!("The principal does not hold {role}."))
    };
    if admitted && outcome != "unchanged" {
        store.set_part("roles", roles);
        if !store.commit_checked()? {
            return Err("another run committed while the role changed; try again".into());
        }
    }
    let input = map(vec![("assign", Value::Bool(assign)), ("by", s(&reference(data, ns, "principal", by)?)),
        ("principal", s(&reference(data, ns, "principal", principal)?)), ("role", s(role))]);
    let input_digest = digest(&canonical(&input).map_err(|r| r.0)?);
    // a record names the role as one word in what it decided about and what followed (EV-5), and `role`
    // keeps the name the domain declares
    let word = role.replace(' ', "_");
    // the domain's authority assigns its roles, and each element whose rule decided governs the change too
    let mut closure = vec![map(vec![("element", s(&authority)), ("authority", s("platform::PPAU_DOMAINS"))])];
    let deciding: std::collections::BTreeSet<&str> = results.iter().map(|(r, _)| r.split('#').next().unwrap_or(r)).filter(|e| *e != authority).collect();
    closure.extend(deciding.into_iter().map(|e| map(vec![("element", s(e)), ("authority", s(&snap.authority(e)))])));
    let determinative = map(vec![
        ("record_type", s("role_change")),
        ("consequence", s(if admitted { "admitted" } else { "refused_by_rule" })),
        ("governing_ref", s(&snap.claimed)),
        ("subject_ref", s(&key.replace(' ', "_"))),
        ("input_ref", s(&format!("{input_digest}@{}", snap.identity))),
        ("closure", Value::List(closure)),
        ("rules_supplied", Value::List(results.iter().map(|(r, _)| s(r)).collect())),
        ("results", Value::List(results.iter().map(|(r, ok)| map(vec![("result", s(if *ok { "holds" } else { "violated" })), ("rule", s(r)), ("violations", Value::List(vec![]))])).collect())),
        ("resulting_state", s(&format!("{outcome}:{word}"))),
        ("captured_inputs", Value::List(vec![s(&input_digest)])),
        ("principal", s(&reference(data, ns, "principal", by)?)),
        ("role", s(role)),
    ]);
    let record = map(vec![
        ("determinative", determinative),
        ("observational", map(vec![("occurred_at", s(&now_ms())), ("duration", s("0ms")), ("node", s("local")), ("recorder", s("runtime"))])),
    ]);
    let bytes = canonical(&record).map_err(|r| r.0)?;
    let id = digest(&bytes);
    std::fs::create_dir_all(evidence).map_err(|e| e.to_string())?;
    let part = evidence.join(format!(".{id}.{}.part", std::process::id()));
    std::fs::write(&part, &bytes).map_err(|e| e.to_string())?;
    std::fs::rename(&part, evidence.join(format!("{id}.json"))).map_err(|e| e.to_string())?;
    Ok(Changed { outcome, says, record: id })
}
