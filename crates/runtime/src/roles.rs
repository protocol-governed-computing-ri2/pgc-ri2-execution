//! Who holds which role (`2e` §3.7, §3.8), in two stores.
//!
//! **A domain's roles.** The platform keeps them beside the domain's records, in the store's `roles` part: one
//! entry per principal and role, keyed by the domain's own reference for the principal, so the store holds no name.
//!
//! - **Only the domain's stakeholder assigns or revokes.**
//! - **A role is one the domain declares,** an actor of kind `role` (B-4).
//! - **A principal never holds two roles the domain's constitution keeps apart** (B-9).
//!
//! **The role that accepts for each authority.** The platform keeps one appointment for each authority, in a store of
//! its own, `platform/authority`, under the platform's reference for the person.
//!
//! - **An authority names the role** (`accepts_by`), and the authority that constituted it names who appoints. So
//!   the owner appoints each stakeholder, and no appointment needs a declaration of its own.
//! - **The operator names the first owner,** once, on the machine that holds the store.
//! - **One person holds the role at a time.** The appointer ends one appointment before making another.
//!
//! Each change, admitted or refused, writes a `role_change` record into the evidence: who, which role, by whom,
//! and what it found. A holding lasts until somebody ends it.

use crate::{holding_key, map, now_ms, records, reference, s, secret_path, Snapshot};
use pgc_ri2_snapshot_format::{canonical, digest, Map, Value};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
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
    let at = snap.store(data, ns)?;
    let roles = if at.exists() { records::RecordStore::open(at)?.part("roles") } else { Map::default() };
    let mut out = Vec::new();
    for (role, _) in snap.roles(ns) {
        if roles.get(&holding_key(data, ns, principal, &role)?).is_some() {
            out.push(role);
        }
    }
    Ok(out)
}

/// The platform's namespace in the keyed references of its appointments, and the folder of their store.
const PLATFORM: &str = "platform";
const APPOINTMENTS: &str = "platform/authority";
/// Who names the first owner: whoever operates the machine that holds the store.
const OPERATOR: &str = "operator";

/// The authority of a domain.
pub fn authority_of(ns: &str) -> String {
    format!("{ns}::DPAU_{}", ns.to_uppercase())
}

/// Whether `principal` holds the role that accepts for `authority`.
pub fn accepts_for(snap: &Snapshot, data: &Path, authority: &str, principal: &str) -> Result<bool, String> {
    let Some(seat) = seat(snap, authority) else { return Ok(false) };
    let Some(holder) = holder(snap, data, &seat)? else { return Ok(false) };
    Ok(reference(data, PLATFORM, "principal", principal)? == holder)
}

/// The authority whose appointment decides who accepts for `authority`. An authority that accepts through the same
/// role as the one that constituted it shares that one's holder: the owner accepts for the domains authority too.
fn seat(snap: &Snapshot, authority: &str) -> Option<String> {
    let mut at = authority.to_string();
    let mut role = snap.accepts_by(&at)?;
    while let Some((above, its)) = snap.constituted_by(&at).and_then(|a| snap.accepts_by(&a).map(|r| (a, r))) {
        if its != role || above == at {
            break;
        }
        (at, role) = (above, its);
    }
    Some(at)
}

/// The platform's reference for who holds an appointment.
fn holder(snap: &Snapshot, data: &Path, seat: &str) -> Result<Option<String>, String> {
    let at = snap.store(data, APPOINTMENTS)?;
    if !at.exists() {
        return Ok(None);
    }
    Ok(records::RecordStore::open(at)?.part("roles").get(seat).and_then(|h| h.str_at(&["holder"])).map(String::from))
}

/// The platform's secret, made at the first appointment, so the store of appointments holds no name.
fn platform_secret(data: &Path) -> Result<(), String> {
    let path = secret_path(data, PLATFORM);
    if path.exists() {
        return Ok(());
    }
    let mut bytes = [0u8; 32];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut bytes)).map_err(|e| format!("the system gives no random bytes: {e}"))?;
    std::fs::create_dir_all(path.parent().expect("the secret sits in a folder")).map_err(|e| e.to_string())?;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    // written beside, then linked: two first appointments at once agree on one secret
    let part = path.with_extension(format!("{}.part", std::process::id()));
    std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&part).and_then(|mut f| f.write_all(hex.as_bytes())).map_err(|e| format!("{}: {e}", part.display()))?;
    let linked = std::fs::hard_link(&part, &path);
    let _ = std::fs::remove_file(&part);
    match linked {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => Err(format!("{}: {e}", path.display())),
        _ => Ok(()),
    }
}

/// Appoint `principal` to the role that accepts for `authority`, as `by`. With no `by`, the operator names the first owner.
pub fn appoint(snap: &Snapshot, data: &Path, evidence: &Path, by: Option<&str>, authority: &str, principal: &str) -> Result<Changed, String> {
    appointment(snap, data, evidence, by, authority, Some(principal))
}

/// End the appointment of whoever accepts for `authority`, as `by`.
pub fn end(snap: &Snapshot, data: &Path, evidence: &Path, by: &str, authority: &str) -> Result<Changed, String> {
    appointment(snap, data, evidence, Some(by), authority, None)
}

fn appointment(snap: &Snapshot, data: &Path, evidence: &Path, by: Option<&str>, authority: &str, principal: Option<&str>) -> Result<Changed, String> {
    let role = snap.accepts_by(authority).ok_or_else(|| format!("the snapshot holds no authority {authority} that names a role to accept for it"))?;
    let shared = seat(snap, authority).filter(|s| s != authority);
    if let Some(above) = shared {
        return Err(format!("{authority} accepts through the {role} of {above}, so appoint there"));
    }
    platform_secret(data)?;
    let refer = |who: &str| reference(data, PLATFORM, "principal", who);
    let root = snap.constituted_by(authority).is_none();
    let mut store = records::RecordStore::open(snap.store(data, APPOINTMENTS)?)?;
    let mut roles = store.part("roles");
    let holds = roles.get(authority).and_then(|h| h.str_at(&["holder"])).map(String::from);
    let wanted = principal.map(&refer).transpose()?;
    // who appoints: the operator for the root, and the holder above for every other authority
    let above = if root { authority.to_string() } else { snap.constituted_by(authority).and_then(|a| seat(snap, &a)).unwrap_or_default() };
    let may = match (root, by) {
        (true, None) => true,
        (false, Some(by)) => roles.get(&above).and_then(|h| h.str_at(&["holder"])) == Some(refer(by)?.as_str()),
        _ => false,
    };
    let mut results = vec![(format!("{above}#appoints"), may)];
    let same = wanted.is_some() && wanted == holds;
    let free = wanted.is_none() || holds.is_none() || same;
    if may {
        results.push((format!("{authority}#one_holder"), free));
    }
    let (outcome, says) = if !may {
        ("refused", if root { format!("Only the operator names the first {role}, and nothing replaces one yet.") } else { format!("Only the {} of {above} appoints or ends the {role} of {authority}.", snap.accepts_by(&above).unwrap_or_default()) })
    } else if !free {
        ("refused", format!("Somebody else is the {role} of {authority}. {}", if root { "Nothing replaces one yet." } else { "End that appointment first." }))
    } else if same {
        ("unchanged", format!("They are the {role} of {authority} already."))
    } else if let Some(holder) = &wanted {
        roles.insert(authority.to_string(), map(vec![("appointed_by", s(&refer(by.unwrap_or(OPERATOR))?)), ("holder", s(holder)), ("role", s(&role))]));
        ("appointed", format!("The {role} of {authority} is appointed."))
    } else if holds.is_some() {
        roles.0.retain(|(k, _)| k != authority);
        ("ended", format!("The appointment of the {role} of {authority} ends."))
    } else {
        ("unchanged", format!("Nobody is the {role} of {authority}."))
    };
    if outcome == "appointed" || outcome == "ended" {
        store.set_part("roles", roles);
        if !store.commit_checked()? {
            return Err("another program changed an appointment at the same time; try again".into());
        }
    }
    let by = refer(by.unwrap_or(OPERATOR))?;
    let about = wanted.or(holds);
    let input = map(vec![("appoint", Value::Bool(principal.is_some())), ("authority", s(authority)), ("by", s(&by)), ("principal", s(about.as_deref().unwrap_or(""))), ("role", s(&role))]);
    written(snap, evidence, Decided { authority: authority.to_string(), subject: format!("{}#{role}", about.as_deref().unwrap_or(authority)), role, by, outcome: outcome.into(), says, results, input })
}

/// A decided change, as its record tells it.
struct Decided {
    authority: String,
    subject: String,
    role: String,
    by: String,
    outcome: String,
    says: String,
    results: Vec<(String, bool)>,
    input: Value,
}

#[allow(clippy::too_many_arguments)]
fn change(snap: &Snapshot, data: &Path, evidence: &Path, ns: &str, by: &str, principal: &str, role: &str, assign: bool) -> Result<Changed, String> {
    let authority = authority_of(ns);
    let declared = snap.roles(ns);
    let mut store = records::RecordStore::open(snap.store(data, ns)?)?;
    let mut roles = store.part("roles");
    let key = holding_key(data, ns, principal, role)?;
    let mut results: Vec<(String, bool)> = Vec::new();
    // each rule in order; the first that fails refuses the change
    let may = accepts_for(snap, data, &authority, by)?;
    results.push((format!("{authority}#accepts_by"), may));
    let role_ok = may && declared.iter().any(|(r, _)| r == role);
    if may {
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
    let (outcome, says) = if !may {
        ("refused".to_string(), format!("Only the stakeholder of {ns} assigns or revokes its roles."))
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
    if outcome == "assigned" || outcome == "revoked" {
        store.set_part("roles", roles);
        if !store.commit_checked()? {
            return Err("another run committed while the role changed; try again".into());
        }
    }
    let by = reference(data, ns, "principal", by)?;
    let input = map(vec![("assign", Value::Bool(assign)), ("by", s(&by)), ("principal", s(&reference(data, ns, "principal", principal)?)), ("role", s(role))]);
    written(snap, evidence, Decided { authority, subject: key, role: role.to_string(), by, outcome, says, results, input })
}

/// Write the record of one change, and say what the change did.
fn written(snap: &Snapshot, evidence: &Path, d: Decided) -> Result<Changed, String> {
    let Decided { authority, subject, role, by, outcome, says, results, input } = d;
    let admitted = outcome != "refused";
    let input_digest = digest(&canonical(&input).map_err(|r| r.0)?);
    // a record names the role as one word in what it decided about and what followed (EV-5), and `role`
    // keeps the name the domain declares
    let word = role.replace(' ', "_");
    // the domain's authority assigns its roles, and each element whose rule decided governs the change too
    let mut closure = vec![map(vec![("element", s(&authority)), ("authority", s(&snap.authority(&authority)))])];
    let deciding: std::collections::BTreeSet<&str> = results.iter().map(|(r, _)| r.split('#').next().unwrap_or(r)).filter(|e| *e != authority).collect();
    closure.extend(deciding.into_iter().map(|e| map(vec![("element", s(e)), ("authority", s(&snap.authority(e)))])));
    let determinative = map(vec![
        ("record_type", s("role_change")),
        ("consequence", s(if admitted { "admitted" } else { "refused_by_rule" })),
        ("governing_ref", s(&snap.claimed)),
        ("subject_ref", s(&subject.replace(' ', "_"))),
        ("input_ref", s(&format!("{input_digest}@{}", snap.identity))),
        ("closure", Value::List(closure)),
        ("rules_supplied", Value::List(results.iter().map(|(r, _)| s(r)).collect())),
        ("results", Value::List(results.iter().map(|(r, ok)| map(vec![("result", s(if *ok { "holds" } else { "violated" })), ("rule", s(r)), ("violations", Value::List(vec![]))])).collect())),
        ("resulting_state", s(&format!("{outcome}:{word}"))),
        ("captured_inputs", Value::List(vec![s(&input_digest)])),
        ("principal", s(&by)),
        ("role", s(&role)),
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
