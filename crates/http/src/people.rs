//! The People and roles page (`pgc-ri2-execution/ARCHITECTURE.md` §9). A domain's stakeholder sees one
//! grid per domain they answer for: a row per person and a column per role the domain declares. Each cell
//! says whether the person holds the role, and its button assigns or revokes it, as `roles assign`
//! and `roles revoke` do: the platform checks the stakeholder, the role and every separation, and writes a
//! `role_change` record either way.
//!
//! The store keeps each holding under the domain's own reference for the person, never their name, so
//! the page cannot list holders by name. Its rows are the stakeholder, each person who signed in on this
//! server since it started, and each address the stakeholder adds.

use crate::{esc, words, Edge};
use pgc_ri2_runtime::roles;
use pgc_ri2_runtime::Snapshot;

/// The domains whose stakeholder is `name`, among those the server serves, each with the roles it declares.
pub(crate) fn owned<'a>(edge: &'a Edge, name: &str) -> Vec<(&'a Snapshot, String, Vec<(String, Vec<String>)>)> {
    if name.is_empty() {
        return Vec::new();
    }
    edge.domains
        .iter()
        .filter_map(|snap| {
            let ns = crate::namespace_of(snap)?;
            let declared = snap.roles(&ns);
            let theirs = roles::accepts_for(snap, &edge.places.data, &roles::authority_of(&ns), name).unwrap_or(false);
            (theirs && !declared.is_empty()).then_some((snap, ns, declared))
        })
        .collect()
}

/// Run one change the page's form asks for, and say what the platform did.
pub(crate) fn change(edge: &Edge, name: &str, fields: &[(String, String)]) -> String {
    let field = |k: &str| fields.iter().find(|(f, _)| f == k).map(|(_, v)| v.trim().to_string()).unwrap_or_default();
    if let Some(door) = edge.door.as_ref() {
        let added = field("add");
        if !added.is_empty() {
            if !crate::signin::is_address(&added) {
                return format!(r#"<p class="bad">{} is no email address.</p>"#, esc(&added));
            }
            door.know(&added);
            return format!(r#"<p class="lead">{} is on the page. Assign the roles they hold.</p>"#, esc(&added));
        }
    }
    let (ns, principal, role, verb) = (field("domain"), field("principal"), field("role"), field("do"));
    let Some((snap, ..)) = owned(edge, name).into_iter().find(|(_, n, _)| *n == ns) else {
        return format!(r#"<p class="bad">You are not the stakeholder of {}.</p>"#, esc(&ns));
    };
    let done = match verb.as_str() {
        "assign" => roles::assign(snap, &edge.places.data, &edge.evidence, &ns, name, &principal, &role),
        "revoke" => roles::revoke(snap, &edge.places.data, &edge.evidence, &ns, name, &principal, &role),
        _ => return r#"<p class="bad">The form asks for no change.</p>"#.into(),
    };
    match done {
        Ok(c) => format!(
            r#"<p class="{}">{} {} · record {}…</p>"#,
            if c.outcome == "refused" { "bad" } else { "lead" },
            esc(&words(&ns)),
            esc(&c.says),
            esc(&c.record[..12.min(c.record.len())])
        ),
        Err(e) => format!(r#"<p class="bad">{}</p>"#, esc(&e)),
    }
}

/// The grid of each domain whose stakeholder is `name`.
pub(crate) fn grid(edge: &Edge, name: &str, said: &str) -> String {
    let domains = owned(edge, name);
    if domains.is_empty() {
        return format!(r#"{said}<p class="empty">You are the stakeholder of no domain this server serves, so you manage no roles here.</p>"#);
    }
    let mut people: Vec<String> = edge.door.as_ref().map(|d| d.known()).unwrap_or_default();
    if !people.iter().any(|p| p == name) {
        people.push(name.to_string());
    }
    people.sort();
    let mut out = format!(
        r#"{said}<p class="hint">Each holding lasts until you revoke it. A role kept apart from another refuses anyone who holds the other.</p>"#
    );
    for (snap, ns, declared) in domains {
        let mut head = String::from("<tr><th>Person</th>");
        for (role, apart) in &declared {
            let note = if apart.is_empty() { String::new() } else { format!(r#"<br><span class="hint">kept apart from {}</span>"#, esc(&apart.join(", "))) };
            head.push_str(&format!("<th>{}{note}</th>", esc(role)));
        }
        head.push_str("</tr>");
        let mut rows = String::new();
        for person in &people {
            let held = roles::held(snap, &edge.places.data, &ns, person).unwrap_or_default();
            rows.push_str(&format!("<tr><td>{}</td>", esc(person)));
            for (role, _) in &declared {
                let holds = held.contains(role);
                let (verb, label) = if holds { ("revoke", "Revoke") } else { ("assign", "Assign") };
                rows.push_str(&format!(
                    r#"<td>{}<form method="post" action="/people"><input type="hidden" name="domain" value="{}"><input type="hidden" name="principal" value="{}"><input type="hidden" name="role" value="{}"><input type="hidden" name="do" value="{verb}"><button class="link">{label}</button></form></td>"#,
                    if holds { "<strong>Holds</strong> " } else { "" },
                    esc(&ns), esc(person), esc(role)
                ));
            }
            rows.push_str("</tr>");
        }
        out.push_str(&format!(
            r#"<h2>{}</h2><div style="overflow-x:auto"><table><thead>{head}</thead><tbody>{rows}</tbody></table></div>"#,
            esc(&words(&ns))
        ));
    }
    out.push_str(
        r#"<form class="panel entry" method="post" action="/people"><label>Add a person<input name="add" type="email" required autocapitalize="none" spellcheck="false"></label><button>Add</button></form>"#,
    );
    out
}
