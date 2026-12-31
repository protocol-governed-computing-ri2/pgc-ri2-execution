//! Server-rendered pages. Navigation never signs a person into another member,
//! reads its store or runs an operation just to construct a menu.
use super::{
    Answer, Edge, Map, Snapshot, Value, encode, esc, form, namespace_of, param,
    redirect, serve, words,
};
use crate::web::{self, forms, layout, tables, title};
use pgc_ri2_runtime::{json, Caller, Operation};

fn services(edge: &Edge) -> Vec<web::Service<'_>> {
    edge.domains
        .iter()
        .filter_map(|snap| {
            let name = namespace_of(snap)?;
            let subjects = snap.subjects(&name).unwrap_or("");
            Some(web::Service { name, subjects })
        })
        .collect()
}

pub(super) fn page(
    edge: &Edge,
    name: &str,
    ns: &str,
    status: &'static str,
    heading: &str,
    body: &str,
) -> Answer {
    let page = layout::page(
        &services(edge),
        edge.guide.as_deref(),
        !crate::people::owned(edge, name).is_empty(),
        name,
        ns,
        heading,
        body,
    );
    Answer {
        status,
        headers: Vec::new(),
        page,
    }
}

fn views(edge: &Edge, ns: &str) -> Vec<String> {
    let mut files: Vec<_> = std::fs::read_dir(edge.places.data.join(ns))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(String::from))
        .filter(|f| f.ends_with(".json") && !f.ends_with(".store.json"))
        .map(|f| f.trim_end_matches(".json").to_string())
        .collect();
    files.sort();
    files
}

fn field<'a>(pairs: &'a [(String, String)], key: &str) -> &'a str {
    pairs.iter().find(|(k, _)| k == key).map_or("", |(_, v)| v)
}

// Rebuild a local GET destination. Never redirect to a supplied URL or replay a POST.
fn destination(target: &str) -> String {
    match target.split('?').next() {
        Some("/domain") => format!("/domain?ns={}", encode(&param(target, "ns"))),
        Some("/op") => format!("/op?name={}", encode(&param(target, "name"))),
        Some("/view") => format!(
            "/view?domain={}&file={}",
            encode(&param(target, "domain")),
            encode(&param(target, "file"))
        ),
        _ => "/".into(),
    }
}

pub(super) fn route(
    edge: &Edge,
    name: &str,
    method: &str,
    target: &str,
    body: &str,
    given: Option<&str>,
) -> Answer {
    let path = target.split('?').next().unwrap_or("");
    let missing = || {
        page(
            edge,
            name,
            "",
            "404 Not Found",
            "Not found",
            "<p>No such page. <a href=\"/\">Home</a></p>",
        )
    };
    let fields = if method == "POST" {
        form(body)
    } else {
        Vec::new()
    };
    match (method, path) {
        ("POST", "/signin") => {
            let Some(door) = edge.door.as_ref() else {
                return page(edge, "", "", "403 Forbidden", "Sign in", "<p class=\"bad\">This server signs no one in.</p>");
            };
            let user = given.unwrap_or("");
            let next = destination(field(&fields, "next"));
            if !crate::signin::is_address(user) {
                let form = forms::sign_in(&next, door.outbox.is_some());
                return page(edge, "", "", "200 OK", "Sign in", &format!("<p class=\"bad\">Give your email address.</p>{form}"));
            }
            let outbox = if door.outbox.is_some() {
                "<p>On this test drive the link waits in the <a href=\"/outbox\">outbox</a>.</p>"
            } else {
                ""
            };
            return match door.send_link(user, &next) {
                Ok(()) => page(edge, "", "", "200 OK", "Check your mail", &format!(
                    "<p class=\"lead\">We sent a sign-in link to {}.</p><p>Open it to sign in. It works once, within 15 minutes.</p>{outbox}",
                    esc(user))),
                Err(e) => page(edge, "", "", "502 Bad Gateway", "Sign in", &format!("<p class=\"bad\">{}</p>", esc(&e))),
            };
        }
        ("GET", "/signin") => {
            let opened = match edge.door.as_ref() {
                Some(door) => door.redeem(&param(target, "token")),
                None => Ok(None),
            };
            return match opened {
                Ok(Some((session, _, next))) => redirect(
                    &destination(&next),
                    Some(format!("session={session}; Path=/; SameSite=Lax; HttpOnly")),
                ),
                Ok(None) => page(edge, "", "", "200 OK", "Sign in", "<p class=\"bad\">This link has expired or was used already. Sign in again for a new one.</p>"),
                Err(e) => page(edge, "", "", "500 Internal Server Error", "Sign in", &format!("<p class=\"bad\">{}</p>", esc(&e))),
            };
        }
        ("GET", "/outbox") if edge.door.as_ref().is_some_and(|d| d.outbox.is_some()) => {
            let file = edge.door.as_ref().and_then(|d| d.outbox.clone()).unwrap_or_default();
            return page(edge, name, "", "200 OK", "Outbox", &outbox(&file));
        }
        ("GET", "/people") if !name.is_empty() => {
            return page(edge, name, "", "200 OK", "People and roles", &crate::people::grid(edge, name, ""));
        }
        ("POST", "/people") if !name.is_empty() => {
            let said = crate::people::change(edge, name, &fields);
            return page(edge, name, "", "200 OK", "People and roles", &crate::people::grid(edge, name, &said));
        }
        ("POST", "/signout") => {
            return redirect(
                "/",
                Some("session=; Path=/; SameSite=Lax; HttpOnly; Max-Age=0".into()),
            );
        }
        ("GET", "/") => {
            return page(
                edge,
                name,
                "",
                "200 OK",
                "Home",
                &layout::home(&services(edge), name, edge.door.is_some(), edge.door.as_ref().is_some_and(|d| d.outbox.is_some())),
            );
        }
        _ if name.is_empty() => {
            let next = if method == "GET" {
                destination(target)
            } else {
                "/".into()
            };
            let ns = param(&next, "ns");
            return page(edge, "", &ns, "200 OK", "Sign in", &forms::sign_in(&next, edge.door.as_ref().is_some_and(|d| d.outbox.is_some())));
        }
        ("GET", "/domain" | "/op" | "/view") | ("POST", "/op" | "/view") => (),
        ("GET" | "POST", _) => return missing(),
        _ => {
            return page(
                edge,
                name,
                "",
                "405 Method Not Allowed",
                "Not allowed",
                "<p>This server answers GET and POST.</p>",
            );
        }
    }
    let public = if method == "POST" {
        field(&fields, "operation").to_owned()
    } else {
        param(target, "name")
    };
    let ns = param(target, if path == "/view" { "domain" } else { "ns" });
    let Some((snap, ops)) = edge.domains.iter().find_map(|s| {
        let ops = s.operations();
        let found = if path == "/op" {
            ops.iter().any(|o| o.operation == public)
        } else {
            ops.first().is_some_and(|o| o.namespace == ns)
        };
        found.then_some((s, ops))
    }) else {
        return missing();
    };
    let ns = &ops[0].namespace;
    // a person may act as themselves and in each role the domain's store says they hold
    // (`3g` §5), and picks when an operation takes several; a role run names the person by the address they proved
    let person = pgc_ri2_runtime::person_at(snap, &edge.places, name.trim());
    let held: Vec<String> = if snap.roles(ns).is_empty() || name.trim().is_empty() {
        Vec::new()
    } else {
        pgc_ri2_runtime::roles::held(snap, &edge.places.data, ns, name.trim()).unwrap_or_default()
    };
    let acting: Vec<Caller> = held.iter().map(|r| Caller::signed_in(name.trim(), Some(r))).collect();
    let acts_as = |operation: &str| -> Vec<Caller> {
        std::iter::once(&person).chain(acting.iter()).filter(|c| snap.admits(operation, c)).cloned().collect()
    };
    let allowed: Vec<_> = ops
        .iter()
        .filter(|o| !acts_as(&o.operation).is_empty())
        .collect();
    // the roles that may use this service, named on an empty page
    let members: Vec<String> = edge.domains.iter().filter_map(crate::namespace_of).collect();
    let declared: Vec<String> = snap.roles(ns).into_iter().map(|(r, _)| r).collect();
    let mut serves: Vec<String> = ops.iter().flat_map(|o| o.actors.iter())
        .filter(|a| !members.contains(a))
        .filter(|a| declared.is_empty() || declared.contains(a))
        .cloned().collect();
    serves.sort();
    serves.dedup();
    let opens: Vec<&String> = allowed.iter().flat_map(|o| o.views.iter()).collect();
    let views: Vec<String> = views(edge, ns).into_iter().filter(|v| opens.contains(&v)).collect();
    let menu = layout::menu(&allowed, &views, ns, &param(target, "file"), &public, &serves);
    let show = |heading: &str, contents: &str| {
        let panel = format!(
            r#"<div class="workspace"><aside><a class="section" href="/domain?ns={}">{}</a>{menu}</aside><article><h1>{}</h1>{contents}</article></div>"#,
            encode(ns),
            esc(&words(ns)),
            esc(heading)
        );
        page(edge, name, ns, "200 OK", heading, &panel)
    };
    match path {
        "/domain" => {
            let body = format!(r#"<h1>{}</h1>{menu}"#, esc(&words(ns)));
            page(edge, name, ns, "200 OK", &words(ns), &body)
        }
        "/view" => {
            let file = param(target, "file");
            if !views.contains(&file) {
                return show(
                    "Not available",
                    "<p class=\"bad\">Your name may not read this view.</p>",
                );
            }
            let path = edge.places.data.join(ns).join(format!("{file}.json"));
            let Some(Value::Map(records)) = std::fs::read_to_string(path)
                .ok()
                .and_then(|text| json::read(&text).ok())
            else {
                return show(
                    &words(&file),
                    r#"<p class="bad">This view could not be read.</p>"#,
                );
            };
            show(
                &words(&file),
                &tables::view(ns, &file, field(&fields, "q"), records),
            )
        }
        _ => {
            let Some(op) = ops.iter().find(|o| o.operation == public) else {
                return missing();
            };
            let may = acts_as(&public);
            let ways: Vec<String> = may.iter().map(|c| c.role.clone().unwrap_or_default()).collect();
            // the person's pick, or the first way when the request names none. The runtime judges a pick the person does not hold
            let picked = fields.iter().find(|(k, _)| k == "as").map(|(_, v)| v.as_str());
            let caller = match picked {
                None => may.first().cloned(),
                Some(p) => may.iter().find(|c| c.role.as_deref().unwrap_or_default() == p).cloned(),
            };
            let admitted = caller.is_some();
            let caller = caller.unwrap_or_else(|| match picked {
                Some(p) if !p.is_empty() => Caller::signed_in(name.trim(), Some(p)),
                _ => person.clone(),
            });
            let acting = caller.role.as_ref().filter(|_| admitted && (method == "POST" || ways.len() == 1))
                .map(|role| format!(r#"<p class="lead">Acting as {}</p>"#, esc(role))).unwrap_or_default();
            let content = if method == "POST" {
                // Even a direct, unauthorized POST goes to the runtime for its recorded decision.
                acting + &run(edge, snap, &caller, op, &fields, admitted, &ways)
            } else if !ways.is_empty() {
                acting + &forms::operation(op, &[], &ways)
            } else {
                "<p class=\"bad\">Your name may not call this operation.</p>".into()
            };
            show(&title(&public), &content)
        }
    }
}

fn run(
    edge: &Edge,
    snap: &Snapshot,
    caller: &Caller,
    op: &Operation,
    fields: &[(String, String)],
    admitted: bool,
    ways: &[String],
) -> String {
    let mut request = Map::default();
    for (k, v) in fields {
        if let Some(input) = k.strip_prefix("in.") {
            request.insert(input.to_string(), Value::Str(v.clone()));
        }
    }
    match serve(
        snap,
        &edge.host,
        &edge.places,
        &edge.evidence,
        &op.operation,
        caller,
        &request,
        edge.fuel,
        &std::collections::HashMap::new(),
    ) {
        Ok((ran, record)) => {
            let mut html = tables::outcome(&ran, &record);
            if admitted
                && matches!(ran.result_class.as_str(), "refused" | "invalid")
                && !op.fields.is_empty()
                && ran.replay_of.is_none()
            {
                html.push_str(&forms::operation(op, fields, ways));
            } else {
                html.push_str(&format!(
                    r#"<a class="back" href="/domain?ns={}">Back to {}</a>"#,
                    encode(&op.namespace),
                    esc(&words(&op.namespace))
                ));
            }
            html
        }
        Err(e) => format!(
            "<p role=\"alert\" class=\"bad\">The request could not run: {}</p>",
            esc(&e)
        ),
    }
}

/// The test drive's outbox: each sign-in letter the stand-in sent, newest first, with its link.
fn outbox(file: &std::path::Path) -> String {
    let letters = std::fs::read_to_string(file).ok().and_then(|t| json::read(&t).ok());
    let rows: Vec<String> = letters.as_ref().map(Value::list).unwrap_or(&[]).iter().rev()
        .filter(|l| l.str_at(&["subject"]) == Some("Your sign-in link"))
        .map(|l| {
            let text = l.str_at(&["text"]).unwrap_or("");
            let link = text.split_whitespace().find(|w| w.starts_with("http://")).unwrap_or("");
            format!("<tr><td>{}</td><td>{}</td><td><a href=\"{}\">Open the link</a></td></tr>",
                esc(l.str_at(&["to"]).unwrap_or("")), esc(l.str_at(&["date"]).unwrap_or("")), esc(link))
        })
        .collect();
    if rows.is_empty() {
        return "<p>No sign-in link has gone out yet.</p>".into();
    }
    format!("<p class=\"hint\">This test drive shows the mail its stand-in sent. A real platform has no outbox.</p>\
        <table><thead><tr><th>To</th><th>Sent</th><th>Link</th></tr></thead><tbody>{}</tbody></table>", rows.join(""))
}

#[cfg(test)]
mod tests {
    use super::destination;
    use crate::{Edge, Host, Places, handle};
    use std::io::Cursor;

    #[test]
    fn only_internal_get_destinations_survive_sign_in() {
        assert_eq!(destination("//other/path"), "/");
        assert_eq!(destination("/signout"), "/");
        assert_eq!(
            destination("/op?name=abc.edit&ignored=x"),
            "/op?name=abc.edit"
        );
        assert_eq!(
            destination("/domain?ns=x%0D%0AOther%3A1"),
            "/domain?ns=x%0D%0AOther%3A1"
        );
        assert_eq!(
            destination("/view?domain=alpha&file=a%26b"),
            "/view?domain=alpha&file=a%26b"
        );
    }

    #[test]
    fn login_keeps_the_destination_and_sign_out_clears_the_session() {
        let edge = Edge {
            port: 7879,
            guide: Some("Step <one>\nStep two".into()),
            domains: vec![],
            host: Host::default(),
            places: Places {
                data: Default::default(),
                format: pgc_ri2_runtime::storage::Format::Json,
                ask: None,
            },
            evidence: Default::default(),
            fuel: 0,
            link: None,
            manifest: None,
            door: None,
        };
        let exchange = |method: &str, path: &str, body: &str| {
            let request = format!(
                "{method} {path} HTTP/1.1\r\nHost: localhost:7879\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let mut io = Cursor::new(request.as_bytes().to_vec());
            handle(&edge, &mut io).unwrap();
            String::from_utf8(io.into_inner()[request.len()..].to_vec()).unwrap()
        };
        let page = exchange("GET", "/domain?ns=books", "");
        assert!(page.contains(r#"name="next" value="/domain?ns=books""#));
        assert!(page.contains("<li>Step &lt;one&gt;</li>"));
        assert!(!page.contains("<script"));
        // a server with no sign-in door signs no one in, and a forged session names no one
        let signed = exchange("POST", "/signin", "name=a%40b.org&next=%2Fdomain%3Fns%3Dbooks");
        assert!(signed.contains("signs no one in"));
        assert!(!signed.contains("Set-Cookie"));
        assert!(exchange("GET", "/signin?token=00", "").contains("expired or was used"));
        assert!(exchange("POST", "/signout", "").contains("Max-Age=0"));
    }
}
