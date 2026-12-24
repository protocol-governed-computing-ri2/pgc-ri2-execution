use super::*;

fn current(active: bool) -> &'static str {
    if active {
        r#" aria-current="page""#
    } else {
        ""
    }
}

pub(crate) fn page(
    services: &[Service],
    guide: Option<&str>,
    owns: bool,
    name: &str,
    ns: &str,
    heading: &str,
    body: &str,
) -> String {
    let mut nav = format!(
        r#"<a{} href="/">Home</a>"#,
        current(ns.is_empty() && heading == "Home")
    );
    for service in services {
        let domain = &service.name;
        nav.push_str(&format!(
            r#"<a{} href="/domain?ns={}">{}</a>"#,
            current(domain == ns),
            encode(domain),
            esc(&words(domain))
        ));
    }
    // a domain's owner manages its role holdings on one page
    if owns {
        nav.push_str(&format!(r#"<a{} href="/people">People and roles</a>"#, current(heading == "People and roles")));
    }
    let identity = if name.is_empty() {
        "Local session".to_string()
    } else {
        format!(
            r#"<span>Signed in as <strong>{}</strong></span><form method="post" action="/signout"><button class="link">Sign out</button></form>"#,
            esc(name)
        )
    };
    let guide = guide
        .map(|text| {
            let steps: String = text
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| format!("<li>{}</li>", esc(l)))
                .collect();
            format!(r#"<details class="guide"><summary>Guide</summary><ol>{steps}</ol></details>"#)
        })
        .unwrap_or_default();
    format!(
        r##"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{} · PGC Web</title><style>{}{}</style></head><body>
<a class="skip" href="#content">Skip to content</a>
<header><div class="wrap mast"><a class="brand" href="/">PGC <span>Web</span></a><nav aria-label="Services">{nav}</nav></div></header>
<div class="wrap"><div class="context"><div class="identity">{identity}</div>{guide}</div>
<main id="content">{body}</main></div></body></html>"##,
        esc(heading),
        include_str!("application.css"),
        tables::filter_styles()
    )
}

pub(crate) fn home(services: &[Service], name: &str, signs_in: bool, outbox: bool) -> String {
    let mut entries = String::new();
    for Service { name: ns, subjects } in services {
        let intro = subjects.find(". ").map_or(*subjects, |i| &subjects[..=i]);
        entries.push_str(&format!(
            r#"<li><a href="/domain?ns={}">{}</a><p>{}</p></li>"#,
            encode(ns),
            esc(&words(ns)),
            esc(intro)
        ));
    }
    let welcome = if name.is_empty() && signs_in {
        format!("<section><h1>Sign in</h1>{}</section>", forms::sign_in("/", outbox))
    } else {
        String::new()
    };
    format!(
        r#"<div class="home">{welcome}<section><h1>Services</h1><ul class="services">{entries}</ul></section></div>"#
    )
}

pub(crate) fn menu(
    ops: &[&Operation],
    views: &[String],
    ns: &str,
    selected_view: &str,
    public: &str,
    serves: &[String],
) -> String {
    if ops.is_empty() {
        if serves.is_empty() {
            return r#"<p class="empty">No actions are available for this sign-in. Choose another service or sign out to change roles.</p>"#.into();
        }
        let names: Vec<String> = serves.iter().map(|s| format!("<strong>{}</strong>", esc(s))).collect();
        return format!(r#"<p class="empty">No actions are available for this sign-in. This service serves {}. Sign out, then sign in with one of those names, or as a person who holds one of those roles.</p>"#, names.join(", "));
    }
    let mut body = String::from(r#"<nav aria-label="Available tasks">"#);
    for (read, heading) in [(false, "Actions"), (true, "Look up")] {
        let mut links = String::new();
        for op in ops
            .iter()
            .filter(|op| (op.reads_only && op.asks.is_none()) == read)
        {
            let active = current(op.operation == public);
            let caption = esc(&title(&op.operation));
            // An explicit click is still required. Never POST on navigation or page load.
            let item = if read && op.fields.is_empty() {
                format!(
                    r#"<form method="post" action="/op"><button{active} name="operation" value="{}">{caption}</button></form>"#,
                    esc(&op.operation)
                )
            } else {
                format!(
                    r#"<a{active} href="/op?name={}">{caption}</a>"#,
                    encode(&op.operation)
                )
            };
            links.push_str(&item);
        }
        if !links.is_empty() {
            body.push_str(&format!(
                "<section><h2>{heading}</h2><div class=\"choices\">{links}</div></section>"
            ));
        }
    }
    if !views.is_empty() {
        body.push_str("<section><h2>Read-only views</h2><div class=\"choices\">");
        for file in views {
            body.push_str(&format!(
                r#"<a{} href="/view?domain={}&amp;file={}">{}</a>"#,
                current(selected_view == file),
                encode(ns),
                encode(file),
                esc(&words(file))
            ));
        }
        body.push_str("</div></section>");
    }
    body.push_str("</nav>");
    body
}
