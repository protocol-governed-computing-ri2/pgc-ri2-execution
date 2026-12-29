use super::*;
use pgc_ri2_runtime::Ran;

pub(crate) fn outcome(ran: &Ran, record: &str) -> String {
    let style = match ran.result_class.as_str() {
        "accepted" if ran.failure.is_none() => "accepted",
        "refused" | "invalid" | "unavailable" => "bad",
        _ => "neutral",
    };
    let mut body = format!(
        r#"<section class="notice {style}" role="status"><h2>{}</h2>"#,
        esc(&words(&ran.outcome))
    );
    if let Some(says) = &ran.says {
        body.push_str(&format!("<p>{}</p>", esc(says)));
    }
    if let Some(why) = &ran.failure {
        body.push_str(&format!(
            "<p class=\"bad\">The service could not finish: {}</p>",
            esc(why)
        ));
    }
    if ran.replay_of.is_some() {
        body.push_str("<p>This repeats an earlier request. Nothing changed.</p>");
    }
    body.push_str("</section>");
    for (k, v) in &ran.response.0 {
        let heading = esc(&words(k));
        match v {
            Value::List(rows) => body.push_str(&table(&heading, rows, "")),
            Value::Map(_) => body.push_str(&table(&heading, std::slice::from_ref(v), "")),
            _ => body.push_str(&format!(
                "<dl><dt>{heading}</dt><dd>{}</dd></dl>",
                esc(&plain(v))
            )),
        }
    }
    body.push_str(&format!("<details class=\"record\"><summary>Execution details</summary><p>Execution record <code>{}</code></p></details>",esc(record)));
    body
}

fn plain(v: &Value) -> String {
    match v {
        Value::Str(t) => t.clone(),
        Value::Int(n) => n.to_string(),
        Value::Bool(b) => if *b { "Yes" } else { "No" }.into(),
        _ => String::from_utf8_lossy(&crate::canonical(v).unwrap_or_default()).into_owned(),
    }
}

// Filter the public rows already on screen. Only numeric indices enter CSS.
// A selection never repeats an operation, even if the result came from a POST.
const MAX_CHOICES: usize = 16;
pub(super) fn filter_styles() -> String {
    (1..=MAX_CHOICES)
        .map(|i| {
            format!(
                ".results:has(option[value=\"{i}\"]:checked) tbody tr:not(.f{i}){{display:none}}"
            )
        })
        .collect()
}

fn filters(cols: &[String], rows: &[Vec<String>]) -> (String, Vec<String>) {
    let mut classes = vec![String::new(); rows.len()];
    let mut options = String::new();
    let mut count = 0;
    for (i, col) in cols.iter().enumerate() {
        if count == MAX_CHOICES {
            break;
        }
        let mut choices = std::collections::BTreeMap::new();
        for row in rows {
            let value = &row[i];
            if !value.is_empty() && value.chars().count() <= 40 {
                *choices.entry(value).or_insert(0) += 1;
                if choices.len() > MAX_CHOICES - count {
                    break;
                }
            }
        }
        if choices.len() < 2 || choices.len() > MAX_CHOICES - count {
            continue;
        }
        for (value, n) in choices {
            count += 1;
            options.push_str(&format!(
                "<option value=\"{count}\">{} · {} ({n} of {})</option>",
                esc(&words(col)),
                esc(value),
                rows.len()
            ));
            for (j, row) in rows.iter().enumerate() {
                if &row[i] == value {
                    classes[j].push_str(&format!(" f{count}"));
                }
            }
        }
    }
    if !options.is_empty() {
        options = format!(
            r#"<label class="filter">Filter <select><option value="">All rows</option>{options}</select></label>"#
        );
    }
    (options, classes)
}

fn table(heading: &str, items: &[Value], query: &str) -> String {
    let mut cols = Vec::new();
    let mut maps = Vec::new();
    for item in items {
        let mut row = Map::default();
        if let Some(record) = item.get("record").and_then(Value::as_map) {
            if let Some(id) = item.get("id") {
                row.insert("id".into(), id.clone());
            }
            row.0.extend(record.0.clone());
        } else if let Some(record) = item.as_map() {
            row = record.clone();
        } else {
            row.insert("value".into(), item.clone());
        }
        for (key, _) in &row.0 {
            if !cols.contains(key) {
                cols.push(key.clone());
            }
        }
        maps.push(row);
    }
    let needle = query.trim().to_lowercase();
    let rows: Vec<Vec<String>> = maps
        .iter()
        .map(|m| {
            cols.iter()
                .map(|k| m.get(k).map(plain).unwrap_or_default())
                .collect::<Vec<_>>()
        })
        .filter(|row| {
            needle.is_empty() || row.iter().any(|text| text.to_lowercase().contains(&needle))
        })
        .collect();
    let (filter, classes) = filters(&cols, &rows);
    let mut html = format!(
        r#"<section class="results"><div class="tabletop"><h2>{heading} <small>{} of {}</small></h2>{filter}</div>"#,
        rows.len(),
        items.len()
    );
    if rows.is_empty() {
        let message = if items.is_empty() {
            "No records to show."
        } else {
            "No records match this search."
        };
        return format!("{html}<p class=\"empty\">{message}</p></section>");
    }
    html.push_str(&format!(r#"<div class="scroll" tabindex="0" role="region" aria-label="{heading}"><table><thead><tr>"#));
    for col in &cols {
        html.push_str(&format!("<th scope=\"col\">{}</th>", esc(&words(col))));
    }
    html.push_str("</tr></thead><tbody>");
    for (row, class) in rows.iter().zip(classes) {
        html.push_str(&format!("<tr class=\"{class}\">"));
        for cell in row {
            html.push_str(&format!("<td>{}</td>", esc(cell)));
        }
        html.push_str("</tr>");
    }
    html.push_str("</tbody></table></div></section>");
    html
}

pub(crate) fn view(ns: &str, file: &str, query: &str, parsed: Map) -> String {
    let url = format!("/view?domain={}&amp;file={}", encode(ns), encode(file));
    let mut body = format!(
        r#"<p class="hint">Read-only view · Updated after each commit</p>
        <form class="search" method="post" action="{url}"><input type="search" name="q" aria-label="Search records" placeholder="Search records" value="{}"><button>Search</button><a href="{url}">Clear</a></form>"#,
        esc(query)
    );
    if parsed.0.is_empty() {
        body.push_str("<p class=\"empty\">No records to show.</p>");
    }
    for (kind, records) in parsed.0 {
        let Some(records) = records.as_map() else {
            continue;
        };
        let rows: Vec<Value> = records
            .0
            .iter()
            .map(|(k, r)| {
                let mut rec = r.as_map().cloned().unwrap_or_default();
                rec.0.insert(0, ("key".into(), Value::Str(k.clone())));
                Value::Map(rec)
            })
            .collect();
        body.push_str(&table(&esc(&words(&kind)), &rows, query));
    }
    body
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn view_search_filters_values_before_rendering_and_counts_matches() {
        let rows =
            pgc_ri2_runtime::json::read(r#"{"entries":{"1":{"label":"A & B"},"2":{"label":"Other"}}}"#)
                .unwrap();
        let html = view(
            "example",
            "entries",
            "a & b",
            rows.as_map().unwrap().clone(),
        );
        assert!(html.contains("1 of 2"));
        assert!(html.contains("A &amp; B"));
        assert!(!html.contains("Other"));
        assert!(!html.contains("?q="));
    }

    #[test]
    fn filters_are_local_to_the_returned_rows() {
        let rows = [
            Value::Str("a".into()),
            Value::Str("<b>".into()),
            Value::Str("a".into()),
        ];
        let html = table("Items", &rows, "");
        assert!(html.contains("2 of 3"));
        assert!(html.contains("&lt;b&gt;"));
        assert!(!html.contains("<form"));
        assert!(!html.contains("<script"));
        assert!(table("Items", &[], "").contains("0 of 0"));
    }
}
