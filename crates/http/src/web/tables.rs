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
            Value::List(rows) => {
                body.push_str(&graph(&heading, rows));
                body.push_str(&table(&heading, rows, ""));
            }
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

/// A line graph of a list that holds whole numbers alone, in the order given. Any other list has none. The table
/// under it holds every value, so the graph names only the highest and the last.
fn graph(heading: &str, items: &[Value]) -> String {
    let numbers: Vec<i64> = items.iter().filter_map(|v| if let Value::Int(n) = v { Some(*n) } else { None }).collect();
    if numbers.len() < 2 || numbers.len() != items.len() {
        return String::new();
    }
    const MARKED: usize = 60;
    let (left, right, top, bottom) = (12.0, 788.0, 34.0, 214.0);
    let high = numbers.iter().copied().max().unwrap_or(0).max(0);
    let low = numbers.iter().copied().min().unwrap_or(0).min(0);
    let span = (high as f64 - low as f64).max(1.0);
    let last = numbers.len() - 1;
    let x = |i: usize| left + (right - left) * i as f64 / last as f64;
    let y = |n: i64| bottom - (bottom - top) * (n as f64 - low as f64) / span;
    let line: Vec<String> = numbers.iter().enumerate().map(|(i, &n)| format!("{:.1},{:.1}", x(i), y(n))).collect();
    let peak = numbers.iter().enumerate().fold(0, |p, (i, n)| if *n > numbers[p] { i } else { p });
    // a label near an edge grows away from it
    let label = |i: usize, up: f64| {
        let anchor = if x(i) < 200.0 { "start" } else if x(i) > 600.0 { "end" } else { "middle" };
        format!(r#"<text x="{:.1}" y="{:.1}" text-anchor="{anchor}">{}</text>"#, x(i), y(numbers[i]) - up, numbers[i])
    };
    let mut marks = String::new();
    for (i, &n) in numbers.iter().enumerate() {
        if numbers.len() <= MARKED || i == peak || i == last {
            marks.push_str(&format!(r#"<g><title>Number {}: {n}</title><circle class="hit" cx="{1:.1}" cy="{2:.1}" r="12"/><circle cx="{1:.1}" cy="{2:.1}" r="4"/></g>"#, i + 1, x(i), y(n)));
        }
    }
    // the last number has its label only where it stands clear of the highest one's
    let ending = if last != peak && (x(last) - x(peak) > 200.0 || y(numbers[last]) - y(numbers[peak]) > 40.0) { label(last, 10.0) } else { String::new() };
    let (zero, points, top_label) = (y(0), line.join(" "), label(peak, 12.0));
    format!(
        r#"<figure class="graph"><figcaption>{heading}, as a graph</figcaption><svg viewBox="0 0 800 244" role="img" aria-label="{heading}: {} numbers, from {} to {}, the highest {}"><line x1="{left}" x2="{right}" y1="{zero:.1}" y2="{zero:.1}"/><polyline points="{points}"/>{marks}{top_label}{ending}<text class="axis" x="{left}" y="238">number 1</text><text class="axis" x="{right}" y="238" text-anchor="end">number {0}</text></svg></figure>"#,
        numbers.len(), numbers[0], numbers[last], numbers[peak]
    )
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
    fn only_a_list_of_whole_numbers_gets_a_graph() {
        let numbers = |of: &[i64]| of.iter().map(|n| Value::Int(*n)).collect::<Vec<_>>();
        let html = graph("Sequence", &numbers(&[3, 10, 5, 16, 8, 4, 2, 1]));
        assert!(html.contains("8 numbers, from 3 to 1, the highest 16"));
        assert!(html.contains("<title>Number 4: 16</title>"));
        assert_eq!(html.matches("<g>").count(), 8);
        // the highest stands at the top, the last at the right edge, and zero on the line at the bottom
        assert!(html.contains(r#"cx="344.6" cy="34.0""#) && html.contains(r#"cx="788.0""#) && html.contains(r#"y1="214.0""#));
        assert!(graph("One", &numbers(&[7])).is_empty() && graph("None", &[]).is_empty());
        assert!(graph("Mixed", &[Value::Int(1), Value::Str("2".into())]).is_empty());
        // a long list keeps its line and marks two points, and the widest values neither overflow nor divide by zero
        assert_eq!(graph("Long", &numbers(&(0..1000).collect::<Vec<_>>())).matches("<g>").count(), 1);
        for wide in [[i64::MIN, i64::MAX], [0, 0], [-3, -3]] {
            let html = graph("Wide", &numbers(&wide));
            assert!(!html.contains("NaN") && !html.contains("inf"));
        }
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
