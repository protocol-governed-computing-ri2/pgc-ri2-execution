use super::*;

pub(crate) fn sign_in(next: &str) -> String {
    format!(
        r#"<form class="panel entry" method="post" action="/signin">
    <input type="hidden" name="next" value="{}">
    <label>Sign-in name<input name="name" required autocomplete="username" autocapitalize="none" spellcheck="false"></label>
    <p class="hint">Enter the name or role you use for this service. This local session takes the name on trust.</p>
    <button>Sign in</button></form>"#,
        esc(next)
    )
}

pub(crate) fn operation(op: &Operation, given: &[(String, String)]) -> String {
    let mut fields = String::new();
    for f in &op.fields {
        let key = format!("in.{}", f.name);
        let prior = given
            .iter()
            .find(|(k, _)| k == &key)
            .map(|(_, v)| v.as_str());
        let mut hint = esc(&f.hint);
        let n = esc(&key);
        let input = if f.holds == "yes_no" {
            let yes = prior.map_or(f.when_empty == Some(Value::Bool(true)), |s| s == "true");
            format!(
                r#"<select name="{n}"><option value="false"{}>No</option><option value="true"{}>Yes</option></select>"#,
                if yes { "" } else { " selected" },
                if yes { " selected" } else { "" }
            )
        } else {
            if let Some(Value::Str(value)) = &f.when_empty
                && !value.is_empty()
            {
                hint.push_str(&format!(" (default: {})", esc(value)));
            }
            let required = if f.required { " required" } else { "" };
            format!(
                r#"<input name="{n}" value="{}"{required}>"#,
                esc(prior.unwrap_or(""))
            )
        };
        let optional = if f.required { "required" } else { "optional" };
        fields.push_str(&format!(
            r#"<label>{} <small>{optional}</small>{input}<span class="hint">{hint}</span></label>"#,
            esc(&words(&f.name))
        ));
    }
    format!(
        r#"<form class="panel entry" method="post" action="/op"><input type="hidden" name="operation" value="{}">{fields}<div class="buttons"><button>{}</button><a href="/domain?ns={}">Cancel</a></div></form>"#,
        esc(&op.operation),
        esc(&title(&op.operation)),
        encode(&op.namespace)
    )
}
