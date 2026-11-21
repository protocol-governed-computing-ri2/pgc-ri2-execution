//! `run-cases <snapshot> <cases.json> --modules <dir> --evidence <dir> --fuel <units> [--planted <planted.json> <planted.wasm>]`:
//! run every run case of a domain end to end through the runtime, each on fresh state, and judge
//! what it gave against what the case expects. Each run writes its execution record.
//!
//! A case passes when the run ends in the case's outcome and result class, a rule refuses it
//! exactly when the case says one stops it (`stops_at`), some step gives what the case gives, and
//! the bound places keep one entry when the case keeps the run, and none when it keeps nothing.
//! The interaction boundary judges what a case shows. A planted-defect case runs the planted module
//! in place of the component its file names.

mod json;

use pgc_ri2_host::Host;
use pgc_ri2_runtime::{reconcile, serve, Places, Snapshot};
use pgc_ri2_snapshot_format::{Map, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

const USAGE: &str = "usage: run-cases <snapshot> <cases.json> --modules <dir> --evidence <dir> --fuel <units> [--planted <planted.json> <planted.wasm>]";

fn main() {
    std::process::exit(match go() {
        Ok(true) => 0,
        Ok(false) => 1,
        Err(e) => {
            eprintln!("refused: {e}");
            2
        }
    });
}

fn read_json(path: &Path) -> Result<Value, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    json::read(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// Lines kept in every bound place under `state`: every file outside `platform/`.
fn kept(state: &Path) -> usize {
    let mut n = 0;
    for ns in std::fs::read_dir(state).into_iter().flatten().flatten() {
        if ns.file_name() == "platform" || !ns.path().is_dir() {
            continue;
        }
        for f in std::fs::read_dir(ns.path()).into_iter().flatten().flatten() {
            n += std::fs::read_to_string(f.path()).unwrap_or_default().lines().count();
        }
    }
    n
}

fn go() -> Result<bool, String> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let (mut plain, mut flags, mut planted) = (Vec::new(), HashMap::new(), None);
    let mut i = 0;
    while i < a.len() {
        match a[i].as_str() {
            "--planted" => {
                planted = Some((PathBuf::from(a.get(i + 1).ok_or(USAGE)?), PathBuf::from(a.get(i + 2).ok_or(USAGE)?)));
                i += 3;
            }
            f if f.starts_with("--") => {
                flags.insert(f[2..].to_string(), a.get(i + 1).ok_or(USAGE)?.clone());
                i += 2;
            }
            _ => {
                plain.push(a[i].clone());
                i += 1;
            }
        }
    }
    let [snapshot, cases] = <[String; 2]>::try_from(plain).map_err(|_| USAGE)?;
    let flag = |k: &str| flags.get(k).cloned().ok_or(USAGE.to_string());
    let snap = Snapshot::open(&PathBuf::from(snapshot))?;
    let host = Host::default();
    let modules = PathBuf::from(flag("modules")?);
    let evidence = PathBuf::from(flag("evidence")?);
    let fuel = flag("fuel")?.parse::<u64>().map_err(|e| format!("--fuel: {e}"))?;
    let planted = match planted {
        Some((file, wasm)) => {
            let p = read_json(&file)?;
            let bytes = std::fs::read(&wasm).map_err(|e| format!("{}: {e}", wasm.display()))?;
            let component = p.str_at(&["component"]).ok_or_else(|| format!("{} names no component", file.display()))?.to_string();
            Some((p, component, host.load(&bytes)?))
        }
        None => None,
    };
    let cases = read_json(&PathBuf::from(cases))?;
    let all = cases.get("run_cases").map(Value::list).unwrap_or(&[]).to_vec();
    let mut passed = 0;
    for case in &all {
        let number = match case.get("case") { Some(Value::Int(n)) => *n, _ => return Err("a run case without a number".into()) };
        let expect = case.get("expect").ok_or_else(|| format!("case {number} expects nothing"))?;
        let mut overrides = HashMap::new();
        let mut request = case.get("request").and_then(Value::as_map).cloned().unwrap_or_default();
        if case.str_at(&["runs_against"]) == Some("a planted defect") {
            match &planted {
                Some((p, component, module)) if p.get("case") == Some(&Value::Int(number)) => {
                    overrides.insert(component.clone(), module.clone());
                    request = p.get("request").and_then(Value::as_map).cloned().unwrap_or_default();
                }
                _ => {
                    println!("FAIL case {number}: it runs against a planted defect, and no planted module for it was given");
                    continue;
                }
            }
        }
        let request: Map = Map(request.0.into_iter().filter(|(_, v)| matches!(v, Value::Str(_))).collect());
        let state = std::env::temp_dir().join(format!("pgc-run-{}-{number}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        std::fs::create_dir_all(&state).map_err(|e| e.to_string())?;
        let places = Places { modules: modules.clone(), state: state.clone() };
        reconcile(&snap, &state)?;
        let caller = case.str_at(&["caller"]).unwrap_or("");
        let public = case.str_at(&["public_name"]).unwrap_or("");
        let result = serve(&snap, &host, &places, &evidence, public, caller, &request, fuel, &overrides);
        let lines = kept(&state);
        let _ = std::fs::remove_dir_all(&state);
        let (ran, record) = match result {
            Ok(x) => x,
            Err(e) => {
                println!("FAIL case {number}: the run stopped: {e}");
                continue;
            }
        };
        let mut wrong = Vec::new();
        let want = expect.str_at(&["outcome"]).unwrap_or("");
        if ran.outcome != want {
            wrong.push(format!("ends in {}, the case expects {want}", ran.outcome));
        }
        let class = expect.str_at(&["result_class"]).unwrap_or("");
        if ran.result_class != class {
            wrong.push(format!("gives class {}, the case expects {class}", ran.result_class));
        }
        if ran.refused_by.as_deref() != case.str_at(&["stops_at"]) {
            wrong.push(format!("refused by {}, the case expects {}", ran.refused_by.as_deref().unwrap_or("nothing"), case.str_at(&["stops_at"]).unwrap_or("nothing")));
        }
        if let Some(gives) = expect.get("gives") {
            if !ran.path.iter().any(|s| s.outputs.0.iter().any(|(_, v)| v == gives)) {
                wrong.push("no step gives what the case gives".into());
            }
        }
        let keeps = expect.str_at(&["keeps"]).unwrap_or("");
        let want_lines = if keeps.contains("appended") { 1 } else if keeps == "nothing" { 0 } else { lines };
        if lines != want_lines {
            wrong.push(format!("the bound places keep {lines} lines, the case keeps {keeps:?}"));
        }
        let short = &record[..12];
        if wrong.is_empty() {
            passed += 1;
            println!("ok   case {number}: {} ({}) · record {short}…", ran.outcome, ran.result_class);
        } else {
            println!("FAIL case {number}: {} · record {short}…", wrong.join("; "));
        }
    }
    println!("\n{passed} of {} cases pass their run on snapshot {}…", all.len(), &snap.identity[..12]);
    Ok(passed == all.len())
}
