//! The input sets of a side effect whose place is a mail server (C6-3, C6-6).
//!
//! Each set names its `inputs`, the `mailbox` a stand-in mail server holds (`pgc_ri2_runtime::outside::stand_in`),
//! the outcome it `expect`s, and may name what the stand-in holds `after`: each inbox message's
//! `seen` and `flagged`, and how many messages it `sent`. Each set runs once, on a fresh stand-in and
//! a scratch log. An outside answer is a captured input, so no set runs twice for determinism.
//!
//! Through the effect component, the log must hold one intent and, unless the outcome is `unknown`,
//! its receipt.

use super::{judge_reply, lengthened, lines, map, measured, read_file, read_json, replied, s, scaled, scratch, Args, Found};
use pgc_ri2_host::{Component, Effects, Host, Target};
use pgc_ri2_runtime::outside::{stand_in, stand_in_state, Mailbox};
use pgc_ri2_mail::MailServer;
use pgc_ri2_snapshot_format::{canonical_value, digest, Map, Value};
use std::cell::RefCell;
use std::rc::Rc;

#[allow(clippy::too_many_arguments)]
pub fn run(a: &Args, host: &Host, component: &Component, platform: &Component, platform_digest: &str, serves: &str,
           module_digest: &str, outcomes: &[Value], found: &mut Found, captured: &mut Vec<Value>) -> Result<(usize, usize), String> {
    let sets = read_json(a.inputs.as_ref().expect("a side effect has input sets"))?;
    if sets.str_at(&["component"]) != Some(a.component.as_str()) {
        return Err(format!("the input sets are for {}, not {}", sets.str_at(&["component"]).unwrap_or("nothing"), a.component));
    }
    let sets = sets.get("input_sets").map(Value::list).unwrap_or(&[]).to_vec();
    for set in &sets {
        let name = set.str_at(&["name"]).unwrap_or("an input set").to_string();
        let request = canonical_value(set.get("inputs").unwrap_or(&Value::Map(Map::default()))).map_err(|r| format!("{name}: {}", r.0))?;
        let once = |request: &[u8]| -> Result<(pgc_ri2_host::Run, Vec<u8>, _), String> {
            let (server, account) = stand_in(set.get("mailbox").unwrap_or(&Value::Map(Map::default())))?;
            let dir = scratch()?;
            let log = dir.join("intents_and_receipts");
            let mailbox = Mailbox { server: MailServer::new(account) };
            let effects = Effects { platform: platform.clone(), serves: serves.to_string(), log: log.clone(),
                                    target: Target::Outside(Rc::new(RefCell::new(mailbox))), target_refuses: false,
                                    key: pgc_ri2_snapshot_format::digest(name.as_bytes()), handed: Default::default() };
            let ran = host.run_effect(component, request, a.fuel, &effects);
            let written = read_file(&log).unwrap_or_default();
            let _ = std::fs::remove_dir_all(&dir);
            Ok((ran, written, server))
        };
        let (ran, written, server) = once(&request)?;
        let long = lengthened(&request)?;
        let by_bytes = scaled("bytes", &once(&long)?.0, 0, long.len());
        let Some((reply, fuel)) = replied(found, &name, ran, a.fuel) else { continue };
        captured.push(map(vec![
            ("input_set", s(&name)),
            ("module", s(module_digest)),
            ("platform", s(platform_digest)),
            ("request", s(&digest(&request))),
            ("reply", s(&digest(&reply))),
            ("log", s(&digest(&written))),
        ].into_iter().chain(measured(fuel, 0, request.len(), &reply, vec![by_bytes])).collect()));
        let Some((outcome, _)) = judge_reply(found, &name, &reply, outcomes) else { continue };
        let expected = set.str_at(&["expect"]).unwrap_or("");
        if outcome != expected {
            found.add("cases", format!("{name}: expects `{expected}`, the component gave `{outcome}`"));
        }
        let log = lines(&written);
        if serves == "mutate_external" {
            let intent = log.first().and_then(|l| l.as_ref()).is_some_and(|l| l.str_at(&["record"]) == Some("intent"));
            let receipts = log.iter().skip(1).filter(|l| l.as_ref().is_some_and(|l| l.str_at(&["record"]) == Some("receipt"))).count();
            let unknown = receipts == 0 && log.len() == 1;
            if !intent || !(receipts == 1 && log.len() == 2 || unknown) {
                found.add("cases", format!("{name}: the log does not hold one intent and at most its receipt"));
            }
        } else if !log.is_empty() {
            found.add("cases", format!("{name}: reading the mailbox wrote {} lines to the log", log.len()));
        }
        if let Some(after) = set.get("after") {
            let now = stand_in_state(&server);
            for key in ["inbox", "sent"] {
                if let Some(want) = after.get(key) {
                    if now.get(key) != Some(want) {
                        found.add("cases", format!("{name}: the mailbox's {key} is not what the set expects after"));
                    }
                }
            }
        }
        println!("{name}: {outcome}, {fuel} fuel");
    }
    Ok((captured.len(), sets.len()))
}
