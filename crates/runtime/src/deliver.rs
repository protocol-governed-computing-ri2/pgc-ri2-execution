//! `deliver <snapshot> <domain> --data <dir> --evidence <dir> --fuel <units> [--now <time>] [--federation <manifest snapshot>] [--release <event_id> | --again <event_id>]`:
//! the platform scheduler's listener, on demand (`3g` §7).
//!
//! - **With no option, it delivers what the domain's trail owes.** Each event goes to every
//!   operation whose start path listens for it, one delivery at a time, until the listener owes none.
//!   The runtime does the same after every request, so this finds work only after a replay or a
//!   release.
//! - **`--release <event_id>` is the operator's release of a parked event (E4).** The listener then
//!   delivers it, and the events about the same record that waited behind it, in order.
//! - **`--now <time>` gives the scheduler the time** (`3g` §8.3). It raises each time
//!   event due by then before it delivers, so a test needs no waiting. The time is one the trail
//!   stamps, such as `2026-12-11T09:00:00.000Z`, or `+<seconds>` past the clock. With no `--now`,
//!   the scheduler reads the clock.
//! - **`--federation <manifest snapshot>` lets a delivered run ask.** An ask step then reaches each
//!   interactive service the sealed manifest permits the domain. With no manifest it ends in `no_reply`.
//! - **`--again <event_id>` delivers an event a second time, as a broker might (E2).** A listener that
//!   has settled the event drops the repeat by its delivery key, and a delivery record says so.

use pgc_ri2_host::Host;
use pgc_ri2_runtime::{clock_ms, deliver, deliver_again, federated, ms_of, raise_due, recover, release, Places, Snapshot};
use std::collections::HashMap;
use std::path::PathBuf;

const USAGE: &str = "usage: deliver <snapshot> <domain> --data <dir> --evidence <dir> --fuel <units> [--now <time>] [--federation <manifest snapshot>] [--release <event_id> | --again <event_id>]";

fn main() {
    std::process::exit(match go() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("refused: {e}");
            2
        }
    });
}

fn go() -> Result<i32, String> {
    let a: Vec<String> = pgc_ri2_runtime::take_trust(std::env::args().skip(1).collect())?;
    let (mut plain, mut flags) = (Vec::new(), HashMap::new());
    let mut i = 0;
    while i < a.len() {
        if let Some(flag) = a[i].strip_prefix("--") {
            flags.insert(flag.to_string(), a.get(i + 1).ok_or(USAGE)?.clone());
            i += 2;
        } else {
            plain.push(a[i].clone());
            i += 1;
        }
    }
    if let Some(k) = flags.keys().find(|k| !["data", "evidence", "fuel", "now", "release", "again", "federation"].contains(&k.as_str())) {
        return Err(format!("--{k} is not a flag of deliver. {USAGE}"));
    }
    if flags.contains_key("release") && flags.contains_key("again") {
        return Err(format!("give --release or --again, not both. {USAGE}"));
    }
    let [snapshot, domain] = <[String; 2]>::try_from(plain).map_err(|_| USAGE)?;
    let flag = |k: &str| flags.get(k).cloned().ok_or(USAGE.to_string());
    let snap = Snapshot::open_complete(&PathBuf::from(snapshot))?;
    let mut places = Places::of(&snap, &PathBuf::from(flag("data")?), None)?;
    let evidence = PathBuf::from(flag("evidence")?);
    let fuel = flag("fuel")?.parse::<u64>().map_err(|e| format!("--fuel: {e}"))?;
    if let Some(m) = flags.get("federation") {
        places.ask = Some(federated(&PathBuf::from(m), &[&snap], &places.data, &evidence, fuel)?);
    }
    for line in recover(&snap, &places.data, &evidence)? {
        println!("{line}");
    }
    let host = Host::default();
    if let Some(id) = flags.get("again") {
        println!("dropped {} repeats of {id}", deliver_again(&snap, &places, &domain, id)?);
        return Ok(0);
    }
    let now = match flags.get("now") {
        None => clock_ms(),
        Some(t) => match t.strip_prefix('+') {
            Some(secs) => clock_ms() + secs.parse::<i64>().map_err(|e| format!("--now {t}: {e}"))? * 1000,
            None => ms_of(t).ok_or_else(|| format!("--now {t} is no time such as 2026-12-11T09:00:00.000Z or +3600"))?,
        },
    };
    println!("raised {} time events", raise_due(&snap, &places, &domain, now)?);
    let delivered = match flags.get("release") {
        Some(id) => release(&snap, &host, &places, &evidence, fuel, &HashMap::new(), &domain, id)?,
        None => deliver(&snap, &host, &places, &evidence, fuel, &HashMap::new(), &domain)?,
    };
    for (ran, record) in &delivered {
        println!("delivered to {}: {} ({}){} · record {record}", ran.workflow, ran.outcome, ran.result_class,
            ran.failure.as_ref().map(|f| format!(", stopped: {f}")).unwrap_or_default());
    }
    println!("{} deliveries", delivered.len());
    Ok(0)
}
