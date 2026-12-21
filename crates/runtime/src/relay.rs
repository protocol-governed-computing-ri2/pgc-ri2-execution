//! `relay <manifest snapshot> --data <dir> [--now <time>]`: the platform's relay between the members
//! of a federation (design 2a §7).
//!
//! - **The manifest says what crosses.** The relay reads the manifest only from its sealed, accepted
//!   snapshot, and copies only the events its subscriptions list.
//! - **Each event enters the subscriber's trail in an entry of its own.** The subscriber's listener
//!   then delivers it like any event, and the subscriber's own constitution authorizes the run.
//! - **Relaying again copies nothing new.** The relay skips each event the subscriber's trail holds
//!   already, by its `event_id`.

use pgc_ri2_runtime::{clock_ms, ms_of, relay, Places};
use std::path::PathBuf;

const USAGE: &str = "usage: relay <manifest snapshot> --data <dir> [--now <time>]";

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
    let a: Vec<String> = std::env::args().skip(1).collect();
    let (mut manifest, mut data, mut now) = (None, None, None);
    let mut i = 0;
    while i < a.len() {
        match a[i].as_str() {
            "--data" => data = Some(a.get(i + 1).ok_or(USAGE)?.clone()),
            "--now" => now = Some(a.get(i + 1).ok_or(USAGE)?.clone()),
            f if f.starts_with("--") => return Err(format!("{f} is not a flag of relay. {USAGE}")),
            m if manifest.is_none() => {
                manifest = Some(m.to_string());
                i += 1;
                continue;
            }
            _ => return Err(USAGE.into()),
        }
        i += 2;
    }
    let (manifest, data) = (manifest.ok_or(USAGE)?, data.ok_or(USAGE)?);
    let now = match now {
        None => clock_ms(),
        Some(t) => ms_of(&t).ok_or_else(|| format!("--now {t} is no time such as 2026-12-11T09:00:00.000Z"))?,
    };
    let copied = relay(&PathBuf::from(manifest), &Places { data: data.into(), ask: None }, now)?;
    for (subscriber, id) in &copied {
        println!("relayed {id} to {subscriber}");
    }
    println!("{} events relayed", copied.len());
    Ok(0)
}
