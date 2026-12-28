//! `send-link <address> <member> --trust-key <public key file> --as <private key file> <item json>`: post one outbox
//! item to a member over the link, as the holder of a key, and print what the member answered.
//!
//! The federation's cases forge posts with it: from a key no node holds, for another recipient, or under
//! no permit. It makes the private key when the file is missing, as a stranger would. No node uses it.

#[path = "json.rs"]
mod json;

use pgc_ri2_runtime::link;
use pgc_ri2_snapshot_format::{canonical, signature};
use std::path::PathBuf;
use std::time::Duration;

const USAGE: &str = "usage: send-link <address> <member> --trust-key <public key file> --as <private key file> <item json>";

fn go() -> Result<String, String> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let [at, to, trust, public, own, key, item] = a.as_slice() else { return Err(USAGE.into()) };
    if trust != "--trust-key" || own != "--as" {
        return Err(USAGE.into());
    }
    let body = canonical(&json::read(item)?).map_err(|r| r.0)?;
    let address = at.parse().map_err(|_| format!("{at} is no address"))?;
    let (status, said) = link::send(address, to, &signature::public_bytes(&PathBuf::from(public))?, link::key_in(&PathBuf::from(key))?, "/federation/inbox", &body, Duration::from_secs(10))?;
    Ok(format!("{status} {said}"))
}

fn main() {
    std::process::exit(match go() {
        Ok(said) => {
            println!("{said}");
            0
        }
        Err(e) => {
            println!("no answer: {e}");
            1
        }
    });
}
