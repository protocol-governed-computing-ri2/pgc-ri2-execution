//! `check-store`: run the platform's store component end to end, through the host, against a record
//! store in a fresh folder (M6, plan §2 B).
//!
//!     check-store <store_records.wasm> --fuel <n>
//!
//! It checks that:
//!
//! 1. the component imports only `pgc.record`;
//! 2. the component cannot start where the host links no store, as a transform or a side effect would;
//! 3. a run's writes commit whole, and a new store reads them back;
//! 4. a run that never commits leaves the store as it was;
//! 5. a replay of the same commands gives the same replies, identifiers and bytes;
//! 6. a malformed command stops the component;
//! 7. too little fuel stops the component.
//!
//! It prints each check and exits 1 when any fails.

use pgc_ri2_host::{Host, Run};
use pgc_ri2_runtime::records::RecordStore;
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;

const ADD_ANN: &str = r#"{"op":"create","record":{"account":"1","name":"Ann"},"type":"contact"}"#;
const ADD_BOB: &str = r#"{"op":"create","record":{"account":"1","name":"Bob"},"type":"contact"}"#;
const LIST: &str = r#"{"op":"list","type":"contact","where":{"account":"1"}}"#;

fn folder(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pgc-ri2-check-store-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("records.json")
}

fn send(host: &Host, module: &pgc_ri2_host::Component, store: &Rc<RefCell<RecordStore>>, cmd: &str, fuel: u64) -> Result<String, String> {
    match host.run_store(module, cmd.as_bytes(), fuel, store.clone()) {
        Run::Reply { bytes, .. } => Ok(String::from_utf8_lossy(&bytes).into_owned()),
        Run::OutOfFuel => Err("out of fuel".into()),
        Run::Trap(e) => Err(e),
    }
}

fn open(path: &Path) -> Rc<RefCell<RecordStore>> {
    Rc::new(RefCell::new(RecordStore::open(path.to_path_buf()).expect("the store opens")))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 || args[2] != "--fuel" {
        eprintln!("usage: check-store <store_records.wasm> --fuel <n>");
        std::process::exit(2);
    }
    let fuel: u64 = args[3].parse().expect("--fuel takes a whole number");
    let host = Host::default();
    let module = host.load(&std::fs::read(&args[1]).expect("the component reads")).expect("the component loads");
    let mut results: Vec<(&str, Result<(), String>)> = Vec::new();

    results.push(("imports only pgc.record", if module.imports() == ["pgc.record"] { Ok(()) } else { Err(format!("{:?}", module.imports())) }));

    results.push(("cannot start without the store", match host.run(&module, ADD_ANN.as_bytes(), fuel) {
        Run::Trap(_) => Ok(()),
        _ => Err("it ran where no store is linked".into()),
    }));

    results.push(("a run's writes commit whole", (|| {
        let path = folder("whole");
        let s = open(&path);
        let a = send(&host, &module, &s, ADD_ANN, fuel)?;
        let b = send(&host, &module, &s, ADD_BOB, fuel)?;
        if a != r#"{"outcome":"created","outputs":{"id":"1"}}"# || b != r#"{"outcome":"created","outputs":{"id":"2"}}"# {
            return Err(format!("replies {a} {b}"));
        }
        s.borrow_mut().commit()?;
        let listed = send(&host, &module, &open(&path), LIST, fuel)?;
        if listed.matches(r#""id":"#).count() == 2 { Ok(()) } else { Err(listed) }
    })()));

    results.push(("a run that never commits changes nothing", (|| {
        let path = folder("absent");
        let s = open(&path);
        send(&host, &module, &s, ADD_ANN, fuel)?;
        s.borrow_mut().commit()?;
        let before = std::fs::read(&path).map_err(|e| e.to_string())?;
        let run = open(&path);
        send(&host, &module, &run, ADD_BOB, fuel)?;
        send(&host, &module, &run, r#"{"id":"1","op":"remove","type":"contact"}"#, fuel)?;
        drop(run);
        if std::fs::read(&path).map_err(|e| e.to_string())? == before { Ok(()) } else { Err("the store changed".into()) }
    })()));

    results.push(("a replay gives the same replies and bytes", (|| {
        let script = [ADD_ANN, ADD_BOB, r#"{"id":"1","op":"remove","type":"contact"}"#, ADD_ANN, LIST];
        let mut runs = Vec::new();
        for name in ["first", "replay"] {
            let path = folder(name);
            let s = open(&path);
            let replies = script.iter().map(|c| send(&host, &module, &s, c, fuel)).collect::<Result<Vec<_>, _>>()?;
            s.borrow_mut().commit()?;
            runs.push((replies, std::fs::read(&path).map_err(|e| e.to_string())?));
        }
        if runs[0] == runs[1] { Ok(()) } else { Err("the replay differs".into()) }
    })()));

    results.push(("a malformed command stops the component", match send(&host, &module, &open(&folder("malformed")), r#"{"op":"drop","type":"contact"}"#, fuel) {
        Err(_) => Ok(()),
        Ok(r) => Err(format!("it replied {r}")),
    }));

    results.push(("too little fuel stops the component", match send(&host, &module, &open(&folder("fuel")), ADD_ANN, 10) {
        Err(e) if e == "out of fuel" => Ok(()),
        other => Err(format!("{other:?}")),
    }));

    let failed = results.iter().filter(|(_, r)| r.is_err()).count();
    for (name, r) in &results {
        match r {
            Ok(()) => println!("ok    {name}"),
            Err(e) => println!("FAIL  {name}: {e}"),
        }
    }
    println!("{} of {} store checks pass", results.len() - failed, results.len());
    std::process::exit(if failed == 0 { 0 } else { 1 });
}
