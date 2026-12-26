//! The RI-2 WebAssembly host (D22, D23). It loads a core module, reads its interface and its
//! imports, and runs it under fuel. Each run gets a fresh instance, so no run sees another's memory.
//!
//! Every component follows one interface. It exports `memory`, `alloc(len) -> ptr` and
//! `run(ptr, len) -> answer`. `answer` packs the address of the reply into its high 32 bits and the
//! reply's length into its low 32 bits. The request and the reply are canonical JSON.
//!
//! **A side effect reaches the world only through the platform (D23).** The host links one function
//! into a domain side effect: the one its step's door serves.
//!
//! - `pgc.mutate_external(ptr, len) -> status` runs the platform's effect component on the entry,
//!   wrapped with the entry's digest and its key (D131). It gives 0 when the platform reports
//!   `mutated`, 1 for `not_mutated`, 2 for `unknown` and 3 for `unchanged`. The run's n-th entry
//!   takes the key SHA-256 of `<run's effect key>:<n>`, so a run that runs again gives each entry
//!   the key it had.
//! - `pgc.observe_external(ptr, len) -> answer` runs the platform's observing component on the query,
//!   and writes the component's reply into the side effect's memory.
//!
//! The host links its primitives only into those two platform components:
//! `pgc.log_append(ptr, len) -> position` appends one line to the intents-and-receipts log and gives
//! its line number, or -1; `pgc.log_find(ptr, len) -> answer` gives what the log holds for one key
//! ([`log_find`]); `pgc.target_append(ptr, len) -> status` hands one entry to the place the
//! side effect is bound to, and gives the status above; `pgc.target_query(ptr, len) -> answer` asks
//! the bound place one question and writes its answer into the component's memory. A place is a local
//! file, which takes appends only, or an outside system such as a mail server (`Outside`). Each place
//! keeps an entry whose key it already holds, and gives 3. A transform gets no function at all. A
//! component that imports anything else fails to start.
//!
//! **No component reaches a record.** The platform's state operations alone read and change records
//! (D104, D110), so the host links no record primitive into any component.
//!
//! **A domain's secret is reached only through the platform's keyed-hash component (C14).** The host
//! links one primitive into that component alone, `pgc.secret_hash(ptr, len) -> answer`: it gives
//! HMAC-SHA-256 of the bytes, keyed with the domain's secret, as 64 lowercase hex characters, packed
//! as `run` packs a reply. A domain side effect reaches the component through one function,
//! `pgc.keyed_hash(ptr, len) -> answer`, and gets the component's reply. The host keeps the secret, so
//! no component ever holds it. Checks and run cases use [`STAND_IN_SECRET`] in place of a domain's own.

use std::cell::RefCell;
use std::io::Write;
use std::path::PathBuf;
use std::rc::Rc;
use sha2::{Digest, Sha256};
use wasmi::{Caller, CompilationMode, Config, Engine, Extern, ExternType, Linker, Module, Store, TrapCode, ValType};

/// The exports every component carries, with their parameter and result types.
const INTERFACE: [(&str, &[ValType], &[ValType]); 2] = [
    ("alloc", &[ValType::I32], &[ValType::I32]),
    ("run", &[ValType::I32, ValType::I32], &[ValType::I64]),
];

/// The replies of the platform's effect component, in the order of the status each gives.
const MUTATE_REPLIES: [&[u8]; 4] = [
    br#"{"outcome":"mutated","outputs":{}}"#,
    br#"{"outcome":"not_mutated","outputs":{}}"#,
    br#"{"outcome":"unknown","outputs":{}}"#,
    br#"{"outcome":"unchanged","outputs":{}}"#,
];

pub struct Host {
    engine: Engine,
}

#[derive(Clone)]
pub struct Component {
    module: Module,
}

/// An outside system a side effect is bound to, such as a mail server.
pub trait Outside {
    /// Answer one query, as canonical JSON. An error stops the component with a trap.
    fn observe(&mut self, query: &[u8]) -> Result<Vec<u8>, String>;
    /// Take one entry. Gives 0 when the system changed, 1 when it refused, 2 when its answer does
    /// not say, and 3 when it already held what the entry asks.
    fn mutate(&mut self, entry: &[u8]) -> u32;
}

/// The place a side effect is bound to.
#[derive(Clone)]
pub enum Target {
    /// A local file, which takes one line per entry.
    File(PathBuf),
    /// An outside system.
    Outside(Rc<RefCell<dyn Outside>>),
}

/// Where a side effect's run reaches: the platform component that serves its import, the log and the
/// bound place.
#[derive(Clone)]
pub struct Effects {
    pub platform: Component,
    /// The import the platform component serves: `mutate_external` or `observe_external`.
    pub serves: String,
    /// The platform's `intents_and_receipts` log.
    pub log: PathBuf,
    /// The place the side effect is bound to.
    pub target: Target,
    /// When true, the place refuses every write. Component checks use it to plant a failing store.
    pub target_refuses: bool,
    /// The run's effect key: 64 lowercase hex characters the runtime works out from the run's cause,
    /// so a run that runs again after a stop gives the same key (D131). The host keys the run's
    /// n-th entry with SHA-256 of `<key>:<n>`.
    pub key: String,
    /// How many entries the run has handed the platform's effect component so far.
    pub handed: Rc<std::cell::Cell<u32>>,
}

impl Effects {
    /// The key of the next entry the run hands the platform's effect component.
    fn next_key(&self) -> String {
        let n = self.handed.get() + 1;
        self.handed.set(n);
        hex(&Sha256::digest(format!("{}:{n}", self.key).as_bytes()))
    }
}

/// Lowercase hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The door to a domain's secret: the platform's keyed-hash component, and the secret it hashes with.
#[derive(Clone)]
pub struct Keyed {
    pub platform: Component,
    /// The domain's secret, as bytes. The host keeps it, and gives no component its bytes.
    pub secret: Rc<Vec<u8>>,
}

/// The secret that component checks and run cases use in place of a domain's own: SHA-256 of
/// `RI-2 stand-in secret: checks and run cases only`. A case can then state the exact hash it
/// expects. No running domain uses it.
pub const STAND_IN_SECRET: &str = "cfb710ca54d44570e188aa2155b69f898799eace258387f4a9cdab0e5e3c7678";

/// A secret written as hex, as `data/platform/secrets/<domain>.secret` holds it, read as bytes. An error
/// unless it is 64 lowercase hex characters.
pub fn secret_from_hex(hex: &str) -> Result<Vec<u8>, String> {
    let hex = hex.trim_end_matches('\n');
    if hex.len() != 64 || !hex.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
        return Err("a domain's secret is 64 lowercase hex characters".into());
    }
    (0..32).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|e| e.to_string())).collect()
}

/// HMAC-SHA-256 of `message`, keyed with `key` (RFC 2104), as lowercase hex.
pub fn keyed_hash(key: &[u8], message: &[u8]) -> String {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let pad = |b: u8| block.iter().map(|k| k ^ b).collect::<Vec<u8>>();
    let inner = Sha256::new().chain_update(pad(0x36)).chain_update(message).finalize();
    let outer = Sha256::new().chain_update(pad(0x5c)).chain_update(inner).finalize();
    outer.iter().map(|b| format!("{b:02x}")).collect()
}

/// How one run ended.
pub enum Run {
    /// The component replied, after using `fuel` units of fuel, including any nested run.
    Reply { bytes: Vec<u8>, fuel: u64 },
    /// The fuel ran out before the component replied.
    OutOfFuel,
    /// The component stopped with a trap, or the host could not start it.
    Trap(String),
}

/// A record store the platform's store component reaches through `pgc.record`. It answers one
/// command, as canonical JSON, with one reply. An error stops the component with a trap.
pub trait Records {
    fn call(&mut self, command: &[u8]) -> Result<Vec<u8>, String>;
    /// How many records the store's replies have handed back so far: one for each record read, and
    /// one for each record a list gives. The host credits fuel for them (B1).
    fn returned(&self) -> u64 {
        0
    }
}

#[derive(Default)]
struct Ctx {
    effects: Option<Effects>,
    /// The door to the domain's secret, for a domain side effect that imports `pgc.keyed_hash`.
    keyed: Option<Keyed>,
    /// The secret, for the platform's keyed-hash component alone.
    secret: Option<Rc<Vec<u8>>>,
    /// Fuel the platform's effect component used inside this run. The host adds it to the run's own
    /// fuel when the run ends, and refuses a run whose total passes its fuel.
    nested: u64,
}

impl Default for Host {
    fn default() -> Self {
        let mut config = Config::default();
        config.consume_fuel(true);
        // Compile every function when the component loads, so a run's fuel counts only the work the
        // run itself does, and the same run uses the same fuel under any limit.
        config.compilation_mode(CompilationMode::Eager);
        Host { engine: Engine::new(&config) }
    }
}

/// Every import this host provides, as `component.name`. A snapshot whose components import anything else
/// asks for a runtime this host is not, and the runtime refuses it before running (RP3).
/// No component reaches a record: the platform's state operations alone read and change records (D104),
/// so the host provides neither `pgc.record` nor `pgc.store_records`.
pub const PROVIDES: [&str; 8] = ["pgc.keyed_hash", "pgc.log_append", "pgc.log_find", "pgc.mutate_external", "pgc.observe_external", "pgc.secret_hash", "pgc.target_append", "pgc.target_query"];

impl Host {
    /// Load a component. Refuses bytes that are not a valid core module.
    pub fn load(&self, bytes: &[u8]) -> Result<Component, String> {
        Module::new(&self.engine, bytes).map(|module| Component { module }).map_err(|e| e.to_string())
    }

    /// Run a transform once on `request`, with `fuel` units of fuel.
    pub fn run(&self, component: &Component, request: &[u8], fuel: u64) -> Run {
        run_on(&Linker::new(&self.engine), Ctx::default(), component, request, fuel)
    }

    /// Run a domain side effect once on `request`, with `fuel` units of fuel shared with the
    /// platform component that serves its import.
    pub fn run_effect(&self, component: &Component, request: &[u8], fuel: u64, effects: &Effects) -> Run {
        let mut linker = Linker::new(&self.engine);
        let engine = self.engine.clone();
        let wired = match effects.serves.as_str() {
            "mutate_external" => linker.func_wrap("pgc", "mutate_external", move |mut caller: Caller<'_, Ctx>, at: u32, len: u32| {
                let bytes = nested_mutate(&engine, &mut caller, at, len)?;
                MUTATE_REPLIES.iter().position(|r| *r == bytes.as_slice()).map(|n| n as u32).ok_or_else(|| {
                    wasmi::Error::new(format!("the platform's effect component replied {}", String::from_utf8_lossy(&bytes)))
                })
            }),
            "observe_external" => linker.func_wrap("pgc", "observe_external", move |mut caller: Caller<'_, Ctx>, at: u32, len: u32| {
                let bytes = nested_platform(&engine, &mut caller, at, len)?;
                give(&mut caller, &bytes)
            }),
            other => return Run::Trap(format!("no platform component serves {other}")),
        };
        if let Err(e) = wired {
            return Run::Trap(e.to_string());
        }
        run_on(&linker, Ctx { effects: Some(effects.clone()), ..Ctx::default() }, component, request, fuel)
    }

    /// Run a domain side effect once on `request`, with `fuel` units of fuel shared with the
    /// platform's keyed-hash component. The side effect reaches the domain's secret only through `keyed`,
    /// and only as hashes.
    pub fn run_with_secret(&self, component: &Component, request: &[u8], fuel: u64, keyed: &Keyed) -> Run {
        let mut linker = Linker::new(&self.engine);
        let engine = self.engine.clone();
        let wired = linker.func_wrap("pgc", "keyed_hash", move |mut caller: Caller<'_, Ctx>, at: u32, len: u32| {
            let values = read(&caller, at, len)?;
            let keyed = caller.data().keyed.clone().ok_or_else(|| wasmi::Error::new("no secret bound"))?;
            let left = caller.get_fuel()?.saturating_sub(caller.data().nested);
            let ctx = Ctx { secret: Some(keyed.secret.clone()), ..Ctx::default() };
            match run_on(&secret_linker(&engine), ctx, &keyed.platform, &values, left) {
                Run::Reply { bytes, fuel } => {
                    caller.data_mut().nested += fuel;
                    give(&mut caller, &bytes)
                }
                Run::OutOfFuel => Err(wasmi::Error::from(TrapCode::OutOfFuel)),
                Run::Trap(e) => Err(wasmi::Error::new(format!("the platform's keyed-hash component stopped: {e}"))),
            }
        });
        if let Err(e) = wired {
            return Run::Trap(e.to_string());
        }
        run_on(&linker, Ctx { keyed: Some(keyed.clone()), ..Ctx::default() }, component, request, fuel)
    }
}

/// Run the platform component bound to the calling side effect on the bytes at `at`, under the run's
/// fuel, and give its reply.
fn nested_platform(engine: &Engine, caller: &mut Caller<'_, Ctx>, at: u32, len: u32) -> Result<Vec<u8>, wasmi::Error> {
    let entry = read(&*caller, at, len)?;
    nested_run(engine, caller, entry)
}

/// Run the platform's effect component on the entry at `at`, wrapped with the entry's digest and
/// key: `{"digest":<64 hex>,"entry":<entry>,"key":<64 hex>}`. The component keeps the digest in
/// its log in place of the entry, and replays the receipt a key already holds (D131).
fn nested_mutate(engine: &Engine, caller: &mut Caller<'_, Ctx>, at: u32, len: u32) -> Result<Vec<u8>, wasmi::Error> {
    let entry = read(&*caller, at, len)?;
    let effects = caller.data().effects.clone().ok_or_else(|| wasmi::Error::new("no effects bound"))?;
    let mut wrapped = format!(r#"{{"digest":"{}","entry":"#, hex(&Sha256::digest(&entry))).into_bytes();
    wrapped.extend_from_slice(&entry);
    wrapped.extend_from_slice(format!(r#","key":"{}"}}"#, effects.next_key()).as_bytes());
    nested_run(engine, caller, wrapped)
}

fn nested_run(engine: &Engine, caller: &mut Caller<'_, Ctx>, entry: Vec<u8>) -> Result<Vec<u8>, wasmi::Error> {
    let effects = caller.data().effects.clone().ok_or_else(|| wasmi::Error::new("no effects bound"))?;
    let left = caller.get_fuel()?.saturating_sub(caller.data().nested);
    let ctx = Ctx { effects: Some(effects.clone()), ..Ctx::default() };
    match run_on(&platform_linker(engine), ctx, &effects.platform, &entry, left) {
        Run::Reply { bytes, fuel } => {
            caller.data_mut().nested += fuel;
            Ok(bytes)
        }
        Run::OutOfFuel => Err(wasmi::Error::from(TrapCode::OutOfFuel)),
        Run::Trap(e) => Err(wasmi::Error::new(format!("the platform's {} component stopped: {e}", effects.serves))),
    }
}

/// The linker for the platform's keyed-hash component: `pgc.secret_hash`, and nothing else.
fn secret_linker(engine: &Engine) -> Linker<Ctx> {
    let mut linker = Linker::new(engine);
    linker
        .func_wrap("pgc", "secret_hash", |mut caller: Caller<'_, Ctx>, at: u32, len: u32| {
            let value = read(&caller, at, len)?;
            let secret = caller.data().secret.clone().ok_or_else(|| wasmi::Error::new("no secret bound"))?;
            give(&mut caller, keyed_hash(&secret, &value).as_bytes())
        })
        .expect("one primitive");
    linker
}

/// Write `bytes` into the calling component's memory, through its `alloc`, and give the packed answer.
fn give(caller: &mut Caller<'_, Ctx>, bytes: &[u8]) -> Result<u64, wasmi::Error> {
    let n = u32::try_from(bytes.len()).map_err(|_| wasmi::Error::new("the reply is too long"))?;
    let alloc = caller.get_export("alloc").and_then(Extern::into_func).ok_or_else(|| wasmi::Error::new("no alloc export"))?;
    let at = alloc.typed::<u32, u32>(&*caller)?.call(&mut *caller, n)?;
    let memory = caller.get_export("memory").and_then(Extern::into_memory).ok_or_else(|| wasmi::Error::new("no memory export"))?;
    memory.write(&mut *caller, at as usize, bytes)?;
    Ok(((at as u64) << 32) | n as u64)
}

/// The linker for the platform's effect and observing components: their three primitives, and
/// nothing else.
fn platform_linker(engine: &Engine) -> Linker<Ctx> {
    let mut linker = Linker::new(engine);
    linker
        .func_wrap("pgc", "log_append", |caller: Caller<'_, Ctx>, at: u32, len: u32| {
            let line = read(&caller, at, len)?;
            let effects = caller.data().effects.as_ref().ok_or_else(|| wasmi::Error::new("no effects bound"))?;
            Ok(append(&effects.log, &line).map(|n| n as i64).unwrap_or(-1))
        })
        .and_then(|l| {
            l.func_wrap("pgc", "target_append", |caller: Caller<'_, Ctx>, at: u32, len: u32| {
                let line = read(&caller, at, len)?;
                let effects = caller.data().effects.as_ref().ok_or_else(|| wasmi::Error::new("no effects bound"))?;
                if effects.target_refuses {
                    return Ok(1u32);
                }
                Ok(match &effects.target {
                    // a local place that already holds a line with the entry's key keeps it (D131)
                    Target::File(path) if holds_key(path, &line) => 3,
                    Target::File(path) => write_line(path, &line),
                    Target::Outside(o) => o.borrow_mut().mutate(&line),
                })
            })
        })
        .and_then(|l| {
            l.func_wrap("pgc", "target_query", |mut caller: Caller<'_, Ctx>, at: u32, len: u32| {
                let query = read(&caller, at, len)?;
                let effects = caller.data().effects.clone().ok_or_else(|| wasmi::Error::new("no effects bound"))?;
                let answer = match &effects.target {
                    Target::Outside(o) => o.borrow_mut().observe(&query).map_err(wasmi::Error::new)?,
                    Target::File(path) => return Err(wasmi::Error::new(format!("{} is a local file, which answers no query", path.display()))),
                };
                give(&mut caller, &answer)
            })
        })
        .and_then(|l| {
            l.func_wrap("pgc", "log_find", |mut caller: Caller<'_, Ctx>, at: u32, len: u32| {
                let key = read(&caller, at, len)?;
                let effects = caller.data().effects.clone().ok_or_else(|| wasmi::Error::new("no effects bound"))?;
                let answer = log_find(&effects.log, &String::from_utf8_lossy(&key));
                give(&mut caller, answer.as_bytes())
            })
        })
        .expect("the four primitives have distinct names");
    linker
}

/// What the log holds for `key`: `{"intent":<n>,"outcome":"<outcome>"}` when the key's latest intent
/// has a receipt, `{"intent":<n>}` when it has none, and `{}` when no intent carries the key. An
/// intent line ends with `"key":"<key>","record":"intent"}`, and a receipt line starts with
/// `{"intent":<n>,`, as the platform's effect component and the runtime's reconcile write them.
pub fn log_find(log: &PathBuf, key: &str) -> String {
    let text = std::fs::read_to_string(log).unwrap_or_default();
    let tail = format!(r#""key":"{key}","record":"intent"}}"#);
    let Some(n) = text.lines().enumerate().filter(|(_, l)| l.ends_with(&tail)).map(|(i, _)| i + 1).last() else {
        return "{}".into();
    };
    let head = format!(r#"{{"intent":{n},"#);
    let outcome = text.lines().filter(|l| l.starts_with(&head) && l.ends_with(r#""record":"receipt"}"#))
        .filter_map(|l| l.split(r#""outcome":""#).nth(1).and_then(|r| r.split('"').next())).last();
    match outcome {
        Some(o) => format!(r#"{{"intent":{n},"outcome":"{o}"}}"#),
        None => format!(r#"{{"intent":{n}}}"#),
    }
}

/// Whether the local place at `path` holds a line that ends as `line` does, with the entry's key:
/// `,"key":"<64 hex>"}`.
fn holds_key(path: &PathBuf, line: &[u8]) -> bool {
    let line = String::from_utf8_lossy(line);
    let Some(at) = line.rfind(r#","key":""#) else { return false };
    let tail = &line[at..];
    std::fs::read_to_string(path).unwrap_or_default().lines().any(|l| l.ends_with(tail))
}

/// Hand `line` to the local place at `path`: 0 when the place holds it, 1 when the file did not open, so
/// nothing was written, and 2 when a write began and failed, so nobody can say what the file holds.
fn write_line(path: &PathBuf, line: &[u8]) -> u32 {
    let opened = std::fs::OpenOptions::new().create(true).append(true).open(path);
    match opened {
        Err(_) => 1,
        Ok(_) if line.contains(&b'\n') => 1,
        Ok(mut f) => if f.write_all(&[line, b"\n"].concat()).is_ok() { 0 } else { 2 },
    }
}

/// Append `line` and a newline to `path`. Gives the line's number, counting from 1.
fn append(path: &PathBuf, line: &[u8]) -> Option<usize> {
    if line.contains(&b'\n') {
        return None;
    }
    let before = std::fs::read(path).map(|b| b.iter().filter(|c| **c == b'\n').count()).unwrap_or(0);
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(path).ok()?;
    f.write_all(line).ok()?;
    f.write_all(b"\n").ok()?;
    Some(before + 1)
}

fn read(caller: &Caller<'_, Ctx>, at: u32, len: u32) -> Result<Vec<u8>, wasmi::Error> {
    let memory = caller.get_export("memory").and_then(Extern::into_memory).ok_or_else(|| wasmi::Error::new("no memory export"))?;
    let mut bytes = vec![0; len as usize];
    memory.read(caller, at as usize, &mut bytes)?;
    Ok(bytes)
}

fn run_on(linker: &Linker<Ctx>, ctx: Ctx, component: &Component, request: &[u8], fuel: u64) -> Run {
    let mut store = Store::new(linker.engine(), ctx);
    if let Err(e) = store.set_fuel(fuel) {
        return Run::Trap(e.to_string());
    }
    let outcome = (|| {
        let instance = linker.instantiate_and_start(&mut store, &component.module)?;
        let memory = instance.get_memory(&store, "memory").ok_or_else(|| wasmi::Error::new("no memory export"))?;
        let alloc = instance.get_typed_func::<u32, u32>(&store, "alloc")?;
        let run = instance.get_typed_func::<(u32, u32), u64>(&store, "run")?;
        let len = u32::try_from(request.len()).map_err(|_| wasmi::Error::new("the request is too long"))?;
        let at = alloc.call(&mut store, len)?;
        memory.write(&mut store, at as usize, request)?;
        let answer = run.call(&mut store, (at, len))?;
        let mut bytes = vec![0; (answer & 0xffff_ffff) as usize];
        memory.read(&store, (answer >> 32) as usize, &mut bytes)?;
        Ok::<_, wasmi::Error>(bytes)
    })();
    let left = store.get_fuel().unwrap_or(0);
    let given = fuel;
    let used = (given - left).saturating_add(store.data().nested);
    match outcome {
        Ok(_) if used > given => Run::OutOfFuel,
        Ok(bytes) => Run::Reply { bytes, fuel: used },
        Err(e) if left == 0 || e.as_trap_code() == Some(TrapCode::OutOfFuel) => Run::OutOfFuel,
        Err(e) => Run::Trap(e.to_string()),
    }
}

impl Component {
    /// Each import as `component.name`.
    pub fn imports(&self) -> Vec<String> {
        self.module.imports().map(|i| format!("{}.{}", i.module(), i.name())).collect()
    }

    /// Where the component's exports differ from the interface. Empty when they match.
    pub fn interface(&self) -> Vec<String> {
        let mut found = Vec::new();
        let export = |name: &str| self.module.exports().find(|e| e.name() == name).map(|e| e.ty().clone());
        if !matches!(export("memory"), Some(ExternType::Memory(_))) {
            found.push("exports no memory named `memory`".to_string());
        }
        for (name, params, results) in INTERFACE {
            match export(name) {
                Some(ExternType::Func(f)) if f.params() == params && f.results() == results => {}
                Some(ExternType::Func(f)) => found.push(format!(
                    "`{name}` takes {:?} and gives {:?}, the interface asks {params:?} and {results:?}",
                    f.params(),
                    f.results()
                )),
                _ => found.push(format!("exports no function named `{name}`")),
            }
        }
        found
    }
}

#[cfg(test)]
mod tests {
    /// D131: the log answers for a key with its latest intent, and that intent's receipt when it has one.
    #[test]
    fn the_log_answers_for_a_key_with_its_latest_intent_and_receipt() {
        let log = std::env::temp_dir().join(format!("pgc-ri2-log-find-{}", std::process::id()));
        let (k, other) = ("a".repeat(64), "b".repeat(64));
        let line = |l: String| append(&log, l.as_bytes()).unwrap();
        assert_eq!(log_find(&log, &k), "{}");
        line(format!(r#"{{"digest":"d","key":"{k}","record":"intent"}}"#));
        line(format!(r#"{{"intent":1,"key":"{k}","outcome":"not_mutated","record":"receipt"}}"#));
        assert_eq!(log_find(&log, &k), r#"{"intent":1,"outcome":"not_mutated"}"#);
        line(format!(r#"{{"digest":"d","key":"{other}","record":"intent"}}"#));
        line(format!(r#"{{"asks":"send","digest":"d","key":"{k}","record":"intent"}}"#));
        assert_eq!(log_find(&log, &k), r#"{"intent":4}"#, "the key's latest intent has no receipt yet");
        line(format!(r#"{{"intent":4,"key":"{k}","outcome":"mutated","record":"receipt"}}"#));
        assert_eq!(log_find(&log, &k), r#"{"intent":4,"outcome":"mutated"}"#);
        assert_eq!(log_find(&log, &other), r#"{"intent":3}"#);
        let _ = std::fs::remove_file(&log);
    }

    use super::*;

    #[test]
    fn keyed_hash_meets_rfc_4231_case_2() {
        // RFC 4231, test case 2: key "Jefe", data "what do ya want for nothing?"
        assert_eq!(keyed_hash(b"Jefe", b"what do ya want for nothing?"),
                   "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    }

    #[test]
    fn keyed_hash_meets_rfc_4231_case_6_with_a_long_key() {
        // RFC 4231, test case 6: a 131-byte key of 0xaa is hashed first
        assert_eq!(keyed_hash(&[0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First"),
                   "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    }

    // a component that loops and never calls the host earns no fuel, so it stops at the fuel it
    // started with (B1, F-3): memory, `alloc` that gives 0, and `run` that loops forever
    const LOOPS: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        0x01, 0x0c, 0x02, 0x60, 0x01, 0x7f, 0x01, 0x7f, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7e,
        0x03, 0x03, 0x02, 0x00, 0x01,
        0x05, 0x03, 0x01, 0x00, 0x01,
        0x07, 0x18, 0x03, 0x06, b'm', b'e', b'm', b'o', b'r', b'y', 0x02, 0x00,
        0x05, b'a', b'l', b'l', b'o', b'c', 0x00, 0x00, 0x03, b'r', b'u', b'n', 0x00, 0x01,
        0x0a, 0x10, 0x02, 0x04, 0x00, 0x41, 0x00, 0x0b, 0x09, 0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x42, 0x00, 0x0b,
    ];

    #[test]
    fn a_loop_that_calls_no_host_function_stops_at_its_starting_fuel() {
        let host = Host::default();
        let component = host.load(LOOPS).expect("the module loads");
        for fuel in [1_000, 50_000] {
            assert!(matches!(host.run(&component, b"{}", fuel), Run::OutOfFuel), "a loop given {fuel} fuel runs out");
        }
    }

    #[test]
    fn a_secret_is_64_lowercase_hex_characters() {
        assert_eq!(secret_from_hex(STAND_IN_SECRET).unwrap().len(), 32);
        assert!(secret_from_hex(&STAND_IN_SECRET.to_uppercase()).is_err());
        assert!(secret_from_hex("abc").is_err());
    }
}
