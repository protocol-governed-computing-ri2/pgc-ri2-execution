//! A domain's record store (M6, plan §2 B). SQLite databases in the domain's folder hold every
//! record the domain keeps, by type and identifier, with each value in canonical JSON (see [`sql`]):
//!
//! - **Each subdomain's database, `<subdomain>.db`, holds what its runs write:** the records,
//!   envelopes and counters of the record types readiness placed in the subdomain, and the
//!   subdomain's own parts: its trail, its commit sequence, its request bindings, its listener part
//!   and `owed`.
//! - **`domain.db` holds what no run writes:** the readiness types, the release marker and the role
//!   holdings, the records of any type readiness never placed, and the domain's own trail, which
//!   holds what the platform writes beside the runs: time events and relayed entries.
//!
//! A store is named by its `domain.db`. Read back whole, the store has this shape, where each
//! subdomain's own parts sit under `subdomains`:
//!
//! `{"envelopes":{"<type>":{"<id>":{<envelope>}}},"log":[...],"next":{"<type>":<n>},"records":{"<type>":{"<id>":{<fields>}}},"subdomains":{"<subdomain>":{"listener":{...},"log":[...],"owed":{...},"requests":{...},"sequence":<n>}},"types":{...}}`
//!
//! A store runs focused on one subdomain: the [`Scope`] of a run focuses it on its workflow's
//! subdomain, so the run's trail, bindings, listener part and `owed` go to that subdomain's
//! database. A subdomain that keeps no record type has no database, and its runs keep their parts in
//! `domain.db`, as an unfocused store does.
//!
//! People read the views beside the databases, and open any database with `sqlite3`;
//! `tools/evidence/show_store.py` prints a whole store.
//!
//! **Each stored record carries its record envelope** (design 3b §2.3), kept beside its
//! fields in `envelopes`: its `revision`, from 1, one more at each committed change; its lifecycle
//! `state`; `written_by`, the workflow and the run, by its interaction digest; and the `snapshot` the
//! run executed under. The runtime stamps the envelopes of a run's changes before it commits. A
//! component reaches only `records`, so it never sees an envelope.
//!
//! - **Every write is staged.** The store changes only its copy in memory until the runtime commits.
//! - **A commit is whole or absent.** It writes each database whose part of the store changed, in
//!   one SQLite transaction. A run writes only its subdomain's database. A run that never commits
//!   leaves every database as it was (SM-7a).
//! - **A commit takes the lock of each database it writes, checks their revisions, and writes**
//!   (decision 8, design 3b §7.1). Each lock is a file beside its database, `<subdomain>.lock` or
//!   `domain.lock`, that one commit creates and removes, so the views and the execution records follow
//!   each subdomain's commits in order. Under the locks, the commit compares each database it writes
//!   or read from with the one the run opened. When another run committed to one in between, the
//!   commit checks only what this run read or changed there: each record, each record type it read
//!   whole, each record whose field holds a value it looked up, each counter and request binding, and
//!   each other part. When none moved, its changes go on top of the other run's, and the merged store
//!   must keep every declared rule. Otherwise the runtime runs the workflow again against the new
//!   revision ([`merge`]).
//! - **Each database's last commit names its digest.** Each commit records, in the database's table
//!   `commits`, the digest of the database's part of the store before it and after it. The store opens
//!   only when each database's tables give the digest its last commit recorded, so a store changed
//!   outside the runtime is refused. A folder that holds `records.json` or `records.db` and no
//!   `domain.db` holds a store from before the subdomain databases, and the runtime refuses it, as it
//!   refuses a database of an earlier layout.
//! - **The store assigns each identifier from a counter it keeps,** per type: `1`, `2`, and so on. A
//!   removed record's identifier is never reused. The same commands on the same store give the same
//!   identifiers and the same bytes, so a replay assigns what the first run assigned (EX-17). A type
//!   identified by a keyed address takes the counter hashed with the domain's secret instead (D49,
//!   [`crate::address`]); a replay that holds the secret assigns the same addresses.
//! - **The store numbers a field within a key** when the type says so (D50): a new record takes the
//!   next whole number, from 1, among the records of its type that hold the same values in the key
//!   fields. A component never writes the field.
//!
//! The platform's store component reaches the store through the host's `pgc.record`, one command at a
//! time. A command is canonical JSON with an `op`:
//!
//! | `op` | Takes | Replies |
//! |---|---|---|
//! | `create` | `type`, `record`, and `id` for a record named by its fields, such as a link | `created` with `id`, or `exists` |
//! | `read` | `type`, `id` | `found` with `record`, or `not_found` |
//! | `update` | `type`, `id`, `record`: the fields to change | `updated` with `record`, or `not_found` |
//! | `erase` | `type`, `id`, `fields`: the fields to drop from the record | `erased` with `record`, or `not_found` |
//! | `remove` | `type`, `id` | `removed`, or `not_found` |
//! | `list` | `type`, and `where`: fields every listed record must hold | `listed` with `records`, each `{id, record}`, by identifier |
//! | `log` | nothing | `listed` with `records`: the caller's own request log entries, newest first. Only a [`Scope`] answers it |
//!
//! A malformed command is an error, which stops the component with a trap.
//!
//! **A run reaches the store only through a [`Scope`],** which the runtime builds from the domain's
//! declared object and link types and the caller's account:
//!
//! - **It knows only the declared types and fields.** A command that names another type, or writes a
//!   field its type does not declare, is an error.
//! - **It grants only the changes the run's operation declares (K2, K5).** Each create, update or
//!   remove must be one the operation's intent names in its `affects`. Any other write is an error,
//!   so an operation that declares no change can only read. An erase is an update: it drops fields
//!   its type declares and no record of the type requires.
//! - **The platform writes ownership.** A new account takes the caller's name in its identity field.
//!   A new owned record takes the caller's account in its owner field. A component never names either.
//!   An operation that names no account, such as a run an event starts, names the owner itself: the
//!   account its input gives (D138).
//! - **The caller reaches only their own records.** Under an operation that names an account, a record
//!   another account owns reads as `not_found`, and a list leaves it out. An operation that names no
//!   account reaches every record its authorization admits it to. A link is reachable when the records at both its ends
//!   are. A command that creates a link to a record the caller cannot reach is an error.

use pgc_ri2_host::Records;
use pgc_ri2_snapshot_format::{canonical_value, digest, from_canonical, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;

/// What a run may do: each record type, with each of `create`, `update` and `remove` that its
/// operation's intent declares, and `read` for each type the intent reads or affects (M5).
pub type Grant = BTreeSet<(String, &'static str)>;

/// The place of the domain's own database, `domain.db`. No subdomain takes the word `domain`.
pub const DOMAIN: &str = "domain";

/// The parts kept by record type, each type's entry in the database of the subdomain the type
/// belongs to: its records, its envelopes and its counter.
const BY_TYPE: [&str; 3] = ["envelopes", "next", "records"];

/// The parts a run writes, which each subdomain keeps for itself.
const LOCAL: [&str; 5] = ["listener", "log", "owed", "requests", "sequence"];

pub struct RecordStore {
    path: PathBuf,
    data: Value,
    /// The store as it was opened, so a run can discard its changes and name what it changed.
    opened: Value,
    /// The digest each database's last commit recorded when the store opened, by place, or `none`
    /// for a database that held no commit.
    on_disk: BTreeMap<String, String>,
    staged: bool,
    /// The domain's secret, for a record type identified by a keyed address (D49). The runtime sets
    /// it from the platform's secrets folder; checks and run cases use the stand-in secret.
    pub secret: Option<Vec<u8>>,
    /// Each record an update reached since the store opened, as `(type, id)`: an update that moves
    /// only the record's state changes no field, and still changes the record.
    touched: Vec<(String, String)>,
    /// What the run read since the store opened, so a commit after another run's checks only that.
    reads: std::cell::RefCell<Seen>,
    /// The domain's declared rules, which a store merged onto another run's commit must keep. A
    /// [`Scope`] sets them.
    rules: Option<std::rc::Rc<dyn Fn(&Value) -> Result<(), String>>>,
    /// The subdomain whose parts the store reads and writes, or none for the domain's own.
    focus: Option<String>,
    /// What publishes the records a place's last commit owes, before a commit replaces its `owed`.
    owes: Option<Owes>,
    /// The places the last commit wrote, so what follows the commit, such as the views, follows only
    /// those.
    written: BTreeSet<String>,
}

/// What a run read in one database: single records, whole record types, entries of a keyed part,
/// and whole parts.
#[derive(Default, Clone)]
struct Reads {
    records: BTreeSet<(String, String)>,
    types: BTreeSet<String>,
    every_type: bool,
    keys: BTreeSet<(String, String)>,
    parts: BTreeSet<String>,
    /// The records of a type whose field holds a value: `(type, field, value, loose)`, where a loose
    /// value compares ignoring letter case and the spaces at either end.
    values: BTreeSet<(String, String, String, bool)>,
}

/// What a run read across the databases: [`Reads`], with each part and keyed entry named by the
/// place that holds it. A record type's place follows from its route.
#[derive(Default, Clone)]
struct Seen {
    records: BTreeSet<(String, String)>,
    types: BTreeSet<String>,
    every_type: bool,
    keys: BTreeSet<(String, String, String)>,
    parts: BTreeSet<(String, String)>,
    values: BTreeSet<(String, String, String, bool)>,
}

impl Seen {
    /// What the run read in the database at `place`.
    fn at(&self, place: &str, routes: &[(String, String)]) -> Reads {
        let here = |kind: &str| route(routes, kind) == place;
        Reads {
            records: self.records.iter().filter(|(t, _)| here(t)).cloned().collect(),
            types: self.types.iter().filter(|t| here(t)).cloned().collect(),
            every_type: self.every_type,
            keys: self.keys.iter().filter(|(p, _, _)| p == place).map(|(_, q, k)| (q.clone(), k.clone())).collect(),
            parts: self.parts.iter().filter(|(p, _)| p == place).map(|(_, q)| q.clone()).collect(),
            values: self.values.iter().filter(|(t, _, _, _)| here(t)).cloned().collect(),
        }
    }

    /// Each place the run read from.
    fn places(&self, routes: &[(String, String)]) -> BTreeSet<String> {
        let mut out: BTreeSet<String> = self.records.iter().map(|(t, _)| t).chain(self.types.iter()).chain(self.values.iter().map(|(t, _, _, _)| t))
            .map(|t| route(routes, t)).collect();
        out.extend(self.keys.iter().map(|(p, _, _)| p.clone()).chain(self.parts.iter().map(|(p, _)| p.clone())));
        if self.every_type {
            out.insert(DOMAIN.into());
            out.extend(routes.iter().map(|(_, w)| w.clone()));
        }
        out
    }
}

/// The subdomain readiness placed each record type in, from the store's `types` part.
fn routes(data: &Value) -> Result<Vec<(String, String)>, String> {
    let types = data.get("types").and_then(Value::as_map).cloned().unwrap_or_default();
    let mut out = Vec::new();
    for (kind, t) in &types.0 {
        if let Some(word) = t.str_at(&["subdomain"]) {
            if word == DOMAIN || word.is_empty() || !word.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
                return Err(format!("the record type `{kind}` names the subdomain `{word}`, which cannot name a database"));
            }
            out.push((kind.clone(), word.to_string()));
        }
    }
    Ok(out)
}

/// The place of a record type's database: its subdomain, or the domain for a type readiness never
/// placed.
fn route(routes: &[(String, String)], kind: &str) -> String {
    routes.iter().find(|(k, _)| k == kind).map(|(_, w)| w.clone()).unwrap_or_else(|| DOMAIN.into())
}

fn sorted(mut m: Map) -> Map {
    m.0.sort_by(|x, y| x.0.cmp(&y.0));
    m
}

/// Each subdomain that has a database: each one a record type belongs to, and each one that keeps
/// parts of its own, such as one whose last type a release retired.
fn words(data: &Value) -> Result<BTreeSet<String>, String> {
    let mut out: BTreeSet<String> = routes(data)?.into_iter().map(|(_, w)| w).collect();
    out.extend(data.get("subdomains").and_then(Value::as_map).map(|m| m.0.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>()).unwrap_or_default());
    Ok(out)
}

/// The part of the store each database holds, by place. Every place holds each by-type part, empty
/// when none of its types has an entry. The domain's part names every subdomain's database in
/// `places`, so a store opens each one.
fn split(data: &Value) -> Result<BTreeMap<String, Value>, String> {
    let routes = routes(data)?;
    let words = words(data)?;
    let mut out: BTreeMap<String, Map> = BTreeMap::new();
    out.insert(DOMAIN.into(), Map::default());
    for w in &words {
        if w == DOMAIN {
            return Err(format!("the store keeps parts for a subdomain named `{DOMAIN}`, which names the domain's own database"));
        }
        out.entry(w.clone()).or_default();
    }
    for m in out.values_mut() {
        for k in BY_TYPE {
            m.insert(k.into(), Value::Map(Map::default()));
        }
    }
    for (key, v) in &map(data).0 {
        if BY_TYPE.contains(&key.as_str()) {
            let mut by_place: BTreeMap<String, Map> = BTreeMap::new();
            for (kind, entry) in &map(v).0 {
                by_place.entry(route(&routes, kind)).or_default().insert(kind.clone(), entry.clone());
            }
            for (place, entries) in by_place {
                out.get_mut(&place).ok_or_else(|| format!("the store holds no place {place}"))?.insert(key.clone(), Value::Map(sorted(entries)));
            }
        } else if key == "subdomains" {
            for (w, own) in &map(v).0 {
                let place = out.get_mut(w).ok_or_else(|| format!("the store holds no place {w}"))?;
                for (k, x) in &map(own).0 {
                    place.insert(k.clone(), x.clone());
                }
            }
        } else if key != "places" {
            out.get_mut(DOMAIN).ok_or("the store holds no domain place")?.insert(key.clone(), v.clone());
        }
    }
    if !words.is_empty() {
        out.get_mut(DOMAIN).ok_or("the store holds no domain place")?.insert("places".into(), Value::List(words.iter().map(|w| Value::Str(w.clone())).collect()));
    }
    Ok(out.into_iter().map(|(k, m)| (k, Value::Map(sorted(m)))).collect())
}

/// The whole store, from the part each database holds: the reverse of [`split`].
fn join(places: &BTreeMap<String, Value>) -> Value {
    let mut top = Map::default();
    let mut by_type: BTreeMap<&str, Map> = BY_TYPE.iter().map(|k| (*k, Map::default())).collect();
    let mut subs = Map::default();
    for (place, v) in places {
        let mut own = Map::default();
        for (k, x) in &map(v).0 {
            if let Some(entries) = by_type.get_mut(k.as_str()) {
                entries.0.extend(map(x).0);
            } else if place == DOMAIN && k == "places" {
                // the list of databases follows from the store itself
            } else if place == DOMAIN {
                top.insert(k.clone(), x.clone());
            } else {
                own.insert(k.clone(), x.clone());
            }
        }
        if place != DOMAIN && !own.0.is_empty() {
            subs.insert(place.clone(), Value::Map(sorted(own)));
        }
    }
    for (k, entries) in by_type {
        top.insert(k.into(), Value::Map(sorted(entries)));
    }
    if !subs.0.is_empty() {
        top.insert("subdomains".into(), Value::Map(sorted(subs)));
    }
    Value::Map(sorted(top))
}

/// The part of a database that holds nothing yet.
fn empty_place() -> Value {
    Value::Map(Map(BY_TYPE.iter().map(|k| (k.to_string(), Value::Map(Map::default()))).collect()))
}

fn digest_of(v: &Value) -> Result<String, String> {
    Ok(digest(&canonical_value(v).map_err(|e| e.0)?))
}

/// What a commit that lost the revision check says.
pub const LOST: &str = "another run committed first, so the store's revision changed";

/// A lock on a file beside the store, such as a database's `<subdomain>.lock` or a chain head's
/// lock. The operating system holds it for this process and lets it go when the process ends, even
/// in a crash, so no lock outlives its holder. A taker that finds it held waits, within a bound. A
/// thread that holds a lock already takes it again at once, as a run's last attempt does when its
/// commit takes the lock the attempt holds.
struct Lock {
    path: PathBuf,
    #[allow(dead_code)]
    file: Option<std::fs::File>,
}

thread_local! {
    /// The locks this thread holds, with how many times it took each.
    static HELD: std::cell::RefCell<HashMap<PathBuf, usize>> = std::cell::RefCell::new(HashMap::new());
}

impl Lock {
    fn take(path: PathBuf) -> Result<Lock, String> {
        if HELD.with(|h| h.borrow_mut().get_mut(&path).map(|n| *n += 1).is_some()) {
            return Ok(Lock { path, file: None });
        }
        let file = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        for _ in 0..10_000 {
            match file.try_lock() {
                Ok(()) => {
                    HELD.with(|h| h.borrow_mut().insert(path.clone(), 1));
                    return Ok(Lock { path, file: Some(file) });
                }
                Err(std::fs::TryLockError::WouldBlock) => std::thread::sleep(std::time::Duration::from_millis(1)),
                Err(std::fs::TryLockError::Error(e)) => return Err(format!("{}: {e}", path.display())),
            }
        }
        Err(format!("{} stays held, so the store cannot commit", path.display()))
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        HELD.with(|h| {
            let mut h = h.borrow_mut();
            if let Some(n) = h.get_mut(&self.path) {
                *n -= 1;
                if *n == 0 {
                    h.remove(&self.path);
                }
            }
        });
    }
}

/// The lock file of the database at `place`, beside the store at `path`.
pub fn lock_of(path: &std::path::Path, place: &str) -> PathBuf {
    sql::file(path, place).with_extension("lock")
}

/// Run `f` while holding the lock `lock`, which a commit to the same database or a publish to the
/// same chain also takes.
pub fn locked<T>(lock: PathBuf, f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    if let Some(dir) = lock.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let _held = Lock::take(lock)?;
    f()
}

/// What publishes the execution records a place's last commit owes: the runtime gives it to a store
/// that commits runs.
pub type Owes = std::rc::Rc<dyn Fn(&str, &Map) -> Result<(), String>>;

fn map(v: &Value) -> Map {
    v.as_map().cloned().unwrap_or_default()
}

fn text<'a>(cmd: &'a Map, key: &str) -> Result<&'a str, String> {
    cmd.get(key).and_then(Value::as_str).ok_or_else(|| format!("the command lacks `{key}` as text"))
}

fn reply(outcome: &str, outputs: Vec<(&str, Value)>) -> Value {
    Value::Map(Map(vec![
        ("outcome".into(), Value::Str(outcome.into())),
        ("outputs".into(), Value::Map(Map(outputs.into_iter().map(|(k, v)| (k.into(), v)).collect()))),
    ]))
}

/// Identifiers in the order the store assigned them: shorter first, then by text.
fn by_id(a: &str, b: &str) -> std::cmp::Ordering {
    (a.len(), a).cmp(&(b.len(), b))
}

impl RecordStore {
    /// Open a domain's store. A store that does not exist yet starts empty. An error when a database
    /// differs from the digest its last commit recorded, or when its folder still holds a store from
    /// an earlier layout.
    pub fn open(path: PathBuf) -> Result<RecordStore, String> {
        let db = path.with_file_name(sql::DOMAIN_DB);
        let fresh = |path: PathBuf, data: Value, on_disk| RecordStore { path, opened: data.clone(), data, on_disk, staged: false, secret: None, touched: Vec::new(),
            reads: Default::default(), rules: None, focus: None, owes: None, written: BTreeSet::new() };
        if !db.exists() {
            // a subdomain's database with no domain database beside it holds records the store lost track of
            let orphans = path.parent().and_then(|d| std::fs::read_dir(d).ok()).into_iter().flatten().flatten()
                .any(|e| e.file_name().to_str().is_some_and(|f| f.ends_with(".db") && f != "records.db"));
            if orphans {
                return Err(format!("{} holds a subdomain's database and no {}, so something outside the runtime removed the domain's database",
                    path.parent().unwrap_or(&path).display(), sql::DOMAIN_DB));
            }
            if path.with_file_name("records.json").exists() || path.with_file_name("records.db").exists() {
                return Err(format!("{} holds a store from before the subdomain databases, and no {}: start the data folder again, with testdrive.sh --fresh or conform.sh --clean",
                    path.parent().unwrap_or(&path).display(), db.display()));
            }
            let empty = Value::Map(Map(vec![("next".into(), Value::Map(Map::default())), ("records".into(), Value::Map(Map::default()))]));
            return Ok(fresh(path, empty, BTreeMap::new()));
        }
        let mut places = BTreeMap::new();
        let mut on_disk = BTreeMap::new();
        let (domain, last) = sql::read_one(&db)?;
        let words: Vec<String> = domain.get("places").map(Value::list).unwrap_or(&[]).iter().filter_map(Value::as_str).map(String::from).collect();
        for (place, file, read) in std::iter::once((DOMAIN.to_string(), db.clone(), Some((domain, last))))
            .chain(words.into_iter().map(|w| { let f = sql::file(&path, &w); (w, f, None) })) {
            let (v, last) = match read {
                Some(r) => r,
                None if file.exists() => sql::read_one(&file)?,
                None => (empty_place(), None),
            };
            let held = if last.is_some() { digest_of(&v)? } else { "none".into() };
            if last.as_deref().unwrap_or("none") != held {
                return Err(format!("{} differs from its last commit, so something outside the runtime changed it", file.display()));
            }
            on_disk.insert(place.clone(), held);
            places.insert(place, v);
        }
        Ok(fresh(path, join(&places), on_disk))
    }

    /// Start a store at `path` that holds `bytes`, as a check's starting state. It writes the
    /// databases and their first commits, as a commit would.
    pub fn begin(path: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
        let data = from_canonical(bytes).map_err(|e| format!("{}: {}", path.display(), e.0))?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let places = split(&data)?;
        for place in places.keys() {
            let _ = std::fs::remove_file(sql::file(path, place));
        }
        let names: Vec<String> = places.keys().cloned().collect();
        let (mut conn, schemas) = sql::connect_all(path, &names)?;
        let tx = conn.transaction().map_err(|e| sql::err(path, e))?;
        let types = data.get("types").cloned().unwrap_or(Value::Map(Map::default()));
        for (place, v) in &places {
            let file = sql::file(path, place);
            sql::tables(&tx, &schemas[place], &file)?;
            sql::save(&tx, &schemas[place], &file, v, &types, "none", &digest_of(v)?)?;
        }
        tx.commit().map_err(|e| sql::err(path, e))
    }

    /// True when a command changed the copy in memory since the last commit.
    pub fn staged(&self) -> bool {
        self.staged
    }

    /// Write every staged change, whole, in one transaction. An error when another run committed
    /// since this store opened.
    pub fn commit(&mut self) -> Result<(), String> {
        if self.commit_checked()? { Ok(()) } else { Err(LOST.to_string()) }
    }

    /// [`commit`](Self::commit), under the locks of the databases it writes. False when one of them,
    /// or one the run read from, moved under what this run read or changed: another run committed
    /// first, so this commit writes nothing.
    pub fn commit_checked(&mut self) -> Result<bool, String> {
        self.commit_then(|_| Ok(())).map(|(won, _)| won)
    }

    /// [`commit_checked`](Self::commit_checked), then `after` over the committed store while the
    /// locks are still held, so what it publishes follows each database's commits in order. It gives
    /// whether the commit won, and what `after` refused, if anything. A refusal of `after` leaves
    /// the commit in place.
    pub fn commit_then(&mut self, published: impl FnOnce(&RecordStore) -> Result<(), String>) -> Result<(bool, Option<String>), String> {
        if !self.staged {
            return Ok((true, None));
        }
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let (opened, mut mine) = (split(&self.opened)?, split(&self.data)?);
        let mut written = BTreeSet::new();
        for place in opened.keys().chain(mine.keys()).cloned().collect::<BTreeSet<_>>() {
            // a place whose types moved away keeps nothing
            let now = mine.entry(place.clone()).or_insert_with(empty_place).clone();
            if opened.get(&place).cloned().unwrap_or_else(empty_place) != now {
                written.insert(place);
            }
        }
        if written.is_empty() {
            // nothing changed, so nothing follows the commit
            self.finish();
            return Ok((true, None));
        }
        let routes = routes(&self.data)?;
        let read = self.reads.borrow().places(&routes);
        // each database it writes takes its lock, and each subdomain's database it read from too, in
        // one order, so two commits never wait for each other's locks. The domain's own database
        // is only read by runs, so its lock waits only for the platform's writes there
        let mut locked = Vec::new();
        for place in written.iter().chain(read.iter().filter(|p| *p != DOMAIN)).collect::<BTreeSet<_>>() {
            locked.push(Lock::take(lock_of(&self.path, place))?);
        }
        let checked: Vec<String> = written.iter().cloned()
            .chain(read.iter().filter(|p| !written.contains(*p) && sql::file(&self.path, p).exists()).cloned()).collect();
        let (mut conn, schemas) = sql::connect_all(&self.path, &checked)?;
        let tx = conn.transaction().map_err(|e| sql::err(&self.path, e))?;
        let mut moved = BTreeMap::new();
        for place in &checked {
            let file = sql::file(&self.path, place);
            let s = &schemas[place];
            sql::layout(&tx, s, &file, written.contains(place))?;
            if written.contains(place) {
                sql::tables(&tx, s, &file)?;
            }
            let last = sql::last_commit(&tx, s, &file)?.unwrap_or_else(|| "none".into());
            if Some(last.as_str()) != Some(self.on_disk.get(place).map(String::as_str).unwrap_or("none")) {
                moved.insert(place.clone(), (sql::load(&tx, s, &file)?, last));
            }
        }
        if !moved.is_empty() {
            // another run committed to a database this one writes or read from since it opened: this
            // one commits only when nothing it read or changed there has moved, and then its changes
            // go on top of the other's
            let seen = self.reads.borrow().clone();
            for (place, (current, _)) in &moved {
                let was = opened.get(place).cloned().unwrap_or_else(empty_place);
                let own = mine.get(place).cloned().unwrap_or_else(empty_place);
                match merge(&was, &own, current, &seen.at(place, &routes)) {
                    Some(merged) => { mine.insert(place.clone(), merged); }
                    None => return Ok((false, None)),
                }
            }
            // the merged store keeps every declared rule, or the run runs again on the current one
            if self.rules.as_ref().is_some_and(|rules| rules(&join(&mine)).is_err()) {
                return Ok((false, None));
            }
        }
        // a commit that replaces a place's `owed` first publishes what the last commit there still
        // owes, so a process that stopped between its commit and its record loses none (SF-19)
        if let Some(owes) = self.owes.clone() {
            for place in &written {
                let was = moved.get(place).map(|(v, _)| v.clone()).or_else(|| opened.get(place).cloned()).unwrap_or_else(empty_place);
                let owed = was.get("owed").cloned();
                if owed.is_some() && owed.as_ref() != mine[place].get("owed") {
                    owes(place, &owed.as_ref().map(map).unwrap_or_default())?;
                }
            }
        }
        let types = join(&mine).get("types").cloned().unwrap_or(Value::Map(Map::default()));
        let mut after = BTreeMap::new();
        for place in &written {
            // each commit advances its database's sequence, which run identities derive from (H10)
            let mut v = map(&mine[place]);
            let sequence = match v.get("sequence") { Some(Value::Int(n)) => *n, _ => 0 };
            v.insert("sequence".into(), Value::Int(sequence + 1));
            let v = Value::Map(sorted(v));
            let file = sql::file(&self.path, place);
            let before = moved.get(place).map(|(_, l)| l.clone()).or_else(|| self.on_disk.get(place).cloned()).unwrap_or_else(|| "none".into());
            let d = digest_of(&v)?;
            sql::save(&tx, &schemas[place], &file, &v, &types, &before, &d)?;
            after.insert(place.clone(), d);
            mine.insert(place.clone(), v);
        }
        tx.commit().map_err(|e| sql::err(&self.path, e))?;
        for (place, (_, last)) in moved {
            self.on_disk.insert(place, last);
        }
        self.on_disk.extend(after);
        self.written = written;
        self.data = join(&mine);
        self.opened = self.data.clone();
        self.finish();
        let refused = published(self).err();
        drop(locked);
        Ok((true, refused))
    }

    /// The places the last commit wrote.
    pub fn written(&self) -> &BTreeSet<String> {
        &self.written
    }

    /// Give the store what publishes the records a place's last commit owes.
    pub fn on_owed(&mut self, owes: Owes) {
        self.owes = Some(owes);
    }

    /// Forget what the run read and changed, once its changes are committed.
    fn finish(&mut self) {
        self.touched.clear();
        self.staged = false;
        *self.reads.borrow_mut() = Seen::default();
    }

    /// The whole store, as the shape above gives it, for a check or a report that reads it.
    pub fn whole(&self) -> &Value {
        &self.data
    }

    /// Focus the store on the subdomain `word`: its trail, sequence, bindings, listener part and
    /// `owed` are the ones the store reads and writes. A subdomain where no record type belongs keeps
    /// its parts in the domain's database, as does a store focused on none.
    pub fn focus(&mut self, word: Option<&str>) {
        let place = self.place_of(word);
        self.focus = (place != DOMAIN).then_some(place);
    }

    /// The place the store is focused on: a subdomain, or [`DOMAIN`].
    pub fn place(&self) -> String {
        self.focus.clone().unwrap_or_else(|| DOMAIN.into())
    }

    /// Every place of the store: the domain, then each subdomain that has a database.
    pub fn places(&self) -> Vec<String> {
        std::iter::once(DOMAIN.to_string()).chain(words(&self.data).unwrap_or_default()).collect()
    }

    /// The place of the subdomain `word`: the word itself when a record type belongs there, the
    /// domain's otherwise.
    pub fn place_of(&self, word: Option<&str>) -> String {
        word.filter(|w| routes(&self.data).is_ok_and(|r| r.iter().any(|(_, x)| x == w))).map(String::from).unwrap_or_else(|| DOMAIN.into())
    }

    /// One part a run writes, of the place `place` rather than the focused one, such as the
    /// listener part of another subdomain's workflow.
    pub fn part_at(&self, place: &str, key: &str) -> Map {
        let v = self.local(place, key);
        self.reads.borrow_mut().parts.insert((place.into(), key.into()));
        v.map(|v| map(&v)).unwrap_or_default()
    }

    /// Stage one part of the place `place`.
    pub fn set_part_at(&mut self, place: &str, key: &str, part: Map) {
        self.set_local(place, key, Value::Map(part));
    }

    /// The place that holds `key`: the focused one for a part a run writes, the domain's otherwise.
    fn holder(&self, key: &str) -> String {
        if LOCAL.contains(&key) { self.place() } else { DOMAIN.into() }
    }

    fn local(&self, place: &str, key: &str) -> Option<Value> {
        if place == DOMAIN { map(&self.data).get(key).cloned() } else { self.data.at(&["subdomains", place, key]).cloned() }
    }

    fn set_local(&mut self, place: &str, key: &str, v: Value) {
        let mut data = map(&self.data);
        if place == DOMAIN {
            data.insert(key.into(), v);
        } else {
            let mut subs = map(data.get("subdomains").unwrap_or(&Value::Map(Map::default())));
            let mut own = map(subs.get(place).unwrap_or(&Value::Map(Map::default())));
            own.insert(key.into(), v);
            subs.insert(place.into(), Value::Map(sorted(own)));
            data.insert("subdomains".into(), Value::Map(sorted(subs)));
        }
        self.data = Value::Map(sorted(data));
        self.staged = true;
    }

    /// How many commits the focused database holds: 0 for a new one.
    pub fn sequence(&self) -> i64 {
        match self.local(&self.place(), "sequence") { Some(Value::Int(n)) => n, _ => 0 }
    }

    /// The file that holds the store.
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// One named part of the store beside its records: `types`, the record types readiness
    /// established, or `requests`, each request identity the focused subdomain bound.
    pub fn part(&self, key: &str) -> Map {
        let place = self.holder(key);
        let v = self.local(&place, key);
        self.reads.borrow_mut().parts.insert((place, key.into()));
        v.map(|v| map(&v)).unwrap_or_default()
    }

    /// One entry of a keyed part, such as the binding of one request identity. A commit after
    /// another run's checks only the entries a run read or wrote.
    pub fn part_entry(&self, part: &str, key: &str) -> Option<Value> {
        let place = self.holder(part);
        let v = self.local(&place, part).and_then(|p| p.get(key).cloned());
        self.reads.borrow_mut().keys.insert((place, part.into(), key.into()));
        v
    }

    /// Stage one entry of a keyed part.
    pub fn set_part_entry(&mut self, part: &str, key: &str, value: Value) {
        let place = self.holder(part);
        let mut entries = map(&self.local(&place, part).unwrap_or(Value::Map(Map::default())));
        entries.insert(key.into(), value);
        self.set_local(&place, part, Value::Map(sorted(entries)));
    }

    /// Note that the run read the focused trail, as the `log` command does.
    pub fn read_trail(&self) {
        self.reads.borrow_mut().parts.insert((self.place(), "log".into()));
    }

    /// Stage one named part of the store. It commits with the store's other writes.
    pub fn set_part(&mut self, key: &str, part: Map) {
        let place = self.holder(key);
        self.set_local(&place, key, Value::Map(part));
    }

    /// The `owed` part of each place, by place: the execution record each database's last commit
    /// owes.
    pub fn owed(&self) -> Vec<(String, Map)> {
        self.places().into_iter().filter_map(|p| self.local(&p, "owed").map(|v| (p, map(&v)))).collect()
    }

    /// True when the store holds at least one record.
    pub fn holds_records(&self) -> bool {
        self.reads.borrow_mut().every_type = true;
        map(&self.data).get("records").map(map).unwrap_or_default().0.iter().any(|(_, t)| !map(t).0.is_empty())
    }

    /// The record envelope of the record of type `kind` with identifier `id`: its revision, state,
    /// writer and snapshot.
    pub fn envelope(&self, kind: &str, id: &str) -> Option<Value> {
        self.reads.borrow_mut().records.insert((kind.into(), id.into()));
        map(&self.data).get("envelopes").and_then(|e| e.at(&[kind, id])).cloned()
    }

    /// Migrate every record of `kind` to its successor declaration (`UPDATE_RECORD_TYPE`): each record
    /// takes the value `add` gives each new field, and drops each field `drop` names. The caller stamps
    /// the envelopes. Gives how many records changed.
    pub fn migrate(&mut self, kind: &str, add: &[(String, Value)], drop: &[String]) -> usize {
        let mut table = self.table(kind);
        let mut changed = 0;
        for (_, r) in table.0.iter_mut() {
            let mut m = map(r);
            let before = m.0.len();
            for (f, v) in add {
                if m.get(f).is_none() {
                    m.insert(f.clone(), v.clone());
                }
            }
            m.0.retain(|(k, _)| !drop.contains(k));
            m.0.sort_by(|x, y| x.0.cmp(&y.0));
            if m.0.len() != before || !add.is_empty() {
                changed += 1;
            }
            *r = Value::Map(m);
        }
        self.set_table(kind, table);
        changed
    }

    /// Each record of type `kind`, by identifier.
    pub fn records_of(&self, kind: &str) -> Map {
        self.table(kind)
    }

    /// Stamp the record envelope of each record the run changed (design 3b §2.3). `state_of`
    /// gives the lifecycle state the run's workflow moves a type to, when it names one; otherwise a
    /// record keeps the state its envelope held. A removed record's envelope goes with it.
    pub fn stamp(&mut self, workflow: &str, run: &str, snapshot: &str, state_of: impl Fn(&str) -> Option<String>) {
        let changes = self.changes();
        if changes.is_empty() {
            return;
        }
        let mut data = map(&self.data);
        let mut envelopes = map(data.get("envelopes").unwrap_or(&Value::Map(Map::default())));
        for c in &changes {
            let (kind, id, change) = (c.str_at(&["type"]).unwrap_or(""), c.str_at(&["id"]).unwrap_or(""), c.str_at(&["change"]).unwrap_or(""));
            let mut table = map(envelopes.get(kind).unwrap_or(&Value::Map(Map::default())));
            let before = table.get(id).cloned();
            if change == "removed" {
                table.0.retain(|(k, _)| k != id);
            } else {
                let revision = before.as_ref().and_then(|e| e.get("revision")).and_then(|v| match v { Value::Int(n) => Some(*n), _ => None }).unwrap_or(0) + 1;
                let state = state_of(kind).or_else(|| before.as_ref().and_then(|e| e.str_at(&["state"])).map(String::from)).unwrap_or_default();
                table.insert(id.to_string(), Value::Map(Map(vec![
                    ("revision".into(), Value::Int(revision)),
                    ("snapshot".into(), Value::Str(snapshot.into())),
                    ("state".into(), Value::Str(state)),
                    ("written_by".into(), Value::Map(Map(vec![("run".into(), Value::Str(run.into())), ("workflow".into(), Value::Str(workflow.into()))]))),
                ])));
            }
            table.0.sort_by(|x, y| by_id(&x.0, &y.0));
            envelopes.insert(kind.to_string(), Value::Map(table));
        }
        envelopes.0.sort_by(|x, y| x.0.cmp(&y.0));
        data.insert("envelopes".into(), Value::Map(envelopes));
        data.0.sort_by(|x, y| x.0.cmp(&y.0));
        self.data = Value::Map(data);
        self.staged = true;
    }

    /// Drop every change since the store was opened.
    pub fn discard(&mut self) {
        self.data = self.opened.clone();
        self.staged = false;
        self.touched.clear();
        *self.reads.borrow_mut() = Seen::default();
    }

    /// Append one entry to the focused trail. It commits with the store's other writes.
    pub fn append_log(&mut self, entry: Value) {
        let place = self.place();
        let mut log = self.local(&place, "log").map(|l| l.list().to_vec()).unwrap_or_default();
        log.push(entry);
        self.set_local(&place, "log", Value::List(log));
    }

    /// The focused trail, oldest first: the subdomain's activity trail, whose entries hold the
    /// events each of its runs announced.
    pub fn log(&self) -> Vec<Value> {
        self.read_trail();
        self.local(&self.place(), "log").map(|l| l.list().to_vec()).unwrap_or_default()
    }

    /// Every trail of the store, by place: the domain's own, then each subdomain's. Together they
    /// are the domain's request log. Each keeps its own commit order, and no order holds between two.
    pub fn trails(&self) -> Vec<(String, Vec<Value>)> {
        let mut out = Vec::new();
        for place in self.places() {
            self.reads.borrow_mut().parts.insert((place.clone(), "log".into()));
            out.push((place.clone(), self.local(&place, "log").map(|l| l.list().to_vec()).unwrap_or_default()));
        }
        out
    }

    /// Every trail's entries, one trail after another, for a search that needs no order between them.
    pub fn every_entry(&self) -> Vec<Value> {
        self.trails().into_iter().flat_map(|(_, l)| l).collect()
    }

    /// The domain's request log as people read it: every trail's entries, by the time each entry
    /// stamps, and within one time in trail order. The time is an observation, so the view orders the
    /// trails for a report or a check, and no run reads it.
    pub fn request_log(&self) -> Vec<Value> {
        let mut entries = self.every_entry();
        entries.sort_by(|a, b| a.str_at(&["at"]).unwrap_or("").cmp(b.str_at(&["at"]).unwrap_or("")));
        entries
    }

    /// The listener's part of the focused subdomain (design 3c §7): `cursors`, by workflow,
    /// partition and source trail; `deliveries`, one per attempt; `parked`, each with the events it
    /// holds; and `retry`, the events an operator released, by workflow, in order. A component never
    /// reaches it.
    pub fn listener(&self) -> Map {
        self.part("listener")
    }

    /// Stage the focused listener part. It commits with the store's other writes, so a run started
    /// by an event commits its records, its log entry, its delivery record and its cursor together.
    pub fn set_listener(&mut self, part: Map) {
        self.set_part("listener", part);
    }

    /// Each record that differs from the store as it was opened, as `{type, id, change}`, by type
    /// and then identifier. It names records only by their identifiers.
    pub fn changes(&self) -> Vec<Value> {
        let tables = |v: &Value| map(map(v).get("records").unwrap_or(&Value::Map(Map::default())));
        let (before, after) = (tables(&self.opened), tables(&self.data));
        let mut kinds: Vec<String> = before.0.iter().chain(after.0.iter()).map(|(k, _)| k.clone()).collect();
        kinds.sort();
        kinds.dedup();
        let mut out = Vec::new();
        for kind in kinds {
            let (b, a) = (before.get(&kind).map(map).unwrap_or_default(), after.get(&kind).map(map).unwrap_or_default());
            let mut ids: Vec<String> = b.0.iter().chain(a.0.iter()).map(|(k, _)| k.clone()).collect();
            ids.sort_by(|x, y| by_id(x, y));
            ids.dedup();
            for id in ids {
                let change = match (b.get(&id), a.get(&id)) {
                    (None, Some(_)) => "created",
                    (Some(_), None) => "removed",
                    (Some(x), Some(y)) if x != y || self.touched.contains(&(kind.clone(), id.clone())) => "updated",
                    _ => continue,
                };
                out.push(Value::Map(Map(vec![("change".into(), Value::Str(change.into())), ("id".into(), Value::Str(id)), ("type".into(), Value::Str(kind.clone()))])));
            }
        }
        out
    }

    /// The lifecycle state a record's envelope holds, or none for a record the store lacks.
    pub fn state_of(&self, kind: &str, id: &str) -> Option<String> {
        self.reads.borrow_mut().records.insert((kind.into(), id.into()));
        map(&self.data).get("envelopes").and_then(|e| e.at(&[kind, id, "state"])).and_then(Value::as_str).map(String::from)
    }

    /// Each record of type `kind` with the lifecycle state its envelope holds, in identifier order.
    pub fn states(&self, kind: &str) -> Vec<(String, String)> {
        self.reads.borrow_mut().types.insert(kind.into());
        let table = map(&self.data).get("envelopes").and_then(|e| e.get(kind)).map(map).unwrap_or_default();
        table.0.iter().map(|(id, e)| (id.clone(), e.str_at(&["state"]).unwrap_or("").to_string())).collect()
    }

    /// The record of type `kind` with identifier `id`, as the store holds it now.
    pub fn get(&self, kind: &str, id: &str) -> Option<Value> {
        self.reads.borrow_mut().records.insert((kind.into(), id.into()));
        self.table_raw(kind).get(id).cloned()
    }

    /// The identifier of the one record of type `kind` whose `field` holds `value`. An error when
    /// more than one does, since the field must then be unique.
    pub fn find(&self, kind: &str, field: &str, value: &str) -> Result<Option<String>, String> {
        self.reads.borrow_mut().values.insert((kind.into(), field.into(), value.into(), false));
        let hits: Vec<String> = self.table_raw(kind).0.into_iter()
            .filter(|(_, r)| r.as_map().and_then(|m| m.get(field)).and_then(Value::as_str) == Some(value))
            .map(|(id, _)| id).collect();
        match hits.len() {
            0 => Ok(None),
            1 => Ok(hits.into_iter().next()),
            // the value may be content, so the message leaves it out (C-5)
            n => Err(format!("{n} {kind} records hold one {field}, which must be unique")),
        }
    }

    /// Every record of type `kind`: a read of the whole type.
    fn table(&self, kind: &str) -> Map {
        self.reads.borrow_mut().types.insert(kind.into());
        self.table_raw(kind)
    }

    fn table_raw(&self, kind: &str) -> Map {
        map(map(&self.data).get("records").unwrap_or(&Value::Map(Map::default())))
            .get(kind)
            .map(map)
            .unwrap_or_default()
    }

    fn set_table(&mut self, kind: &str, table: Map) {
        let mut data = map(&self.data);
        let mut records = map(data.get("records").unwrap_or(&Value::Map(Map::default())));
        records.insert(kind.into(), Value::Map(table));
        data.insert("records".into(), Value::Map(records));
        self.data = Value::Map(data);
        self.staged = true;
    }

    fn assign(&mut self, kind: &str) -> String {
        self.count(kind).to_string()
    }

    /// Take the next value of the store's counter for `kind`, which the type's own database keeps.
    fn count(&mut self, kind: &str) -> i64 {
        let place = route(&routes(&self.data).unwrap_or_default(), kind);
        self.reads.borrow_mut().keys.insert((place, "next".into(), kind.into()));
        let mut data = map(&self.data);
        let mut next = map(data.get("next").unwrap_or(&Value::Map(Map::default())));
        let n = match next.get(kind) {
            Some(Value::Int(n)) => *n,
            _ => 1,
        };
        next.insert(kind.into(), Value::Int(n + 1));
        data.insert("next".into(), Value::Map(next));
        self.data = Value::Map(data);
        n
    }

    /// Answer one command. Writes change only the copy in memory.
    pub fn command(&mut self, cmd: &Value) -> Result<Value, String> {
        let cmd = cmd.as_map().ok_or("the command is not a mapping")?;
        let op = text(cmd, "op")?;
        let kind = text(cmd, "type")?.to_string();
        // a command reaches one record, and a list the whole type
        let mut table = if op == "list" { self.table(&kind) } else { self.table_raw(&kind) };
        if let Some(id) = cmd.get("id").and_then(Value::as_str) {
            self.reads.borrow_mut().records.insert((kind.clone(), id.into()));
        }
        match op {
            "create" => {
                let record = cmd.get("record").filter(|r| r.as_map().is_some()).ok_or("create needs a `record` mapping")?.clone();
                let id = match cmd.get("id") {
                    Some(v) => v.as_str().ok_or("`id` is not text")?.to_string(),
                    None => self.assign(&kind),
                };
                self.reads.borrow_mut().records.insert((kind.clone(), id.clone()));
                if table.contains(&id) {
                    return Ok(reply("exists", vec![("id", Value::Str(id))]));
                }
                table.insert(id.clone(), record);
                self.set_table(&kind, table);
                Ok(reply("created", vec![("id", Value::Str(id))]))
            }
            "read" => {
                let id = text(cmd, "id")?;
                Ok(match table.get(id) {
                    Some(r) => reply("found", vec![("record", r.clone())]),
                    None => reply("not_found", vec![]),
                })
            }
            "update" => {
                let id = text(cmd, "id")?.to_string();
                let change = cmd.get("record").and_then(Value::as_map).ok_or("update needs a `record` mapping")?.clone();
                let Some(old) = table.get(&id) else { return Ok(reply("not_found", vec![])) };
                let mut record = map(old);
                for (k, v) in change.0 {
                    record.insert(k, v);
                }
                if !self.touched.contains(&(kind.clone(), id.clone())) {
                    self.touched.push((kind.clone(), id.clone()));
                }
                table.insert(id, Value::Map(record.clone()));
                self.set_table(&kind, table);
                self.staged = true;
                Ok(reply("updated", vec![("record", Value::Map(record))]))
            }
            "erase" => {
                let id = text(cmd, "id")?.to_string();
                let fields = cmd.get("fields").map(Value::list).ok_or("erase needs a `fields` list")?.to_vec();
                let Some(old) = table.get(&id) else { return Ok(reply("not_found", vec![])) };
                let mut record = map(old);
                for f in &fields {
                    let f = f.as_str().ok_or("each erased field is text")?;
                    record.0.retain(|(k, _)| k != f);
                }
                table.insert(id, Value::Map(record.clone()));
                self.set_table(&kind, table);
                Ok(reply("erased", vec![("record", Value::Map(record))]))
            }
            "remove" => {
                let id = text(cmd, "id")?;
                if !table.contains(id) {
                    return Ok(reply("not_found", vec![]));
                }
                table.0.retain(|(k, _)| k != id);
                self.set_table(&kind, table);
                Ok(reply("removed", vec![]))
            }
            "list" => {
                let wanted = cmd.get("where").map(map).unwrap_or_default();
                let mut rows: Vec<(String, Value)> = table
                    .0
                    .into_iter()
                    .filter(|(_, r)| wanted.0.iter().all(|(k, v)| map(r).get(k) == Some(v)))
                    .collect();
                rows.sort_by(|a, b| by_id(&a.0, &b.0));
                let rows = rows
                    .into_iter()
                    .map(|(id, r)| Value::Map(Map(vec![("id".into(), Value::Str(id)), ("record".into(), r)])))
                    .collect();
                Ok(reply("listed", vec![("records", Value::List(rows))]))
            }
            other => Err(format!("unknown op `{other}`")),
        }
    }
}

/// What the domain declares about one record type.
#[derive(Clone, Default)]
pub struct RecordType {
    /// Every field a record of the type may hold.
    pub fields: Vec<String>,
    /// The field that names the owning account, for an owned type.
    pub owner: Option<String>,
    /// For a link: the record types at its two ends. Each end's field is named after its type.
    pub ends: Option<(String, String)>,
    /// Every field a record must hold.
    pub required: Vec<String>,
    /// Each field that must be unique, and within what: `owner` or `service`.
    pub unique: Vec<(String, String)>,
    /// The fields whose values together identify a record, when the record type names them. No two
    /// records of the type, of one owner, hold the same identity.
    pub identity: Vec<String>,
    /// Whether two identities compare ignoring letter case and repeated spaces (`same_when`).
    pub loose: bool,
    /// For a link: `one_to_one`, `one_to_many` or `many_to_many`.
    pub cardinality: Option<String>,
    /// Whether the store assigns the type's identifiers as keyed addresses (D49).
    pub keyed: bool,
    /// Each field the store numbers, and the fields within whose values it numbers it (D50).
    pub numbered: Vec<(String, Vec<String>)>,
    /// The fields that share one reservation: a value held in any of them is unavailable to every
    /// other record, in any of them (H3).
    pub reserves: Vec<String>,
    /// Each field's declared type, so the store refuses a value of another type at commit (H1).
    pub kinds: Vec<(String, String)>,
    /// For a unique field that names them, the lifecycle states in which a record holds its value. A
    /// record in any other state has freed it. A field that names none holds its value in every state.
    pub held_in: HashMap<String, Vec<String>>,
}

impl RecordType {
    /// True when a record in `state` holds its value of `field`. A record the run has just created
    /// has no state yet, and holds its values.
    fn holds(&self, field: &str, state: Option<&str>) -> bool {
        match (self.held_in.get(field), state) {
            (Some(states), Some(at)) => states.iter().any(|s| s == at),
            _ => true,
        }
    }
}

/// The lifecycle state a store's envelope gives a record.
fn state_in<'a>(data: &'a Value, kind: &str, id: &str) -> Option<&'a str> {
    data.at(&["envelopes", kind, id, "state"]).and_then(Value::as_str)
}

/// A field's value as text, so an identity may hold a whole number as well as text (D50).
fn as_text(v: Option<&Value>) -> String {
    match v {
        Some(Value::Str(s)) => s.clone(),
        Some(Value::Int(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

/// A value as an identity compares it: as it is, or ignoring letter case and repeated spaces.
fn same(v: &str, loose: bool) -> String {
    if loose { v.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase() } else { v.to_string() }
}

/// A run's view of the store: the caller's records, and only the declared types and fields.
pub struct Scope {
    pub store: RecordStore,
    types: HashMap<String, RecordType>,
    /// The account type, and the field that holds the caller's name.
    account: Option<(String, String)>,
    caller: String,
    /// The caller's account, once it exists.
    pub account_id: Option<String>,
    grant: Grant,
    /// The records the store's replies have handed back so far (B1).
    returned: u64,
    /// How many times each record a list gives appears. One in every run; the component check
    /// raises it to measure the fuel a record costs (B1).
    pub repeat: u64,
    /// How many times longer each text a store reply hands back is. One in every run; the component
    /// check raises it to measure the fuel a reply's byte costs (B1).
    pub stretch: u64,
}

impl Scope {
    /// Scope `store` to `caller`, finding the caller's account when `account` is declared. The run
    /// may make only the changes `grant` names.
    pub fn new(store: RecordStore, types: HashMap<String, RecordType>, account: Option<(String, String)>, caller: &str, grant: Grant) -> Result<Scope, String> {
        let account_id = match &account {
            Some((kind, field)) => store.find(kind, field, caller)?,
            None => None,
        };
        let mut store = store;
        let declared = types.clone();
        store.rules = Some(std::rc::Rc::new(move |data: &Value| check_rules(&declared, data)));
        Ok(Scope { store, types, account, caller: caller.to_string(), account_id, grant, returned: 0, repeat: 1, stretch: 1 })
    }

    /// The fields of `kind` that are unique within the service (design 3b §7.4).
    pub fn unique_fields(&self, kind: &str) -> Vec<String> {
        self.types.get(kind).map(|t| t.unique.iter().filter(|(_, w)| w == "service").map(|(f, _)| f.clone()).collect()).unwrap_or_default()
    }

    /// The record of `kind`, other than `except`, whose `field` holds `value`, ignoring letter case and
    /// the spaces at either end. A state operation asks before it stages a create or an update, so a
    /// value already in use ends in `duplicate`, and never in a failed commit.
    /// True when another record holds `value` in `field`, or in any field that shares its reservation.
    pub fn taken(&self, kind: &str, field: &str, value: &str, except: Option<&str>) -> bool {
        let group = self.types.get(kind).map(|t| t.reserves.clone()).unwrap_or_default();
        if group.iter().any(|f| f == field) {
            group.iter().any(|f| self.holder(kind, f, value, except).is_some())
        } else {
            self.holder(kind, field, value, except).is_some()
        }
    }

    pub fn holder(&self, kind: &str, field: &str, value: &str, except: Option<&str>) -> Option<String> {
        let want = value.trim().to_lowercase();
        if want.is_empty() {
            return None;
        }
        self.store.reads.borrow_mut().values.insert((kind.into(), field.into(), want.clone(), true));
        let t = self.types.get(kind);
        self.store.table_raw(kind).0.iter()
            .find(|(id, r)| Some(id.as_str()) != except && t.is_none_or(|t| t.holds(field, state_in(&self.store.data, kind, id))) && map(r).get(field).and_then(Value::as_str).is_some_and(|v| v.trim().to_lowercase() == want))
            .map(|(id, _)| id.clone())
    }

    /// Check the whole store against the declared rules before it commits: each record holds its
    /// required fields, each unique field is unique within its owner or the service, no two records
    /// share an identity, each link joins two records that exist, and each link keeps its
    /// cardinality. The message names no value, since a value may be content.
    pub fn check(&self) -> Result<(), String> {
        check_rules(&self.types, &self.store.data)
    }

    /// True when the caller may reach the record of type `kind` and identifier `id`.
    pub fn reaches_record(&self, kind: &str, id: &str) -> bool {
        self.reaches(kind, id)
    }

    fn reaches(&self, kind: &str, id: &str) -> bool {
        let Some(t) = self.types.get(kind) else { return false };
        let Some(record) = self.store.get(kind, id) else { return false };
        if let Some((a, b)) = &t.ends {
            return [a, b].iter().all(|end| record.str_at(&[end.as_str()]).is_some_and(|e| self.reaches(end, e)));
        }
        if let Some(owner) = t.owner.as_ref().filter(|_| self.account.is_some()) {
            return record.str_at(&[owner.as_str()]).is_some() && record.str_at(&[owner.as_str()]) == self.account_id.as_deref();
        }
        match &self.account {
            Some((a, field)) if a == kind => record.str_at(&[field.as_str()]) == Some(self.caller.as_str()),
            _ => true,
        }
    }

    /// The rows a list gives, each `repeat` times. A measuring run hands each record back more than
    /// once, each copy that has an id under its own (B1).
    fn repeated(&self, rows: Vec<Value>) -> Vec<Value> {
        (0..self.repeat.max(1)).flat_map(|k| rows.iter().map(move |r| match (k, r) {
            (0, _) => r.clone(),
            (_, Value::Map(m)) if m.get("id").is_some() => {
                let mut m = m.clone();
                let id = m.get("id").and_then(Value::as_str).unwrap_or("").to_string();
                m.insert("id".into(), Value::Str(format!("{id}~{k}")));
                Value::Map(m)
            }
            _ => r.clone(),
        })).collect()
    }

    fn scoped(&mut self, cmd: &Map) -> Result<Value, String> {
        let op = text(cmd, "op")?.to_string();
        if op == "log" {
            self.store.read_trail();
            let log = map(&self.store.data).get("log").map(Value::list).unwrap_or(&[]).to_vec();
            let own = log.into_iter().rev().filter(|e| e.str_at(&["account"]).is_some() && e.str_at(&["account"]) == self.account_id.as_deref()).collect();
            return Ok(reply("listed", vec![("records", Value::List(self.repeated(own)))]));
        }
        let kind = text(cmd, "type")?.to_string();
        let t = self.types.get(&kind).cloned().ok_or_else(|| format!("the domain declares no record type `{kind}`"))?;
        if let Some(change) = ["create", "update", "remove", "erase"].into_iter().find(|c| *c == op) {
            let change = if change == "erase" { "update" } else { change };
            if !self.grant.contains(&(kind.clone(), change)) {
                return Err(format!("the operation declares no {change} of `{kind}`"));
            }
        }
        if (op == "read" || op == "list") && !self.grant.contains(&(kind.clone(), "read")) {
            return Err(format!("the operation declares no read of `{kind}`"));
        }
        let mut cmd = cmd.clone();
        if let Some(record) = cmd.get("record").and_then(Value::as_map) {
            if let Some(f) = record.0.iter().map(|(k, _)| k).find(|k| !t.fields.contains(k)) {
                return Err(format!("`{kind}` declares no field `{f}`"));
            }
            let platform_writes = [t.owner.as_deref().filter(|_| self.account.is_some()), self.account.as_ref().filter(|(a, _)| *a == kind).map(|(_, f)| f.as_str())];
            if let Some(f) = platform_writes.into_iter().flatten().find(|f| record.get(f).is_some()) {
                return Err(format!("a component writes `{kind}.{f}`, which only the platform writes"));
            }
            if let Some((f, _)) = t.numbered.iter().find(|(f, _)| record.get(f).is_some()) {
                return Err(format!("a component writes `{kind}.{f}`, which only the store numbers"));
            }
        }
        if op == "erase" {
            for f in cmd.get("fields").map(Value::list).unwrap_or(&[]).iter().map(|f| f.as_str().unwrap_or("")) {
                if !t.fields.iter().any(|d| d == f) {
                    return Err(format!("`{kind}` declares no field `{f}`"));
                }
                if t.required.iter().any(|r| r == f) || t.identity.iter().any(|i| i == f) {
                    return Err(format!("a component erases `{kind}.{f}`, which every record of the type keeps"));
                }
            }
        }
        let not_found = || Ok(reply("not_found", vec![]));
        match op.as_str() {
            "create" => {
                let mut record = cmd.get("record").and_then(Value::as_map).cloned().ok_or("create needs a `record` mapping")?;
                if let Some(owner) = &t.owner {
                    if self.account.is_some() {
                        let id = self.account_id.clone().ok_or("the caller has no account, so no record can be owned")?;
                        record.insert(owner.clone(), Value::Str(id));
                    } else if record.get(owner).and_then(Value::as_str).is_none_or(str::is_empty) {
                        return Err(format!("a `{kind}` names no `{owner}`, and the operation names no account to own it"));
                    }
                }
                if let Some((a, field)) = self.account.clone().filter(|(a, _)| *a == kind) {
                    if let Some(id) = self.store.find(&a, &field, &self.caller)? {
                        return Ok(reply("exists", vec![("id", Value::Str(id))]));
                    }
                    record.insert(field, Value::Str(self.caller.clone()));
                }
                if let Some((a, b)) = &t.ends {
                    for end in [a, b] {
                        let id = record.get(end).and_then(Value::as_str).ok_or_else(|| format!("a `{kind}` link names no `{end}`"))?;
                        if !self.reaches(end, id) {
                            return Err(format!("a `{kind}` link names the `{end}` {id}, which the caller cannot reach"));
                        }
                    }
                }
                // the store numbers a field within the values of its key fields, from 1 (D50)
                for (field, within) in &t.numbered {
                    let key: Vec<Value> = within.iter().map(|k| record.get(k).cloned().ok_or_else(|| format!("a `{kind}` names no `{k}`, which numbers its `{field}`"))).collect::<Result<_, _>>()?;
                    let most = self.store.table(&kind).0.iter()
                        .filter(|(_, r)| within.iter().zip(&key).all(|(k, v)| map(r).get(k) == Some(v)))
                        .filter_map(|(_, r)| match map(r).get(field) { Some(Value::Int(n)) => Some(*n), _ => None })
                        .max().unwrap_or(0);
                    record.insert(field.clone(), Value::Int(most + 1));
                }
                // the store assigns a keyed address from its counter, with the domain's secret (D49)
                if t.keyed && cmd.get("id").is_none() {
                    let secret = self.store.secret.clone().ok_or("the domain's secret is missing, so the store cannot assign a keyed address")?;
                    let n = self.store.count(&kind);
                    cmd.insert("id".into(), Value::Str(crate::address::keyed_address(&secret, &kind, n)));
                }
                cmd.insert("record".into(), Value::Map(record));
                let out = self.store.command(&Value::Map(cmd))?;
                if self.account.as_ref().is_some_and(|(a, _)| *a == kind) && out.str_at(&["outcome"]) == Some("created") {
                    self.account_id = out.str_at(&["outputs", "id"]).map(String::from);
                }
                Ok(out)
            }
            "read" | "update" | "erase" | "remove" => {
                if !self.reaches(&kind, text(&cmd, "id")?) {
                    return not_found();
                }
                self.store.command(&Value::Map(cmd))
            }
            "list" => {
                let out = self.store.command(&Value::Map(cmd))?;
                let rows: Vec<Value> = out.at(&["outputs", "records"]).map(Value::list).unwrap_or(&[]).iter()
                    .filter(|r| r.str_at(&["id"]).is_some_and(|id| self.reaches(&kind, id))).cloned().collect();
                Ok(reply("listed", vec![("records", Value::List(self.repeated(rows)))]))
            }
            other => Err(format!("unknown op `{other}`")),
        }
    }
}

/// A reply with each text `times` as long, its first character repeated before it. Ids and the
/// outcome stay as they are, so the component still finds what it reads.
fn stretched(v: &Value, times: usize) -> Value {
    match v {
        Value::Str(t) => match t.chars().next() {
            Some(c) => Value::Str(c.to_string().repeat(t.chars().count() * (times - 1)) + t),
            None => Value::Str(String::new()),
        },
        Value::List(l) => Value::List(l.iter().map(|x| stretched(x, times)).collect()),
        Value::Map(m) => Value::Map(Map(m.0.iter().map(|(k, x)| {
            (k.clone(), if k == "id" || k == "outcome" { x.clone() } else { stretched(x, times) })
        }).collect())),
        other => other.clone(),
    }
}

impl Records for Scope {
    fn call(&mut self, command: &[u8]) -> Result<Vec<u8>, String> {
        let cmd = from_canonical(command).map_err(|e| format!("the command is not canonical JSON: {}", e.0))?;
        let mut out = self.scoped(cmd.as_map().ok_or("the command is not a mapping")?)?;
        if self.stretch > 1 {
            out = stretched(&out, self.stretch as usize);
        }
        // each record handed back counts toward the fuel the run earns (B1)
        self.returned += match out.str_at(&["outcome"]) {
            Some("found") => 1,
            Some("listed") => out.at(&["outputs", "records"]).map(|r| r.list().len() as u64).unwrap_or(0),
            _ => 0,
        };
        canonical_value(&out).map_err(|e| e.0)
    }

    fn returned(&self) -> u64 {
        self.returned
    }
}

impl Records for RecordStore {
    fn call(&mut self, command: &[u8]) -> Result<Vec<u8>, String> {
        let cmd = from_canonical(command).map_err(|e| format!("the command is not canonical JSON: {}", e.0))?;
        let out = self.command(&cmd)?;
        canonical_value(&out).map_err(|e| e.0)
    }
}

/// Every record of type `kind` in a store's data.
fn table_in(data: &Value, kind: &str) -> Map {
    map(map(data).get("records").unwrap_or(&Value::Map(Map::default()))).get(kind).map(map).unwrap_or_default()
}

/// Check a whole store against the declared rules: each record holds its required fields, each
/// unique field is unique within its owner or the service, no two records share an identity, each
/// link joins two records that exist, and each link keeps its cardinality. The message names no
/// value, since a value may be content.
fn check_rules(types: &HashMap<String, RecordType>, data: &Value) -> Result<(), String> {
    let mut kinds: Vec<&String> = types.keys().collect();
    kinds.sort();
    for kind in kinds {
        let t = &types[kind];
        let mut seen = std::collections::HashSet::new();
        for (id, record) in table_in(data, kind).0 {
            if let Some(f) = t.required.iter().find(|f| record.get(f).is_none_or(|v| v.as_str() == Some(""))) {
                return Err(format!("`{kind}` {id} holds no `{f}`, which it requires"));
            }
            // each value is of its field's declared type (H1)
            for (f, ty) in &t.kinds {
                let fits = match (ty.as_str(), record.get(f)) {
                    (_, None) => true,
                    ("yes_no", Some(v)) => matches!(v, Value::Bool(_)),
                    ("text" | "identifier" | "reference", Some(v)) => matches!(v, Value::Str(_)),
                    ("whole_number", Some(v)) => matches!(v, Value::Int(_)),
                    _ => true,
                };
                if !fits {
                    return Err(format!("`{kind}` {id} holds a `{f}` that is not {ty}"));
                }
            }
            // the fields of one reservation hold no value another record holds in any of them (H3)
            let mut mine = std::collections::HashSet::new();
            let state = state_in(data, kind, &id);
            for f in t.reserves.iter().filter(|f| t.holds(f, state)) {
                if let Some(v) = record.str_at(&[f.as_str()]).map(|v| v.trim().to_lowercase()).filter(|v| !v.is_empty()) {
                    if mine.insert(v.clone()) && !seen.insert(("reservation".to_string(), String::new(), v)) {
                        return Err(format!("two `{kind}` records share one value across {}, which share one reservation", t.reserves.join(", ")));
                    }
                }
            }
            if let Some((a, b)) = &t.ends {
                for end in [a, b] {
                    if record.str_at(&[end.as_str()]).is_none_or(|e| table_in(data, end).get(e).is_none()) {
                        return Err(format!("the `{kind}` link {id} names a `{end}` that does not exist"));
                    }
                }
                // one to many: each record at the `to` end has one link; one to one: so does each
                // record at the `from` end
                let single: &[&String] = match t.cardinality.as_deref() {
                    Some("one_to_one") => &[a, b],
                    Some("one_to_many") => &[b],
                    _ => &[],
                };
                for end in single {
                    if !seen.insert((format!("link end {end}"), String::new(), record.str_at(&[end.as_str()]).unwrap_or("").to_string())) {
                        return Err(format!("a `{end}` holds two `{kind}` links, and the link is {}", t.cardinality.as_deref().unwrap_or("")));
                    }
                }
            }
            if !t.identity.is_empty() {
                let owner = t.owner.as_ref().and_then(|o| record.str_at(&[o.as_str()])).unwrap_or("").to_string();
                let key: Vec<String> = t.identity.iter().map(|f| same(&as_text(record.get(f)), t.loose)).collect();
                if !seen.insert(("identity".to_string(), owner, key.join("\u{0}"))) {
                    return Err(format!("two `{kind}` records share one identity, {}{}", t.identity.join(", "),
                                       if t.loose { ", ignoring case and repeated spaces" } else { "" }));
                }
            }
            for (field, within) in t.unique.iter().filter(|(f, _)| t.holds(f, state)) {
                let owner = match (within.as_str(), &t.owner) {
                    ("owner", Some(o)) => record.str_at(&[o.as_str()]).unwrap_or("").to_string(),
                    _ => String::new(),
                };
                if let Some(v) = record.get(field) {
                    // text compares as a state operation compares it: ignoring letter case and the
                    // spaces at either end; an empty text holds no value
                    let value = match v {
                        Value::Str(t) if t.trim().is_empty() => continue,
                        Value::Str(t) => t.trim().to_lowercase(),
                        _ => String::from_utf8_lossy(&canonical_value(v).map_err(|e| e.0)?).into_owned(),
                    };
                    if !seen.insert((field.clone(), owner, value)) {
                        return Err(format!("two `{kind}` records share one `{field}`, which must be unique within the {within}"));
                    }
                }
            }
        }
    }
    Ok(())
}

/// The parts whose entries merge one by one: two runs that touch other entries both commit.
const KEYED: [&str; 2] = ["next", "requests"];

/// `mine`, a run's store, placed on `current`, the store another run committed since `opened`. None
/// when something the run read or changed has moved (design 3b §7.1):
///
/// - a record it read or changed, or any record of a type it read whole;
/// - an entry of a keyed part it read or changed: a counter, or a request identity's binding;
/// - the trail, when it read it, or any other part it read or changed.
///
/// Otherwise its changed records and entries replace the current ones, its new trail entries follow
/// the current trail, and the parts it changed replace the current ones. `owed` names the execution
/// record of the store's last commit, so the run's own replaces it.
fn merge(opened: &Value, mine: &Value, current: &Value, reads: &Reads) -> Option<Value> {
    let part = |v: &Value, k: &str| map(v).get(k).cloned();
    let at = |v: &Value, p: &str, t: &str, id: &str| v.at(&[p, t, id]).cloned();
    let kinds = |v: &Value, p: &str| map(&part(v, p).unwrap_or(Value::Map(Map::default()))).0.into_iter().map(|(k, _)| k).collect::<BTreeSet<_>>();
    // the records it changed, by type and identifier
    let mut changed = BTreeSet::new();
    for p in ["records", "envelopes"] {
        for t in kinds(opened, p).union(&kinds(mine, p)) {
            let ids = |v: &Value| map(&v.at(&[p, t.as_str()]).cloned().unwrap_or(Value::Map(Map::default()))).0.into_iter().map(|(k, _)| k).collect::<BTreeSet<_>>();
            for id in ids(opened).union(&ids(mine)) {
                if at(opened, p, t, id) != at(mine, p, t, id) {
                    changed.insert((t.clone(), id.clone()));
                }
            }
        }
    }
    for (t, id) in reads.records.iter().chain(changed.iter()) {
        if ["records", "envelopes"].iter().any(|p| at(opened, p, t, id) != at(current, p, t, id)) {
            return None;
        }
    }
    let whole = |v: &Value, p: &str, t: &str| v.at(&[p, t]).cloned();
    for t in &reads.types {
        if ["records", "envelopes"].iter().any(|p| whole(opened, p, t) != whole(current, p, t)) {
            return None;
        }
    }
    if reads.every_type && ["records", "envelopes"].iter().any(|p| part(opened, p) != part(current, p)) {
        return None;
    }
    // the records whose field holds a value it looked up, with their envelopes
    for (t, f, v, loose) in &reads.values {
        let holding = |store: &Value| -> Vec<(String, Value, Option<Value>)> {
            table_in(store, t).0.into_iter().filter(|(_, r)| r.str_at(&[f.as_str()]).is_some_and(|x| if *loose { x.trim().to_lowercase() == *v } else { x == v }))
                .map(|(id, r)| { let e = store.at(&["envelopes", t.as_str(), id.as_str()]).cloned(); (id, r, e) }).collect()
        };
        if format!("{:?}", holding(opened)) != format!("{:?}", holding(current)) {
            return None;
        }
    }
    // the keyed parts, entry by entry, unless the run read the part whole
    let entry = |v: &Value, p: &str, k: &str| v.at(&[p, k]).cloned();
    let mut keyed_changes = Vec::new();
    for p in KEYED {
        if reads.parts.contains(p) && part(opened, p) != part(current, p) {
            return None;
        }
        let keys = |v: &Value| map(&part(v, p).unwrap_or(Value::Map(Map::default()))).0.into_iter().map(|(k, _)| k).collect::<BTreeSet<_>>();
        let touched: BTreeSet<String> = keys(opened).union(&keys(mine)).filter(|k| entry(opened, p, k) != entry(mine, p, k)).cloned().collect();
        let read: BTreeSet<String> = reads.keys.iter().filter(|(q, _)| q == p).map(|(_, k)| k.clone()).collect();
        for k in touched.union(&read) {
            if entry(opened, p, k) != entry(current, p, k) {
                return None;
            }
        }
        for k in touched {
            keyed_changes.push((p, k));
        }
    }
    // the trail, then every other part as a whole
    if reads.parts.contains("log") && part(opened, "log") != part(current, "log") {
        return None;
    }
    let tops: BTreeSet<String> = [opened, mine, current].iter().flat_map(|v| map(v).0.into_iter().map(|(k, _)| k)).collect();
    let plain: Vec<String> = tops.into_iter().filter(|k| !["records", "envelopes", "log", "sequence", "owed"].contains(&k.as_str()) && !KEYED.contains(&k.as_str())).collect();
    for p in &plain {
        let moved = part(opened, p) != part(current, p);
        if moved && (reads.parts.contains(p) || part(opened, p) != part(mine, p)) {
            return None;
        }
    }
    // nothing it depends on moved: its changes go on top of the current store
    let mut out = map(current);
    let set_in = |out: &mut Map, path: [&str; 3], v: Option<Value>| {
        let mut top = map(out.get(path[0]).unwrap_or(&Value::Map(Map::default())));
        let mut table = map(top.get(path[1]).unwrap_or(&Value::Map(Map::default())));
        match v {
            Some(v) => table.insert(path[2].into(), v),
            None => table.0.retain(|(k, _)| k != path[2]),
        }
        table.0.sort_by(|x, y| x.0.cmp(&y.0));
        top.insert(path[1].into(), Value::Map(table));
        top.0.sort_by(|x, y| x.0.cmp(&y.0));
        out.insert(path[0].into(), Value::Map(top));
    };
    for (t, id) in &changed {
        for p in ["records", "envelopes"] {
            if at(opened, p, t, id) != at(mine, p, t, id) {
                set_in(&mut out, [p, t, id], at(mine, p, t, id));
            }
        }
    }
    // a type the run created keeps its table, even an empty one
    for p in ["records", "envelopes"] {
        for t in kinds(mine, p).difference(&kinds(current, p)) {
            if whole(current, p, t).is_none() {
                let mut top = map(out.get(p).unwrap_or(&Value::Map(Map::default())));
                if top.get(t).is_none() {
                    top.insert(t.clone(), Value::Map(Map::default()));
                    top.0.sort_by(|x, y| x.0.cmp(&y.0));
                    out.insert(p.into(), Value::Map(top));
                }
            }
        }
    }
    for (p, k) in keyed_changes {
        let mut entries = map(out.get(p).unwrap_or(&Value::Map(Map::default())));
        match entry(mine, p, &k) {
            Some(v) => entries.insert(k.clone(), v),
            None => entries.0.retain(|(x, _)| x != &k),
        }
        entries.0.sort_by(|x, y| x.0.cmp(&y.0));
        out.insert(p.into(), Value::Map(entries));
    }
    let trail = |v: &Value| part(v, "log").map(|l| l.list().to_vec()).unwrap_or_default();
    let (before, after) = (trail(opened), trail(mine));
    if after.len() > before.len() {
        let mut all = trail(current);
        all.extend(after[before.len()..].iter().cloned());
        out.insert("log".into(), Value::List(all));
    }
    if part(opened, "owed") != part(mine, "owed") {
        match part(mine, "owed") {
            Some(v) => out.insert("owed".into(), v),
            None => out.0.retain(|(k, _)| k != "owed"),
        }
    }
    for p in &plain {
        if part(opened, p) != part(mine, p) {
            match part(mine, p) {
                Some(v) => out.insert(p.clone(), v),
                None => out.0.retain(|(k, _)| k != p),
            }
        }
    }
    out.0.sort_by(|x, y| x.0.cmp(&y.0));
    Some(Value::Map(out))
}

/// The store's tables in its SQLite databases. Each value stays in canonical form, so a database
/// read back from its tables has the bytes it was written with.
///
/// Every database has the same tables: `objects`, `object_types` and `unique_values` for the
/// records and envelopes of its types, `trail` for its trail by position, `parts` for every other
/// part, and `commits`. A commit opens the first database it writes and attaches each other one it
/// writes or reads, so one transaction writes them all, or none.
mod sql {
    use super::DOMAIN;
    use pgc_ri2_snapshot_format::{canonical_value, from_canonical, Map, Value};
    use rusqlite::{params, Connection, OptionalExtension, Transaction};
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::{Path, PathBuf};

    pub const DOMAIN_DB: &str = "domain.db";
    /// The parts kept row by row: records and envelopes by type and identifier, and the trail by
    /// position. Every other part of the store is one row of `parts`.
    const BY_TYPE: [&str; 2] = ["envelopes", "records"];
    const TRAIL: &str = "log";

    /// The layout these tables follow. A database of another layout holds a store from an earlier
    /// runtime, and the runtime refuses it.
    const LAYOUT: i64 = 5;

    const TABLES: &str = "
        CREATE TABLE IF NOT EXISTS {s}.objects (part TEXT NOT NULL, type TEXT NOT NULL, id TEXT NOT NULL, value TEXT NOT NULL, owner TEXT, PRIMARY KEY (part, type, id));
        CREATE INDEX IF NOT EXISTS {s}.objects_by_owner ON objects (type, owner);
        CREATE TABLE IF NOT EXISTS {s}.object_types (part TEXT NOT NULL, type TEXT NOT NULL, PRIMARY KEY (part, type));
        CREATE TABLE IF NOT EXISTS {s}.unique_values (type TEXT NOT NULL, field TEXT NOT NULL, within TEXT NOT NULL, value TEXT NOT NULL, id TEXT NOT NULL, PRIMARY KEY (type, field, within, value));
        CREATE TABLE IF NOT EXISTS {s}.trail (position INTEGER PRIMARY KEY, entry TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS {s}.parts (key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE IF NOT EXISTS {s}.commits (sequence INTEGER PRIMARY KEY, before TEXT NOT NULL, after TEXT NOT NULL);
        PRAGMA {s}.user_version = 5;";

    pub fn err(db: &Path, e: rusqlite::Error) -> String {
        format!("{}: {e}", db.display())
    }

    /// The database of a place, beside the store's `domain.db`.
    pub fn file(path: &Path, place: &str) -> PathBuf {
        if place == DOMAIN { path.with_file_name(DOMAIN_DB) } else { path.with_file_name(format!("{place}.db")) }
    }

    /// Open a database, waiting a bounded time for another connection's lock. Opening writes nothing.
    fn connect(db: &Path) -> Result<Connection, String> {
        let conn = Connection::open(db).map_err(|e| err(db, e))?;
        conn.busy_timeout(std::time::Duration::from_secs(10)).map_err(|e| err(db, e))?;
        Ok(conn)
    }

    /// The first place's database, with each other place's attached, and the schema of each.
    pub fn connect_all(path: &Path, places: &[String]) -> Result<(Connection, BTreeMap<String, String>), String> {
        let first = places.first().ok_or("a commit names no database")?;
        let conn = connect(&file(path, first))?;
        let mut schemas = BTreeMap::from([(first.clone(), "main".to_string())]);
        for place in &places[1..] {
            let (f, s) = (file(path, place), format!("place_{place}"));
            conn.execute("ATTACH DATABASE ?1 AS ?2", params![f.to_string_lossy(), s]).map_err(|e| err(&f, e))?;
            schemas.insert(place.clone(), s);
        }
        Ok((conn, schemas))
    }

    /// The layout of a database: an error for one an earlier runtime wrote. A database no commit has
    /// written yet passes when `fresh` allows it.
    pub fn layout(conn: &Connection, s: &str, db: &Path, fresh: bool) -> Result<(), String> {
        let v: i64 = conn.query_row(&format!("PRAGMA {s}.user_version"), [], |r| r.get(0)).map_err(|e| err(db, e))?;
        if v == LAYOUT || (v == 0 && fresh) {
            return Ok(());
        }
        Err(format!("{} holds a store from an earlier runtime, of layout {v}: start the data folder again, with testdrive.sh --fresh or conform.sh --clean", db.display()))
    }

    /// Make the tables, where they do not exist yet.
    pub fn tables(tx: &Transaction, s: &str, db: &Path) -> Result<(), String> {
        tx.execute_batch(&TABLES.replace("{s}", s)).map_err(|e| err(db, e))
    }

    fn text(v: &Value) -> Result<String, String> {
        String::from_utf8(canonical_value(v).map_err(|e| e.0)?).map_err(|e| e.to_string())
    }

    fn value(db: &Path, s: &str) -> Result<Value, String> {
        from_canonical(s.as_bytes()).map_err(|e| format!("{}: {}", db.display(), e.0))
    }

    /// The digest the last commit recorded, or none for a database that holds no commit.
    pub fn last_commit(tx: &Transaction, s: &str, db: &Path) -> Result<Option<String>, String> {
        tx.query_row(&format!("SELECT after FROM {s}.commits ORDER BY sequence DESC LIMIT 1"), [], |r| r.get(0)).optional().map_err(|e| err(db, e))
    }

    /// Replace a database's rows with `part`, its part of the store, and record the commit from
    /// `before` to `after`. `types` gives each record type's index rules.
    pub fn save(tx: &Transaction, s: &str, db: &Path, part: &Value, types: &Value, before: &str, after: &str) -> Result<(), String> {
        let e = |x| err(db, x);
        tx.execute_batch(&format!("DELETE FROM {s}.objects; DELETE FROM {s}.object_types; DELETE FROM {s}.unique_values; DELETE FROM {s}.trail; DELETE FROM {s}.parts;")).map_err(e)?;
        let top = part.as_map().ok_or("the store is not a mapping")?;
        for (key, v) in &top.0 {
            let rows = BY_TYPE.contains(&key.as_str()) && v.as_map().is_some_and(|m| m.0.iter().all(|(_, t)| t.as_map().is_some()));
            if rows {
                for (kind, ids) in &v.as_map().unwrap().0 {
                    tx.execute(&format!("INSERT INTO {s}.object_types (part, type) VALUES (?1, ?2)"), params![key, kind]).map_err(e)?;
                    let rules = types.at(&[kind.as_str(), "indexes"]).cloned().unwrap_or(Value::Map(Map::default()));
                    let owner_field = rules.str_at(&["owner"]).filter(|_| key == "records");
                    for (id, r) in &ids.as_map().unwrap().0 {
                        let owner = owner_field.and_then(|f| r.str_at(&[f]));
                        tx.execute(&format!("INSERT INTO {s}.objects (part, type, id, value, owner) VALUES (?1, ?2, ?3, ?4, ?5)"), params![key, kind, id, text(r)?, owner]).map_err(e)?;
                        if key == "records" {
                            index(tx, db, s, kind, id, r, &rules, super::state_in(part, kind, id))?;
                        }
                    }
                }
                tx.execute(&format!("INSERT INTO {s}.parts (key, value) VALUES (?1, NULL)"), params![key]).map_err(e)?;
            } else if key == TRAIL && matches!(v, Value::List(_)) {
                if let Value::List(entries) = v {
                    for (n, entry) in entries.iter().enumerate() {
                        tx.execute(&format!("INSERT INTO {s}.trail (position, entry) VALUES (?1, ?2)"), params![n as i64, text(entry)?]).map_err(e)?;
                    }
                }
                tx.execute(&format!("INSERT INTO {s}.parts (key, value) VALUES (?1, NULL)"), params![key]).map_err(e)?;
            } else {
                tx.execute(&format!("INSERT INTO {s}.parts (key, value) VALUES (?1, ?2)"), params![key, text(v)?]).map_err(e)?;
            }
        }
        let sequence: i64 = tx.query_row(&format!("SELECT COALESCE(MAX(sequence), 0) + 1 FROM {s}.commits"), [], |r| r.get(0)).map_err(e)?;
        tx.execute(&format!("INSERT INTO {s}.commits (sequence, before, after) VALUES (?1, ?2, ?3)"), params![sequence, before, after]).map_err(e)?;
        Ok(())
    }

    /// The value a unique field holds, as the rules compare it: text ignoring letter case and the
    /// spaces at either end, and none for an empty text.
    fn compared(v: &Value) -> Result<Option<String>, String> {
        Ok(match v {
            Value::Str(t) if t.trim().is_empty() => None,
            Value::Str(t) => Some(t.trim().to_lowercase()),
            other => Some(text(other)?),
        })
    }

    /// The index rows of one record: one per unique field it holds, within its owner or the service,
    /// and one per value its reservation fields hold. Their keys make the database refuse a commit
    /// in which two records share a value the rules keep unique.
    /// A record in a state that has freed a field's value gets no row for it.
    #[allow(clippy::too_many_arguments)]
    fn index(tx: &Transaction, db: &Path, s: &str, kind: &str, id: &str, record: &Value, rules: &Value, state: Option<&str>) -> Result<(), String> {
        let frees = |field: &str| rules.get("unique").map(Value::list).unwrap_or(&[]).iter()
            .filter(|u| u.str_at(&["field"]) == Some(field)).filter_map(|u| u.get("held_in"))
            .any(|held| state.is_some_and(|at| !held.list().iter().any(|h| h.as_str() == Some(at))));
        let mut rows: Vec<(String, String, String)> = Vec::new();
        for u in rules.get("unique").map(Value::list).unwrap_or(&[]) {
            let (Some(field), Some(within)) = (u.str_at(&["field"]), u.str_at(&["within"])) else { continue };
            if frees(field) {
                continue;
            }
            let Some(value) = record.get(field).map(compared).transpose()?.flatten() else { continue };
            let scope = match (within, rules.str_at(&["owner"])) {
                ("owner", Some(o)) => record.str_at(&[o]).unwrap_or("").to_string(),
                _ => String::new(),
            };
            rows.push((field.to_string(), scope, value));
        }
        let mut reserved = BTreeSet::new();
        for f in rules.get("reserves").map(Value::list).unwrap_or(&[]).iter().filter_map(Value::as_str).filter(|f| !frees(f)) {
            if let Some(value) = record.get(f).map(compared).transpose()?.flatten() {
                if reserved.insert(value.clone()) {
                    rows.push(("reservation".into(), String::new(), value));
                }
            }
        }
        for (field, within, value) in rows {
            tx.execute(&format!("INSERT INTO {s}.unique_values (type, field, within, value, id) VALUES (?1, ?2, ?3, ?4, ?5)"), params![kind, field, within, value, id])
                .map_err(|x| match x.sqlite_error_code() {
                    Some(rusqlite::ErrorCode::ConstraintViolation) => format!("{}: two `{kind}` records share one `{field}`, which the database keeps unique", db.display()),
                    _ => err(db, x),
                })?;
        }
        Ok(())
    }

    /// The part of the store one database holds, and the digest its last commit recorded, read in
    /// one transaction.
    pub fn read_one(db: &Path) -> Result<(Value, Option<String>), String> {
        let mut conn = connect(db)?;
        layout(&conn, "main", db, false)?;
        let tx = conn.transaction().map_err(|e| err(db, e))?;
        let data = load(&tx, "main", db)?;
        let last = last_commit(&tx, "main", db)?;
        tx.commit().map_err(|e| err(db, e))?;
        Ok((data, last))
    }

    /// The part of the store a database's rows hold, in the shape it was saved from.
    pub fn load(tx: &Transaction, s: &str, db: &Path) -> Result<Value, String> {
        let e = |x| err(db, x);
        let mut top = Map::default();
        let mut stmt = tx.prepare(&format!("SELECT key, value FROM {s}.parts ORDER BY key")).map_err(e)?;
        let parts: Vec<(String, Option<String>)> = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).map_err(e)?.collect::<Result<_, _>>().map_err(e)?;
        for (key, v) in parts {
            let part = match v {
                Some(x) => value(db, &x)?,
                None if key == TRAIL => {
                    let mut stmt = tx.prepare(&format!("SELECT entry FROM {s}.trail ORDER BY position")).map_err(e)?;
                    let rows: Vec<String> = stmt.query_map([], |r| r.get(0)).map_err(e)?.collect::<Result<_, _>>().map_err(e)?;
                    Value::List(rows.iter().map(|x| value(db, x)).collect::<Result<_, _>>()?)
                }
                None => {
                    let mut stmt = tx.prepare(&format!("SELECT type FROM {s}.object_types WHERE part = ?1 ORDER BY type")).map_err(e)?;
                    let kinds: Vec<String> = stmt.query_map(params![key], |r| r.get(0)).map_err(e)?.collect::<Result<_, _>>().map_err(e)?;
                    let mut by_type = Map::default();
                    for kind in kinds {
                        let mut stmt = tx.prepare(&format!("SELECT id, value FROM {s}.objects WHERE part = ?1 AND type = ?2 ORDER BY id")).map_err(e)?;
                        let rows: Vec<(String, String)> = stmt.query_map(params![key, kind], |r| Ok((r.get(0)?, r.get(1)?))).map_err(e)?.collect::<Result<_, _>>().map_err(e)?;
                        let mut ids = Map::default();
                        for (id, x) in rows {
                            ids.0.push((id, value(db, &x)?));
                        }
                        by_type.0.push((kind, Value::Map(ids)));
                    }
                    Value::Map(by_type)
                }
            };
            top.0.push((key, part));
        }
        Ok(Value::Map(top))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pgc-ri2-records-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("domain.db")
    }

    fn call(store: &mut RecordStore, cmd: &str) -> String {
        String::from_utf8(store.call(cmd.as_bytes()).unwrap()).unwrap()
    }

    const ADD_ANN: &str = r#"{"op":"create","record":{"account":"1","name":"Ann"},"type":"contact"}"#;
    const ADD_BOB: &str = r#"{"op":"create","record":{"account":"1","name":"Bob"},"type":"contact"}"#;

    #[test]
    fn a_commit_is_whole() {
        let path = tmp("whole");
        let mut s = RecordStore::open(path.clone()).unwrap();
        assert_eq!(call(&mut s, ADD_ANN), r#"{"outcome":"created","outputs":{"id":"1"}}"#);
        assert_eq!(call(&mut s, ADD_BOB), r#"{"outcome":"created","outputs":{"id":"2"}}"#);
        s.commit().unwrap();
        let mut again = RecordStore::open(path).unwrap();
        assert!(call(&mut again, r#"{"op":"list","type":"contact","where":{"account":"1"}}"#).contains(r#""id":"2""#));
    }

    #[test]
    fn a_run_that_never_commits_changes_nothing() {
        let path = tmp("absent");
        let mut s = RecordStore::open(path.clone()).unwrap();
        call(&mut s, ADD_ANN);
        s.commit().unwrap();
        let before = std::fs::read(&path).unwrap();
        let mut run = RecordStore::open(path.clone()).unwrap();
        call(&mut run, ADD_BOB);
        call(&mut run, r#"{"id":"1","op":"remove","type":"contact"}"#);
        drop(run);
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn a_commit_interrupted_before_the_rename_leaves_the_store_as_it_was() {
        let path = tmp("interrupted");
        let mut s = RecordStore::open(path.clone()).unwrap();
        call(&mut s, ADD_ANN);
        s.commit().unwrap();
        let before = std::fs::read(&path).unwrap();
        std::fs::write(path.with_extension("next"), b"{\"half\":").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let mut reopened = RecordStore::open(path.clone()).unwrap();
        assert!(call(&mut reopened, r#"{"id":"1","op":"read","type":"contact"}"#).starts_with(r#"{"outcome":"found""#));
    }

    #[test]
    fn a_replay_assigns_the_same_identifiers_and_bytes() {
        let script = [ADD_ANN, ADD_BOB, r#"{"id":"1","op":"remove","type":"contact"}"#, ADD_ANN];
        let mut results = Vec::new();
        for name in ["first", "replay"] {
            let path = tmp(name);
            let mut s = RecordStore::open(path.clone()).unwrap();
            let replies: Vec<String> = script.iter().map(|c| call(&mut s, c)).collect();
            s.commit().unwrap();
            results.push((replies, canonical_value(&RecordStore::open(path.clone()).unwrap().data).unwrap()));
        }
        assert_eq!(results[0], results[1]);
        assert_eq!(results[0].0[3], r#"{"outcome":"created","outputs":{"id":"3"}}"#, "a removed identifier is never reused");
    }

    #[test]
    fn a_link_is_named_by_its_ends_and_created_once() {
        let mut s = RecordStore::open(tmp("link")).unwrap();
        let link = r#"{"id":"1/2","op":"create","record":{"contact":"1","group":"2"},"type":"group_membership"}"#;
        assert_eq!(call(&mut s, link), r#"{"outcome":"created","outputs":{"id":"1/2"}}"#);
        assert_eq!(call(&mut s, link), r#"{"outcome":"exists","outputs":{"id":"1/2"}}"#);
    }

    #[test]
    fn erase_drops_fields_and_keeps_the_rest() {
        let path = tmp("erase");
        let mut s = RecordStore::open(path).unwrap();
        call(&mut s, r#"{"op":"create","record":{"email":"a@b","name":"Ann"},"type":"contact"}"#);
        assert_eq!(call(&mut s, r#"{"fields":["email"],"id":"1","op":"erase","type":"contact"}"#), r#"{"outcome":"erased","outputs":{"record":{"name":"Ann"}}}"#);
        assert_eq!(call(&mut s, r#"{"fields":["email"],"id":"9","op":"erase","type":"contact"}"#), r#"{"outcome":"not_found","outputs":{}}"#);
    }

    #[test]
    fn update_and_remove_report_an_unknown_record() {
        let mut s = RecordStore::open(tmp("unknown")).unwrap();
        assert_eq!(call(&mut s, r#"{"id":"9","op":"update","record":{"name":"X"},"type":"contact"}"#), r#"{"outcome":"not_found","outputs":{}}"#);
        assert_eq!(call(&mut s, r#"{"id":"9","op":"remove","type":"contact"}"#), r#"{"outcome":"not_found","outputs":{}}"#);
        assert!(!s.staged(), "a command that changes nothing stages nothing");
    }

    #[test]
    fn a_malformed_command_is_an_error() {
        let mut s = RecordStore::open(tmp("malformed")).unwrap();
        assert!(s.call(br#"{"op":"drop","type":"contact"}"#).is_err());
        assert!(s.call(br#"{"op":"read"}"#).is_err());
        assert!(s.call(b"not json").is_err());
    }

    #[test]
    fn each_changed_record_carries_its_envelope() {
        let path = tmp("envelope");
        let mut s = RecordStore::open(path.clone()).unwrap();
        call(&mut s, r#"{"op":"create","record":{"name":"Ann"},"type":"contact"}"#);
        s.stamp("d::DBWF_ADD", "r1", "snap", |_| Some("active".into()));
        s.commit().unwrap();
        let env = |s: &RecordStore| map(&s.data).get("envelopes").and_then(|e| e.at(&["contact", "1"])).cloned();
        let e = env(&s).unwrap();
        assert_eq!(e.get("revision"), Some(&Value::Int(1)));
        assert_eq!(e.str_at(&["state"]), Some("active"));
        assert_eq!(e.str_at(&["written_by", "workflow"]), Some("d::DBWF_ADD"));
        assert_eq!(e.str_at(&["snapshot"]), Some("snap"));
        // an update that names no state keeps the one the envelope held, and counts a revision
        call(&mut s, r#"{"id":"1","op":"update","record":{"name":"Anne"},"type":"contact"}"#);
        s.stamp("d::DBWF_CHANGE", "r2", "snap", |_| None);
        s.commit().unwrap();
        let e = env(&s).unwrap();
        assert_eq!((e.get("revision"), e.str_at(&["state"]), e.str_at(&["written_by", "run"])), (Some(&Value::Int(2)), Some("active"), Some("r2")));
        // a component reads only the fields
        assert_eq!(call(&mut s, r#"{"id":"1","op":"read","type":"contact"}"#), r#"{"outcome":"found","outputs":{"record":{"name":"Anne"}}}"#);
        // a removed record's envelope goes with it
        call(&mut s, r#"{"id":"1","op":"remove","type":"contact"}"#);
        s.stamp("d::DBWF_REMOVE", "r3", "snap", |_| None);
        s.commit().unwrap();
        assert!(env(&s).is_none());
    }

    // ---------- the run's scope ----------

    fn types() -> HashMap<String, RecordType> {
        let t = |fields: &[&str], owner: Option<&str>, ends: Option<(&str, &str)>| RecordType {
            fields: fields.iter().map(|f| f.to_string()).collect(),
            owner: owner.map(String::from),
            ends: ends.map(|(a, b)| (a.to_string(), b.to_string())),
            required: fields.iter().map(|f| f.to_string()).collect(),
            unique: if fields.contains(&"contact_name") { vec![("contact_name".to_string(), "owner".to_string())] } else { vec![] },
            ..Default::default()
        };
        HashMap::from([
            ("account".to_string(), t(&["sign_in_name"], None, None)),
            ("contact".to_string(), t(&["account", "contact_name"], Some("account"), None)),
            ("group".to_string(), t(&["account", "group_name"], Some("account"), None)),
            ("group_membership".to_string(), t(&["contact", "group"], None, Some(("contact", "group")))),
        ])
    }

    /// Every change to every type, and every read.
    fn all() -> Grant {
        types().into_keys().flat_map(|k| ["create", "update", "remove", "read"].map(|c| (k.clone(), c))).collect()
    }

    fn granted(path: &PathBuf, caller: &str, grant: Grant) -> Scope {
        Scope::new(RecordStore::open(path.clone()).unwrap(), types(), Some(("account".into(), "sign_in_name".into())), caller, grant).unwrap()
    }

    fn scope(path: &PathBuf, caller: &str) -> Scope {
        granted(path, caller, all())
    }

    fn sc(s: &mut Scope, cmd: &str) -> Result<String, String> {
        s.call(cmd.as_bytes()).map(|b| String::from_utf8(b).unwrap())
    }

    /// ann signs in and adds Carol; bob signs in and adds Dave.
    fn two_people(name: &str) -> PathBuf {
        let path = tmp(name);
        for (who, contact) in [("ann", "Carol"), ("bob", "Dave")] {
            let mut s = scope(&path, who);
            sc(&mut s, r#"{"op":"create","record":{},"type":"account"}"#).unwrap();
            sc(&mut s, &format!(r#"{{"op":"create","record":{{"contact_name":"{contact}"}},"type":"contact"}}"#)).unwrap();
            s.store.commit().unwrap();
        }
        path
    }

    #[test]
    fn the_platform_writes_the_owner_and_the_sign_in_name() {
        let path = two_people("stamp");
        let s = RecordStore::open(path).unwrap();
        assert_eq!(s.get("account", "2").unwrap().str_at(&["sign_in_name"]), Some("bob"));
        assert_eq!(s.get("contact", "2").unwrap().str_at(&["account"]), Some("2"));
    }

    #[test]
    fn a_second_sign_in_reaches_the_same_account() {
        let path = two_people("again");
        let mut s = scope(&path, "ann");
        assert_eq!(s.account_id.as_deref(), Some("1"));
        assert_eq!(sc(&mut s, r#"{"op":"create","record":{},"type":"account"}"#).unwrap(), r#"{"outcome":"exists","outputs":{"id":"1"}}"#);
    }

    #[test]
    fn another_accounts_record_is_out_of_reach() {
        let mut s = scope(&two_people("reach"), "ann");
        assert_eq!(sc(&mut s, r#"{"id":"2","op":"read","type":"contact"}"#).unwrap(), r#"{"outcome":"not_found","outputs":{}}"#);
        assert_eq!(sc(&mut s, r#"{"id":"2","op":"remove","type":"contact"}"#).unwrap(), r#"{"outcome":"not_found","outputs":{}}"#);
        let listed = sc(&mut s, r#"{"op":"list","type":"contact","where":{}}"#).unwrap();
        assert!(listed.contains("Carol") && !listed.contains("Dave"));
        assert!(sc(&mut s, r#"{"id":"1/2","op":"create","record":{"contact":"2","group":"1"},"type":"group_membership"}"#).is_err());
    }

    #[test]
    fn a_module_writes_only_declared_fields_and_never_the_owner() {
        let mut s = scope(&two_people("fields"), "ann");
        assert!(sc(&mut s, r#"{"op":"create","record":{"contact_name":"X","phone":"1"},"type":"contact"}"#).is_err());
        assert!(sc(&mut s, r#"{"id":"1","op":"update","record":{"account":"2"},"type":"contact"}"#).is_err());
        assert!(sc(&mut s, r#"{"op":"create","record":{},"type":"invoice"}"#).is_err());
    }

    #[test]
    fn a_run_makes_only_the_changes_its_operation_declares() {
        let path = two_people("grant");
        let mut s = granted(&path, "ann", Grant::from([("contact".to_string(), "update"), ("contact".to_string(), "read")]));
        assert!(sc(&mut s, r#"{"id":"1","op":"update","record":{"contact_name":"Cara"},"type":"contact"}"#).unwrap().contains("updated"));
        let refused = sc(&mut s, r#"{"id":"1","op":"remove","type":"contact"}"#).unwrap_err();
        assert_eq!(refused, "the operation declares no remove of `contact`");
        assert!(sc(&mut s, r#"{"op":"create","record":{"group_name":"Work"},"type":"group"}"#).is_err());
        assert!(sc(&mut s, r#"{"id":"1/1","op":"create","record":{"contact":"1","group":"1"},"type":"group_membership"}"#).is_err());
    }

    #[test]
    fn an_operation_that_declares_no_change_only_reads() {
        let path = two_people("read");
        let mut s = granted(&path, "ann", Grant::from([("contact".to_string(), "read")]));
        assert!(sc(&mut s, r#"{"id":"1","op":"read","type":"contact"}"#).unwrap().contains("Carol"));
        assert!(sc(&mut s, r#"{"op":"list","type":"contact","where":{}}"#).unwrap().contains("Carol"));
        assert!(sc(&mut s, r#"{"id":"1","op":"update","record":{"contact_name":"Cara"},"type":"contact"}"#).is_err());
        assert!(sc(&mut s, r#"{"op":"create","record":{},"type":"account"}"#).is_err());
    }

    #[test]
    fn a_run_reads_only_the_types_its_operation_declares() {
        let path = two_people("reads");
        let mut s = granted(&path, "ann", Grant::from([("contact".to_string(), "read")]));
        assert_eq!(sc(&mut s, r#"{"op":"list","type":"group","where":{}}"#).unwrap_err(), "the operation declares no read of `group`");
        assert_eq!(sc(&mut s, r#"{"id":"1","op":"read","type":"group"}"#).unwrap_err(), "the operation declares no read of `group`");
    }

    #[test]
    fn the_check_finds_a_broken_rule_and_names_no_value() {
        let path = two_people("check");
        let mut s = scope(&path, "ann");
        assert_eq!(s.check(), Ok(()));
        sc(&mut s, r#"{"op":"create","record":{"contact_name":"Carol"},"type":"contact"}"#).unwrap();
        let e = s.check().unwrap_err();
        assert!(e.contains("contact_name") && !e.contains("Carol"));
        s.store.discard();
        sc(&mut s, r#"{"op":"create","record":{"group_name":"Work"},"type":"group"}"#).unwrap();
        sc(&mut s, r#"{"id":"1/1","op":"create","record":{"contact":"1","group":"1"},"type":"group_membership"}"#).unwrap();
        sc(&mut s, r#"{"id":"1","op":"remove","type":"group"}"#).unwrap();
        assert!(s.check().unwrap_err().contains("names a `group` that does not exist"));
    }

    #[test]
    fn the_database_refuses_two_records_that_share_a_unique_value() {
        let path = tmp("unique");
        let mut s = RecordStore::open(path.clone()).unwrap();
        let rules = Value::Map(Map(vec![
            ("indexes".into(), Value::Map(Map(vec![
                ("owner".into(), Value::Str("account".into())),
                ("unique".into(), Value::List(vec![Value::Map(Map(vec![("field".into(), Value::Str("name".into())), ("within".into(), Value::Str("service".into()))]))])),
            ]))),
            ("subdomain".into(), Value::Str("people".into())),
        ]));
        s.set_part("types", Map(vec![("contact".into(), rules)]));
        call(&mut s, ADD_ANN);
        s.commit().unwrap();
        // the owner column holds each record's owner, for its index
        let people = rusqlite::Connection::open(path.with_file_name("people.db")).unwrap();
        let owner: String = people.query_row("SELECT owner FROM objects WHERE part = 'records' AND type = 'contact'", [], |r| r.get(0)).unwrap();
        assert_eq!(owner, "1");
        drop(people);
        // a second Ann, past every check a run makes, still breaks the database's key
        call(&mut s, r#"{"op":"create","record":{"account":"2","name":" ANN "},"type":"contact"}"#);
        assert!(s.commit().unwrap_err().contains("share one `name`"));
        let mut reopened = RecordStore::open(path).unwrap();
        assert!(call(&mut reopened, r#"{"id":"2","op":"read","type":"contact"}"#).starts_with(r#"{"outcome":"not_found""#));
    }

    /// An order type whose `unit` is unique while the order is ordered or shipped, and an index that says so.
    fn order_store(name: &str) -> (PathBuf, HashMap<String, RecordType>) {
        let path = tmp(name);
        let mut s = RecordStore::open(path.clone()).unwrap();
        let held = Value::List(vec![Value::Str("ordered".into()), Value::Str("shipped".into())]);
        let unique = Value::Map(Map(vec![("field".into(), Value::Str("unit".into())), ("held_in".into(), held), ("within".into(), Value::Str("service".into()))]));
        s.set_part("types", Map(vec![("order".into(), Value::Map(Map(vec![
            ("indexes".into(), Value::Map(Map(vec![("unique".into(), Value::List(vec![unique]))]))),
            ("subdomain".into(), Value::Str("shop".into())),
        ])))]));
        s.stamp("d::DBWF_READY", "r0", "snap", |_| None);
        s.commit().unwrap();
        let order = RecordType { fields: vec!["unit".into()], required: vec!["unit".into()], unique: vec![("unit".into(), "service".into())],
            held_in: HashMap::from([("unit".to_string(), vec!["ordered".to_string(), "shipped".to_string()])]), ..Default::default() };
        (path, HashMap::from([("order".to_string(), order)]))
    }

    fn step(path: &std::path::Path, types: &HashMap<String, RecordType>, cmd: &str, to: &str) -> Result<(), String> {
        let grant = Grant::from([("order".to_string(), "create"), ("order".to_string(), "update"), ("order".to_string(), "read")]);
        let mut s = Scope::new(RecordStore::open(path.to_path_buf()).unwrap(), types.clone(), None, "ann", grant)?;
        sc(&mut s, cmd)?;
        s.store.stamp("d::DBWF_STEP", "r1", "snap", |_| Some(to.to_string()));
        s.check()?;
        s.store.commit().map(|_| ())
    }

    const ORDER_ONE: &str = r#"{"op":"create","record":{"unit":"7"},"type":"order"}"#;

    #[test]
    fn a_record_frees_its_unique_value_when_it_leaves_the_states_that_hold_it() {
        let (path, types) = order_store("frees");
        step(&path, &types, ORDER_ONE, "ordered").unwrap();
        // a second record that takes a held value is refused, by the rules and by the state operation's question
        assert!(step(&path, &types, ORDER_ONE, "ordered").unwrap_err().contains("share one `unit`"));
        let asks = || Scope::new(RecordStore::open(path.clone()).unwrap(), types.clone(), None, "ann", Grant::from([("order".to_string(), "read")])).unwrap().taken("order", "unit", "7", None);
        assert!(asks());
        // the first ends in a state that gives the value up: the record stays, and the value is free
        step(&path, &types, r#"{"id":"1","op":"update","record":{},"type":"order"}"#, "cancelled").unwrap();
        assert!(!asks());
        step(&path, &types, ORDER_ONE, "ordered").unwrap();
        let s = RecordStore::open(path.clone()).unwrap();
        assert_eq!(s.states("order"), [("1".to_string(), "cancelled".to_string()), ("2".to_string(), "ordered".to_string())]);
        // a final state that holds the value keeps it
        step(&path, &types, r#"{"id":"2","op":"update","record":{},"type":"order"}"#, "shipped").unwrap();
        assert!(asks());
        assert!(step(&path, &types, ORDER_ONE, "ordered").is_err());
    }

    #[test]
    fn a_record_that_takes_another_value_or_goes_frees_the_old_one() {
        let (path, types) = order_store("changes");
        step(&path, &types, ORDER_ONE, "ordered").unwrap();
        step(&path, &types, r#"{"id":"1","op":"update","record":{"unit":"8"},"type":"order"}"#, "ordered").unwrap();
        step(&path, &types, ORDER_ONE, "ordered").unwrap();
        assert!(step(&path, &types, r#"{"op":"create","record":{"unit":"8"},"type":"order"}"#, "ordered").is_err());
        let mut s = RecordStore::open(path.clone()).unwrap();
        call(&mut s, r#"{"id":"1","op":"remove","type":"order"}"#);
        s.stamp("d::DBWF_GO", "r2", "snap", |_| None);
        s.commit().unwrap();
        step(&path, &types, r#"{"op":"create","record":{"unit":"8"},"type":"order"}"#, "ordered").unwrap();
    }

    #[test]
    fn the_database_alone_refuses_two_live_records_and_allows_one_ended() {
        let (path, _) = order_store("index");
        let raw = |cmd: &str, to: &str| {
            let mut s = RecordStore::open(path.clone()).unwrap();
            call(&mut s, cmd);
            s.stamp("d::DBWF_RAW", "r1", "snap", |_| Some(to.to_string()));
            s.commit().map(|_| ())
        };
        raw(ORDER_ONE, "ordered").unwrap();
        assert!(raw(ORDER_ONE, "ordered").unwrap_err().contains("share one `unit`"));
        raw(r#"{"id":"1","op":"update","record":{},"type":"order"}"#, "cancelled").unwrap();
        raw(ORDER_ONE, "ordered").unwrap();
    }

    #[test]
    fn each_subdomain_keeps_its_records_in_its_own_database() {
        let path = tmp("subdomains");
        let mut s = RecordStore::open(path.clone()).unwrap();
        let placed = |word: &str| Value::Map(Map(vec![("subdomain".into(), Value::Str(word.into()))]));
        s.set_part("types", Map(vec![("contact".into(), placed("people"))]));
        call(&mut s, ADD_ANN);
        s.commit().unwrap();
        // the contact sits in the subdomain's database, and the domain's database keeps none of it
        let people = rusqlite::Connection::open(path.with_file_name("people.db")).unwrap();
        let held: i64 = people.query_row("SELECT COUNT(*) FROM objects WHERE type = 'contact'", [], |r| r.get(0)).unwrap();
        assert!(held > 0);
        let domain = rusqlite::Connection::open(path.with_file_name("domain.db")).unwrap();
        let left: i64 = domain.query_row("SELECT COUNT(*) FROM objects WHERE type = 'contact'", [], |r| r.get(0)).unwrap();
        assert_eq!(left, 0);
        // read back whole, the store holds the contact
        let mut reopened = RecordStore::open(path.clone()).unwrap();
        assert!(call(&mut reopened, r#"{"id":"1","op":"read","type":"contact"}"#).starts_with(r#"{"outcome":"found""#));
    }

    /// Each subdomain keeps its own trail and sequence, a run writes only its subdomain's database,
    /// and two runs in different subdomains both commit, neither losing to the other.
    #[test]
    fn a_run_writes_only_its_subdomain_s_database() {
        let path = tmp("places");
        let mut s = RecordStore::open(path.clone()).unwrap();
        let placed = |word: &str| Value::Map(Map(vec![("subdomain".into(), Value::Str(word.into()))]));
        s.set_part("types", Map(vec![("contact".into(), placed("people")), ("note".into(), placed("notes"))]));
        s.commit().unwrap();
        let commits = |word: &str| -> i64 {
            let db = path.with_file_name(format!("{word}.db"));
            if !db.exists() { return 0; }
            rusqlite::Connection::open(db).unwrap().query_row("SELECT COUNT(*) FROM commits", [], |r| r.get(0)).unwrap()
        };
        let (mut people, mut notes) = (RecordStore::open(path.clone()).unwrap(), RecordStore::open(path.clone()).unwrap());
        people.focus(Some("people"));
        notes.focus(Some("notes"));
        call(&mut people, ADD_ANN);
        people.append_log(Value::Map(Map(vec![("operation".into(), Value::Str("add".into()))])));
        call(&mut notes, r#"{"op":"create","record":{"text":"hello"},"type":"note"}"#);
        notes.append_log(Value::Map(Map(vec![("operation".into(), Value::Str("write".into()))])));
        assert!(people.commit_checked().unwrap());
        assert!(notes.commit_checked().unwrap(), "a commit in another subdomain moves nothing this run read");
        assert_eq!((commits("domain"), commits("people"), commits("notes")), (1, 1, 1));
        let mut again = RecordStore::open(path.clone()).unwrap();
        assert!(again.log().is_empty(), "the domain's own trail holds neither run's entry");
        again.focus(Some("people"));
        assert_eq!((again.log().len(), again.sequence()), (1, 1));
        again.focus(Some("notes"));
        assert_eq!((again.log().len(), again.sequence()), (1, 1));
        // an earlier layout's database is refused
        let notes_db = rusqlite::Connection::open(path.with_file_name("notes.db")).unwrap();
        notes_db.execute_batch("PRAGMA user_version = 4").unwrap();
        assert!(RecordStore::open(path).err().unwrap().contains("of layout 4"));
    }

    #[test]
    fn a_store_changed_outside_the_runtime_is_refused() {
        let path = two_people("guard");
        assert!(RecordStore::open(path.clone()).is_ok());
        let db = rusqlite::Connection::open(path.with_file_name("domain.db")).unwrap();
        db.execute("UPDATE objects SET value = replace(value, 'Carol', 'Mallory')", []).unwrap();
        drop(db);
        assert!(RecordStore::open(path.clone()).err().unwrap().contains("differs from its last commit"));
        // a folder from before the subdomain databases holds no store the runtime trusts
        std::fs::remove_file(path.with_file_name("domain.db")).unwrap();
        std::fs::write(path.with_file_name("records.json"), b"{}").unwrap();
        assert!(RecordStore::open(path.clone()).err().unwrap().contains("from before the subdomain databases"));
        // nor does one whose domain database went while a subdomain's stayed
        std::fs::remove_file(path.with_file_name("records.json")).unwrap();
        std::fs::write(path.with_file_name("people.db"), b"").unwrap();
        assert!(RecordStore::open(path).err().unwrap().contains("removed the domain's database"));
    }

    /// A commit that replaces a place's `owed` first hands what the last commit there owes to the
    /// runtime, which publishes it when the chain lacks it (SF-19).
    #[test]
    fn a_commit_first_publishes_what_the_last_commit_owes() {
        let path = tmp("owes");
        let owing = |run: &str| Map(vec![(run.into(), Value::Map(Map::default()))]);
        let mut s = RecordStore::open(path.clone()).unwrap();
        s.set_part("owed", owing("r1"));
        s.commit().unwrap();
        let handed = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let seen = handed.clone();
        let mut next = RecordStore::open(path.clone()).unwrap();
        next.on_owed(std::rc::Rc::new(move |place: &str, owed: &Map| {
            seen.borrow_mut().push(format!("{place}:{}", owed.keys().collect::<Vec<_>>().join(",")));
            Ok(())
        }));
        next.set_part("owed", owing("r2"));
        next.commit().unwrap();
        assert_eq!(*handed.borrow(), vec!["domain:r1".to_string()]);
    }

    // ---------- the revision check at commit ----------

    #[test]
    fn a_commit_after_another_runs_commit_writes_nothing() {
        let path = tmp("revision");
        let (mut first, mut second) = (RecordStore::open(path.clone()).unwrap(), RecordStore::open(path.clone()).unwrap());
        call(&mut first, ADD_ANN);
        call(&mut second, ADD_BOB);
        assert!(second.commit_checked().unwrap());
        // the first store opened before the second committed, so its commit loses
        assert!(!first.commit_checked().unwrap());
        assert_eq!(first.commit().unwrap_err(), LOST);
        let held = RecordStore::open(path.clone()).unwrap();
        assert_eq!(held.records_of("contact").0.len(), 1);
        // the lost commit let its lock go
        let free = std::fs::File::open(lock_of(&path, DOMAIN)).unwrap();
        assert!(free.try_lock().is_ok());
        drop(free);
        // a store opened after the commit commits on the new revision
        let mut third = RecordStore::open(path.clone()).unwrap();
        call(&mut third, ADD_ANN);
        assert!(third.commit_checked().unwrap());
    }

    #[test]
    fn a_held_lock_waits_and_then_refuses() {
        let path = tmp("lock");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        // another holder of the domain database's lock, as another process would hold it
        let holder = std::fs::File::create(lock_of(&path, DOMAIN)).unwrap();
        holder.lock().unwrap();
        let mut s = RecordStore::open(path.clone()).unwrap();
        call(&mut s, ADD_ANN);
        assert!(s.commit().unwrap_err().contains("stays held"));
        // the lock goes with its holder, and the lock file stays behind for the next taker
        drop(holder);
        assert!(s.commit_checked().unwrap());
    }

    // ---------- the request log ----------

    #[test]
    fn a_caller_reads_only_their_own_log_entries_newest_first() {
        let path = two_people("own-log");
        let mut s = scope(&path, "ann");
        for (account, operation) in [("1", "first"), ("2", "bob's"), ("1", "second")] {
            s.store.append_log(Value::Map(Map(vec![("account".into(), Value::Str(account.into())), ("operation".into(), Value::Str(operation.into()))])));
        }
        let listed = sc(&mut s, r#"{"op":"log"}"#).unwrap();
        assert_eq!(listed, r#"{"outcome":"listed","outputs":{"records":[{"account":"1","operation":"second"},{"account":"1","operation":"first"}]}}"#);
    }

    #[test]
    fn a_log_entry_commits_with_the_changes_and_a_discard_keeps_only_the_entry() {
        let path = tmp("log");
        let mut s = RecordStore::open(path.clone()).unwrap();
        call(&mut s, ADD_ANN);
        s.commit().unwrap();
        let mut run = RecordStore::open(path.clone()).unwrap();
        call(&mut run, ADD_BOB);
        call(&mut run, r#"{"id":"1","op":"remove","type":"contact"}"#);
        let named: Vec<String> = run.changes().iter().map(|c| format!("{} {} {}", c.str_at(&["change"]).unwrap(), c.str_at(&["type"]).unwrap(), c.str_at(&["id"]).unwrap())).collect();
        assert_eq!(named, vec!["removed contact 1", "created contact 2"]);
        run.discard();
        assert!(run.changes().is_empty(), "a discard drops every change");
        run.append_log(Value::Map(Map(vec![("outcome".into(), Value::Str("refused".into()))])));
        run.commit().unwrap();
        let again = RecordStore::open(path).unwrap();
        assert!(again.get("contact", "1").is_some() && again.get("contact", "2").is_none(), "the discarded changes never landed");
        assert_eq!(again.data.get("log").map(|l| l.list().len()), Some(1), "the entry landed alone");
    }

    /// A catalog with no accounts: a work identified by its title and author, compared ignoring case
    /// and repeated spaces, and a participant who holds at most one wallet.
    /// A store with an issued-handle type numbered within its names part, and an account type
    /// identified by a keyed address (D49, D50).
    fn handles(name: &str, secret: Option<Vec<u8>>) -> Scope {
        let types = HashMap::from([
            ("issued_handle".to_string(), RecordType {
                fields: vec!["names_part".into(), "number".into()], identity: vec!["names_part".into(), "number".into()],
                numbered: vec![("number".into(), vec!["names_part".into()])], ..Default::default()
            }),
            ("account".to_string(), RecordType { fields: vec!["first_name".into()], keyed: true, ..Default::default() }),
        ]);
        let grant = types.keys().flat_map(|k| ["create", "update", "remove"].map(|c| (k.clone(), c))).collect();
        let mut store = RecordStore::open(tmp(name)).unwrap();
        store.secret = secret;
        Scope::new(store, types, None, "kofi", grant).unwrap()
    }

    #[test]
    fn the_store_numbers_a_field_within_its_key() {
        let mut s = handles("numbered", None);
        for names in ["john.smith", "john.smith", "ayu", "john.smith"] {
            sc(&mut s, &format!(r#"{{"op":"create","record":{{"names_part":"{names}"}},"type":"issued_handle"}}"#)).unwrap();
        }
        let numbers: Vec<(String, i64)> = s.store.table("issued_handle").0.iter()
            .map(|(_, r)| (r.str_at(&["names_part"]).unwrap().to_string(), match r.get("number") { Some(Value::Int(n)) => *n, _ => 0 }))
            .collect();
        assert_eq!(numbers, vec![("john.smith".into(), 1), ("john.smith".into(), 2), ("ayu".into(), 1), ("john.smith".into(), 3)]);
        assert!(s.check().is_ok());
        let why = sc(&mut s, r#"{"op":"create","record":{"names_part":"ayu","number":7},"type":"issued_handle"}"#).unwrap_err();
        assert!(why.contains("only the store numbers"), "{why}");
    }

    #[test]
    fn the_store_assigns_a_keyed_address_and_needs_the_secret() {
        let secret = vec![3u8; 32];
        let mut s = handles("keyed", Some(secret.clone()));
        let out = sc(&mut s, r#"{"op":"create","record":{"first_name":"John"},"type":"account"}"#).unwrap();
        assert!(out.contains(&crate::address::keyed_address(&secret, "account", 1)), "{out}");
        let second = sc(&mut s, r#"{"op":"create","record":{"first_name":"Jane"},"type":"account"}"#).unwrap();
        assert!(second.contains(&crate::address::keyed_address(&secret, "account", 2)), "{second}");
        let mut none = handles("keyed_without", None);
        let why = sc(&mut none, r#"{"op":"create","record":{"first_name":"John"},"type":"account"}"#).unwrap_err();
        assert!(why.contains("secret is missing"), "{why}");
    }

    fn catalog(name: &str) -> Scope {
        let object = |fields: &[&str], identity: &[&str], loose: bool| RecordType {
            fields: fields.iter().map(|f| f.to_string()).collect(),
            identity: identity.iter().map(|f| f.to_string()).collect(),
            loose,
            ..Default::default()
        };
        let types = HashMap::from([
            ("work".to_string(), object(&["title", "author"], &["title", "author"], true)),
            ("participant".to_string(), object(&["name"], &[], false)),
            ("wallet".to_string(), object(&["address"], &["address"], false)),
            ("holds".to_string(), RecordType {
                fields: vec!["participant".into(), "wallet".into()], required: vec!["participant".into(), "wallet".into()],
                ends: Some(("participant".into(), "wallet".into())), cardinality: Some("one_to_one".into()), ..Default::default()
            }),
        ]);
        let grant = types.keys().flat_map(|k| ["create", "update", "remove"].map(|c| (k.clone(), c))).collect();
        Scope::new(RecordStore::open(tmp(name)).unwrap(), types, None, "kofi", grant).unwrap()
    }

    #[test]
    fn two_records_with_one_identity_never_commit() {
        let mut s = catalog("identity");
        sc(&mut s, r#"{"op":"create","record":{"author":"George Eliot","title":"Middlemarch"},"type":"work"}"#).unwrap();
        sc(&mut s, r#"{"op":"create","record":{"author":"Jane Austen","title":"Middlemarch"},"type":"work"}"#).unwrap();
        assert!(s.check().is_ok(), "a title alone is no identity");
        sc(&mut s, r#"{"op":"create","record":{"author":"george  eliot","title":" MIDDLEMARCH"},"type":"work"}"#).unwrap();
        let why = s.check().unwrap_err();
        assert!(why.contains("share one identity") && !why.contains("Eliot"), "{why}");
    }

    #[test]
    fn a_one_to_one_link_never_holds_twice() {
        let mut s = catalog("one_to_one");
        sc(&mut s, r#"{"op":"create","record":{"name":"Maya"},"type":"participant"}"#).unwrap();
        for a in ["7e5f", "2b5a"] {
            sc(&mut s, &format!(r#"{{"op":"create","record":{{"address":"{a}"}},"type":"wallet"}}"#)).unwrap();
        }
        sc(&mut s, r#"{"id":"1/1","op":"create","record":{"participant":"1","wallet":"1"},"type":"holds"}"#).unwrap();
        assert!(s.check().is_ok());
        sc(&mut s, r#"{"id":"1/2","op":"create","record":{"participant":"1","wallet":"2"},"type":"holds"}"#).unwrap();
        assert!(s.check().unwrap_err().contains("holds two `holds` links"));
    }
}
