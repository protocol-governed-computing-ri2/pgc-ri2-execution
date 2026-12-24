//! A domain's record store (M6, plan §2 B). SQLite databases beside `records.json` hold every
//! record the domain keeps, by type and identifier, with each value in canonical JSON: one database
//! per subdomain, `<subdomain>.db`, for its record types' records, and `domain.db` for the rest (see
//! [`sql`]). Read back whole, the store has this shape:
//!
//! `{"envelopes":{"<type>":{"<id>":{<envelope>}}},"listener":{...},"log":[...],"next":{"<type>":<n>},"records":{"<type>":{"<id>":{<fields>}}}}`
//!
//! After each commit the runtime writes that canonical form beside the database, as `records.json`.
//! The export is what readers open until each of them reads the database, and it holds the bytes
//! the store held before SQLite. The database stays the truth: like a view, an export that fails to
//! write leaves the commit in place, and the next commit writes it again.
//!
//! **Each stored record carries its record envelope** (design 3b §2.3), kept beside its
//! fields in `envelopes`: its `revision`, from 1, one more at each committed change; its lifecycle
//! `state`; `written_by`, the workflow and the run, by its interaction digest; and the `snapshot` the
//! run executed under. The runtime stamps the envelopes of a run's changes before it commits. A
//! component reaches only `records`, so it never sees an envelope.
//!
//! - **Every write is staged.** The store changes only its copy in memory until the runtime commits.
//! - **A commit is whole or absent.** It writes the store in one SQLite transaction. A run that never
//!   commits leaves the database as it was (SM-7a).
//! - **A commit takes the store's lock, checks the store's revision, and writes** (decision 8,
//!   design 3b §7.1). The lock is a file beside the store, `records.lock`, that one commit creates and
//!   removes, so the export and the views follow the commits in order. Under the lock, the commit
//!   compares the store's last commit with the store the run opened. When another run committed in
//!   between, the commit checks only what this run read or changed: each record, each record type it
//!   read whole, each record whose field holds a value it looked up, each counter and request binding,
//!   and each other part. When none moved, its changes go on top of the other run's, and the merged
//!   store must keep every declared rule. Otherwise the runtime runs the workflow again against the
//!   new revision ([`merge`]).
//! - **The last commit names the store's digest.** Each commit records, in the table `commits`, the
//!   digest of the store's canonical form before it and after it. The store opens only when the
//!   digest of what its tables hold is the one its last commit recorded, so a store changed outside
//!   the runtime is refused. A folder that holds `records.json` or `records.db` and no `domain.db`
//!   holds a store from before the subdomain databases, and the runtime refuses it.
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
use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;

/// What a run may do: each record type, with each of `create`, `update` and `remove` that its
/// operation's intent declares, and `read` for each type the intent reads or affects (M5).
pub type Grant = BTreeSet<(String, &'static str)>;

pub struct RecordStore {
    path: PathBuf,
    data: Value,
    /// The store as it was opened, so a run can discard its changes and name what it changed.
    opened: Value,
    /// The digest of the store's file as it was opened, or `none` when it did not exist.
    on_disk: String,
    staged: bool,
    /// The domain's secret, for a record type identified by a keyed address (D49). The runtime sets
    /// it from the platform's secrets folder; checks and run cases use the stand-in secret.
    pub secret: Option<Vec<u8>>,
    /// Each record an update reached since the store opened, as `(type, id)`: an update that moves
    /// only the record's state changes no field, and still changes the record.
    touched: Vec<(String, String)>,
    /// What the run read since the store opened, so a commit after another run's checks only that.
    reads: std::cell::RefCell<Reads>,
    /// The domain's declared rules, which a store merged onto another run's commit must keep. A
    /// [`Scope`] sets them.
    rules: Option<std::rc::Rc<dyn Fn(&Value) -> Result<(), String>>>,
}

/// What a run read: single records, whole record types, entries of a keyed part, and whole parts.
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

/// What a commit that lost the revision check says.
pub const LOST: &str = "another run committed first, so the store's revision changed";

/// The store's lock: a file one commit creates, and removes when it is done. A commit that finds
/// it waits, within a bound.
struct Lock(PathBuf);

impl Lock {
    fn take(path: PathBuf) -> Result<Lock, String> {
        for _ in 0..5000 {
            match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(_) => return Ok(Lock(path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => std::thread::sleep(std::time::Duration::from_millis(1)),
                Err(e) => return Err(format!("{}: {e}", path.display())),
            }
        }
        Err(format!("{} stays held, so the store cannot commit", path.display()))
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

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
    /// Open a domain's store. A store that does not exist yet starts empty. An error when the store
    /// differs from the digest its last commit recorded, or when its folder still holds a store from
    /// before SQLite.
    pub fn open(path: PathBuf) -> Result<RecordStore, String> {
        let db = path.with_file_name(sql::DOMAIN);
        if !db.exists() {
            if path.exists() || path.with_extension("db").exists() {
                return Err(format!("{} holds a store from before the subdomain databases, and no {}: start the data folder again, with testdrive.sh --fresh or conform.sh --clean",
                    path.parent().unwrap_or(&path).display(), db.display()));
            }
            let empty = Value::Map(Map(vec![("next".into(), Value::Map(Map::default())), ("records".into(), Value::Map(Map::default()))]));
            return Ok(RecordStore { path, opened: empty.clone(), data: empty, on_disk: "none".into(), staged: false, secret: None, touched: Vec::new(), reads: Default::default(), rules: None });
        }
        let (data, last) = sql::read(&path)?;
        let on_disk = digest(&canonical_value(&data).map_err(|e| e.0)?);
        if last.as_deref() != Some(on_disk.as_str()) {
            return Err(format!("{} differs from its last commit, so something outside the runtime changed it", db.display()));
        }
        Ok(RecordStore { path, opened: data.clone(), data, on_disk, staged: false, secret: None, touched: Vec::new(), reads: Default::default(), rules: None })
    }

    /// Start a store at `path` that holds `bytes`, as a check's starting state. It writes the
    /// database, its first commit and the export, as a commit would.
    pub fn begin(path: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
        let data = from_canonical(bytes).map_err(|e| format!("{}: {}", path.display(), e.0))?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let _ = std::fs::remove_file(path.with_file_name(sql::DOMAIN));
        for word in sql::subdomains(&data)? {
            let _ = std::fs::remove_file(path.with_file_name(format!("{word}.db")));
        }
        let (mut conn, db) = sql::attach_all(path, &data)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(|e| sql::err(&db, e))?;
        sql::tables(&tx, &db, &data)?;
        sql::save(&tx, &db, &data, "none", &digest(bytes))?;
        tx.commit().map_err(|e| sql::err(&db, e))?;
        export(path, bytes)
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

    /// [`commit`](Self::commit), under the store's lock. False when the store is no longer the one
    /// this store opened: another run committed first, so this commit writes nothing.
    pub fn commit_checked(&mut self) -> Result<bool, String> {
        self.commit_then(|_| Ok(())).map(|(won, _)| won)
    }

    /// [`commit_checked`](Self::commit_checked), then `after` over the committed store while the
    /// lock is still held, so what it publishes follows the store's commits in order. It gives
    /// whether the commit won, and what `after` refused, if anything. A refusal of `after` leaves
    /// the commit in place.
    pub fn commit_then(&mut self, published: impl FnOnce(&RecordStore) -> Result<(), String>) -> Result<(bool, Option<String>), String> {
        if !self.staged {
            return Ok((true, None));
        }
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let _lock = Lock::take(self.path.with_extension("lock"))?;
        // the domain's database, with each subdomain's attached, so one transaction writes them all
        let (mut conn, db) = sql::attach_all(&self.path, &self.data)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(|e| sql::err(&db, e))?;
        sql::tables(&tx, &db, &self.data)?;
        let now = sql::last_commit(&tx, &db)?.unwrap_or_else(|| "none".to_string());
        if now != self.on_disk {
            // another run committed since this one opened: this one commits only when nothing it
            // read or changed has moved, and then its changes go on top of the other's
            let current = sql::current(&tx, &db)?;
            match merge(&self.opened, &self.data, &current, &self.reads.borrow()) {
                // the merged store keeps every declared rule, or the run runs again on the current one
                Some(merged) if self.rules.as_ref().is_none_or(|rules| rules(&merged).is_ok()) => self.data = merged,
                _ => return Ok((false, None)),
            }
        }
        // each commit advances the store's sequence, which run identities derive from (H10)
        let mut data = map(&self.data);
        data.insert("sequence".into(), Value::Int(self.sequence() + 1));
        data.0.sort_by(|x, y| x.0.cmp(&y.0));
        self.data = Value::Map(data);
        let bytes = canonical_value(&self.data).map_err(|e| e.0)?;
        let after = digest(&bytes);
        sql::save(&tx, &db, &self.data, &self.on_disk, &after)?;
        tx.commit().map_err(|e| sql::err(&db, e))?;
        // the export is a view: one that fails to write leaves the commit, and the next commit writes it
        let unexported = export(&self.path, &bytes).err();
        self.on_disk = after;
        self.opened = self.data.clone();
        self.touched.clear();
        self.staged = false;
        *self.reads.borrow_mut() = Reads::default();
        let refused = [unexported, published(self).err()].into_iter().flatten().collect::<Vec<_>>();
        Ok((true, if refused.is_empty() { None } else { Some(refused.join("; ")) }))
    }

    /// Write the export again from the committed store, after a commit that could not write it.
    pub fn rewrite_export(&self) -> Result<(), String> {
        export(&self.path, &canonical_value(&self.opened).map_err(|e| e.0)?)
    }

    /// How many commits the store holds: 0 for a new store.
    pub fn sequence(&self) -> i64 {
        match map(&self.data).get("sequence") { Some(Value::Int(n)) => *n, _ => 0 }
    }

    /// The file that holds the store.
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// One named part of the store beside its records: `types`, the record types readiness
    /// established, or `requests`, each request identity the runtime bound.
    pub fn part(&self, key: &str) -> Map {
        self.reads.borrow_mut().parts.insert(key.into());
        map(&self.data).get(key).map(map).unwrap_or_default()
    }

    /// One entry of a keyed part, such as the binding of one request identity. A commit after
    /// another run's checks only the entries a run read or wrote.
    pub fn part_entry(&self, part: &str, key: &str) -> Option<Value> {
        self.reads.borrow_mut().keys.insert((part.into(), key.into()));
        map(&self.data).get(part).and_then(|p| p.get(key)).cloned()
    }

    /// Stage one entry of a keyed part.
    pub fn set_part_entry(&mut self, part: &str, key: &str, value: Value) {
        let mut data = map(&self.data);
        let mut entries = map(data.get(part).unwrap_or(&Value::Map(Map::default())));
        entries.insert(key.into(), value);
        entries.0.sort_by(|x, y| x.0.cmp(&y.0));
        data.insert(part.into(), Value::Map(entries));
        self.data = Value::Map(data);
        self.staged = true;
    }

    /// Note that the run read the store's trail, as the `log` command does.
    pub fn read_trail(&self) {
        self.reads.borrow_mut().parts.insert("log".into());
    }

    /// Stage one named part of the store. It commits with the store's other writes.
    pub fn set_part(&mut self, key: &str, part: Map) {
        let mut data = map(&self.data);
        data.insert(key.into(), Value::Map(part));
        self.data = Value::Map(data);
        self.staged = true;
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
        *self.reads.borrow_mut() = Reads::default();
    }

    /// Append one entry to the store's request log. It commits with the store's other writes.
    pub fn append_log(&mut self, entry: Value) {
        let mut data = map(&self.data);
        let mut log = data.get("log").and_then(|l| l.as_list().map(<[Value]>::to_vec)).unwrap_or_default();
        log.push(entry);
        data.insert("log".into(), Value::List(log));
        self.data = Value::Map(data);
        self.staged = true;
    }

    /// The store's request log, oldest first: the domain's activity trail, whose entries hold the
    /// events each run announced.
    pub fn log(&self) -> Vec<Value> {
        self.read_trail();
        map(&self.data).get("log").map(|l| l.list().to_vec()).unwrap_or_default()
    }

    /// The listener's own part of the store (design 3c §7): `cursors`, by workflow and
    /// partition; `deliveries`, one per attempt; `parked`, each with the events it holds; and `retry`,
    /// the events an operator released, by workflow, in order. A component never reaches it.
    pub fn listener(&self) -> Map {
        self.reads.borrow_mut().parts.insert("listener".into());
        map(&self.data).get("listener").map(map).unwrap_or_default()
    }

    /// Stage the listener's part. It commits with the store's other writes, so a run started by an
    /// event commits its records, its log entry, its delivery record and its cursor together.
    pub fn set_listener(&mut self, part: Map) {
        let mut data = map(&self.data);
        data.insert("listener".into(), Value::Map(part));
        self.data = Value::Map(data);
        self.staged = true;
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

    /// Take the next value of the store's counter for `kind`.
    fn count(&mut self, kind: &str) -> i64 {
        self.reads.borrow_mut().keys.insert(("next".into(), kind.into()));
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
    /// The fields whose values together identify a record, when the object type names them. No two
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
    /// the spaces at either end. A state workflow asks before it stages a create or an update, so a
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
        self.store.table_raw(kind).0.iter()
            .find(|(id, r)| Some(id.as_str()) != except && map(r).get(field).and_then(Value::as_str).is_some_and(|v| v.trim().to_lowercase() == want))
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
            for f in &t.reserves {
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
            for (field, within) in &t.unique {
                let owner = match (within.as_str(), &t.owner) {
                    ("owner", Some(o)) => record.str_at(&[o.as_str()]).unwrap_or("").to_string(),
                    _ => String::new(),
                };
                if let Some(v) = record.get(field) {
                    // text compares as a state workflow compares it: ignoring letter case and the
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

/// Write the store's export, `records.json`: the canonical form of the store, which readers and
/// views read until every reader opens the database. A new file beside it, renamed over it.
fn export(path: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    let next = path.with_extension("next");
    std::fs::write(&next, bytes).map_err(|e| e.to_string())?;
    std::fs::File::open(&next).and_then(|f| f.sync_all()).map_err(|e| e.to_string())?;
    std::fs::rename(&next, path).map_err(|e| e.to_string())
}

/// The store's tables in its SQLite databases. Each value stays in canonical form, so the store
/// read back from the tables has the bytes it was written with.
///
/// The domain's database, `domain.db`, holds the trail, the commits and every part of the store but
/// its records. Each subdomain's database, `<subdomain>.db`, holds the records and envelopes of the
/// types readiness placed in that subdomain. A commit attaches every subdomain's database to the
/// domain's, so one transaction writes them all, or none. A type that readiness never placed, as in
/// a check that builds a store by hand, keeps its records in the domain's database.
mod sql {
    use pgc_ri2_snapshot_format::{canonical_value, from_canonical, Map, Value};
    use rusqlite::{params, Connection, OptionalExtension, Transaction};
    use std::collections::BTreeSet;
    use std::path::Path;

    pub const DOMAIN: &str = "domain.db";
    /// The parts kept row by row: records and envelopes by type and identifier, and the trail by
    /// position. Every other part of the store is one row of `parts`.
    const BY_TYPE: [&str; 2] = ["envelopes", "records"];
    const TRAIL: &str = "log";

    /// The layout these tables follow. A database of another layout holds a store from an earlier
    /// runtime, and the runtime refuses it.
    const LAYOUT: i64 = 4;

    const OBJECTS: &str = "
        CREATE TABLE IF NOT EXISTS {s}.objects (part TEXT NOT NULL, type TEXT NOT NULL, id TEXT NOT NULL, value TEXT NOT NULL, owner TEXT, PRIMARY KEY (part, type, id));
        CREATE INDEX IF NOT EXISTS {s}.objects_by_owner ON objects (type, owner);
        CREATE TABLE IF NOT EXISTS {s}.object_types (part TEXT NOT NULL, type TEXT NOT NULL, PRIMARY KEY (part, type));
        CREATE TABLE IF NOT EXISTS {s}.unique_values (type TEXT NOT NULL, field TEXT NOT NULL, within TEXT NOT NULL, value TEXT NOT NULL, id TEXT NOT NULL, PRIMARY KEY (type, field, within, value));
        PRAGMA {s}.user_version = 4;";
    const DOMAIN_TABLES: &str = "
        CREATE TABLE IF NOT EXISTS main.trail (position INTEGER PRIMARY KEY, entry TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS main.parts (key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE IF NOT EXISTS main.commits (sequence INTEGER PRIMARY KEY, before TEXT NOT NULL, after TEXT NOT NULL);";

    pub fn err(db: &Path, e: rusqlite::Error) -> String {
        format!("{}: {e}", db.display())
    }

    /// Open a database, waiting a bounded time for another connection's lock. Opening writes nothing.
    fn connect(db: &Path) -> Result<Connection, String> {
        let conn = Connection::open(db).map_err(|e| err(db, e))?;
        conn.busy_timeout(std::time::Duration::from_secs(10)).map_err(|e| err(db, e))?;
        Ok(conn)
    }

    /// The schema a subdomain's database is attached as.
    fn schema(word: &str) -> String {
        format!("sub_{word}")
    }

    /// The subdomain readiness placed each type in, from the store's `types` part.
    fn routes(data: &Value) -> Result<Vec<(String, String)>, String> {
        let types = data.get("types").and_then(Value::as_map).cloned().unwrap_or_default();
        let mut out = Vec::new();
        for (kind, t) in &types.0 {
            if let Some(word) = t.str_at(&["subdomain"]) {
                if word == "domain" || word.is_empty() || !word.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
                    return Err(format!("the record type `{kind}` names the subdomain `{word}`, which cannot name a database"));
                }
                out.push((kind.clone(), word.to_string()));
            }
        }
        Ok(out)
    }

    /// Each subdomain the store's types name, once.
    pub fn subdomains(data: &Value) -> Result<BTreeSet<String>, String> {
        Ok(routes(data)?.into_iter().map(|(_, w)| w).collect())
    }

    fn schema_of(routes: &[(String, String)], kind: &str) -> String {
        routes.iter().find(|(k, _)| k == kind).map(|(_, w)| schema(w)).unwrap_or_else(|| "main".into())
    }

    /// The domain's database with each subdomain's attached, for a commit that writes `data`.
    pub fn attach_all(path: &Path, data: &Value) -> Result<(Connection, std::path::PathBuf), String> {
        let db = path.with_file_name(DOMAIN);
        let conn = connect(&db)?;
        for word in subdomains(data)? {
            let file = path.with_file_name(format!("{word}.db"));
            conn.execute("ATTACH DATABASE ?1 AS ?2", params![file.to_string_lossy(), schema(&word)]).map_err(|e| err(&file, e))?;
        }
        Ok((conn, db))
    }

    /// The layout of an open database: an error for one an earlier runtime wrote.
    fn layout(conn: &Connection, db: &Path) -> Result<(), String> {
        let v: i64 = conn.query_row("PRAGMA main.user_version", [], |r| r.get(0)).map_err(|e| err(db, e))?;
        if v != LAYOUT {
            return Err(format!("{} holds a store from an earlier runtime, of layout {v}: start the data folder again, with testdrive.sh --fresh or conform.sh --clean", db.display()));
        }
        Ok(())
    }

    /// Make the tables, where they do not exist yet.
    pub fn tables(tx: &Transaction, db: &Path, data: &Value) -> Result<(), String> {
        tx.execute_batch(DOMAIN_TABLES).map_err(|e| err(db, e))?;
        tx.execute_batch(&OBJECTS.replace("{s}", "main")).map_err(|e| err(db, e))?;
        for word in subdomains(data)? {
            tx.execute_batch(&OBJECTS.replace("{s}", &schema(&word))).map_err(|e| err(db, e))?;
        }
        Ok(())
    }

    fn text(v: &Value) -> Result<String, String> {
        String::from_utf8(canonical_value(v).map_err(|e| e.0)?).map_err(|e| e.to_string())
    }

    fn value(db: &Path, s: &str) -> Result<Value, String> {
        from_canonical(s.as_bytes()).map_err(|e| format!("{}: {}", db.display(), e.0))
    }

    /// The digest the last commit recorded, or none for a database that holds no commit.
    pub fn last_commit(tx: &Transaction, db: &Path) -> Result<Option<String>, String> {
        tx.query_row("SELECT after FROM main.commits ORDER BY sequence DESC LIMIT 1", [], |r| r.get(0)).optional().map_err(|e| err(db, e))
    }

    /// Replace the store's rows with `data`, and record the commit from `before` to `after`.
    pub fn save(tx: &Transaction, db: &Path, data: &Value, before: &str, after: &str) -> Result<(), String> {
        let e = |x| err(db, x);
        let routes = routes(data)?;
        tx.execute_batch("DELETE FROM main.objects; DELETE FROM main.object_types; DELETE FROM main.unique_values; DELETE FROM main.trail; DELETE FROM main.parts;").map_err(e)?;
        for word in subdomains(data)? {
            let s = schema(&word);
            tx.execute_batch(&format!("DELETE FROM {s}.objects; DELETE FROM {s}.object_types; DELETE FROM {s}.unique_values;")).map_err(e)?;
        }
        let top = data.as_map().ok_or("the store is not a mapping")?;
        for (key, part) in &top.0 {
            let rows = BY_TYPE.contains(&key.as_str()) && part.as_map().is_some_and(|m| m.0.iter().all(|(_, t)| t.as_map().is_some()));
            if rows {
                for (kind, ids) in &part.as_map().unwrap().0 {
                    let s = schema_of(&routes, kind);
                    tx.execute(&format!("INSERT INTO {s}.object_types (part, type) VALUES (?1, ?2)"), params![key, kind]).map_err(e)?;
                    let rules = data.at(&["types", kind.as_str(), "indexes"]).cloned().unwrap_or(Value::Map(Map::default()));
                    let owner_field = rules.str_at(&["owner"]).filter(|_| key == "records");
                    for (id, v) in &ids.as_map().unwrap().0 {
                        let owner = owner_field.and_then(|f| v.str_at(&[f]));
                        tx.execute(&format!("INSERT INTO {s}.objects (part, type, id, value, owner) VALUES (?1, ?2, ?3, ?4, ?5)"), params![key, kind, id, text(v)?, owner]).map_err(e)?;
                        if key == "records" {
                            index(tx, db, &s, kind, id, v, &rules)?;
                        }
                    }
                }
                tx.execute("INSERT INTO main.parts (key, value) VALUES (?1, NULL)", params![key]).map_err(e)?;
            } else if key == TRAIL && matches!(part, Value::List(_)) {
                if let Value::List(entries) = part {
                    for (n, entry) in entries.iter().enumerate() {
                        tx.execute("INSERT INTO main.trail (position, entry) VALUES (?1, ?2)", params![n as i64, text(entry)?]).map_err(e)?;
                    }
                }
                tx.execute("INSERT INTO main.parts (key, value) VALUES (?1, NULL)", params![key]).map_err(e)?;
            } else {
                tx.execute("INSERT INTO main.parts (key, value) VALUES (?1, ?2)", params![key, text(part)?]).map_err(e)?;
            }
        }
        let sequence: i64 = tx.query_row("SELECT COALESCE(MAX(sequence), 0) + 1 FROM main.commits", [], |r| r.get(0)).map_err(e)?;
        tx.execute("INSERT INTO main.commits (sequence, before, after) VALUES (?1, ?2, ?3)", params![sequence, before, after]).map_err(e)?;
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
    fn index(tx: &Transaction, db: &Path, s: &str, kind: &str, id: &str, record: &Value, rules: &Value) -> Result<(), String> {
        let mut rows: Vec<(String, String, String)> = Vec::new();
        for u in rules.get("unique").map(Value::list).unwrap_or(&[]) {
            let (Some(field), Some(within)) = (u.str_at(&["field"]), u.str_at(&["within"])) else { continue };
            let Some(value) = record.get(field).map(compared).transpose()?.flatten() else { continue };
            let scope = match (within, rules.str_at(&["owner"])) {
                ("owner", Some(o)) => record.str_at(&[o]).unwrap_or("").to_string(),
                _ => String::new(),
            };
            rows.push((field.to_string(), scope, value));
        }
        let mut reserved = BTreeSet::new();
        for f in rules.get("reserves").map(Value::list).unwrap_or(&[]).iter().filter_map(Value::as_str) {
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

    /// The store the databases beside `path` hold, and the digest their last commit recorded. It
    /// reads the subdomains from the store's types, attaches their databases, and reads everything
    /// in one transaction. When a commit changed the subdomains in between, it reads again.
    pub fn read(path: &Path) -> Result<(Value, Option<String>), String> {
        let db = path.with_file_name(DOMAIN);
        for _ in 0..3 {
            let mut conn = connect(&db)?;
            layout(&conn, &db)?;
            let types: Option<Option<String>> = conn.query_row("SELECT value FROM parts WHERE key = 'types'", [], |r| r.get(0)).optional().map_err(|e| err(&db, e))?;
            let known = match types.flatten() {
                Some(s) => subdomains(&Value::Map(Map(vec![("types".into(), value(&db, &s)?)])))?,
                None => BTreeSet::new(),
            };
            for word in &known {
                let file = path.with_file_name(format!("{word}.db"));
                if file.exists() {
                    conn.execute("ATTACH DATABASE ?1 AS ?2", params![file.to_string_lossy(), schema(word)]).map_err(|e| err(&file, e))?;
                }
            }
            let tx = conn.transaction().map_err(|e| err(&db, e))?;
            let data = load(&tx, &db)?;
            let last = last_commit(&tx, &db)?;
            tx.commit().map_err(|e| err(&db, e))?;
            if subdomains(&data)? == known {
                return Ok((data, last));
            }
        }
        Err(format!("{}: the store's subdomains kept changing while it was read", db.display()))
    }

    fn attached(tx: &Transaction, db: &Path) -> Result<Vec<String>, String> {
        let mut stmt = tx.prepare("SELECT name FROM pragma_database_list WHERE name LIKE 'sub_%' ORDER BY name").map_err(|e| err(db, e))?;
        let names = stmt.query_map([], |r| r.get(0)).map_err(|e| err(db, e))?.collect::<Result<Vec<String>, _>>().map_err(|e| err(db, e))?;
        Ok(names)
    }

    /// The store as the last commit left it, inside a commit's transaction.
    pub fn current(tx: &Transaction, db: &Path) -> Result<Value, String> {
        load(tx, db)
    }

    /// The store the rows hold, in the shape it was saved from.
    fn load(tx: &Transaction, db: &Path) -> Result<Value, String> {
        let e = |x| err(db, x);
        let schemas: Vec<String> = std::iter::once("main".to_string()).chain(attached(tx, db)?).collect();
        let mut top = Map::default();
        let mut stmt = tx.prepare("SELECT key, value FROM main.parts ORDER BY key").map_err(e)?;
        let parts: Vec<(String, Option<String>)> = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).map_err(e)?.collect::<Result<_, _>>().map_err(e)?;
        for (key, v) in parts {
            let part = match v {
                Some(s) => value(db, &s)?,
                None if key == TRAIL => {
                    let mut stmt = tx.prepare("SELECT entry FROM main.trail ORDER BY position").map_err(e)?;
                    let rows: Vec<String> = stmt.query_map([], |r| r.get(0)).map_err(e)?.collect::<Result<_, _>>().map_err(e)?;
                    Value::List(rows.iter().map(|s| value(db, s)).collect::<Result<_, _>>()?)
                }
                None => {
                    let mut by_type: Vec<(String, Value)> = Vec::new();
                    for s in &schemas {
                        let mut stmt = tx.prepare(&format!("SELECT type FROM {s}.object_types WHERE part = ?1")).map_err(e)?;
                        let kinds: Vec<String> = stmt.query_map(params![key], |r| r.get(0)).map_err(e)?.collect::<Result<_, _>>().map_err(e)?;
                        for kind in kinds {
                            let mut stmt = tx.prepare(&format!("SELECT id, value FROM {s}.objects WHERE part = ?1 AND type = ?2 ORDER BY id")).map_err(e)?;
                            let rows: Vec<(String, String)> = stmt.query_map(params![key, kind], |r| Ok((r.get(0)?, r.get(1)?))).map_err(e)?.collect::<Result<_, _>>().map_err(e)?;
                            let mut ids = Map::default();
                            for (id, s) in rows {
                                ids.0.push((id, value(db, &s)?));
                            }
                            by_type.push((kind, Value::Map(ids)));
                        }
                    }
                    by_type.sort_by(|a, b| a.0.cmp(&b.0));
                    Value::Map(Map(by_type))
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
        dir.join("records.json")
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
            results.push((replies, std::fs::read(&path).unwrap()));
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
        // read back whole, the store is the one the export holds
        let mut reopened = RecordStore::open(path.clone()).unwrap();
        assert!(call(&mut reopened, r#"{"id":"1","op":"read","type":"contact"}"#).starts_with(r#"{"outcome":"found""#));
        assert_eq!(canonical_value(&reopened.data).unwrap(), std::fs::read(&path).unwrap());
    }

    #[test]
    fn a_store_changed_outside_the_runtime_is_refused() {
        let path = two_people("guard");
        assert!(RecordStore::open(path.clone()).is_ok());
        let db = rusqlite::Connection::open(path.with_file_name("domain.db")).unwrap();
        db.execute("UPDATE objects SET value = replace(value, 'Carol', 'Mallory')", []).unwrap();
        drop(db);
        assert!(RecordStore::open(path.clone()).err().unwrap().contains("differs from its last commit"));
        // a folder that keeps the export and lost its database holds no store the runtime trusts
        std::fs::remove_file(path.with_file_name("domain.db")).unwrap();
        assert!(RecordStore::open(path).err().unwrap().contains("from before the subdomain databases"));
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
        assert!(!path.with_extension("lock").exists());
        // a store opened after the commit commits on the new revision
        let mut third = RecordStore::open(path.clone()).unwrap();
        call(&mut third, ADD_ANN);
        assert!(third.commit_checked().unwrap());
    }

    #[test]
    fn a_held_lock_waits_and_then_refuses() {
        let path = tmp("lock");
        std::fs::write(path.with_extension("lock"), b"").unwrap();
        let mut s = RecordStore::open(path.clone()).unwrap();
        call(&mut s, ADD_ANN);
        assert!(s.commit().unwrap_err().contains("stays held"));
        std::fs::remove_file(path.with_extension("lock")).unwrap();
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
