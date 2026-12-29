//! How a platform keeps its domains' stores (C3-4). The platform's `storage` artifact declares one
//! format, and each release seals it, so every program that runs a release opens its stores the
//! same way:
//!
//! | `format` | The file of each place | A person opens it with |
//! |---|---|---|
//! | `json` | `<place>.store.json`, indented JSON | Any editor |
//! | `sqlite` | `<place>.db`, an SQLite database | `sqlite3` |
//!
//! A place is the domain's own, `domain`, or one of its subdomains. [`crate::records`] decides what
//! each place holds. This module writes it and reads it back. Both formats give the same store, the
//! same digests and the same execution records, where only the record of a failed commit names the
//! file. Both keep these rules:
//!
//! - **A commit is whole or absent,** over every place it writes, also when its process stops halfway.
//! - **Each file names the digest its last commit left,** over the canonical form, which both formats
//!   share. A store that something outside the runtime changed gives another digest.
//! - **What a commit checked stays as it was until the commit holds.** A commit that writes the
//!   domain's own place, such as a revoked role, waits for each commit that checks that place, and
//!   each of those waits for it. Runs in different subdomains never wait for each other.
//! - **No two records share a value the rules keep unique,** whatever a run checked before.
//! - **A domain's folder holds one format.** The runtime refuses a store in the other one, so a
//!   changed answer never starts an empty store beside a full one.
//! - **A place has a file from the commit that first lists it.** The domain's file lists every
//!   subdomain's place. The runtime refuses a listed place whose file is gone, so it never goes on
//!   without the records the file held.

use crate::records::DOMAIN;
use pgc_ri2_snapshot_format::{canonical_value, Map, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// A format a platform declares for its stores.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Json,
    Sqlite,
}

impl Format {
    const EVERY: [Format; 2] = [Format::Json, Format::Sqlite];

    /// The word the `storage` artifact declares it by.
    pub fn word(self) -> &'static str {
        match self {
            Format::Json => "json",
            Format::Sqlite => "sqlite",
        }
    }

    /// The format a `storage` artifact names.
    pub fn named(word: &str) -> Option<Format> {
        Format::EVERY.into_iter().find(|f| f.word() == word)
    }

    /// How the name of each place's file ends.
    fn ending(self) -> &'static str {
        match self {
            Format::Json => ".store.json",
            Format::Sqlite => ".db",
        }
    }
}

/// The format the runtime's tests keep their stores in: `json`, or the one `PGC_RI2_TEST_STORE`
/// names, so the same tests cover each format.
#[cfg(test)]
pub(crate) fn tested() -> Format {
    std::env::var("PGC_RI2_TEST_STORE").map_or(Format::Json, |word| Format::named(&word).expect("a format of the platform's stores"))
}

/// Where a domain keeps its store: its folder, and the format its platform declares.
#[derive(Clone, Debug)]
pub struct Store {
    pub folder: PathBuf,
    pub format: Format,
}

/// How to start again, for a store the runtime refuses.
const AGAIN: &str = "start the data folder again, with testdrive.sh --fresh or conform.sh --clean";

impl Store {
    /// The file that holds `place`.
    pub fn file(&self, place: &str) -> PathBuf {
        self.folder.join(format!("{place}{}", self.format.ending()))
    }

    /// The lock a commit to `place` takes.
    pub fn lock(&self, place: &str) -> PathBuf {
        self.folder.join(format!("{place}.lock"))
    }

    /// True for the name of a file that holds a place of the store.
    pub fn keeps(&self, name: &str) -> bool {
        name.ends_with(self.format.ending())
    }

    /// True when the domain has a store here. It looks for the journal first: a commit removes that only
    /// once the domain's file stands.
    pub fn exists(&self) -> bool {
        (self.format == Format::Json && json_files::journal(self).exists()) || self.file(DOMAIN).exists()
    }

    /// Refuse a folder that holds something else than one store of this format: a store of another
    /// format, one whose domain file went while a subdomain's stayed, or one from before the
    /// subdomain stores.
    fn check_folder(&self) -> Result<(), String> {
        let folder = self.folder.display();
        for other in Format::EVERY.into_iter().filter(|f| *f != self.format) {
            if (Store { folder: self.folder.clone(), format: other }).exists() {
                return Err(format!("{folder} holds a store in the format {}, and the platform declares {}: {AGAIN}", other.word(), self.format.word()));
            }
        }
        let own = self.file(DOMAIN);
        let names: Vec<String> = std::fs::read_dir(&self.folder).into_iter().flatten().flatten().filter_map(|e| e.file_name().into_string().ok()).collect();
        // the look for the store comes after the list of the folder: another program may make the store
        // at this moment, and its files then belong to the store
        if self.exists() {
            return Ok(());
        }
        if names.iter().any(|n| n == "records.json" || n == "records.db") {
            return Err(format!("{folder} holds a store from before the subdomain stores, and no {}: {AGAIN}", own.display()));
        }
        if names.iter().any(|n| self.keeps(n)) {
            return Err(format!("{folder} holds a subdomain's store and no {}, so something outside the runtime removed the domain's file", own.display()));
        }
        Ok(())
    }

    /// Make the folder ready to read: finish a commit whose process stopped while it replaced the
    /// files, and refuse a folder that holds something else than this store.
    pub(crate) fn ready(&self) -> Result<(), String> {
        if self.format == Format::Json {
            json_files::settle(self)?;
        }
        self.check_folder()
    }

    /// What `place` holds, and the digest its last commit recorded. A place whose file is there before its
    /// first commit holds nothing, and names no digest.
    pub(crate) fn read(&self, place: &str) -> Result<(Value, Option<String>), String> {
        match self.format {
            Format::Json => json_files::read(self, place),
            Format::Sqlite => sqlite::read(self, place),
        }
    }

    /// One commit. `work` reads the places it names under the commit's locks, and saves each place it
    /// changes, which `written` lists. When `work` gives none, or an error, every file stays as it
    /// was.
    pub(crate) fn commit<T>(&self, places: &[String], written: &BTreeSet<String>, work: impl FnOnce(&mut dyn Files) -> Result<Option<T>, String>) -> Result<Option<T>, String> {
        std::fs::create_dir_all(&self.folder).map_err(|e| format!("{}: {e}", self.folder.display()))?;
        match self.format {
            Format::Json => json_files::commit(self, places, written, work),
            Format::Sqlite => sqlite::commit(self, places, written, work),
        }
    }

    /// Take every file of the store away, before a check writes its own starting state.
    pub(crate) fn clear(&self) {
        for f in std::fs::read_dir(&self.folder).into_iter().flatten().flatten() {
            if f.file_name().to_str().is_some_and(|n| self.keeps(n)) {
                let _ = std::fs::remove_file(f.path());
            }
        }
    }
}

/// The places of one commit, as the commit reads and writes them.
pub(crate) trait Files {
    /// The digest the last commit to `place` recorded, or none when no commit wrote it.
    fn last(&self, place: &str) -> Result<Option<String>, String>;
    /// What `place` holds now.
    fn load(&self, place: &str) -> Result<Value, String>;
    /// Replace what `place` holds with `part`, and record the commit from the digest `before` to
    /// `after`. `types` gives each record type's unique fields.
    fn save(&mut self, place: &str, part: &Value, types: &Value, before: &str, after: &str) -> Result<(), String>;
}

/// One value a record type keeps unique: the field, the owner it is unique within or nothing for the
/// whole service, and the value as the rules compare it.
type Unique = (String, String, String);

/// Each value the record `record` holds that no other record of its type may hold: one for each
/// unique field, within its owner or the service, and one for each value its reservation fields hold.
/// A record in a state that has freed a field's value holds none for it. `rules` is the type's
/// `indexes` part.
fn held_alone(record: &Value, rules: &Value, state: Option<&str>) -> Result<Vec<Unique>, String> {
    // text compares ignoring letter case and the spaces at either end, and an empty text holds nothing
    let compared = |v: &Value| -> Result<Option<String>, String> {
        Ok(match v {
            Value::Str(t) if t.trim().is_empty() => None,
            Value::Str(t) => Some(t.trim().to_lowercase()),
            other => Some(String::from_utf8(canonical_value(other).map_err(|e| e.0)?).map_err(|e| e.to_string())?),
        })
    };
    let unique = rules.get("unique").map(Value::list).unwrap_or(&[]);
    let frees = |field: &str| unique.iter().filter(|u| u.str_at(&["field"]) == Some(field)).filter_map(|u| u.get("held_in"))
        .any(|held| state.is_some_and(|at| !held.list().iter().any(|h| h.as_str() == Some(at))));
    let mut out: Vec<Unique> = Vec::new();
    for u in unique {
        let (Some(field), Some(within)) = (u.str_at(&["field"]), u.str_at(&["within"])) else { continue };
        if frees(field) {
            continue;
        }
        let Some(value) = record.get(field).map(compared).transpose()?.flatten() else { continue };
        let scope = match (within, rules.str_at(&["owner"])) {
            ("owner", Some(o)) => record.str_at(&[o]).unwrap_or("").to_string(),
            _ => String::new(),
        };
        out.push((field.to_string(), scope, value));
    }
    let mut reserved = BTreeSet::new();
    for f in rules.get("reserves").map(Value::list).unwrap_or(&[]).iter().filter_map(Value::as_str).filter(|f| !frees(f)) {
        if let Some(value) = record.get(f).map(compared).transpose()?.flatten() {
            if reserved.insert(value.clone()) {
                out.push(("reservation".into(), String::new(), value));
            }
        }
    }
    Ok(out)
}

/// Where a file's next content waits until a rename puts it in place.
fn beside(file: &Path) -> PathBuf {
    let mut name = file.as_os_str().to_owned();
    name.push(".next");
    name.into()
}

/// The rules a record type's records keep unique, from the store's `types`.
fn rules_of(types: &Value, kind: &str) -> Value {
    types.at(&[kind, "indexes"]).cloned().unwrap_or(Value::Map(Map::default()))
}

/// The `json` format: each place is one file of indented JSON, which holds what the place holds and
/// the digests its last commit went from and to.
///
/// **A commit writes each file beside the one it replaces, then renames it,** so a reader sees the
/// old file or the new one, whole. A commit to several places first names them in the journal
/// `domain.commit`, with the digest of each new file. From then on the commit holds: when its process
/// stops before it has renamed them all, the next program that opens the store renames the rest.
///
/// **The journal's lock is the last one a commit takes,** after the locks of its places. A commit to
/// one subdomain shares it, from its checks to its rename. A commit to the domain's own place or to
/// several places takes it alone, and so does a program that finishes a journal.
mod json_files {
    use super::{beside, held_alone, rules_of, Files, Store, AGAIN};
    use crate::json;
    use crate::records::{locked, state_in, Lock, DOMAIN};
    use pgc_ri2_snapshot_format::{canonical_value, digest, from_canonical, Map, Value};
    use std::collections::{BTreeMap, BTreeSet};
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::{Path, PathBuf};

    /// The layout of these files. The runtime refuses a file of any other.
    const LAYOUT: i64 = 1;

    /// The parts of a place in the order a person looks for them. Any part this list leaves out comes
    /// next. The trail comes last, since it grows with every run.
    const FIRST: [&str; 11] = ["release", "places", "roles", "records", "envelopes", "next", "sequence", "requests", "listener", "owed", "types"];
    const TRAIL: &str = "log";

    pub fn journal(at: &Store) -> PathBuf {
        at.folder.join(format!("{DOMAIN}.commit"))
    }

    fn at_file<T>(file: &Path, done: std::io::Result<T>) -> Result<T, String> {
        done.map_err(|e| format!("{}: {e}", file.display()))
    }

    /// Write a file beside `file`. The write returns once the system has handed the text to the disk
    /// (`O_SYNC`), so the rename never puts half a file in its place, even when the system stops.
    fn write_beside(file: &Path, text: &str) -> Result<(), String> {
        let next = std::fs::OpenOptions::new().write(true).create(true).truncate(true).custom_flags(libc::O_SYNC).open(beside(file));
        at_file(file, next.and_then(|mut f| f.write_all(text.as_bytes())))
    }

    fn replace(file: &Path) -> Result<(), String> {
        at_file(file, std::fs::rename(beside(file), file))
    }

    fn text(place: &str, part: &Value, before: &str, after: &str) -> String {
        let part = part.map();
        let middle = part.keys().filter(|k| !FIRST.contains(k) && *k != TRAIL);
        let holds = FIRST.into_iter().chain(middle).chain([TRAIL]).filter_map(|k| part.get(k).map(|v| (k.to_string(), v.clone()))).collect();
        let says = |v: &str| Value::Str(v.into());
        json::indented(&Value::Map(Map(vec![
            ("layout".into(), Value::Int(LAYOUT)),
            ("place".into(), says(place)),
            ("commit".into(), Value::Map(Map(vec![("before".into(), says(before)), ("after".into(), says(after))]))),
            ("holds".into(), Value::Map(Map(holds))),
        ])))
    }

    pub fn read(at: &Store, place: &str) -> Result<(Value, Option<String>), String> {
        let file = at.file(place);
        let changed = |why: String| format!("{}: {why}, so something outside the runtime changed it", file.display());
        let v = json::read_whole(&at_file(&file, std::fs::read_to_string(&file))?).map_err(changed)?;
        if v.get("layout").is_some_and(|l| *l != Value::Int(LAYOUT)) {
            return Err(format!("{} holds a store from another runtime, of another layout than {LAYOUT}: {AGAIN}", file.display()));
        }
        let holds = |v: Option<&Value>, fields: &[&str]| v.is_some_and(|v| v.map().0.len() == fields.len() && fields.iter().all(|f| v.map().contains(f)));
        if !holds(Some(&v), &["layout", "place", "commit", "holds"]) || !holds(v.get("commit"), &["before", "after"]) || v.str_at(&["place"]) != Some(place) {
            return Err(changed(format!("it is not the store of the place {place}")));
        }
        // the one form both formats give a store, whatever order the file lists it in
        let part = canonical_value(&v.map().get("holds").cloned().unwrap_or(Value::Int(0))).and_then(|b| from_canonical(&b)).map_err(|e| changed(e.0))?;
        Ok((part, v.str_at(&["commit", "after"]).map(String::from)))
    }

    struct Parts<'a> {
        at: &'a Store,
        held: BTreeMap<String, (Value, Option<String>)>,
        next: Vec<(String, String)>,
    }

    impl Files for Parts<'_> {
        fn last(&self, place: &str) -> Result<Option<String>, String> {
            Ok(self.held.get(place).and_then(|(_, last)| last.clone()))
        }

        fn load(&self, place: &str) -> Result<Value, String> {
            Ok(self.held.get(place).map(|(v, _)| v.clone()).unwrap_or(Value::Map(Map::default())))
        }

        fn save(&mut self, place: &str, part: &Value, types: &Value, before: &str, after: &str) -> Result<(), String> {
            for (kind, ids) in &part.get("records").map(Value::map).cloned().unwrap_or_default().0 {
                let (rules, mut taken) = (rules_of(types, kind), BTreeSet::new());
                for (id, record) in &ids.map().0 {
                    for held in held_alone(record, &rules, state_in(part, kind, id))? {
                        if let Some((field, _, _)) = taken.replace(held) {
                            return Err(format!("{}: two `{kind}` records share one `{field}`, which the store keeps unique", self.at.file(place).display()));
                        }
                    }
                }
            }
            self.next.push((place.to_string(), text(place, part, before, after)));
            Ok(())
        }
    }

    pub fn commit<T>(at: &Store, places: &[String], written: &BTreeSet<String>, work: impl FnOnce(&mut dyn Files) -> Result<Option<T>, String>) -> Result<Option<T>, String> {
        let _turn = turn(at, written)?;
        let mut parts = Parts { at, held: BTreeMap::new(), next: Vec::new() };
        for place in places.iter().filter(|p| at.file(p).exists()) {
            parts.held.insert(place.clone(), read(at, place)?);
        }
        let Some(done) = work(&mut parts)? else { return Ok(None) };
        put(at, &parts.next)?;
        Ok(Some(done))
    }

    /// The turn of a commit, which it holds from its checks to its last rename: beside the commits of
    /// other subdomains when it writes one subdomain, and alone when it writes the domain's own place
    /// or several. A commit whose process stopped is finished first.
    fn turn(at: &Store, written: &BTreeSet<String>) -> Result<Lock, String> {
        loop {
            settle(at)?;
            let turn = if written.len() == 1 && !written.contains(DOMAIN) { Lock::share(turns(at)) } else { Lock::take(turns(at)) }?;
            if !journal(at).exists() {
                return Ok(turn);
            }
        }
    }

    /// The journal's lock.
    fn turns(at: &Store) -> PathBuf {
        at.lock("domain.commit")
    }

    /// Put each place's new file in the old one's place: all of them, or none.
    fn put(at: &Store, next: &[(String, String)]) -> Result<(), String> {
        for (place, text) in next {
            write_beside(&at.file(place), text)?;
        }
        if let [(place, _)] = next {
            return replace(&at.file(place));
        }
        // the domain's file goes last, since it lists the others: whoever reads it finds each of them there
        let (domain, others): (Vec<_>, Vec<_>) = next.iter().partition(|(place, _)| place == DOMAIN);
        let names = others.into_iter().chain(domain).map(|(place, text)| (place.clone(), Value::Str(digest(text.as_bytes())))).collect();
        write_beside(&journal(at), &json::indented(&Value::Map(Map(names))))?;
        replace(&journal(at))?;
        // the commit holds from here on, so whatever stops the renames, the next opening finishes them
        let _ = finish(at);
        Ok(())
    }

    /// Finish the commit a journal names, when its process stopped before it renamed every file. A
    /// process still at it holds the journal's lock.
    pub fn settle(at: &Store) -> Result<(), String> {
        if !journal(at).exists() {
            return Ok(());
        }
        locked(turns(at), || finish(at))
    }

    fn finish(at: &Store) -> Result<(), String> {
        let journal = journal(at);
        if !journal.exists() {
            return Ok(());
        }
        let names = json::read_whole(&at_file(&journal, std::fs::read_to_string(&journal))?).map_err(|e| format!("{}: {e}", journal.display()))?;
        for (place, d) in &names.map().0 {
            let file = at.file(place);
            // a file already renamed is gone from beside, and one a later commit began has another digest
            if std::fs::read(beside(&file)).is_ok_and(|b| d.as_str() == Some(digest(&b).as_str())) {
                replace(&file)?;
            }
        }
        at_file(&journal, std::fs::remove_file(&journal))
    }
}

/// The `sqlite` format: each place is one SQLite database, whose values stay in canonical form.
///
/// Every database has the same tables: `objects`, `object_types` and `unique_values` for the
/// records and envelopes of its types, `trail` for its trail by position, `parts` for every other
/// part, and `commits`. A commit opens the first database it writes and attaches each other one it
/// writes or reads, so one transaction writes them all, or none.
mod sqlite {
    use super::{beside, held_alone, rules_of, Files, Store, AGAIN};
    use crate::records::{state_in, DOMAIN};
    use pgc_ri2_snapshot_format::{canonical_value, from_canonical, Map, Value};
    use rusqlite::{params, Connection, OpenFlags, OptionalExtension, Transaction};
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;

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

    fn err(db: &Path, e: rusqlite::Error) -> String {
        format!("{}: {e}", db.display())
    }

    /// Open a database that is there, waiting a bounded time for another connection's lock. Opening writes
    /// nothing, and makes no file.
    fn connect(db: &Path) -> Result<Connection, String> {
        let conn = Connection::open_with_flags(db, OpenFlags::default() & !OpenFlags::SQLITE_OPEN_CREATE).map_err(|e| err(db, e))?;
        conn.busy_timeout(std::time::Duration::from_secs(10)).map_err(|e| err(db, e))?;
        Ok(conn)
    }

    /// The first place's database, with each other place's attached, and the schema of each.
    fn connect_all(at: &Store, places: &[String]) -> Result<(Connection, BTreeMap<String, String>), String> {
        let first = places.first().ok_or("a commit names no place")?;
        let conn = connect(&at.file(first))?;
        let mut schemas = BTreeMap::from([(first.clone(), "main".to_string())]);
        for place in &places[1..] {
            let (f, s) = (at.file(place), format!("place_{place}"));
            conn.execute("ATTACH DATABASE ?1 AS ?2", params![f.to_string_lossy(), s]).map_err(|e| err(&f, e))?;
            schemas.insert(place.clone(), s);
        }
        Ok((conn, schemas))
    }

    /// Make a place's database, with its tables and no commit yet: beside, then renamed. SQLite makes a file
    /// before anything fills it, so a program that opened the store at that moment would find an empty one.
    fn make(db: &Path) -> Result<(), String> {
        let next = beside(db);
        let _ = std::fs::remove_file(&next); // what a process that stopped here left
        let conn = Connection::open(&next).map_err(|e| err(db, e))?;
        conn.execute_batch(&format!("BEGIN; {} COMMIT;", TABLES.replace("{s}", "main"))).map_err(|e| err(db, e))?;
        conn.close().map_err(|(_, e)| err(db, e))?;
        std::fs::rename(&next, db).map_err(|e| format!("{}: {e}", db.display()))
    }

    /// The layout of a database: an error for one an earlier runtime wrote, and for an empty file.
    fn layout(conn: &Connection, s: &str, db: &Path) -> Result<(), String> {
        let v: i64 = conn.query_row(&format!("PRAGMA {s}.user_version"), [], |r| r.get(0)).map_err(|e| err(db, e))?;
        if v == LAYOUT {
            return Ok(());
        }
        Err(format!("{} holds a store from an earlier runtime, of layout {v}: {AGAIN}", db.display()))
    }

    fn text(v: &Value) -> Result<String, String> {
        String::from_utf8(canonical_value(v).map_err(|e| e.0)?).map_err(|e| e.to_string())
    }

    fn value(db: &Path, s: &str) -> Result<Value, String> {
        from_canonical(s.as_bytes()).map_err(|e| format!("{}: {}", db.display(), e.0))
    }

    struct Databases<'a> {
        at: &'a Store,
        tx: Transaction<'a>,
        schemas: BTreeMap<String, String>,
    }

    impl Files for Databases<'_> {
        fn last(&self, place: &str) -> Result<Option<String>, String> {
            last_commit(&self.tx, &self.schemas[place], &self.at.file(place))
        }

        fn load(&self, place: &str) -> Result<Value, String> {
            load(&self.tx, &self.schemas[place], &self.at.file(place))
        }

        fn save(&mut self, place: &str, part: &Value, types: &Value, before: &str, after: &str) -> Result<(), String> {
            save(&self.tx, &self.schemas[place], &self.at.file(place), part, types, before, after)
        }
    }

    pub fn commit<T>(at: &Store, places: &[String], written: &BTreeSet<String>, work: impl FnOnce(&mut dyn Files) -> Result<Option<T>, String>) -> Result<Option<T>, String> {
        // the domain's file comes first: a subdomain's file without it reads as a store that lost it
        let mut new: Vec<&String> = written.iter().filter(|place| !at.file(place).exists()).collect();
        new.sort_by_key(|place| *place != DOMAIN);
        for place in new {
            make(&at.file(place))?;
        }
        let (mut conn, schemas) = connect_all(at, places)?;
        let first = at.file(&places[0]);
        let tx = conn.transaction().map_err(|e| err(&first, e))?;
        for place in places {
            layout(&tx, &schemas[place], &at.file(place))?;
        }
        let mut databases = Databases { at, tx, schemas };
        let Some(done) = work(&mut databases)? else { return Ok(None) };
        databases.tx.commit().map_err(|e| err(&first, e))?;
        Ok(Some(done))
    }

    fn last_commit(tx: &Transaction, s: &str, db: &Path) -> Result<Option<String>, String> {
        tx.query_row(&format!("SELECT after FROM {s}.commits ORDER BY sequence DESC LIMIT 1"), [], |r| r.get(0)).optional().map_err(|e| err(db, e))
    }

    /// Replace a database's rows with `part`, and record the commit from `before` to `after`.
    fn save(tx: &Transaction, s: &str, db: &Path, part: &Value, types: &Value, before: &str, after: &str) -> Result<(), String> {
        let e = |x| err(db, x);
        tx.execute_batch(&format!("DELETE FROM {s}.objects; DELETE FROM {s}.object_types; DELETE FROM {s}.unique_values; DELETE FROM {s}.trail; DELETE FROM {s}.parts;")).map_err(e)?;
        let top = part.as_map().ok_or("the store is not a mapping")?;
        for (key, v) in &top.0 {
            let rows = BY_TYPE.contains(&key.as_str()) && v.as_map().is_some_and(|m| m.0.iter().all(|(_, t)| t.as_map().is_some()));
            if rows {
                for (kind, ids) in &v.as_map().unwrap().0 {
                    tx.execute(&format!("INSERT INTO {s}.object_types (part, type) VALUES (?1, ?2)"), params![key, kind]).map_err(e)?;
                    let rules = rules_of(types, kind);
                    let owner_field = rules.str_at(&["owner"]).filter(|_| key == "records");
                    for (id, r) in &ids.as_map().unwrap().0 {
                        let owner = owner_field.and_then(|f| r.str_at(&[f]));
                        tx.execute(&format!("INSERT INTO {s}.objects (part, type, id, value, owner) VALUES (?1, ?2, ?3, ?4, ?5)"), params![key, kind, id, text(r)?, owner]).map_err(e)?;
                        if key == "records" {
                            index(tx, db, s, kind, id, r, &rules, state_in(part, kind, id))?;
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

    /// The rows of one record in `unique_values`, whose key makes the database refuse a commit in
    /// which two records share a value the rules keep unique.
    #[allow(clippy::too_many_arguments)]
    fn index(tx: &Transaction, db: &Path, s: &str, kind: &str, id: &str, record: &Value, rules: &Value, state: Option<&str>) -> Result<(), String> {
        for (field, within, value) in held_alone(record, rules, state)? {
            tx.execute(&format!("INSERT INTO {s}.unique_values (type, field, within, value, id) VALUES (?1, ?2, ?3, ?4, ?5)"), params![kind, field, within, value, id])
                .map_err(|x| match x.sqlite_error_code() {
                    Some(rusqlite::ErrorCode::ConstraintViolation) => format!("{}: two `{kind}` records share one `{field}`, which the store keeps unique", db.display()),
                    _ => err(db, x),
                })?;
        }
        Ok(())
    }

    /// What a place's database holds, and the digest its last commit recorded, read in one
    /// transaction.
    pub fn read(at: &Store, place: &str) -> Result<(Value, Option<String>), String> {
        let db = &at.file(place);
        let mut conn = connect(db)?;
        layout(&conn, "main", db)?;
        let tx = conn.transaction().map_err(|e| err(db, e))?;
        let data = load(&tx, "main", db)?;
        let last = last_commit(&tx, "main", db)?;
        tx.commit().map_err(|e| err(db, e))?;
        if last.is_none() && data != Value::Map(Map::default()) {
            return Err(format!("{} holds what no commit recorded, so something outside the runtime changed it", db.display()));
        }
        Ok((data, last))
    }

    /// The part of the store a database's rows hold, in the shape it was saved from.
    fn load(tx: &Transaction, s: &str, db: &Path) -> Result<Value, String> {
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
    use crate::json;
    use crate::records::RecordStore;
    use pgc_ri2_host::Records;
    use pgc_ri2_snapshot_format::digest;
    use std::collections::BTreeMap;

    const PLACES: [&str; 2] = ["notes", "people"];

    /// A store in an empty folder, whose contacts belong to `people` and whose notes to `notes`.
    fn begun(name: &str, format: Format) -> Store {
        let folder = std::env::temp_dir().join(format!("pgc-ri2-storage-{name}-{}-{}", format.word(), std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let at = Store { folder, format };
        let mut s = RecordStore::open(at.clone()).unwrap();
        let placed = |word: &str| Value::Map(Map(vec![("subdomain".into(), Value::Str(word.into()))]));
        s.set_part("types", Map(vec![("contact".into(), placed("people")), ("note".into(), placed("notes"))]));
        s.commit().unwrap();
        at
    }

    /// One commit that adds a contact and a note, so it writes both places.
    fn add(at: &Store, name: &str) {
        let mut s = RecordStore::open(at.clone()).unwrap();
        s.call(format!(r#"{{"op":"create","record":{{"name":"{name}"}},"type":"contact"}}"#).as_bytes()).unwrap();
        s.call(format!(r#"{{"op":"create","record":{{"about":"{name}"}},"type":"note"}}"#).as_bytes()).unwrap();
        s.commit().unwrap();
    }

    fn texts(at: &Store) -> Vec<String> {
        PLACES.iter().map(|p| std::fs::read_to_string(at.file(p)).unwrap()).collect()
    }

    /// How many contacts and notes the store holds.
    fn held(at: &Store) -> (usize, usize) {
        let s = RecordStore::open(at.clone()).unwrap();
        (s.records_of("contact").0.len(), s.records_of("note").0.len())
    }

    /// A process may stop at any moment of a commit to two places. The next opening finds all of the
    /// commit or none of it, and leaves no journal.
    #[test]
    fn a_commit_to_two_places_is_whole_wherever_its_process_stops() {
        let at = begun("halfway", Format::Json);
        add(&at, "Ann");
        let before = texts(&at);
        add(&at, "Bob");
        let after = texts(&at);
        let beside = |i: usize| at.folder.join(format!("{}.store.json.next", PLACES[i]));
        let journal = at.folder.join("domain.commit");
        let names = Value::Map(Map(PLACES.iter().zip(&after).map(|(p, t)| (p.to_string(), Value::Str(digest(t.as_bytes())))).collect()));
        for (journaled, renamed, holds) in [(false, 0, (1, 1)), (true, 0, (2, 2)), (true, 1, (2, 2)), (true, 2, (2, 2))] {
            for i in 0..2 {
                std::fs::write(at.file(PLACES[i]), if i < renamed { &after[i] } else { &before[i] }).unwrap();
                let _ = std::fs::remove_file(beside(i));
                if i >= renamed {
                    std::fs::write(beside(i), &after[i]).unwrap();
                }
            }
            if journaled {
                std::fs::write(&journal, json::indented(&names)).unwrap();
            }
            assert_eq!(held(&at), holds, "journaled: {journaled}, renamed: {renamed}");
            assert!(!journal.exists());
        }
        // a journal that outlived its commit renames no file a later commit left half written
        std::fs::write(&journal, json::indented(&names)).unwrap();
        std::fs::write(beside(1), "{").unwrap();
        assert_eq!(held(&at), (2, 2));
        add(&at, "Cat");
        assert_eq!(held(&at), (3, 3));
        std::fs::remove_dir_all(&at.folder).unwrap();
    }

    #[test]
    fn both_formats_keep_the_same_store_and_the_same_digests() {
        let kept: Vec<BTreeMap<String, (Vec<u8>, Option<String>)>> = Format::EVERY.into_iter().map(|format| {
            let at = begun("same", format);
            add(&at, "Ann");
            add(&at, "Zoë");
            let read = |p: &str| at.read(p).map(|(v, last)| (p.to_string(), (canonical_value(&v).unwrap(), last))).unwrap();
            let kept = PLACES.into_iter().chain([DOMAIN]).map(read).collect();
            std::fs::remove_dir_all(&at.folder).unwrap();
            kept
        }).collect();
        assert_eq!(kept[0], kept[1]);
    }

    /// A run that has checked the domain's place, such as the role it acts in, commits before a change
    /// of that place does. Another run never waits for it.
    #[test]
    fn a_change_of_the_domain_s_place_waits_for_the_commits_that_check_it() {
        let at = begun("turns", Format::Json);
        // a run in another process, between its checks and its rename
        let turns = std::fs::File::create(at.lock("domain.commit")).unwrap();
        turns.lock_shared().unwrap();
        let commits = |change: fn(&mut RecordStore)| {
            let at = at.clone();
            std::thread::spawn(move || {
                let mut s = RecordStore::open(at).unwrap();
                change(&mut s);
                s.commit().unwrap();
            })
        };
        let revoked = commits(|s| s.set_part("roles", Map::default()));
        let ran = commits(|s| { s.call(br#"{"op":"create","record":{"name":"Ann"},"type":"contact"}"#).unwrap(); });
        ran.join().unwrap();
        assert_eq!(held(&at), (1, 0));
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(!revoked.is_finished(), "the change of the domain's place waits for the run's rename");
        drop(turns);
        revoked.join().unwrap();
        assert!(at.read(DOMAIN).unwrap().0.get("roles").is_some());
        std::fs::remove_dir_all(&at.folder).unwrap();
    }

    /// A place's file is there whole or not at all, so one that something outside empties is no new place: the
    /// runtime refuses it in either format, and never goes on without the records it held.
    #[test]
    fn an_emptied_file_is_no_new_place() {
        for format in Format::EVERY {
            let at = begun("emptied", format);
            add(&at, "Ann");
            assert_eq!(held(&at), (1, 1));
            for place in ["people", DOMAIN] {
                let whole = std::fs::read(at.file(place)).unwrap();
                std::fs::write(at.file(place), b"").unwrap();
                assert!(RecordStore::open(at.clone()).is_err(), "{place} of {}", format.word());
                std::fs::write(at.file(place), whole).unwrap();
                assert_eq!(held(&at), (1, 1));
            }
        }
        // nor does a database whose commits went count as one that never had any
        let at = begun("uncommitted", Format::Sqlite);
        add(&at, "Ann");
        rusqlite::Connection::open(at.file("people")).unwrap().execute("DELETE FROM commits", []).unwrap();
        assert!(RecordStore::open(at).err().unwrap().contains("holds what no commit recorded"));
    }

    /// The commit that first lists a place makes its file, so a listed place without one lost it. The runtime
    /// refuses the store, and never gives the identifiers of the records it held again.
    #[test]
    fn a_removed_file_is_no_new_place() {
        for format in Format::EVERY {
            let at = begun("removed", format);
            let gone = |asked: Result<(), String>| {
                let refused = asked.unwrap_err();
                assert!(refused.contains("removed what it held") && refused.contains("people"), "{}: {refused}", format.word());
            };
            let opens = || RecordStore::open(at.clone()).map(|_| ());
            // from the first commit on, before any run writes to it
            let whole = std::fs::read(at.file("people")).unwrap();
            std::fs::remove_file(at.file("people")).unwrap();
            gone(opens());
            std::fs::write(at.file("people"), whole).unwrap();
            add(&at, "Ann");
            // also for the runs that opened the store before the file went, whether they write there or read
            let (mut writes, mut reads) = (RecordStore::open(at.clone()).unwrap(), RecordStore::open(at.clone()).unwrap());
            writes.call(br#"{"op":"create","record":{"name":"Bob"},"type":"contact"}"#).unwrap();
            reads.call(br#"{"id":"1","op":"read","type":"contact"}"#).unwrap();
            reads.call(br#"{"op":"create","record":{"about":"Ann"},"type":"note"}"#).unwrap();
            let notes = std::fs::read(at.file("notes")).unwrap();
            std::fs::remove_file(at.file("people")).unwrap();
            gone(opens());
            assert!(reads.commit().unwrap_err().contains("people"), "{}", format.word());
            assert!(std::fs::read(at.file("notes")).unwrap() == notes, "the refused run writes nothing");
            gone(writes.commit());
            gone(opens());
            std::fs::remove_dir_all(&at.folder).unwrap();
        }
    }

    /// A later release may add a subdomain: activating it makes the new place's file, and leaves the
    /// others as they were.
    #[test]
    fn a_new_place_gets_its_file_with_the_commit_that_lists_it() {
        for format in Format::EVERY {
            let at = begun("added", format);
            add(&at, "Ann");
            let before: Vec<_> = PLACES.iter().map(|p| at.read(p).unwrap()).collect();
            let mut s = RecordStore::open(at.clone()).unwrap();
            let mut types = s.part("types");
            types.insert("bill".into(), Value::Map(Map(vec![("subdomain".into(), Value::Str("bills".into()))])));
            s.set_part("types", types);
            s.commit().unwrap();
            assert_eq!(PLACES.iter().map(|p| at.read(p).unwrap()).collect::<Vec<_>>(), before);
            // a new place holds nothing, and no run has written to it
            let (holds, last) = at.read("bills").unwrap();
            assert!(last.is_some() && holds.get("sequence").is_none(), "{holds:?}");
            let mut s = RecordStore::open(at.clone()).unwrap();
            s.call(br#"{"op":"create","record":{"of":"Ann"},"type":"bill"}"#).unwrap();
            s.commit().unwrap();
            assert_eq!(at.read("bills").unwrap().0.get("sequence"), Some(&Value::Int(1)));
            std::fs::remove_dir_all(&at.folder).unwrap();
        }
    }

    /// Many programs may open a store at the moment another one makes it: each finds no store, or the
    /// whole of it, and none calls it broken.
    #[test]
    fn a_store_may_be_opened_while_another_program_makes_it() {
        for format in Format::EVERY {
            let at = begun("made", format);
            // some open the store, and many more look at its folder alone, which falls between two steps of the
            // maker far more often
            for (rounds, readers, folder_alone) in [(150, 6, false), (100, 24, true)] {
                for _ in 0..rounds {
                    at.clear();
                    let made = std::sync::atomic::AtomicBool::new(false);
                    std::thread::scope(|threads| {
                        for _ in 0..readers {
                            threads.spawn(|| while !made.load(std::sync::atomic::Ordering::Relaxed) {
                                if folder_alone { at.check_folder().unwrap() } else { RecordStore::open(at.clone()).map(|_| ()).unwrap() }
                            });
                        }
                        // the last thread makes the store, and the others stop once it stands, also when it fails
                        let done = std::panic::catch_unwind(|| RecordStore::begin(&at, br#"{"next":{},"records":{},"types":{"bill":{"subdomain":"bills"},"contact":{"subdomain":"people"}}}"#));
                        made.store(true, std::sync::atomic::Ordering::Relaxed);
                        done.unwrap().unwrap();
                    });
                }
            }
            let _ = std::fs::remove_dir_all(&at.folder);
        }
    }

    #[test]
    fn a_folder_holds_one_format() {
        for (kept, asked) in [(Format::Json, Format::Sqlite), (Format::Sqlite, Format::Json)] {
            let at = begun("one", kept);
            let other = Store { folder: at.folder.clone(), format: asked };
            let refused = RecordStore::open(other).err().unwrap();
            assert!(refused.contains(&format!("in the format {}, and the platform declares {}", kept.word(), asked.word())), "{refused}");
            std::fs::remove_dir_all(&at.folder).unwrap();
        }
    }

    /// The runtime refuses a file a person changed, and takes one whose spacing an editor changed.
    #[test]
    fn a_json_store_changed_by_hand_is_refused() {
        let at = begun("hand", Format::Json);
        add(&at, "Ann");
        let file = at.file("people");
        let text = std::fs::read_to_string(&file).unwrap();
        for (from, to, why) in [
            ("\"Ann\"", "\"Eve\"", "differs from its last commit"),
            ("\"name\": \"Ann\"", "\"name\": \"Ann\", \"name\": \"Ann\"", "names `name` twice"),
            ("\"name\": \"Ann\"", "\"name\": \"Ann\", \"note\": null", "unexpected `n`"),
            ("\"place\": \"people\"", "\"place\": \"notes\"", "is not the store of the place people"),
            ("\"layout\": 1,", "\"layout\": 1, \"note\": 1,", "is not the store of the place people"),
            ("\"layout\": 1,", "\"layout\": 2,", "of another layout"),
            ("\n}\n", "\n", "expected `,` or `}`"),
        ] {
            assert!(text.contains(from), "{from}");
            std::fs::write(&file, text.replacen(from, to, 1)).unwrap();
            let refused = RecordStore::open(at.clone()).err().unwrap_or_default();
            assert!(refused.contains(why), "{to} gives {refused:?}");
        }
        std::fs::write(&file, text.replace('\n', "\r\n\t")).unwrap();
        assert_eq!(held(&at), (1, 1));
        std::fs::remove_dir_all(&at.folder).unwrap();
    }
}
