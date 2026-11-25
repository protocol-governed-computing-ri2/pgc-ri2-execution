//! A domain's record store (M6, plan §2 B). One file per domain holds every record the domain keeps,
//! by type and identifier, as canonical JSON:
//!
//! `{"next":{"<type>":<n>},"records":{"<type>":{"<id>":{<fields>}}}}`
//!
//! - **Every write is staged.** The store changes only its copy in memory until the runtime commits.
//! - **A commit is whole or absent.** It writes the new form to a file beside the store, then renames
//!   that file over the store. A run that never commits leaves the file as it was (SM-7a).
//! - **The store assigns each identifier from a counter it keeps,** per type: `1`, `2`, and so on. A
//!   removed record's identifier is never reused. The same commands on the same store give the same
//!   identifiers and the same bytes, so a replay assigns what the first run assigned (EX-17).
//!
//! The platform's store module reaches the store through the host's `pgc.record`, one command at a
//! time. A command is canonical JSON with an `op`:
//!
//! | `op` | Takes | Replies |
//! |---|---|---|
//! | `create` | `type`, `record`, and `id` for a record named by its fields, such as a link | `created` with `id`, or `exists` |
//! | `read` | `type`, `id` | `found` with `record`, or `not_found` |
//! | `update` | `type`, `id`, `record`: the fields to change | `updated` with `record`, or `not_found` |
//! | `remove` | `type`, `id` | `removed`, or `not_found` |
//! | `list` | `type`, and `where`: fields every listed record must hold | `listed` with `records`, each `{id, record}`, by identifier |
//!
//! A malformed command is an error, which stops the module with a trap.

use pgc_ri2_host::Records;
use pgc_ri2_snapshot_format::{canonical_value, from_canonical, Map, Value};
use std::path::PathBuf;

pub struct RecordStore {
    path: PathBuf,
    data: Value,
    staged: bool,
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
    /// Open a domain's store. A store that does not exist yet starts empty.
    pub fn open(path: PathBuf) -> Result<RecordStore, String> {
        let data = match std::fs::read(&path) {
            Ok(bytes) => from_canonical(&bytes).map_err(|e| format!("{}: {}", path.display(), e.0))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Value::Map(Map(vec![("next".into(), Value::Map(Map::default())), ("records".into(), Value::Map(Map::default()))]))
            }
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        Ok(RecordStore { path, data, staged: false })
    }

    /// True when a command changed the copy in memory since the last commit.
    pub fn staged(&self) -> bool {
        self.staged
    }

    /// Write every staged change, whole: a new file beside the store, renamed over it.
    pub fn commit(&mut self) -> Result<(), String> {
        if !self.staged {
            return Ok(());
        }
        let bytes = canonical_value(&self.data).map_err(|e| e.0)?;
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let next = self.path.with_extension("next");
        std::fs::write(&next, &bytes).map_err(|e| e.to_string())?;
        std::fs::File::open(&next).and_then(|f| f.sync_all()).map_err(|e| e.to_string())?;
        std::fs::rename(&next, &self.path).map_err(|e| e.to_string())?;
        self.staged = false;
        Ok(())
    }

    /// The record of type `kind` with identifier `id`, as the store holds it now.
    pub fn get(&self, kind: &str, id: &str) -> Option<Value> {
        self.table(kind).get(id).cloned()
    }

    /// The identifier of the one record of type `kind` whose `field` holds `value`. An error when
    /// more than one does, since the field must then be unique.
    pub fn find(&self, kind: &str, field: &str, value: &str) -> Result<Option<String>, String> {
        let hits: Vec<String> = self.table(kind).0.into_iter()
            .filter(|(_, r)| r.as_map().and_then(|m| m.get(field)).and_then(Value::as_str) == Some(value))
            .map(|(id, _)| id).collect();
        match hits.len() {
            0 => Ok(None),
            1 => Ok(hits.into_iter().next()),
            n => Err(format!("{n} {kind} records hold {field} {value:?}, which must be unique")),
        }
    }

    fn table(&self, kind: &str) -> Map {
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
        let mut data = map(&self.data);
        let mut next = map(data.get("next").unwrap_or(&Value::Map(Map::default())));
        let n = match next.get(kind) {
            Some(Value::Int(n)) => *n,
            _ => 1,
        };
        next.insert(kind.into(), Value::Int(n + 1));
        data.insert("next".into(), Value::Map(next));
        self.data = Value::Map(data);
        n.to_string()
    }

    /// Answer one command. Writes change only the copy in memory.
    pub fn command(&mut self, cmd: &Value) -> Result<Value, String> {
        let cmd = cmd.as_map().ok_or("the command is not a mapping")?;
        let op = text(cmd, "op")?;
        let kind = text(cmd, "type")?.to_string();
        let mut table = self.table(&kind);
        match op {
            "create" => {
                let record = cmd.get("record").filter(|r| r.as_map().is_some()).ok_or("create needs a `record` mapping")?.clone();
                let id = match cmd.get("id") {
                    Some(v) => v.as_str().ok_or("`id` is not text")?.to_string(),
                    None => self.assign(&kind),
                };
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
                table.insert(id, Value::Map(record.clone()));
                self.set_table(&kind, table);
                Ok(reply("updated", vec![("record", Value::Map(record))]))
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

impl Records for RecordStore {
    fn call(&mut self, command: &[u8]) -> Result<Vec<u8>, String> {
        let cmd = from_canonical(command).map_err(|e| format!("the command is not canonical JSON: {}", e.0))?;
        let out = self.command(&cmd)?;
        canonical_value(&out).map_err(|e| e.0)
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
}
