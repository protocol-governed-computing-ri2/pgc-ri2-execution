//! The RI-2 runtime. It runs one request through a sealed snapshot's execution plan (D21, D25). The
//! plan holds every operation, workflow, step, input, handler and route as integer addresses, and
//! the runtime dispatches by address. It reads names only at the edges, through the addresses
//! projection: the request's field names, a component's canonical JSON, a rule's text, the debug log
//! and the record.
//!
//! - **The runtime checks the plan when it opens the snapshot.** It refuses a plan with a missing
//!   field, an address the addresses projection lacks, a route to no step, or a step no route
//!   reaches (EX-5, EX-14). After that check, every read of the plan finds what it reads.
//! - **Every input the intent declares is present.** An entry the person leaves empty arrives as
//!   empty text. The runtime refuses a request that carries a field the intent never declares.
//! - **A run starts only through a grant.** Each start path of a workflow is a grant. Its one command
//!   path admits people and roles, and each other path lets a member, an event or time start the run
//!   (U2). Before the domain's binding seals, no grant is in force, and no run starts.
//! - **The runtime first asks what the platform has proved about the caller** (G4). A [`Caller`] holds
//!   those facts. A caller who proved less than the grant `needs` starts nothing.
//! - **Then it finds the actor the caller acts as.** A role needs a holding. A role the constitution
//!   keeps apart from another starts nothing while one person holds both (G9).
//! - **The caller's account comes next,** when the command path names an `account`. The runtime finds it
//!   by the caller's name, never by an identifier in the request. A caller with no account
//!   is refused, unless the grant admits one because the operation creates the account.
//! - **Record authorization runs before any step,** when the grant names `on_record` (G3). Each
//!   record the request names must belong to the caller's account. An unknown record gets the same
//!   refusal as another account's record.
//! - **A role never acts on its holder's own record where the constitution refuses it** (G8). The runtime
//!   reads the fields that name a person on each record the request names, before any rule runs.
//! - **A state step reaches the domain's records only through a state operation** (D104), and through the
//!   run's [`records::Scope`]: the caller's records, and only the declared types and fields. The
//!   domain keeps one store in `<state>/<namespace>/`, in the format the platform declares
//!   ([`storage`]). The run commits its record changes when it ends in an accepted outcome. A
//!   refusal, a declining outcome or a closure failure commits none of them.
//! - **A check step** evaluates the domain constitution's rules the plan lists, in the shared
//!   condition language.
//! - **A component step** runs the component the plan names, loaded from the snapshot's component leaf
//!   and checked against the digest its binding names.
//! - **A keyed-hash side effect reaches the domain's secret only through the platform's keyed-hash
//!   component** (C14). The runtime reads the secret from `<state>/platform/secrets/<namespace>.secret`, which the
//!   build writes, and hands it to the host, never to a component. A run whose domain has no secret
//!   stops with a closure failure.
//! - **A side effect** reaches the world only through the platform's doors (D23): the effect component
//!   to change it, the observing component to read it. The log lives at
//!   `<state>/platform/intents_and_receipts`. The side effect's `effect` names what its place
//!   `reaches`. A local place is the file `<state>/<namespace>/<place>`. A mail server is the mailbox
//!   its secrets file `<state>/<namespace>/<place>.secrets` declares ([`outside`]).
//! - **A run that cannot go on stops with a closure failure** (EN-9): a component that runs out of
//!   fuel where its step routes no `budget_exhausted`, a trap, an outcome its step does not route, a
//!   step with no component, or a rule that faults. The run still writes a full record (EV-3).
//!
//! **The record holds no content (C-5).** It keeps each request entry, and the caller, as a captured
//! input named by its digest, [`captured_input`], and never writes the value. A checker that knows a
//! value can match it; a reader of the record learns nothing from it (EV-18).
//!
//! Before any run, the runtime reconciles every intent that has no receipt. Each run writes two
//! lines to the platform debug log (D18), which is never evidence, and one execution record.

pub mod address;
pub mod deployment;
pub mod json;
pub mod link;
pub mod listener;
pub mod outside;
pub mod promises;
pub mod records;
pub mod roles;
pub mod storage;

pub use listener::{answer, asker, deliver, federated, deliver_again, inbox, manifest_of, narrowed, outbox, raise_due, relay, relay_with, release, start_as_member, Cause, Delivery};
use listener::{settle_delivery, standing_policy};
use storage::{Format, Store};

use pgc_ri2_conditions::{eval, evaluator, from_value, parse, text_of, truth, Ctx, Env, V};
use pgc_ri2_host::{secret_from_hex, Component, Effects, Host, Keyed, Run, Target};
use pgc_ri2_snapshot_format::{accept, canonical, canonical_value, digest, from_canonical, signature, Map, Value};

/// The public key file `--trust` names, and the key it holds. With no `--trust`, a node finds the key
/// at its fixed place beside the store (`signature::trusted_key`).
static TRUST: std::sync::OnceLock<(PathBuf, String)> = std::sync::OnceLock::new();

/// The node of a deployment this process runs as, which each record it writes names. A process that
/// no deployment started runs on `local`.
static NODE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Name the node this process runs as.
pub fn runs_as(node: &str) -> Result<(), String> {
    NODE.set(node.to_string()).map_err(|_| "a process runs one node".to_string())
}

/// Take `--trust <public key file>` out of a binary's arguments, and trust the key it holds. Each
/// binary calls it first, and parses the rest as before.
pub fn take_trust(args: Vec<String>) -> Result<Vec<String>, String> {
    let mut rest = Vec::new();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        if a == "--trust" {
            let file = it.next().ok_or("--trust needs a public key file")?;
            let key = signature::read_public(Path::new(&file))?;
            TRUST.set((PathBuf::from(&file), key)).map_err(|_| "--trust is given twice".to_string())?;
        } else {
            rest.push(a);
        }
    }
    Ok(rest)
}

/// Acceptance checks 1 to 5, and the operator's signature when the claimed profile asks for one
/// (A-7, A-15): every node verifies the signed snapshot before it runs anything from it.
pub fn verified(dir: &Path) -> Result<accept::Checked, String> {
    let checked = accept::check(dir)?;
    if signature::required(&checked.profile) {
        let trusted = match TRUST.get() {
            Some((_, key)) => key.clone(),
            None => signature::trusted_beside(dir, &checked.claimed)?,
        };
        signature::verify(dir, &trusted)?;
    }
    Ok(checked)
}
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// The first word address. Identities take the addresses below it (D21).
const WORDS: i64 = 100_001;

/// The outcome a step may route when its component runs out of fuel (P13).
const BUDGET_EXHAUSTED: &str = "budget_exhausted";

/// The imports a domain side effect may name, each served by one platform capability (D23, M6).
/// The outside systems this runtime reaches, by the identity a side effect's `reaches` names.
const LOCAL_PLACE: &str = "platform::PPOS_LOCAL_PLACE";
const MAIL_SERVER: &str = "platform::PPOS_MAIL_SERVER";
const MUTATE_EXTERNAL: &str = "mutate_external";
const OBSERVE_EXTERNAL: &str = "observe_external";
const KEYED_HASH: &str = "keyed_hash";

/// The file that holds a domain's secret, under the runtime's data folder (C14-2). The platform
/// holds it in its own folder, apart from the domain's places, so no place can share its name.
pub fn secret_path(state: &Path, namespace: &str) -> PathBuf {
    state.join("platform").join("secrets").join(format!("{namespace}.secret"))
}

/// What one test of a check states: the address that a refusal names, its check, and what the caller reads.
struct Stated<'a> {
    rule: String,
    check: &'a str,
    says: Option<String>,
}

#[derive(Clone)]
pub struct Snapshot {
    pub identity: String,
    /// The folder the snapshot was accepted from. The runtime loads each component from its component
    /// leaf here, and from nowhere else (RP2).
    pub dir: PathBuf,
    /// The profile the snapshot claims.
    pub claimed: String,
    artifacts: HashMap<String, Value>,
    plan: Value,
    names: HashMap<i64, String>,
    words: HashMap<String, i64>,
}

/// An operation the plan serves, and what a person enters for it.
pub struct Operation {
    pub operation: String,
    /// Each input, with how the command path describes it.
    pub inputs: Vec<(String, String)>,
    /// The name each actor declared in the operation's namespace is called by.
    pub actors: Vec<String>,
    /// True when the command path finds the caller's account, so the operation acts on the caller's own
    /// records.
    pub account: bool,
    /// True when its intent declares no change, so a run of it only reads.
    pub reads_only: bool,
    /// The outcomes its workflow declares, in order.
    pub outcomes: Vec<String>,
    /// What its side effect asks an outside system, when it reaches one: `list`, `open`, `mark` or
    /// `send`.
    pub asks: Option<String>,
    /// The namespace of the domain that serves it.
    pub namespace: String,
    /// Each entry its intent declares, typed, so a page can draw the right control for it.
    pub fields: Vec<Field>,
    /// The views it may open (P-5): the subdomain of each record type it lists, a bounded selection
    /// of records. An operation that finds the caller's account opens none, since a view holds
    /// every record of its subdomain.
    pub views: Vec<String>,
}

/// One entry an operation takes, as its intent declares it.
pub struct Field {
    pub name: String,
    /// How the command path describes the entry to a person.
    pub hint: String,
    /// The entry's type: `text`, `yes_no` and so on.
    pub holds: String,
    pub required: bool,
    /// The value the run takes when the entry is left empty.
    pub when_empty: Option<Value>,
}

/// The fact a sign-in link proves: the person controls the address they signed in with (R1).
pub const CONTROLS_THE_ADDRESS: &str = "controls_the_address";

/// Who asks for a run: the name the platform knows them by, the role they choose to act in, and the
/// facts the platform has proved about them. A workflow's command path names the facts it needs (B-5),
/// so a caller who proved less starts nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    pub name: String,
    pub role: Option<String>,
    proved: BTreeSet<&'static str>,
}

/// The mark between a caller's name and the role they act in, inside [`Caller::text`]: no name holds it.
const ROLE_MARK: char = '\u{1f}';

impl Caller {
    /// A person who signed in, by a mailed link or through the member that signs them in. A person
    /// with no name has proved nothing.
    pub fn signed_in(name: &str, role: Option<&str>) -> Caller {
        let proved = if name.is_empty() { BTreeSet::new() } else { BTreeSet::from([CONTROLS_THE_ADDRESS]) };
        Caller { name: name.to_string(), role: role.map(String::from), proved }
    }

    /// A caller who only states a name. They have proved nothing.
    pub fn declared(name: &str, role: Option<&str>) -> Caller {
        Caller { name: name.to_string(), role: role.map(String::from), proved: BTreeSet::new() }
    }

    /// The caller as one text, which the records keep by digest: the name, then the role they act in.
    pub fn text(&self) -> String {
        match &self.role {
            Some(role) => format!("{}{ROLE_MARK}{role}", self.name),
            None => self.name.clone(),
        }
    }

    /// What a step's guard compares with the name it admits: the role the caller acts in, or their name.
    fn acts_as(&self) -> &str {
        self.role.as_deref().unwrap_or(&self.name)
    }
}

/// A signed-in person as a member knows them (D138). A member that identifies its people through
/// another member's service asks that service about the address the person proved, under the
/// manifest's permit, and knows the person only by the reference the reply gives. A person that
/// service does not know reaches the member with no name, so they have proved nothing there.
pub fn person_at(snap: &Snapshot, places: &Places, signed_in: &str) -> Caller {
    let ns = snap.operations().first().map(|o| o.namespace.clone()).unwrap_or_default();
    match snap.signs_in_through() {
        Some(contract) if !signed_in.is_empty() => Caller::signed_in(&known_as(places, &ns, &contract, signed_in).flatten().unwrap_or_default(), None),
        _ => Caller::signed_in(signed_in, None),
    }
}

/// The reference the member behind `contract` gives domain `ns` for the person who proved `address`:
/// none when it knows no such person, and no answer at all when the ask gets no reply.
fn known_as(places: &Places, ns: &str, contract: &str, address: &str) -> Option<Option<String>> {
    let takes = Map(vec![("name".to_string(), Value::Str(address.to_string()))]);
    let (_, gives) = places.ask.as_ref().and_then(|ask| ask(ns, contract, &takes))?;
    Some(gives.get("reference").and_then(Value::as_str).filter(|r| !r.is_empty()).map(String::from))
}

/// Where a run keeps its data. Components come only from the snapshot's component leaves.
#[derive(Clone)]
pub struct Places {
    pub data: PathBuf,
    /// The format the platform keeps its stores in, as the release seals it (C3-4).
    pub format: Format,
    /// How an ask step reaches another member's interactive service (`2g` §7.3). None reaches
    /// nobody, so every ask step ends in `no_reply`.
    pub ask: Option<Asker>,
}

impl Places {
    /// The places the runs of `snap` use under the folder `data`.
    pub fn of(snap: &Snapshot, data: &Path, ask: Option<Asker>) -> Result<Places, String> {
        Places::shared(std::slice::from_ref(snap), data, ask)
    }

    /// The places the runs of several releases share under the folder `data`, as one server runs
    /// them. An error when their platforms keep their stores in different formats.
    pub fn shared(snaps: &[Snapshot], data: &Path, ask: Option<Asker>) -> Result<Places, String> {
        let first = snaps.first().ok_or("no release to run")?;
        let format = first.store_format()?;
        for snap in &snaps[1..] {
            let other = snap.store_format()?;
            if other != format {
                return Err(format!("{} keeps its stores in the format {}, and {} in {}, so one process cannot run both",
                    first.dir.display(), format.word(), snap.dir.display(), other.word()));
            }
        }
        Ok(Places { data: data.to_path_buf(), format, ask })
    }

    /// Where the domain `ns` keeps its store.
    pub fn store(&self, ns: &str) -> Store {
        Store { folder: self.data.join(ns), format: self.format }
    }
}

/// An interactive request, as the caller's run makes it: the caller's namespace, the provider's
/// service contract, and the fields the request takes. It gives the reply's outcome and fields, or
/// nothing when no reply arrives in time. The reply's fields live only in the run that asked.
pub type Asker = Rc<dyn Fn(&str, &str, &Map) -> Option<(String, Map)>>;

/// One step of a run's path.
#[derive(Default)]
pub struct Step {
    /// The step's identity in its workflow (S6).
    pub step: String,
    pub contract: String,
    pub component: Option<String>,
    pub module: Option<String>,
    /// The platform effect component a side effect ran through (D23).
    pub effect_module: Option<String>,
    pub outcome: String,
    pub fuel: u64,
    /// The fuel the step earned: its base, its request's bytes and the records it read (B1).
    pub credit: u64,
    pub outputs: Map,
    /// Why the run stopped at this step, for a closure failure.
    pub stopped: Option<String>,
    /// Where the run went next: the next step, `end:<outcome>`, or `stopped`.
    pub continuation: String,
}

/// One row of a domain's separations (B-9): roles nobody holds together, or the operations a role
/// never runs on its holder's own record.
pub struct Separation {
    /// The row that states it, as `<constitution>#<requirement>`.
    pub rule: String,
    /// The roles kept apart, by the name a caller gives each.
    pub roles: Vec<String>,
    /// The operations whose run in a role the row refuses on the holder's own record.
    pub refuses_own: Vec<String>,
    /// What a caller refused on their own record reads.
    pub says: String,
}

/// The key of a holding in a store's `roles` part: the domain's own reference for the principal,
/// then the role. The store holds no name.
pub fn holding_key(data: &Path, ns: &str, principal: &str, role: &str) -> Result<String, String> {
    Ok(format!("{}#{role}", reference(data, ns, "principal", principal)?))
}

/// What a run gave.
pub struct Ran {
    pub operation: String,
    pub outcome: String,
    pub result_class: String,
    /// The rule that refused the request, if one did.
    pub refused_by: Option<String>,
    pub says: Option<String>,
    /// Why the run could not go on, for a closure failure (EN-9).
    pub failure: Option<String>,
    /// What the run lacked when no step of its path lacked it: `STORE`, a store that takes its commit.
    pub lacked: Option<&'static str>,
    pub rules: Vec<(String, bool)>,
    pub path: Vec<Step>,
    pub workflow: String,
    /// Every artifact the run read its rules or its steps from.
    pub closure: BTreeSet<String>,
    pub request_digest: String,
    /// The request as it was sent: every declared input, and an empty one with the value it then takes.
    pub request: Map,
    /// Each entry as the run read it: one left out is filled, and one that finds its record by a field
    /// holds that record's identity.
    pub read: Map,
    /// The digest of the operation, the caller and the request together.
    pub interaction_digest: String,
    /// Each event the run announced (O-4), as `{event, carries}`, by event identity.
    pub announced: Vec<Value>,
    /// For a retry under a request identity already bound: the run whose committed outcome it
    /// returns. Such a retry runs no step and changes nothing.
    pub replay_of: Option<String>,
    /// The public response: each output the workflow returns, taken from the step that ended the
    /// run. Every client shows this and nothing else (H5).
    pub response: Map,
    /// How many attempts the run took: more than one when a commit lost the revision check.
    pub attempts: usize,
    /// The place the run's commit wrote, whose chain holds its execution record:
    /// its workflow's subdomain, or [`records::DOMAIN`].
    pub place: String,
    /// The execution record the run's commit published under its place's lock, if it did.
    pub published: Option<String>,
    /// The run's effect key (D131), from its cause or request identity. A run that runs again after
    /// a stop gives each side effect the key it had, so the platform's door replays its receipt.
    pub effect_key: String,
    /// The run's identity, once its commit holds (H10). Its execution record names it.
    pub run: Option<String>,
    /// For a run a command started: who acted, as the domain's own reference for them, and the role
    /// they acted in (`2e` §3.8).
    pub principal: Option<String>,
    pub role: Option<String>,
}

fn int(v: Option<&Value>) -> i64 {
    if let Some(Value::Int(n)) = v { *n } else { 0 }
}

fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key).map(Value::list).unwrap_or(&[])
}

fn is_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The format the platform's one `storage` artifact declares for its domains' stores (C3-4), among
/// the artifacts a release seals.
fn format_in<'a>(artifacts: impl Iterator<Item = &'a Value>) -> Result<Format, String> {
    let declared: Vec<&str> = artifacts.filter(|a| a.str_at(&["envelope", "kind"]) == Some("storage")).map(|a| a.str_at(&["declaration", "format"]).unwrap_or("none")).collect();
    match declared[..] {
        [word] => Format::named(word).ok_or_else(|| format!("the platform's storage declares the format {word}, which this runtime does not keep")),
        _ => Err(format!("the release seals {} storage artifacts, and its platform declares one", declared.len())),
    }
}

impl Snapshot {
    /// The format the platform keeps its domains' stores in (C3-4).
    pub fn store_format(&self) -> Result<Format, String> {
        format_in(self.artifacts.values())
    }

    /// Where the domain `ns` keeps its store under the folder `data`.
    pub fn store(&self, data: &Path, ns: &str) -> Result<Store, String> {
        Ok(Store { folder: data.join(ns), format: self.store_format()? })
    }

    /// Read a snapshot after acceptance checks 1 to 5, with its addresses and its execution plan,
    /// and check the plan.
    /// Open a snapshot to run requests: only a complete snapshot runs, one whose every member holds
    /// its policy, behavior and binding (D41). A component check reads a snapshot before its binding
    /// part exists, so it opens it with `open`.
    pub fn open_complete(dir: &Path) -> Result<Snapshot, String> {
        let snap = Snapshot::open(dir)?;
        let root = from_canonical(&std::fs::read(dir.join("root.json")).map_err(|e| e.to_string())?).map_err(|r| r.0)?;
        // a member whose steps name no component binds nothing, so it needs no binding part (D104):
        // it is complete with its policy and behavior, while every component step is bound
        let parts = pgc_ri2_snapshot_format::parts_of(&root);
        let members: BTreeSet<&str> = parts.iter().map(|(m, _)| m.as_str()).collect();
        let without_binding = members.iter().all(|m| ["policy", "behavior"].iter().all(|p| parts.iter().any(|(m2, p2)| m2 == m && p2 == p)));
        let unbound = snap.workflows().iter().flat_map(|w| list(w, "steps")).filter_map(|st| st.get("handler"))
            .any(|h| h.get("component").is_some() && h.str_at(&["module"]).unwrap_or("").is_empty());
        if !pgc_ri2_snapshot_format::complete(&root) && !(without_binding && !unbound) {
            let held: Vec<String> = parts.into_iter().map(|(m, p)| format!("{m}.{p}")).collect();
            return Err(format!("the snapshot is not complete: it holds {}, and only a snapshot whose every member holds policy, behavior and binding runs", held.join(", ")));
        }
        Ok(snap)
    }

    pub fn open(dir: &Path) -> Result<Snapshot, String> {
        let checked = verified(dir)?;
        let artifacts = accept::artifacts(dir)?.into_iter().collect();
        let projection = |name: &str| -> Result<Value, String> {
            let leaf = accept::leaf(dir, name).map_err(|e| format!("{e}; the claimed profile must select the {name} projection (D21)"))?;
            from_canonical(&leaf.bytes).map_err(|r| format!("{name}: {}", r.0))
        };
        let plan = projection("execution_plan")?;
        let mut names = HashMap::new();
        let mut words = HashMap::new();
        for row in projection("addresses")?.list() {
            let (a, n) = (int(row.get("address")), row.str_at(&["name"]).unwrap_or("").to_string());
            if row.str_at(&["range"]) == Some("word") {
                words.insert(n.clone(), a);
            }
            names.insert(a, n);
        }
        let snap = Snapshot { identity: checked.identity, dir: dir.to_path_buf(), claimed: checked.claimed, artifacts, plan, names, words };
        snap.check_plan().map_err(|e| format!("the execution plan does not hold: {e}"))?;
        snap.requirements_met(&Host::default())?;
        promises::no_signing_key(&snap)?;
        promises::operating_model_kept(snap.artifacts.values())?;
        Ok(snap)
    }

    fn name(&self, a: i64) -> Result<&str, String> {
        self.names.get(&a).map(String::as_str).ok_or_else(|| format!("the plan names address {a}, which the addresses projection lacks"))
    }

    fn artifact(&self, a: i64) -> Result<&Value, String> {
        let n = self.name(a)?;
        self.artifacts.get(n).ok_or_else(|| format!("the snapshot holds no {n}"))
    }

    /// The structural check of the plan (EX-5, EX-14): every field present, every address known,
    /// every route to a step of the same workflow, and every step reached from the first.
    /// The record type a record type's records are kept under, and the field that names their owner.
    fn record_type(&self, identity: &str) -> Result<(String, Option<String>), String> {
        let a = self.artifacts.get(identity).ok_or_else(|| format!("the snapshot holds no record type {identity}"))?;
        if a.str_at(&["envelope", "kind"]) != Some("record_type") {
            return Err(format!("{identity} is not a record type"));
        }
        let object = a.str_at(&["declaration", "object"]).ok_or_else(|| format!("{identity} names no object"))?;
        Ok((object.to_string(), a.str_at(&["declaration", "object_owner"]).map(String::from)))
    }

    /// Every record type the namespace declares: its record types and its relation types.
    fn record_types(&self, ns: &str) -> Result<HashMap<String, records::RecordType>, String> {
        let mut out = HashMap::new();
        let prefix = format!("{ns}::");
        for (id, a) in self.artifacts.iter().filter(|(id, _)| id.starts_with(&prefix)) {
            match a.str_at(&["envelope", "kind"]) {
                Some("record_type") => {
                    let (object, owner) = self.record_type(id)?;
                    let declared = list(a.get("declaration").unwrap_or(&Value::Int(0)), "fields");
                    let name = |f: &Value| f.str_at(&["name"]).map(String::from);
                    let fields = declared.iter().filter_map(name).collect();
                    let required = declared.iter().filter(|f| f.get("required") == Some(&Value::Bool(true))).filter_map(name).collect();
                    let unique = declared.iter().filter_map(|f| Some((name(f)?, f.str_at(&["unique_within"])?.to_string()))).collect();
                    // an identity of named fields, and how two identities compare (S1)
                    let identity = match a.at(&["declaration", "identified_by"]) {
                        Some(Value::List(l)) => l.iter().filter_map(Value::as_str).map(String::from).collect(),
                        _ => Vec::new(),
                    };
                    let loose = a.str_at(&["declaration", "same_when"]) == Some("ignoring_case_and_repeated_spaces");
                    let keyed = a.str_at(&["declaration", "identified_by"]) == Some("keyed_address");
                    let numbered = declared.iter().filter_map(|f| Some((name(f)?, f.get("numbered_within")?.list().iter().filter_map(Value::as_str).map(String::from).collect()))).collect();
                    let reserves = a.at(&["declaration", "reserves"]).map(Value::list).unwrap_or(&[]).iter().filter_map(Value::as_str).map(String::from).collect();
                    let kinds = declared.iter().filter_map(|f| Some((name(f)?, f.str_at(&["type"])?.to_string()))).collect();
                    let held_in = declared.iter().filter_map(|f| Some((name(f)?, f.get("held_in")?.list().iter().filter_map(Value::as_str).map(String::from).collect()))).collect();
                    out.insert(object, records::RecordType { fields, owner, ends: None, required, unique, identity, loose, cardinality: None, keyed, numbered, reserves, kinds, held_in });
                }
                Some("relation_type") => {
                    let link = a.str_at(&["declaration", "link"]).ok_or_else(|| format!("{id} names no link"))?;
                    let end = |k: &str| a.str_at(&["declaration", k]).ok_or_else(|| format!("{id} names no {k}")).and_then(|t| self.record_type(t)).map(|(o, _)| o);
                    let (from, to) = (end("from")?, end("to")?);
                    let fields = vec![from.clone(), to.clone()];
                    let cardinality = a.str_at(&["declaration", "cardinality"]).map(String::from);
                    out.insert(link.to_string(), records::RecordType { required: fields.clone(), fields, ends: Some((from, to)), cardinality, ..Default::default() });
                }
                _ => {}
            }
        }
        Ok(out)
    }

    /// The changes a run of `workflow` may make (K2, K5), from the `affects` of its intent. A record type
    /// changes by its declared transition: one with no `from` creates a record, one that keeps its
    /// state updates it, and one into a final state removes it. A record that keeps its lifecycle in
    /// a field stays, and a transition into a final state updates it. A relation type is created when the
    /// intent `adds` it, and removed when the intent `ends` it. An intent with no `affects` grants
    /// nothing, so its run only reads. A run reads each type its intent affects or `reads`, and no
    /// other (M5).
    fn grant(&self, workflow: &str) -> Result<records::Grant, String> {
        let wf = *self.ids_of(workflow).ok_or_else(|| format!("the plan holds no workflow {workflow}"))?;
        let entry = self.workflows().into_iter().find(|w| int(w.get("workflow")) == wf).ok_or_else(|| format!("the plan holds no workflow {workflow}"))?;
        let intent = format!("the intent of {workflow}");
        let declared = self.artifact(int(entry.get("workflow")))?;
        let mut grant = records::Grant::new();
        for a in declared.at(&["declaration", "intent", "affects"]).map(Value::list).unwrap_or(&[]) {
            let target = a.str_at(&["target"]).ok_or_else(|| format!("{intent} affects no target"))?;
            let t = self.artifacts.get(target).ok_or_else(|| format!("the snapshot holds no {target}"))?;
            let change = match t.str_at(&["envelope", "kind"]) {
                Some("record_type") => {
                    let to = a.str_at(&["to"]).ok_or_else(|| format!("{intent} changes {target} to no state"))?;
                    let finals = t.at(&["declaration", "lifecycle", "final"]).map(Value::list).unwrap_or(&[]);
                    let kept_in_field = t.at(&["declaration", "fields"]).map(Value::list).unwrap_or(&[])
                        .iter().any(|f| f.str_at(&["role"]) == Some("lifecycle"));
                    match from_states(a).as_deref() {
                        None => "create",
                        Some([from]) if from == to => "update",
                        // a workflow that calls DELETE_RECORD on the type removes it, whatever field keeps its state (D104)
                        Some(_) if finals.iter().any(|f| f.as_str() == Some(to)) && (!kept_in_field || list(entry, "steps").iter()
                            .filter_map(|st| st.get("handler")).any(|h| self.name(int(h.get("state"))).ok() == Some("delete")
                                && self.name(int(h.get("record_type"))).ok() == Some(target))) => "remove",
                        Some(_) => "update",
                    }
                }
                Some("relation_type") => match a.str_at(&["link"]) {
                    Some("adds") => "create",
                    Some("ends") => "remove",
                    _ => return Err(format!("{intent} changes the link {target}, and says neither adds nor ends")),
                },
                _ => return Err(format!("{intent} affects {target}, which is no object or relation type")),
            };
            let name = t.str_at(&["declaration", "object"]).or_else(|| t.str_at(&["declaration", "link"]))
                .ok_or_else(|| format!("{target} names no record type"))?;
            grant.insert((name.to_string(), change));
            grant.insert((name.to_string(), "read"));
        }
        for r in declared.at(&["declaration", "intent", "reads"]).map(Value::list).unwrap_or(&[]) {
            let target = r.as_str().ok_or_else(|| format!("{intent} reads no identity"))?;
            let t = self.artifacts.get(target).ok_or_else(|| format!("the snapshot holds no {target}"))?;
            let name = t.str_at(&["declaration", "object"]).or_else(|| t.str_at(&["declaration", "link"]))
                .ok_or_else(|| format!("{target} names no record type"))?;
            grant.insert((name.to_string(), "read"));
        }
        Ok(grant)
    }

    /// What a domain's profile says the domain serves (P-2), for a page that names the domain.
    pub fn subjects(&self, ns: &str) -> Option<&str> {
        self.artifacts.iter().find(|(id, a)| id.starts_with(&format!("{ns}::")) && a.str_at(&["envelope", "kind"]) == Some("domain_profile"))
            .and_then(|(_, a)| a.str_at(&["declaration", "subjects"]))
    }

    /// The event `workflow` announces, by its address, with the identifier of each record it
    /// carries, from the records the run changed. It announces only when the run changed a record of
    /// every state it carries. An event that carries nothing announces only when the run ends in the
    /// outcome of its own name, the workflow's success (D53, D64).
    fn announced(&self, workflow: &str, outcome: &str, changed: &[Value]) -> Vec<Value> {
        let Some(event) = self.artifacts.get(workflow).and_then(|w| w.at(&["declaration", "EV"])) else { return Vec::new() };
        let name = event.str_at(&["event"]).unwrap_or("");
        let carries = event.get("carries").and_then(Value::as_map).map(|m| m.0.as_slice()).unwrap_or(&[]);
        if carries.is_empty() && name != outcome {
            return Vec::new();
        }
        let mut carried = Vec::new();
        for (state, _) in carries {
            match changed.iter().find(|c| c.str_at(&["type"]) == Some(state.as_str())).and_then(|c| c.str_at(&["id"])) {
                Some(record) => carried.push(map(vec![("record", s(record)), ("state", s(state))])),
                None => return Vec::new(),
            }
        }
        vec![map(vec![("carries", Value::List(carried)), ("event", s(&format!("{workflow}#EV/{name}")))])]
    }

    /// What an event declares, by its address: `<workflow>#EV/<name>`.
    pub(crate) fn event(&self, address: &str) -> Option<&Value> {
        let (workflow, name) = address.split_once("#EV/")?;
        self.artifacts.get(workflow)?.at(&["declaration", "EV"]).filter(|e| e.str_at(&["event"]) == Some(name))
    }

    /// The address of an identity the plan names.
    fn ids_of(&self, identity: &str) -> Option<&i64> {
        self.names.iter().find(|(a, n)| **a < WORDS && n.as_str() == identity).map(|(a, _)| a)
    }

    /// Each component leaf's component imports only what this host provides. The components declare what
    /// the snapshot needs of a runtime, and a runtime that lacks an import refuses the snapshot
    /// before anything runs (RP3).
    fn requirements_met(&self, host: &Host) -> Result<(), String> {
        let root = from_canonical(&std::fs::read(self.dir.join("root.json")).map_err(|e| e.to_string())?).map_err(|r| r.0)?;
        for leaf in pgc_ri2_snapshot_format::listed(&root)?.iter().filter(|l| l.str_at(&["type"]) == Some("component")) {
            let name = leaf.str_at(&["name"]).unwrap_or("");
            let bytes = pgc_ri2_snapshot_format::accept::leaf_of(&self.dir, "component", name).map_err(|e| format!("the component leaf of {name}: {e}"))?.bytes;
            unmet(name, &host.load(&bytes)?)?;
        }
        Ok(())
    }

    /// The import a door serves.
    fn serves(&self, capability: &str) -> Option<&str> {
        self.artifacts.get(capability).and_then(|a| a.str_at(&["declaration", "serves"]))
    }

    /// What one test of a check states, from its row in the plan: the address that a refusal names, its check, and its words. A
    /// test of the workflow's own stands in the guard of its step, and one that workflows share in their constitution.
    fn stated(&self, test: &Value, workflow: &Value, step: &str) -> Result<Stated<'_>, String> {
        let name = self.name(int(test.get("test")))?;
        let missing = |what: &str| format!("runs {name}, which {what}");
        if int(test.get("constitution")) == 0 {
            let id = workflow.str_at(&["envelope", "identity"]).unwrap_or("");
            let own = self.artifacts.get(id).and_then(|w| w.at(&["declaration", "GD"])).map(Value::list).unwrap_or(&[]).iter()
                .find(|g| g.str_at(&["step"]) == Some(step)).and_then(|g| g.get("tests")).map(Value::list).unwrap_or(&[]).iter()
                .find(|t| t.str_at(&["guard"]) == Some(name)).ok_or_else(|| missing("no guard of its step states"))?;
            return Ok(Stated {
                rule: format!("{id}#GD/{step}/{name}"),
                check: own.str_at(&["check"]).ok_or_else(|| missing("states no check"))?,
                says: own.str_at(&["says"]).map(String::from),
            });
        }
        let id = self.name(int(test.get("constitution")))?;
        let law = self.artifact(int(test.get("constitution")))?.get("declaration").ok_or("a constitution without a declaration")?;
        let condition = list(law, "conditions").iter().find(|c| c.str_at(&["condition"]) == Some(name) && c.str_at(&["over"]) == Some("value"))
            .ok_or_else(|| missing(&format!("{id} states over no value")))?;
        let row = list(law, "enforcement").iter().find(|x| x.str_at(&["refuses_when"]) == Some(name)).and_then(|x| x.str_at(&["requirement"]))
            .ok_or_else(|| missing(&format!("no row of {id} refuses")))?;
        Ok(Stated {
            rule: format!("{id}#{row}"),
            check: condition.str_at(&["check"]).ok_or_else(|| missing("states no check"))?,
            says: condition.str_at(&["says"]).and_then(said),
        })
    }

    fn check_plan(&self) -> Result<(), String> {
        let num = |v: &Value, k: &str, at: &str| -> Result<i64, String> {
            match v.get(k) {
                Some(Value::Int(n)) => Ok(*n),
                _ => Err(format!("{at} has no number {k}")),
            }
        };
        let lst = |v: &'_ Value, k: &str, at: &str| -> Result<Vec<Value>, String> {
            match v.get(k) {
                Some(Value::List(l)) => Ok(l.clone()),
                _ => Err(format!("{at} has no list {k}")),
            }
        };
        let identity = |a: i64, at: &str| -> Result<(), String> {
            if a <= 0 || a >= WORDS {
                return Err(format!("{at} names {a}, which is no identity address"));
            }
            self.artifact(a).map(|_| ()).map_err(|e| format!("{at}: {e}"))
        };
        let word = |a: i64, at: &str| -> Result<(), String> {
            if a < WORDS || self.names.get(&a).is_none_or(|n| self.words.get(n) != Some(&a)) {
                return Err(format!("{at} names {a}, which is no word address"));
            }
            Ok(())
        };
        let optional = |a: i64, at: &str| if a == 0 { Ok(()) } else { identity(a, at) };

        match self.plan.get("debug_log") {
            Some(Value::Int(0)) => {}
            Some(log @ Value::Map(_)) => {
                identity(num(log, "log", "the debug log")?, "the debug log")?;
                if num(log, "keeps", "the debug log")? <= 0 {
                    return Err("the debug log keeps no lines".into());
                }
            }
            _ => return Err("the plan names no debug log, and no 0 for none".into()),
        }

        let mut served = HashSet::new();
        for w in lst(&self.plan, "workflows", "the plan")? {
            let at = format!("workflow {}", num(&w, "workflow", "a workflow")?);
            identity(num(&w, "workflow", &at)?, &at)?;
            served.insert(num(&w, "workflow", &at)?);
            for i in lst(&w, "inputs", &at)? {
                word(int(Some(&i)), &format!("{at} input"))?;
            }
            let steps = lst(&w, "steps", &at)?;
            // each step's identity is a word, and its address: routes and inputs name it (S6)
            let contracts: HashSet<i64> = steps.iter().map(|s| int(s.get("step"))).collect();
            if contracts.len() != steps.len() || steps.is_empty() {
                return Err(format!("{at} has no steps, or two steps with one identity"));
            }
            let first = num(&w, "first", &at)?;
            if !contracts.contains(&first) {
                return Err(format!("{at} starts at {first}, which is none of its steps"));
            }
            let mut next_of: HashMap<i64, Vec<i64>> = HashMap::new();
            for step in &steps {
                let contract = num(step, "step", &at)?;
                let sat = format!("{at} step {contract}");
                word(contract, &sat)?;
                // an ask step names another member's contract as text, which the snapshot does not hold (S11)
                let asks = step.at(&["handler", "ask"]).is_some();
                if asks {
                    if num(step, "contract", &sat)? != 0 || !step.str_at(&["handler", "ask"]).is_some_and(|c| c.contains("::")) {
                        return Err(format!("{sat} asks, and names a contract of its own or no contract identity to ask"));
                    }
                } else {
                    identity(num(step, "contract", &sat)?, &sat)?;
                }
                for i in lst(step, "inputs", &sat)? {
                    word(num(&i, "input", &sat)?, &sat)?;
                    word(num(&i, "field", &sat)?, &sat)?;
                    let from = num(&i, "from", &sat)?;
                    if from != 0 && !contracts.contains(&from) {
                        return Err(format!("{sat} takes an input from {from}, which is none of its workflow's steps"));
                    }
                }
                let on = lst(step, "on", &sat)?;
                if on.is_empty() {
                    return Err(format!("{sat} routes no outcome"));
                }
                for r in &on {
                    word(num(r, "outcome", &sat)?, &sat)?;
                    match (r.get("next"), r.get("end")) {
                        (Some(Value::Int(n)), None) if contracts.contains(n) => next_of.entry(contract).or_default().push(*n),
                        (None, Some(Value::Int(e))) => word(*e, &sat)?,
                        _ => return Err(format!("{sat} routes an outcome to no step of its workflow and no end")),
                    }
                }
                let handler = step.get("handler").ok_or_else(|| format!("{sat} has no handler"))?;
                match (handler.get("check"), handler.get("component")) {
                    (Some(Value::List(rules)), None) => {
                        for r in rules {
                            let test = num(r, "test", &sat)?;
                            word(test, &sat)?;
                            for e in lst(r, "entries", &sat)? {
                                word(int(Some(&e)), &sat)?;
                            }
                            optional(num(r, "constitution", &sat)?, &sat)?;
                            self.stated(r, self.artifact(num(&w, "workflow", &at)?)?, self.name(contract)?).map_err(|e| format!("{sat} {e}"))?;
                        }
                    }
                    (None, Some(Value::Int(component))) => {
                        identity(*component, &sat)?;
                        optional(num(handler, "binding", &sat)?, &sat)?;
                        let module = handler.str_at(&["module"]).ok_or_else(|| format!("{sat} names no component, and no empty text for none"))?;
                        if !module.is_empty() && !is_digest(module) {
                            return Err(format!("{sat} names a component that is no digest"));
                        }
                        // a bound component earns its fuel from a base and two rates (B1), and an unbound one has none
                        let (base, per_record, per_byte) = (num(handler, "base", &sat)?, num(handler, "per_record", &sat)?, num(handler, "per_byte", &sat)?);
                        if module.is_empty() != (base == 0) || base < 0 || per_record < 0 || per_byte < 0 {
                            return Err(format!("{sat} gives its component a base of {base} and rates of {per_record} and {per_byte}, and a bound component needs a base of at least one and no rate below none"));
                        }
                        if let Some(effect) = handler.get("effect") {
                            identity(num(effect, "capability", &sat)?, &sat)?;
                            if !effect.str_at(&["module"]).is_some_and(is_digest) {
                                return Err(format!("{sat} names an effect component that is no digest"));
                            }
                            // a step without its binding yet names no place
                            let place = num(handler, "place", &sat)?;
                            if place != 0 || !module.is_empty() {
                                word(place, &sat)?;
                            }
                        }
                    }
                    // an ask step names the reply fields it uses, each a word (S11)
                    (None, None) if asks => {
                        for g in lst(handler, "gives", &sat)? {
                            word(int(Some(&g)), &sat)?;
                        }
                    }
                    // a state step calls one of the platform's eight state operations (D104)
                    (None, None) if handler.get("state").is_some() => {
                        word(num(handler, "state", &sat)?, &sat)?;
                        identity(num(handler, "record_type", &sat)?, &sat)?;
                    }
                    _ => return Err(format!("{sat} has a handler that is neither a check, a component, a state operation nor an ask")),
                }
            }
            for c in lst(&w, "classes", &at)? {
                word(num(&c, "outcome", &at)?, &at)?;
                word(num(&c, "class", &at)?, &at)?;
            }
            let mut reached = HashSet::from([first]);
            let mut todo = vec![first];
            while let Some(s) = todo.pop() {
                for n in next_of.get(&s).into_iter().flatten() {
                    if reached.insert(*n) {
                        todo.push(*n);
                    }
                }
            }
            if let Some(lost) = contracts.iter().find(|c| !reached.contains(c)) {
                return Err(format!("{at} has step {lost}, which no route reaches"));
            }
        }

        for o in lst(&self.plan, "operations", "the plan")? {
            let at = "an operation";
            word(num(&o, "operation", at)?, at)?;
            let workflow = num(&o, "workflow", at)?;
            if !served.contains(&workflow) {
                return Err(format!("an operation names workflow {workflow}, which the plan does not hold"));
            }
            // the grants of an operation are its own workflow's, or none before the binding seals
            let auth = num(&o, "security", at)?;
            if auth != 0 {
                let a = self.artifact(auth)?;
                if auth != workflow {
                    return Err(format!("an operation takes its grants from {}, which is not its workflow", self.name(auth)?));
                }
                if a.str_at(&["declaration", "refuses_with"]).is_none_or(str::is_empty) || a.at(&["declaration", "TI"]).map(Value::list).unwrap_or(&[]).is_empty() {
                    return Err(format!("{} holds no start path, or says nothing to a caller it refuses", self.name(auth)?));
                }
                let grant = command_grant(a);
                if grant.is_some_and(|g| list(g, "actors").is_empty() || list(g, "needs").is_empty()) {
                    return Err(format!("{} grants a command to no actor, or needs no fact about its caller", self.name(auth)?));
                }
                let on = grant.map(|g| list(g, "on_record")).unwrap_or(&[]);
                if let Some(account) = grant.and_then(|g| g.get("account")) {
                    self.record_type(account.str_at(&["record_type"]).ok_or("an account names no record type")?)?;
                    if !matches!(account.str_at(&["if_none"]), Some("refuse" | "admit")) || account.str_at(&["field"]).is_none() {
                        return Err(format!("{} names an account with no field, or no if_none of refuse or admit", self.name(auth)?));
                    }
                }
                if !on.is_empty() {
                    if grant.and_then(|g| g.get("account")).is_none() {
                        return Err(format!("{} checks records, and names no account", self.name(auth)?));
                    }
                    for r in on {
                        let t = r.str_at(&["record_type"]).ok_or("an on_record entry names no record type")?;
                        if self.record_type(t)?.1.is_none() {
                            return Err(format!("{t} declares no object_owner, so no record of it can be checked"));
                        }
                    }
                }
            }
            for a in lst(&o, "actors", at)? {
                identity(int(Some(&a)), at)?;
            }
        }
        Ok(())
    }

    /// Each operation the plan serves, with each input its intent declares and how its command path
    /// describes it, and the actors its namespace declares, for the interaction boundary.
    pub fn operations(&self) -> Vec<Operation> {
        let mut out = Vec::new();
        for o in list(&self.plan, "operations") {
            let (Ok(operation), Some(w)) = (self.name(int(o.get("operation"))), self.workflows().iter().find(|w| int(w.get("workflow")) == int(o.get("workflow")))) else { continue };
            let wf_decl = self.artifact(int(w.get("workflow"))).ok();
            let entries = wf_decl.and_then(|a| of_path(a, "TI", COMMAND)).and_then(|p| p.get("command")).map(|c| list(c, "normalization")).unwrap_or(&[]);
            let inputs: Vec<(String, String)> = list(w, "inputs").iter().filter_map(|i| self.name(int(Some(i))).ok()).map(|name| {
                let hint = entries.iter().find(|n| n.str_at(&["input"]) == Some(name)).and_then(|n| n.str_at(&["from"])).unwrap_or("").to_string();
                (name.to_string(), hint)
            }).collect();
            // the entries in the order the command path describes them, which is the order the CR gives
            let order: Vec<String> = entries.iter().filter_map(|n| n.str_at(&["input"]).map(String::from)).collect();
            let mut inputs = inputs;
            inputs.sort_by_key(|(name, _)| order.iter().position(|o| o == name).unwrap_or(usize::MAX));
            let actors = list(o, "actors").iter().filter_map(|a| self.artifact(int(Some(a))).ok())
                .filter_map(|a| a.str_at(&["declaration", "declared_as"]).map(String::from)).collect();
            let account = self.artifact(int(o.get("security"))).is_ok_and(|a| command_grant(a).and_then(|g| g.get("account")).is_some());
            let reads_only = self.name(int(w.get("workflow"))).and_then(|wf| self.grant(wf)).is_ok_and(|g| g.iter().all(|(_, c)| *c == "read"));
            let asks = list(w, "steps").iter().find_map(|s| self.artifact(int(s.at(&["handler", "component"]))).ok()
                .and_then(|c| c.str_at(&["declaration", "BH", "effect", "asks"]).map(String::from)));
            let outcomes = wf_decl.and_then(|a| a.at(&["declaration", "TE"])).map(Value::list).unwrap_or(&[])
                .iter().filter_map(|o| o.str_at(&["outcome"]).map(String::from)).collect();
            let namespace = self.name(int(w.get("workflow"))).ok().and_then(|wf| wf.split_once("::")).map(|(n, _)| n.to_string()).unwrap_or_default();
            let fields = inputs.iter().map(|(name, hint): &(String, String)| {
                let d = wf_decl.and_then(|a| a.at(&["declaration", "intent", "inputs", name.as_str()]));
                Field {
                    name: name.clone(),
                    hint: hint.clone(),
                    holds: d.and_then(|d| d.str_at(&["holds"])).unwrap_or("text").to_string(),
                    required: d.and_then(|d| d.get("required")) == Some(&Value::Bool(true)),
                    when_empty: d.and_then(|d| d.get("when_empty")).cloned(),
                }
            }).collect();
            let mut views: Vec<String> = if account { Vec::new() } else {
                list(w, "steps").iter()
                    .filter(|s| int(s.at(&["handler", "at_most"])) > 0 && int(s.at(&["handler", "answers"])) == 0)
                    .filter_map(|s| self.name(int(s.at(&["handler", "record_type"]))).ok())
                    .filter_map(|t| self.view_of(t))
                    .collect()
            };
            views.sort();
            views.dedup();
            out.push(Operation { operation: operation.to_string(), inputs, actors, account, reads_only, outcomes, asks, namespace, fields, views });
        }
        out
    }

    /// The view that holds a record type's records: its subdomain's name (P-5).
    pub fn view_of(&self, record_type: &str) -> Option<String> {
        let sub = self.artifacts.get(record_type)?.str_at(&["declaration", "subdomain"])?;
        self.artifacts.get(sub)?.str_at(&["declaration", "subdomain"]).map(String::from)
    }

    /// The kind of the actor a grant names, `person`, `role` or `member`, and the name a caller gives
    /// for it (B-4).
    pub fn actor_kind(&self, actor: &str) -> Option<(String, String)> {
        let d = self.artifacts.get(actor).and_then(|a| a.get("declaration"))?;
        let word = d.str_at(&["actor"]).unwrap_or("");
        Some((d.str_at(&["kind"])?.to_string(), d.str_at(&["declared_as"]).unwrap_or(word).to_string()))
    }

    /// The actors a grant admits, each by its kind and its name.
    fn commanders(&self, grant: &Value) -> Vec<(String, String)> {
        list(grant, "actors").iter().filter_map(|a| a.as_str().and_then(|a| self.actor_kind(a))).collect()
    }

    /// The one of `actors` a caller acts as: the role they chose, or a person when they chose none. No
    /// actor's own name is a person's, so a member that calls by command is nobody here (U2).
    fn acting<'a>(&self, actors: &'a [(String, String)], caller: &Caller) -> Option<&'a (String, String)> {
        match &caller.role {
            Some(role) => actors.iter().find(|(k, d)| k == "role" && d == role),
            None => actors.iter().find(|(k, _)| k == "person" && !caller.name.is_empty() && !self.declares_actor(&caller.name)),
        }
    }

    /// The separations a domain's constitution states, in its order (B-9).
    pub fn separations(&self, ns: &str) -> Vec<Separation> {
        let prefix = format!("{ns}::");
        let of_kind = |kind: &'static str| self.artifacts.iter().filter(|(id, a)| id.starts_with(&prefix) && a.str_at(&["envelope", "kind"]) == Some(kind)).collect::<Vec<_>>();
        let actors = of_kind("actor");
        // the constitution names each role by its actor's word, and a caller gives the role's own name
        let name_of = |w: &str| actors.iter().find(|(_, a)| a.str_at(&["declaration", "actor"]) == Some(w))
            .and_then(|(_, a)| a.str_at(&["declaration", "declared_as"])).unwrap_or(w).to_string();
        let words = |row: &Value, key: &str| list(row, key).iter().filter_map(Value::as_str).map(String::from).collect::<Vec<_>>();
        let mut constitutions = of_kind("domain_constitution");
        constitutions.sort_by_key(|(id, _)| id.as_str());
        constitutions.into_iter().flat_map(|(id, a)| a.at(&["declaration", "separations"]).map(Value::list).unwrap_or(&[]).iter().map(move |row| (id, row)))
            .map(|(id, row)| Separation {
                rule: format!("{id}#{}", row.str_at(&["requirement"]).unwrap_or("")),
                roles: words(row, "roles").iter().map(|w| name_of(w)).collect(),
                refuses_own: if row.str_at(&["own_record"]) == Some("refused") { words(row, "operations") } else { Vec::new() },
                says: row.str_at(&["says"]).unwrap_or("").to_string(),
            }).collect()
    }

    /// Each role a domain declares, by the name a caller gives for it, with the roles its constitution
    /// keeps apart from it.
    pub fn roles(&self, ns: &str) -> Vec<(String, Vec<String>)> {
        let prefix = format!("{ns}::");
        let rows = self.separations(ns);
        self.artifacts.iter()
            .filter(|(id, a)| id.starts_with(&prefix) && a.str_at(&["envelope", "kind"]) == Some("actor") && a.str_at(&["declaration", "kind"]) == Some("role"))
            .map(|(_, a)| a.str_at(&["declaration", "declared_as"]).unwrap_or("").to_string())
            .map(|role| {
                let apart = rows.iter().filter(|r| r.roles.contains(&role)).flat_map(|r| r.roles.iter().filter(|o| **o != role).cloned()).collect();
                (role, apart)
            }).collect()
    }

    /// The role that accepts for an authority, as the authority names it (CA-14).
    pub fn accepts_by(&self, authority: &str) -> Option<String> {
        self.artifacts.get(authority)?.str_at(&["declaration", "accepts_by"]).map(String::from)
    }

    /// The authority that constituted this one. The root has none above it.
    pub fn constituted_by(&self, authority: &str) -> Option<String> {
        self.artifacts.get(authority)?.str_at(&["declaration", "constituted_by"]).filter(|a| *a != "genesis").map(String::from)
    }

    /// True when an actor of the snapshot declares the name.
    pub fn declares_actor(&self, name: &str) -> bool {
        self.artifacts.values().any(|a| a.str_at(&["envelope", "kind"]) == Some("actor") && a.str_at(&["declaration", "declared_as"]) == Some(name))
    }

    /// The other member's service contract through which the platform signs this domain's people
    /// in, when an identification names one (D138, B-4).
    pub fn signs_in_through(&self) -> Option<String> {
        self.artifacts.values().filter(|a| a.str_at(&["envelope", "kind"]) == Some("domain_identification"))
            .find_map(|a| a.str_at(&["declaration", "signs_in_through"]).map(String::from))
    }

    /// True when the command grant of the operation published as `public` admits this caller, who
    /// holds the role they name. A page offers a person only these operations. The runtime still
    /// judges every request.
    pub fn admits(&self, public: &str, caller: &Caller) -> bool {
        let Some(op) = self.words.get(public) else { return false };
        let Some(entry) = list(&self.plan, "operations").iter().find(|o| int(o.get("operation")) == *op) else { return false };
        let Some(grant) = self.artifact(int(entry.get("security"))).ok().and_then(command_grant) else { return false };
        unproved(grant, caller).is_empty() && self.acting(&self.commanders(grant), caller).is_some()
    }

    /// The secrets file of the one mailbox a step of the plan reaches, under `state`, when any step
    /// reaches a mail server.
    pub fn mailbox(&self, state: &Path) -> Option<PathBuf> {
        for w in self.workflows() {
            let ns = self.name(int(w.get("workflow"))).ok()?.split("::").next().unwrap_or("").to_string();
            for step in list(w, "steps") {
                let place = int(step.at(&["handler", "place"]));
                if place != 0 && reaches(self, int(step.at(&["handler", "component"]))).ok().as_deref() == Some(MAIL_SERVER) {
                    return Some(state.join(&ns).join(format!("{}.secrets", self.name(place).ok()?)));
                }
            }
        }
        None
    }

    fn workflows(&self) -> &[Value] {
        list(&self.plan, "workflows")
    }

    /// The authority an artifact names, for the record's closure.
    fn authority(&self, identity: &str) -> String {
        self.artifacts.get(identity).and_then(|a| a.str_at(&["envelope", "governance", "authority"])).unwrap_or("").to_string()
    }
}

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

fn map(pairs: Vec<(&str, Value)>) -> Value {
    let mut m = Map::default();
    for (k, v) in pairs {
        m.insert(k.to_string(), v);
    }
    Value::Map(m)
}

/// Evaluate one rule's expression with these names bound. A fault is an error, never a pass.
fn holds(expr: &str, names: Vec<(String, V)>) -> Result<bool, String> {
    let node = parse(expr).map_err(|e| format!("{expr}: {e}"))?;
    let ctx = Ctx::new(names, V::Map(Rc::new(Vec::new())));
    truth(eval(&node, &Rc::new(Env::Nil), &ctx)?)
}

/// Evaluate a `says` expression to its text.
fn said(expr: &str) -> Option<String> {
    parse(expr).and_then(|n| eval(&n, &Rc::new(Env::Nil), &Ctx::new(Vec::new(), V::Map(Rc::new(Vec::new()))))).ok().map(|v| text_of(&v))
}

/// Refuse a component that imports anything this host does not provide.
fn unmet(name: &str, component: &Component) -> Result<(), String> {
    let missing: Vec<String> = component.imports().into_iter().filter(|i| !pgc_ri2_host::PROVIDES.contains(&i.as_str())).collect();
    if missing.is_empty() {
        return Ok(());
    }
    Err(format!("the snapshot requires {} of a runtime for {name}, and this runtime provides only {}", missing.join(", "), pgc_ri2_host::PROVIDES.join(", ")))
}

/// Load the component a component's leaf holds, and refuse bytes whose digest differs from the one its
/// binding names. Acceptance at `open` checked every listed leaf; this read checks the bytes again.
fn module(host: &Host, snap: &Snapshot, component: &str, digest_named: &str) -> Result<Component, String> {
    // The leaf sits in its system's folder, under the release down the snapshot's chain that first sealed it (D43, D61).
    let bytes = pgc_ri2_snapshot_format::accept::leaf_of(&snap.dir, "component", component).map_err(|_| format!("the snapshot holds no component leaf for {component}"))?.bytes;
    if digest(&bytes) != digest_named {
        return Err(format!("the component leaf of {component} holds bytes with digest {}, and its binding names {digest_named}", digest(&bytes)));
    }
    host.load(&bytes)
}

fn now_ms() -> String {
    iso_of(clock_ms())
}

/// The platform's clock, in milliseconds since 1970. Only the scheduler and the observational
/// stamps read it.
pub fn clock_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as i64
}

/// A time as the trail stamps it, in milliseconds since 1970, or none for text that is no such time.
pub fn ms_of(t: &str) -> Option<i64> {
    let b = t.as_bytes();
    if b.len() != 24 || &t[4..5] != "-" || &t[7..8] != "-" || &t[10..11] != "T" || &t[13..14] != ":" || &t[16..17] != ":" || &t[19..20] != "." || &t[23..] != "Z" {
        return None;
    }
    let n = |r: std::ops::Range<usize>| t.get(r).filter(|x| x.bytes().all(|c| c.is_ascii_digit())).and_then(|x| x.parse::<i64>().ok());
    let (y, m, d, hh, mm, ss, ms) = (n(0..4)?, n(5..7)?, n(8..10)?, n(11..13)?, n(14..16)?, n(17..19)?, n(20..23)?);
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(((days * 86_400 + hh * 3_600 + mm * 60 + ss) * 1000) + ms)
}

/// A time in milliseconds since 1970, as the trail stamps it.
pub fn iso_of(at: i64) -> String {
    let (secs, ms) = (at.div_euclid(1000), at.rem_euclid(1000));
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{ms:03}Z", rem / 3_600, rem % 3_600 / 60, rem % 60)
}

/// The platform's debug log (D18): append one line, and keep only the newest lines the plan names.
fn debug_line(snap: &Snapshot, state: &Path, line: &str) -> Result<(), String> {
    let Some(log) = snap.plan.get("debug_log").filter(|v| v.as_map().is_some()) else { return Ok(()) };
    let keeps = int(log.get("keeps")) as usize;
    let path = state.join("platform").join("debug_log");
    std::fs::create_dir_all(path.parent().unwrap()).map_err(|e| e.to_string())?;
    let mut lines: Vec<String> = std::fs::read_to_string(&path).unwrap_or_default().lines().map(String::from).collect();
    lines.push(line.to_string());
    let start = lines.len().saturating_sub(keeps);
    std::fs::write(&path, lines[start..].join("\n") + "\n").map_err(|e| e.to_string())
}

/// The outside system a side effect reaches, as its `effect` names it.
fn reaches(snap: &Snapshot, component: i64) -> Result<String, String> {
    let c = snap.artifact(component)?;
    c.str_at(&["declaration", "BH", "effect", "reaches"]).map(String::from)
        .ok_or_else(|| format!("{} declares no outside system its effect reaches", snap.name(component).unwrap_or("its component")))
}

/// The place a side effect is bound to: a local file, or the mailbox its secrets file declares.
fn target_of(snap: &Snapshot, state: &Path, ns: &str, component: i64, place: i64) -> Result<Target, String> {
    let name = snap.name(place)?;
    match reaches(snap, component)?.as_str() {
        LOCAL_PLACE => Ok(Target::File(state.join(ns).join(name))),
        MAIL_SERVER => {
            let mailbox = outside::Mailbox::open(&state.join(ns).join(format!("{name}.secrets")))?;
            Ok(Target::Outside(Rc::new(RefCell::new(mailbox))))
        }
        other => Err(format!("{} reaches {other}, which this runtime does not reach", snap.name(component)?)),
    }
}

/// Every place a step of the plan changes, under `state`, with the outside system it reaches.
fn places(snap: &Snapshot, state: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let mut out = Vec::new();
    for w in snap.workflows() {
        let ns = snap.name(int(w.get("workflow")))?.split("::").next().unwrap_or("").to_string();
        for step in list(w, "steps") {
            let place = int(step.at(&["handler", "place"]));
            let capability = snap.name(int(step.at(&["handler", "effect", "capability"]))).unwrap_or("");
            if place != 0 && snap.serves(capability) == Some(MUTATE_EXTERNAL) {
                let r = reaches(snap, int(step.at(&["handler", "component"])))?;
                let at = state.join(&ns).join(snap.name(place)?);
                out.push((r.clone(), if r == MAIL_SERVER { at.with_file_name(format!("{}.secrets", snap.name(place)?)) } else { at }));
            }
        }
    }
    Ok(out)
}

/// Write a receipt for every intent the log holds without one, and give the intents it reconciled.
/// An intent keeps the entry's digest and key, and its `asks`, never the entry (D131, SF-06).
///
/// - An entry for a local place is `mutated` when a place the plan writes to holds a line that
///   carries the intent's key, and `not_mutated` otherwise.
/// - An entry for a mail server asks that mailbox: a send is `mutated` when the sent folder holds
///   the key's message id. A mark keeps no message in its intent, so it stays open until its run
///   asks again. When the mailbox cannot answer now, the intent stays open for the next start.
pub fn reconcile(snap: &Snapshot, state: &Path) -> Result<Vec<i64>, String> {
    let log = state.join("platform").join("intents_and_receipts");
    let lines: Vec<Value> = std::fs::read_to_string(&log).unwrap_or_default().lines()
        .map(|l| from_canonical(l.as_bytes()).map_err(|r| format!("{}: {}", log.display(), r.0))).collect::<Result<_, _>>()?;
    let receipted: Vec<i64> = lines.iter().filter(|l| l.str_at(&["record"]) == Some("receipt")).map(|l| int(l.get("intent"))).collect();
    let all = places(snap, state)?;
    let held: Vec<String> = all.iter().filter(|(r, _)| r == LOCAL_PLACE).flat_map(|(_, p)| std::fs::read_to_string(p).unwrap_or_default().lines().map(String::from).collect::<Vec<_>>())
        .filter_map(|l| from_canonical(l.as_bytes()).ok()).filter_map(|v| v.str_at(&["key"]).map(String::from)).collect();
    let mailboxes: Vec<&PathBuf> = all.iter().filter(|(r, _)| r == MAIL_SERVER).map(|(_, p)| p).collect();
    let mut done = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        let id = (i + 1) as i64;
        if l.str_at(&["record"]) == Some("intent") && !receipted.contains(&id) {
            let key = l.str_at(&["key"]).unwrap_or("").to_string();
            let outcome = if let Some(asks) = l.str_at(&["asks"]) {
                let [secrets] = mailboxes.as_slice() else { continue };
                let Ok(mailbox) = outside::Mailbox::open(secrets) else { continue };
                match outside::holds(&mailbox, Some(asks), &key) {
                    Some(true) => "mutated",
                    Some(false) => "not_mutated",
                    None => continue,
                }
            } else if held.contains(&key) {
                "mutated"
            } else {
                "not_mutated"
            };
            let receipt = canonical(&map(vec![("intent", Value::Int(id)), ("key", s(&key)), ("outcome", s(outcome)), ("reconciled", Value::Bool(true)), ("record", s("receipt"))])).map_err(|r| r.0)?;
            let mut f = std::fs::OpenOptions::new().append(true).open(&log).map_err(|e| e.to_string())?;
            f.write_all(&receipt).and_then(|_| f.write_all(b"\n")).map_err(|e| e.to_string())?;
            done.push(id);
        }
    }
    Ok(done)
}

/// What a process does when it starts, before any run (C6-2, SF-19): it checks that the evidence it
/// adds to is whole (B-4), reconciles every intent without a receipt, then publishes every execution
/// record a commit owes. It gives one line for each.
pub fn recover(snap: &Snapshot, state: &Path, evidence: &Path) -> Result<Vec<String>, String> {
    promises::evidence_whole(snap, state, evidence)?;
    let mut said: Vec<String> = reconcile(snap, state)?.into_iter().map(|id| format!("reconciled intent {id}")).collect();
    said.extend(restore(snap, state, evidence)?.into_iter().map(|id| format!("restored execution record {id}")));
    Ok(said)
}

/// The states an `affects` entry moves a record from: one word, or a list when the change leaves
/// several states (D132). A create names none.
fn from_states(a: &Value) -> Option<Vec<String>> {
    match a.get("from") {
        Some(Value::Str(f)) => Some(vec![f.clone()]),
        Some(Value::List(l)) => Some(l.iter().filter_map(|f| f.as_str().map(String::from)).collect()),
        _ => None,
    }
}

/// A conformance case's stop point (SF-02, SF-03, SF-19). With `PGC_STOP_AT=<point>@<operation>`,
/// the process exits at once when a run of that operation reaches the point, as a crash would:
/// `before_effect`, before the step's side effect and its intent; `after_effect`, after the
/// side effect's receipt and before the commit; `after_commit`, after the commit and its views and
/// before the execution record and any delivery. The operating system lets the place's lock go with
/// the process. Only the conformance cases set it.
fn stop_point(point: &str, public: &str) {
    if std::env::var("PGC_STOP_AT").is_ok_and(|v| v == format!("{point}@{public}")) {
        eprintln!("stopped at {point} of {public}");
        std::process::exit(86);
    }
}

/// What a run lacked when its steps passed and its store took no commit.
pub const STORE: &str = "a_store_that_commits";

/// End a run whose store took no commit. The reason names the store's place in the data folder, and never
/// the folder's own, so the record says the same on every machine.
fn stop_at_store(ran: Ran, data: &Path, why: String) -> Ran {
    let why = why.replace(&format!("{}/", data.display()), "");
    Ran { lacked: Some(STORE), ..stop(ran, None, why) }
}

/// End a run with a closure failure: the step it stopped at, and why (EN-9).
fn stop(mut ran: Ran, step: Option<Step>, why: String) -> Ran {
    if let Some(mut step) = step {
        step.stopped = Some(why.clone());
        step.continuation = "stopped".into();
        if step.outcome.is_empty() {
            step.outcome = "none".into();
        }
        ran.path.push(step);
    }
    ran.outcome = "stopped".into();
    ran.result_class = "unavailable".into();
    ran.failure = Some(why);
    // a run that stopped committed nothing, so it shows nothing it staged (H9)
    ran.response = Map::default();
    ran.announced.clear();
    for step in ran.path.iter_mut() {
        step.outputs = Map::default();
    }
    ran
}

/// Run one request through the plan. `overrides` replaces the component of a component, for a planted
/// defect. The runtime refuses, with no run, only a request for an operation the plan does not
/// serve. Every other request ends in a run, a refusal or a closure failure.
#[allow(clippy::too_many_arguments)]
/// The run's scope over the domain's records, for the caller.
/// Where the platform keeps the head of a place's chain of execution records (D52): each subdomain
/// that keeps records has a chain of its own, `<domain>.<subdomain>.head`, and the domain's own
/// place keeps `<domain>.head`.
pub fn chain_head(state: &Path, ns: &str, place: &str) -> PathBuf {
    let name = if place == records::DOMAIN { format!("{ns}.head") } else { format!("{ns}.{place}.head") };
    state.join("platform").join("heads").join(name)
}

/// The lock of the place a run of `public` commits to: its workflow's subdomain's, or the domain's
/// for a workflow whose subdomain keeps no record type. None for a domain with no store yet.
fn run_lock(snap: &Snapshot, places_at: &Places, public: &str) -> Option<PathBuf> {
    let op = snap.words.get(public)?;
    let entry = list(&snap.plan, "operations").iter().find(|o| int(o.get("operation")) == *op)?.clone();
    let workflow = snap.name(int(entry.get("workflow"))).ok()?.to_string();
    let ns = workflow.split("::").next()?.to_string();
    let at = places_at.store(&ns);
    let store = records::RecordStore::open(at.clone()).ok().filter(|_| at.exists())?;
    Some(at.lock(&store.place_of(workflow_word(snap, &workflow).as_deref())))
}

/// The word of the subdomain a workflow belongs to, when it names one.
pub fn workflow_word(snap: &Snapshot, workflow: &str) -> Option<String> {
    let sd = snap.artifacts.get(workflow)?.str_at(&["declaration", "subdomain"])?;
    snap.artifacts.get(sd)?.str_at(&["declaration", "subdomain"]).map(String::from)
}

fn open_scope(snap: &Snapshot, decl: Option<&Value>, places_at: &Places, workflow: &str, caller: &Caller) -> Result<records::Scope, String> {
    let ns = workflow.split("::").next().unwrap_or("");
    // the domain's secret, when the platform keeps one for it: a keyed address needs it (D49)
    let path = secret_path(&places_at.data, ns);
    let secret = match std::fs::read_to_string(&path) {
        Ok(t) => Some(secret_from_hex(&t).map_err(|e| format!("the domain's secret at {}: {e}", path.display()))?),
        Err(_) => None,
    };
    let scope = scope_at(snap, decl, places_at.store(ns), workflow, caller, secret)?;
    check_ready(snap, ns, &scope.store)?;
    Ok(scope)
}

/// Each record type the snapshot seals in namespace `ns`: its name in the store, the artifact that
/// declares it, and the digest of that declaration.
/// What the store indexes for a record type: its owner field, each field it keeps unique and
/// within what, and the fields that share one reservation.
fn index_rules(t: Option<&records::RecordType>) -> Value {
    let Some(t) = t else { return Value::Map(Map::default()) };
    let mut out = Vec::new();
    if let Some(o) = &t.owner {
        out.push(("owner", s(o)));
    }
    if !t.reserves.is_empty() {
        out.push(("reserves", Value::List(t.reserves.iter().map(|f| s(f)).collect())));
    }
    if !t.unique.is_empty() {
        out.push(("unique", Value::List(t.unique.iter().map(|(f, w)| {
            let held = t.held_in.get(f).map(|l| ("held_in", Value::List(l.iter().map(|x| s(x)).collect())));
            map([Some(("field", s(f))), held, Some(("within", s(w)))].into_iter().flatten().collect())
        }).collect())));
    }
    map(out)
}

/// The word of the subdomain a record type belongs to, such as `identity`: the store names the
/// type's place after it.
fn subdomain_word(snap: &Snapshot, type_id: &str) -> Result<String, String> {
    let sd = snap.artifacts.get(type_id).and_then(|a| a.str_at(&["declaration", "subdomain"]))
        .ok_or_else(|| format!("{type_id} names no subdomain"))?;
    let word = snap.artifacts.get(sd).and_then(|a| a.str_at(&["declaration", "subdomain"]))
        .ok_or_else(|| format!("{sd}, the subdomain of {type_id}, names no subdomain word"))?;
    Ok(word.to_string())
}

fn sealed_types(snap: &Snapshot, ns: &str) -> Result<Vec<(String, String, String)>, String> {
    let prefix = format!("{ns}::");
    let mut out = Vec::new();
    for (id, a) in snap.artifacts.iter().filter(|(id, _)| id.starts_with(&prefix)) {
        let name = match a.str_at(&["envelope", "kind"]) {
            Some("record_type") => a.str_at(&["declaration", "object"]),
            Some("relation_type") => a.str_at(&["declaration", "link"]),
            _ => continue,
        };
        let name = name.ok_or_else(|| format!("{id} names no record type"))?;
        let declared = canonical_value(a.get("declaration").unwrap_or(&Value::Int(0))).map_err(|r| r.0)?;
        out.push((name.to_string(), id.clone(), digest(&declared)));
    }
    out.sort();
    Ok(out)
}

/// The identities down a snapshot's chain: the snapshot itself, then each baseline, as far as the
/// store's names index follows it. A release succeeds every release on its chain (H11).
fn chain_of(snap: &Snapshot) -> Vec<String> {
    let mut out = vec![snap.identity.clone()];
    let mut at = snap.dir.clone();
    loop {
        let Ok(bytes) = std::fs::read(at.join("root.json")) else { break };
        let id = digest(&bytes);
        if !out.contains(&id) {
            out.push(id);
        }
        let Some(baseline) = from_canonical(&bytes).ok().and_then(|r| r.str_at(&["provenance", "baseline"]).map(String::from)) else { break };
        if out.contains(&baseline) && baseline != snap.identity {
            break;
        }
        let Ok((_, _, store)) = pgc_ri2_snapshot_format::names::placed(&at) else { break };
        match pgc_ri2_snapshot_format::names::locate(&store, &baseline) {
            Ok(next) if next.join("root.json").is_file() && next != at => at = next,
            _ => break,
        }
    }
    out
}

/// The namespaces of the snapshot's domains, in order: every namespace but the platform's. A
/// namespace whose last record type retired still counts, so readiness can retire it (H11).
fn namespaces_with_records(snap: &Snapshot) -> Vec<String> {
    let mut out: Vec<String> = snap.artifacts.keys()
        .filter_map(|id| id.split_once("::").map(|(ns, _)| ns.to_string())).filter(|ns| ns != "platform").collect();
    out.sort();
    out.dedup();
    out
}

/// A run reaches a store only once readiness established every record type the snapshot seals, as
/// the snapshot declares it (decision 3).
fn check_ready(snap: &Snapshot, ns: &str, store: &records::RecordStore) -> Result<(), String> {
    let types = store.part("types");
    for (name, id, declared) in sealed_types(snap, ns)? {
        match types.get(&name) {
            None => return Err(format!("the store is not ready: no release established the record type `{name}`, so `activate` runs first")),
            Some(t) if t.str_at(&["digest"]) != Some(declared.as_str()) =>
                return Err(format!("the store holds `{name}` as another release declared it, so the release runs UPDATE_RECORD_TYPE first ({id})")),
            Some(_) => {}
        }
    }
    Ok(())
}

/// The shape of each field a record type declares, as readiness keeps it: name, type and whether
/// it is required. `UPDATE_RECORD_TYPE` compares two shapes to plan its migration.
fn field_shapes(snap: &Snapshot, id: &str) -> Vec<Value> {
    let fields = snap.artifacts.get(id).and_then(|a| a.at(&["declaration", "fields"])).map(Value::list).unwrap_or(&[]);
    fields.iter().map(|f| map(vec![
        ("name", s(f.str_at(&["name"]).unwrap_or(""))),
        ("required", Value::Bool(f.get("required") == Some(&Value::Bool(true)))),
        ("type", s(f.str_at(&["type"]).unwrap_or(""))),
    ])).collect()
}

/// What activation does to one namespace's store, worked out without writing it.
struct Activation {
    /// Each state operation call, as `(namespace, record type, outcome)`.
    calls: Vec<(String, String, String)>,
    /// The record types the store holds once the activation commits.
    types: Map,
    /// Each migrated type, with the fields it adds and their empty values.
    migrations: Vec<(String, Vec<(String, Value)>)>,
}

/// The calls that bring one namespace's store in line with the snapshot (decision 3):
/// - `CREATE_RECORD_TYPE` for a type the store has not established: `created`;
/// - `UPDATE_RECORD_TYPE` for a type the store holds as another release declared it, with the
///   platform's migration: each new optional field takes its empty value in every record. A field
///   that changes its type, becomes required or leaves the type needs a declared migration, which
///   this platform does not offer, so the call is refused: `updated`;
/// - `DELETE_RECORD_TYPE` for a type the store holds and the snapshot no longer seals, the last
///   type too, once no record of it remains and no sealed type depends on it: `retired`. No record
///   type declares a retention rule yet, so none holds a type back.
///
/// A type the store already holds as the snapshot declares it gives `ready`. Any refusal is an
/// error, and the store keeps what it held. It writes nothing.
fn plan_activation(snap: &Snapshot, ns: &str, store: &records::RecordStore) -> Result<Activation, String> {
    let mut types = store.part("types");
    if types.0.is_empty() && store.holds_records() {
        return Err(format!("the store of {ns} holds records and no record type, so activation establishes nothing in it"));
    }
    // the store belongs to the domain: every type it holds was declared in the domain's namespace
    if let Some((name, _)) = types.0.iter().find(|(_, t)| !t.str_at(&["declared_by"]).is_some_and(|d| d.starts_with(&format!("{ns}::")))) {
        return Err(format!("the store of {ns} holds `{name}`, which another domain declared, so activation refuses it"));
    }
    let sealed = sealed_types(snap, ns)?;
    // a release changes a record type only when it succeeds the release that established it (H11)
    let chain = chain_of(snap);
    let succeeds = |t: &Value| t.str_at(&["established_by"]).is_some_and(|e| chain.iter().any(|c| c == e));
    let (mut calls, mut migrations) = (Vec::new(), Vec::new());
    let declared_types = snap.record_types(ns)?;
    for (name, id, declared) in &sealed {
        // the store keeps each type's records in its subdomain's place, and `indexes` says which of
        // their values it keeps unique
        let subdomain = subdomain_word(snap, id)?;
        let indexes = index_rules(declared_types.get(name));
        let entry = |revision: i64| map(vec![("declared_by", s(id)), ("digest", s(declared)), ("established_by", s(&snap.identity)),
            ("fields", Value::List(field_shapes(snap, id))), ("indexes", indexes.clone()), ("revision", Value::Int(revision)), ("subdomain", s(&subdomain))]);
        match types.get(name).cloned() {
            Some(t) if t.str_at(&["digest"]) == Some(declared.as_str()) => calls.push((ns.to_string(), name.clone(), "ready".into())),
            Some(t) if !succeeds(&t) => return Err(format!("UPDATE_RECORD_TYPE refuses `{name}`: snapshot {} does not succeed the release that established it, {}",
                snap.identity, t.str_at(&["established_by"]).unwrap_or("none"))),
            Some(t) => {
                let shape = |v: &Value| (v.str_at(&["name"]).unwrap_or("").to_string(), v.clone());
                let old: Vec<(String, Value)> = t.get("fields").map(Value::list).unwrap_or(&[]).iter().map(shape).collect();
                let new: Vec<(String, Value)> = field_shapes(snap, id).iter().map(shape).collect();
                let mut add = Vec::new();
                for (f, v) in &new {
                    match old.iter().find(|(o, _)| o == f) {
                        // a required field may become optional: every stored record already meets the looser shape
                        Some((_, before)) if before.str_at(&["type"]) == v.str_at(&["type"]) && before.get("required") == Some(&Value::Bool(true)) => {}
                        Some((_, before)) if before != v => return Err(format!("UPDATE_RECORD_TYPE refuses `{name}`: the field `{f}` changes its type or becomes required, which needs a declared migration")),
                        Some(_) => {}
                        None if v.get("required") == Some(&Value::Bool(true)) => return Err(format!("UPDATE_RECORD_TYPE refuses `{name}`: the new field `{f}` is required, and no migration gives existing records a value")),
                        None => add.push((f.clone(), match v.str_at(&["type"]) {
                            Some("yes_no") => Value::Bool(false),
                            Some("text") => s(""),
                            other => return Err(format!("UPDATE_RECORD_TYPE refuses `{name}`: the new field `{f}` is of type {}, which has no empty value", other.unwrap_or("none"))),
                        })),
                    }
                }
                // dropping a field loses what records hold, so it needs a migration the change request declares
                if let Some((f, _)) = old.iter().find(|(o, _)| !new.iter().any(|(f, _)| f == o)) {
                    return Err(format!("UPDATE_RECORD_TYPE refuses `{name}`: the field `{f}` leaves the type, and no declared migration keeps or discards its values"));
                }
                migrations.push((name.clone(), add));
                let revision = match t.get("revision") { Some(Value::Int(r)) => *r, _ => 1 } + 1;
                types.insert(name.clone(), entry(revision));
                calls.push((ns.to_string(), name.clone(), "updated".into()));
            }
            None => {
                types.insert(name.clone(), entry(1));
                calls.push((ns.to_string(), name.clone(), "created".into()));
            }
        }
    }
    let retired: Vec<String> = types.0.iter().map(|(k, _)| k.clone()).filter(|k| !sealed.iter().any(|(n, _, _)| n == k)).collect();
    for name in retired {
        if !types.get(&name).is_some_and(|t| succeeds(t)) {
            return Err(format!("DELETE_RECORD_TYPE refuses `{name}`: snapshot {} does not succeed the release that established it", snap.identity));
        }
        let held = store.records_of(&name).0.len();
        if held > 0 {
            return Err(format!("DELETE_RECORD_TYPE refuses `{name}`: {held} of its records remain, and the store keeps them"));
        }
        // a sealed type that an owner or a link ties to the retiring type still needs it
        if let Some((_, t)) = snap.record_types(ns)?.iter().find(|(_, t)| t.owner.as_deref() == Some(name.as_str())
            || t.ends.as_ref().is_some_and(|(a, b)| a == &name || b == &name)) {
            let _ = t;
            return Err(format!("DELETE_RECORD_TYPE refuses `{name}`: a record type the snapshot seals still depends on it"));
        }
        types.0.retain(|(k, _)| k != &name);
        calls.push((ns.to_string(), name, "retired".into()));
    }
    // a store never goes back (SF-09): the release that last activated it lies on this release's chain,
    // also for a domain that keeps no record type
    if let Some(by) = store.part("release").get("activated_by").and_then(Value::as_str) {
        if !chain.iter().any(|c| c == by) {
            return Err(format!("activation refuses {ns}: release {by} activated its store, and snapshot {} does not succeed it", snap.identity));
        }
    }
    Ok(Activation { calls, types, migrations })
}

/// The record type state operation behind an activation outcome, or `no call` for a type already ready.
pub fn type_call(outcome: &str) -> &'static str {
    match outcome {
        "created" => "platform::PBSW_CREATE_RECORD_TYPE",
        "updated" => "platform::PBSW_UPDATE_RECORD_TYPE",
        "retired" => "platform::PBSW_DELETE_RECORD_TYPE",
        _ => "no call",
    }
}

/// `READ_RECORD_TYPE` (`pgc-ri2-execution/ARCHITECTURE.md` §4): the definition and revision the store holds for one record
/// type the snapshot seals. `found` gives `definition` and `revision`. A type the store has not
/// established, or a `revision` the store does not hold, gives `not_found`. A type the snapshot does
/// not seal is refused (`sealed_record_type`). It writes nothing.
pub fn read_record_type(snap: &Snapshot, state: &Path, ns: &str, name: &str, revision: Option<i64>) -> Result<(String, Map), String> {
    if !sealed_types(snap, ns)?.iter().any(|(n, _, _)| n == name) {
        return Err(format!("READ_RECORD_TYPE refuses `{name}`: snapshot {} seals no such record type in {ns}", snap.identity));
    }
    let store = records::RecordStore::open(snap.store(state, ns)?)?;
    let Some(held) = store.part("types").get(name).cloned() else { return Ok(("not_found".into(), Map::default())) };
    let at = match held.get("revision") { Some(Value::Int(r)) => *r, _ => 1 };
    if revision.is_some_and(|r| r != at) {
        return Ok(("not_found".into(), Map::default()));
    }
    let mut definition = held.as_map().cloned().unwrap_or_default();
    definition.0.retain(|(k, _)| k != "revision");
    Ok(("found".into(), Map(vec![("definition".into(), Value::Map(definition)), ("revision".into(), Value::Int(at))])))
}

/// One namespace's readiness: the store's revision, and the call activation would make for each
/// record type, as `(namespace, record type, outcome)`.
pub struct Readiness {
    pub namespace: String,
    pub revision: i64,
    pub calls: Vec<(String, String, String)>,
    /// True when another release, or none, activated the store, so activation moves it to this one.
    pub moves: bool,
}

/// Readiness at a release (decision 7): for each namespace of the snapshot, what activation would do
/// to its store, and the store's revision, which activation must be given. It checks and reports,
/// and leaves every store as it is: it creates no store, no view and no lock.
pub fn readiness(snap: &Snapshot, state: &Path) -> Result<Vec<Readiness>, String> {
    let mut out = Vec::new();
    for ns in namespaces_with_records(snap) {
        let store = records::RecordStore::open(snap.store(state, &ns)?)?;
        let plan = plan_activation(snap, &ns, &store)?;
        // a store the release has not activated yet moves to it, even when no record type changes
        let moves = store.part("release").get("activated_by").and_then(Value::as_str) != Some(snap.identity.as_str());
        out.push(Readiness { namespace: ns, revision: store.sequence(), calls: plan.calls, moves });
    }
    Ok(out)
}

/// Activation at a release (decision 7): the authorized operation that brings each store in line
/// with the snapshot. For each namespace it checks that the store belongs to the domain, that the
/// release succeeds the one that established each type it changes, and that the store is at the
/// revision the operator approved, from `expected` by namespace. A namespace `expected` leaves out
/// must be a new store, at revision 0. It applies every call, checks the whole store against the
/// release's rules, and only then commits, once, under the store's lock and its revision check. An
/// activation that stops before its commit leaves the store at its old revision, and the release
/// that served it serves it still; run again, it starts from that revision. It gives each call as
/// `(namespace, record type, outcome)`.
pub fn activate(snap: &Snapshot, state: &Path, expected: &HashMap<String, i64>) -> Result<Vec<(String, String, String)>, String> {
    let mut calls = Vec::new();
    for ns in namespaces_with_records(snap) {
        let mut store = records::RecordStore::open(snap.store(state, &ns)?)?;
        let want = expected.get(&ns).copied().unwrap_or(0);
        if store.sequence() != want {
            return Err(format!("activation refuses {ns}: its store is at revision {}, and the operator approved revision {want}; check readiness again",
                store.sequence()));
        }
        let plan = plan_activation(snap, &ns, &store)?;
        let migrated = !plan.migrations.is_empty();
        for (name, add) in &plan.migrations {
            store.migrate(name, add, &[]);
        }
        if migrated {
            store.stamp("platform::PBSW_UPDATE_RECORD_TYPE", &snap.identity, &snap.identity, |_| None);
        }
        if plan.types != store.part("types") {
            store.set_part("types", plan.types);
        }
        // the store keeps the release that activated it, so no earlier release takes it back (SF-09)
        let marker = Map(vec![("activated_by".to_string(), s(&snap.identity))]);
        if store.part("release") != marker {
            store.set_part("release", marker);
        }
        // the whole store keeps the release's rules before anything commits
        let scope = records::Scope::new(store, snap.record_types(&ns)?, None, "", records::Grant::default())?;
        scope.check().map_err(|e| format!("activation refuses {ns}: the migrated store breaks a declared rule: {e}"))?;
        let mut store = scope.store;
        if store.staged() {
            if let Some(between) = BEFORE_COMMIT.with(|h| h.borrow_mut().take()) {
                between();
            }
        }
        let stale = state.join(&ns).join("views.stale");
        match store.commit_then(|committed| write_views(snap, &ns, committed, state))? {
            (false, _) => return Err(format!("activation refuses {ns}: another run committed while it ran, so its store stays at its old revision; check readiness again")),
            (true, Some(_)) => { let _ = std::fs::write(&stale, b""); }
            (true, None) => {}
        }
        calls.extend(plan.calls);
    }
    Ok(calls)
}

/// The views people read beside the store (P-5): for each subdomain that owns a record type,
/// `<state>/<namespace>/<subdomain>.json`, each type's records by its `key`'s value in lower case,
/// or by the record's identifier for a type with no `key`. The runtime rewrites each view after a
/// commit. The record store stays the truth.
fn write_views(snap: &Snapshot, ns: &str, store: &records::RecordStore, state: &Path) -> Result<(), String> {
    write_views_of(snap, ns, store, state, None)
}

/// [`write_views`] after a commit: only the views of the subdomains whose places it wrote, so a
/// commit in one subdomain never writes another's view from a copy older than that subdomain's last
/// commit.
fn write_committed_views(snap: &Snapshot, ns: &str, store: &records::RecordStore, state: &Path) -> Result<(), String> {
    write_views_of(snap, ns, store, state, Some(store.written()))
}

fn write_views_of(snap: &Snapshot, ns: &str, store: &records::RecordStore, state: &Path, only: Option<&BTreeSet<String>>) -> Result<(), String> {
    let prefix = format!("{ns}::");
    let mut views: std::collections::BTreeMap<String, Vec<(String, Value)>> = Default::default();
    for (id, a) in snap.artifacts.iter().filter(|(id, a)| id.starts_with(&prefix) && a.str_at(&["envelope", "kind"]) == Some("record_type")) {
        let key = a.str_at(&["declaration", "key"]);
        let object = a.str_at(&["declaration", "object"]).ok_or_else(|| format!("{id} names no object"))?;
        let sub = a.str_at(&["declaration", "subdomain"]).ok_or_else(|| format!("{id} names no subdomain"))?;
        let file = snap.artifacts.get(sub).and_then(|d| d.str_at(&["declaration", "subdomain"])).ok_or_else(|| format!("the snapshot holds no subdomain {sub}"))?;
        if only.is_some_and(|w| !w.contains(&store.place_of(Some(file)))) {
            continue;
        }
        // a record whose key was erased, such as a forgotten person's, leaves the view: only an optional
        // key may be missing
        let may_miss = key.is_some_and(|k| a.at(&["declaration", "fields"]).map(Value::list).unwrap_or(&[]).iter()
            .any(|f| f.str_at(&["name"]) == Some(k) && f.get("required") == Some(&Value::Bool(false))));
        let mut by_key = Vec::new();
        for (rid, record) in store.records_of(object).0 {
            let k = match key {
                Some(key) if may_miss && record.str_at(&[key]).is_none() => continue,
                Some(key) => record.str_at(&[key]).ok_or_else(|| format!("`{object}` {rid} holds no `{key}`, its key"))?.trim().to_lowercase(),
                None => rid.clone(),
            };
            by_key.push((k, record));
        }
        by_key.sort_by(|x, y| x.0.cmp(&y.0));
        views.entry(file.to_string()).or_default().push((object.to_string(), Value::Map(Map(by_key))));
    }
    for (file, mut types) in views {
        types.sort_by(|x, y| x.0.cmp(&y.0));
        let text = json::indented(&Value::Map(Map(types)));
        let path = state.join(ns).join(format!("{file}.json"));
        // write beside, then rename: two runs side by side never share a half-written view
        let next = path.with_extension(format!("next.{}.{:?}", std::process::id(), std::thread::current().id()).replace(['(', ')'], ""));
        std::fs::write(&next, text).map_err(|e| format!("{}: {e}", next.display()))?;
        std::fs::rename(&next, &path).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

/// A member's own reference for one of the domain's records (decision 5): a keyed hash of the
/// record's identity and the member's name, under the domain's secret. Each member gets its own
/// reference for one record, and only the domain that holds the secret can tell which record it is.
pub fn reference(data: &Path, ns: &str, member: &str, record: &str) -> Result<String, String> {
    let path = secret_path(data, ns);
    let mut bytes = std::fs::read_to_string(&path).map_err(|e| e.to_string()).and_then(|t| secret_from_hex(&t))
        .map_err(|e| format!("the domain's secret at {}: {e}, so it gives no reference", path.display()))?;
    bytes.push(0);
    bytes.extend(member.as_bytes());
    bytes.push(0);
    bytes.extend(record.as_bytes());
    Ok(digest(&bytes))
}

/// The service requests a run makes (`2g` §7.3): one entry for each request its workflow names
/// on the run's outcome. The entry names the contract, its provider, the request identity, the
/// record the request is about and the fields it takes. A field taken as `reference` holds the
/// provider's own reference for that record. A field taken from an input that names a record holds the
/// provider's own reference for it too, so no record's identity leaves its domain. The record stays in
/// the caller's trail: the relay carries everything else.
fn requests_of(snap: &Snapshot, ran: &Ran, changed: &[Value], run_id: &str, ns: &str, data: &Path) -> Result<Vec<Value>, String> {
    let mut out = Vec::new();
    let declared = snap.artifacts.get(&ran.workflow).and_then(|w| w.at(&["declaration", "RQ"])).map(Value::list).unwrap_or(&[]);
    for r in declared.iter().filter(|r| r.str_at(&["on"]) == Some(ran.outcome.as_str())) {
        let contract = r.str_at(&["contract"]).ok_or_else(|| format!("{} makes a request that names no contract", ran.workflow))?;
        let provider = contract.split("::").next().unwrap_or("");
        let about = r.str_at(&["about"]).unwrap_or("");
        let record = changed.iter().find(|c| c.str_at(&["type"]) == Some(about)).and_then(|c| c.str_at(&["id"]))
            .ok_or_else(|| format!("{} requests {contract} about a {about}, and the run changed none", ran.workflow))?;
        let mut takes = Map::default();
        for t in r.at(&["takes"]).map(Value::list).unwrap_or(&[]) {
            let field = t.str_at(&["field"]).ok_or_else(|| format!("{} gives {contract} a field it does not name", ran.workflow))?.to_string();
            let value = match t.str_at(&["from"]) {
                Some("reference") => s(&reference(data, ns, provider, record)?),
                Some(input) => {
                    let given = ran.read.get(input).cloned().ok_or_else(|| format!("{} gives {contract} its {field} from {input}, which the request lacks", ran.workflow))?;
                    let names_a_record = snap.artifacts.get(&ran.workflow).and_then(|w| w.str_at(&["declaration", "intent", "inputs", input, "holds"])) == Some("reference");
                    if names_a_record { s(&reference(data, ns, provider, given.as_str().unwrap_or(""))?) } else { given }
                }
                None => return Err(format!("{} gives {contract} its {field} from nothing it names", ran.workflow)),
            };
            takes.insert(field, value);
        }
        let request_id = digest(&canonical_value(&map(vec![("about", s(record)), ("contract", s(contract)), ("run", s(run_id))])).map_err(|r| r.0)?);
        out.push(map(vec![("about", map(vec![("record", s(record)), ("state", s(about))])), ("contract", s(contract)),
            ("provider", s(provider)), ("request_id", s(&request_id)), ("takes", Value::Map(takes))]));
    }
    Ok(out)
}

/// The reply a provider's run gives a relayed request: the request identity, the run's outcome, and
/// only the fields the contract's reply for that outcome gives, from the run's public response.
fn reply_of(snap: &Snapshot, ran: &Ran, c: &Cause) -> Result<Value, String> {
    let (request_id, contract) = (c.event.str_at(&["event_id"]).unwrap_or(""), c.event.str_at(&["request"]).unwrap_or(""));
    let replies = snap.artifacts.get(contract).and_then(|a| a.at(&["declaration", "replies"])).map(Value::list).unwrap_or(&[]);
    let declared = replies.iter().find(|r| r.str_at(&["outcome"]) == Some(ran.outcome.as_str()))
        .and_then(|r| r.get("gives")).and_then(Value::as_map).map(|m| m.0.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>()).unwrap_or_default();
    let gives = Map(ran.response.0.iter().filter(|(k, _)| declared.contains(k)).cloned().collect());
    let reply_id = digest(&canonical_value(&map(vec![("outcome", s(&ran.outcome)), ("reply_to", s(request_id))])).map_err(|r| r.0)?);
    Ok(map(vec![("contract", s(contract)), ("gives", Value::Map(gives)), ("outcome", s(&ran.outcome)), ("reply_id", s(&reply_id)),
        ("reply_to", s(request_id)), ("to", s(c.event.str_at(&["from"]).unwrap_or("")))]))
}

/// A value as canonical JSON text, for a line a person reads.
pub fn render(v: &Value) -> String {
    canonical_value(v).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default()
}

fn scope_at(snap: &Snapshot, decl: Option<&Value>, at: Store, workflow: &str, caller: &Caller, secret: Option<Vec<u8>>) -> Result<records::Scope, String> {
    let ns = workflow.split("::").next().unwrap_or("");
    let mut store = records::RecordStore::open(at)?;
    store.secret = secret;
    // the run reads and writes its own subdomain's trail, bindings, listener part and `owed`
    store.focus(workflow_word(snap, workflow).as_deref());
    let account = match decl.and_then(command_grant).and_then(|g| g.get("account")) {
        Some(a) => {
            let (object, _) = snap.record_type(a.str_at(&["record_type"]).ok_or("the account names no record type")?)?;
            Some((object, a.str_at(&["field"]).ok_or("the account names no field")?.to_string()))
        }
        None => None,
    };
    records::Scope::new(store, snap.record_types(ns)?, account, &caller.name, snap.grant(workflow)?)
}

/// True when the caller's account owns every record the command grant's `on_record` names. An unknown
/// record gives false, the same answer as another account's record.
fn owns_every_record(snap: &Snapshot, decl: &Value, scope: &records::Scope, request: &Map) -> Result<bool, String> {
    if scope.account_id.is_none() {
        return Ok(false);
    }
    for r in command_grant(decl).map(|g| list(g, "on_record")).unwrap_or(&[]) {
        let input = r.str_at(&["input"]).ok_or("an on_record entry names no input")?;
        let (object, _) = snap.record_type(r.str_at(&["record_type"]).ok_or("an on_record entry names no record type")?)?;
        let Some(id) = request.get(input).and_then(Value::as_str) else { return Ok(false) };
        if !scope.reaches_record(&object, id) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// True when the namespace's domain profile asks for a request log. An error when it asks, and the
/// platform keeps none (C13).
fn keeps_request_log(snap: &Snapshot, ns: &str) -> Result<bool, String> {
    let prefix = format!("{ns}::");
    let asks = snap.artifacts.iter().any(|(id, a)| id.starts_with(&prefix) && a.str_at(&["envelope", "kind"]) == Some("domain_profile")
        && a.at(&["declaration", "request_log"]).is_some());
    let kept = snap.artifacts.values().any(|a| a.str_at(&["envelope", "kind"]) == Some("storage")
        && list(a.get("declaration").unwrap_or(&Value::Int(0)), "stores").iter().any(|st| st.str_at(&["store"]) == Some("request_log")));
    if asks && !kept {
        return Err(format!("{ns} asks for a request log, and the platform keeps none"));
    }
    Ok(asks)
}

/// The name of the start path a command takes (T1).
const COMMAND: &str = "command";

/// What a workflow's fragment `code` holds under one start path's name: the path itself in `TI`, or its
/// grant in `GS`.
pub(crate) fn of_path<'a>(workflow: &'a Value, code: &str, path: &str) -> Option<&'a Value> {
    workflow.at(&["declaration", code]).map(Value::list).unwrap_or(&[]).iter().find(|p| p.str_at(&["path"]) == Some(path))
}

/// The grant of a workflow's command path (T1). It names the people and roles it admits, the facts it
/// needs about them, and any account and record check (U2). A workflow no person or role commands has none.
pub(crate) fn command_grant(workflow: &Value) -> Option<&Value> {
    of_path(workflow, "GS", COMMAND)
}

/// What a workflow says to a caller its grants refuse (B-5).
pub(crate) fn refusal(workflow: &Value) -> String {
    workflow.str_at(&["declaration", "refuses_with"]).unwrap_or("").to_string()
}

/// The facts a command grant needs that the platform has not proved about the caller (G4).
fn unproved<'a>(grant: &'a Value, caller: &Caller) -> Vec<&'a str> {
    list(grant, "needs").iter().filter_map(Value::as_str).filter(|f| !caller.proved.contains(f)).collect()
}

/// A run refused before any step, by `rule`, with what the caller reads.
fn refused(mut ran: Ran, class: String, rule: String, says: String) -> Ran {
    ran.rules.push((rule.clone(), false));
    ran.outcome = "refused".into();
    ran.result_class = class;
    ran.refused_by = Some(rule);
    ran.says = Some(says);
    ran
}

/// Whom each record a request names is about: every value of a field that names a person (C-1
/// `names_principal`), on each record an input of the intent names, beside the form the record type
/// keeps that field in.
fn principals_named(snap: &Snapshot, intent: &Value, request: &Map, store: &records::RecordStore) -> Result<Vec<(String, bool)>, String> {
    let mut out = Vec::new();
    for (input, d) in intent.at(&["declaration", "intent", "inputs"]).and_then(Value::as_map).map(|m| m.0.as_slice()).unwrap_or(&[]) {
        let (Some(of), Some(id)) = (d.str_at(&["of"]), request.get(input).and_then(Value::as_str)) else { continue };
        let (object, _) = snap.record_type(of)?;
        let Some(record) = store.get(&object, id) else { continue };
        for f in snap.artifacts.get(of).and_then(|a| a.at(&["declaration", "fields"])).map(Value::list).unwrap_or(&[]) {
            if f.get("names_principal") == Some(&Value::Bool(true)) {
                if let Some(v) = f.str_at(&["name"]).and_then(|n| record.str_at(&[n])).filter(|v| !v.is_empty()) {
                    out.push((v.to_string(), f.str_at(&["normalize"]) == Some("lower_case_trimmed")));
                }
            }
        }
    }
    Ok(out)
}

/// Each event the run announced, inside the envelope the platform declares in its evidence policy
/// (`pgc-ri2-execution/ARCHITECTURE.md` §6). Each carried record keeps the fields its event names, as they stand at
/// commit. A request causes the event of a run it starts, and the run correlates it. An event that
/// starts a run causes that run's event, which keeps the first event's actor and correlation. Another
/// member's request begins a chain here: the member began it, and the request's identity correlates it,
/// which both members hold. So no actor and no correlation of the member's own crosses with it. A reply
/// goes on with the chain of the run that asked.
fn envelope(snap: &Snapshot, ran: &Ran, store: &records::RecordStore, run_id: &str, at: &str, actor: &str, cause: Option<&Cause>) -> Result<Vec<Value>, String> {
    let from_cause = |key: &str| cause.and_then(|c| c.event.str_at(&[key])).map(String::from);
    let (trigger, causation, initiating, correlation) = match cause {
        // time has no actor: the scheduler raised the event, which starts a new correlation
        Some(c) if c.by_time() => ("deadline", from_cause("event_id").unwrap_or_default(), "scheduler".to_string(), from_cause("event_id").unwrap_or_default()),
        Some(_) => {
            let first = |keys: [&str; 3]| keys.iter().filter_map(|k| from_cause(k)).find(|v| !v.is_empty()).unwrap_or_default();
            ("event", from_cause("event_id").unwrap_or_default(), first(["initiating_actor_id", "asked_by", "from"]), first(["correlation_id", "asked_under", "event_id"]))
        }
        None => ("command", ran.interaction_digest.clone(), actor.to_string(), run_id.to_string()),
    };
    let mut out = Vec::new();
    for a in &ran.announced {
        let event = a.str_at(&["event"]).unwrap_or("").to_string();
        let declared = snap.event(&event).ok_or_else(|| format!("the snapshot holds no {event}"))?;
        let mut carries = Vec::new();
        for c in a.at(&["carries"]).map(Value::list).unwrap_or(&[]) {
            let (record, state) = (c.str_at(&["record"]).unwrap_or(""), c.str_at(&["state"]).unwrap_or(""));
            let with: Vec<&str> = declared.at(&["carries", state, "with"]).map(Value::list).unwrap_or(&[]).iter().filter_map(Value::as_str).collect();
            let mut item = vec![("record", s(record)), ("state", s(state))];
            if !with.is_empty() {
                let fields = store.get(state, record).ok_or_else(|| format!("{event} carries {state} {record}, which the store does not hold at commit"))?;
                let mut kept = Vec::new();
                for f in with {
                    let v = fields.get(f).cloned().ok_or_else(|| format!("{event} carries the field {f} of {state} {record}, which the record does not hold"))?;
                    kept.push((f, v));
                }
                item.push(("fields", map(kept)));
            }
            carries.push(map(item));
        }
        let carries = Value::List(carries);
        let content = digest(&canonical_value(&carries).map_err(|r| r.0)?);
        let event_id = digest(&canonical_value(&map(vec![("event", s(&event)), ("run", s(run_id))])).map_err(|r| r.0)?);
        out.push(map(vec![
            ("event_id", s(&event_id)),
            ("event", s(&event)),
            ("occurred_at", s(at)),
            ("workflow", s(&ran.workflow)),
            ("run", s(run_id)),
            ("snapshot", s(&snap.identity)),
            ("trigger", s(trigger)),
            ("causation_id", s(&causation)),
            ("initiating_actor_id", s(&initiating)),
            ("correlation_id", s(&correlation)),
            ("content_digest", s(&content)),
            ("carries", carries),
        ]));
    }
    Ok(out)
}

/// Run one request through the plan, then settle its store: a run that ends in a declared outcome
/// keeps its changes, and any other run discards them. When the domain keeps a request log and the
/// run reached the domain, one entry joins the same commit (C-5, C13). The entry names the caller's
/// account, or in a domain with no accounts the digest of the caller's name, the operation, how the run ended, each decision, the records the run changed, the
/// events the run announced, if any, and the request's digest. It holds no content.
#[allow(clippy::too_many_arguments)]
pub fn run(snap: &Snapshot, host: &Host, places_at: &Places, public: &str, caller: &Caller, request: &Map, fuel: u64, overrides: &HashMap<String, Component>) -> Result<Ran, String> {
    run_with(snap, host, places_at, public, caller, request, fuel, overrides, None, None, None, None)
}

/// [`run`], for a request or for an event. A run an event starts commits its delivery record and
/// its cursor with its records and its log entry, whatever its outcome (`pgc-ri2-execution/ARCHITECTURE.md` §6).
#[allow(clippy::too_many_arguments)]
fn run_with(snap: &Snapshot, host: &Host, places_at: &Places, public: &str, caller: &Caller, request: &Map, fuel: u64, overrides: &HashMap<String, Component>,
    cause: Option<&Cause>, delivery: Option<&Delivery>, id: Option<&str>, evidence: Option<&Path>) -> Result<Ran, String> {
    let started = Instant::now();
    // what tells this run from an earlier one with the same interaction, settled once, so every attempt
    // shares one effect key and a second attempt finds the first one's outside change (R7)
    let before = log_lines(&places_at.data);
    for n in 1..=ATTEMPTS {
        // the last attempt holds its subdomain's lock from its start through its commit, so no other
        // commit slips in between and it cannot lose; the attempts before it hold nothing while they run
        let once = || attempt(snap, host, places_at, public, caller, request, fuel, overrides, cause, delivery, id, evidence, started, before);
        let (mut ran, lost) = match (n == ATTEMPTS).then(|| run_lock(snap, places_at, public)).flatten() {
            Some(lock) => records::locked(lock, once)?,
            None => once()?,
        };
        ran.attempts = n;
        if !lost {
            return Ok(ran);
        }
        if n == ATTEMPTS {
            // the run committed nothing, so its record names no run
            ran.run = None;
            return Ok(stop_at_store(ran, &places_at.data, format!("each of {ATTEMPTS} attempts lost the revision check at commit: {}", records::LOST)));
        }
    }
    unreachable!("the loop returns at its last attempt")
}

thread_local! {
    /// What runs just before the next commit that writes, once: set only by [`racing`].
    static BEFORE_COMMIT: RefCell<Option<Box<dyn FnOnce()>>> = RefCell::new(None);
}

/// Run `f`, and run `between` just before the first commit inside `f` that writes. A check uses it
/// to make two runs race for one store (SW-03, SW-04): `between` commits first, so the run in `f`
/// loses the revision check and runs again. No running platform calls it.
pub fn racing<T>(between: Box<dyn FnOnce()>, f: impl FnOnce() -> T) -> T {
    BEFORE_COMMIT.with(|h| *h.borrow_mut() = Some(between));
    let out = f();
    BEFORE_COMMIT.with(|h| h.borrow_mut().take());
    out
}

/// How many lines the platform's `intents_and_receipts` log holds.
fn log_lines(state: &Path) -> i64 {
    std::fs::read_to_string(state.join("platform").join("intents_and_receipts")).map(|t| t.lines().count()).unwrap_or(0) as i64
}

/// The rule a reused request identity breaks, after its workflow's identity.
const REQUEST_IDENTITY: &str = "/request_identity";

/// Whether a bound request identity has passed the time the platform keeps it good (C15-4). The
/// platform never drops a binding, so a late repeat is refused and never runs as a new request.
fn expired(snap: &Snapshot, bound: &Value) -> Result<bool, String> {
    let lasts = snap.artifacts.values().find(|a| a.str_at(&["envelope", "kind"]) == Some("operating_model")).and_then(|a| a.at(&["declaration", "delivery", "identity_lasts"]));
    let (Some(lasts), Some(at)) = (lasts, bound.str_at(&["bound_at"])) else { return Ok(false) };
    let since = ms_of(at).ok_or_else(|| format!("a request identity is bound at {at}, which is no time"))?;
    let now = ms_of(&now_ms()).ok_or("the clock gives no time")?;
    Ok(now > since + int(Some(lasts)) * 1000)
}

/// Whether `value` holds what a declared output says it holds.
pub fn fits_declared(value: &Value, declared: &Value) -> bool {
    let one = |v: &Value, kind: Option<&str>| match kind {
        Some("number") => matches!(v, Value::Int(_)),
        Some("text") => matches!(v, Value::Str(_)),
        Some("yes_no") => matches!(v, Value::Bool(_)),
        Some("mapping") => matches!(v, Value::Map(_)),
        _ => false,
    };
    match declared.str_at(&["holds"]) {
        Some("list") => value.as_list().is_some_and(|l| l.iter().all(|v| one(v, declared.str_at(&["of"])))),
        kind => one(value, kind),
    }
}

/// How a component's answer breaks its contract, `CC`: an outcome the contract does not name, an output it
/// does not declare for that outcome, one that is missing, or one of another type (EX-17).
fn breaks_contract(component: Option<&Value>, outcome: &str, outputs: &Map) -> Option<String> {
    let outcomes = component?.at(&["declaration", "CC", "outcomes"])?.list();
    let Some(declared) = outcomes.iter().find(|o| o.str_at(&["outcome"]) == Some(outcome)) else {
        return Some(format!("the outcome {outcome}, which its contract does not name"));
    };
    let wanted = declared.get("outputs").and_then(Value::as_map).cloned().unwrap_or_default();
    for (name, d) in &wanted.0 {
        match outputs.get(name) {
            Some(v) if !fits_declared(v, d) => return Some(format!("an output {name} that does not hold what its contract declares")),
            None if d.get("required") == Some(&Value::Bool(true)) => return Some(format!("no output {name}, which its contract requires")),
            _ => {}
        }
    }
    outputs.keys().find(|k| !wanted.contains(k)).map(|k| format!("an output {k}, which its contract does not declare for {outcome}"))
}

/// The outcome of an ask step that gets no reply within its contract's `reply_within` (S11).
pub const NO_REPLY: &str = "no_reply";

/// How many times a run whose commit loses the revision check runs again, in all (decision 8).
const ATTEMPTS: usize = 3;

/// One attempt at [`run_with`]: the run, and true when its commit lost the revision check, so it
/// wrote nothing and runs again.
#[allow(clippy::too_many_arguments)]
fn attempt(snap: &Snapshot, host: &Host, places_at: &Places, public: &str, caller: &Caller, request: &Map, fuel: u64, overrides: &HashMap<String, Component>,
    cause: Option<&Cause>, delivery: Option<&Delivery>, id: Option<&str>, evidence: Option<&Path>, started: Instant, before: i64) -> Result<(Ran, bool), String> {
    let slot = RefCell::new(None);
    let mut ran = run_steps(snap, host, places_at, public, caller, request, fuel, overrides, &slot, cause, id, before)?;
    // a retry under a bound request identity, or a reuse of one, runs no step and changes nothing
    if ran.replay_of.is_some() || ran.refused_by.as_deref().is_some_and(|r| r.ends_with(REQUEST_IDENTITY)) {
        return Ok((ran, false));
    }
    let ns = ran.workflow.split("::").next().unwrap_or("").to_string();
    let reached = !ran.path.is_empty();
    let log = match keeps_request_log(snap, &ns) {
        Ok(log) => log,
        Err(e) => return Ok((stop(ran, None, e), false)),
    };
    let mut scope = slot.into_inner();
    if ((reached && log) || delivery.is_some() || id.is_some()) && scope.is_none() {
        match open_scope(snap, None, places_at, &ran.workflow, caller) {
            Ok(s) => scope = Some(Rc::new(RefCell::new(s))),
            Err(e) => return Ok((stop_at_store(ran, &places_at.data, format!("the request log: {e}")), false)),
        }
    }
    // a domain that keeps no records announces only the events that carry nothing
    let Some(scope) = scope else {
        if ran.failure.is_none() && ran.refused_by.is_none() {
            ran.announced = snap.announced(&ran.workflow, &ran.outcome, &[]);
        }
        return Ok((ran, false));
    };
    let mut sc = scope.borrow_mut();
    // the run's identity: its interaction, the snapshot, and the store's committed sequence. A
    // replay of the same history gives the same identities; no clock enters them (H10)
    ran.place = sc.store.place();
    let run_id = digest(&canonical_value(&map(vec![("interaction", s(&ran.interaction_digest)), ("place", s(&ran.place)), ("sequence", Value::Int(sc.store.sequence())),
        ("snapshot", s(&snap.identity))])).map_err(|r| r.0)?);
    // a faulty component may break a declared rule that no single command shows; the store commits
    // only when the whole store keeps every rule
    if ran.failure.is_none() && ran.refused_by.is_none() {
        if let Err(e) = sc.check() {
            ran = stop_at_store(ran, &places_at.data, format!("the record store breaks a declared rule: {e}"));
        }
    }
    if ran.failure.is_some() || ran.refused_by.is_some() {
        sc.store.discard();
    } else {
        // a run whose outcome declines keeps none of its record changes: when a later create of the
        // run finds its value in use, the creates before it leave nothing behind (F8)
        if matches!(ran.result_class.as_str(), "refused" | "unavailable") {
            sc.store.discard();
        }
        ran.announced = snap.announced(&ran.workflow, &ran.outcome, &sc.store.changes());
        // each changed record carries its record envelope (`pgc-ri2-execution/ARCHITECTURE.md` §4)
        let affects: Vec<Value> = snap.artifacts.get(&ran.workflow).and_then(|w| w.at(&["declaration", "intent", "affects"]))
            .map(|l| l.list().to_vec()).unwrap_or_default();
        let state_of = |kind: &str| affects.iter()
            .find(|a| a.str_at(&["target"]).and_then(|t| t.split_once("::")).and_then(|(_, n)| n.split_once('_')).is_some_and(|(_, n)| n.eq_ignore_ascii_case(kind)))
            .and_then(|a| a.str_at(&["to"])).map(String::from);
        sc.store.stamp(&ran.workflow, &run_id, &snap.identity, state_of);
    }
    // the service requests the run makes join its commit: the trail is their outbox (decision 2). A
    // run a relayed request starts replies in its own commit, with only what its contract gives. Both
    // commit whether or not the domain keeps a request log
    let mut outbox = Vec::new();
    if reached && ran.failure.is_none() && ran.refused_by.is_none() {
        let requested = requests_of(snap, &ran, &sc.store.changes(), &run_id, &ns, &places_at.data)?;
        if !requested.is_empty() {
            outbox.push(("requested", Value::List(requested)));
        }
    }
    // an interactive request replies to the run that asked, and never through the trail (`2g` §7.3)
    if let Some(c) = cause.filter(|c| c.event.get("request").is_some() && c.event.get("interactive").is_none()) {
        if ran.failure.is_none() {
            outbox.push(("replied", reply_of(snap, &ran, c)?));
        }
    }
    if !(reached && log) && !outbox.is_empty() {
        let mut entry = vec![("at", s(&now_ms())), ("outcome", s(&ran.outcome))];
        entry.extend(outbox.drain(..));
        sc.store.append_log(map(entry));
    }
    if reached && log {
        let at = now_ms();
        let actor = match &sc.account_id {
            Some(account) => account.clone(),
            None => captured_input("caller", &s(&caller.text()))?,
        };
        let enveloped = envelope(snap, &ran, &sc.store, &run_id, &at, &actor, cause)?;
        let mut entry = vec![
            ("at", s(&at)),
            ("changed", Value::List(sc.store.changes())),
            ("decisions", Value::List(ran.rules.iter().map(|(r, ok)| map(vec![("holds", Value::Bool(*ok)), ("rule", s(r))])).collect())),
            ("operation", s(public)),
            ("outcome", s(&ran.outcome)),
            ("request", s(&ran.interaction_digest)),
            ("result_class", s(&ran.result_class)),
        ];
        // the events the run announced, so the log's announcing entries are the domain's event ledger
        if !enveloped.is_empty() {
            entry.insert(0, ("announced", Value::List(enveloped)));
        }
        entry.extend(outbox.drain(..));
        match (&sc.account_id, cause) {
            (Some(account), _) => entry.push(("account", s(account))),
            // a run an event starts names the event
            (None, Some(c)) => entry.push(("event", s(c.event.str_at(&["event_id"]).unwrap_or("")))),
            // a domain with no accounts names who asked by the digest its execution record captures
            (None, None) => entry.push(("caller", s(&captured_input("caller", &s(&caller.text()))?))),
        }
        sc.store.append_log(map(entry));
    }
    if let Some(d) = delivery {
        settle_delivery(&mut sc.store, d, &ran, &run_id);
    }
    // the request identity binds the interaction to the outcome it committed; a closure failure
    // binds nothing, so a retry runs again
    if let (Some(id), None) = (id, &ran.failure) {
        let mut entry = vec![("bound_at", s(&now_ms())), ("interaction", s(&ran.interaction_digest)), ("outcome", s(&ran.outcome)), ("result_class", s(&ran.result_class)), ("run", s(&run_id))];
        if let Some(r) = &ran.refused_by {
            entry.push(("refused_by", s(r)));
        }
        if let Some(w) = &ran.says {
            entry.push(("says", s(w)));
        }
        // the binding keeps the response's plain values, such as an identifier or an answer, and
        // never a record's content, so no personal field outlives a forgotten record in it
        let kept: Vec<(String, Value)> = ran.response.0.iter().filter(|(_, v)| !matches!(v, Value::Map(_) | Value::List(_))).cloned().collect();
        entry.push(("response", Value::Map(Map(kept))));
        sc.store.set_part_entry("requests", &digest(id.as_bytes()), map(entry));
    }
    let wrote = sc.store.staged();
    // a run that writes carries its execution record's determinative part in the same commit, so a
    // stop after the commit leaves a record that the next start publishes (SF-19)
    if wrote && ran.failure.is_none() {
        ran.run = Some(run_id.clone());
        let owed = determinative(snap, &ran, caller, cause)?;
        sc.store.set_part("owed", Map(vec![(run_id.clone(), owed)]));
    }
    if wrote {
        if let Some(between) = BEFORE_COMMIT.with(|h| h.borrow_mut().take()) {
            between();
        }
    }
    // a commit first publishes what the place's last commit still owes (SF-19)
    if let Some(evidence) = evidence {
        let (state, evidence, space) = (places_at.data.clone(), evidence.to_path_buf(), ns.clone());
        sc.store.on_owed(Rc::new(move |place: &str, owed: &Map| publish_owed(&state, &evidence, &space, place, owed).map(|_| ())));
    }
    // the views and then the execution record follow the commit under the place's lock, so the
    // place's chain follows its commits in order. A view that does not write leaves the commit and
    // its outcome in place: a marker asks the next run to write it again (H9)
    let stale = places_at.data.join(&ns).join("views.stale");
    let (mut published, mut unpublished) = (None, None);
    let committed = sc.store.commit_then(|committed| {
        let views = write_committed_views(snap, &ns, committed, &places_at.data);
        stop_point("after_commit", public);
        if let Some(evidence) = evidence {
            let record = determinative(snap, &ran, caller, cause).and_then(|det| publish(&places_at.data, evidence, &ns, &ran.place, det, vec![
                ("occurred_at", s(&now_ms())),
                ("duration", s(&format!("{}ms", started.elapsed().as_millis()))),
            ]));
            match record {
                Ok(id) => published = Some(id),
                Err(e) => unpublished = Some(e),
            }
        }
        views
    });
    if let Some(e) = unpublished {
        return Err(format!("the run committed, and its execution record did not publish: {e}"));
    }
    ran.published = published;
    match committed {
        Ok((true, refused)) => {
            if wrote && refused.is_some() {
                let _ = std::fs::write(&stale, b"");
            } else if wrote {
                let _ = std::fs::remove_file(&stale);
            }
        }
        Ok((false, _)) => return Ok((ran, true)),
        Err(e) => {
            drop(sc);
            ran.run = None;
            ran = stop_at_store(ran, &places_at.data, format!("the record store did not commit: {e}"));
        }
    }
    Ok((ran, false))
}

#[allow(clippy::too_many_arguments)]
/// What a state step gave: an outcome of its state operation and its outputs, or a refusal by its guard.
enum StateDone {
    Gave(String, Map),
    Guarded,
}

/// One state step (`pgc-ri2-execution/ARCHITECTURE.md` §4, D104): the platform's own `CREATE_RECORD`, `READ_RECORD`,
/// `UPDATE_RECORD` or `DELETE_RECORD` on the run's scope of the record store. The record's identity
/// comes from the intent's `key`, never from a component. A guard tests the caller's name, a field of
/// the record against the caller, or its state. A value already in use ends in `duplicate`, a record
/// that is not in the state the intent moves it from ends in `out_of_state`, and every change is staged
/// until the run commits. An intent that says `every` moves each record of one owner: the step updates
/// each record in the `from` state whose field `every` names holds the record the key names, and it ends
/// in `updated` when there are none (D158).
#[allow(clippy::too_many_arguments)]
fn state_step(snap: &Snapshot, places_at: &Places, workflow: &str, caller: &Caller, request: &Map, inputs: &Map, handler: &Value,
    scope: &mut Option<Rc<RefCell<records::Scope>>>, slot: &RefCell<Option<Rc<RefCell<records::Scope>>>>) -> Result<StateDone, String> {
    let verb = snap.name(int(handler.get("state")))?.to_string();
    let rt = int(handler.get("record_type"));
    let kind = snap.artifact(rt)?.str_at(&["declaration", "object"]).ok_or_else(|| format!("{} names no object", snap.name(rt).unwrap_or("")))?.to_string();
    if scope.is_none() {
        *scope = Some(Rc::new(RefCell::new(open_scope(snap, None, places_at, workflow, caller)?)));
        *slot.borrow_mut() = scope.clone();
    }
    let rc = scope.clone().expect("the scope is open");
    let mut sc = rc.borrow_mut();
    let call = |sc: &mut records::Scope, cmd: Value| -> Result<Value, String> {
        let out = pgc_ri2_host::Records::call(sc, &canonical_value(&cmd).map_err(|r| r.0)?)?;
        from_canonical(&out).map_err(|r| r.0)
    };
    let intent = snap.artifacts.get(workflow).and_then(|w| w.at(&["declaration", "intent"])).ok_or_else(|| format!("{workflow} declares no intent"))?;
    // the record a step names: the intent's key when it names a record of the step's type, or
    // otherwise the input that references that type. So a read step finds a record the run does not
    // change, beside the one its key names (D144)
    let of_type = |k: &str| intent.str_at(&["inputs", k, "of"]) == snap.name(rt).ok();
    let named = intent.str_at(&["key"]).filter(|k| of_type(k)).map(String::from).or_else(|| intent.get("inputs").and_then(Value::as_map)
        .and_then(|m| m.0.iter().find(|(k, _)| of_type(k)).map(|(k, _)| k.clone())));
    let id = named.and_then(|k| request.get(&k).and_then(Value::as_str).map(String::from));
    let from = intent.get("affects").map(Value::list).unwrap_or(&[]).iter()
        .find(|a| a.str_at(&["target"]) == snap.name(rt).ok()).and_then(from_states);
    // the platform writes the record's lifecycle field: the state the declared transition moves it to
    let to = intent.get("affects").map(Value::list).unwrap_or(&[]).iter()
        .find(|a| a.str_at(&["target"]) == snap.name(rt).ok()).and_then(|a| a.str_at(&["to"])).map(String::from);
    // a change to every record of one owner names the field that holds the owner (D158)
    let every = intent.get("affects").map(Value::list).unwrap_or(&[]).iter()
        .find(|a| a.str_at(&["target"]) == snap.name(rt).ok()).and_then(|a| a.str_at(&["every"])).map(String::from);
    let lifecycle = snap.artifact(rt)?.at(&["declaration", "fields"]).map(Value::list).unwrap_or(&[]).iter()
        .find(|f| f.str_at(&["role"]) == Some("lifecycle")).and_then(|f| f.str_at(&["name"])).map(String::from);
    // the fields the record type normalizes: the platform stores and compares one form (H2)
    let declared = snap.artifact(rt)?.at(&["declaration", "fields"]).map(Value::list).unwrap_or(&[]).to_vec();
    let normalized: Vec<String> = declared.iter().filter(|f| f.str_at(&["normalize"]) == Some("lower_case_trimmed"))
        .filter_map(|f| f.str_at(&["name"]).map(String::from)).collect();
    let norm = |f: &str, v: &str| if normalized.iter().any(|n| n == f) { v.trim().to_lowercase() } else { v.to_string() };
    let mut inputs = inputs.clone();
    for (k, v) in inputs.0.iter_mut() {
        if let Value::Str(t) = v {
            *t = norm(k, t);
        }
    }
    if let (Some(field), Some(to)) = (&lifecycle, &to) {
        if verb == "create" || verb == "update" {
            inputs.insert(field.clone(), s(to));
        }
    }
    let inputs = &inputs;
    let guard = handler.get("guard").map(Value::list).unwrap_or(&[]).to_vec();
    let guard_holds = |sc: &records::Scope, id: &str, record: &Value| -> bool {
        guard.is_empty() || guard.iter().any(|alt| {
            let caller_is = alt.str_at(&["caller_is"]).is_none_or(|c| c == caller.acts_as());
            let field = match alt.get("field") {
                Some(f) => snap.name(int(Some(f))).ok().is_some_and(|f| record.str_at(&[f]) == Some(norm(f, &caller.name).as_str())),
                None => true,
            };
            let in_state = match alt.get("in_state") {
                Some(states) => sc.store.state_of(&kind, id).is_some_and(|st| states.list().iter().any(|w| snap.name(int(Some(w))).ok() == Some(st.as_str()))),
                None => true,
            };
            caller_is && field && in_state
        })
    };
    // a create has no record yet: its guard may compare the caller with a value it is about to store,
    // before the search for a value in use, so its refusal says nothing about anybody else's value (S10)
    let new_record_holds = |sc: &records::Scope| -> Result<bool, String> {
        if guard.iter().any(|alt| alt.get("in_state").is_some()) {
            return Err(format!("{workflow} guards a create with a state, and the record does not exist yet"));
        }
        Ok(guard_holds(sc, "", &Value::Map(inputs.clone())))
    };
    // a selection has no record to test, so its guard tests only the caller (H6)
    let caller_holds = || -> Result<bool, String> {
        if guard.iter().any(|alt| alt.get("field").is_some() || alt.get("in_state").is_some()) {
            return Err(format!("{workflow} guards a {verb} with a record test, which only a step on one record may hold"));
        }
        Ok(guard.is_empty() || guard.iter().any(|alt| alt.str_at(&["caller_is"]) == Some(caller.acts_as())))
    };
    // a value already held in its field, or anywhere in its reservation, ends in `duplicate` (H3)
    let duplicate = |sc: &records::Scope, except: Option<&str>| -> Option<String> {
        sc.unique_fields(&kind).into_iter().find(|f| inputs.get(f).and_then(Value::as_str).is_some_and(|v| sc.taken(&kind, f, v, except)))
    };
    let revision_of = |sc: &records::Scope, id: &str| match sc.store.envelope(&kind, id).and_then(|e| e.get("revision").cloned()) {
        Some(Value::Int(n)) => n,
        _ => 0,
    };
    // a read shows only the fields its step makes visible (S9)
    let visible: Vec<String> = handler.get("visible").map(Value::list).unwrap_or(&[]).iter().map(|w| snap.name(int(Some(w))).map(String::from)).collect::<Result<_, _>>()?;
    let shown = |record: &Value| Value::Map(Map(record.as_map().map(|m| m.0.iter().filter(|(k, _)| visible.contains(k)).cloned().collect()).unwrap_or_default()));
    let gave = |o: &str, pairs: Vec<(&str, Value)>| StateDone::Gave(o.to_string(), Map(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect()));
    // the record a read, update or delete names, as the caller may see it
    let current = |sc: &mut records::Scope| -> Result<Option<(String, Value)>, String> {
        let Some(id) = &id else { return Ok(None) };
        let out = call(sc, map(vec![("id", s(id)), ("op", s("read")), ("type", s(&kind))]))?;
        Ok(out.at(&["outputs", "record"]).cloned().map(|r| (id.clone(), r)))
    };
    match verb.as_str() {
        "create" => {
            if !new_record_holds(&sc)? {
                return Ok(StateDone::Guarded);
            }
            if let Some(f) = duplicate(&sc, None) {
                return Ok(gave("duplicate", vec![("field", s(&f))]));
            }
            let out = call(&mut sc, map(vec![("op", s("create")), ("record", Value::Map(inputs.clone())), ("type", s(&kind))]))?;
            match out.str_at(&["outcome"]) {
                Some("created") => Ok(gave("created", vec![("id", s(out.str_at(&["outputs", "id"]).unwrap_or(""))), ("revision", Value::Int(1))])),
                Some("exists") => Ok(gave("duplicate", vec![("field", s("identity"))])),
                other => Err(format!("CREATE_RECORD gave {}", other.unwrap_or("no outcome"))),
            }
        }
        "read" if id.is_some() => match current(&mut sc)? {
            None => Ok(gave("not_found", vec![])),
            // a read of one record finds it only in the states its step names (S9)
            Some((id, _)) if handler.get("states").map(Value::list).is_some_and(|l| !l.is_empty()
                && !sc.store.state_of(&kind, &id).is_some_and(|st| l.iter().any(|w| snap.name(int(Some(w))).ok() == Some(st.as_str())))) =>
                Ok(gave("not_found", vec![])),
            Some((id, record)) if !guard_holds(&sc, &id, &record) => Ok(StateDone::Guarded),
            // the record, and each visible field beside it, so a return or a reply may give one field alone
            Some((id, record)) => {
                let mut pairs = vec![("record".to_string(), shown(&record)), ("revision".to_string(), Value::Int(revision_of(&sc, &id)))];
                if let Value::Map(fields) = shown(&record) {
                    pairs.extend(fields.0.into_iter().filter(|(k, _)| k != "record" && k != "revision"));
                }
                Ok(StateDone::Gave("found".to_string(), Map(pairs)))
            }
        },
        "read" => {
            if !caller_holds()? {
                return Ok(StateDone::Guarded);
            }
            // a selection given no filter value lists nothing, when its query says so (H4)
            let words = |k: &str| handler.get(k).map(Value::list).unwrap_or(&[]).iter().filter_map(|w| snap.name(int(Some(w))).ok().map(String::from)).collect::<Vec<_>>();
            let empty_given = inputs.0.iter().any(|(_, v)| v.as_str().is_some_and(|t| t.trim().is_empty()));
            let lists_nothing = handler.get("when_none").and_then(|w| snap.name(int(Some(w))).ok()) == Some("lists_nothing");
            let states = words("states");
            let out = call(&mut sc, map(vec![("op", s("list")), ("type", s(&kind)), ("where", Value::Map(Map::default()))]))?;
            let rows: Vec<Value> = if lists_nothing && (inputs.0.is_empty() || empty_given) { Vec::new() } else {
                out.at(&["outputs", "records"]).map(Value::list).unwrap_or(&[]).iter().filter(|row| {
                    let rid = row.str_at(&["id"]).unwrap_or("");
                    let state = sc.store.state_of(&kind, rid);
                    (states.is_empty() || state.as_ref().is_some_and(|st| states.contains(st))) && inputs.0.iter().all(|(k, v)| {
                        // a value compares in the form its field keeps, which the step's inputs already
                        // took (H2, D213); an entry left blank asks for nothing
                        let want = v.as_str().unwrap_or("");
                        let held = row.str_at(&["record", k]).map(String::from).or_else(|| state.clone());
                        want.trim().is_empty() || held.as_deref() == Some(want)
                    })
                }).cloned().collect()
            };
            // a query that answers only whether a record matches gives that, and nothing else (H4)
            if let Some(name) = handler.get("answers").and_then(|w| snap.name(int(Some(w))).ok()) {
                return Ok(gave("listed", vec![(name, Value::Bool(!rows.is_empty()))]));
            }
            // a selection shows at most its bound, in the order the records were created (S9)
            let at_most = int(handler.get("at_most"));
            if at_most < 1 {
                return Err(format!("{} reads a selection of `{kind}` with no bound", workflow));
            }
            let rows = rows.into_iter().take(at_most as usize)
                .map(|row| map(vec![("id", s(row.str_at(&["id"]).unwrap_or(""))), ("record", shown(row.get("record").unwrap_or(&Value::Int(0))))])).collect();
            Ok(gave("listed", vec![("records", Value::List(rows))]))
        }
        "update" if every.is_some() => {
            let field = every.as_deref().unwrap_or("");
            let owner = intent.str_at(&["key"]).and_then(|k| request.get(k)).and_then(Value::as_str)
                .ok_or_else(|| format!("{workflow} changes every `{kind}` of one owner, and its request names none"))?.to_string();
            let erases: Vec<Value> = handler.get("erases").map(Value::list).unwrap_or(&[]).iter().filter_map(|w| snap.name(int(Some(w))).ok().map(s)).collect();
            let listed = call(&mut sc, map(vec![("op", s("list")), ("type", s(&kind)), ("where", Value::Map(Map::default()))]))?;
            for row in listed.at(&["outputs", "records"]).map(Value::list).unwrap_or(&[]) {
                let (id, record) = (row.str_at(&["id"]).unwrap_or(""), row.get("record").cloned().unwrap_or(Value::Int(0)));
                let in_from = sc.store.state_of(&kind, id).is_some_and(|st| from.as_ref().is_some_and(|f| f.contains(&st)));
                if record.str_at(&[field]) != Some(owner.as_str()) || !in_from {
                    continue;
                }
                if !guard_holds(&sc, id, &record) {
                    return Ok(StateDone::Guarded);
                }
                call(&mut sc, map(vec![("id", s(id)), ("op", s("update")), ("record", Value::Map(inputs.clone())), ("type", s(&kind))]))?;
                if !erases.is_empty() {
                    call(&mut sc, map(vec![("fields", Value::List(erases.clone())), ("id", s(id)), ("op", s("erase")), ("type", s(&kind))]))?;
                }
            }
            Ok(gave("updated", vec![]))
        }
        "update" | "delete" => {
            let Some((id, record)) = current(&mut sc)? else { return Ok(gave("not_found", vec![])) };
            if !guard_holds(&sc, &id, &record) {
                return Ok(StateDone::Guarded);
            }
            if from.as_ref().is_some_and(|f| sc.store.state_of(&kind, &id).is_some_and(|st| !f.contains(&st))) {
                return Ok(gave("out_of_state", vec![]));
            }
            if verb == "delete" {
                call(&mut sc, map(vec![("id", s(&id)), ("op", s("remove")), ("type", s(&kind))]))?;
                return Ok(gave("deleted", vec![]));
            }
            if let Some(f) = duplicate(&sc, Some(&id)) {
                return Ok(gave("duplicate", vec![("field", s(&f))]));
            }
            let revision = revision_of(&sc, &id) + 1;
            call(&mut sc, map(vec![("id", s(&id)), ("op", s("update")), ("record", Value::Map(inputs.clone())), ("type", s(&kind))]))?;
            let erases: Vec<Value> = handler.get("erases").map(Value::list).unwrap_or(&[]).iter().filter_map(|w| snap.name(int(Some(w))).ok().map(s)).collect();
            if !erases.is_empty() {
                call(&mut sc, map(vec![("fields", Value::List(erases)), ("id", s(&id)), ("op", s("erase")), ("type", s(&kind))]))?;
            }
            // an update gives its revision, and never the stored record: only the workflow's `returns` decides what a caller sees (H5)
            Ok(gave("updated", vec![("revision", Value::Int(revision))]))
        }
        other => Err(format!("a state step names the verb {other}, which no state operation has")),
    }
}

fn run_steps(snap: &Snapshot, host: &Host, places_at: &Places, public: &str, caller: &Caller, request: &Map, fuel: u64, overrides: &HashMap<String, Component>,
    slot: &RefCell<Option<Rc<RefCell<records::Scope>>>>, cause: Option<&Cause>, id: Option<&str>, before: i64) -> Result<Ran, String> {
    // the edge: the public name becomes its address
    let op = *snap.words.get(public).ok_or_else(|| format!("the plan serves no operation {public}"))?;
    let entry = list(&snap.plan, "operations").iter().find(|o| int(o.get("operation")) == op)
        .ok_or_else(|| format!("the plan serves no operation {public}"))?;
    let wf_addr = int(entry.get("workflow"));
    let workflow = snap.workflows().iter().find(|w| int(w.get("workflow")) == wf_addr).ok_or_else(|| format!("no workflow serves {public}"))?;
    let ns = snap.name(wf_addr)?.split("::").next().unwrap_or("").to_string();
    let class_of = |outcome: &str| snap.words.get(outcome).and_then(|o| list(workflow, "classes").iter().find(|c| int(c.get("outcome")) == *o))
        .and_then(|c| snap.name(int(c.get("class"))).ok()).unwrap_or("").to_string();
    let wf_name = snap.name(wf_addr)?.to_string();
    // the start path that brings the run in. Evidence names each check by its address: the path's grant
    // or the path itself (`PPKD_ATOMIC_WORKFLOW`)
    let came_by = cause.map_or(COMMAND, |c| c.name.as_str());

    let declared: Vec<String> = list(workflow, "inputs").iter().map(|w| snap.name(int(Some(w))).map(String::from)).collect::<Result<_, _>>()?;
    // an empty entry takes the value its intent declares for it when empty (K4), and otherwise stays empty
    let intent = snap.artifact(wf_addr)?;
    // the value it declares, of its own type: a yes or no value stays one
    let when_empty = |name: &str| intent.at(&["declaration", "intent", "inputs", name, "when_empty"]).cloned().unwrap_or(Value::Str(String::new()));
    let mut request = request.clone();
    for name in &declared {
        if request.get(name).is_none_or(|v| v.as_str() == Some("")) {
            request.insert(name.clone(), when_empty(name));
        }
        // an entry the intent declares as yes or no arrives as text from a form; it becomes a yes or no
        if intent.str_at(&["declaration", "intent", "inputs", name, "holds"]) == Some("yes_no") {
            if let Some(b) = request.get(name).and_then(Value::as_str).and_then(|t| match t { "true" => Some(true), "false" => Some(false), _ => None }) {
                request.insert(name.clone(), Value::Bool(b));
            }
        }
    }
    let request_digest = digest(&canonical_value(&Value::Map(request.clone())).map_err(|r| r.0)?);
    // a run an event starts names the event, so each delivery is its own interaction. It names what the
    // caller has proved, so a caller who proved less never gets the outcome a request identity kept
    let interaction = map(vec![("caller", s(&caller.text())), ("operation", s(public)), ("request", Value::Map(request.clone()))].into_iter()
        .chain((!caller.proved.is_empty()).then(|| ("proved", Value::List(caller.proved.iter().map(|f| s(f)).collect()))))
        .chain(cause.map(|c| ("event", s(c.event.str_at(&["event_id"]).unwrap_or(""))))).collect());
    let interaction_digest = digest(&canonical_value(&interaction).map_err(|r| r.0)?);
    // the run's effect key (D131). A run under a cause or a request identity runs again after a
    // stop with the same key. A run with neither is new each time, so its key also counts the
    // log's lines before its first attempt
    let keyed: Vec<(&str, Value)> = match (cause, id) {
        (Some(_), _) => vec![("interaction", s(&interaction_digest))],
        (None, Some(id)) => vec![("identity", s(&digest(id.as_bytes()))), ("interaction", s(&interaction_digest))],
        (None, None) => vec![("interaction", s(&interaction_digest)), ("lines", Value::Int(before))],
    };
    let effect_key = digest(&canonical_value(&map(keyed)).map_err(|r| r.0)?);
    let handed = Rc::new(std::cell::Cell::new(0u32));
    let mut ran = Ran { operation: public.into(), outcome: String::new(), result_class: String::new(), refused_by: None, says: None, failure: None, lacked: None,
        rules: Vec::new(), path: Vec::new(), workflow: wf_name.clone(), closure: BTreeSet::from([wf_name.clone()]),
        request_digest, interaction_digest, request: request.clone(), read: Map::default(), announced: Vec::new(), replay_of: None, response: Map::default(),
        effect_key, run: None, principal: None, role: None, attempts: 1, place: records::DOMAIN.into(), published: None };
    // the record keeps each value as sent: the digests and the captured inputs above read it before
    // this. The run reads an entry of only white space as one left out (K4, D210)
    for name in &declared {
        if request.get(name).and_then(Value::as_str).is_some_and(|t| t.trim().is_empty()) {
            request.insert(name.clone(), when_empty(name));
        }
    }
    // an input found by a field holds the identity of the one record whose field holds the value
    // given, in the form the record type keeps that field in (H2); a value no record holds stays as given,
    // so the run finds nothing (I2, D141)
    for name in &declared {
        if let (Some(of), Some(by)) = (intent.str_at(&["declaration", "intent", "inputs", name, "of"]), intent.str_at(&["declaration", "intent", "inputs", name, "by"])) {
            let given = request.get(name).and_then(Value::as_str).unwrap_or("").to_string();
            if !given.is_empty() {
                let (object, _) = snap.record_type(of)?;
                let store = records::RecordStore::open(places_at.store(&ns))?;
                let normalizes = snap.artifacts.get(of).and_then(|a| a.at(&["declaration", "fields"])).map(Value::list).unwrap_or(&[]).iter()
                    .any(|f| f.str_at(&["name"]) == Some(by) && f.str_at(&["normalize"]) == Some("lower_case_trimmed"));
                let wanted = if normalizes { given.trim().to_lowercase() } else { given };
                let found = store.records_of(&object).0.into_iter().find(|(_, r)| r.str_at(&[by]) == Some(wanted.as_str())).map(|(id, _)| id);
                if let Some(id) = found {
                    request.insert(name.clone(), s(&id));
                }
            }
        }
    }

    ran.read = request.clone();

    // readiness, before anything runs: a domain that keeps records runs only on a store readiness
    // established (decision 3). The attempt opens its store once, here: readiness, the request
    // identity and every step read the same opened store, so the commit's revision check covers
    // them all (H8)
    let security = int(entry.get("security"));
    let decl = if cause.is_none() && security != 0 { Some(snap.artifact(security)?) } else { None };
    if !sealed_types(snap, &ns)?.is_empty() || id.is_some() {
        match open_scope(snap, decl, places_at, &ran.workflow, caller) {
            Ok(opened) => *slot.borrow_mut() = Some(Rc::new(RefCell::new(opened))),
            Err(why) => return Ok(stop(ran, None, why)),
        }
    }
    // a view an earlier commit could not write is written again from the committed store (H9)
    let stale = places_at.data.join(&ns).join("views.stale");
    if stale.exists() {
        let store = records::RecordStore::open(places_at.store(&ns))?;
        if write_views(snap, &ns, &store, &places_at.data).is_ok() {
            let _ = std::fs::remove_file(&stale);
        }
    }
    // the request identity, before anything runs: a retry of the bound interaction returns its
    // committed outcome, and other input under the same identity is refused
    if let Some(id) = id {
        // the store reads this one binding, so runs under other identities commit beside it
        let held = slot.borrow().as_ref().and_then(|sc| sc.borrow().store.part_entry("requests", &digest(id.as_bytes())));
        if let Some(bound) = held.as_ref() {
            let expired = expired(snap, bound)?;
            if !expired && bound.str_at(&["interaction"]) == Some(ran.interaction_digest.as_str()) {
                ran.outcome = bound.str_at(&["outcome"]).unwrap_or("").to_string();
                ran.result_class = bound.str_at(&["result_class"]).unwrap_or("").to_string();
                ran.refused_by = bound.str_at(&["refused_by"]).map(String::from);
                ran.says = bound.str_at(&["says"]).map(String::from);
                ran.replay_of = bound.str_at(&["run"]).map(String::from);
                ran.response = bound.get("response").and_then(Value::as_map).cloned().unwrap_or_default();
            } else {
                let rule = format!("{wf_name}#TI/{came_by}{REQUEST_IDENTITY}");
                ran.rules.push((rule.clone(), false));
                ran.outcome = "refused".into();
                ran.result_class = class_of("refused");
                ran.refused_by = Some(rule);
                ran.says = Some(if expired { "This request identity has expired. Send a new request." } else { "This request identity already names another request." }.into());
            }
            return Ok(ran);
        }
    }

    // the grant, before the entries. A run an event starts has no caller to admit: the grant of its
    // path admits it instead. A caller's command runs only through the command path. Before the
    // binding seals, nothing identifies the domain's actors, so no grant is in force
    if security == 0 {
        let why = format!("{} has no grant in force, so nothing starts it", ran.workflow);
        return Ok(stop(ran, None, why));
    }
    if let Some(c) = cause {
        if let Err(why) = standing_policy(snap, &mut ran, c, intent, &class_of) {
            return Ok(stop(ran, None, why));
        }
        if ran.refused_by.is_some() {
            return Ok(ran);
        }
    }
    if let Some(decl) = decl {
        let grant = command_grant(decl);
        // what the platform must have proved about the caller (G4)
        if let Some(grant) = grant {
            let rule = format!("{wf_name}#GS/{COMMAND}/needs");
            if !unproved(grant, caller).is_empty() {
                return Ok(refused(ran, class_of("refused"), rule, refusal(decl)));
            }
            ran.rules.push((rule, true));
        }
        // the actor the caller acts as. A `role` needs a holding in the domain's store (`3g` §5).
        // A workflow with no command path takes no command, whoever sends it (U2)
        let rule = format!("{wf_name}#GS/{COMMAND}/role");
        let actors = grant.map(|g| snap.commanders(g)).unwrap_or_default();
        let Some((kind, actor)) = snap.acting(&actors, caller) else { return Ok(refused(ran, class_of("refused"), rule, refusal(decl))) };
        if kind == "role" {
            let roles = match slot.borrow().as_ref() {
                Some(sc) => sc.borrow().store.part("roles"),
                None => {
                    let at = places_at.store(&ns);
                    if at.exists() { records::RecordStore::open(at)?.part("roles") } else { Map::default() }
                }
            };
            let holds = |role: &str| holding_key(&places_at.data, &ns, &caller.name, role).map(|key| roles.get(&key).is_some());
            if !holds(actor)? {
                // a caller in a role the grant admits, and who holds none, hears which role they lack
                return Ok(refused(ran, class_of("refused"), rule, format!("You do not hold the role {actor}.")));
            }
            ran.rules.push((rule, true));
            // a role the constitution keeps apart from another starts nothing while one person holds both (G9)
            for row in snap.separations(&ns).into_iter().filter(|r| r.roles.contains(actor)) {
                for other in row.roles.iter().filter(|o| *o != actor) {
                    if holds(other)? {
                        return Ok(refused(ran, class_of("refused"), row.rule, format!("You hold the roles {actor} and {other}, which {ns} keeps apart.")));
                    }
                }
                ran.rules.push((row.rule, true));
            }
        } else {
            ran.rules.push((rule, true));
        }
        ran.principal = Some(reference(&places_at.data, &ns, "principal", &caller.name)?);
        ran.role = Some(actor.clone());
    }

    // the entries: each declared yes or no entry holds yes or no, before any rule runs (H1)
    if let Some(bad) = declared.iter().find(|n| intent.str_at(&["declaration", "intent", "inputs", n.as_str(), "holds"]) == Some("yes_no")
        && !matches!(request.get(n.as_str()), Some(Value::Bool(_)))) {
        let rule = format!("{wf_name}#TI/{came_by}/normalization");
        ran.rules.push((rule.clone(), false));
        ran.outcome = "refused".into();
        ran.result_class = class_of("refused");
        ran.refused_by = Some(rule);
        ran.says = Some(format!("The request's {bad} is neither true nor false."));
        return Ok(ran);
    }
    // the entries: the request carries only what the intent declares
    if let Some(extra) = request.0.iter().map(|(k, _)| k).find(|k| !declared.contains(k)) {
        let rule = format!("{wf_name}#TI/{came_by}/normalization");
        ran.rules.push((rule.clone(), false));
        ran.outcome = "refused".into();
        ran.result_class = class_of("refused");
        ran.refused_by = Some(rule);
        ran.says = Some(format!("The request carries {extra}, which this operation does not take."));
        return Ok(ran);
    }

    // the caller's account, found by the caller's name, never by the request; then every record the
    // request names belongs to that account (G3)
    let mut scope: Option<Rc<RefCell<records::Scope>>> = slot.borrow().clone();
    if let Some((decl, account)) = decl.and_then(|d| command_grant(d).and_then(|g| g.get("account")).map(|a| (d, a))) {
        let rule = format!("{wf_name}#GS/{COMMAND}/account");
        let opened_rc = match slot.borrow().clone() {
            Some(rc) => rc,
            None => match open_scope(snap, Some(decl), places_at, &ran.workflow, caller) {
                Ok(s) => Rc::new(RefCell::new(s)),
                Err(e) => return Ok(stop(ran, None, format!("{rule}: {e}"))),
            },
        };
        let opened = opened_rc.borrow();
        if opened.account_id.is_none() && account.str_at(&["if_none"]) != Some("admit") {
            return Ok(refused(ran, class_of("refused"), rule, refusal(decl)));
        }
        ran.rules.push((rule, true));
        if command_grant(decl).and_then(|g| g.get("on_record")).is_some() {
            let rule = format!("{wf_name}#GS/{COMMAND}/on_record");
            match owns_every_record(snap, decl, &opened, &request) {
                Ok(true) => ran.rules.push((rule, true)),
                Ok(false) => return Ok(refused(ran, class_of("refused"), rule, refusal(decl))),
                Err(e) => return Ok(stop(ran, None, format!("{rule}: {e}"))),
            }
        }
        drop(opened);
        scope = Some(opened_rc.clone());
        *slot.borrow_mut() = scope.clone();
    }
    // a role never acts on its holder's own record where the constitution refuses it (G8). The domain
    // knows its holder by the address they proved, and by the reference the member that signs people
    // in gives for it. With no answer from that member nothing shows whose record this is, so the run stops
    if let (true, Some(role), Some(sc)) = (cause.is_none(), &caller.role, scope.as_ref()) {
        let word = intent.str_at(&["declaration", "intent", "operation"]).unwrap_or("");
        if let Some(row) = snap.separations(&ns).into_iter().find(|r| r.refuses_own.iter().any(|o| o == word)) {
            let about = principals_named(snap, intent, &request, &sc.borrow().store)?;
            let mut own = about.iter().any(|(who, lower)| *who == if *lower { caller.name.trim().to_lowercase() } else { caller.name.clone() });
            if let (false, false, Some(contract)) = (own, about.is_empty(), snap.signs_in_through()) {
                let Some(reference) = known_as(places_at, &ns, &contract, &caller.name) else {
                    return Ok(stop(ran, None, format!("{}: {contract} gave no answer, so nothing shows whether this record is the {role}'s own", row.rule)));
                };
                own = reference.is_some_and(|r| about.iter().any(|(who, _)| *who == r));
            }
            if own {
                return Ok(refused(ran, class_of("refused"), row.rule, row.says));
            }
            ran.rules.push((row.rule, true));
        }
    }

    let steps = list(workflow, "steps");
    let mut results: HashMap<i64, Map> = HashMap::new();
    // the values an ask step's reply gave: they reach later steps, and never the public response,
    // which a request binding keeps (`2g` §7.3)
    let mut transient: Vec<Value> = Vec::new();
    let mut at = int(workflow.get("first"));
    for _ in 0..=steps.len() {
        let step = steps.iter().find(|s| int(s.get("step")) == at).ok_or_else(|| format!("the plan has no step for address {at}"))?;
        // an ask step names another member's service, which this snapshot does not hold (S11)
        let asked = step.at(&["handler", "ask"]).and_then(Value::as_str).map(String::from);
        let contract_name = match &asked {
            Some(contract) => contract.clone(),
            None => snap.name(int(step.get("contract")))?.to_string(),
        };
        if asked.is_none() {
            ran.closure.insert(contract_name.clone());
        }
        let mut record = Step { step: snap.name(at)?.to_string(), contract: contract_name.clone(), ..Step::default() };
        let mut inputs = Map::default();
        for i in list(step, "inputs") {
            let (name, from, field) = (snap.name(int(i.get("input")))?, int(i.get("from")), snap.name(int(i.get("field")))?);
            let value = if from == 0 { request.get(field).cloned() } else { results.get(&from).and_then(|m| m.get(field)).cloned() };
            if let Some(v) = value {
                inputs.insert(name.to_string(), v);
            }
        }
        let handler = step.get("handler").ok_or("a step without a handler")?;
        let (outcome, outputs) = if let Some(contract) = &asked {
            // the platform asks the provider at once; no reply in time is `no_reply` (S11)
            record.module = Some("the platform's interactive request".into());
            let used: Vec<String> = list(handler, "gives").iter().map(|g| snap.name(int(Some(g))).map(String::from)).collect::<Result<_, _>>()?;
            match places_at.ask.as_ref().and_then(|a| a(&ns, contract, &inputs)) {
                Some((outcome, gives)) => {
                    let kept = Map(gives.0.into_iter().filter(|(k, _)| used.contains(k)).collect());
                    transient.extend(kept.0.iter().map(|(_, v)| v.clone()));
                    (outcome, kept)
                }
                None => (NO_REPLY.to_string(), Map::default()),
            }
        } else if let Some(rules) = handler.get("check") {
            let mut outcome = "passed".to_string();
            for r in rules.list() {
                let stated = snap.stated(r, intent, &record.step)?;
                if int(r.get("constitution")) != 0 {
                    ran.closure.insert(snap.name(int(r.get("constitution")))?.to_string());
                }
                // a shared test reads each entry it names as `value`, and passes one that its caller may leave empty and did
                let entries = list(r, "entries").iter().map(|e| snap.name(int(Some(e)))).collect::<Result<Vec<_>, _>>()?;
                let left_out = |e: &str| {
                    let d = intent.at(&["declaration", "intent", "inputs", e]);
                    d.is_some_and(|d| d.get("required") == Some(&Value::Bool(false)) && d.str_at(&["when_empty"]) == Some("")) && inputs.get(e).and_then(Value::as_str) == Some("")
                };
                let readings: Vec<Vec<(String, _)>> = if entries.is_empty() {
                    vec![inputs.0.iter().map(|(k, v)| (k.clone(), from_value(v))).collect()]
                } else {
                    entries.into_iter().filter(|e| !left_out(e)).map(|e| inputs.get(e).map(|v| vec![("value".to_string(), from_value(v))]).ok_or_else(|| format!("{} tests {e}, which the request lacks", stated.rule))).collect::<Result<_, _>>()?
                };
                let mut ok = true;
                for names in readings {
                    match holds(stated.check, names) {
                        Ok(held) => ok &= held,
                        Err(e) => return Ok(stop(ran, Some(record), format!("{} faulted: {e}", stated.rule))),
                    }
                }
                ran.rules.push((stated.rule.clone(), ok));
                if !ok && outcome == "passed" {
                    outcome = "refused".into();
                    ran.refused_by = Some(stated.rule);
                    ran.says = stated.says;
                }
            }
            let outputs = if outcome == "passed" { inputs.clone() } else { Map::default() };
            (outcome, outputs)
        } else if handler.get("state").is_some() {
            record.module = Some("the platform's state operation".into());
            // a run calls only the record state operations; the record type ones run only in a release
            if !["platform::PBSW_CREATE_RECORD", "platform::PBSW_READ_RECORD", "platform::PBSW_UPDATE_RECORD", "platform::PBSW_DELETE_RECORD"].contains(&contract_name.as_str()) {
                return Ok(stop(ran, Some(record), format!("a run calls {contract_name}, and only a release changes a record type (decision 3)")));
            }
            match state_step(snap, places_at, &ran.workflow, caller, &request, &inputs, handler, &mut scope, slot) {
                Ok(StateDone::Gave(outcome, outputs)) => (outcome, outputs),
                Ok(StateDone::Guarded) => {
                    // the guard refuses as the grant does, with the workflow's own words (B-5)
                    let rule = format!("{}#GD/{}", ran.workflow, record.step);
                    ran.rules.push((rule.clone(), false));
                    ran.refused_by = Some(rule);
                    ran.says = Some(refusal(intent));
                    ("refused".to_string(), Map::default())
                }
                Err(why) => return Ok(stop(ran, Some(record), why)),
            }
        } else {
            let component_addr = int(handler.get("component"));
            let component = snap.name(component_addr)?.to_string();
            ran.closure.insert(component.clone());
            let binding = int(handler.get("binding"));
            if binding != 0 {
                ran.closure.insert(snap.name(binding)?.to_string());
            }
            record.component = Some(component.clone());
            let bound = handler.str_at(&["module"]).unwrap_or("").to_string();
            if bound.is_empty() && !overrides.contains_key(&component) {
                return Ok(stop(ran, Some(record), format!("{component} has no realization binding, so the plan names no component for it (3d §6)")));
            }
            record.module = Some(if overrides.contains_key(&component) { format!("planted, in place of {bound}") } else { bound.clone() });
            // the step earns its fuel from the data it is handed (B1); the node's fuel is only a ceiling
            let (base, per_byte) = (int(handler.get("base")) as u64, int(handler.get("per_byte")) as u64);
            if base > fuel {
                return Ok(stop(ran, Some(record), format!("{component} has a base of {base} fuel, above this node's ceiling of {fuel}")));
            }
            let ceiling = fuel;
            let module_now = match overrides.get(&component) {
                Some(c) => c.clone(),
                None => match module(host, snap, &component, &bound) {
                    Ok(m) => m,
                    Err(e) => return Ok(stop(ran, Some(record), e)),
                },
            };
            let request_bytes = canonical_value(&Value::Map(inputs.clone())).map_err(|r| r.0)?;
            let fuel = base.saturating_add(per_byte.saturating_mul(request_bytes.len() as u64)).min(ceiling);
            let credit = fuel;
            let run = match handler.get("effect") {
                Some(effect) => {
                    let capability = snap.name(int(effect.get("capability")))?.to_string();
                    ran.closure.insert(capability.clone());
                    let effect_module = effect.str_at(&["module"]).unwrap_or("").to_string();
                    record.effect_module = Some(effect_module.clone());
                    let platform = match module(host, snap, &capability, &effect_module) {
                        Ok(m) => m,
                        Err(e) => return Ok(stop(ran, Some(record), e)),
                    };
                    match snap.serves(&capability) {
                        Some(door @ (MUTATE_EXTERNAL | OBSERVE_EXTERNAL)) => {
                            let target = match target_of(snap, &places_at.data, &ns, component_addr, int(handler.get("place"))) {
                                Ok(t) => t,
                                Err(e) => return Ok(stop(ran, Some(record), e)),
                            };
                            let effects = Effects {
                                platform,
                                serves: door.to_string(),
                                log: places_at.data.join("platform").join("intents_and_receipts"),
                                target,
                                target_refuses: false,
                                key: ran.effect_key.clone(),
                                handed: handed.clone(),
                            };
                            std::fs::create_dir_all(places_at.data.join("platform")).map_err(|e| e.to_string())?;
                            if let Target::File(p) = &effects.target {
                                std::fs::create_dir_all(p.parent().unwrap()).map_err(|e| e.to_string())?;
                            }
                            stop_point("before_effect", public);
                            let done = host.run_effect(&module_now, &request_bytes, fuel, &effects);
                            stop_point("after_effect", public);
                            done
                        }
                        Some(KEYED_HASH) => {
                            let path = secret_path(&places_at.data, &ns);
                            let secret = match std::fs::read_to_string(&path).map_err(|e| e.to_string()).and_then(|t| secret_from_hex(&t)) {
                                Ok(secret) => secret,
                                Err(e) => return Ok(stop(ran, Some(record), format!("the domain's secret at {}: {e}", path.display()))),
                            };
                            host.run_with_secret(&module_now, &request_bytes, fuel, &Keyed { platform, secret: Rc::new(secret) })
                        }
                        other => return Ok(stop(ran, Some(record), format!("{capability} serves {}, which this runtime links to nothing", other.unwrap_or("no import")))),
                    }
                }
                None => host.run(&module_now, &request_bytes, fuel),
            };
            match run {
                Run::Reply { bytes, fuel } => {
                    record.fuel = fuel;
                    record.credit = credit;
                    let reply = match from_canonical(&bytes) {
                        Ok(r) => r,
                        Err(r) => return Ok(stop(ran, Some(record), format!("{component} replied with no canonical JSON: {}", r.0))),
                    };
                    let (outcome, outputs) = (reply.str_at(&["outcome"]).unwrap_or("").to_string(), reply.get("outputs").and_then(Value::as_map).cloned().unwrap_or_default());
                    // the platform holds the answer to the contract before the snapshot's routes take it (EX-17)
                    if let Some(why) = breaks_contract(snap.artifacts.get(&component), &outcome, &outputs) {
                        return Ok(stop(ran, Some(record), format!("{component} gave {why}")));
                    }
                    (outcome, outputs)
                }
                Run::OutOfFuel => {
                    record.fuel = credit;
                    record.credit = credit;
                    (BUDGET_EXHAUSTED.to_string(), Map::default())
                }
                Run::Trap(e) => return Ok(stop(ran, Some(record), format!("{component} stopped with a trap: {e}"))),
            }
        };
        // the edge: the outcome a handler names becomes its address, and routing is by address
        let routed = snap.words.get(&outcome).and_then(|o| list(step, "on").iter().find(|r| int(r.get("outcome")) == *o));
        record.outcome = outcome.clone();
        record.outputs = outputs.clone();
        let Some(routed) = routed else {
            let why = if outcome == BUDGET_EXHAUSTED {
                format!("{} ran out of fuel, and its step routes no {BUDGET_EXHAUSTED}", record.component.clone().unwrap_or_default())
            } else {
                format!("{contract_name} gave outcome {outcome}, which its step does not route")
            };
            return Ok(stop(ran, Some(record), why));
        };
        let end = int(routed.get("end"));
        record.continuation = if end != 0 { format!("end:{}", snap.name(end)?) } else { snap.name(int(routed.get("next")))?.to_string() };
        ran.path.push(record);
        let ended_with = outputs.clone();
        results.insert(at, outputs);
        if end != 0 {
            ran.outcome = snap.name(end)?.to_string();
            ran.result_class = class_of(&ran.outcome);
            // the public response: only the outputs the workflow returns (H5)
            for n in intent.at(&["declaration", "returns"]).map(Value::list).unwrap_or(&[]) {
                if let Some(v) = n.str_at(&["output"]).and_then(|o| ended_with.get(o).map(|v| (o, v))) {
                    if !transient.contains(v.1) {
                        ran.response.insert(v.0.to_string(), v.1.clone());
                    }
                }
            }
            // the workflow gives the sentence a person sees for this outcome, when it declares one (P-3)
            if ran.says.is_none() {
                let class = intent.at(&["declaration", "TE"]).map(Value::list).unwrap_or(&[]).iter()
                    .find(|c| c.str_at(&["outcome"]) == Some(ran.outcome.as_str())).cloned();
                ran.says = class.as_ref().and_then(|c| c.str_at(&["says"])).map(String::from);
                // the words the sentence gains when its condition holds over the request (B-6 `adds`)
                if let (Some(says), Some(when), Some(words)) = (&ran.says, class.as_ref().and_then(|c| c.str_at(&["adds", "when"])),
                                                                class.as_ref().and_then(|c| c.str_at(&["adds", "words"]))) {
                    let names = request.0.iter().map(|(k, v)| (k.clone(), from_value(v))).collect();
                    match holds(when, names) {
                        Ok(true) => ran.says = Some(format!("{says} {words}")),
                        Ok(false) => {}
                        Err(e) => return Ok(stop(ran, None, format!("the outcome's added words faulted: {e}"))),
                    }
                }
            }
            // the run ended in a declared outcome; `run` commits its writes, whole
            return Ok(ran);
        }
        at = int(routed.get("next"));
    }
    Ok(stop(ran, None, "the workflow did not end".into()))
}

/// The identity of one captured input: the digest of its name and its value. The record names the
/// input by this identity and never holds the value (C-5, EV-18).
pub fn captured_input(input: &str, value: &Value) -> Result<String, String> {
    Ok(digest(&canonical_value(&map(vec![("input", s(input)), ("value", value.clone())])).map_err(|r| r.0)?))
}

/// Run one request end to end: debug log, the run, and its execution record. Gives the run and
/// the record's identity. Every run writes a record, whether it ends, is refused or stops. The
/// platform scheduler then delivers each event the domain's trail owes a listener (`3g` §7),
/// each delivery a run with its own record.
#[allow(clippy::too_many_arguments)]
pub fn serve(snap: &Snapshot, host: &Host, places_at: &Places, evidence: &Path, public: &str, caller: &Caller, request: &Map, fuel: u64, overrides: &HashMap<String, Component>) -> Result<(Ran, String), String> {
    Ok(serve_all(snap, host, places_at, evidence, public, caller, request, fuel, overrides)?.0)
}

/// [`serve`] with no delivery after it, so a check sees the request's own run alone.
#[allow(clippy::too_many_arguments)]
pub fn serve_one(snap: &Snapshot, host: &Host, places_at: &Places, evidence: &Path, public: &str, caller: &Caller, request: &Map, fuel: u64, overrides: &HashMap<String, Component>) -> Result<(Ran, String), String> {
    serve_with(snap, host, places_at, evidence, public, caller, request, fuel, overrides, None, None, None)
}

/// [`serve`], giving the request's run and record, and each delivery the scheduler made after it,
/// once it has raised the time events due now.
#[allow(clippy::too_many_arguments)]
pub fn serve_all(snap: &Snapshot, host: &Host, places_at: &Places, evidence: &Path, public: &str, caller: &Caller, request: &Map, fuel: u64, overrides: &HashMap<String, Component>)
    -> Result<((Ran, String), Vec<(Ran, String)>), String> {
    serve_identified(snap, host, places_at, evidence, public, caller, request, fuel, overrides, None)
}

/// [`serve_all`] under a request identity, when `id` names one: the identity binds the caller, the
/// operation and the input to the outcome the run commits (`3f` §6).
#[allow(clippy::too_many_arguments)]
pub fn serve_identified(snap: &Snapshot, host: &Host, places_at: &Places, evidence: &Path, public: &str, caller: &Caller, request: &Map, fuel: u64, overrides: &HashMap<String, Component>,
    id: Option<&str>) -> Result<((Ran, String), Vec<(Ran, String)>), String> {
    let served = serve_with(snap, host, places_at, evidence, public, caller, request, fuel, overrides, None, None, id)?;
    let ns = served.0.workflow.split("::").next().unwrap_or("").to_string();
    // the scheduler raises the time events due now, and the listener delivers them with the rest
    let delivered = if ns.is_empty() { Vec::new() } else {
        raise_due(snap, places_at, &ns, clock_ms())?;
        deliver(snap, host, places_at, evidence, fuel, overrides, &ns)?
    };
    Ok((served, delivered))
}

/// [`serve`] for one run, started by a request or by an event, with no delivery after it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn serve_with(snap: &Snapshot, host: &Host, places_at: &Places, evidence: &Path, public: &str, caller: &Caller, request: &Map, fuel: u64, overrides: &HashMap<String, Component>,
    cause: Option<&Cause>, delivery: Option<&Delivery>, id: Option<&str>) -> Result<(Ran, String), String> {
    let started = Instant::now();
    // the run's record must have a place before the run commits anything (H9)
    std::fs::create_dir_all(evidence).map_err(|e| format!("the evidence folder {}: {e}", evidence.display()))?;
    debug_line(snap, &places_at.data, &format!("{} run_start {public}", now_ms()))?;
    let ran = run_with(snap, host, places_at, public, caller, request, fuel, overrides, cause, delivery, id, Some(evidence));
    match &ran {
        Ok(r) => debug_line(snap, &places_at.data, &format!("{} run_end {public} {} {}{}", now_ms(), r.outcome, r.result_class,
            r.failure.as_ref().map(|f| format!(" error {f}")).unwrap_or_default()))?,
        Err(e) => debug_line(snap, &places_at.data, &format!("{} run_end {public} error {e}", now_ms()))?,
    }
    let ran = ran?;
    // a run that committed published its record under its place's lock; any other publishes it now
    if let Some(id) = ran.published.clone() {
        return Ok((ran, id));
    }
    let determinative = determinative(snap, &ran, caller, cause)?;
    let ns = match ran.workflow.split("::").next() { Some(n) if !n.is_empty() => n.to_string(), _ => public.split('.').next().unwrap_or("").to_string() };
    let id = publish(&places_at.data, evidence, &ns, &ran.place, determinative, vec![
        ("occurred_at", s(&now_ms())),
        ("duration", s(&format!("{}ms", started.elapsed().as_millis()))),
    ])?;
    Ok((ran, id))
}

/// The determinative part of a run's execution record. It holds no clock, so the commit can carry
/// it as the record it owes (SF-19), and a restart publishes the same part.
fn determinative(snap: &Snapshot, ran: &Ran, caller: &Caller, cause: Option<&Cause>) -> Result<Value, String> {
    let results = ran.rules.iter().map(|(rule, ok)| map(vec![("rule", s(rule)), ("result", s(if *ok { "holds" } else { "violated" })), ("violations", Value::List(Vec::new()))])).collect();
    let path = ran.path.iter().map(|p| {
        let mut m = vec![("step", s(&p.step)), ("contract", s(&p.contract)), ("outcome", s(&p.outcome)), ("continuation", s(&p.continuation))];
        if let (Some(c), Some(d)) = (&p.component, &p.module) {
            m.push(("component", s(c)));
            m.push(("module", s(d)));
            m.push(("fuel", Value::Int(p.fuel as i64)));
            m.push(("credit", Value::Int(p.credit as i64)));
        }
        if let Some(e) = &p.effect_module {
            m.push(("effect_module", s(e)));
        }
        if let Some(why) = &p.stopped {
            m.push(("stopped", s(why)));
        }
        map(m)
    }).collect();
    let consequence = if ran.failure.is_some() { "refused_closure_failure" } else if ran.refused_by.is_some() { "refused_by_rule" } else { "admitted" };
    let input_ref = format!("{}@{}", ran.request_digest, snap.identity);
    let resulting_state = match (&ran.failure, ran.path.last()) {
        (Some(_), Some(last)) => format!("stopped_at:{}", last.contract),
        (Some(_), None) => "nothing_proceeded".to_string(),
        (None, _) => format!("ended:{}:{}", ran.outcome, ran.result_class),
    };
    // each element whose rule decided governs the run too, such as the constitution that keeps two roles apart
    let governing: BTreeSet<&str> = ran.closure.iter().map(String::as_str).chain(ran.rules.iter().map(|(r, _)| r.split('#').next().unwrap_or(r))).collect();
    let closure = governing.into_iter().map(|e| map(vec![("element", s(e)), ("authority", s(&snap.authority(e)))])).collect();
    // every entry the run read, and the caller, by digest; never by value
    let mut captured = vec![s(&captured_input("caller", &s(&caller.text()))?)];
    for (k, v) in &ran.request.0 {
        captured.push(s(&captured_input(k, v)?));
    }
    Ok(map(vec![
        ("record_type", s("execution")),
        ("consequence", s(consequence)),
        ("governing_ref", s(&snap.claimed)),
        ("subject_ref", s(&ran.interaction_digest)),
        ("input_ref", s(&input_ref)),
        ("closure", Value::List(closure)),
        ("rules_supplied", Value::List(ran.rules.iter().map(|(r, _)| s(r)).collect())),
        ("results", Value::List(results)),
        ("resulting_state", s(&resulting_state)),
        ("captured_inputs", Value::List(captured)),
        ("path", Value::List(path)),
        // the path that started the run, and for an event or deadline path the event that started it
        ("trigger", s(match cause { Some(c) if c.by_time() => "deadline", Some(_) => "event", None => "command" })),
    ].into_iter()
        .chain(cause.map(|c| ("cause", s(c.event.str_at(&["event_id"]).unwrap_or("")))))
        // a run whose commit holds names its run identity, so a restart finds the record it owes
        .chain(ran.run.as_ref().map(|r| ("run", s(r))))
        // who acted, by the domain's own reference for them, and the role they acted in
        .chain(ran.principal.as_ref().map(|p| ("principal", s(p))))
        .chain(ran.role.as_ref().map(|r| ("role", s(r))))
        // a retry under a bound request identity names the run whose outcome it returns
        .chain(ran.replay_of.as_ref().map(|r| ("replay_of", s(r))))
        // a run that could not go on names what it lacked, and why the runtime found it missing (EN-8)
        .chain(ran.failure.as_ref().map(|why| ("missing", map(vec![
            ("prerequisite", s(ran.lacked.or(ran.path.last().filter(|p| p.stopped.is_some()).map(|p| p.contract.as_str()))
                .or(Some(ran.workflow.as_str()).filter(|w| !w.is_empty())).unwrap_or(&ran.operation))),
            ("basis", s(why)),
        ]))))
        .chain((!ran.announced.is_empty()).then(|| ("announced", Value::List(ran.announced.clone())))).collect()))
}

/// Write one execution record into `evidence`, after its place's chain head, and make it the head
/// (D52). `observed` holds the record's observational readings beyond the fixed ones.
fn publish(state: &Path, evidence: &Path, ns: &str, place: &str, determinative: Value, observed: Vec<(&str, Value)>) -> Result<String, String> {
    records::locked(chain_head(state, ns, place).with_extension("lock"), || publish_held(state, evidence, ns, place, determinative, observed))
}

/// [`publish`], for a caller that holds the chain head's lock already.
fn publish_held(state: &Path, evidence: &Path, ns: &str, place: &str, determinative: Value, observed: Vec<(&str, Value)>) -> Result<String, String> {
    // each execution record names the domain's record before it, so a removed record shows (D52).
    // The platform keeps the head of the chain beside the secrets, apart from the domain's places
    let head = chain_head(state, ns, place);
    // the domain's first record names none, and leaves the field out: a word such as `none` could be
    // a request's own value, which no record may hold
    let previous = std::fs::read_to_string(&head).map(|t| t.trim().to_string()).ok();
    let record = map(vec![
        ("determinative", determinative),
        ("observational", map(observed.into_iter().chain(vec![
            ("node", s(NODE.get().map_or("local", |n| n))),
            ("recorder", s("runtime")),
            ("environment_readings", Value::List(vec![s(&evaluator())])),
        ]).chain(previous.map(|p| ("previous", s(&p)))).collect())),
    ]);
    let bytes = canonical(&record).map_err(|r| r.0)?;
    let id = digest(&bytes);
    std::fs::create_dir_all(evidence).map_err(|e| e.to_string())?;
    // write beside, then rename: a reader never sees half a record, even from runs side by side
    let part = evidence.join(format!(".{id}.{}.part", std::process::id()));
    std::fs::write(&part, &bytes).map_err(|e| e.to_string())?;
    std::fs::rename(&part, evidence.join(format!("{id}.json"))).map_err(|e| e.to_string())?;
    // the record is written, so it becomes the head of its place's chain (D52): beside, then renamed too,
    // so no reader and no stop ever meets a head that names nothing
    std::fs::create_dir_all(head.parent().unwrap()).map_err(|e| e.to_string())?;
    let next = head.with_extension(format!("head.{}.part", std::process::id()));
    std::fs::write(&next, &id).map_err(|e| e.to_string())?;
    std::fs::rename(&next, &head).map_err(|e| e.to_string())?;
    Ok(id)
}

/// Publish each execution record a place's last commit owes and its chain does not hold, marked
/// `restored`, under the chain head's lock, and give their identities (SF-19). The process that ran it
/// stopped before it could note how long the run took, so the record says `unknown`.
fn publish_owed(state: &Path, evidence: &Path, ns: &str, place: &str, owed: &Map) -> Result<Vec<String>, String> {
    records::locked(chain_head(state, ns, place).with_extension("lock"), || {
        let mut done = Vec::new();
        for (run, det) in owed.0.iter() {
            if !chain_holds(state, evidence, ns, place, run) {
                done.push(publish_held(state, evidence, ns, place, det.clone(), vec![("occurred_at", s(&now_ms())), ("duration", s("unknown")), ("restored", Value::Bool(true))])?);
            }
        }
        Ok(done)
    })
}

/// Publish each execution record a place's last commit owes and its chain does not hold, and give
/// their identities (SF-19). The commit of every run that writes carries its record's
/// determinative part as its place's `owed` part, and publishes the record under the place's lock
/// right after it commits. A process that stops in between leaves the record unpublished, so the next
/// commit to the place publishes it first, and so does each start, before any run. Each takes the
/// place's lock, so no record is published twice. The chain holds the record when a walk back from its
/// head meets the run's identity before any other run's.
pub fn restore(snap: &Snapshot, state: &Path, evidence: &Path) -> Result<Vec<String>, String> {
    let mut done = Vec::new();
    for ns in namespaces_with_records(snap) {
        let at = snap.store(state, &ns)?;
        if !at.exists() {
            continue;
        }
        for (place, _) in records::RecordStore::open(at.clone())?.owed() {
            // under the place's lock, the store's `owed` is the last commit's, and no run publishes it meanwhile
            done.extend(records::locked(at.lock(&place), || {
                let owed = records::RecordStore::open(at.clone())?.owed().into_iter().find(|(p, _)| *p == place).map(|(_, o)| o).unwrap_or_default();
                publish_owed(state, evidence, &ns, &place, &owed)
            })?);
        }
    }
    Ok(done)
}

/// Whether the place's chain of execution records holds the record of `run`: walking back from the
/// head, a record that names `run` comes before any record that names another run.
fn chain_holds(state: &Path, evidence: &Path, ns: &str, place: &str, run: &str) -> bool {
    let mut at = std::fs::read_to_string(chain_head(state, ns, place)).map(|t| t.trim().to_string()).ok();
    while let Some(id) = at {
        let Ok(bytes) = std::fs::read(evidence.join(format!("{id}.json"))) else { return false };
        let Ok(record) = from_canonical(&bytes) else { return false };
        match record.str_at(&["determinative", "run"]) {
            Some(r) => return r == run,
            None => at = record.str_at(&["observational", "previous"]).map(String::from),
        }
    }
    false
}

#[cfg(test)]
mod tests {
    /// The places a run uses under `data`, in the format these tests keep their stores in.
    fn here(data: &Path) -> Places {
        Places { data: data.to_path_buf(), format: storage::tested(), ask: None }
    }

    /// A hand-built snapshot's artifacts, with what every release seals beside them: the platform's
    /// storage, and a subdomain for each record type. A type that names none belongs to its
    /// namespace's subdomain `test`.
    fn as_sealed(mut artifacts: HashMap<String, Value>) -> HashMap<String, Value> {
        artifacts.insert("platform::PBST_TEST".into(), artifact("storage", vec![("format", s(storage::tested().word())), ("stores", Value::List(vec![]))]));
        let mut spaces = std::collections::BTreeSet::new();
        for (id, a) in artifacts.iter_mut() {
            if !matches!(a.str_at(&["envelope", "kind"]), Some("record_type") | Some("relation_type")) || a.str_at(&["declaration", "subdomain"]).is_some() {
                continue;
            }
            let ns = id.split_once("::").map(|(n, _)| n.to_string()).unwrap_or_default();
            if let Value::Map(top) = a {
                if let Some((_, Value::Map(decl))) = top.0.iter_mut().find(|(k, _)| k == "declaration") {
                    decl.insert("subdomain".into(), Value::Str(format!("{ns}::DPSD_TEST")));
                    spaces.insert(ns);
                }
            }
        }
        for ns in spaces {
            artifacts.entry(format!("{ns}::DPSD_TEST")).or_insert_with(|| Value::Map(Map(vec![
                ("declaration".into(), Value::Map(Map(vec![("subdomain".into(), Value::Str("test".into()))]))),
                ("envelope".into(), Value::Map(Map(vec![("kind".into(), Value::Str("subdomain".into()))]))),
            ])));
        }
        // each person a command grant names is an actor of the snapshot
        let people: Vec<String> = artifacts.values().filter_map(command_grant).flat_map(|g| list(g, "actors")).filter_map(Value::as_str)
            .filter(|a| a.ends_with("::DBAC_PERSON")).map(String::from).collect();
        for a in people {
            artifacts.entry(a).or_insert_with(|| actor("person", "person"));
        }
        artifacts
    }
    use super::*;

    /// An actor a caller names as `name`.
    fn actor(kind: &str, name: &str) -> Value {
        artifact("actor", vec![("actor", s(&name.replace(' ', "_"))), ("declared_as", s(name)), ("kind", s(kind))])
    }

    /// Write domain `ns` a secret, as its build does: a run names who acted by a reference under it.
    fn keep_secret(data: &Path, ns: &str) {
        std::fs::create_dir_all(secret_path(data, ns).parent().unwrap()).unwrap();
        std::fs::write(secret_path(data, ns), "11".repeat(32)).unwrap();
    }

    /// A person who proved the name they call by.
    fn by(name: &str) -> Caller {
        Caller::signed_in(name, None)
    }

    /// What the command grant of `ns` holds for its people, beside `more`.
    fn for_people<'a>(ns: &str, more: Vec<(&'a str, Value)>) -> Vec<(&'a str, Value)> {
        [("actors", Value::List(vec![s(&format!("{ns}::DBAC_PERSON"))])), ("needs", Value::List(vec![s(CONTROLS_THE_ADDRESS)]))].into_iter().chain(more).collect()
    }
    use crate::listener::{list_of, next_delivery, settle, takes, time_event, Listener};

    /// SF-19: the chain holds a run's record when, walking back from the head, it meets that run
    /// before any other run. A record with no run, such as a read, never decides it.
    #[test]
    fn the_chain_holds_a_runs_record_until_another_run_comes_first() {
        let state = std::env::temp_dir().join(format!("pgc-ri2-owed-{}", std::process::id()));
        let evidence = state.join("evidence");
        let det = |run: Option<&str>| map(vec![("record_type", s("execution"))].into_iter().chain(run.map(|r| ("run", s(r)))).collect());
        assert!(!chain_holds(&state, &evidence, "d", records::DOMAIN, "r1"), "an empty chain holds nothing");
        publish(&state, &evidence, "d", records::DOMAIN, det(Some("r1")), vec![]).unwrap();
        assert!(chain_holds(&state, &evidence, "d", records::DOMAIN, "r1"));
        publish(&state, &evidence, "d", records::DOMAIN, det(None), vec![]).unwrap();
        assert!(chain_holds(&state, &evidence, "d", records::DOMAIN, "r1"), "a read after the run leaves the run's record found");
        assert!(!chain_holds(&state, &evidence, "d", records::DOMAIN, "r2"), "a run the chain never recorded is owed");
        publish(&state, &evidence, "d", records::DOMAIN, det(Some("r2")), vec![]).unwrap();
        assert!(chain_holds(&state, &evidence, "d", records::DOMAIN, "r2"));
        assert!(!chain_holds(&state, &evidence, "d", records::DOMAIN, "r1"), "a later run comes first");
        let _ = std::fs::remove_dir_all(&state);
    }

    const WF: i64 = 1;
    /// Activation at the revision readiness reports, as an operator runs it.
    fn activate_now(snap: &Snapshot, state: &Path) -> Result<Vec<(String, String, String)>, String> {
        let expected = readiness(snap, state)?.into_iter().map(|r| (r.namespace, r.revision)).collect();
        activate(snap, state, &expected)
    }

    const STEP_A: i64 = 3;
    const STEP_B: i64 = 5;
    const DONE: i64 = 100_001;
    const GO: i64 = 100_002;
    const OP: i64 = 100_003;
    /// The identity words of the steps that call STEP_A and STEP_B (S6).
    const SA: i64 = 100_010;
    const SB: i64 = 100_011;

    fn addr(contract: i64) -> i64 {
        match contract { STEP_A => SA, STEP_B => SB, other => other }
    }

    fn snap(plan: Value) -> Snapshot {
        let rows = [(1, "d::DBWF_W"), (3, "d::DBCT_A"), (5, "d::DBCT_B"), (DONE, "done"), (GO, "go"), (OP, "op"), (SA, "a"), (SB, "b")];
        let names: HashMap<i64, String> = rows.iter().map(|(a, n)| (*a, n.to_string())).collect();
        let words = rows.iter().filter(|(a, _)| *a >= WORDS).map(|(a, n)| (n.to_string(), *a)).collect();
        let artifacts = rows.iter().filter(|(a, _)| *a < WORDS).map(|(_, n)| (n.to_string(), map(vec![("declaration", map(vec![]))]))).collect();
        Snapshot { identity: "x".into(), dir: PathBuf::new(), claimed: "platform::PPNP_X".into(), artifacts: as_sealed(artifacts), plan, names, words }
    }

    fn step(contract: i64, on: Vec<Value>) -> Value {
        map(vec![("step", Value::Int(addr(contract))), ("contract", Value::Int(contract)), ("inputs", Value::List(vec![])), ("on", Value::List(on)),
            ("handler", map(vec![("component", Value::Int(contract)), ("binding", Value::Int(0)), ("module", s("")), ("base", Value::Int(0)), ("per_record", Value::Int(0)), ("per_byte", Value::Int(0))]))])
    }

    fn end(outcome: i64, word: i64) -> Value {
        map(vec![("outcome", Value::Int(outcome)), ("end", Value::Int(word))])
    }

    fn next(outcome: i64, to: i64) -> Value {
        map(vec![("outcome", Value::Int(outcome)), ("next", Value::Int(addr(to)))])
    }

    fn plan(steps: Vec<Value>, first: i64) -> Value {
        let op = map(vec![("operation", Value::Int(OP)), ("workflow", Value::Int(WF)), ("security", Value::Int(0)), ("actors", Value::List(vec![]))]);
        let wf = map(vec![("workflow", Value::Int(WF)), ("inputs", Value::List(vec![])), ("first", Value::Int(addr(first))),
            ("steps", Value::List(steps)), ("classes", Value::List(vec![]))]);
        map(vec![("debug_log", Value::Int(0)), ("operations", Value::List(vec![op])), ("workflows", Value::List(vec![wf]))])
    }

    #[test]
    fn a_whole_plan_holds() {
        let p = plan(vec![step(STEP_A, vec![next(GO, STEP_B)]), step(STEP_B, vec![end(GO, DONE)])], STEP_A);
        assert_eq!(snap(p).check_plan(), Ok(()));
    }

    #[test]
    fn a_route_to_no_step_is_refused() {
        let p = plan(vec![step(STEP_A, vec![next(GO, STEP_B)])], STEP_A);
        assert!(snap(p).check_plan().unwrap_err().contains("no step of its workflow"));
    }

    #[test]
    fn a_step_no_route_reaches_is_refused() {
        let p = plan(vec![step(STEP_A, vec![end(GO, DONE)]), step(STEP_B, vec![end(GO, DONE)])], STEP_A);
        assert!(snap(p).check_plan().unwrap_err().contains("which no route reaches"));
    }

    #[test]
    fn an_unknown_word_is_refused() {
        let p = plan(vec![step(STEP_A, vec![end(GO, 100_009)])], STEP_A);
        assert!(snap(p).check_plan().unwrap_err().contains("no word address"));
    }

    #[test]
    fn a_plan_without_its_debug_log_entry_is_refused() {
        let mut p = plan(vec![step(STEP_A, vec![end(GO, DONE)])], STEP_A);
        if let Value::Map(m) = &mut p {
            m.0.retain(|(k, _)| k != "debug_log");
        }
        assert!(snap(p).check_plan().unwrap_err().contains("debug log"));
    }

    #[test]
    fn a_handler_with_a_bad_module_is_refused() {
        let mut s = step(STEP_A, vec![end(GO, DONE)]);
        if let Value::Map(m) = &mut s {
            for (k, v) in m.0.iter_mut() {
                if k == "handler" {
                    *v = map(vec![("component", Value::Int(STEP_A)), ("binding", Value::Int(0)), ("module", s_("not a digest")), ("base", Value::Int(1)), ("per_record", Value::Int(0)), ("per_byte", Value::Int(0))]);
                }
            }
        }
        assert!(snap(plan(vec![s], STEP_A)).check_plan().unwrap_err().contains("no digest"));
    }

    fn s_(x: &str) -> Value {
        Value::Str(x.to_string())
    }

    /// A trigger with no grant starts nothing: an operation whose plan entry names no grant in force
    /// admits no caller, and its run stops before any step.
    #[test]
    fn an_operation_with_no_grant_in_force_starts_no_run() {
        let state = std::env::temp_dir().join(format!("pgc-ri2-nogrant-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        let snap = snap(plan(vec![step(STEP_A, vec![end(GO, DONE)])], STEP_A));
        assert!(!snap.admits("op", &by("ann")));
        let places = here(&state);
        let r = run(&snap, &Host::default(), &places, "op", &by("ann"), &Map::default(), 1_000_000, &HashMap::new()).unwrap();
        assert!(r.path.is_empty(), "no step runs");
        assert!(r.failure.as_deref().is_some_and(|f| f.contains("has no grant in force")), "{:?}", r.failure);
        let _ = std::fs::remove_dir_all(&state);
    }

    /// A snapshot whose one operation `op` admits every caller and runs one step with this handler,
    /// which routes only the outcome `go`.
    fn one_step(handler: Value) -> Snapshot {
        hand_built(&[(1, "d::DBWF_W"), (5, "d::DBCT_A")], &["a", "done", "go", "op"],
            vec![("d::DBWF_W", commanded("d", vec![], vec![]))],
            |w| {
                let op = operation(w("op"), 1);
                let step = map(vec![("step", w("a")), ("contract", Value::Int(5)), ("inputs", Value::List(vec![])),
                    ("on", Value::List(vec![map(vec![("outcome", w("go")), ("end", w("done"))])])), ("handler", handler.clone())]);
                let wf = map(vec![("workflow", Value::Int(1)), ("inputs", Value::List(vec![])), ("first", w("a")), ("steps", Value::List(vec![step])), ("classes", Value::List(vec![]))]);
                map(vec![("debug_log", Value::Int(0)), ("operations", Value::List(vec![op])), ("workflows", Value::List(vec![wf]))])
            })
    }

    /// Run the operation `op` of [`one_step`] once, in a data folder of its own.
    fn run_one_step(name: &str, handler: Value) -> Ran {
        let state = std::env::temp_dir().join(format!("pgc-ri2-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        keep_secret(&state, "d");
        let places = here(&state);
        let r = run(&one_step(handler), &Host::default(), &places, "op", &by("ann"), &Map::default(), 1_000_000, &HashMap::new()).unwrap();
        let _ = std::fs::remove_dir_all(&state);
        r
    }

    /// The runtime routes only the outcomes a step names. Construction refuses a step that leaves one
    /// out, and an outcome that still arrives with no route stops the run (EX-6).
    #[test]
    fn an_outcome_its_step_does_not_route_stops_the_run() {
        let r = run_one_step("unrouted", map(vec![("check", Value::List(vec![]))]));
        assert!(r.failure.as_deref().is_some_and(|f| f.contains("gave outcome passed, which its step does not route")), "{:?}", r.failure);
        assert!(r.announced.is_empty() && r.run.is_none(), "a stopped run commits nothing");
    }

    /// A module that answers every request with `reply`.
    fn replying(host: &Host, reply: &str) -> Component {
        fn leb(mut n: i64) -> Vec<u8> {
            let mut out = Vec::new();
            loop {
                let b = (n & 0x7f) as u8;
                n >>= 7;
                if (n == 0 && b & 0x40 == 0) || (n == -1 && b & 0x40 != 0) {
                    out.push(b);
                    return out;
                }
                out.push(b | 0x80);
            }
        }
        let section = |id: u8, body: Vec<u8>| [vec![id], uleb(body.len()), body].concat();
        fn uleb(mut n: usize) -> Vec<u8> {
            let mut out = Vec::new();
            while n > 0x7f {
                out.push((n & 0x7f) as u8 | 0x80);
                n >>= 7;
            }
            out.push(n as u8);
            out
        }
        let export = |name: &str, kind: u8, at: u8| [vec![name.len() as u8], name.as_bytes().to_vec(), vec![kind, at]].concat();
        let body = |code: Vec<u8>| [uleb(code.len() + 2), vec![0x00], code, vec![0x0b]].concat();
        let wasm = [b"\0asm\x01\0\0\0".to_vec(),
            section(1, vec![2, 0x60, 1, 0x7f, 1, 0x7f, 0x60, 2, 0x7f, 0x7f, 1, 0x7e]),
            section(3, vec![2, 0, 1]),
            section(5, vec![1, 0, 1]),
            section(7, [vec![3], export("memory", 2, 0), export("alloc", 0, 0), export("run", 0, 1)].concat()),
            section(10, [vec![2], body([vec![0x41], leb(32768)].concat()), body([vec![0x42], leb((1024i64 << 32) | reply.len() as i64)].concat())].concat()),
            section(11, [vec![1, 0, 0x41], leb(1024), vec![0x0b], uleb(reply.len()), reply.as_bytes().to_vec()].concat())].concat();
        host.load(&wasm).unwrap()
    }

    /// The runtime holds a component's answer to its contract before any route takes it (EX-17): the
    /// outcome, and each output the contract declares for it.
    #[test]
    fn an_answer_that_breaks_its_contract_stops_the_run() {
        let state = std::env::temp_dir().join(format!("pgc-ri2-judged-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        keep_secret(&state, "d");
        let mut snap = one_step(map(vec![("component", Value::Int(5)), ("binding", Value::Int(0)), ("module", s(&digest(b"planted"))),
            ("base", Value::Int(100_000)), ("per_record", Value::Int(0)), ("per_byte", Value::Int(0))]));
        let number = map(vec![("holds", s("number")), ("required", Value::Bool(true))]);
        snap.artifacts.insert("d::DBCT_A".into(), artifact("transform", vec![("CC", map(vec![("outcomes", Value::List(vec![
            map(vec![("outcome", s("go")), ("outputs", map(vec![("n", number)]))])]))]))]));
        let answer = |reply: &str| {
            let places = here(&state);
            let host = Host::default();
            let planted = HashMap::from([("d::DBCT_A".to_string(), replying(&host, reply))]);
            run(&snap, &host, &places, "op", &by("ann"), &Map::default(), 1_000_000, &planted).unwrap()
        };
        let kept = answer(r#"{"outcome":"go","outputs":{"n":1}}"#);
        assert_eq!((kept.failure.as_deref(), kept.outcome.as_str()), (None, "done"));
        for (reply, why) in [(r#"{"outcome":"stay","outputs":{}}"#, "the outcome stay, which its contract does not name"),
                             (r#"{"outcome":"go","outputs":{}}"#, "no output n, which its contract requires"),
                             (r#"{"outcome":"go","outputs":{"n":"1"}}"#, "an output n that does not hold what its contract declares"),
                             (r#"{"outcome":"go","outputs":{"m":1,"n":1}}"#, "an output m, which its contract does not declare for go")] {
            let r = answer(reply);
            assert!(r.failure.as_deref().is_some_and(|f| f.contains(why)), "{:?}", r.failure);
            assert!(r.run.is_none() && r.announced.is_empty(), "a stopped run commits nothing");
        }
        let _ = std::fs::remove_dir_all(&state);
    }

    /// The runtime loads a component only from the snapshot, by the digest its binding names. It
    /// looks nowhere else for one the snapshot lacks, so the run stops.
    #[test]
    fn a_component_the_snapshot_lacks_stops_the_run() {
        let handler = map(vec![("component", Value::Int(5)), ("binding", Value::Int(0)), ("module", s(&digest(b"no such component"))),
            ("base", Value::Int(1)), ("per_record", Value::Int(0)), ("per_byte", Value::Int(0))]);
        let r = run_one_step("lacking", handler);
        assert!(r.failure.as_deref().is_some_and(|f| f.contains("the snapshot holds no component leaf for d::DBCT_A")), "{:?}", r.failure);
    }

    #[test]
    fn an_operation_the_snapshot_does_not_declare_is_refused() {
        let state = std::env::temp_dir().join(format!("pgc-ri2-undeclared-{}", std::process::id()));
        let places = here(&state);
        let snap = one_step(map(vec![("check", Value::List(vec![]))]));
        assert!(!snap.admits("other", &by("ann")));
        let why = run(&snap, &Host::default(), &places, "other", &by("ann"), &Map::default(), 1_000_000, &HashMap::new()).err().unwrap();
        assert_eq!(why, "the plan serves no operation other");
        assert!(!state.exists(), "nothing ran, so nothing was written");
    }

    /// Each run leaves one execution record: a run a rule refused, and a run that stopped at a step.
    #[test]
    fn every_run_leaves_its_record_a_refused_one_included() {
        let state = two_accounts("records");
        let evidence = state.join("evidence");
        let (snap, places) = guarded(&state);
        let mut seen = Vec::new();
        for (caller, contact) in [("carol", "1"), ("ann", "1")] {
            let request = Map(vec![("contact".into(), s(contact))]);
            let (_, id) = serve_one(&snap, &Host::default(), &places, &evidence, "op", &by(caller), &request, 1_000_000, &HashMap::new()).unwrap();
            let record = from_canonical(&std::fs::read(evidence.join(format!("{id}.json"))).unwrap()).unwrap();
            seen.push(record.at(&["determinative", "consequence"]).or_else(|| record.get("consequence")).and_then(Value::as_str).unwrap_or("").to_string());
        }
        assert_eq!(seen, ["refused_by_rule", "refused_closure_failure"]);
        let _ = std::fs::remove_dir_all(&state);
    }

    // ---------- record authorization (G3) ----------

    const CONTACT: i64 = 100_004;

    /// A snapshot whose one operation names a contact, under a command path that checks the record.
    /// The record type `contact` of the domain `d`, keyed by `email`, with that one field.
    fn contact_keyed_by_email(required: bool) -> Value {
        map(vec![("envelope", map(vec![("kind", s("record_type"))])), ("declaration", map(vec![
            ("object", s("contact")), ("object_owner", s("account")), ("subdomain", s("d::DPSD_TEST")), ("key", s("email")),
            ("fields", Value::List(vec![map(vec![("name", s("email")), ("required", Value::Bool(required)), ("type", s("text"))])])),
        ]))])
    }

    /// A release may make a required field optional, because every stored record already meets the
    /// looser shape. It may not make it required again. A record whose optional key was erased then
    /// leaves the view that people read, and a required key that is missing stays an error.
    #[test]
    fn a_required_field_may_become_optional_and_its_erased_key_leaves_the_view() {
        let state = std::env::temp_dir().join(format!("pgc-ri2-loosens-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        let (mut snap, _) = guarded(&state);
        snap.artifacts.insert("d::DPRT_CONTACT".into(), contact_keyed_by_email(true));
        activate_now(&snap, &state).unwrap();
        let at = here(&state).store("d");
        let mut store = records::RecordStore::open(at.clone()).unwrap();
        for email in ["ann@x.org", "ben@x.org"] {
            let cmd = map(vec![("op", s("create")), ("record", map(vec![("email", s(email))])), ("type", s("contact"))]);
            pgc_ri2_host::Records::call(&mut store, &canonical_value(&cmd).map_err(|r| r.0).unwrap()).unwrap();
        }
        store.commit().unwrap();
        drop(store);
        snap.artifacts.insert("d::DPRT_CONTACT".into(), contact_keyed_by_email(false));
        let calls = activate_now(&snap, &state).unwrap();
        assert!(calls.iter().any(|(_, k, o)| k == "contact" && o == "updated"));
        let mut store = records::RecordStore::open(at.clone()).unwrap();
        assert_eq!(store.records_of("contact").get("1").and_then(|r| r.str_at(&["email"])), Some("ann@x.org"));
        pgc_ri2_host::Records::call(&mut store, br#"{"fields":["email"],"id":"1","op":"erase","type":"contact"}"#).unwrap();
        store.commit().unwrap();
        write_views(&snap, "d", &store, &state).unwrap();
        let view = std::fs::read_to_string(state.join("d").join("test.json")).unwrap();
        assert!(view.contains("ben@x.org") && !view.contains("ann@x.org"), "{view}");
        drop(store);
        snap.artifacts.insert("d::DPRT_CONTACT".into(), contact_keyed_by_email(true));
        assert!(activate_now(&snap, &state).unwrap_err().contains("becomes required"));
        let store = records::RecordStore::open(at).unwrap();
        assert!(write_views(&snap, "d", &store, &state).unwrap_err().contains("holds no `email`, its key"));
    }

    fn guarded(state: &Path) -> (Snapshot, Places) {
        let rows = [(1, "d::DBWF_W"), (3, "d::DBCT_A"), (DONE, "done"), (GO, "go"), (OP, "op"), (CONTACT, "contact"), (SA, "a")];
        let names: HashMap<i64, String> = rows.iter().map(|(a, n)| (*a, n.to_string())).collect();
        let words = rows.iter().filter(|(a, _)| *a >= WORDS).map(|(a, n)| (n.to_string(), *a)).collect();
        let mut artifacts: HashMap<String, Value> = rows.iter().filter(|(a, _)| *a < WORDS).map(|(_, n)| (n.to_string(), map(vec![("declaration", map(vec![]))]))).collect();
        let ot = |object: &str, owner: Option<&str>| {
            let mut d = vec![("object", s(object))];
            if let Some(o) = owner { d.push(("object_owner", s(o))); }
            map(vec![("envelope", map(vec![("kind", s("record_type"))])), ("declaration", map(d))])
        };
        artifacts.insert("d::DPRT_ACCOUNT".into(), ot("account", None));
        artifacts.insert("d::DPRT_CONTACT".into(), ot("contact", Some("account")));
        artifacts.insert("d::DBWF_W".into(), started(vec![path("command", "command", map(vec![]), for_people("d", vec![
            ("account", map(vec![("record_type", s("d::DPRT_ACCOUNT")), ("field", s("sign_in_name")), ("if_none", s("refuse"))])),
            ("on_record", Value::List(vec![map(vec![("input", s("contact")), ("record_type", s("d::DPRT_CONTACT"))])])),
        ]))], vec![]));
        let op = operation(Value::Int(OP), WF);
        let wf = map(vec![("workflow", Value::Int(WF)), ("inputs", Value::List(vec![Value::Int(CONTACT)])),
            ("first", Value::Int(SA)), ("steps", Value::List(vec![step(STEP_A, vec![end(DONE, GO)])])), ("classes", Value::List(vec![]))]);
        let plan = map(vec![("debug_log", Value::Int(0)), ("operations", Value::List(vec![op])), ("workflows", Value::List(vec![wf]))]);
        let snap = Snapshot { identity: "x".into(), dir: PathBuf::new(), claimed: "platform::PPNP_X".into(), artifacts: as_sealed(artifacts), plan, names, words };
        (snap, here(&state))
    }

    /// A release brings the store's record types in line with its snapshot: it creates a new type,
    /// migrates a changed one, and retires a type it no longer seals once no record remains (decision 3).
    #[test]
    fn a_release_creates_updates_and_retires_record_types() {
        let state = std::env::temp_dir().join(format!("pgc-ri2-release-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        let (mut snap, _) = guarded(&state);
        let outcomes = |calls: Vec<(String, String, String)>| calls.into_iter().map(|(_, k, o)| format!("{k} {o}")).collect::<Vec<_>>();
        assert_eq!(outcomes(activate_now(&snap, &state).unwrap()), ["account created", "contact created"]);
        let at = here(&state).store("d");
        let mut store = records::RecordStore::open(at.clone()).unwrap();
        pgc_ri2_host::Records::call(&mut store, br#"{"op":"create","record":{"account":"1","name":"Carol"},"type":"contact"}"#).unwrap();
        store.commit().unwrap();
        let with_field = |required: bool| map(vec![("envelope", map(vec![("kind", s("record_type"))])), ("declaration", map(vec![
            ("object", s("contact")), ("object_owner", s("account")), ("subdomain", s("d::DPSD_TEST")),
            ("fields", Value::List(vec![map(vec![("name", s("phone")), ("required", Value::Bool(required)), ("type", s("text"))])])),
        ]))]);
        // a new required field needs a declared migration
        snap.artifacts.insert("d::DPRT_CONTACT".into(), with_field(true));
        assert!(activate_now(&snap, &state).unwrap_err().contains("is required"));
        // a new optional field takes its empty value in every record
        snap.artifacts.insert("d::DPRT_CONTACT".into(), with_field(false));
        assert_eq!(outcomes(activate_now(&snap, &state).unwrap()), ["account ready", "contact updated"]);
        let store = records::RecordStore::open(at.clone()).unwrap();
        assert_eq!(store.records_of("contact").get("1").and_then(|r| r.str_at(&["phone"])), Some(""));
        assert_eq!(store.part("types").get("contact").and_then(|t| t.get("revision").cloned()), Some(Value::Int(2)));
        // a type the snapshot no longer seals retires once no record of it remains
        snap.artifacts.remove("d::DPRT_CONTACT");
        assert!(activate_now(&snap, &state).unwrap_err().contains("1 of its records remain"));
        let mut store = records::RecordStore::open(at.clone()).unwrap();
        pgc_ri2_host::Records::call(&mut store, br#"{"id":"1","op":"remove","type":"contact"}"#).unwrap();
        store.commit().unwrap();
        assert_eq!(outcomes(activate_now(&snap, &state).unwrap()), ["account ready", "contact retired"]);
        assert!(records::RecordStore::open(at.clone()).unwrap().part("types").get("contact").is_none());
        // the last type retires too, and the domain's store then holds no type
        snap.artifacts.remove("d::DPRT_ACCOUNT");
        assert_eq!(outcomes(activate_now(&snap, &state).unwrap()), ["account retired"]);
        assert!(records::RecordStore::open(at).unwrap().part("types").0.is_empty());
    }

    /// A type that a sealed type still depends on does not retire (decision 7).
    #[test]
    fn a_type_another_depends_on_does_not_retire() {
        let state = std::env::temp_dir().join(format!("pgc-ri2-depends-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        let (mut snap, _) = guarded(&state);
        activate_now(&snap, &state).unwrap();
        snap.artifacts.remove("d::DPRT_ACCOUNT");
        assert!(activate_now(&snap, &state).unwrap_err().contains("still depends on it"));
    }

    /// Readiness checks and reports, and changes nothing. Activation commits only at the revision the
    /// operator approved. An activation that another commit interrupts leaves the store at its old
    /// revision, where the old release still runs, and a second activation then succeeds (decision 7).
    #[test]
    fn activation_commits_once_at_the_approved_revision() {
        let state = std::env::temp_dir().join(format!("pgc-ri2-activate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        let (old, _) = guarded(&state);
        // readiness on a new store creates nothing
        assert_eq!(readiness(&old, &state).unwrap().iter().map(|r| (r.revision, r.calls.len())).collect::<Vec<_>>(), [(0, 2)]);
        assert!(!state.join("d").exists());
        activate(&old, &state, &HashMap::new()).unwrap();
        let at = here(&state).store("d");
        let before = std::fs::read(at.file(records::DOMAIN)).unwrap();
        let mut new = guarded(&state).0;
        new.artifacts.insert("d::DPRT_CONTACT".into(), map(vec![("envelope", map(vec![("kind", s("record_type"))])), ("declaration", map(vec![
            ("object", s("contact")), ("object_owner", s("account")), ("subdomain", s("d::DPSD_TEST")),
            ("fields", Value::List(vec![map(vec![("name", s("phone")), ("required", Value::Bool(false)), ("type", s("text"))])])),
        ]))]));
        let report = readiness(&new, &state).unwrap();
        assert_eq!(std::fs::read(at.file(records::DOMAIN)).unwrap(), before, "readiness wrote the store");
        let approved: HashMap<String, i64> = report.into_iter().map(|r| (r.namespace, r.revision)).collect();
        assert!(activate(&new, &state, &HashMap::from([("d".to_string(), 0)])).unwrap_err().contains("the operator approved revision 0"));
        // another commit lands between the activation's checks and its commit
        let racer = at.clone();
        let lost = racing(Box::new(move || {
            let mut store = records::RecordStore::open(racer).unwrap();
            pgc_ri2_host::Records::call(&mut store, br#"{"op":"create","record":{"account":"1","name":"Carol"},"type":"contact"}"#).unwrap();
            store.commit().unwrap();
        }), || activate(&new, &state, &approved));
        assert!(lost.unwrap_err().contains("another run committed"));
        let store = records::RecordStore::open(at.clone()).unwrap();
        assert_eq!(store.part("types").get("contact").and_then(|t| t.get("revision").cloned()), Some(Value::Int(1)));
        assert_eq!(check_ready(&old, "d", &store), Ok(()));
        // run again from the revision readiness now reports, the activation commits
        assert_eq!(activate_now(&new, &state).unwrap().iter().map(|(_, k, o)| format!("{k} {o}")).collect::<Vec<_>>(), ["account ready", "contact updated"]);
        let store = records::RecordStore::open(at).unwrap();
        assert!(check_ready(&old, "d", &store).is_err());
        assert_eq!(check_ready(&new, "d", &store), Ok(()));
        // READ_RECORD_TYPE answers with the definition and revision the store holds
        let (outcome, read) = read_record_type(&new, &state, "d", "contact", Some(2)).unwrap();
        assert_eq!((outcome.as_str(), read.get("revision")), ("found", Some(&Value::Int(2))));
        assert_eq!(read.get("definition").and_then(|d| d.str_at(&["declared_by"])), Some("d::DPRT_CONTACT"));
        assert_eq!(read_record_type(&new, &state, "d", "contact", None).unwrap().0, "found");
        assert_eq!(read_record_type(&new, &state, "d", "contact", Some(1)).unwrap().0, "not_found");
        assert!(read_record_type(&new, &state, "d", "invoice", None).unwrap_err().contains("seals no such record type"));
    }

    /// A snapshot built by hand: identities from 1, the words after them, and the plan.
    fn hand_built(ids: &[(i64, &str)], words: &[&str], artifacts: Vec<(&str, Value)>, plan: impl Fn(&dyn Fn(&str) -> Value) -> Value) -> Snapshot {
        let w = |x: &str| Value::Int(WORDS + words.iter().position(|y| *y == x).unwrap_or_else(|| panic!("no word {x}")) as i64);
        let mut names: HashMap<i64, String> = ids.iter().map(|(a, n)| (*a, n.to_string())).collect();
        names.extend(words.iter().enumerate().map(|(k, n)| (WORDS + k as i64, n.to_string())));
        let word_of = words.iter().enumerate().map(|(k, n)| (n.to_string(), WORDS + k as i64)).collect();
        let mut all: HashMap<String, Value> = ids.iter().map(|(_, n)| (n.to_string(), map(vec![("declaration", map(vec![]))]))).collect();
        all.extend(artifacts.into_iter().map(|(k, v)| (k.to_string(), v)));
        Snapshot { identity: "x".into(), dir: PathBuf::new(), claimed: "platform::PPNP_X".into(), artifacts: as_sealed(all), plan: plan(&w), names, words: word_of }
    }

    fn artifact(kind: &str, decl: Vec<(&str, Value)>) -> Value {
        map(vec![("envelope", map(vec![("kind", s(kind))])), ("declaration", map(decl))])
    }

    /// A workflow of `ns` that every person who signed in may command, with the start paths given beside
    /// the command path, and the fields of `more`.
    fn commanded(ns: &str, paths: Vec<(Value, Value)>, more: Vec<(&str, Value)>) -> Value {
        started([path("command", "command", map(vec![]), for_people(ns, vec![]))].into_iter().chain(paths).collect(), more)
    }

    /// A workflow of exactly these start paths, each beside its grant, with the fields of `more`.
    fn started(paths: Vec<(Value, Value)>, more: Vec<(&str, Value)>) -> Value {
        let (starts, grants) = paths.into_iter().unzip();
        artifact("atomic_workflow", [("refuses_with", s("Not authorized.")), ("TI", Value::List(starts)), ("GS", Value::List(grants))].into_iter().chain(more).collect())
    }

    /// The start path `name` with its trigger, and the grant of that name.
    fn path(name: &str, trigger: &str, what: Value, grant: Vec<(&str, Value)>) -> (Value, Value) {
        (map(vec![("path", s(name)), (trigger, what)]), map([("path", s(name))].into_iter().chain(grant).collect()))
    }

    /// The plan's entry for the operation `name`, which the workflow at address `wf` serves.
    fn operation(name: Value, wf: i64) -> Value {
        map(vec![("operation", name), ("workflow", Value::Int(wf)), ("security", Value::Int(wf)), ("actors", Value::List(vec![]))])
    }

    /// A workflow that announces the event `changed`, about a `thing`, with the fields of `more`.
    fn announces_changed(more: Vec<(&str, Value)>) -> Value {
        map(vec![("declaration", map(vec![("EV", map([("event", s("changed")), ("subject", s("thing"))].into_iter().chain(more).collect()))]))])
    }

    fn state_handler(w: &dyn Fn(&str) -> Value, verb: &str, rt: i64) -> Value {
        map(vec![("state", w(verb)), ("record_type", Value::Int(rt)), ("guard", Value::List(vec![])), ("erases", Value::List(vec![])),
            ("visible", Value::List(vec![])), ("at_most", Value::Int(0)), ("answers", Value::Int(0)), ("states", Value::List(vec![])), ("when_none", Value::Int(0))])
    }

    /// A service request (stage 1 of slice 2's sweep 2): a caller's run asks a provider in its own
    /// commit; the relay carries the request without the record it is about, and names the caller;
    /// the provider's listener acts on it once, and its commit replies; the relay carries the reply
    /// back, and the caller's reply path settles the record the request was about. A request that
    /// comes again under its identity with other content never reaches the provider.
    #[test]
    fn a_service_request_crosses_once_and_its_reply_settles_the_record() {
        let data = std::env::temp_dir().join(format!("pgc-ri2-request-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        let listener = || artifact("operating_model", vec![("delivery", map(vec![("partitions", Value::Int(1)), ("attempts", Value::Int(3))]))]);
        let field = |n: &str| map(vec![("name", s(n)), ("required", Value::Bool(true)), ("type", s("text"))]);
        let txt = || map(vec![("holds", s("text"))]);
        let routes = |w: &dyn Fn(&str) -> Value, ok: &[&str], end: &str| Value::List(["created", "updated", "duplicate", "not_found", "out_of_state", "conflict", "refused"].iter()
            .map(|o| map(vec![("outcome", w(o)), ("end", w(if ok.contains(o) { end } else { "refused" }))])).collect());
        let words = ["accepted", "ask", "asked", "conflict", "create", "create_item", "create_pong", "created", "duplicate", "item", "not_found", "out_of_state",
            "ping", "pinged", "reference", "refused", "settle", "settled", "text", "update", "update_item", "updated"];

        // the caller: `ask` creates an item waiting and asks p::DBSC_PING about it; `settle` takes the reply
        let caller = hand_built(&[(1, "c::DBWF_ASK"), (2, "c::DBWF_SETTLE"), (3, "platform::PBSW_CREATE_RECORD"), (4, "platform::PBSW_UPDATE_RECORD"),
            (7, "c::DPRT_ITEM"), (8, "c::DPCN_C"), (9, "platform::PPLS_LISTENER")], &words, vec![
            ("c::DPRT_ITEM", artifact("record_type", vec![("object", s("item")), ("fields", Value::List(vec![field("text")]))])),
            ("c::DBWF_ASK", commanded("c", vec![], vec![("EV", map(vec![("event", s("asked")), ("carries", map(vec![("item", map(vec![("holds", s("reference"))]))]))])), ("intent", map(vec![("inputs", map(vec![("text", txt())])),
                ("affects", Value::List(vec![map(vec![("target", s("c::DPRT_ITEM")), ("to", s("waiting"))])]))])),
                ("RQ", Value::List(vec![map(vec![("request", s("ping")), ("contract", s("p::DBSC_PING")), ("on", s("asked")), ("about", s("item")),
                    ("takes", Value::List(vec![map(vec![("field", s("reference")), ("from", s("reference"))]), map(vec![("field", s("text")), ("from", s("text"))])]))])]))])),
            ("c::DBWF_SETTLE", commanded("c", vec![path("reply_ping_pinged", "reply", map(vec![
                ("contract", s("p::DBSC_PING")), ("outcome", s("pinged")),
                ("inputs", Value::List(vec![map(vec![("input", s("item")), ("from", s("about"))])])), ("when", map(vec![("in", Value::List(vec![s("waiting")]))]))]), vec![])],
                vec![("EV", map(vec![("event", s("settled")), ("carries", map(vec![("item", map(vec![("holds", s("reference"))]))]))])), ("intent", map(vec![("operation", s("settle")), ("inputs", map(vec![("item", map(vec![("holds", s("reference")), ("of", s("c::DPRT_ITEM"))]))])), ("key", s("item")),
                ("affects", Value::List(vec![map(vec![("target", s("c::DPRT_ITEM")), ("from", s("waiting")), ("to", s("done"))])]))]))])),
            ("c::DPCN_C", artifact("domain_constitution", vec![("enforcement", Value::List(vec![map(vec![("requirement", s("R1"))])]))])),
            ("platform::PPLS_LISTENER", listener()),
        ], |w| map(vec![("debug_log", Value::Int(0)),
            ("operations", Value::List(vec![operation(w("ask"), 1), operation(w("settle"), 2)])),
            ("workflows", Value::List(vec![
                map(vec![("workflow", Value::Int(1)), ("inputs", Value::List(vec![w("text")])), ("first", w("create_item")), ("steps", Value::List(vec![
                    map(vec![("step", w("create_item")), ("contract", Value::Int(3)), ("inputs", Value::List(vec![map(vec![("input", w("text")), ("from", Value::Int(0)), ("field", w("text"))])])),
                        ("on", routes(w, &["created"], "asked")), ("handler", state_handler(w, "create", 7))])])),
                    ("classes", Value::List(vec![map(vec![("outcome", w("asked")), ("class", w("accepted"))]), map(vec![("outcome", w("refused")), ("class", w("refused"))])]))]),
                map(vec![("workflow", Value::Int(2)), ("inputs", Value::List(vec![w("item")])), ("first", w("update_item")), ("steps", Value::List(vec![
                    map(vec![("step", w("update_item")), ("contract", Value::Int(4)), ("inputs", Value::List(vec![])),
                        ("on", routes(w, &["updated"], "settled")), ("handler", state_handler(w, "update", 7))])])),
                    ("classes", Value::List(vec![map(vec![("outcome", w("settled")), ("class", w("accepted"))]), map(vec![("outcome", w("refused")), ("class", w("refused"))])]))]),
            ]))]));

        // the provider: its service path takes p::DBSC_PING, and `ping` keeps a pong
        let provider = hand_built(&[(1, "p::DBWF_PING"), (3, "platform::PBSW_CREATE_RECORD"), (7, "p::DPRT_PONG"), (8, "p::DPCN_P"),
            (9, "p::DBSC_PING"), (10, "platform::PPLS_LISTENER")], &words, vec![
            ("p::DBAC_C", actor("member", "c")),
            ("p::DPRT_PONG", artifact("record_type", vec![("object", s("pong")), ("fields", Value::List(vec![field("reference"), field("text")]))])),
            ("p::DBWF_PING", started(vec![path("request_ping", "service", map(vec![("contract", s("p::DBSC_PING")),
                ("inputs", Value::List(vec![map(vec![("input", s("reference")), ("field", s("reference"))]), map(vec![("input", s("text")), ("field", s("text"))])]))]), vec![("from", s("p::DBAC_C"))])],
                vec![("EV", map(vec![("event", s("pinged")), ("carries", map(vec![("pong", map(vec![("holds", s("reference"))]))]))])), ("intent", map(vec![("operation", s("ping")), ("inputs", map(vec![("reference", txt()), ("text", txt())])),
                ("affects", Value::List(vec![map(vec![("target", s("p::DPRT_PONG")), ("to", s("kept"))])]))]))])),
            ("p::DPCN_P", artifact("domain_constitution", vec![("enforcement", Value::List(vec![map(vec![("requirement", s("R1"))])]))])),
            ("p::DBSC_PING", artifact("service_contract", vec![("service", s("ping")), ("delivery", s("queued")), ("replies", Value::List(vec![map(vec![("outcome", s("pinged")), ("gives", map(vec![]))])]))])),
            ("platform::PPLS_LISTENER", listener()),
        ], |w| map(vec![("debug_log", Value::Int(0)),
            ("operations", Value::List(vec![operation(w("ping"), 1)])),
            ("workflows", Value::List(vec![
                map(vec![("workflow", Value::Int(1)), ("inputs", Value::List(vec![w("reference"), w("text")])), ("first", w("create_pong")), ("steps", Value::List(vec![
                    map(vec![("step", w("create_pong")), ("contract", Value::Int(3)), ("inputs", Value::List(vec![map(vec![("input", w("reference")), ("from", Value::Int(0)), ("field", w("reference"))]),
                        map(vec![("input", w("text")), ("from", Value::Int(0)), ("field", w("text"))])])),
                        ("on", routes(w, &["created"], "pinged")), ("handler", state_handler(w, "create", 7))])])),
                    ("classes", Value::List(vec![map(vec![("outcome", w("pinged")), ("class", w("accepted"))]), map(vec![("outcome", w("refused")), ("class", w("refused"))])]))]),
            ]))]));

        // both domains keep a request log, so each trail names the events
        let (mut caller, mut provider) = (caller, provider);
        for (snap, profile) in [(&mut caller, "c::DPNP_C"), (&mut provider, "p::DPNP_P")] {
            snap.artifacts.insert(profile.into(), artifact("domain_profile", vec![("request_log", s("kept"))]));
            snap.artifacts.insert("platform::PBST_TEST".into(), artifact("storage", vec![("format", s(here(&data).format.word())), ("stores", Value::List(vec![map(vec![("store", s("request_log"))])]))]));
        }
        let places = here(&data);
        let evidence = data.join("evidence");
        std::fs::create_dir_all(&evidence).unwrap();
        activate(&caller, &data, &HashMap::new()).unwrap();
        activate(&provider, &data, &HashMap::new()).unwrap();
        keep_secret(&data, "c");
        let host = Host::default();
        let asked = run(&caller, &host, &places, "ask", &by("carol"), &Map(vec![("text".into(), s("hello"))]), 1_000_000, &HashMap::new()).unwrap();
        assert_eq!((asked.outcome.as_str(), asked.failure.as_deref()), ("asked", None));
        let trail = |m: &str| records::RecordStore::open(here(&data).store(m)).unwrap();
        let requested: Vec<Value> = trail("c").log().iter().flat_map(|e| e.at(&["requested"]).map(Value::list).unwrap_or(&[]).to_vec()).collect();
        assert_eq!(requested.len(), 1);
        let reference_of_1 = reference(&data, "c", "p", "1").unwrap();
        assert_eq!(requested[0].str_at(&["takes", "reference"]), Some(reference_of_1.as_str()));

        let manifest = map(vec![("members", Value::List(vec![map(vec![("domain", s("c"))]), map(vec![("domain", s("p"))])])),
            ("requests", Value::List(vec![map(vec![("caller", s("c")), ("contract", s("p::DBSC_PING"))])]))]);
        assert_eq!(relay_with(&manifest, &places, 0).unwrap().len(), 1);
        assert!(relay_with(&manifest, &places, 0).unwrap().is_empty(), "the relay carries each request once");
        let relayed: Vec<Value> = trail("p").log().iter().filter_map(|e| e.get("relayed_request").cloned()).collect();
        assert_eq!(relayed[0].str_at(&["from"]), Some("c"));
        assert!(relayed[0].get("about").is_none(), "the record the request is about stays with the caller");

        let pinged = deliver(&provider, &host, &places, &evidence, 1_000_000, &HashMap::new(), "p").unwrap();
        assert_eq!(pinged.iter().map(|(r, _)| r.outcome.as_str()).collect::<Vec<_>>(), ["pinged"]);
        assert!(deliver(&provider, &host, &places, &evidence, 1_000_000, &HashMap::new(), "p").unwrap().is_empty(), "the provider acts once");
        assert_eq!(trail("p").records_of("pong").get("1").and_then(|r| r.str_at(&["reference"])), Some(reference_of_1.as_str()));

        assert_eq!(relay_with(&manifest, &places, 0).unwrap().len(), 1, "the reply goes back");
        let settled = deliver(&caller, &host, &places, &evidence, 1_000_000, &HashMap::new(), "c").unwrap();
        assert_eq!(settled.iter().map(|(r, _)| r.outcome.as_str()).collect::<Vec<_>>(), ["settled"]);
        assert_eq!(trail("c").state_of("item", "1").as_deref(), Some("done"));

        // who began each run, and what correlates it: the member that asked, under its request, and after the reply the chain of the asker again
        let began = |m: &str| trail(m).log().iter().flat_map(|e| e.at(&["announced"]).map(Value::list).unwrap_or(&[]).to_vec())
            .map(|e| (e.str_at(&["initiating_actor_id"]).unwrap_or("").to_string(), e.str_at(&["correlation_id"]).unwrap_or("").to_string())).collect::<Vec<_>>();
        assert_eq!(began("p"), [("c".to_string(), requested[0].str_at(&["request_id"]).unwrap().to_string())]);
        let ours = began("c");
        assert_eq!(ours.len(), 2);
        assert!(!ours[0].0.is_empty() && !ours[0].1.is_empty());
        assert_eq!(ours[1], ours[0], "the reply goes on with the chain that asked");

        // the same request identity with other content: the relay refuses it, and the provider never sees it
        let mut store = trail("c");
        let mut forged = requested[0].as_map().cloned().unwrap();
        forged.insert("takes".into(), map(vec![("reference", s(&reference_of_1)), ("text", s("changed"))]));
        store.append_log(map(vec![("requested", Value::List(vec![Value::Map(forged)]))]));
        store.commit().unwrap();
        let id = requested[0].str_at(&["request_id"]).unwrap();
        assert_eq!(relay_with(&manifest, &places, 0).unwrap(), [("p".to_string(), format!("refused {id}"))]);
        assert!(deliver(&provider, &host, &places, &evidence, 1_000_000, &HashMap::new(), "p").unwrap().is_empty());
    }

    /// A workflow calls one state operation several times, each call a step of its own (F8). One run
    /// creates two notes and a tag: each create gives its own identifier. When the last create finds
    /// its value in use, the run declines, and none of its creates stays: no record, no reservation
    /// and no event.
    #[test]
    fn several_creates_commit_together_or_not_at_all() {
        let state = std::env::temp_dir().join(format!("pgc-ri2-creates-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        keep_secret(&state, "d");
        let ids = [(1, "d::DBWF_W"), (3, "platform::PBSW_CREATE_RECORD"), (6, "d::DPRT_NOTE"), (7, "d::DPRT_TAG")];
        let words = ["accepted", "body", "create", "created", "duplicate", "label", "made", "make", "note_one", "note_two", "refused", "tag", "taken"];
        let w = |x: &str| Value::Int(WORDS + words.iter().position(|y| *y == x).unwrap() as i64);
        let mut names: HashMap<i64, String> = ids.iter().map(|(a, n)| (*a, n.to_string())).collect();
        names.extend(words.iter().enumerate().map(|(k, n)| (WORDS + k as i64, n.to_string())));
        let word_of = words.iter().enumerate().map(|(k, n)| (n.to_string(), WORDS + k as i64)).collect();
        let field = |name: &str, unique: bool| {
            let mut f = vec![("name", s(name)), ("required", Value::Bool(true)), ("type", s("text"))];
            if unique { f.push(("unique_within", s("service"))); }
            map(f)
        };
        let ot = |object: &str, fields: Vec<Value>| map(vec![("envelope", map(vec![("kind", s("record_type"))])),
            ("declaration", map(vec![("object", s(object)), ("fields", Value::List(fields))]))]);
        let mut artifacts: HashMap<String, Value> = ids.iter().map(|(_, n)| (n.to_string(), map(vec![("declaration", map(vec![]))]))).collect();
        artifacts.insert("d::DPRT_NOTE".into(), ot("note", vec![field("body", false)]));
        artifacts.insert("d::DPRT_TAG".into(), ot("tag", vec![field("label", true)]));
        artifacts.insert("d::DBWF_W".into(), commanded("d", vec![], vec![("intent", map(vec![
            ("inputs", map(vec![("body", map(vec![("holds", s("text"))])), ("label", map(vec![("holds", s("text"))]))])),
            ("affects", Value::List(vec![map(vec![("target", s("d::DPRT_NOTE")), ("to", s("made"))]), map(vec![("target", s("d::DPRT_TAG")), ("to", s("made"))])])),
        ]))]));
        let create = |rt: i64| map(vec![("state", w("create")), ("record_type", Value::Int(rt)), ("guard", Value::List(vec![])), ("erases", Value::List(vec![])),
            ("visible", Value::List(vec![])), ("at_most", Value::Int(0)), ("answers", Value::Int(0)), ("states", Value::List(vec![])), ("when_none", Value::Int(0))]);
        let input = |field: &str| Value::List(vec![map(vec![("input", w(field)), ("from", Value::Int(0)), ("field", w(field))])]);
        let routes = |created: Value| Value::List(vec![created, map(vec![("outcome", w("duplicate")), ("end", w("taken"))]), map(vec![("outcome", w("refused")), ("end", w("taken"))])]);
        let step = |id: &str, rt: i64, field: &str, created: Value| map(vec![("step", w(id)), ("contract", Value::Int(3)), ("inputs", input(field)),
            ("on", routes(created)), ("handler", create(rt))]);
        let steps = vec![
            step("note_one", 6, "body", map(vec![("outcome", w("created")), ("next", w("note_two"))])),
            step("note_two", 6, "body", map(vec![("outcome", w("created")), ("next", w("tag"))])),
            step("tag", 7, "label", map(vec![("outcome", w("created")), ("end", w("made"))])),
        ];
        let classes = Value::List(vec![map(vec![("outcome", w("made")), ("class", w("accepted"))]), map(vec![("outcome", w("taken")), ("class", w("refused"))])]);
        let plan = map(vec![("debug_log", Value::Int(0)),
            ("operations", Value::List(vec![operation(w("make"), 1)])),
            ("workflows", Value::List(vec![map(vec![("workflow", Value::Int(1)), ("inputs", Value::List(vec![w("body"), w("label")])), ("first", w("note_one")),
                ("steps", Value::List(steps)), ("classes", classes)])]))]);
        let snap = Snapshot { identity: "x".into(), dir: PathBuf::new(), claimed: "platform::PPNP_X".into(), artifacts: as_sealed(artifacts), plan, names, words: word_of };
        activate_now(&snap, &state).unwrap();
        let places = here(&state);
        let ask = |label: &str| {
            let request = Map(vec![("body".into(), s("hello")), ("label".into(), s(label))]);
            run(&snap, &Host::default(), &places, "make", &by("carol"), &request, 1_000_000, &HashMap::new()).unwrap()
        };
        let made = ask("first");
        assert_eq!((made.outcome.as_str(), made.failure.as_deref()), ("made", None));
        let given: Vec<_> = made.path.iter().map(|p| (p.step.clone(), p.outputs.get("id").and_then(Value::as_str).unwrap_or("").to_string())).collect();
        assert_eq!(given, [("note_one".to_string(), "1".to_string()), ("note_two".into(), "2".into()), ("tag".into(), "1".into())]);
        let store = || records::RecordStore::open(here(&state).store("d")).unwrap();
        let counts = || (store().records_of("note").0.len(), store().records_of("tag").0.len());
        assert_eq!(counts(), (2, 1));
        // the second run stages two notes, and its tag finds its label in use
        let taken = ask("first");
        assert_eq!((taken.outcome.as_str(), taken.result_class.as_str()), ("taken", "refused"));
        assert_eq!(taken.path.iter().map(|p| p.outcome.as_str()).collect::<Vec<_>>(), ["created", "created", "duplicate"]);
        assert_eq!(counts(), (2, 1));
        assert!(taken.announced.is_empty());
        // nothing the declined run staged holds a value: a new label creates two more notes and a tag
        let again = ask("second");
        assert_eq!(again.outcome, "made");
        assert_eq!(counts(), (4, 2));
    }

    /// One run changes every record of one owner (D158). Two of ann's wallets close in one commit, and
    /// ben's stays open. A second run finds none of hers open, changes nothing and ends the same way.
    #[test]
    fn one_run_changes_every_record_of_one_owner() {
        let state = std::env::temp_dir().join(format!("pgc-ri2-every-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        keep_secret(&state, "d");
        let words = ["accepted", "close", "closed", "conflict", "create", "create_wallet", "created", "duplicate", "not_found", "open", "opened", "out_of_state",
            "refused", "stage", "update", "update_wallet", "updated", "user"];
        let owner = || map(vec![("user", map(vec![("holds", s("reference")), ("of", s("d::DPRT_USER"))]))]);
        let snap = hand_built(&[(1, "d::DBWF_OPEN"), (2, "d::DBWF_CLOSE"), (3, "platform::PBSW_CREATE_RECORD"), (4, "platform::PBSW_UPDATE_RECORD"),
            (7, "d::DPRT_WALLET")], &words, vec![
            ("d::DPRT_WALLET", artifact("record_type", vec![("object", s("wallet")), ("fields", Value::List(vec![
                map(vec![("name", s("user")), ("required", Value::Bool(true)), ("type", s("reference")), ("of", s("d::DPRT_USER"))]),
                map(vec![("name", s("stage")), ("required", Value::Bool(true)), ("role", s("lifecycle")), ("type", s("text"))])]))])),
            ("d::DBWF_OPEN", commanded("d", vec![], vec![("intent", map(vec![("inputs", owner()),
                ("affects", Value::List(vec![map(vec![("target", s("d::DPRT_WALLET")), ("to", s("open"))])]))]))])),
            ("d::DBWF_CLOSE", commanded("d", vec![], vec![("intent", map(vec![("inputs", owner()), ("key", s("user")),
                ("affects", Value::List(vec![map(vec![("target", s("d::DPRT_WALLET")), ("from", s("open")), ("to", s("closed")), ("every", s("user"))])]))]))])),
        ], |w| {
            let flow = |wf: i64, step: &str, verb: &str, contract: i64, inputs: Vec<Value>, ok: &str, end: &str| map(vec![("workflow", Value::Int(wf)),
                ("inputs", Value::List(vec![w("user")])), ("first", w(step)), ("steps", Value::List(vec![map(vec![("step", w(step)), ("contract", Value::Int(contract)),
                    ("inputs", Value::List(inputs)), ("on", Value::List([ok, "duplicate", "not_found", "out_of_state", "conflict", "refused"].iter()
                        .map(|o| map(vec![("outcome", w(o)), ("end", w(if *o == ok { end } else { "refused" }))])).collect())), ("handler", state_handler(w, verb, 7))])])),
                ("classes", Value::List(vec![map(vec![("outcome", w(end)), ("class", w("accepted"))]), map(vec![("outcome", w("refused")), ("class", w("refused"))])]))]);
            map(vec![("debug_log", Value::Int(0)), ("operations", Value::List(vec![operation(w("open"), 1), operation(w("close"), 2)])), ("workflows", Value::List(vec![
                flow(1, "create_wallet", "create", 3, vec![map(vec![("input", w("user")), ("from", Value::Int(0)), ("field", w("user"))])], "created", "opened"),
                flow(2, "update_wallet", "update", 4, vec![], "updated", "closed")]))])
        });
        activate_now(&snap, &state).unwrap();
        let places = here(&state);
        let ask = |public: &str, user: &str| run(&snap, &Host::default(), &places, public, &by("carol"), &Map(vec![("user".into(), s(user))]), 1_000_000, &HashMap::new()).unwrap();
        for user in ["ann", "ben", "ann"] {
            assert_eq!(ask("open", user).outcome, "opened");
        }
        let stages = || {
            let store = records::RecordStore::open(here(&state).store("d")).unwrap();
            ["1", "2", "3"].map(|id| store.state_of("wallet", id).unwrap_or_default())
        };
        assert_eq!(stages(), ["open", "open", "open"]);
        for _ in 0..2 {
            let closed = ask("close", "ann");
            assert_eq!((closed.outcome.as_str(), closed.failure.as_deref()), ("closed", None));
            assert_eq!(stages(), ["closed", "open", "closed"]);
        }
        assert_eq!(ask("close", "nobody").outcome, "closed");
        assert_eq!(stages(), ["closed", "open", "closed"]);
    }

    /// A request gives another member no record's identity. A field taken from an input that names a
    /// record crosses as that member's own reference for it, and a plain input crosses as it is.
    #[test]
    fn a_record_input_crosses_as_the_providers_own_reference() {
        let data = std::env::temp_dir().join(format!("pgc-ri2-crosses-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        keep_secret(&data, "c");
        let takes = |field: &str, from: &str| map(vec![("field", s(field)), ("from", s(from))]);
        let snap = hand_built(&[(1, "c::DBWF_ASK")], &[], vec![("c::DBWF_ASK", artifact("atomic_workflow", vec![
            ("intent", map(vec![("inputs", map(vec![("contact", map(vec![("holds", s("reference")), ("of", s("c::DPRT_CONTACT"))])), ("note", map(vec![("holds", s("text"))]))]))])),
            ("RQ", Value::List(vec![map(vec![("request", s("forget")), ("about", s("forget_request")), ("contract", s("p::DBSC_FORGET")), ("on", s("asked")),
                ("takes", Value::List(vec![takes("note", "note"), takes("reference", "contact")]))])]))]))], |_| map(vec![]));
        let mut ran = ran_that(false);
        (ran.workflow, ran.outcome) = ("c::DBWF_ASK".into(), "asked".into());
        // the caller named the contact by an address, and the run found the record that holds it
        ran.request = Map(vec![("contact".into(), s("ann@x.org")), ("note".into(), s("hello"))]);
        ran.read = Map(vec![("contact".into(), s("7")), ("note".into(), s("hello"))]);
        let made = requests_of(&snap, &ran, &[map(vec![("id", s("1")), ("type", s("forget_request"))])], "run", "c", &data).unwrap();
        assert_eq!(made[0].str_at(&["takes", "note"]), Some("hello"));
        assert_eq!(made[0].str_at(&["takes", "reference"]), Some(reference(&data, "c", "p", "7").unwrap().as_str()));
        assert_eq!(made[0].str_at(&["about", "record"]), Some("1"));
    }

    /// No component reaches a record (D104): the host provides neither store import, so a component
    /// that imports one is refused before it runs, and the refusal names the import.
    #[test]
    fn a_module_that_reaches_a_record_is_refused() {
        for name in ["record", "store_records"] {
            let mut wasm = b"\0asm\x01\0\0\0".to_vec();
            wasm.extend([0x01, 0x04, 0x01, 0x60, 0x00, 0x00]);
            wasm.extend([0x02, (8 + name.len()) as u8, 0x01, 0x03]);
            wasm.extend(b"pgc");
            wasm.push(name.len() as u8);
            wasm.extend(name.as_bytes());
            wasm.extend([0x00, 0x00]);
            let why = unmet("d::DBCS_X", &Host::default().load(&wasm).unwrap()).unwrap_err();
            assert!(why.contains(&format!("requires pgc.{name} of a runtime for d::DBCS_X")), "{why}");
        }
    }

    /// A component that imports what this host does not provide asks for another runtime (RP3).
    #[test]
    fn a_module_with_an_unknown_import_is_refused() {
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();
        wasm.extend([0x01, 0x04, 0x01, 0x60, 0x00, 0x00]);
        wasm.extend([0x02, 0x10, 0x01, 0x03]);
        wasm.extend(b"pgc");
        wasm.push(0x08);
        wasm.extend(b"teleport");
        wasm.extend([0x00, 0x00]);
        let host = Host::default();
        let why = unmet("d::DBCS_X", &host.load(&wasm).unwrap()).unwrap_err();
        assert!(why.contains("requires pgc.teleport of a runtime for d::DBCS_X"), "{why}");
    }

    /// ann holds account 1 and contact 1. bob holds account 2 and contact 2.
    fn two_accounts(name: &str) -> PathBuf {
        let state = std::env::temp_dir().join(format!("pgc-ri2-guard-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        keep_secret(&state, "d");
        // readiness first, as a release runs it
        activate_now(&guarded(&state).0, &state).unwrap();
        let mut store = records::RecordStore::open(here(&state).store("d")).unwrap();
        for cmd in [
            r#"{"op":"create","record":{"sign_in_name":"ann"},"type":"account"}"#,
            r#"{"op":"create","record":{"sign_in_name":"bob"},"type":"account"}"#,
            r#"{"op":"create","record":{"account":"1","name":"Carol"},"type":"contact"}"#,
            r#"{"op":"create","record":{"account":"2","name":"Dave"},"type":"contact"}"#,
        ] {
            pgc_ri2_host::Records::call(&mut store, cmd.as_bytes()).unwrap();
        }
        store.commit().unwrap();
        state
    }

    fn ask(state: &Path, caller: &str, contact: &str) -> Ran {
        ask_as(state, &by(caller), contact)
    }

    fn ask_as(state: &Path, caller: &Caller, contact: &str) -> Ran {
        let (snap, places) = guarded(state);
        let request = Map(vec![("contact".into(), s(contact))]);
        run(&snap, &Host::default(), &places, "op", caller, &request, 1_000_000, &HashMap::new()).unwrap()
    }

    fn refused_before_any_step(r: &Ran) -> bool {
        refused_by(r, "on_record")
    }

    fn refused_by(r: &Ran, rule: &str) -> bool {
        r.outcome == "refused" && r.refused_by.as_deref() == Some(format!("d::DBWF_W#GS/command/{rule}").as_str()) && r.path.is_empty()
            && r.says.as_deref() == Some("Not authorized.")
    }

    #[test]
    fn the_owner_reaches_their_own_record() {
        let r = ask(&two_accounts("own"), "ann", "1");
        assert!(r.rules.contains(&("d::DBWF_W#GS/command/on_record".to_string(), true)));
        assert!(r.refused_by.is_none(), "the run goes on to its first step");
    }

    #[test]
    fn another_accounts_record_is_refused_before_any_step() {
        assert!(refused_before_any_step(&ask(&two_accounts("other"), "ann", "2")));
    }

    #[test]
    fn an_unknown_record_gets_the_same_answer() {
        assert!(refused_before_any_step(&ask(&two_accounts("unknown"), "ann", "9")));
    }

    #[test]
    fn a_caller_with_no_account_is_refused() {
        assert!(refused_by(&ask(&two_accounts("nobody"), "carol", "1"), "account"));
    }

    /// A workflow needs a proved address (G4). ann's name with no proof starts nothing, even on her own
    /// record, and neither does a caller with no name. The page offers neither of them the operation.
    #[test]
    fn a_caller_who_only_states_a_name_starts_nothing() {
        let state = two_accounts("states");
        for caller in [Caller::declared("ann", None), by("")] {
            assert!(refused_by(&ask_as(&state, &caller, "1"), "needs"), "{caller:?}");
            assert!(!guarded(&state).0.admits("op", &caller), "{caller:?}");
        }
        assert!(ask_as(&state, &by("ann"), "1").refused_by.is_none());
        assert!(guarded(&state).0.admits("op", &by("ann")));
    }

    /// A snapshot of domain `d`, whose operation `close` a keeper commands on one user, and nobody else.
    /// The packer is a second role. `separations` are the rows its constitution states (B-9), and each
    /// user names the person it is about in `known_by`, which p::DBSC_NAME gives for a sign-in address.
    fn separated(separations: Vec<Value>) -> Snapshot {
        let words = ["accepted", "close", "closed", "conflict", "duplicate", "found", "not_found", "read", "read_user", "refused", "user"];
        let named = map(vec![("name", s("known_by")), ("required", Value::Bool(true)), ("type", s("text")), ("names_principal", Value::Bool(true))]);
        hand_built(&[(1, "d::DBWF_CLOSE"), (4, "platform::PBSW_READ_RECORD"), (5, "d::DPRT_USER")], &words, vec![
            ("d::DBAC_KEEPER", actor("role", "head keeper")),
            ("d::DBAC_PACKER", actor("role", "packer")),
            ("d::DEID_KEEPER", artifact("domain_identification", vec![("identifies", s("d::DBAC_KEEPER"))])),
            ("d::DEID_PERSON", artifact("domain_identification", vec![("identifies", s("d::DBAC_PERSON")), ("signs_in_through", s("p::DBSC_NAME"))])),
            ("platform::PPAU_OWNER", artifact("platform_authority", vec![("accepts_by", s("owner")), ("constituted_by", s("genesis"))])),
            ("platform::PPAU_DOMAINS", artifact("platform_authority", vec![("accepts_by", s("owner")), ("constituted_by", s("platform::PPAU_OWNER"))])),
            ("d::DPAU_D", artifact("domain_authority", vec![("accepts_by", s("stakeholder")), ("constituted_by", s("platform::PPAU_DOMAINS"))])),
            ("d::DPCN_D", artifact("domain_constitution", vec![("separations", Value::List(separations))])),
            ("d::DPRT_USER", artifact("record_type", vec![("object", s("user")), ("fields", Value::List(vec![named]))])),
            ("d::DBWF_CLOSE", started(vec![path("command", "command", map(vec![]), vec![("actors", Value::List(vec![s("d::DBAC_KEEPER")])), ("needs", Value::List(vec![s(CONTROLS_THE_ADDRESS)]))])],
                vec![("intent", map(vec![("operation", s("close")), ("key", s("user")), ("reads", Value::List(vec![s("d::DPRT_USER")])),
                ("inputs", map(vec![("user", map(vec![("holds", s("reference")), ("of", s("d::DPRT_USER"))]))]))]))])),
        ], |w| map(vec![("debug_log", Value::Int(0)),
            ("operations", Value::List(vec![operation(w("close"), 1)])),
            ("workflows", Value::List(vec![map(vec![("workflow", Value::Int(1)), ("inputs", Value::List(vec![w("user")])), ("first", w("read_user")),
                ("steps", Value::List(vec![map(vec![("step", w("read_user")), ("contract", Value::Int(4)), ("inputs", Value::List(vec![])),
                    ("on", Value::List(vec![map(vec![("outcome", w("found")), ("end", w("closed"))]), map(vec![("outcome", w("not_found")), ("end", w("refused"))])])),
                    ("handler", state_handler(w, "read", 5))])])),
                ("classes", Value::List(vec![map(vec![("outcome", w("closed")), ("class", w("accepted"))]), map(vec![("outcome", w("refused")), ("class", w("refused"))])]))])]))]))
    }

    /// The data folder of [`separated`], where ann holds each of `roles`, user 1 is known by `ref-ann`,
    /// user 2 by `ref-ben` and user 3 by ann's own address.
    fn with_users(name: &str, roles: &[&str]) -> PathBuf {
        let state = std::env::temp_dir().join(format!("pgc-ri2-apart-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        let snap = separated(vec![]);
        activate_now(&snap, &state).unwrap();
        keep_secret(&state, "d");
        let mut store = records::RecordStore::open(here(&state).store("d")).unwrap();
        for who in ["ref-ann", "ref-ben", "ann"] {
            let cmd = map(vec![("op", s("create")), ("record", map(vec![("known_by", s(who))])), ("type", s("user"))]);
            pgc_ri2_host::Records::call(&mut store, &canonical_value(&cmd).map_err(|r| r.0).unwrap()).unwrap();
        }
        store.commit().unwrap();
        drop(store);
        let evidence = state.join("evidence");
        assert_eq!(roles::appoint(&snap, &state, &evidence, None, "platform::PPAU_OWNER", "owner").unwrap().outcome, "appointed");
        assert_eq!(roles::appoint(&snap, &state, &evidence, Some("owner"), "d::DPAU_D", "owner").unwrap().outcome, "appointed");
        for role in roles {
            assert_eq!(roles::assign(&snap, &state, &state.join("evidence"), "d", "owner", "ann", role).unwrap().outcome, "assigned");
        }
        state
    }

    /// What p::DBSC_NAME answers: ben's address has a reference, ann's has `ref-ann`, and nobody else's is known.
    fn names(state: &Path) -> Places {
        let ask: Asker = Rc::new(|caller: &str, contract: &str, takes: &Map| {
            assert_eq!((caller, contract), ("d", "p::DBSC_NAME"));
            let gives = match takes.get("name").and_then(Value::as_str) { Some("ann") => vec![("reference", s("ref-ann"))], _ => vec![] };
            Some(("named".to_string(), map(gives).as_map().cloned().unwrap()))
        });
        Places { ask: Some(ask), ..here(state) }
    }

    fn close(snap: &Snapshot, places: &Places, caller: &Caller, user: &str) -> Ran {
        run(snap, &Host::default(), places, "close", caller, &Map(vec![("user".into(), s(user))]), 1_000_000, &HashMap::new()).unwrap()
    }

    /// The sealed authorities say who appoints whom. The operator names the first owner, the owner appoints the
    /// stakeholder, and one person holds the role at a time. An ended appointment gives nothing any more.
    #[test]
    fn each_appointment_comes_from_the_authority_above() {
        let state = with_users("appoint", &[]);
        let (snap, evidence) = (separated(vec![]), state.join("evidence"));
        let appoint = |by: Option<&str>, authority: &str, who: &str| roles::appoint(&snap, &state, &evidence, by, authority, who).unwrap().outcome;
        let assign = |by: &str| roles::assign(&snap, &state, &evidence, "d", by, "ann", "packer").unwrap().outcome;
        assert_eq!(appoint(None, "platform::PPAU_OWNER", "ben"), "refused", "the operator names the first owner alone");
        assert_eq!(appoint(Some("owner"), "platform::PPAU_OWNER", "ben"), "refused", "nothing replaces the owner yet");
        assert_eq!(appoint(None, "d::DPAU_D", "ann"), "refused", "the operator appoints no stakeholder");
        assert_eq!(appoint(Some("ann"), "d::DPAU_D", "ann"), "refused", "nobody appoints themselves");
        assert_eq!(appoint(Some("owner"), "d::DPAU_D", "ann"), "refused", "somebody else holds the role");
        assert_eq!(appoint(Some("owner"), "d::DPAU_D", "owner"), "unchanged");
        assert!(roles::appoint(&snap, &state, &evidence, Some("owner"), "platform::PPAU_DOMAINS", "ann").err().unwrap().contains("appoint there"));
        assert_eq!(roles::end(&snap, &state, &evidence, "ann", "d::DPAU_D").unwrap().outcome, "refused");
        assert_eq!(roles::end(&snap, &state, &evidence, "owner", "d::DPAU_D").unwrap().outcome, "ended");
        assert_eq!(assign("owner"), "refused", "an ended appointment gives nothing");
        assert_eq!(appoint(Some("owner"), "d::DPAU_D", "ann"), "appointed");
        assert_eq!((assign("owner").as_str(), assign("ann").as_str()), ("refused", "assigned"));
        let held: String = std::fs::read_dir(state.join("platform/authority")).unwrap().flatten().map(|f| String::from_utf8_lossy(&std::fs::read(f.path()).unwrap()).into_owned()).collect();
        assert!(held.contains("d::DPAU_D") && !held.contains("ann"), "the store of appointments holds no name");
        let _ = std::fs::remove_dir_all(&state);
    }

    /// ann holds two roles that a later release keeps apart (G9). Under it neither role starts anything
    /// while she holds both, the owner may not assign them together, and one of them alone works again.
    #[test]
    fn a_role_kept_apart_from_another_starts_nothing_while_its_holder_holds_both() {
        let state = with_users("roles", &["head keeper", "packer"]);
        let keeper = Caller::signed_in("ann", Some("head keeper"));
        assert_eq!(close(&separated(vec![]), &names(&state), &keeper, "2").outcome, "closed", "the earlier release keeps nothing apart");
        let row = map(vec![("requirement", s("D-401")), ("roles", Value::List(vec![s("head_keeper"), s("packer")]))]);
        let snap = separated(vec![row]);
        let r = close(&snap, &names(&state), &keeper, "2");
        assert_eq!((r.outcome.as_str(), r.refused_by.as_deref()), ("refused", Some("d::DPCN_D#D-401")));
        assert_eq!(r.says.as_deref(), Some("You hold the roles head keeper and packer, which d keeps apart."));
        assert!(r.path.is_empty());
        let change = |assign: bool| {
            let f = if assign { roles::assign } else { roles::revoke };
            f(&snap, &state, &state.join("evidence"), "d", "owner", "ann", "packer").unwrap().outcome
        };
        assert_eq!(change(false), "revoked");
        assert_eq!(close(&snap, &names(&state), &keeper, "2").outcome, "closed");
        assert_eq!(change(true), "refused");
        let _ = std::fs::remove_dir_all(&state);
    }

    /// ann keeps the users, and one of them is her (G8). The runtime knows her by the reference the
    /// member that signs people in gives, and by her own address. It refuses her on both, and serves her
    /// on ben's. With no answer from that member nothing shows whose record it is, so the run stops.
    #[test]
    fn a_role_never_acts_on_its_holder_s_own_record_where_the_constitution_refuses_it() {
        let state = with_users("own", &["head keeper"]);
        let keeper = Caller::signed_in("ann", Some("head keeper"));
        let row = |own: &str| map(vec![("requirement", s("D-401")), ("operations", Value::List(vec![s("close")])), ("own_record", s(own)), ("says", s("Ask another keeper."))]);
        let snap = separated(vec![row("refused")]);
        for own in ["1", "3"] {
            let r = close(&snap, &names(&state), &keeper, own);
            assert_eq!((r.outcome.as_str(), r.refused_by.as_deref(), r.says.as_deref()), ("refused", Some("d::DPCN_D#D-401"), Some("Ask another keeper.")), "user {own}");
            assert!(r.path.is_empty());
            assert_eq!(close(&separated(vec![row("allowed")]), &names(&state), &keeper, own).outcome, "closed", "a constitution that allows it");
        }
        let r = close(&snap, &names(&state), &keeper, "2");
        assert_eq!(r.outcome, "closed");
        assert!(r.rules.contains(&("d::DPCN_D#D-401".to_string(), true)));
        // nobody answers who ann is: the run neither acts nor calls it a refusal
        let alone = here(&state);
        let r = close(&snap, &alone, &keeper, "2");
        assert!(r.failure.as_deref().is_some_and(|f| f.contains("p::DBSC_NAME gave no answer")), "{:?}", r.failure);
        assert!(r.path.is_empty());
        let _ = std::fs::remove_dir_all(&state);
    }

    /// Another run commits first, and the platform's log of outside changes grows meanwhile. The second
    /// attempt keeps the first one's effect key, so it would find a change the first one made (R7).
    #[test]
    fn every_attempt_of_a_run_shares_one_effect_key() {
        let state = with_users("one-key", &["head keeper"]);
        let (mut snap, places) = (separated(vec![]), names(&state));
        // the domain keeps a request log, so this run has something to commit
        snap.artifacts.insert("d::DPNP_D".into(), artifact("domain_profile", vec![("request_log", s("kept"))]));
        snap.artifacts.insert("platform::PBST_TEST".into(), artifact("storage", vec![("format", s(places.format.word())), ("stores", Value::List(vec![map(vec![("store", s("request_log"))])]))]));
        let ann = Caller::signed_in("ann", Some("head keeper"));
        let (store, log) = (here(&state).store("d"), state.join("platform").join("intents_and_receipts"));
        let ran = racing(Box::new(move || {
            std::fs::create_dir_all(log.parent().unwrap()).unwrap();
            std::fs::write(&log, "{}\n{}\n").unwrap();
            let mut store = records::RecordStore::open(store).unwrap();
            pgc_ri2_host::Records::call(&mut store, br#"{"id":"2","op":"remove","type":"user"}"#).unwrap();
            store.commit().unwrap();
        }), || close(&snap, &places, &ann, "2"));
        assert_eq!((ran.failure.as_deref(), ran.outcome.as_str(), ran.refused_by.as_deref(), ran.attempts), (None, "refused", None, 2));
        let settled = map(vec![("interaction", s(&ran.interaction_digest)), ("lines", Value::Int(0))]);
        assert_eq!(ran.effect_key, digest(&canonical_value(&settled).map_err(|r| r.0).unwrap()));
        let _ = std::fs::remove_dir_all(&state);
    }

    /// A request identity stays good for as long as the platform declares. A repeat within that time
    /// finds the first outcome, and a later one is refused and never runs as a new request (R6).
    #[test]
    fn a_request_identity_expires_and_its_repeat_is_refused() {
        let state = with_users("expiry", &["head keeper"]);
        let mut snap = separated(vec![]);
        snap.artifacts.insert("platform::PBOM_TEST".into(), artifact("operating_model", vec![("delivery", map(vec![("identity_lasts", Value::Int(60))]))]));
        let (places, ann) = (names(&state), Caller::signed_in("ann", Some("head keeper")));
        let ask = |id: &str| run_with(&snap, &Host::default(), &places, "close", &ann, &Map(vec![("user".into(), s("2"))]), 1_000_000, &HashMap::new(), None, None, Some(id), None).unwrap();
        let first = ask("a");
        assert!(first.refused_by.is_none() && first.replay_of.is_none(), "{:?}", first.refused_by);
        assert_eq!(ask("a").replay_of, first.run);
        let at = here(&state).store("d");
        let mut store = records::RecordStore::open(at.clone()).unwrap();
        let mut bound = store.part_entry("requests", &digest(b"a")).unwrap().as_map().cloned().unwrap();
        bound.insert("bound_at".into(), s("2026-01-01T00:00:00.000Z"));
        store.set_part_entry("requests", &digest(b"a"), Value::Map(bound));
        store.commit().unwrap();
        let before = std::fs::read(at.file(records::DOMAIN)).unwrap();
        let late = ask("a");
        assert!(late.refused_by.as_deref().is_some_and(|r| r.ends_with(REQUEST_IDENTITY)));
        assert_eq!(late.says.as_deref(), Some("This request identity has expired. Send a new request."));
        assert_eq!(std::fs::read(at.file(records::DOMAIN)).unwrap(), before, "the repeat changed the store");
        let _ = std::fs::remove_dir_all(&state);
    }

    #[test]
    fn a_plan_that_checks_records_of_no_record_type_is_refused() {
        let (mut snap, _) = guarded(&two_accounts("plan"));
        assert!(snap.check_plan().is_ok());
        snap.artifacts.remove("d::DPRT_CONTACT");
        assert!(snap.check_plan().unwrap_err().contains("d::DPRT_CONTACT"));
    }


    // the listener: a parked event holds the later events about its own record, the others flow on,
    // and the operator's release delivers the parked event and then the held ones, in order
    fn event_about(id: &str, record: &str) -> Value {
        map(vec![("event_id", s(id)), ("event", s("d::DBWF_CHANGE#EV/changed")),
            ("carries", Value::List(vec![map(vec![("record", s(record)), ("state", s("thing"))])]))])
    }

    fn ran_that(stopped: bool) -> Ran {
        Ran { operation: "d.act".into(), outcome: "acted".into(), result_class: "accepted".into(), refused_by: None, says: None,
            failure: stopped.then(|| "a step ran out of fuel".to_string()), lacked: None, rules: Vec::new(), path: Vec::new(), workflow: "d::DBWF_ACT".into(),
            closure: BTreeSet::new(), request_digest: String::new(), request: Map::default(), read: Map::default(), interaction_digest: String::new(), announced: Vec::new(), replay_of: None, response: Map::default(), effect_key: String::new(), run: None, principal: None, role: None, attempts: 1, place: records::DOMAIN.into(), published: None }
    }

    /// The listener keeps one cursor per source trail: an event in the domain's own trail and the
    /// events in a subdomain's trail each move only their own trail's cursor, and the listener part
    /// sits in the listening workflow's subdomain (`3g` §7).
    #[test]
    fn each_trail_has_its_own_cursor_in_the_listening_subdomain() {
        let mut snap = snap(map(vec![]));
        snap.artifacts.insert("d::DBWF_CHANGE".into(), announces_changed(vec![]));
        let ls = vec![Listener { workflow: "d::DBWF_ACT".into(), word: Some("people".into()), public: "d.act".into(), name: "changed".into(), path: map(vec![("event", s("d::DBWF_CHANGE#EV/changed"))]), deadline: false, kind: "event" }];
        let entry = |id: &str, r: &str| map(vec![("announced", Value::List(vec![event_about(id, r)]))]);
        let trails = vec![(records::DOMAIN.to_string(), vec![entry("relayed", "1")]), ("people".to_string(), vec![entry("e1", "2"), entry("e2", "3")])];
        let at = here(&std::env::temp_dir()).store(&format!("pgc-ri2-sources-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&at.folder);
        let mut store = records::RecordStore::open(at.clone()).unwrap();
        store.set_part("types", Map(vec![("thing".into(), map(vec![("subdomain", s("people"))]))]));
        store.focus(Some("people"));
        let mut order = Vec::new();
        while let Some((_, _, d)) = next_delivery(&snap, &ls, &trails, &|_| store.listener(), 1, 1).unwrap() {
            order.push((d.event_id.clone(), d.cursor_to.clone().unwrap()));
            settle_delivery(&mut store, &d, &ran_that(false), "r");
        }
        assert_eq!(order, vec![("relayed".to_string(), (records::DOMAIN.to_string(), 1)), ("e1".to_string(), ("people".to_string(), 1)), ("e2".to_string(), ("people".to_string(), 2))]);
        let cursors = store.whole().at(&["subdomains", "people", "listener", "cursors"]).cloned();
        assert_eq!(cursors, Some(map(vec![("d::DBWF_ACT#0#domain", Value::Int(1)), ("d::DBWF_ACT#0#people", Value::Int(2))])));
        assert!(store.whole().get("listener").is_none(), "the domain's own place keeps no listener part for a subdomain's workflow");
        store.commit().unwrap();
        let _ = std::fs::remove_dir_all(&at.folder);
    }

    /// A workflow with two start paths takes each event of a trail in the trail's order, whichever path
    /// it reaches, and skips none. A released event runs through the path it reaches.
    #[test]
    fn a_workflow_with_two_paths_takes_every_event_in_trail_order() {
        let snap = snap(map(vec![]));
        let on = |name: &str, contract: &str| Listener { workflow: "d::DBWF_ACT".into(), word: None, public: "d.act".into(), name: name.into(),
            path: map(vec![("contract", s(contract)), ("outcome", s("settled"))]), deadline: false, kind: "reply" };
        let ls = vec![on("first", "p::DBSC_ONE"), on("second", "q::DBSC_TWO")];
        let reply = |id: &str, contract: &str| map(vec![("relayed_reply", map(vec![("event_id", s(id)), ("contract", s(contract)), ("outcome", s("settled")), ("reply_to", s(id))]))]);
        let trails = vec![(records::DOMAIN.to_string(), vec![reply("e1", "q::DBSC_TWO"), reply("e2", "p::DBSC_ONE"), reply("e3", "q::DBSC_TWO")])];
        let at = here(&std::env::temp_dir()).store(&format!("pgc-ri2-two-paths-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&at.folder);
        let mut store = records::RecordStore::open(at.clone()).unwrap();
        let mut order = Vec::new();
        while let Some((l, _, d)) = next_delivery(&snap, &ls, &trails, &|_| store.listener(), 1, 1).unwrap() {
            order.push((d.event_id.clone(), l.name.clone()));
            settle_delivery(&mut store, &d, &ran_that(false), "r");
        }
        let want: Vec<(String, String)> = [("e1", "second"), ("e2", "first"), ("e3", "second")].iter().map(|(e, l)| (e.to_string(), l.to_string())).collect();
        assert_eq!(order, want);
        let mut part = store.listener();
        part.insert("retry".into(), map(vec![("d::DBWF_ACT", Value::List(vec![s("e1")]))]));
        let (l, _, _) = next_delivery(&snap, &ls, &trails, &|_| part.clone(), 1, 1).unwrap().unwrap();
        assert_eq!(l.name, "second", "a released event runs through the path it reaches");
        let _ = std::fs::remove_dir_all(&at.folder);
    }

    /// One event reaches two workflows. The first commits. The second stops, and the listener tries it
    /// again. Each attempt keeps a record of its own, the retry leaves the first workflow's delivery as it
    /// stands, and a handled event comes to neither workflow again (IA-8, IA-13).
    #[test]
    fn each_attempt_at_a_delivery_leaves_its_own_record() {
        let mut snap = snap(map(vec![]));
        snap.artifacts.insert("d::DBWF_CHANGE".into(), announces_changed(vec![]));
        let on = |workflow: &str| Listener { workflow: workflow.into(), word: None, public: "d.act".into(), name: "changed".into(), path: map(vec![("event", s("d::DBWF_CHANGE#EV/changed"))]), deadline: false, kind: "event" };
        let ls = vec![on("d::DBWF_ACT"), on("d::DBWF_TELL")];
        let trails = vec![(records::DOMAIN.to_string(), vec![map(vec![("announced", Value::List(vec![event_about("e1", "1")]))])])];
        let at = here(&std::env::temp_dir()).store(&format!("pgc-ri2-attempts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&at.folder);
        let mut store = records::RecordStore::open(at.clone()).unwrap();
        let mut runs = 0;
        while let Some((l, _, d)) = next_delivery(&snap, &ls, &trails, &|_| store.listener(), 1, 3).unwrap() {
            runs += 1;
            assert!(runs <= 3, "the listener delivers a handled event again");
            settle_delivery(&mut store, &d, &ran_that(l.workflow == "d::DBWF_TELL" && d.attempt == 1), &format!("r{runs}"));
        }
        let kept: Vec<String> = list_of(&store.listener(), "deliveries").iter().map(|d| format!("{} {} {} {}", d.str_at(&["workflow"]).unwrap(),
            int(d.get("attempt")), d.str_at(&["outcome"]).unwrap(), d.str_at(&["run"]).unwrap())).collect();
        assert_eq!(kept, ["d::DBWF_ACT 1 completed r1", "d::DBWF_TELL 1 stopped r2", "d::DBWF_TELL 2 completed r3"]);
        assert!(list_of(&store.listener(), "parked").is_empty(), "a delivery that succeeds in time never parks");
        let _ = std::fs::remove_dir_all(&at.folder);
    }

    #[test]
    fn a_parked_event_holds_only_its_own_record() {
        let mut snap = snap(map(vec![]));
        snap.artifacts.insert("d::DBWF_CHANGE".into(), announces_changed(vec![]));
        let ls = vec![Listener { workflow: "d::DBWF_ACT".into(), word: None, public: "d.act".into(), name: "changed".into(), path: map(vec![("event", s("d::DBWF_CHANGE#EV/changed"))]), deadline: false, kind: "event" }];
        let log: Vec<Value> = [("e1", "1"), ("e2", "1"), ("e3", "2")].iter()
            .map(|(id, r)| map(vec![("announced", Value::List(vec![event_about(id, r)]))])).collect();
        let at = here(&std::env::temp_dir()).store(&format!("pgc-ri2-listener-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&at.folder);
        let mut store = records::RecordStore::open(at.clone()).unwrap();
        let trails = vec![(records::DOMAIN.to_string(), log.clone())];
        let next = |store: &records::RecordStore| next_delivery(&snap, &ls, &trails, &|_| store.listener(), 1, 1).unwrap().map(|(_, _, d)| d);

        // e1 stops on its only attempt, so it parks and the cursor moves past it
        let d = next(&store).unwrap();
        assert_eq!((d.event_id.as_str(), d.cursor_to.clone(), d.attempt), ("e1", Some((records::DOMAIN.to_string(), 1)), 1));
        settle_delivery(&mut store, &d, &ran_that(true), "r1");
        // e2 is about the same record, so it waits; e3 flows on, and its delivery records e2's hold
        let d = next(&store).unwrap();
        assert_eq!((d.event_id.as_str(), d.cursor_to.clone()), ("e3", Some((records::DOMAIN.to_string(), 3))));
        assert_eq!(d.held, vec![("1".to_string(), "e2".to_string())]);
        settle_delivery(&mut store, &d, &ran_that(false), "r3");
        assert!(next(&store).is_none(), "the listener owes nothing while e1 is parked");
        let parked = list_of(&store.listener(), "parked");
        assert_eq!(parked.len(), 1);
        assert_eq!(parked[0].at(&["holds"]).map(|h| h.list().to_vec()), Some(vec![s("e2")]));

        // the operator's release puts e1 and then e2 first, and each completes in turn
        let mut part = store.listener();
        part.insert("parked".into(), Value::List(Vec::new()));
        let mut retry = Map::default();
        retry.insert("d::DBWF_ACT".into(), Value::List(vec![s("e1"), s("e2")]));
        part.insert("retry".into(), Value::Map(retry));
        store.set_listener(part);
        let d = next(&store).unwrap();
        assert_eq!((d.event_id.as_str(), d.cursor_to.clone(), d.attempt), ("e1", None, 2));
        settle_delivery(&mut store, &d, &ran_that(false), "r1b");
        let d = next(&store).unwrap();
        assert_eq!((d.event_id.as_str(), d.cursor_to.clone()), ("e2", None));
        settle_delivery(&mut store, &d, &ran_that(false), "r2");
        assert!(next(&store).is_none(), "every event is settled");
        let outcomes: Vec<String> = list_of(&store.listener(), "deliveries").iter().map(|d| format!("{}:{}", d.str_at(&["event_id"]).unwrap(), d.str_at(&["outcome"]).unwrap())).collect();
        assert_eq!(outcomes, ["e1:parked", "e3:completed", "e1:completed", "e2:completed"]);
        let _ = std::fs::remove_dir_all(&at.folder);
    }

    #[test]
    fn a_time_reads_back_as_the_trail_stamps_it() {
        for t in ["1970-01-01T00:00:00.000Z", "2024-02-29T23:59:59.999Z", "2026-12-11T09:30:15.042Z", "2100-03-01T00:00:00.001Z"] {
            assert_eq!(iso_of(ms_of(t).unwrap()), t);
        }
        assert_eq!(ms_of("1970-01-01T00:00:01.000Z"), Some(1000));
        for bad in ["2026-12-11", "2026-12-11T09:30:15Z", "2026-12-11T09:30:15.04xZ"] {
            assert_eq!(ms_of(bad), None, "{bad}");
        }
    }

    // a store with one thing, in `state`, last changed at `at`
    fn store_with(dir: &str, state: &str, at: &str) -> (Store, records::RecordStore) {
        let kept = here(&std::env::temp_dir()).store(&format!("pgc-ri2-{dir}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&kept.folder);
        let envelope = map(vec![("revision", Value::Int(1)), ("snapshot", s("x")), ("state", s(state)),
            ("written_by", map(vec![("run", s("r")), ("workflow", s("d::DBWF_ACT"))]))]);
        let data = map(vec![
            ("envelopes", map(vec![("thing", map(vec![("1", envelope)]))])),
            ("log", Value::List(vec![map(vec![("at", s(at)), ("changed", Value::List(vec![map(vec![("change", s("created")), ("id", s("1")), ("type", s("thing"))])]))])])),
            ("next", map(vec![])),
            ("records", map(vec![("thing", map(vec![("1", map(vec![]))]))])),
        ]);
        records::RecordStore::begin(&kept, &canonical_value(&data).unwrap()).unwrap();
        let store = records::RecordStore::open(kept.clone()).unwrap();
        (kept, store)
    }

    fn snap_with_thing() -> Snapshot {
        let mut snap = snap(map(vec![]));
        snap.artifacts.insert("d::DPRT_THING".into(), map(vec![("declaration", map(vec![("object", s("thing"))]))]));
        snap.artifacts.insert("d::DBWF_CHANGE".into(), announces_changed(vec![("carries", map(vec![("thing", map(vec![("of", s("d::DPRT_THING"))]))]))]));
        snap
    }

    // a join takes its event only while the carried record stands in a state its `when` lists, and
    // a delivery it does not take settles as not_taken and moves the cursor on
    #[test]
    fn a_join_takes_its_event_only_in_a_listed_state() {
        let snap = snap_with_thing();
        let join = |states: &[&str]| Listener { workflow: "d::DBWF_ACT".into(), word: None, public: "d.act".into(), name: "changed".into(), deadline: false, kind: "event",
            path: map(vec![("event", s("d::DBWF_CHANGE#EV/changed")), ("when", map(vec![("carried", s("thing")),
                ("in", Value::List(states.iter().map(|x| s(x)).collect()))]))]) };
        let (path, mut store) = store_with("join", "paid", "2026-12-11T09:00:00.000Z");
        let log = vec![map(vec![("announced", Value::List(vec![event_about("e1", "1")]))])];
        assert!(!takes(&snap, &store, &log, &join(&["ready"]), &event_about("e1", "1")).unwrap());
        assert!(takes(&snap, &store, &log, &join(&["paid", "ready"]), &event_about("e1", "1")).unwrap());
        assert!(!takes(&snap, &store, &log, &join(&["paid"]), &event_about("e1", "2")).unwrap(), "a record the store lacks stands in no state");

        let ls = vec![join(&["ready"])];
        let d = next_delivery(&snap, &ls, &[(records::DOMAIN.to_string(), log.clone())], &|_| store.listener(), 1, 1).unwrap().map(|(_, _, d)| d).unwrap();
        settle(&mut store, &d, "not_taken", "");
        assert!(next_delivery(&snap, &ls, &[(records::DOMAIN.to_string(), log.clone())], &|_| store.listener(), 1, 1).unwrap().is_none(), "a delivery not taken is settled");
        let _ = std::fs::remove_dir_all(&path.folder);
    }

    // a time event reaches only the deadline path of its record type, state and seconds; its identity
    // is its facts, and the listener takes it only while the record stands where it waited
    #[test]
    fn a_deadline_takes_its_time_event_only_while_the_record_waits() {
        let snap = snap_with_thing();
        let deadline = |after: i64| Listener { workflow: "d::DBWF_ACT".into(), word: None, public: "d.act".into(), name: "waited".into(), deadline: true, kind: "deadline",
            path: map(vec![("record", s("d::DPRT_THING")), ("state", s("placed")), ("after", Value::Int(after))]) };
        let at = "2026-12-11T09:00:00.000Z";
        let ev = time_event("d::DPRT_THING", "1", "placed", at, 60).unwrap();
        assert_eq!(ev, time_event("d::DPRT_THING", "1", "placed", at, 60).unwrap(), "the same facts give the same event");
        assert_ne!(ev.str_at(&["event_id"]), time_event("d::DPRT_THING", "1", "placed", "2026-12-11T09:00:00.001Z", 60).unwrap().str_at(&["event_id"]));
        let log = vec![map(vec![("at", s(at)), ("time_event", ev.clone())])];
        let (path, store) = store_with("deadline", "placed", at);
        let own = store.log();
        assert!(next_delivery(&snap, &[deadline(30)], &[(records::DOMAIN.to_string(), log.clone())], &|_| store.listener(), 1, 1).unwrap().is_none(), "another deadline's seconds");
        assert!(next_delivery(&snap, &[deadline(60)], &[(records::DOMAIN.to_string(), log.clone())], &|_| store.listener(), 1, 1).unwrap().is_some());
        assert!(takes(&snap, &store, &own, &deadline(60), &ev).unwrap());
        // the record moved on, or left the state and came back later: the deadline changes nothing
        let (moved_at, moved) = store_with("deadline-moved", "paid", at);
        assert!(!takes(&snap, &moved, &moved.log(), &deadline(60), &ev).unwrap());
        let (again_at, again) = store_with("deadline-again", "placed", "2026-12-11T10:00:00.000Z");
        assert!(!takes(&snap, &again, &again.log(), &deadline(60), &ev).unwrap());
        for p in [path, moved_at, again_at] {
            let _ = std::fs::remove_dir_all(&p.folder);
        }
    }

    /// An interactive request (slice 2, sweep 2, step 1): a caller's ask step reaches the provider's
    /// service path at once, under a permit, and takes the reply's fields into its run. The fields
    /// reach no public response, no trail, no store of the caller's and no evidence record. With no
    /// asker or no permit, the step ends in `no_reply`; nobody waits on a queued contract; and the
    /// provider answers only a member its own start path admits.
    #[test]
    fn an_interactive_request_answers_the_asking_run_and_leaves_no_trace() {
        let data = std::env::temp_dir().join(format!("pgc-ri2-ask-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        let txt = || map(vec![("holds", s("text"))]);
        let field = |n: &str| map(vec![("name", s(n)), ("required", Value::Bool(true)), ("type", s("text"))]);
        let class = |w: &dyn Fn(&str) -> Value, o: &str, c: &str| map(vec![("outcome", w(o)), ("class", w(c))]);
        let end = |w: &dyn Fn(&str) -> Value, o: &str, e: &str| map(vec![("outcome", w(o)), ("end", w(e))]);
        let words = ["accepted", "add", "added", "address", "conflict", "contact", "create", "create_contact", "created", "duplicate", "found", "found_it",
            "lookup", "no_reply", "not_found", "notified", "notify", "read", "read_contact", "record", "reference", "refused", "resolve", "unavailable", "unreached"];
        let address = "carol@example.org";

        // the provider keeps contacts, and its service path answers p::DBSC_ADDRESS with a contact's record
        let provider = hand_built(&[(1, "p::DBWF_ADD"), (2, "p::DBWF_RESOLVE"), (3, "platform::PBSW_CREATE_RECORD"), (4, "platform::PBSW_READ_RECORD"),
            (7, "p::DPRT_CONTACT"), (8, "p::DPCN_P"), (9, "p::DBSC_ADDRESS"), (10, "p::DBSC_QUEUED"), (11, "platform::PPLS_LISTENER")], &words, vec![
            ("p::DBAC_C", actor("member", "c")),
            ("p::DPRT_CONTACT", artifact("record_type", vec![("object", s("contact")), ("fields", Value::List(vec![field("address")]))])),
            ("p::DBWF_ADD", commanded("p", vec![], vec![("intent", map(vec![("inputs", map(vec![("address", txt())])),
                ("affects", Value::List(vec![map(vec![("target", s("p::DPRT_CONTACT")), ("to", s("kept"))])]))]))])),
            ("p::DBWF_RESOLVE", started(vec![path("request_address", "service", map(vec![("contract", s("p::DBSC_ADDRESS")),
                ("inputs", Value::List(vec![map(vec![("input", s("contact")), ("field", s("reference"))])]))]), vec![("from", s("p::DBAC_C"))])],
                vec![("returns", Value::List(vec![map(vec![("output", s("address"))])])), ("intent", map(vec![("operation", s("resolve")),
                ("inputs", map(vec![("contact", map(vec![("holds", s("reference")), ("of", s("p::DPRT_CONTACT"))]))])), ("key", s("contact")), ("reads", Value::List(vec![s("p::DPRT_CONTACT")]))]))])),
            ("p::DPCN_P", artifact("domain_constitution", vec![("enforcement", Value::List(vec![map(vec![("requirement", s("R1"))])]))])),
            ("p::DBSC_ADDRESS", artifact("service_contract", vec![("service", s("address")), ("delivery", s("interactive")), ("reply_within", Value::Int(30)),
                ("replies", Value::List(vec![map(vec![("outcome", s("found_it")), ("gives", map(vec![("address", map(vec![("holds", s("text"))]))]))])]))])),
            ("p::DBSC_QUEUED", artifact("service_contract", vec![("delivery", s("queued")), ("reply_within", Value::Int(30)), ("replies", Value::List(vec![]))])),
            ("platform::PPLS_LISTENER", artifact("operating_model", vec![("delivery", map(vec![("partitions", Value::Int(1)), ("attempts", Value::Int(3))]))])),
        ], |w| map(vec![("debug_log", Value::Int(0)),
            ("operations", Value::List(vec![operation(w("add"), 1), operation(w("resolve"), 2)])),
            ("workflows", Value::List(vec![
                map(vec![("workflow", Value::Int(1)), ("inputs", Value::List(vec![w("address")])), ("first", w("create_contact")), ("steps", Value::List(vec![
                    map(vec![("step", w("create_contact")), ("contract", Value::Int(3)), ("inputs", Value::List(vec![map(vec![("input", w("address")), ("from", Value::Int(0)), ("field", w("address"))])])),
                        ("on", Value::List(vec![end(w, "created", "added"), end(w, "duplicate", "refused"), end(w, "conflict", "refused")])), ("handler", state_handler(w, "create", 7))])])),
                    ("classes", Value::List(vec![class(w, "added", "accepted"), class(w, "refused", "refused")]))]),
                map(vec![("workflow", Value::Int(2)), ("inputs", Value::List(vec![w("contact")])), ("first", w("read_contact")), ("steps", Value::List(vec![
                    map(vec![("step", w("read_contact")), ("contract", Value::Int(4)), ("inputs", Value::List(vec![])),
                        ("on", Value::List(vec![end(w, "found", "found_it"), end(w, "not_found", "refused")])),
                        ("handler", map(vec![("state", w("read")), ("record_type", Value::Int(7)), ("guard", Value::List(vec![])), ("erases", Value::List(vec![])),
                            ("visible", Value::List(vec![w("address")])), ("at_most", Value::Int(0)), ("answers", Value::Int(0)), ("states", Value::List(vec![])), ("when_none", Value::Int(0))]))])])),
                    ("classes", Value::List(vec![class(w, "found_it", "accepted"), class(w, "refused", "refused")]))]),
            ]))]));

        // the caller asks for the address in a step of its own run, and keeps nothing
        let caller = hand_built(&[(1, "c::DBWF_NOTIFY")], &words, vec![
            ("c::DBWF_NOTIFY", commanded("c", vec![], vec![("intent", map(vec![("operation", s("notify")), ("inputs", map(vec![("reference", txt())]))])),
                ("returns", Value::List(vec![map(vec![("output", s("address"))])]))])),
        ], |w| map(vec![("debug_log", Value::Int(0)),
            ("operations", Value::List(vec![operation(w("notify"), 1)])),
            ("workflows", Value::List(vec![
                map(vec![("workflow", Value::Int(1)), ("inputs", Value::List(vec![w("reference")])), ("first", w("lookup")), ("steps", Value::List(vec![
                    map(vec![("step", w("lookup")), ("contract", Value::Int(0)), ("inputs", Value::List(vec![map(vec![("input", w("reference")), ("from", Value::Int(0)), ("field", w("reference"))])])),
                        ("on", Value::List(vec![end(w, "found_it", "notified"), end(w, "refused", "refused"), end(w, "no_reply", "unreached")])),
                        ("handler", map(vec![("ask", s("p::DBSC_ADDRESS")), ("gives", Value::List(vec![w("address")]))]))])])),
                    ("classes", Value::List(vec![class(w, "notified", "accepted"), class(w, "refused", "refused"), class(w, "unreached", "unavailable")]))]),
            ]))]));

        let evidence = data.join("evidence");
        std::fs::create_dir_all(&evidence).unwrap();
        activate(&provider, &data, &HashMap::new()).unwrap();
        for ns in ["c", "p"] {
            keep_secret(&data, ns);
        }
        let host = Host::default();
        let alone = here(&data);
        let added = run(&provider, &host, &alone, "add", &by("admin"), &Map(vec![("address".into(), s(address))]), 1_000_000, &HashMap::new()).unwrap();
        assert_eq!((added.outcome.as_str(), added.failure.as_deref()), ("added", None));
        let contact = added.path[0].outputs.get("id").and_then(Value::as_str).unwrap().to_string();
        let ask = |permits: Vec<(String, String)>| Places {
            ask: Some(asker(vec![("p".to_string(), provider.clone())], data.clone(), evidence.clone(), 1_000_000, permits)), ..here(&data) };
        let permitted = ask(vec![("c".into(), "p::DBSC_ADDRESS".into())]);
        // the caller holds only the provider's reference for the contact, which the provider resolves (decision 5)
        let request = Map(vec![("reference".into(), s(&reference(&data, "p", "c", &contact).unwrap()))]);

        // the asking run takes the address into its step, and its public response leaves it out
        let (asked, _) = serve(&caller, &host, &permitted, &evidence, "notify", &by("web"), &request, 1_000_000, &HashMap::new()).unwrap();
        assert_eq!((asked.outcome.as_str(), asked.failure.as_deref()), ("notified", None));
        assert_eq!(asked.path[0].outputs.get("address").and_then(Value::as_str), Some(address));
        assert!(asked.response.get("address").is_none(), "the reply's fields never reach the public response");

        // nothing outside the provider's own records holds the address: no evidence record, no trail
        let mut held = Vec::new();
        for f in std::fs::read_dir(&evidence).unwrap().map(|e| e.unwrap().path()) {
            if std::fs::read_to_string(&f).unwrap().contains(address) {
                held.push(f.display().to_string());
            }
        }
        let p_trail = records::RecordStore::open(here(&data).store("p")).unwrap().log();
        assert!(!render(&Value::List(p_trail)).contains(address), "the provider's trail keeps no reply field");
        assert!(!data.join("c").exists() || !records::RecordStore::open(here(&data).store("c")).map(|s| String::from_utf8(canonical_value(s.whole()).unwrap()).unwrap()).unwrap_or_default().contains(address));
        assert!(held.is_empty(), "evidence holds the address: {held:?}");

        // no asker, no permit, a queued contract: no reply; another member: the provider refuses it
        let (lone, _) = serve(&caller, &host, &alone, &evidence, "notify", &by("web"), &request, 1_000_000, &HashMap::new()).unwrap();
        assert_eq!(lone.outcome, "unreached");
        let (unpermitted, _) = serve(&caller, &host, &ask(vec![]), &evidence, "notify", &by("web"), &request, 1_000_000, &HashMap::new()).unwrap();
        assert_eq!(unpermitted.outcome, "unreached");
        assert!(answer(&provider, &host, &alone, &evidence, 1_000_000, "p", "c", "p::DBSC_QUEUED", &request).is_err(), "nobody waits on a queued contract");
        // a member the grant does not name is refused, and hears nothing more
        let told = answer(&provider, &host, &alone, &evidence, 1_000_000, "p", "x", "p::DBSC_ADDRESS", &request).unwrap().unwrap();
        assert_eq!((told.0.as_str(), told.1.0.len()), ("refused", 0));
        // a check starts the operation as a member does, through the path that admits it
        let as_member = |who: &str| start_as_member(&provider, &host, &alone, &evidence, "resolve", who, "request_address", &Map(vec![("contact".into(), s(&contact))]), 1_000_000, &HashMap::new()).unwrap().0;
        assert_eq!(as_member("c").outcome, "found_it");
        assert_eq!(as_member("x").refused_by.as_deref(), Some("p::DBWF_RESOLVE#GS/request_address"));
        // nobody commands an operation whose workflow holds no command path (U2), its own member included
        for caller in [by("carol"), by("c"), Caller::declared("c", None)] {
            let r = run(&provider, &host, &alone, "resolve", &caller, &Map(vec![("contact".into(), s(&contact))]), 1_000_000, &HashMap::new()).unwrap();
            assert_eq!((r.refused_by.as_deref(), r.says.as_deref()), (Some("p::DBWF_RESOLVE#GS/command/role"), Some("Not authorized.")), "{caller:?}");
            assert!(r.path.is_empty() && !provider.admits("resolve", &caller));
        }
        let _ = std::fs::remove_dir_all(&data);
    }
}
