# Architecture — `pgc-ri2-execution`

This document describes what this repository is, what it owns, and what it never does. Read it
before any code. It assumes no prior familiarity with Protocol-Governed Computing.

For how the RI-2 repositories compose, see `.github/ARCHITECTURE.md`.

---

## 1. What this repo is

This is **what runs a sealed snapshot.** It checks each component before a binding may name it, runs
each request through the snapshot's execution plan, and writes a record of every run, including every
refusal and every run that stops.

> The runtime decides nothing the snapshot did not seal. It reads the plan, runs the steps the plan
> names, and records what happened.

**What this repo is not.** It holds no content: no rule, no workflow, no component source. Component
source lives beside its owner, in `pgc-ri2-platforms` and `pgc-ri2-conformance`. It never changes a
snapshot.

## 2. Where it sits

```
   implementation/<component>  ──build──▶  component.wasm
   (a platform or domain folder)              │
                                              ▼
                         ┌───────────────────────────────────────────┐
   snapshots/<name> ────▶│  execution                ← YOU ARE HERE  │
                         │                                           │
                         │  checks    a component against its        │──▶ evidence/  check records
                         │            declaration and run cases      │
                         │  runtime   a request through the plan     │──▶ evidence/  execution records
                         │  host      each component, under fuel     │──▶ data/      what runs keep
                         │  mail      a mail server, over TLS        │
                         │  http      the web interface on 127.0.0.1 │
                         └───────────────────────────────────────────┘
                                              ▲
      the snapshot's component leaves ────────┘   checked against the digest a binding names
```

Notice the order. **A component is checked before any binding names it**, and the runtime loads it only
by the digest the sealed binding names. Construction never reads a check record. The generator reads
it, and writes the binding.

## 3. The central idea: the plan is sealed, the runtime reads it

Construction seals an `execution_plan` into every snapshot. The plan holds every operation, workflow,
step, input, rule, component and route as integer addresses. The runtime dispatches by address, and
reads names only at the edges: the request's fields, a rule's text and the record.

**The runtime checks the plan when it opens the snapshot.** It refuses a plan with a missing field, an
unknown address, a route to no step, or a step no route reaches.

**A command passes these checks in order:**

1. **The caller.** The grant names the facts it needs, and the platform must have proved each one. A
   caller who only states a name starts nothing.
2. **The role.** The caller acts as a person, or in a role they hold.
3. **The request.** Every input the intent declares is present, and no other. An entry of only white space
   counts as left out.
4. **The account and the records.** The caller's name finds their account, and each record the request
   names belongs to it.
5. **The separations.** The constitution may keep a role's holder from acting on their own record.
6. **Whose record it is.** When the guard asks that, the workflow's first step reads the record under it.
   So a stranger hears nothing about the entries they sent. Construction refuses a workflow in another
   order (law G10), and the runtime follows the order it finds.
7. **The rules.** A check step runs the tests that the workflow's `GD` lists for it, in their order: the workflow's own
   guards, and the tests of the domain's constitution on the entries the workflow names. The first that fails refuses.
8. **The guard, again.** A state operation tests its guard before it answers anything about the record.

**Each step then routes one outcome,** to a later step or to the end of the run. A run that cannot go on
stops with a closure failure, never a guess. Examples are a trap, a component out of fuel, and an
outcome or an output its contract does not give.

**The runtime writes one record for every run,** and a refusal's record is as full as a success's.

### What the platform declares, and what the runtime fixes

The operating model (`PBOM`) says how one platform runs. **The runtime refuses a release whose operating model declares
what it does not keep.** It compares five fields when it opens a release, in `crates/runtime/src/promises.rs`:

| Field | What the runtime keeps |
|---|---|
| `placement.isolation` | A fresh WebAssembly instance for each component run |
| `scheduling.schedule` | One node works each domain, and its committed runs give the result of some order, one after another |
| `budget.budgets` | A fuel limit whose exhaustion a step can route |
| `external_effects.answers_in_evidence` | The identifiers and outcomes of an outside answer, never its content |
| `evidence_store.protection` | A hash chain for each subdomain's execution records |

**Some things are the same on every platform,** so no platform declares them:

- A run takes its steps one after another. No workflow declares two steps independent.
- A node accepts each snapshot itself, before it runs anything from it.
- To move to a new release, the operator stops the node, activates the release, and starts the node on it.
- Each node keeps its evidence in the folder that its deployment file names.
- The credentials of an outside system stand in a secrets file beside the domain's data. No snapshot, ledger, request
  or record holds them.
- A run case reaches a stand-in in place of a live outside system.
- A run that a crash stops before its commit leaves no change. The platform records no open attempt. A platform that
  recorded one would hold the door `PBCS_RECORD_ATTEMPT`.
- Every change to an outside system runs under intent, receipt and reconcile, through the door `PBCS_MUTATE_EXTERNAL`.

## 4. State: the eight state operations

**Only the platform's state operations read and change records** (D104). No component reaches a record,
and the host offers no import that does. `crates/runtime/src/records.rs` decides what a store holds,
and `crates/runtime/src/storage.rs` writes its files.

- **The platform declares the format of its stores** (platform ledger C3-4, D207), and each release
  seals it. `json`, the default, keeps files a person reads in any editor. `sqlite` keeps databases.
  Records, digests and execution records are the same in both. Only the record of a failed commit
  differs, because it names the file.
- **Each subdomain has a file of its own** in `data/<domain>/`. It holds the records, the trail, the
  commit sequence and the request bindings. The domain's own file holds the record types, the role
  holdings and the domain's own trail (D157).
- **A run commits everything or nothing,** in its subdomain's file. Its records, its event, its
  delivery record and its outcome go together.
- **A run makes only the changes its intent declares.** The store checks every required field, unique
  value and link before it commits.
- **A commit checks what the run relied on.** When another run changed any of it, the run decides again,
  up to three attempts.
- **The store opens only as its last commit left it.** Each commit records the digest of what it
  leaves, so a store changed outside the runtime never runs.
- **A request identity makes a repeat safe.** A repeat finds the first outcome for 30 days, and the
  runtime refuses it after that.
- **Readiness and activation are separate.** `ready` reports what a release needs of a store and changes
  nothing. `activate` makes the safe changes at the revision the operator approved.

People read the views beside the store, such as `data/web_contacts/contacts.json`. The store stays the
truth.

### The store's files

| | `json` | `sqlite` |
|---|---|---|
| A subdomain's file | `contacts.store.json` | `contacts.db` |
| The domain's own file | `domain.store.json` | `domain.db` |
| What it holds | Indented JSON, with the records first and the trail last, and the digests its last commit went from and to | Tables of canonical JSON values, and the digests of every commit |
| Who opens it | Any editor | `sqlite3`, or DB Browser for SQLite |
| How one file changes | The runtime writes a new file beside the old one, then renames it | One SQLite transaction |
| How several change together | `domain.commit` names the new files before the first rename. When a process stops in between, the next program that opens the store finishes the renames | One transaction over the attached databases |

**A domain's folder holds one format.** The runtime refuses a store in the format the platform does not
declare, so a changed answer never starts an empty store beside a full one.

**Several programs may meet a new store at once.** Each finds no store yet, or the whole of it, because every
new file is written beside its place and then renamed. An empty file is therefore a broken one, and the
runtime refuses it.

**Every subdomain has a file from its activation on.** `activate` makes the file of each subdomain the
domain's file lists, also while it holds nothing. A listed file that is gone was therefore removed. The
runtime refuses that store and names the file, so no run goes on without the records or gives their
identifiers again. Put the last copy of the file back, or start the data folder again. The runtime does not
notice an older copy, because each file names only its own last commit.

**Both formats survive a process that stops,** the failure this platform declares (B-8). A power cut
leaves each file whole, as some commit left it, and the last commits before it may be missing.

### The record's envelope

Each stored record carries:

| Field | Holds |
|---|---|
| `identity` | Its record identity |
| `type` | Its record type's identity |
| `revision` | Its revision number |
| `state` | Its lifecycle state |
| `written_by` | The atomic workflow and run that wrote this revision |
| `snapshot` | The snapshot that run executed under |

### Record types, in a release

**The snapshot is the authority for every record type.** These four state operations bring the store
in line with what construction sealed. A record type changes in a governed change, a new release
seals it, and the release process then calls `UPDATE_RECORD_TYPE`. The store keeps every
definition needed to interpret existing records and old evidence.

**The platform makes the safe changes, and refuses any other** (law S14). A safe change is one that
every stored record already meets:

| A new release may | It may not |
|---|---|
| Add an optional field that holds text, or yes or no | Add a required field, or one with no empty value |
| Make a required field optional, or end a unique rule | Make a field required, give it a unique rule, or change its type, role, form or reference |
| Add a state | Drop a field, or a state in which a record can rest |
| Retire a record type once none of its records remains | Change what identifies a record, who owns it or which subdomain keeps it |

Each new optional field takes its empty value in every record: empty text, or `false` for a yes
or no value. Each migrated record gains one revision. Construction compares each record type with the
release before it, and refuses any other change. `UPDATE_RECORD_TYPE` checks the store itself at
activation. `DELETE_RECORD_TYPE` retires a type once no record of it remains.

**Only a successor release changes a record type.** The store records the release that established
each type. A release changes or retires the type only when that release lies on its own chain of
seals. An older release therefore cannot migrate a store back.

### The revision check at commit

- A run records the revision of every record it reads, through `READ_RECORD`.
- At commit, the store verifies that each of those revisions is still current, and writes the new
  revisions in the same transaction.
- When any revision has moved on, the store refuses the commit. The platform runs the atomic workflow
  again, from its inputs, against the current records.
- A retry is safe for the run's own records, because a run changes no record before it commits.
- A retry is bounded. A run that loses every retry ends `unavailable`, and its execution record says why.

**Each subdomain keeps what its runs write in a file of its own:** its record types' records,
envelopes and counters, and its own trail, commit sequence, request bindings, listener part and
`owed`. The domain's own file keeps what no run writes: the readiness types, the release marker, the
role holdings, and the domain's own trail, where the platform writes time events and relayed entries.
Each file names the digest its last commit left, and the runtime refuses a file whose content no
longer gives that digest. A run commits in its workflow's subdomain, so it writes one file, and two
runs in different subdomains never wait for each other.

RI-2 takes the lock of each file a commit writes. It also takes the lock of each other subdomain's
file the run read from, in one order, so two commits never wait on each other's locks. When another
run committed to one of those files since this run opened the store, the store checks only what this
run read or changed there:

- each record it read or changed, and every record of a type it read whole, as a list does;
- the records whose field holds a value it looked up, as a uniqueness check or an account lookup does;
- the counter of each type it created, and the binding of its request identity;
- the trail, when it read it, and every other part of the store it read or changed.

When none of these moved, the run's changes go on top of the other run's, and the merged store must
keep every declared rule. When one moved, the store refuses the commit. A run takes three attempts in
all. The last attempt holds its subdomain's lock from its start through its commit, so no other commit
in the subdomain slips in, and a run that lost twice, as creates of one type do when many arrive at
once, commits on its third. A run whose attempts all lose commits nothing, and its record names no
run. Two runs on different records of one subdomain therefore both commit, and two runs on one
record commit one after the other.

**An attempt opens its store once.** Readiness, the request identity lookup and every step read the
same opened store. The commit's revision check therefore covers the lookup too, so two requests
under one identity commit at most once. The binding keeps the response's plain values, such as an
identifier or an answer, and never a record's content.

**The commit is the truth.** A run that does not commit shows nothing it staged. The runtime checks
the evidence folder before the run starts. It writes the views under the subdomain's lock, in commit
order. A view that fails to write leaves the commit in place, and the next run writes it again. A
run's identity comes from its interaction, the snapshot, its subdomain and the subdomain's commit
sequence, so no clock enters it.

**Each subdomain's execution records form one chain, in commit order** (D52, D157). A run that writes
publishes its execution record under the subdomain's lock, right after its commit, and the record names
the subdomain's record before it in `previous`. The head of the chain changes by a rename, so a program
that starts meanwhile finds the old head or the new one. The commit also carries the record's determinative
part as the subdomain's `owed`. A commit that replaces `owed` first publishes what the last commit
still owes, when the chain lacks it, and so does each start. So a process that stops between its
commit and its record loses none. The operating system holds each lock for its process, and lets it
go when the process ends.

Law M2 keeps the check local: a run commits in one subdomain, so one store checks every revision in
one transaction.

So committed runs behave as if they took turns (`3f` §6). `pgc-ri2-transformation/proofs/PREMISES.md` names each premise
of that proof.

### Creates, deletes and uniqueness

- A create is idempotent by its request's identity. A repeated request finds the record it already
  made, and returns it.
- A rule that a value is unique across records, such as one account per email address, holds at
  commit: the subdomain's store refuses the second value, whatever the run checked before.
- A delete is idempotent by the record's identity. A second delete finds the record already
  removed, and changes nothing.
- A record type may declare one reservation across several fields. A value held in any of them is
  unavailable to every other record, in any of them. A field may declare a normalization, such as
  lower case and trimmed. The platform stores and compares the field in that form, and a guard
  compares the caller in that form too.
- A selection gives its records in the order the store created them, up to its bound. A keyed address
  hides that order, so the store works it out again from its counter and the domain's secret.
- A selection compares each value in the form its field keeps: as it is given, unless the field
  declares a normalization.
- Ingress checks each entry against its declared type before any rule runs. The store checks each
  stored value against its sealed type at commit.

### Repeats and outside changes

The runtime ties a stable **request identity** to the caller, the operation and the original input.

- A retry after a lost acknowledgement recovers the committed outcome. The change and the event
  happen once.
- Reusing a request identity with different input fails.
- A new attempt after a conflict checks its inputs and its authority again.

An effect outside the platform, such as sending a notice, needs its own rules for delivery and
duplicates. Where possible, a listener performs it from the committed event, after the commit. A
rollback cannot recall an outside effect.

**One run decides, and another acts outside** (law X2). A workflow that changes an outside system rests
on no record. One run commits the decision, and its event starts the run that acts.

- The platform settles a run's identity before its first attempt. The key of each outside change comes
  from that identity, so every attempt uses one key.
- The door writes to the platform's **effect journal** what it asked the outside world to do, and the
  receipt it got. After a crash, the platform reconciles the journal with the outside world.
- A change that is unsafe to repeat names an **uncertain outcome** (law X1). The run ends there when
  nobody can confirm the change.

**A request identity lasts 30 days.** The platform counts from the moment it first binds the identity.
After that it refuses a repeat, and it never runs a late repeat as a new request.

### Readiness

The release runs `activate` before the first request. It calls `CREATE_RECORD_TYPE`,
`UPDATE_RECORD_TYPE` or `DELETE_RECORD_TYPE` for each record type that differs from the snapshot.
A run refuses a store that holds a record type as another release declared it. It refuses a store
that has no record type established. The runtime refuses before any step, so an unready store
changes nothing.

The first registration follows the same path as every later one. A missing record type or binding
blocks readiness, and the release process alone repairs it.

## 5. Components and doors

Every component is a core WebAssembly module with one interface: it exports `memory`, `alloc` and
`run`, and takes and gives canonical JSON. The host runs it in the `wasmi` interpreter, with fuel
metering and deterministic arithmetic, on a fresh instance each time.

**A run earns its fuel from the data it is handed** (B1). Its binding declares `base`, `per_record`
and `per_byte`. The node's ceiling caps the total, and the execution record keeps each step's fuel.

**A side effect reaches the world only through a door of the platform.** The host links into a side effect
only the doors its declaration names. A transform gets none.

| Door | What it does |
|---|---|
| `pgc.mutate_external` | Changes an outside system: it writes a note, acts under the run's key, and writes the receipt |
| `pgc.observe_external` | Asks an outside system one question, and changes nothing |
| `pgc.keyed_hash` | Hashes named values with the domain's secret. No component ever holds the secret |

The condition evaluator is a fourth door. It realizes every check step, and no component imports it.

**An outside change can end uncertain.** The runtime reconciles each note that has no receipt at the next
start: it looks for the sent message, or reads the mark. When nobody can confirm the change, the run ends
in the uncertain outcome its side effect declares.

**The runtime holds each answer to its contract** before any route takes it (EX-17).

**An outside system is a local file or a mail server.** The runtime opens a mailbox from its secrets file,
`data/<domain>/<place>.secrets`.

### Earned fuel

A run's steps execute as WebAssembly components, and each one runs on fuel: a count of executed
instructions.

- **A run earns its fuel from the data it is handed.** Each component's binding declares three
  costs: `base`, `per_record` and `per_byte`.
- A run starts with `base`, plus `per_byte` for each byte of its request. Each state operation reply
  adds `per_record` for each record and `per_byte` for each byte it hands back. The node's ceiling
  caps the total.
- Fuel counts instructions, so the costs mean the same on every machine.
- A loop that calls no state operation earns nothing more, and stops at what it started with.
- The component check measures the costs. It runs each input set three more times: with each listed
  record handed back eight times, with each input eight times as long, and with each returned text
  eight times as long. Each rate is the steepest rise the measuring runs show. The base is the
  dearest run measured.
- A larger store hands back more records, and so earns more fuel. A run that exhausts its credit is
  a defect.
- A platform's rate, in fuel per millisecond, gives a run's expected time. Each node measures its own rate.
- Each execution record keeps the fuel each step used and the fuel the run earned. The inspector reports,
  per binding, its costs and the median, 95th percentile and maximum fuel, and the peak share of
  earned fuel any run used. The same evidence gives the same profile on any machine.

## 6. Delivery, federation and time

- **The listener** takes each new event, request and reply to the paths that wait for it. Each delivery
  commits with its run, so a repeat takes effect once. A delivery that keeps failing parks, holds the later
  ones about its record, and waits for the operator.
- **The scheduler** alone reads the clock. It raises a deadline once, when a record has stood in a state
  for its declared time.
- **The relay** carries events, requests and replies between the members of a federation, as the sealed
  manifest permits. A request carries the caller's own reference for its record, never the record's
  identity.
- **The link** carries the same items between members on different nodes. Section 9 describes it.
- **An interactive request** asks another member inside a run. The answer reaches the later steps of that
  run, and no trail, response or record keeps it (D123).
- **The asker comes from the sealed manifest.** The runtime refuses a release the manifest does not pin.

### The event's envelope

The platform declares the envelope once, in the `evidence_store` section of its operating model (`PBOM`). The runtime adds these fields
to every event:

| Group | Fields | Filled from |
|---|---|---|
| Identity | `event_id`, `event` | The digest of the event and its run; the event declaration |
| Time | `occurred_at` | The run's commit time |
| Producer | `workflow`, `run`, `snapshot` | The run. The run's identity is the digest of its request, the domain's chain head before it and the snapshot, so a replay gives the same identity |
| Causality | `trigger`, `causation_id`, `initiating_actor_id`, `correlation_id` | What started the run. For a command, the request causes the event and the run correlates it. The actor is named by account, or by the digest of the name in a domain without accounts |
| Integrity | `content_digest` | The digest of what the event carries |

- Each carried record keeps the fields its event names, as they stand at commit. These are the only
  business values an event holds.
- **Another member's request begins a chain.** The member that asked is its actor, and the request's identity is its correlation.
  Both members hold that identity, so an auditor can join the two chains. The asker's own actor and correlation never cross.
- **A reply goes on with the chain that asked.** Its run keeps the actor and the correlation of the run that made the request.
- An automated chain may have no initiating actor, and still records its authority basis.
- Timestamps from different machines give no total order. An order needs a declared scope and
  sequence.

### Partitions and cursors

The platform delivers a domain's events by partition, and keeps the order per record.

- Each event that carries records names its `subject`: the carried record the fact
  concerns.
- The platform takes the subject's identity as the event's partition key.
- An event that carries no record takes its own `event_id` as its key, since no order applies.
- The platform hashes the key into one of a fixed number of partitions. Its delivery declaration states
  the number, and a snapshot fixes it.

- The listener keeps one cursor for each listening atomic workflow, each partition and each trail it
  reads. An event one subdomain announces can start a workflow in another, so the listening
  workflow's subdomain keeps the cursor into the announcing subdomain's trail.
- Within one partition, the listener delivers in commit order. Across partitions, it delivers in
  parallel.
- An atomic workflow with several start paths still has one cursor. The listener reads the trail in order,
  and takes each event for whichever path it reaches. So no path moves the cursor past another path's event.
- Two atomic workflows that listen to the same event keep separate cursors, so a slow one delays
  only itself.

**One commit per delivery.** A run an event starts commits four things in one transaction:

1. its records;
2. its own event (the outbox);
3. its delivery record;
4. the advance of its cursor.

A crash before the commit leaves the cursor where it was, so the platform delivers again. The
delivery record's key, the atomic workflow and the `event_id`, drops the repeat. Each event takes
effect once, with the delivery records as the only store of handled events.

**A parked event holds its own record.** When the platform parks an event, it also holds every later event with the same key on that cursor.
Events with other keys flow on. The operator's release of the parked event releases the ones behind
it, in order.

**A join or a deadline may settle without a run.** A join takes its event only while the carried record stands in a state its `when` lists. For each other
state the event can find, the domain says which path acts later, or why the event no longer matters (law
W2). A deadline
takes its time event only while the record still stands where it waited. Otherwise the listener
settles the delivery as `not_taken`: it writes a delivery record, moves the cursor on, and starts no
run. A time event is the scheduler's own entry on the trail, keyed by its record, so it shares the
partition of every event about that record.

**One partition is a valid platform.** A platform with one partition delivers every event in commit order, on one worker. Raising the number
changes no domain artifact and no event's identity. A domain built on one node therefore runs on many
nodes unchanged: the platform raises the number and places the partitions.

### Where each concern lives

| Concern | Lives in |
|---|---|
| Event name, meaning and carried values | The event declaration |
| Envelope fields | The platform's evidence store, once |
| The occurrence | The trail |
| Who may receive it | The domain's snapshot, or the manifest |
| Delivery attempts | Delivery records |
| Partition key | The event declaration's `subject` |
| Partition count, retry bound and parking | The platform's delivery declaration |
| Cursors | The runtime's listener |
| Authority to act | The grant of the receiver's workflow |
| Queues, brokers and threads | The runtime |

## 7. Evidence

**The execution record holds no content.** It names the caller and each request entry by the digest of its
name and value, so a checker that knows a value can match it, and a reader learns nothing. It names the
grant, every rule with its result, the path, the fuel and what changed.

**Each subdomain's execution records form one chain.** Each record names the one before it, and a run that
stops between its commit and its record loses nothing: the next start publishes it.

**Every record fits the shape the platform defines.** The regression checks each record it wrote.

## 8. The component checks

`check-component` runs one component against its declaration in a sealed snapshot, and writes one
record:

| Check | Holds when |
|---|---|
| interface | The component exports the interface, and every reply is canonical JSON with a declared outcome and its declared outputs |
| imports | The component imports only what its declaration names |
| budget | Every run replies before its fuel runs out. Measuring runs, with eight times the records and bytes, give the binding's costs |
| determinism | Two runs on one request give identical bytes |
| cases | Every run gives the outcome its case or input set expects |
| identity | The record names the component by digest, and a planted component differs from it |

A planted defect, such as a component that loops forever, runs beside the real one, and the checks must
catch it.

## 9. What it owns, and what it never does

**It owns:** the host and the doors' primitives, the component checks and case runners, the runtime with
its record store, listener, scheduler and relay, the mail client, and the web interface.

**The web interface is one server for every release it is given,** on this host only (D122). A person
signs in by opening a link mailed to their address. The page offers each operation they may start. A person who
may act in several ways picks one (D203). The page says which role acted, and shows the workflow's message. A stakeholder assigns and revokes roles on a page of its own
(D154). The server draws every page from the declarations. It draws a result that is a list of whole numbers as a graph too, above its table (D223). The runtime judges every request.

### A deployment, its nodes and the link

One snapshot runs on one node or on many. The operator's deployment file says where, and it stays outside every
snapshot (D202). It names each node, and gives the node its roles, its members, its folders, the address of its pages and the
address of its link. The manifest pins the releases, so the file names none.

```sh
serve --deployment pgc-ri2-conformance/web/deployment/TWO_NODES.json --node front
```

A node opens its members by the seals the manifest pins. It refuses a file that it cannot follow whole: a member that no node
runs or two nodes run, a role the platform does not declare, or a node that shows pages without the boundary role.

**Members on different nodes talk over TLS 1.3.** Each member holds a key pair of its own, in its node's
`platform/links/`. The first start makes the keys, and the operator copies each `.pub` file to the other nodes. Both ends of
a connection prove their keys, so a stranger never gets past the handshake. The receiver then checks each item against the manifest.

**The pages carry no encryption,** so a node shows them on its own machine alone. A person signs in on each node.

**A member moves whole,** with its records, its secret, its keys and its evidence. RI-2 has no tool for the move yet.

### Sign-in by link

A person signs in as themselves. The web interface takes a person's email address alone, and mails
a one-time link to it. Only opening the link starts a session, and the browser holds only the
session's random identifier. A link works once, within fifteen minutes. A session lasts until the
person signs out or the server stops. On a test drive, a stand-in mail server carries the links, and
the server shows its sent letters at `/outbox`.

### Roles and their holdings

Who holds which role is authority, not business data, so no domain writes or declares it. The
platform keeps each domain's holdings in the `roles` part of its store, keyed by the domain's own
reference for the principal. Two platform operations change them, `roles assign` and `roles revoke`,
and only the domain's stakeholder runs them. Each writes a `role_change` record into the evidence: who,
which role, by whom, and the commit it took effect at. A holding lasts until revoked. A domain trusts
only its own holdings: `web_shop` never takes a role from `web_contacts`.

### Who accepts for an authority

**Each sealed authority names the role that accepts for it, and the platform keeps who holds that role.** The
holders stand in a store of their own, `platform/authority` in the data folder, under the platform's reference for
each person. No seal names a person, so a new holder reseals nothing.

- **The operator names the first owner,** with `roles appoint` and no `--by`. Nothing replaces the owner yet.
- **The owner appoints each stakeholder.** The sealed authorities say so: whoever accepts for an authority appoints for
  each one it constituted.
- **One person holds the role at a time.** `roles end` ends an appointment, and `roles appoint` makes the next one.

Each act writes a `role_change` record, and so does each refusal. `roles assign` and `roles revoke` ask this store who the
domain's stakeholder is. A store on another node keeps appointments of its own, so the operator sets up each node.
The signatures of `2e` §3.7 for a change of stakeholder are open (CA-18).

### The People and roles page

The web interface gives each domain's stakeholder one page: a row per person, a column per role
of each domain they answer for, and a switch in each cell. Each switch runs `roles assign` or `roles revoke`
in the domain that owns the role, so one page covers the federation while each domain keeps its own
holdings and evidence.

**It never:**

- **holds content.** Every rule, workflow and binding comes from the sealed snapshot.
- **loads a component from outside the snapshot.**
- **lets a component touch the world, a record or a secret directly.**
- **runs without a record.**
- **starts a run without a grant.**
- **answers another site.** The web interface refuses a request whose `Host` or `Origin` names anything
  but itself.

## 10. Try it: run a domain's cases, and one request

Build everything with the regression first (`pgc-ri2-conformance/conform.sh --clean`). Then run the shop's
cases, and one registration on a fresh store:

```sh
W=~/protocol-governed-computing-ri2
X=$W/pgc-ri2-execution/target/release
S=$W/snapshots/signed_federated.0
Q=$(mktemp -d)
mkdir -p "$Q/data/platform/secrets"
cp "$W/data/platform/secrets/web_contacts.secret" "$Q/data/platform/secrets/"
"$X/run-cases" "$S/web_shop/releases/0/binding" "$W/pgc-ri2-conformance/web_shop/verification/RUN_CASES_WEB_SHOP.json" --evidence "$Q/evidence" --fuel 100000000 | tail -2
"$X/activate" "$S/web_contacts/releases/0/binding" --data "$Q/data"
"$X/run" "$S/web_contacts/releases/0/binding" contacts.register --caller gomer --data "$Q/data" --evidence "$Q/evidence" --fuel 1000000 first_name=Gomer current_email=gomer.adams@omnibachi.org web_wallet=false
"$X/run" "$S/web_contacts/releases/0/binding" contacts.register --signed-in gomer.adams@omnibachi.org --data "$Q/data" --evidence "$Q/evidence" --fuel 1000000 first_name=Gomer current_email=gomer.adams@omnibachi.org web_wallet=false
```

The first registration states a name and proves nothing, so the runtime refuses it and names the grant.
The second comes from a person whose address is proved, and the runtime registers the contact. Both leave
a record in `$Q/evidence`.

## 11. Layout

```
crates/
    host/        load, link and run a component under fuel, and the doors
    mail/        IMAP and SMTP over TLS, and a stand-in mail server
    runtime/     run        one request through the plan, and each delivery after it
                 ready      what a release needs of a store
                 activate   bring a store in line with a release
                 deliver    the listener on demand, a parked delivery's release
                 relay      what a manifest permits, between members' trails
                 roles      assign, revoke and list role holdings
    checks/      check-component, run-cases, run-state-cases, run-scenario,
                 run-federation-scenario, stand-in, send-link
    http/        serve      one node: its pages on 127.0.0.1, and its end of the link
```

## 12. Rules this repo enforces

1. **The runtime reads only the sealed plan**, and checks it before running anything.
2. **A binding names a component only from a passing check record**, and the runtime loads it by digest.
3. **Every component runs in a fresh instance, under fuel.**
4. **Only state operations reach records, and only doors reach the world.**
5. **A run starts only through a grant, and only once its caller is proved.**
6. **A run that cannot go on stops with a closure failure**, and never guesses.
7. **Every run writes a record**, and every record fits the shape the platform defines.
8. **The web interface listens on this host, and answers only its own pages.**

## 13. How to know it works

```sh
cargo test
cd ~/protocol-governed-computing-ri2 && bash pgc-ri2-conformance/conform.sh
```

The unit tests plant broken plans, late and repeated deliveries, interrupted commits and unproved
callers. The regression runs every run case, state case, scenario and federation case, and checks every
record.

## 14. Where the architecture is explained

- The standard's `3f`: records, commits and retries. Its `3g`: grants, delivery and waits.
- `.github/ARCHITECTURE.md`: the record every decision leaves.
- `pgc-ri2-snapshot/SPECIFICATION.md`: the canonical JSON every request, reply and record uses.
- `pgc-ri2-transformation/doc/RUNBOOK.md`, sections 7 and 9f: every command.
