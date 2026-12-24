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
snapshot, and it reaches the world only through the platform's effect component.

## 2. Where it sits

```
   implementation/<component>  ──build──▶  component.wasm
   (a platform or domain folder)              │
                                              ▼
                         ┌───────────────────────────────────────────┐
   snapshots/<identity> ▶│  execution                ← YOU ARE HERE  │
                         │                                           │
                         │  checks    a component against its        │──▶ evidence/  check records
                         │            declaration and run cases      │
                         │  runtime   a request through the plan     │──▶ evidence/  execution records
                         │  host      each component, under fuel        │──▶ data/      what runs keep
                         │  http      the web edge on 127.0.0.1      │
                         └───────────────────────────────────────────┘
                                              ▲
      the snapshot's component leaves ───┘   checked against the digest a binding names
```

Notice the order. **A component is checked before any binding names it**, and the runtime loads it only
by the digest the sealed binding names. Construction never reads a check record. The generator reads
it, and writes the binding.

## 3. The central idea: the plan is sealed, the runtime reads it

Construction seals an `execution_plan` into every snapshot. The plan holds every operation, workflow,
step, input, rule, component and route as integer addresses. The runtime dispatches by address, and
reads names only at the edges: the request's fields, a rule's text and the record.

A request runs in a fixed order:

1. **The runtime checks the plan** when it opens the snapshot. It refuses a plan with a missing field,
   an unknown address, a route to no step, or a step no route reaches.
2. **It checks the request.** Every input the intent declares is present, and a field the intent
   never declares is refused.
3. **The authorization runs first**, when the operation names one. When the ingress names records,
   the runtime then finds the caller's account by the caller's identity, and refuses unless that
   account owns every record the request names.
4. **Each step runs.** A check step evaluates the domain's rules in the condition language. A
   component step runs the component the plan names, under fuel.
5. **The outcome routes** to the next step, or ends the run.
6. **The runtime writes the record.** Every run writes one, and a refusal's record is as full as a
   success's.

**A run that cannot go on stops with a closure failure**, never a guess: a component out of fuel where
its step routes no `budget_exhausted`, a trap, an outcome its step does not route, a step with no
component, or a rule that faults.

## 4. Every component runs in a box

Every component is a core WebAssembly module with one interface: it exports `memory`, `alloc` and
`run`, and takes and gives canonical JSON. The host runs it in the `wasmi` interpreter, with fuel
metering and deterministic arithmetic, on a fresh instance each time.

**A run earns its fuel from the data it is handed** (B1). Its binding declares `base`, `per_record`
and `per_byte`. The runtime starts the run with `base` plus `per_byte` for each byte of its request.
The host adds `per_record` for each record and `per_byte` for each byte each store reply hands back.
The node's ceiling caps the total, and the run record keeps each step's fuel and credit.

**A side effect reaches the world only through the platform.** The host links one function into a
domain side effect: the one its step's door serves. `pgc.mutate_external` runs the platform's effect
component, which writes an intent, hands the entry to the bound place and writes a receipt.
`pgc.observe_external` runs the platform's observing component, which asks the bound place one question
and gives back its answer. Only those two components get the primitives that reach a place. A
transform gets no function at all. A component that imports anything else fails to start.

**A domain's secret is reached only through the keyed-hash door (D47).** `pgc.keyed_hash` runs the
platform's keyed-hash component, which takes named values and gives each one's hash. The host computes
each hash itself, HMAC-SHA-256 with the domain's secret, through the one primitive it links into
that component alone, `pgc.secret_hash`. The runtime reads the secret from `data/platform/secrets/<domain>.secret`
and hands it to the host, so no component ever holds it. Checks and run cases use `STAND_IN_SECRET`.

**A place is a local file or a mail server.** The side effect's `effect` names what its place
`reaches`. A local file takes one line per entry. A mail server is one mailbox, which the runtime
opens from its secrets file, `data/<domain>/<place>.secrets` (`crates/runtime/src/outside.rs`). The
mail crate reads the mailbox over IMAP and sends over SMTP, both under TLS. A change the server may
have taken without saying so ends `unknown`, gets no receipt, and is reconciled at the next start: a
send by looking for its message id in the sent folder, a mark by reading the message's marks.

**A record store is reached only through the platform's store component.** The host links one
primitive, `pgc.record`, into that component alone. The runtime's record store (`crates/runtime/src/records.rs`)
answers each command and stages every write. A run's writes commit whole, by a new file renamed over
the old one, or not at all. The store assigns identifiers from a counter it keeps, so a replay
assigns the same ones.

**A domain side effect reaches its records only through that store component.** The host links one
function into it, `pgc.store_records`, which runs the store component under the same fuel. The runtime
gives every run one scope over the domain's store, the SQLite databases in `data/<domain>/`. Each
subdomain's database, `<subdomain>.db`, holds what its runs write: its record types' records, envelopes
and counters, and its own trail, commit sequence, request bindings, listener part and `owed`.
`domain.db` holds the readiness types, the release marker, the role holdings and the domain's own
trail, for time events and relayed entries (D157). A run's scope focuses the store on its workflow's
subdomain, so its commit writes that one database. People read the views beside them, open any
database with `sqlite3`, and print a whole store with
`pgc-ri2-transformation/tools/evidence/show_store.py`:

- **The caller's name finds the account.** A caller with no account is refused, unless the
  ingress admits one because the operation creates the account.
- **The platform writes ownership.** A new account takes the caller's name. A new owned record takes
  the caller's account. A component never names either.
- **The caller reaches only their own records.** Another account's record reads as `not_found`, and
  a list leaves it out.
- **A component writes only the types and fields the domain declares.** Anything else stops the run.
- **A run makes only the changes its operation declares (K2, K5).** The runtime grants each create,
  update and remove that the intent's `affects` names, and grants an erase as an update. An erase
  drops fields the type declares and no record of it requires. An object type changes by its declared
  transition, and a link type as the intent `adds` or `ends` it. Any other write stops the run, so
  an operation that declares no change only reads.
- **The store keeps every declared rule when it commits.** Before the commit, the runtime checks the
  whole store: each required field holds a value, each unique field is unique within its owner or
  the service, and each link joins two records that exist. A breach stops the run. Its message names
  no value.
- **The run commits when it ends in a declared outcome.** A refusal or a closure failure commits
  nothing.
- **Each stored record carries its record envelope** (design 3b §2.3). Before it commits,
  the runtime stamps each changed record's envelope, beside its fields: its `revision`, its lifecycle
  `state`, `written_by`, the workflow and the run, and the `snapshot` the run executed under. A
  component reaches only the fields, so it never sees an envelope.
- **The store opens only as its last commits left it.** Each commit records, in each database it
  writes, the digest of that database's part of the store before and after it. A database whose
  tables no longer give that digest stops the run before any step, so a store changed outside the
  runtime never runs. Each subdomain's database keeps an
  index row for each value the rules keep unique, so the database itself refuses a commit that breaks
  one.
- **A commit after another run's checks only what its run read or changed** (design 3b §7.1): each
  record, each type it read whole, each record whose field holds a value it looked up, each counter
  and request binding, and each other part. When none moved, its changes go on top of the other
  run's, and the merged store keeps every declared rule. Otherwise the run runs again, three attempts
  in all. The last attempt holds its subdomain's lock from its start through its commit, so it cannot
  lose. A commit takes the lock of each database it writes and of each subdomain's database it read
  from, in one order. The operating system holds each lock for its process.
- **A run publishes its execution record under its subdomain's lock, right after its commit**
  (D52, D157). Each subdomain's records form one chain, headed in
  `data/platform/heads/<domain>.<subdomain>.head`. A commit that replaces the subdomain's `owed` first
  publishes what the last commit still owes, and so does each start.

**The runtime keeps a domain's request log (C-5, platform C13),** when the domain profile names a
`request_log`. At the end of every run that reached the domain, it appends one entry to the trail of
the run's subdomain. The domain's request log is its trails taken together. The entry names the caller's account, the operation, how the run ended, each
decision, the records the run changed by their identifiers, and the request by its digest. A run
that ends in a declared outcome commits its changes with its entry. Any other run discards its
changes and commits only the entry. A request refused before the domain runs leaves no entry. A
component reads the caller's own entries, newest first, through the door's `log` command.

**The execution record holds no content (C-5).** It names the caller and each request entry as a
captured input, by the digest of the input's name and value (EV-18), and never writes the value. A
checker that knows a value can match two requests. `run-cases` checks every record a address_book case
writes: it names each entry by digest, and holds no value the requests sent and no caller's name.

A store side effect's component check runs each input set on a scratch store that holds the set's
`store`, for the set's `caller`, in the same scope and under the same grant. The store must then hold
exactly the set's `after`.

**Every check record fits the determination record's shape (EV-3).** A component check or a run of
the run cases is `admitted` when every check or case holds, and `refused_by_rule` otherwise. Each
run case is the rule `case_<n>`. A component check writes the detail of each run to its own file in
the evidence folder, named by its digest, and its record lists those digests as captured inputs
(`3e` §5.3). A `run_cases` record lists the digest of each execution record's determinative part.

`run-cases` takes any number of planted components. Each planted file names the case it kills, and the
text the failure must show (`fails_with`), so the runtime's own refusal catches the defect.
`tools/tests/plant_component.py` makes each planted component from the generated one, by one exact edit.

## 5. Six checks before a binding

`check-component` runs one component against its declaration in a sealed snapshot, and writes one
record:

| Check | Holds when |
|---|---|
| interface | The component exports the interface, and every reply is canonical JSON with a declared outcome and its declared outputs |
| imports | The component imports only what its declaration names |
| budget | Every run replies before its fuel runs out. Each input set also runs handed each listed record eight times, with each input eight times as long, and with each text the store hands back eight times as long. The record keeps each run's fuel, records and bytes, from which the build works out the binding's costs |
| determinism | Two runs on one request give identical bytes |
| cases | Every run gives the outcome its case or input set expects |
| identity | The record names the component by digest, a planted component differs from it, and the effect component is the one the platform binds |

A planted defect, such as a component that loops forever, runs beside the real one, and the checks must
catch it.

## 6. What it owns, and what it never does

**It owns:**

- **the host:** loading, linking and running a component under fuel;
- **the component checks**, and `run-cases`, which runs every run case of a domain end to end. A
  case that names `delivers` also checks the runs its own events start. `run-scenario` replays a
  domain's scenario, counts the runs the scheduler starts, and lets time pass in a step that names
  `time`. `run-federation-scenario` replays a federation's scenario across its members in one
  process: it opens each member's release once, by the seal the manifest pins, and after each step
  relays and delivers until nothing more crosses;
- **the runtime:** the plan check, dispatch, rules, routing, reconciliation and the execution record;
- **the listener** (`crates/runtime/src/listener.rs`): after each request, the platform scheduler
  delivers the domain's events to the operations whose ingress listens for them. A standing policy,
  a row of the domain's constitution, authorizes each such run. Each delivery commits the run's
  records, its log entry, its delivery record and its cursor together. A repeat drops by its delivery
  key, and a run that stops at the platform's bound parks its event, holding the later events about
  the same record. A join takes its event only while the carried record stands in a state its
  `when` lists, and any other state settles the delivery as `not_taken`, with no run. The scheduler
  is the only part that reads the clock. After each request it raises each time event that has come
  due, in a trail entry of its own, and the listener delivers it to the deadline path that waits for
  it. A time event whose record has moved on settles as `not_taken`. The `deliver` binary delivers
  on demand, takes the time with `--now`, and is the operator's way to release a parked event;
- **the relay:** the `relay` binary carries events between the members of a federation. It reads
  the manifest only from its sealed, accepted snapshot. For each subscription it copies each event
  the publisher's trail holds into the subscriber's trail, in an entry of its own, and skips one
  the trail holds already. The subscriber's listener reaches it through a member event path, and
  the subscriber's own constitution authorizes the run;
- **the service request:** a workflow names the requests it makes, each under another member's
  service contract (`DBSC`). When its run ends in the outcome a request names, the run's commit
  writes the request into the caller's trail: the request identity, the record it is about, and
  the fields it takes. A field taken as `reference` holds a keyed hash of the record's identity and
  the provider's name, under the caller's secret. For each request the manifest permits, the relay
  copies the request into the provider's trail without the record, names the caller as its sender,
  and refuses a request that comes again under its identity with other content. The provider's
  listener takes it through a `service` path, once, and the provider's commit writes the reply:
  the outcome and only the fields the contract's reply gives. The relay carries the reply back, and
  the caller's listener takes it through a `reply` path, with the record the request was about as
  its input. A reply path's join holds that record to the waiting state, so a late reply changes
  nothing;
- **the interactive request:** a workflow step that names `ask` calls another member's interactive
  service at once, through the `Asker` its `Places` holds. `asker` lets a caller ask only what a
  permit names, and `answer` runs the provider's service path under the provider's own
  constitution. The step ends in the reply's outcome, or in `no_reply` when no asker, permit or
  timely reply exists. The reply's fields reach the later steps of the run, and never the public
  response, the trail or the evidence (D123);
- **the web interface:** one server for every domain release it is given, on this host only (D122).
  It changes no store: it refuses to start on a store that activation has not brought in line with
  its release (decision 7). It routes each request to the domain whose operation it names.
  A person signs in by name. Their page offers each operation whose authorization admits that name,
  as a form with one typed control per declared entry, and shows the egress's message and public
  response. A name that may list a domain's records reads its views. The server holds no code for
  any one domain, and the runtime still judges every request.

The HTTP boundary keeps presentation separate from execution. In `crates/http/src`,
`pages.rs` resolves the caller for the selected service, checks access and dispatches
explicit requests. The `web/` module renders the directory, forms, public results and
permitted views with shared HTML and CSS. It has no store or host access. Filtering a
returned table never replays a workflow. The optional guide is operator-supplied plain
text. Domain-specific guidance stays with its scenario. The guide cannot grant access,
add operations, change defaults or prescribe workflow transitions.

**It never:**

- **holds content.** Every rule, workflow and binding comes from the sealed snapshot.
- **loads a component from outside the snapshot.** It loads each component from its component leaf, and
  checks it against the digest its binding names.
- **lets a component touch the world directly.** Only the platform's effect component writes.
- **runs without a record.** A refusal, a closure failure and a success each write one. A run an
  event started names that event as its `cause`.
- **lets an event authorize a run.** Only the standing policy its event path names does.
- **answers another site.** The web edge refuses a request whose `Host` or `Origin` names anything
  but itself.

## 7. Try it: run Collatz

Seal and build everything with the regression first (`pgc-ri2-conformance/conform.sh --clean`). Then
run every run case, and serve the web edge:

```sh
W=~/protocol-governed-computing-ri2
B=$W/snapshots/$(basename $(dirname $(grep -l '"proposal":"COLLATZ_CONJECTURE_BINDING"' $W/snapshots/*/root.json)))
X=$W/pgc-ri2-execution/target/release
D=$W/pgc-ri2-domains/collatz_conjecture
K=$D/implementation/work_out_the_sequence
$X/run-cases $B $D/verification/RUN_CASES_COLLATZ_CONJECTURE.json --evidence $W/evidence --fuel 100000000 \
  --planted $K/PLANTED_LOOP_DETECTED.json $K/target/planted_loop/wasm32-unknown-unknown/release/collatz_work_out_the_sequence.wasm | tail -2
$X/serve $B --data $W/state --evidence $W/evidence --fuel 100000000
```

Open `http://127.0.0.1:7879/`, give the name `collatz user` and a start number, and run it. The page
shows the outcome, the path the run took through each declared step, and the sequence as a chart.

### What just happened

Every run case ran end to end on fresh state, and each wrote an execution record. One case runs a
planted component whose sequence returns to a number it has already seen, and passes only when the run
answers `Loop detected.` The web page ran
the same runtime on the same snapshot: the browser and the case file reach the system through one
door. Try the name `someone else`, and the ingress refuses it by its own rule, with a record.

## 8. Layout

```
crates/
    host/        crate pgc-ri2-host: load, link and run a component under fuel
    mail/        crate pgc-ri2-mail: IMAP and SMTP over TLS, and a stand-in mail server
    runtime/     crate pgc-ri2-runtime, binary run: one request through the plan, and each delivery after it
                 binary deliver: the listener on demand at a given time, a parked event's release, a repeat delivery
                 binary relay: each event a federation's manifest subscribes, into the subscriber's trail
                 binary ready: readiness at a release, which checks and reports, and READ_RECORD_TYPE
                 binary activate: activation at a release, at the store revision the operator approved
    checks/      binary check-component: the six checks
                 binary run-cases: every run case, end to end
                 binary check-store: the platform's store component, end to end
                 binary stand-in: a stand-in mail server, for an offline run
    http/        binary serve: the web interface on 127.0.0.1
```

## 9. Rules this repo enforces

1. **The runtime reads only the sealed plan**, and checks it before running anything.
2. **A binding names a component only from a passing check record**, and the runtime loads it by digest.
3. **Every component runs in a fresh instance, under fuel.**
4. **A side effect reaches the world only through the platform's effect component.**
5. **A request carries exactly the inputs its intent declares.**
6. **A run that cannot go on stops with a closure failure**, and never guesses.
7. **Every run writes a record**, and every record fits the shape the platform defines.
8. **The web edge listens on this host, and answers only its own pages.**

## 10. How to know it works

```sh
cargo test
cd ~/protocol-governed-computing-ri2 && bash pgc-ri2-conformance/conform.sh
```

The unit tests plant broken plans that the runtime must refuse. The regression builds each
component, runs its checks with its planted defect, runs every run case end to end, checks every
execution record against the shape the platform defines, and drives the web edge, including a
request from a foreign `Origin` it must refuse.

## 11. Where the architecture is explained

- `pgc-ri2-transformation/design/DESIGN.md`: the determination contract
  (Part III), closure at execution (§12), and the implementation set.
- `pgc-ri2-snapshot/SPECIFICATION.md`: the canonical JSON every request, reply and record uses.
- `pgc-ri2-transformation/doc/RUNBOOK.md`, sections 7 and 9e: building, checking and running components.
