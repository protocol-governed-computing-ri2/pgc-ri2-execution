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
3. **The request.** Every input the intent declares is present, and no other.
4. **The account and the records.** The caller's name finds their account, and each record the request
   names belongs to it.
5. **The separations.** The constitution may keep a role's holder from acting on their own record.
6. **The rules.** A check step evaluates the constitution's rules in the condition language.
7. **The guard.** A state operation tests its guard before it answers anything about the record.

**Each step then routes one outcome,** to a later step or to the end of the run. A run that cannot go on
stops with a closure failure, never a guess. Examples are a trap, a component out of fuel, and an
outcome or an output its contract does not give.

**The runtime writes one record for every run,** and a refusal's record is as full as a success's.

## 4. State: the eight state operations

**Only the platform's state operations read and change records** (D104). No component reaches a record,
and the host offers no import that does. The record store lives in `crates/runtime/src/records.rs`.

- **Each subdomain has a SQLite database of its own,** `data/<domain>/<subdomain>.db`. It holds the
  records, the trail, the commit sequence and the request bindings. `domain.db` holds the record types,
  the role holdings and the domain's own trail (D157).
- **A run commits everything or nothing,** in its subdomain's database. Its records, its event, its
  delivery record and its outcome go together.
- **A run makes only the changes its intent declares.** The store checks every required field, unique
  value and link before it commits.
- **A commit checks what the run relied on.** When another run changed any of it, the run decides again,
  up to three attempts (design 3b §7.1).
- **The store opens only as its last commit left it.** Each commit records the digest of its database, so
  a store changed outside the runtime never runs.
- **A request identity makes a repeat safe.** A repeat finds the first outcome for 30 days, and the
  runtime refuses it after that.
- **Readiness and activation are separate.** `ready` reports what a release needs of a store and changes
  nothing. `activate` makes the safe changes at the revision the operator approved.

People read the views beside the databases, such as `data/web_contacts/contacts.json`. The database stays
the truth.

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

The condition evaluator is a fourth door. It realizes every check, and no component imports it.

**An outside change can end uncertain.** The runtime reconciles each note that has no receipt at the next
start: it looks for the sent message, or reads the mark. When nobody can confirm the change, the run ends
in the uncertain outcome its side effect declares.

**The runtime holds each answer to its contract** before any route takes it (EX-17).

**An outside system is a local file or a mail server.** The runtime opens a mailbox from its secrets file,
`data/<domain>/<place>.secrets`.

## 6. Delivery, federation and time

- **The listener** takes each new event, request and reply to the paths that wait for it. Each delivery
  commits with its run, so a repeat takes effect once. A delivery that keeps failing parks, holds the later
  ones about its record, and waits for the operator.
- **The scheduler** alone reads the clock. It raises a deadline once, when a record has stood in a state
  for its declared time.
- **The relay** carries events, requests and replies between the members of a federation, as the sealed
  manifest permits. A request carries the caller's own reference for its record, never the record's
  identity.
- **An interactive request** asks another member inside a run. The answer reaches the later steps of that
  run, and no trail, response or record keeps it (D123).
- **The asker comes from the sealed manifest.** The runtime refuses a release the manifest does not pin.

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
signs in by opening a link mailed to their address. The page offers each operation they may start, says
which role acted, and shows the egress's message. An owner assigns and revokes roles on a page of its own
(D154). The server draws every page from the declarations, and the runtime judges every request.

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
                 run-federation-scenario, stand-in
    http/        serve      the web interface on 127.0.0.1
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

- `pgc-ri2-transformation/design/3b_design_state_operations_and_records.md`: records, commits and retries.
- `pgc-ri2-transformation/design/3c_design_events.md` and `3d_design_transports.md`: delivery, grants and
  waits.
- `pgc-ri2-transformation/design/DESIGN.md`: the determination contract (Part III).
- `pgc-ri2-snapshot/SPECIFICATION.md`: the canonical JSON every request, reply and record uses.
- `pgc-ri2-transformation/doc/RUNBOOK.md`, sections 7 and 9f: every command.
