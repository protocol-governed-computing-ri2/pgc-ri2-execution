# pgc-ri2-execution

**RI-2 — the machine that runs a sealed snapshot** (binaries: `run`, `ready`, `activate`, `deliver`,
`relay`, `roles`, `serve`, and the checks).

Checks each component against its declaration before a binding may name it, runs each request
through a sealed snapshot's execution plan, and writes a record of every run. Machine builders work
here. [ARCHITECTURE.md](ARCHITECTURE.md) describes what this repository owns.

> This repository holds no content. Component source lives beside its owner, in `pgc-ri2-platforms`
> and `pgc-ri2-conformance`, and every rule comes from the sealed snapshot.

```
component.wasm → check-component → check record → generator writes the binding → construction seals it
sealed snapshot + request → run · serve → outcome + execution record
```

## Crates

| Crate | Holds |
|---|---|
| `crates/host` | Loads a core WebAssembly module, checks its imports, and runs it in `wasmi` under fuel |
| `crates/mail` | Reads a mailbox over IMAP and sends over SMTP, both under TLS, and serves a stand-in mail server for run cases |
| `crates/checks` | `check-component`, the six checks of one component. `run-cases`, `run-state-cases`, `run-scenario` and `run-federation-scenario`, which run a domain's or a federation's cases end to end |
| `crates/runtime` | `run`: one request through the execution plan, dispatched by integer address. `ready`: readiness at a release, which checks and reports and changes nothing. `activate`: activation at a release, which brings each store in line at the revision the operator approved. `deliver`: the listener on demand, and the release of a parked delivery. `relay`: what a manifest permits, between members. `roles`: assign, revoke and list role holdings |
| `crates/http` | `serve`: the system's web interface on 127.0.0.1, for every domain release it is given |

## Build

```sh
cargo build --release
cargo test
```

## Use

```sh
X=target/release
$X/check-component <snapshot> <workflow> <capability> <component.wasm> <run_cases.json> --fuel <n> --evidence <dir>
$X/run-cases <snapshot> <run_cases.json> --evidence <dir> --fuel <n>
$X/run <snapshot> <operation> (--caller "<name>" | --signed-in <address>) [--role <role>] --data <dir> --evidence <dir> --fuel <n> <input>=<value>...
$X/serve <snapshot>... --data <dir> --evidence <dir> --fuel <n> [--port <n>] [--guide <text file>]
```

`--signed-in` runs the request for the person who signed in with that address, found the same way
the web interface finds them.

The optional `--guide` file supplies public instructions, one step per line.
Every visitor can read it, including before sign-in. Use only public text.
The renderer escapes the steps and never interprets them as commands or rules.

`run`, `deliver` and `serve` also take `--federation <manifest snapshot>`. The runtime builds the
asker from that sealed manifest. It refuses a caller release the manifest does not pin, and opens
each provider from the manifest's own store by its seal. Without `--federation`, every ask step ends
in `no_reply`.

Every binary takes `--trust <public key file>`. A node runs a snapshot whose profile asks for a
signed manifest only when the operator's signature holds under that key (`SPECIFICATION.md` §5 in
`pgc-ri2-snapshot`).

Runbook sections 7 and 9f give each command in full, with the planted-defect and platform options.

## What it reads, and what it produces

| Reads | From |
|---|---|
| The execution plan and addresses | The sealed snapshot |
| Each component | The snapshot's component leaf, checked against the digest its binding names |

| Produces | Where |
|---|---|
| A check record per component check, and one `run_cases` record per `run-cases` | `evidence/<digest>.json` |
| An execution record per run, including every refusal and closure failure | `evidence/<digest>.json` |
| What a run keeps: each domain's databases and views, the effect journal, the debug log, and each domain's bound places | `data/` |

## Dependencies

| Crate | For |
|---|---|
| `wasmi` | Runs core WebAssembly modules deterministically, and stops each run when its fuel runs out |
| `pgc-ri2-snapshot-format` | Reads a sealed snapshot, and writes canonical records |
| `pgc-ri2-conditions` | Evaluates a domain's rules |
| `rustls`, `webpki-roots` | TLS to a mail server, and the roots that check its certificate |

The web edge uses the standard library's TCP listener.

## Licence

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
