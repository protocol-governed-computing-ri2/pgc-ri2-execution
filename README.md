# pgc-ri2-execution

The RI-2 machine that runs components and sealed snapshots. Machine builders work here.

It is a Cargo workspace. `crates/host` loads a core WebAssembly module, checks its imports, and
runs it in the `wasmi` interpreter with fuel metering (D22). `crates/checks` runs the component
checks: each component against its contract and its domain's run cases. It writes a record named
by its digest. A runtime binding names a component only from a passing record, and construction
never reads the record (D20, AI-15).

`crates/runtime` runs a request through a sealed snapshot's execution plan, dispatching by integer
address (D21, D25). It checks the plan's structure when it opens the snapshot, and its unit tests
plant broken plans (`cargo test`). Every run writes an execution record, also a refusal and a run
that stops with a closure failure (D27). `run-cases` in `crates/checks` runs every run case end to
end and writes one `run_cases` record. `crates/http` serves a web page on 127.0.0.1 that runs each
operation through the runtime, and answers only its own pages.

Component source lives beside its owner, in `pgc-ri2-domains` and `pgc-ri2-platforms`. This
repository holds no content. The runbook in `.github` gives every command.
