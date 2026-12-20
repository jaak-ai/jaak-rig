# JAAK Rig

Reusable Rust libraries for bounded, audited agents. The reference application
uses one executable and two independent folders of synthetic data. All crates
have Cargo registry publication disabled. The workspace targets Unix and uses
Rig 0.47.2. It was tested with Rust 1.100.1 on macOS.

## Run a task

[Manual en español](docs/Manual.md) · [Offline HTML](docs/Manual.html) · [Releases](https://github.com/jaak-ai/jaak-rig/releases)

Start with the [observer](examples/observer) or [triage](examples/triage) profile.
Both run offline on synthetic snapshots. The [code review lab](labs/review)
passes a mock model to Rig and validates the result. Applications supply their
own authorized model in Rust. Profile text cannot grant tools.

For a single task, build both executables on a prepared Apple Silicon Mac
with `sh job/build.sh macos-arm64`. Set `OUT` to the printed output directory.

```sh
sh job/check.sh "$OUT/agent-demo" "$OUT/agent-once"
RESULTS=$(mktemp -d)
JOB_ID=demo-1 PROFILE=observer "$OUT/agent-once" "$OUT/agent-demo" examples examples/fixtures "$RESULTS"
cat "$RESULTS/demo-1/response.json"
```

The child exits after one response. Keep the results volume outside the
container. The [Kubernetes Job](job/job.yaml) requests cleanup after completion
and needs an existing results claim and a preloaded image. The Linux amd64,
Docker and Intel Mac build paths are provided as unverified recipes.
No application deployment is included.

## Library boundaries

| Package | Responsibility |
| --- | --- |
| `jaak-rig-audit` | Append-only JSON lines, file lock, sequence and hash-chain checks, durable writes, recovery and test sinks. |
| `jaak-rig-core` | Versioned profiles, checked instructions, tool grants, call budgets, redaction and bounded local Markdown lookup. |
| `jaak-rig-connectors` | Observation data types, scoped query planning, snapshot reader and injectable read-only adapters for Prometheus, Loki and Tempo. |
| `jaak-rig-runtime` | Synchronous one-turn Rig runner accepting a caller-built model and an audit sink. |
| `jaak-rig-examples` | Reference alert ingestion, workflow selection, evidence policy, recovery, local decision inbox and CLI. |

Use a library by its package name and a local Cargo path to its folder.
The runtime takes a Rig completion model and a fully assembled system prompt.
The host validates the profile, checks connector enablement and tool budgets,
builds the prompt, validates the response and records the accepted result.
The runtime records only the three Rig lifecycle events. Use non-sensitive
audit keys and verified document hashes. Keep profiles and journals under
trusted administration. A document hash detects drift relative to a trusted
manifest. It does not authenticate the manifest itself.

## Offline verification

Use an installed Rust toolchain and a populated Cargo cache. The HTTP test
binds an ephemeral loopback port. No live monitoring service or model is needed.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-features --all-targets --locked --offline -- -D warnings
cargo test --workspace --all-features --locked --offline
cargo build --bin agent-demo --locked --offline
```

From the workspace root, with Cargo's default target directory, run both
profiles on the same fictional warning and the same snapshot.

```sh
out=$(mktemp -d)
for agent in triage observer; do
  target/debug/agent-demo run \
    --profile "examples/$agent" \
    --input examples/fixtures/alert.json \
    --snapshot examples/fixtures/observations.json \
    --journal "$out/$agent.journal"
  target/debug/agent-demo inbox --journal "$out/$agent.journal"
done
```

Triage returns `important` and queues one local recommendation. The observer
reports `attention` with two restarts and an empty inbox. Each run records
a separate verified chain. Reusing a journal across profiles is rejected.
The local file command trusts the operator. The `serve` command binds only
loopback and requires a test bearer supplied by the caller in
`RIG_DEMO_TEST_BEARER`. No credentials are bundled.

## Defining a profile

Copy an example folder. Give it a distinct identity, version and journal.
Edit `SOUL.md` and `AGENTS.md` and update the SHA-256 of the exact bytes of
each in `profile.json`. The first line of `AGENTS.md` selects a compiled task.

- `<!-- agent {"task":"triage","review_warnings":true} -->` requests review of otherwise dismissible firing warnings.
- `<!-- agent {"task":"observe","metrics":["restarts"]} -->` requests a measurement report.

The examples pass both documents to Rig. The offline transport uses deterministic
rules and the structured header. It cannot interpret arbitrary prose.
The optional `proxy` feature exercises the wire format with an injected recording
client and a reserved invalid host. The CLI has no remote inference mode.

`connectors` enables known readers. `tools` grants read access and limits calls.
The example requires both checks. A missing connector or grant produces skipped
evidence. Local `notes/`, `obsidian/` and `context/` are untrusted background
and cannot grant tools or change policies. Obsidian support reads Markdown
files only. New task types, new tool implementations and new connector names
require Rust changes. Keep policy checks at the host boundary when integrating
another application. See `examples/tests/cli.rs` and `examples/tests/workflows.rs`.

## Operational limits

The reference inbox has no external sender, consumer or retention service.
The journal is local and needs a trusted directory and a retention policy.
A hash chain alone cannot detect replacement of the entire file by an attacker
with write access. Live data transports, model routing, deployment configuration
and production credentials are outside this workspace.
