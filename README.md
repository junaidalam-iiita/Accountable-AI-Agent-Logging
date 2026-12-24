# Accountable-AI-Agent-Logging

Artifact of the paper **"Accountable Logging of AI Agent Actions via Counterparty-Held Log Promises"** by Junaid Alam and Soumyadev Maity.

## 🗂️ Table of Contents

- 🎯 [Objective of the Project](#-objective-of-the-project)
  - 🛡️ [The Problem: Agents Can Erase Their Own Actions](#️-the-problem-agents-can-erase-their-own-actions)
  - 🧠 [Brief Background](#-brief-background)
  - 💡 [Our Proposed Idea](#-our-proposed-idea)
  - ⚖️ [The Nine Blame Cases](#️-the-nine-blame-cases)
  - 🧪 [What We Have Implemented](#-what-we-have-implemented)
- 🏷️ [Names Used in the Code](#️-names-used-in-the-code)
- 📁 [Project Structure](#-project-structure)
- ⚙️ [Prerequisite](#️-prerequisite)
- 🚀 [How to Use this Repository](#-how-to-use-this-repository)
  - 🧱 [Build and Run the Tests](#-build-and-run-the-tests)
  - 🔏 [Run the ProVerif Models](#-run-the-proverif-models)
  - 🧮 [Run Individual Experiments](#-run-individual-experiments)
  - 🌐 [Run the MCP Gateway Experiments](#-run-the-mcp-gateway-experiments)
  - 🔁 [Reproduce All Results of the Paper](#-reproduce-all-results-of-the-paper)
- 📊 [Where Each Result of the Paper Comes From](#-where-each-result-of-the-paper-comes-from)
- 📌 [Release Corresponding to the Paper](#-release-corresponding-to-the-paper)
- 🧾 [Reproducibility Environment](#-reproducibility-environment)
- ⚠️ [Differences Between the Prototype and the Paper](#️-differences-between-the-prototype-and-the-paper)
- 🔮 [Possible Future Extensions of this Work](#-possible-future-extensions-of-this-work)
- 📚 [References](#-references)
- 📜 [License](#-license)
- 📬 [Contact](#-contact)
- 🙌 [Credits](#-credits)

## 🎯 Objective of the Project

Prototype implementation and evaluation of an accountable log for the actions of AI agents. The log stays complete even when the agents, their platform and the log server are all untrusted: a log server that omits, reorders, overwrites or censors an action is convicted by evidence that anyone can check.

### 🛡️ The Problem: Agents Can Erase Their Own Actions

[🔝 Back to Top](#accountable-ai-agent-logging)

- AI agents call tools, make payments and start sub-agents on behalf of a person or an organization (the **principal**)
- Their actions are usually logged by the agent itself, or by infrastructure the agent can influence (its harness, its platform)
- A compromised agent or platform can therefore simply leave an executed action out of the log; recent work shows that coding agents do delete their own traces
- Regulation such as the EU AI Act (Articles 12 and 19) requires high-risk AI systems to log events, but does not say how to protect a log against omission
- Hash chains and signatures make a log **tamper-evident**, but they do not make it **complete**: a record that was never written leaves no trace

### 🧠 Brief Background

[🔝 Back to Top](#accountable-ai-agent-logging)

- **Transparency logs** (Certificate Transparency, Sigstore Rekor) keep an append-only Merkle tree; the log server signs **checkpoints** (tree heads), and **consistency proofs** show that a later tree extends an earlier one
- **Cosigning committees** (the "witnesses" of transparency logs) countersign checkpoints, so that a log server cannot show different trees to different readers
- **Signed promises**: in Certificate Transparency, a log returns a signed certificate timestamp (SCT), a promise to include the certificate within a maximum merge delay
- **Forward-secure aggregate signatures**: each signer's key evolves every epoch and old keys are erased, so a key stolen later cannot sign for the past; signatures of one epoch aggregate into one (we use BLS signatures on BLS12-381, with hash-chain epoch keys, called HC-BLS)
- **Accountability** (in the sense of Küsters, Truderung and Vogt): when a guarantee fails, a judge identifies at least one misbehaving party and never blames an honest one

### 💡 Our Proposed Idea

[🔝 Back to Top](#accountable-ai-agent-logging)

The party that must hold the log's commitment is the one that **executes** the action, not the agent and not the log. We call it the **executor**: a tool server, an MCP gateway, a payment provider, or any service that carries out an agent's request. We assume the executor is honest and cannot be bypassed; everything else may be corrupt.

<p align="center">
  <img src="./Documentation/architecture.png" alt="Architecture and trust boundaries" style="border:1px solid #ccc; padding:5px;" width="800"/>
</p>

- **Who is trusted?** The executors (green). The agents and their platform (red) are untrusted from the first action. The log server and the committee (grey) are untrusted but accountable.
- **Step 1, statement:** the agent signs a statement $(m, \sigma)$ naming the tool, a commitment to the arguments, its parent actions and its delegation
- **Step 2, acceptance and promise:** the executor checks the statement and the delegation chain (scope and argument caveats), countersigns it and submits it to the log server, which answers with a **promise** $\pi_1$ naming the position of the record in the log, or with a signed refusal
- **Step 3, execution and receipt:** the executor executes **only after** verifying $\pi_1$, then logs a **receipt** binding the result, for which it obtains a second promise $\pi_2$
- **Checkpoints:** at the end of every epoch the log server seals a checkpoint, and a committee of $N = 7$ members cosigns it with threshold $k = 5$
- **Audit and Blame:** an auditor replays the cosigned log; the **Blame** algorithm turns any inconsistency into a conviction of a named party
- **Result:** every statement that an honest executor acted on appears in the log, and so does its result once the log has promised it, or the log server is convicted (**witnessed completeness**). The paper also proves that, in the asynchronous model and when parties other than the executor sequence the log, the executor must hold such a commitment before acting.

The guarantee is **accountability**, not availability or prevention: a corrupt log server can stop the system, but it cannot hide an executed action without being convicted.

### ⚖️ The Nine Blame Cases

[🔝 Back to Top](#accountable-ai-agent-logging)

| Case | Name | Evidence | Convicted party |
|---|---|---|---|
| 1 | Omission | A promise for position *pos*, and a cosigned checkpoint showing another record (or none) there | Log server |
| 2 | Equivocation | Two checkpoints of the same epoch signed by the log server | Log server |
| 3 | Counter reuse | Two statements of one agent with the same counter | Agent |
| 4 | Split view | Two cosigned checkpoints of the same epoch | Committee members that signed both |
| 5 | Invalid record | A log prefix that matches signed checkpoints but fails a hard audit check | Log server |
| 6 | Double receipt | Two different receipts by one executor for one statement | Executor |
| 7 | Missed seal | A promise for epoch *t* and missed-seal statements from *k* members, each signed because the member held no checkpoint of *t* with *k* cosignatures by the end of epoch *t*+1 | Log server |
| 8 | Caveat breach | An executor's acceptance of arguments that the delegation's caveats forbid | Executor |
| 9 | Censorship | Timeout statements from *k* members that relayed one statement | Log server |

Cases 7 and 9 rely on a delay bound $\Delta$; under it, an honest log server is never convicted, and an unavailable one is convicted as if it had misbehaved.

### 🧪 What We Have Implemented

[🔝 Back to Top](#accountable-ai-agent-logging)

- A **Rust library** with every role: agent, executor, log server, committee, auditor and the Blame judge
  - HC-BLS forward-secure aggregate signatures (BLS12-381, `blst`), plus two variants of the same protocol with Ed25519 (`ed25519-dalek`) and ML-DSA (`ml-dsa`) epoch keys
  - RFC 6962 / RFC 9162 Merkle trees with inclusion and consistency proofs
  - Capability-style delegation with scopes and argument caveats, and sub-agents certified by KEY records
- **Experiment drivers** for microbenchmarks, scaling, replay of the AgentDojo corpus, attacks, faults, throughput, network latency and detection
- An **MCP gateway** (streamable HTTP) that acts as an executor in front of real AgentDojo tools, with baselines: a plain gateway, a gateway that waits for a Rekor-v1-style transparency-log entry, Tracekit and Sello, plus a live run in which a local open-weight model chooses every call
- The **committee relay** for censorship (Blame case 9), run end to end in the gateway
- **Symbolic proofs** in ProVerif for the action ordering and for Blame cases 1 to 4, 6 and 8, each with a sanity variant that must fail
- **Testing beyond scripted attacks**: 63 tests (including a selective-delivery attack on sealing and a framing attempt through a published key chain), randomized adversarial tests and a mutation check
- All **raw measurements** behind the paper, with the recorded environment

Out of scope: multi-host deployment, a real Rekor or Tessera instance as a baseline, and the replicated sequencer, which the paper describes but this prototype does not implement. Some protocol rules of the paper are simulated rather than enforced by the roles' own code; see [Differences Between the Prototype and the Paper](#️-differences-between-the-prototype-and-the-paper).

## 🏷️ Names Used in the Code

[🔝 Back to Top](#accountable-ai-agent-logging)

The code keeps the names of its development version. When reading it next to the paper:

| In the paper | In the code |
|---|---|
| the scheme | crate `wdal`, binary `wdal_service`, files `wdal_*` |
| executor | `witness` (for example `witness_main`, `W1`) |
| committee member | `member` |
| promise $\pi_1$, $\pi_2$ | `Promise` (`src/proto.rs`) |
| Ed25519 variant | baseline B4 in `src/baselines.rs`; roles `edlog` and `edwitness` of `wdal_service` |
| ML-DSA variant | module `baselines::mldsa` in `src/baselines.rs` |
| baselines B1 to B3 | `src/baselines.rs` |

## 📁 Project Structure

[🔝 Back to Top](#accountable-ai-agent-logging)

```
Accountable-AI-Agent-Logging/
├── src/                      # The Rust library: every protocol role
│   ├── lib.rs                  # Crate root, signature domain-separation tags
│   ├── proto.rs                # Records, statements, receipts, delegations, promises, checkpoints
│   ├── keys.rs                 # Hash-chain epoch keys (HC-BLS) with a Merkle commitment to all epoch keys
│   ├── merkle.rs               # RFC 6962 / RFC 9162 Merkle trees: inclusion and consistency proofs
│   ├── log.rs                  # Log server and checkpoint committee
│   ├── audit.rs                # Auditor: per-epoch verification of records and aggregate signatures
│   ├── blame.rs                # Blame: the nine cases of publicly verifiable evidence
│   ├── sim.rs                  # Deployment driver: principals, agents, executors, log server, committee
│   ├── baselines.rs            # Baselines B1 to B4 used in the evaluation
│   ├── stats.rs                # Timing helpers (median, interquartile range)
│   └── bin/                    # One experiment per binary
│       ├── micro.rs              # Cost per operation and per role; registration and cosigning costs
│       ├── scaling.rs            # Auditor cost and storage against log size and number of signers
│       ├── replay.rs             # Replay of real AgentDojo traces; epoch-length ablation
│       ├── replay_all.rs         # The whole AgentDojo corpus as concurrent tenants
│       ├── attacks.rs            # Attack scenarios: evidence produced, its size and time to check it
│       ├── advlog.rs             # Randomized malicious log server over the corpus
│       ├── faults.rs             # Crash injection and refusal flooding
│       ├── throughput.rs         # Log-server throughput, single and batched verification
│       ├── network.rs            # Executor latency over an emulated network
│       ├── sealcost.rs           # Cost of the consistency proof at the log sizes reached
│       ├── delegation.rs         # Cost of delegation chains of growing depth
│       ├── detect.rs             # Detection and provenance on the AgentDojo injection runs
│       └── wdal_service.rs       # Agent, executor, log server and committee member as separate processes
├── tests/
│   ├── protocol.rs             # 50 protocol tests: honest audits, every finding, rejection and Blame case
│   ├── fuzz.rs                 # Randomized adversarial tests (honest runs, tampering, misbehaving log server)
│   └── frame.rs                # Non-frameability on malformed evidence
├── gateway/                  # MCP gateway experiments (Python)
│   ├── wdal_mcp_gateway.py     # The executor as an MCP gateway over streamable HTTP
│   ├── gateway_bench.py        # Replays recorded AgentDojo tool calls through the gateway
│   ├── ext_baselines.py        # Tracekit and Sello on the same calls
│   ├── live_agent.py           # A local open-weight model drives the gateway, with two sub-agents
│   ├── live_eval.py            # Live runs over AgentDojo tasks
│   ├── run_gateway.sh          # Plain gateway, our gateway, transparency-log baseline, load and outage
│   ├── run_gateway_ed.sh       # Like-for-like comparison on identical Ed25519 signatures
│   ├── run_relay.sh            # Committee relay and Blame case 9, end to end
│   └── run_live.sh             # Live model runs
├── proverif/                 # Symbolic models (ProVerif 2.05)
│   ├── wdal_order.pv           # Execution only after a verified promise; uniqueness of the checked view
│   ├── wdal_fair.pv            # Blame case 1 never convicts an honest log server
│   ├── wdal_blame.pv           # Fairness of Blame cases 1, 2 and 3
│   ├── wdal_blame2.pv          # Fairness of Blame cases 4, 6 and 8
│   ├── sanity_*.pv             # Variants with a deliberate flaw, which must fail
│   └── run.sh                  # Runs all models and prints the results
├── scripts/                  # Experiment runners and analyses
│   ├── run_all.sh              # Core experiments, pinned to one core (about 100 minutes)
│   ├── run_gateway_and_network.sh   # Gateway, external baselines, network and attacks
│   ├── run_forensics_and_attacks.sh # Ground truth, detection, randomized attacks, ProVerif
│   ├── run_independent_attacks.sh   # Attacks outside the enumerated list, epoch boundaries, significance
│   ├── run_additional_experiments.sh # Like-for-like gateways, provenance policies, delay bound,
│   │                                 # executor storage, fuzz and mutation tests, ProVerif, relay
│   ├── run_faults.sh           # Censorship timeouts, crash and restart, refusal flooding
│   ├── run_scaling.sh          # Throughput on 8 to 32 cores
│   ├── run_all_resume.sh       # Resumes run_all.sh after an interruption
│   ├── mutation_check.py       # 14 hand-written mutants of Audit, Blame and the log server
│   ├── ablation.py, cross_tenant.py, delta_sweep.py, epoch_boundary.py, live_harm.py,
│   ├── partial_mediation.py, provenance_policies.py, significance.py, significance_ed.py,
│   ├── witness_storage.py      # Analyses over existing results (seconds each)
│   ├── make_dag.py             # Record-DAG figure of the multi-agent gateway scenario
│   └── make_numbers.py         # Writes every number of the paper from results/ (needs the LaTeX sources)
├── workloads/
│   ├── extract.py              # Derives workloads from AgentDojo traces (hashes and statistics only)
│   ├── extract_forensics.py    # Ground truth for the detection and provenance experiments
│   └── out/                    # The derived workloads used in the paper, and the AgentDojo commit
├── results/                  # Raw measurements behind every number in the paper
│   ├── env/environment.txt     # Machine, compiler and library versions of the measured run
│   └── logs/                   # Logs of that run
├── Documentation/
│   └── architecture.png        # Architecture and trust boundaries (Fig. 1 of the paper)
├── Cargo.toml, Cargo.lock    # Rust package and pinned dependency versions
├── Dockerfile                # Pinned toolchain, Python packages, AgentDojo commit and ProVerif
├── CITATION.cff            # Citation metadata (GitHub shows a "Cite this repository" button)
├── NOTICE                  # Copyright and third-party notice
├── LICENSE
└── README.md
```

## ⚙️ Prerequisite

[🔝 Back to Top](#accountable-ai-agent-logging)

- UNIX OS (tested on Linux)
- Rust 1.97 or later, with Cargo [Click here](https://www.rust-lang.org/tools/install)
- Python 3, for the gateway and the analysis scripts
- For the gateway experiments: AgentDojo at commit `089ed468cf3ed0322acc66b0211f26d9d90dbf60` [Click here](https://github.com/ethz-spylab/agentdojo), and the Python packages `mcp==1.30.0 scipy==1.18.1 httpx==0.29.0 uvicorn==0.54.0 starlette==1.7.0 pydantic==2.13.5`
- For the symbolic proofs: ProVerif 2.05 [Click here](https://bblanche.gitlabpages.inria.fr/proverif/)
- Optional: Docker, to get all of the above in one image

```
docker build -t agent-audit .
docker run --rm -it agent-audit
```

## 🚀 How to Use this Repository

All commands run from the repository root.

### 🧱 Build and Run the Tests

[🔝 Back to Top](#accountable-ai-agent-logging)

```
cargo build --release
cargo test --release
```

The tests take about a minute. The end of the output should read:

```bash
  Running unittests src/lib.rs
test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
  Running tests/frame.rs
test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
  Running tests/fuzz.rs
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
  Running tests/protocol.rs
test result: ok. 50 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

- `tests/protocol.rs` covers honest audits, every audit finding, every rejection and every Blame case, all arrival orders of parallel calls, delegation and caveats, sub-agents, key rotation and the committee relay
- `tests/fuzz.rs` builds random deployments and checks that honest runs give no finding and no blame, that a third party's tampering is rejected and frames nobody, and that a misbehaving log server is convicted. Set `WDAL_FUZZ_ITERS` to change the number of deployments (default 60; the paper uses 500)
- `tests/frame.rs` checks that malformed evidence never blames an honest party
- The mutation check, `python3 scripts/mutation_check.py results/mutation.json`, applies 14 small faults to Audit, Blame and the log server and confirms that the tests catch every one

### 🔏 Run the ProVerif Models

[🔝 Back to Top](#accountable-ai-agent-logging)

```
sh proverif/run.sh <path to proverif>
```

Each main model must report `true`, and each sanity variant must report `false` for the property its flaw breaks:

```bash
== wdal_order.pv
RESULT event(Execute(t_3,p_3,s_1)) ==> event(PromiseVerified(t_3,p_3,s_1)) is true.
...
== sanity_post_execution.pv
RESULT event(Execute(t_3,p_3,s_1)) ==> event(PromiseVerified(t_3,p_3,s_1)) is false.
```

The full output of the measured run is in `results/proverif.txt`.

### 🧮 Run Individual Experiments

[🔝 Back to Top](#accountable-ai-agent-logging)

Every binary in `src/bin/` writes its result into `results/`, **replacing the measurement shipped with the repository**. Since the repository is under git, you can compare your run with ours and restore ours afterwards:

```
./target/release/micro                                              # writes results/micro.json
./target/release/scaling 100,1000,10000,50000                       # writes results/scaling.json
./target/release/attacks workloads/out/replay_gpt-4o-2024-05-13.json  # writes results/attacks.json
git diff --stat results/                                            # what changed
git checkout -- results/                                            # restore the paper's measurements
```

The header comment of each file in `src/bin/` gives its exact arguments, and `scripts/run_all.sh` shows the invocation used for the paper. Absolute times depend on the machine; ours is recorded in `results/env/environment.txt`.

### 🌐 Run the MCP Gateway Experiments

[🔝 Back to Top](#accountable-ai-agent-logging)

```
pip install "mcp<2" agentdojo          # or use the Docker image
sh gateway/run_gateway.sh    <agentdojo repo>
sh gateway/run_gateway_ed.sh <agentdojo repo>
sh gateway/run_relay.sh      <agentdojo repo>
```

- `run_gateway.sh` measures the plain gateway, our gateway with the log server on the same host and across an emulated 50 ms link, and the transparency-log baseline
- `run_gateway_ed.sh` compares our protocol and the Rekor-v1-style gateway on identical Ed25519 signatures, so that the difference is the protocol alone
- `run_relay.sh` starts a log server, seven committee members and the executor, first with an honest log server and then with one that silently drops every state-changing statement. Each dropped statement leads to a conviction under Blame case 9, logged as a `CASE9` line, and is never executed

### 🔁 Reproduce All Results of the Paper

[🔝 Back to Top](#accountable-ai-agent-logging)

1. Clone AgentDojo at the commit in `workloads/out/agentdojo_commit.txt`, and derive the workloads (only hashes and statistics are written):

   ```
   python3 -I workloads/extract.py <agentdojo>/runs workloads/out gpt-4o-2024-05-13
   python3 -I workloads/extract_forensics.py <agentdojo> workloads/out
   ```

2. Run the experiments, one script at a time, on an otherwise idle machine:

   ```
   cargo build --release
   sh scripts/run_all.sh                                          # about 100 minutes
   sh scripts/run_gateway_and_network.sh <agentdojo> <tracekit> <sello>
   sh scripts/run_forensics_and_attacks.sh <agentdojo> <proverif>
   sh scripts/run_independent_attacks.sh <proverif>
   sh scripts/run_additional_experiments.sh <agentdojo> <proverif>
   sh scripts/run_faults.sh
   ```

3. If you have the LaTeX sources of the paper in `../paper`, regenerate every number, table and plot of the paper from `results/`:

   ```
   python3 scripts/make_numbers.py . ../paper
   ```

`run_all.sh` pins single-core experiments to CPU 0 and records the machine, compiler and library versions in `results/env/environment.txt`. The `Dockerfile` pins the same versions; it was not built on the machine that produced the numbers, which had no Docker daemon.

## 📊 Where Each Result of the Paper Comes From

[🔝 Back to Top](#accountable-ai-agent-logging)

| Result in the paper | Produced by | Raw data |
|---|---|---|
| Cost per operation and per role | `src/bin/micro.rs` | `results/micro.json` |
| Auditor cost and storage at scale | `src/bin/scaling.rs`, `sealcost.rs` | `results/scaling.json`, `results/sealcost.json` |
| Replay of the AgentDojo corpus | `src/bin/replay.rs`, `replay_all.rs` | `results/replay_*.json` |
| Gateway cost against baselines (over a Rekor-v1-style gateway, the default HC-BLS scheme adds 3.89 ms per call on one host and 4.18 ms across a 50 ms link; the Ed25519 variant adds 0.67 ms on the same signatures) | `gateway/run_gateway.sh`, `gateway/run_gateway_ed.sh`, `scripts/significance_ed.py` | `results/gateway/`, `results/gateway_ed/`, `results/significance_ed.json` |
| Tracekit and Sello | `gateway/ext_baselines.py` | `results/ext_tracekit.json`, `results/ext_sello.json` |
| Attacks and the evidence they leave | `src/bin/attacks.rs`, `advlog.rs` | `results/attacks.json`, `results/advlog*.json` |
| Censorship and the committee relay | `gateway/run_relay.sh` | `results/relay/` |
| Delay bound and false timeouts | `scripts/delta_sweep.py` | `results/delta_sweep.json` |
| Executor storage | `scripts/witness_storage.py` | `results/witness_storage.json` |
| Throughput, network latency, faults | `src/bin/throughput.rs`, `network.rs`, `faults.rs` | `results/throughput.json`, `results/network*.json`, `results/faults.json` |
| Delegation depth | `src/bin/delegation.rs` | `results/delegation.json` |
| Detection and provenance | `src/bin/detect.rs`, `scripts/provenance_policies.py` | `results/detect.json`, `results/provenance_policies.json` |
| Live open-weight model | `gateway/run_live.sh`, `scripts/live_harm.py` | `results/live*/` |
| Ablation, cross-tenant leakage, epoch boundaries | `scripts/ablation.py`, `cross_tenant.py`, `epoch_boundary.py` | `results/ablation.json`, `results/cross_tenant.json`, `results/epoch_boundary.json` |
| Randomized and mutation testing | `tests/fuzz.rs`, `scripts/mutation_check.py` | `results/fuzz.txt`, `results/mutation.json` |
| ProVerif | `proverif/run.sh` | `results/proverif.txt` |

## 📌 Release Corresponding to the Paper

[🔝 Back to Top](#accountable-ai-agent-logging)

The tag **`v1.0-tdsc`** marks the exact state of this repository that corresponds to the manuscript submitted to IEEE Transactions on Dependable and Secure Computing. All numbers in the paper and its supplement were produced by this code and are stored in `results/`.

```
git clone https://github.com/junaidalam-iiita/Accountable-AI-Agent-Logging.git
cd Accountable-AI-Agent-Logging
git checkout v1.0-tdsc
```

Later commits may fix or extend the prototype; they do not change the results of the submitted version. [CHANGELOG.md](./CHANGELOG.md) lists what each release contains.

## 🧾 Reproducibility Environment

[🔝 Back to Top](#accountable-ai-agent-logging)

The numbers in `results/` were produced on the machine recorded in `results/env/environment.txt`:

| Item | Value |
|---|---|
| Hardware | 2 vCPUs, Intel Xeon @ 2.10 GHz (one thread per core, ADX present), 8 GB RAM, virtual machine |
| Operating system | Linux 6.18 |
| Compiler | `rustc 1.97.0`, `cargo 1.97.0`, release profile (`cargo build --release --locked`) |
| Rust crates (from `Cargo.lock`) | `blst 0.3.17`, `ed25519-dalek 2.2.0`, `ml-dsa 0.1.2`, `sha2 0.10.9`, `rand 0.8.8`, `serde_json 1.0.154` |
| Python | Python 3 with `mcp==1.30.0`, `scipy==1.18.1`, `httpx==0.29.0`, `uvicorn==0.54.0`, `starlette==1.7.0`, `pydantic==2.13.5` |
| Workloads | AgentDojo at commit `089ed468cf3ed0322acc66b0211f26d9d90dbf60` |
| Symbolic proofs | ProVerif 2.05 (OCaml 4.14.2 through opam) |
| CPU pinning | single-core experiments on CPU 0 (`taskset -c 0`); throughput and network experiments on CPUs 0 and 1 |

Configuration used by the experiments unless a script states otherwise:

| Parameter | Value |
|---|---|
| Committee | $N = 7$ members, threshold $k = 5$ |
| Epoch length | 60 s (the replay also uses 10 s and 600 s) |
| Signature scheme | HC-BLS on BLS12-381; Ed25519 and ML-DSA-44 variants where named |
| Emulated wide-area link | 50 ms round trip, uniform jitter of ±5 ms, 1 % loss with 200 ms retransmission |
| Delay bound for the relay | $\Delta = 250$ ms in the gateway; the delay-bound sweep varies it |

The `Dockerfile` pins the same toolchain and package versions. It was not built on the machine that produced the numbers, which had no Docker daemon, so timings from the image may differ.

## ⚠️ Differences Between the Prototype and the Paper

[🔝 Back to Top](#accountable-ai-agent-logging)

The prototype implements every role and every Blame case. The committee members' rules and the key-record check in Blame are enforced by the code (since `v1.0-tdsc`, see [CHANGELOG.md](./CHANGELOG.md)); the rules below are still simulated by the test drivers or absent. The supplement of the paper states the same list.

- **Committee members (enforced).** Each member checks the log server's signature on a checkpoint, cosigns at most once per epoch and only a checkpoint that extends the one it last cosigned, and follows the paper's missed-seal rule: past the deadline, a member that holds no checkpoint with *k* valid cosignatures signs a missed-seal statement, even if it cosigned one, and never cosigns that epoch afterwards (`Committee` in `src/log.rs`). In the simulation the deadline is reached when the member's key has moved past the epoch. The test `selective_delivery_is_convicted` shows that a log server that sends its checkpoint to only some members is convicted, and that the earlier rule would not convict it.
- **Grace window.** The log server's hard check requires the current epoch; the grace window for records signed just before an epoch boundary, and the late logging of receipts, are not implemented. `scripts/epoch_boundary.py` only measures how many records would need it.
- **Threshold executors.** One party checks the promise on behalf of all co-executors; separate release of execution-authorization shares is not implemented.
- **Key records in Blame (enforced).** Blame uses a key chain outside the directory only if the evidence carries the key record that admits it, with an inclusion proof under a cosigned checkpoint and the issuer's signature (`blame_with_keys` and `KeyProof` in `src/blame.rs`). A chain that is merely published frames nobody (test `blame_admits_published_keys_only_through_key_records`). The prototype uses numeric identifiers and relies on the audit's fresh-identifier check; the paper's identifiers derived from the issuer and the new commitment are not implemented, and Blame instead refuses two conflicting spawn records for one identifier.
- **Durable execution state.** The fault harness crashes executors after they stored a receipt and agents before they recorded completion, and restarts them from their stored state. The full state machine of the supplement (states from RECEIVED to COMMITTED, recovery with idempotency keys) is not implemented, and crashes during the external call are not tested.
- **Scheme identifiers.** Records do not carry an algorithm identifier, so migration between signature schemes is described in the paper but not implemented.

These are prototype limitations; they do not change the measured costs, and fixing them is listed under future extensions below. The raw results in `results/` were produced before the committee and Blame fixes; those fixes add one signature check per member at sealing and change no other measured path.

## 🔮 Possible Future Extensions of this Work

[🔝 Back to Top](#accountable-ai-agent-logging)

- Deploying the roles on separate machines and regions, to measure contention and wide-area latency directly instead of emulating them
- Comparing against a production Rekor v2 or Tessera instance instead of a gateway with Rekor v1 semantics
- Implementing the replicated, accountable sequencer described in the paper, so that sealing survives the failure of up to $N - k$ replicas
- Extending the ProVerif models to the delay-dependent Blame cases 7 and 9
- Running executors inside trusted execution environments, so that local actions and internal tools can be covered without a separate host
- A tighter security reduction for the forward-secure aggregate signature
- Enforcing in code the rules that the prototype still simulates (the grace window with promises that name an epoch and an offset, threshold share release, the executor's durable state machine, scheme identifiers)
- Crash injection at every transition of the executor's state machine, executor-bypass tests in a real deployment, and the privacy attacks listed in the supplement

## 📚 References

[🔝 Back to Top](#accountable-ai-agent-logging)

- AgentDojo: a dynamic environment to evaluate prompt injection attacks and defenses for LLM agents. [Click here](https://github.com/ethz-spylab/agentdojo)
- Model Context Protocol specification. [Click here](https://modelcontextprotocol.io/)
- RFC 9162, Certificate Transparency Version 2.0. [Click here](https://www.rfc-editor.org/rfc/rfc9162)
- Sigstore Rekor transparency log. [Click here](https://github.com/sigstore/rekor)
- ProVerif: cryptographic protocol verifier in the formal model. [Click here](https://bblanche.gitlabpages.inria.fr/proverif/)
- blst: BLS12-381 signature library. [Click here](https://github.com/supranational/blst)

## 📜 License

[🔝 Back to Top](#accountable-ai-agent-logging)

This project is licensed under the Apache License 2.0; see [LICENSE](./LICENSE). The derived workloads in `workloads/out/` come from AgentDojo, which is released under the MIT License.

## 📬 Contact

[🔝 Back to Top](#accountable-ai-agent-logging)

For any query please send an email to junaidalam.r at srmap dot edu dot in

## 🙌 Credits

[🔝 Back to Top](#accountable-ai-agent-logging)

- DR. JUNAID ALAM, Department of Computer Science and Engineering, SRM University AP
- DR. SOUMYADEV MAITY, Department of Information Technology, IIIT Allahabad
