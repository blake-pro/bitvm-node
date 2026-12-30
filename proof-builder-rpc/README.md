# Proof Builder

The Proof Builder coordinates header, commit and state-chain proofs, then
produces Operator and Watchtower proofs on demand. See the
[circuits guide](../circuits/README.md) for proof composition and the
[transaction graph](../transaction-graph.svg) for their role in claims and disputes.

## Build and inspect

Use the same network name for `BITCOIN_NETWORK` at build time, all
`bitcoin_network` entries in the TOML configuration, and the node. The supported
names are `mainnet`, `testnet4`, `signet`, and `regtest`. The Publisher manifest
records the network embedded in the Header-chain guest.

Run from the repository root:

```bash
source ~/.zkm-toolchain/env
export BITCOIN_NETWORK=testnet4 VERIFY_VK=false  # Phase 1 PoC only
source scripts/stark-env.sh
cargo build -r --locked -p proof-builder-rpc
target/release/proof-builder-rpc --print-programs > target/programs.json
target/release/proof-builder-rpc --print-publisher-manifest > target/publisher.json
cargo run -r -p proof-builder-rpc -- --help
```

## Authorization

Nodes authenticate proof requests with their bridge signing identities. The
service checks Operator ownership of a graph or current Watchtower membership
before accepting work. It supports multiple Gateway deployments on the same
GOAT network, with each request selecting its intended deployment.

The service does not need the nodes' private keys. Replay protection, bounded
concurrency, and request deadlines limit repeated or stalled work.

## Scheduling and recovery

Long-running chain proofs persist their progress. Operator and Watchtower tasks
with unavailable inputs stay pending while later work is checked. Independent
forward and bounded retry scans revisit older tasks under continuing load.

A timeout prevents a subsequently completed proof from overwriting a task that
is no longer pending. Restarting resumes from saved progress; restore proof
artifacts together with the matching service state.

## Fleet workers

Regenerate the bundle and Publisher manifest on the release host. The bundle
uses ProgramId v2 and the Ziren circuit version. The Publisher authorizes
Header, State, Commit and Watchtower. Use a fresh database and artifact root.
The same Ziren revision and Poseidon2 backend are required on the GPU server.
The Operator's stages after compression (bridge shrink, binary stage, four Narrow
rounds) run as one job on the worker's GPU server, which must serve `/narrow/v1`.

Fleet can run the service beside a dedicated GPU server. Proving is serialized
through a shared gate, and completed artifacts are published before progress is
committed. The worker checks program identities and verification keys at startup.

Transient proving failures leave work pending. Invalid inputs have a bounded
attempt count. On shutdown, the worker stops accepting new proving work and
allows in-flight work a bounded time to finish; unfinished work can resume after
restart.

## Operator Narrow rounds

Outside Fleet, set `ZKM_NARROW_ENDPOINT` to the GPU server's origin or the same
URL as `CUDA_ENDPOINT`. Otherwise the Operator's post-compression stages run
locally on the CPU. The 40-bit folding grind in round three and the 42-bit
grind in round four can take hours on a CPU.

The service checks all four rounds against this build's schedule. The server
verifies each proof before recording the next tape. Keep the connection on
loopback or a private link because the service trusts the returned proof and tape.

After a disconnect, resubmitting the same request finds the running or
completed job while the GPU server still holds it in memory. If the GPU server
restarts, the job must start again from the compressed proof.

## Operations

Monitor chain-proof progress and pending on-demand tasks alongside node health.
Sequencer-set publication is a separate operation from proof generation. For
bridge deployment and local regression scenarios, see the
[deployment guide](../deployment/README.md) and [localnet](../localnet/README.md).
