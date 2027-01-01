# BitVM Circuits

The proof system connects Bitcoin chain evidence, sequencer commitments, and
GOAT execution to the bridge's claims and disputes. The initial trust anchor is
a GOAT snapshot containing a sequencer set and an EVM block hash.

See the [transaction graph](../transaction-graph.svg) for where proofs and
public-input commitments enter the Bitcoin protocol.

## Proof composition

| Proof | Purpose |
|-------|---------|
| Header chain | Establish Bitcoin headers and accumulated work |
| Commit chain | Establish sequencer-set commitments and publisher transitions |
| State chain | Verify GOAT execution, withdrawal state, and sequencer agreement |
| Watchtower | Authenticate a chain claim using the three chain proofs |
| Operator | Verify the withdrawal claim and evaluate indexed Watchtower evidence |

A Watchtower proof binds its sequencer commitment to Bitcoin inclusion and the
corresponding sequencer and state history. The Operator proof checks the graph's
Watchtower evidence and withdrawal state. For a valid claim from the same
genesis, the Operator's chain must have at least the claimed work and commitment
inclusion height.

The Operator proof is used by the assertion flow. Its static public input is
bound during graph setup; its dynamic public input is committed after the
Watchtower challenge set is known.

## Build and inspect

Run from the repository root. Set `BITCOIN_NETWORK` to `mainnet`, `testnet4`,
`signet`, or `regtest` before building. The Header-chain guest embeds this network.
Use the same name in the node and Proof Builder configuration. Watchtower and
Operator both pin the Commit guest's ProgramId through
[`ROOT_COMMIT_PROGRAM_ID`](crates/bitcoin-light-client-circuit/src/lib.rs).

When switching networks, rebuild the proof bundle and regenerate the Publisher
manifest. The State-chain, Watchtower, and Operator guests also depend on
Header-chain.

```bash
source ~/.zkm-toolchain/env
export BITCOIN_NETWORK=testnet4
# Phase 1 PoC only. Recursive key admission has not been independently validated.
export VERIFY_VK=false
cargo build -r --locked -p commit-chain-proof -p header-chain-proof -p state-chain-proof \
  -p watchtower-proof -p operator-proof -p proof-builder-rpc
cargo run -r -p operator-proof --bin operator-proof -- --help
```

For continuous proof generation and task recovery, use the
[Proof Builder](../proof-builder-rpc/README.md). For complete local bridge
scenarios, use the [end-to-end suite](../localnet/e2e/README.md).

Both workspaces pin Ziren to the GPU prover's revision, `9b375716` on
`feat/binary-stage-backend`. The Operator depends on its Binary STARK and
recursion crates. The precompile libraries and `reth-processor` follow
Ziren's default branch, so both workspaces redirect those dependencies to
the same pin. The double slash in `ProjectZKM//Ziren` gives Cargo a distinct
patch source for the same repository. The host also uses `reth-prover-compat`
to expose the binary SDK's prover components at the path Reth imports.

Guest public values always use BLAKE3. The build ignores `ZKM_IMM_WRAP_VK`.
To build from a sibling `Ziren` checkout containing the pinned commit, set
these variables in a fresh shell. This preserves the Git source identity
used by the guest builds.

```bash
export CARGO_NET_GIT_FETCH_WITH_CLI=true
export GIT_CONFIG_COUNT=1
export GIT_CONFIG_KEY_0="url.file://$(cd ../Ziren && pwd).insteadOf"
export GIT_CONFIG_VALUE_0=https://github.com/ProjectZKM//Ziren
```

Generate both manifests from the same binary on the deployment platform.

```bash
target/release/proof-builder-rpc --print-programs > programs.json
target/release/proof-builder-rpc --print-publisher-manifest > publisher.json
```

## STARK artifacts

Header, Commit, State and Watchtower publish Poseidon2 compressed proofs with
`.vk.bin`, `.vk_hash.bin`, `.zkm_version.bin` and `.public_inputs.bin` sidecars.
The guest consumes deferred proofs in Commit, Header, State order. Every public
digest uses all 32 BLAKE3 bytes. The Watchtower API returns the compressed proof.
The Operator authenticates the witness through the block's coinbase commitment
before reading the compact 56-byte GWT2 header and Taproot envelope.

The Operator publishes the bincode-encoded fourth Narrow proof, the 96-byte
public output and key/version sidecars. Keep the sibling `.ztap` file local.
It contains the verifier tape and private input values for the GC adapter.
The pending graph and node migrations are required before settlement testing.
This prototype uses Ziren's dummy VK map. It is unsuitable for production.

Use the Linux toolchain to build the Commit guest and run
`ZKM_PROVER=cpu target/release/commit-chain-proof --print-program-id` on Linux.
macOS builds can produce a different ProgramId. When the Linux ProgramId changes, update
`ROOT_COMMIT_PROGRAM_ID`, rebuild the bundle and replay the Commit chain from
genesis. The publisher must authorize the new ProgramIds and commit the
corresponding Header and State history and checkpoint roots.

Program changes and proof-system upgrades can change verification keys. Nodes
and proof workers must agree on the programs, network, and verification keys
used for a graph. Rebuild chain proofs when an upgrade cannot verify the previous
proof artifacts.

A graph's committed public inputs and presignatures cannot be changed by updating
its stored parameters. Treat compatibility of existing graphs separately from
admission of newly created graphs.
