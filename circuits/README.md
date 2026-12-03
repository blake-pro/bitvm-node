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

Run from the repository root. Set `BITCOIN_NETWORK` to the network used by the
Header-chain guest. Build the Commit-chain binary first so its ProgramId can be
pinned in the Watchtower and Operator guests.

```bash
source ~/.zkm-toolchain/env
export BITCOIN_NETWORK=testnet4 ZKM_IMM_WRAP_VK=1
cargo build -r --locked -p commit-chain-proof
export BITVM_COMPRESSED_COMMIT_PROGRAM_ID="$(RUST_LOG=off ZKM_PROVER=cpu \
  target/release/commit-chain-proof --print-program-id)"
cargo build -r --locked -p header-chain-proof -p state-chain-proof \
  -p watchtower-proof -p operator-proof -p proof-builder-rpc
cargo run -r -p operator-proof --bin operator-proof -- --help
```

For continuous proof generation and task recovery, use the
[Proof Builder](../proof-builder-rpc/README.md). For complete local bridge
scenarios, use the [end-to-end suite](../localnet/e2e/README.md).

## Proof compatibility

Header, Commit, State, and Watchtower publish Ziren Compressed proofs in the
main `.bin` file. Keep the `.vk.bin` core verifying key with the existing
`.vk_hash.bin`, `.zkm_version.bin`, and `.public_inputs.bin` sidecars. Chain
proofs use Ziren's deferred proof verification inside the guests. Legacy
Groth16 chain proofs remain readable where the ProgramId rules permit them.

The Watchtower proof builder service also writes a `.groth16.bin` wrap for the
existing Bitcoin challenge API. The Watchtower CLI writes the compressed
artifact. The Operator's final proof remains Groth16.

The Commit chain requires a genesis replay when its ProgramId changes. The
publisher must authorize the new ProgramIds and commit the corresponding
Header and State history and checkpoint roots. `BITVM_COMPRESSED_COMMIT_PROGRAM_ID`
must come from the Commit guest packaged with the deployment.

Program changes and proof-system upgrades can change verification keys. Nodes
and proof workers must agree on the programs, network, and verification keys
used for a graph. Rebuild chain proofs when an upgrade cannot verify the previous
proof artifacts.

A graph's committed public inputs and presignatures cannot be changed by updating
its stored parameters. Treat compatibility of existing graphs separately from
admission of newly created graphs.
