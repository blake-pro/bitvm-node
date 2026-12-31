# BitVM Node

`bitvm-noded` coordinates bridge participants on Bitcoin and GOAT L2. It monitors
both chains, builds and signs transaction graphs, exchanges protocol messages,
and coordinates proof generation and disputes.

## Bitcoin transaction graph

[![BitVM Bitcoin transaction graph with per-input sighash labels](../transaction-graph.svg)](../transaction-graph.svg)

Open the [full-size SVG](../transaction-graph.svg) for connector wiring, CSV
paths, competing spends, PreKickoff slots, and per-input authorization types.
The legend explains the signature notation.

- **Peg-in:** the deposit funds Z; confirmation creates C0, while refund is the
  competing path.
- **Claims:** Take-1 reimburses the Operator after A's CSV delay. Take-2 requires
  C0, D, F and G and must satisfy both D's and F's CSV delays.
- **Disputes:** Watchtowers and Challengers can block claims by spending
  required outputs. After Assert-Complete, a Challenger can spend D with
  a Disprove transaction.

## Roles

| Role | Responsibility |
|------|----------------|
| Committee | Presign transactions and endorse peg-ins and graphs |
| Operator | Build graphs, publish assertions, and execute claims |
| Challenger | Challenge kickoffs, verify assertions, and submit disproofs |
| Watchtower | Monitor Bitcoin and submit Watchtower challenges |
| Relayer | Committee mode that posts data to GOAT and serves graph requests |

Set `ACTOR=Challenger` to run a Challenger. The old `Verifier` name is accepted
in configuration, message payloads and node queries. The role topic is now
`Challenger`. The node overview reports `online_challengers` and
`offline_challengers`. The database migration renames existing node records.

## Graph setup and disputes

The Operator sends `CreateGraph` directly to the Committee for presigning.
Setup requires no online Challenger. Any Challenger can receive `GraphFinalize`
or fetch the finalized graph later, validate it, and challenge an eligible
kickoff or disprove an invalid assertion. Challengers can use the public P2P
connection and graph-fetch quotas without registering on GOAT.

The Committee (including the Relayer) and Watchtower rebuild transactions from
the signed graph parameters, including the first Reveal shard's public keys and
the remaining Taproot roots. They check chain bindings, transaction policy and
signatures without a circuit tape, GC directory or artifact source.
Endorsements do not guarantee that artifacts are available or that the
circuit was garbled correctly. Both checks are deferred to phase two.
Missing or invalid artifacts can prevent a Challenger from evaluating a dispute.

Each graph commits to one public STARK GC manifest. Challengers need the matching
circuit tape and public artifacts. Set `STARK_GC_SOURCE_DIR` to a distinct public
artifact directory to import them into a private local `STARK_GC_DIR` (setting both
to the same directory or symlink is rejected at startup).
The new graph parameters and V2 endorsement digest are incompatible with
earlier graphs. Upgrade participants together and run setup for new graphs.
Keep the previous software available for any outstanding old graphs.

## Execution

Chain observations, admitted messages, and job results enter a durable inbox.
Instance and Graph aggregates apply events and schedule work. Heavy setup,
signing, proof generation, and network calls run as jobs; results return through
the inbox. Persistent state lets interrupted work resume after restart.

The Instance aggregate handles peg-in validation and signing. The Graph
aggregate handles setup, presigning, claims, and disputes. Missing graph
definitions are retrieved from peers and authenticated before use.

## Build and run

Set `BITCOIN_NETWORK` to the network used to build the guest programs and
Publisher manifest (`mainnet`, `testnet4`, `signet`, or `regtest`). The M=1
prototype refuses to start on `mainnet` unless `STARK_GC_ALLOW_MAINNET=1`.

Run from the repository root:

```bash
cargo build -r -p bitvm-noded --bin bitvm-noded
./target/release/bitvm-noded --help
```

See the [deployment guide](../deployment/README.md) for running participants and
the [operator tools](../scripts/ops/README.md) for diagnosis.

### Local testnets

Use the [localnet guide](../localnet/README.md) to run the bridge with mocked
proof machinery. Mock builds are for local testing only.

## Related documentation

- [Project overview and graph checks](../README.md)
- [Circuits](../circuits/README.md)
- [Proof Builder](../proof-builder-rpc/README.md)
- [Incentives](../docs/incentives.md)
