use super::tests::make_txid;
use super::*;
use crate::aggregates::graph_scan::gather_chain_scan;
use bitcoin::{
    Address, Amount, OutPoint, PublicKey, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
    hashes::{Hash, hash160},
    secp256k1::{Keypair, SECP256K1, SecretKey},
};
use bitvm_lib::stark_gc::{
    Graph as Setup,
    input_scheme::{Layout, MAX_CHUNKS_PER_INPUT, PUBLIC_CHUNKS},
    publication::{RevealCommitments, is_disprove},
    validity_proof::{GarblingValidityProof, M1, Manifest, Object, Statement, sizes},
    wots_translation as w,
};
use bitvm_lib::types::{
    BitvmGcGraph, BitvmGcGraphParameters, BitvmGcInstanceParameters, PrekickoffParameters,
    UserInfo, checked_committee_key,
};
use client::btc_chain::{BTCClient, MockBitcoinAdaptor};
use client::goat_chain::{GOATClient, MockAdaptor, WithdrawData};
use esplora_client::{Tx, TxStatus, Utxo, Vin, Vout};
use goat::connectors::{
    base::generate_default_tx_in,
    connector_e::ConnectorE,
    kickoff_connectors::{ForceSkipConnector, KickoffConnector, PrekickoffConnector},
    stark::DISPROVE_SEQUENCE,
    watchtower_connectors::AckConnector,
};
use goat::scripts::p2a_output;
use goat::transactions::{
    base::Input,
    pre_signed::PreSignedTransaction,
    prekickoff::PrekickoffTransaction,
    watchtower_challenge::{operator_challenge_ack, operator_commit_pubin},
};
use goat::wots::{Wots, Wots96};
use std::sync::{Arc, Mutex};
use store::GraphRawData;

fn to_esplora_tx(tx: &Transaction, confirmed: bool, block_height: Option<u32>) -> Tx {
    Tx {
        txid: tx.compute_txid(),
        version: tx.version.0,
        locktime: tx.lock_time.to_consensus_u32(),
        vin: tx
            .input
            .iter()
            .map(|i| Vin {
                txid: i.previous_output.txid,
                vout: i.previous_output.vout,
                prevout: None,
                scriptsig: i.script_sig.clone(),
                witness: i.witness.to_vec(),
                sequence: i.sequence.0,
                is_coinbase: false,
            })
            .collect(),
        vout: tx
            .output
            .iter()
            .map(|o| Vout { scriptpubkey: o.script_pubkey.clone(), value: o.value.to_sat() })
            .collect(),
        size: tx.total_size(),
        weight: tx.weight().to_wu(),
        status: TxStatus { confirmed, block_height, block_hash: None, block_time: None },
        fee: 0,
    }
}

fn keypair(index: u32) -> Keypair {
    let mut seed = [0u8; 32];
    seed[28..].copy_from_slice(&index.to_be_bytes());
    Keypair::from_secret_key(SECP256K1, &SecretKey::from_slice(&seed).unwrap())
}

struct MultiRevealFixture {
    graph: BitvmGcGraph,
    ack_tx: Transaction,
    commit_pubin_tx: Transaction,
    reveal_zero_tx: Transaction,
    reveal_one_tx: Transaction,
}

/// Build a 2-Reveal STARK graph with a signed Reveal 0 whose public digest
/// mismatches CommitPubin + Watchtower ACK (Leaf 2 Disprove evidence).
fn multi_reveal_mismatch_fixture() -> MultiRevealFixture {
    let network = bitcoin::Network::Regtest;
    let operator = keypair(1);
    let pubkey = PublicKey::new(operator.public_key());
    let xonly = pubkey.inner.x_only_public_key().0;
    let address = Address::p2tr(SECP256K1, xonly, None, network);
    let pre = PrekickoffConnector::new(network, &xonly);
    // 12 shards -> 2 Reveal transactions (GROUP = 11 shards in Reveal 0, 1 shard in Reveal 1).
    let chunks = 12 * MAX_CHUNKS_PER_INPUT;
    let input_bits = (256 + (chunks - PUBLIC_CHUNKS) * 24) as u32;
    let layout = Layout { version: 1, input_bits, gates: 1 };
    assert_eq!(layout.chunks(), chunks);
    let graph_id = Uuid::from_u128(0x22);
    let setup = Setup::new(Some("regtest"), network, graph_id, pubkey, [5; 32]).unwrap();
    let master = [0x42u8; 32];
    let mut keys = Vec::with_capacity(layout.chunks());
    let mut secrets = Vec::with_capacity(layout.chunks());
    for chunk in 0..layout.chunks() {
        let mut s = [[0u8; 20]; 10];
        let mut p = [[0u8; 20]; 10];
        for (c, (sb, pb)) in s.iter_mut().zip(&mut p).enumerate() {
            let h =
                blake3::hash(&[&master[..], &(chunk as u32).to_le_bytes(), &[c as u8]].concat());
            sb.copy_from_slice(&h.as_bytes()[..20]);
            *pb = w::forward(sb, 7);
        }
        secrets.push(s);
        keys.push(p);
    }
    let mut objects = sizes(layout).map(|bytes| Object { bytes, hash: [7; 32] });
    objects[0].hash = *blake3::hash(keys.as_flattened().as_flattened()).as_bytes();
    let statement = Statement {
        graph: setup.clone(),
        layout,
        objects,
        constants: [[1; 16]; 2],
        reject_hash: [3; 20],
    };
    let manifest = Manifest { commitment: M1.commit(&statement).unwrap(), statement };
    let current = PrekickoffTransaction::with_pegout_budget(
        &pre,
        &ForceSkipConnector::new(network, &xonly),
        &KickoffConnector::new(network, &xonly),
        &pre,
        Input {
            outpoint: OutPoint { txid: Txid::from_byte_array([3; 32]), vout: 0 },
            amount: Amount::from_sat(100_000_000),
        },
        vec![],
        vec![],
        1000,
        bitvm_lib::stark_gc::publication::kickoff_budget(layout, 1).unwrap(),
    )
    .unwrap();
    let wots_secret = vec![0x11u8; 32];
    let ack_preimage = [0x22u8; 32];
    let ack_hashlock = hash160::Hash::hash(&ack_preimage).to_byte_array();
    let params = BitvmGcGraphParameters {
        instance_parameters: BitvmGcInstanceParameters {
            network,
            instance_id: Uuid::from_u128(0x11),
            committee_pubkeys: vec![pubkey],
            committee_agg_pubkey: checked_committee_key(&[pubkey]).unwrap(),
            pegin_amount: Amount::from_sat(1_000_000),
            user_info: UserInfo {
                depositor_evm_address: [1; 20],
                txn_fees: [1000; 3],
                inputs: vec![Input {
                    outpoint: OutPoint { txid: Txid::from_byte_array([2; 32]), vout: 0 },
                    amount: Amount::from_sat(2_000_000),
                }],
                user_xonly_pubkey: xonly,
                user_change_address: address.clone(),
                user_refund_address: address.clone(),
            },
        },
        prekickoff_parameters: PrekickoffParameters {
            cur_prekickoff_txn: current,
            replenish_fee_inputs: vec![],
            replenish_fee_prev_outs: vec![],
            fee_amount: 1000,
        },
        timelock_config: bitvm_lib::timelocks::default_timelock_config(network),
        graph_id,
        graph_nonce: 0,
        challenge_amount: Amount::from_sat(20_000),
        operator_pubkey: pubkey,
        genesis: [0; 32],
        gateway: [1; 20],
        operator_commit_pubin_wots_pubkey: Wots96::generate_public_key(&wots_secret),
        operator_receive_address: address,
        watchtower_pubkeys: vec![xonly],
        watchtower_ack_hashlocks: vec![ack_hashlock],
        reveal_commitments: RevealCommitments::from_keys(&manifest, &keys).unwrap(),
        gc_manifest: manifest,
    };
    let mut graph = bitvm_lib::operator::generate_bitvm_graph(params).unwrap();
    bitvm_lib::operator::operator_pre_sign(operator, &mut graph).unwrap();
    graph.publication.attach_reveal_keys(&setup, &keys).unwrap();
    assert_eq!(graph.publication.reveals.len(), 2);

    // Sign CommitPubin over all-zero guest public inputs and ACK with `ack_preimage`.
    let e = ConnectorE::new(
        network,
        &xonly,
        &graph.parameters.operator_commit_pubin_wots_pubkey,
        &graph.parameters.timelock_config,
    );
    let commit_in = operator_commit_pubin(
        &e,
        &[0u8; 96],
        &wots_secret,
        graph.watchtower_challenge_init.connector_e_input().unwrap(),
    )
    .unwrap();
    let commit_pubin_tx = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![commit_in],
        output: vec![TxOut {
            value: Amount::from_sat(1000),
            script_pubkey: p2a_output().script_pubkey,
        }],
    };

    let ack = AckConnector::new(network, &xonly, ack_hashlock, &graph.parameters.timelock_config);
    let ack_in = operator_challenge_ack(
        &ack,
        &ack_preimage,
        graph.watchtower_challenge_init.ack_connector_input(0).unwrap(),
    )
    .unwrap();
    let ack_tx = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![ack_in],
        output: vec![TxOut {
            value: Amount::from_sat(1000),
            script_pubkey: p2a_output().script_pubkey,
        }],
    };

    // Sign Reveal 0 over a DIFFERENT public digest (all-true first 256 bits) so Leaf 2 detects a mismatch.
    let mut wrong_bits = vec![false; layout.input_bits as usize];
    wrong_bits[..256].fill(true);
    let wrong_bytes = layout.encode(&wrong_bits).unwrap();
    let sign_reveal = |index: usize| {
        let tpl = &graph.publication.reveals[index];
        let shard_start = index * 11;
        let mut stacks = Vec::with_capacity(tpl.unsigned().input.len());
        for local in 0..tpl.unsigned().input.len() {
            let shard = shard_start + local;
            let start = shard * MAX_CHUNKS_PER_INPUT;
            let end = ((shard + 1) * MAX_CHUNKS_PER_INPUT).min(layout.chunks());
            let mut values = Vec::with_capacity(end - start);
            let mut nodes = Vec::with_capacity(end - start);
            for chunk in start..end {
                let b = &wrong_bytes[chunk * 3..chunk * 3 + 3];
                let chunk_bits: Vec<bool> =
                    (0..24).map(|bit| ((b[bit / 8] >> (bit % 8)) & 1) != 0).collect();
                let digits = w::chunk_values(&chunk_bits);
                let mut sig_nodes = [[0u8; 20]; w::CHAINS];
                for c in 0..w::CHAINS {
                    sig_nodes[c] = w::forward(&secrets[chunk][c], digits[c] as usize);
                }
                values.push(digits);
                nodes.push(sig_nodes);
            }
            stacks.push(w::stack(&values, &nodes));
        }
        tpl.finalize(&tpl.sign(&operator).unwrap(), &stacks).unwrap()
    };
    let reveal_zero_tx = sign_reveal(0);
    let reveal_one_tx = sign_reveal(1);

    MultiRevealFixture { graph, ack_tx, commit_pubin_tx, reveal_zero_tx, reveal_one_tx }
}

async fn test_deps(actor: Actor) -> (JobDeps, MockBitcoinAdaptor, MockAdaptor, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let db = LocalDB::new_with_busy_timeout(
        &format!("sqlite:{}", dir.path().join("pegout.db").display()),
        false,
        store::DEFAULT_BUSY_TIMEOUT,
    )
    .await;
    db.migrate().await;
    let (btc, btc_mock) = BTCClient::new_mock_client();
    let (goat, goat_mock) = GOATClient::new_mock_client();
    let metrics_state = crate::metrics_service::MetricsState::new(Arc::new(Mutex::new(
        libp2p_metrics::Registry::default(),
    )));
    let (publisher, _receiver) = crate::middleware::publisher::channel();
    (
        JobDeps {
            actor,
            relayer: false,
            local_db: db,
            btc_client: Arc::new(btc),
            goat_client: Arc::new(goat),
            http_client: Arc::new(client::http_client::async_client::HttpAsyncClient::new(None)),
            metrics_state,
            publisher,
        },
        btc_mock,
        goat_mock,
        dir,
    )
}

#[tokio::test]
async fn disprove_replays_saved_candidate_after_reorg_without_gc_evaluation() {
    if crate::env::rerun_on_regtest() {
        return;
    }
    let fix = multi_reveal_mismatch_fixture();
    let (deps, btc_mock, _goat_mock, _dir) = test_deps(Actor::Challenger).await;
    let complete = fix.graph.publication.complete.unsigned().clone();
    let complete_txid = complete.compute_txid();
    let d = fix.graph.publication.connector_d();
    btc_mock.set_tx(complete_txid, to_esplora_tx(&complete, true, Some(100)));

    // Record a saved Disprove candidate spending Complete:D (insert baseline graph row for FK).
    deps.local_db
        .acquire()
        .await
        .unwrap()
        .upsert_graph_definition(&Graph {
            graph_id: fix.graph.parameters.graph_id,
            instance_id: fix.graph.parameters.instance_parameters.instance_id,
            status: GraphStatus::OperatorPresigned.to_string(),
            definition_hash: "baseline".to_string(),
            operator_pubkey: fix.graph.parameters.operator_pubkey.to_string(),
            ..Default::default()
        })
        .await
        .unwrap();
    let candidate = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: d,
            script_sig: ScriptBuf::new(),
            sequence: Sequence(DISPROVE_SEQUENCE),
            witness: Witness::default(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(1000),
            script_pubkey: p2a_output().script_pubkey,
        }],
    };
    deps.local_db
        .acquire()
        .await
        .unwrap()
        .record_disprove_candidate(fix.graph.parameters.graph_id, &candidate)
        .await
        .unwrap();

    // D is unspent and neither Reveal txs nor StarkRuntime exist: must replay saved candidate directly.
    match disprove(&deps, &fix.graph, complete_txid).await.unwrap() {
        Step::Retry { reason, .. } => assert!(reason.contains("Disprove"), "{reason}"),
        Step::Plan(_) => panic!("replayed candidate must wait for confirmation"),
    }
    let sent = btc_mock.broadcasted_txs();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].compute_txid(), candidate.compute_txid());

    // Once Disprove confirms, disprove exits Done with observed_d_spent = Some(true).
    btc_mock.set_tx(candidate.compute_txid(), to_esplora_tx(&candidate, true, Some(101)));
    match disprove(&deps, &fix.graph, complete_txid).await.unwrap() {
        Step::Plan(plan) => {
            assert_eq!(plan.state.observed_d_spent, Some(true));
            assert!(plan.note.as_deref().unwrap_or_default().contains("already spent"));
        }
        Step::Retry { .. } => panic!("confirmed D spend must finish the job"),
    }
}

#[tokio::test]
async fn gather_chain_scan_respects_gateway_settlement_after_reorg() {
    if crate::env::rerun_on_regtest() {
        return;
    }
    let fix = multi_reveal_mismatch_fixture();
    let (deps, btc_mock, goat_mock, _dir) = test_deps(Actor::Challenger).await;
    let graph = &fix.graph;
    let graph_id = graph.parameters.graph_id;
    let instance_id = graph.parameters.instance_parameters.instance_id;

    let mut row = Graph {
        graph_id,
        instance_id,
        status: GraphStatus::OperatorPresigned.to_string(),
        kickoff_index: 0,
        operator_pubkey: graph.parameters.operator_pubkey.to_string(),
        cur_prekickoff_txid: Some(graph.cur_prekickoff.tx().compute_txid().into()),
        kickoff_txid: Some(graph.kickoff.tx().compute_txid().into()),
        watchtower_challenge_init_txid: Some(
            graph.watchtower_challenge_init.tx().compute_txid().into(),
        ),
        assert_funding_txid: Some(graph.publication.unsigned_funding().compute_txid().into()),
        assert_complete_txid: Some(graph.publication.complete.unsigned().compute_txid().into()),
        watchtower_challenge_timeout_txids: graph
            .watchtower_challenge_timeouts
            .iter()
            .map(|t| t.tx().compute_txid().into())
            .collect(),
        ..Default::default()
    };
    let simplified = graph.to_simplified().unwrap();
    let definition_hash = hex::encode(simplified.parameters_hash().unwrap());
    row.definition_hash = definition_hash.clone();
    let raw_data = serde_json::to_string(&simplified).unwrap();
    {
        let mut storage = deps.local_db.acquire().await.unwrap();
        storage.upsert_graph_definition(&row).await.unwrap();
        storage
            .upsert_graph_raw_data(
                instance_id,
                GraphRawData { graph_id, raw_data, created_at: 0, updated_at: 0 },
                &definition_hash,
            )
            .await
            .unwrap();
        storage
            .transition_graph_status(
                instance_id,
                graph_id,
                GraphStatus::Disprove,
                store::GraphStatusSource::ChainReconcile,
                None,
            )
            .await
            .unwrap();
    }
    row.status = GraphStatus::Disprove.to_string();

    // Confirm PreKickoff -> Kickoff -> Challenge -> Funding -> Complete (Disprove reorged out).
    let pre = graph.cur_prekickoff.tx();
    let kickoff = graph.kickoff.tx();
    let connector_a = graph.kickoff.connector_a_input().unwrap().outpoint;
    let challenge = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![generate_default_tx_in(&Input {
            outpoint: connector_a,
            amount: Amount::from_sat(1000),
        })],
        output: vec![
            TxOut { value: Amount::from_sat(1000), script_pubkey: p2a_output().script_pubkey },
            TxOut {
                value: Amount::ZERO,
                script_pubkey: ScriptBuf::from_bytes(vec![
                    0x6a, 20, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                ]),
            },
        ],
    };
    let wci = graph.watchtower_challenge_init.tx();
    let funding = graph.publication.unsigned_funding();
    let complete = graph.publication.complete.unsigned();
    let timeout = graph.publication.timeout.unsigned();
    let take2 = graph.take2.tx();
    btc_mock.set_tx(pre.compute_txid(), to_esplora_tx(pre, true, Some(90)));
    btc_mock.set_tx(kickoff.compute_txid(), to_esplora_tx(kickoff, true, Some(91)));
    btc_mock.set_tx(challenge.compute_txid(), to_esplora_tx(&challenge, true, Some(92)));
    btc_mock.set_tx(wci.compute_txid(), to_esplora_tx(wci, true, Some(92)));
    btc_mock.set_tx(funding.compute_txid(), to_esplora_tx(funding, true, Some(93)));
    btc_mock.set_tx(complete.compute_txid(), to_esplora_tx(complete, true, Some(94)));
    btc_mock.set_tx(timeout.compute_txid(), to_esplora_tx(timeout, false, None));
    btc_mock.set_tx(take2.compute_txid(), to_esplora_tx(take2, false, None));
    for tx in [
        graph.quick_challenge.tx(),
        graph.challenge_incomplete_kickoff.tx(),
        graph.operator_commit_timeout.tx(),
    ]
    .into_iter()
    .chain(graph.operator_challenge_nacks.iter().map(|t| t.tx()))
    .chain(graph.watchtower_challenge_timeouts.iter().map(|t| t.tx()))
    {
        btc_mock.set_tx(tx.compute_txid(), to_esplora_tx(tx, false, None));
    }
    btc_mock.set_height(95);

    let set_gw = |status| {
        goat_mock.set_withdraw_data(
            *graph_id.as_bytes(),
            Ok(WithdrawData {
                status,
                pegin_txid: [0; 32],
                operator_address: [0; 20],
                instance_id: *instance_id.as_bytes(),
                lock_amount: Default::default(),
                btc_block_height_withdraw: Default::default(),
            }),
        );
    };

    // 1. Gateway NOT settled yet -> reorg rolls back to Challenge and emits AssertSent.
    set_gw(WithdrawStatus::Processing);
    let scan = gather_chain_scan(
        &deps.local_db,
        &deps.btc_client,
        &deps.goat_client,
        &row,
        GraphStatus::Disprove,
        95,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(scan.stage, GraphStatus::Challenge);
    assert!(
        scan.signals.contains(&PegoutSignal::AssertSent { assert_txid: complete.compute_txid() })
    );

    // 2. Gateway ALREADY Disproved -> must stay Disprove and never emit AssertSent/AssertReady.
    set_gw(WithdrawStatus::Disproved);
    let scan = gather_chain_scan(
        &deps.local_db,
        &deps.btc_client,
        &deps.goat_client,
        &row,
        GraphStatus::Disprove,
        96,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(scan.stage, GraphStatus::Disprove);
    assert!(
        !scan
            .signals
            .iter()
            .any(|s| matches!(s, PegoutSignal::AssertSent { .. } | PegoutSignal::AssertReady))
    );

    // 3. Complete reorged out while status is Challenge, but Gateway ALREADY Complete ->
    //    must move to OperatorTake2 and never reopen AssertReady.
    btc_mock.set_tx(complete.compute_txid(), to_esplora_tx(complete, false, None));
    row.status = GraphStatus::Challenge.to_string();
    set_gw(WithdrawStatus::Complete);
    let scan = gather_chain_scan(
        &deps.local_db,
        &deps.btc_client,
        &deps.goat_client,
        &row,
        GraphStatus::Challenge,
        97,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(scan.stage, GraphStatus::OperatorTake2);
    assert!(
        !scan
            .signals
            .iter()
            .any(|s| matches!(s, PegoutSignal::AssertSent { .. } | PegoutSignal::AssertReady))
    );
}

fn make_anchor_parent(tag: u8, _input_sats: u64, output_sats: u64) -> Transaction {
    Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(make_txid(tag), 0),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::default(),
        }],
        output: vec![
            TxOut {
                value: Amount::from_sat(output_sats),
                script_pubkey: ScriptBuf::new_op_return([tag]),
            },
            p2a_output(),
        ],
    }
}

fn make_utxo(tag: u8, value: u64, confirmed: bool) -> Utxo {
    Utxo {
        txid: make_txid(tag),
        vout: 0,
        status: TxStatus {
            confirmed,
            block_height: confirmed.then_some(50),
            block_hash: None,
            block_time: None,
        },
        value: Amount::from_sat(value),
    }
}

#[tokio::test]
async fn reveal_batch_continues_past_first_and_middle_failures_and_bumps_pending() {
    if crate::env::rerun_on_regtest() {
        return;
    }
    unsafe {
        std::env::set_var(crate::env::ENV_BITVM_SECRET, "11".repeat(32));
        std::env::set_var("BTC_FEE_RATE", "10");
    }
    let (btc, btc_mock) = BTCClient::new_mock_client();
    let key = get_bitvm_key().unwrap();
    let address = node_p2wsh_address(get_network(), &key.public_key().into());
    btc_mock.set_address_utxos(
        address,
        vec![
            make_utxo(0xA1, 50_000, true),
            make_utxo(0xA2, 50_000, true),
            make_utxo(0xA3, 50_000, true),
            make_utxo(0xA4, 50_000, true),
            make_utxo(0xA5, 50_000, true),
            make_utxo(0xA6, 50_000, true),
        ],
    );

    let r0 = make_anchor_parent(1, 2_000, 1_660);
    let r1 = make_anchor_parent(2, 2_000, 1_660);
    let r2 = make_anchor_parent(3, 2_000, 1_660);
    let r3 = make_anchor_parent(4, 2_000, 1_660);
    let p0 = make_anchor_parent(5, 2_000, 1_660);
    let p1 = make_anchor_parent(6, 2_000, 1_660);
    btc_mock.set_tx(p0.compute_txid(), to_esplora_tx(&p0, false, None));
    btc_mock.set_tx(p1.compute_txid(), to_esplora_tx(&p1, false, None));

    // Fail the first and middle missing Reveals (both package and parent fallback).
    btc_mock.fail_broadcast(r0.compute_txid(), "mempool min fee not met (r0)");
    btc_mock.fail_broadcast(r2.compute_txid(), "mempool min fee not met (r2)");

    let mut bumper = anchor_bumper(&btc).await;
    assert!(bumper.is_some());
    let missing = vec![
        (r0.clone(), Amount::from_sat(2_000)),
        (r1.clone(), Amount::from_sat(2_000)),
        (r2.clone(), Amount::from_sat(2_000)),
        (r3.clone(), Amount::from_sat(2_000)),
    ];
    let pending = vec![
        (p0.compute_txid(), Amount::from_sat(2_000)),
        (p1.compute_txid(), Amount::from_sat(2_000)),
    ];
    let outcome = broadcast_reveal_batch(&btc, &mut bumper, Uuid::nil(), &missing, &pending).await;

    assert_eq!(outcome.broadcast, 2);
    assert_eq!(outcome.failed.len(), 2);
    assert_eq!(outcome.failed[0].0, r0.compute_txid());
    assert_eq!(outcome.failed[1].0, r2.compute_txid());

    let broadcasted = btc_mock.broadcasted_txs();
    let txids: HashSet<Txid> = broadcasted.iter().map(|t| t.compute_txid()).collect();
    assert!(!txids.contains(&r0.compute_txid()));
    assert!(txids.contains(&r1.compute_txid()));
    assert!(!txids.contains(&r2.compute_txid()));
    assert!(txids.contains(&r3.compute_txid()));

    // Both pending Reveals received CPFP anchor children.
    let bumped_parents: HashSet<Txid> =
        broadcasted.iter().filter_map(|t| t.input.get(1).map(|i| i.previous_output.txid)).collect();
    assert!(bumped_parents.contains(&p0.compute_txid()));
    assert!(bumped_parents.contains(&p1.compute_txid()));

    // Every CPFP child spent a distinct confirmed wallet UTXO (no double-spend).
    let mut spent_coins = HashSet::new();
    for tx in &broadcasted {
        if tx.input.len() == 2 {
            assert!(spent_coins.insert(tx.input[0].previous_output), "wallet UTXO double-spent");
        }
    }
    assert_eq!(spent_coins.len(), 4);
}

#[tokio::test]
async fn reveal_batch_handles_insufficient_confirmed_utxos_and_clean_retry() {
    if crate::env::rerun_on_regtest() {
        return;
    }
    unsafe {
        std::env::set_var(crate::env::ENV_BITVM_SECRET, "22".repeat(32));
        std::env::set_var("BTC_FEE_RATE", "10");
    }
    let (btc, btc_mock) = BTCClient::new_mock_client();
    let key = get_bitvm_key().unwrap();
    let address = node_p2wsh_address(get_network(), &key.public_key().into());
    // Only 1 confirmed UTXO (plus 1 unconfirmed UTXO that AnchorBumper must ignore).
    btc_mock.set_address_utxos(
        address.clone(),
        vec![make_utxo(0xB1, 50_000, true), make_utxo(0xB2, 50_000, false)],
    );

    let r0 = make_anchor_parent(11, 2_000, 1_660);
    let r1 = make_anchor_parent(12, 2_000, 1_660);
    let r2 = make_anchor_parent(13, 2_000, 1_660);
    let p0 = make_anchor_parent(14, 2_000, 1_660);
    btc_mock.set_tx(p0.compute_txid(), to_esplora_tx(&p0, false, None));
    btc_mock.fail_broadcast(r1.compute_txid(), "transient relay failure");

    let mut bumper = anchor_bumper(&btc).await;
    let missing = vec![
        (r0.clone(), Amount::from_sat(2_000)),
        (r1.clone(), Amount::from_sat(2_000)),
        (r2.clone(), Amount::from_sat(2_000)),
    ];
    let pending = vec![(p0.compute_txid(), Amount::from_sat(2_000))];
    let outcome = broadcast_reveal_batch(&btc, &mut bumper, Uuid::nil(), &missing, &pending).await;

    // r0 used the single confirmed UTXO; r1 failed; r2 fell back to template fee; p0 did not abort.
    assert_eq!(outcome.broadcast, 2);
    assert_eq!(outcome.failed.len(), 1);
    assert_eq!(outcome.failed[0].0, r1.compute_txid());
    let broadcasted = btc_mock.broadcasted_txs();
    let txids: HashSet<Txid> = broadcasted.iter().map(|t| t.compute_txid()).collect();
    assert!(txids.contains(&r0.compute_txid()));
    assert!(!txids.contains(&r1.compute_txid()));
    assert!(txids.contains(&r2.compute_txid()));
    let spent_coins: Vec<OutPoint> = broadcasted
        .iter()
        .filter(|tx| tx.input.len() == 2)
        .map(|tx| tx.input[0].previous_output)
        .collect();
    assert_eq!(spent_coins, vec![OutPoint::new(make_txid(0xB1), 0)]);

    // Retry with only r1 still missing and no confirmed wallet UTXOs left -> broadcasts r1 at template fee.
    btc_mock.clear_broadcast_failure(&r1.compute_txid());
    btc_mock.clear_broadcasted_txs();
    btc_mock.set_address_utxos(address, vec![]);
    let mut retry_bumper = anchor_bumper(&btc).await;
    let retry = broadcast_reveal_batch(
        &btc,
        &mut retry_bumper,
        Uuid::nil(),
        &[(r1.clone(), Amount::from_sat(2_000))],
        &pending,
    )
    .await;
    assert!(retry.failed.is_empty());
    assert_eq!(retry.broadcast, 1);
    let retried = btc_mock.broadcasted_txs();
    assert_eq!(retried.len(), 1);
    assert_eq!(retried[0].compute_txid(), r1.compute_txid());
}

#[tokio::test]
async fn disprove_public_input_mismatch_succeeds_without_nonzero_reveals_or_gc() {
    if crate::env::rerun_on_regtest() {
        return;
    }
    unsafe {
        std::env::set_var(crate::env::ENV_BITVM_SECRET, "33".repeat(32));
    }
    let fix = multi_reveal_mismatch_fixture();
    let (deps, btc_mock, _goat_mock, _dir) = test_deps(Actor::Challenger).await;

    // Verify reveal_tx_stacks matches reveal_stacks on the full set.
    let full = fix
        .graph
        .publication
        .reveal_stacks(&[fix.reveal_zero_tx.clone(), fix.reveal_one_tx.clone()])
        .unwrap();
    let zero_only = fix.graph.publication.reveal_tx_stacks(0, &fix.reveal_zero_tx).unwrap();
    assert_eq!(&full[..zero_only.len()], zero_only.as_slice());

    // Fund challenger wallet so disprove can pay fees, and insert baseline graph row for candidate FK.
    let challenger_key = ChallengerMasterKey::new(get_bitvm_key().unwrap()).master_keypair();
    let challenger_addr = node_p2wsh_address(get_network(), &challenger_key.public_key().into());
    btc_mock.set_address_utxos(challenger_addr, vec![make_utxo(0xC1, 10_000_000, true)]);
    deps.local_db
        .acquire()
        .await
        .unwrap()
        .upsert_graph_definition(&Graph {
            graph_id: fix.graph.parameters.graph_id,
            instance_id: fix.graph.parameters.instance_parameters.instance_id,
            status: GraphStatus::OperatorPresigned.to_string(),
            definition_hash: "baseline".to_string(),
            operator_pubkey: fix.graph.parameters.operator_pubkey.to_string(),
            ..Default::default()
        })
        .await
        .unwrap();

    // Confirm Complete, CommitPubin, ACK, and ONLY Reveal 0 (Reveal 1 is MISSING; StarkRuntime unset).
    let complete = fix.graph.publication.complete.unsigned().clone();
    let complete_txid = complete.compute_txid();
    btc_mock.set_tx(complete_txid, to_esplora_tx(&complete, true, Some(100)));
    btc_mock.set_tx(
        fix.commit_pubin_tx.compute_txid(),
        to_esplora_tx(&fix.commit_pubin_tx, true, Some(98)),
    );
    btc_mock.set_tx(fix.ack_tx.compute_txid(), to_esplora_tx(&fix.ack_tx, true, Some(97)));
    btc_mock.set_tx(
        fix.reveal_zero_tx.compute_txid(),
        to_esplora_tx(&fix.reveal_zero_tx, true, Some(99)),
    );

    // Case 1: Reveal 1 completely unavailable + GC artifacts/StarkRuntime unavailable.
    match disprove(&deps, &fix.graph, complete_txid).await.unwrap() {
        Step::Retry { reason, .. } => assert!(reason.contains("Disprove"), "{reason}"),
        Step::Plan(_) => panic!("broadcasted Leaf 2 Disprove must wait for confirmation"),
    }
    let sent = btc_mock.broadcasted_txs();
    assert_eq!(sent.len(), 1);
    assert!(is_disprove(&sent[0], fix.graph.publication.connector_d()));

    // Case 2: Reveal 1 present on BTC mock with a corrupted/unparsable witness (clear candidates first).
    let (deps2, btc_mock2, _goat_mock2, _dir2) = test_deps(Actor::Challenger).await;
    let challenger_addr2 = node_p2wsh_address(get_network(), &challenger_key.public_key().into());
    btc_mock2.set_address_utxos(challenger_addr2, vec![make_utxo(0xC2, 10_000_000, true)]);
    deps2
        .local_db
        .acquire()
        .await
        .unwrap()
        .upsert_graph_definition(&Graph {
            graph_id: fix.graph.parameters.graph_id,
            instance_id: fix.graph.parameters.instance_parameters.instance_id,
            status: GraphStatus::OperatorPresigned.to_string(),
            definition_hash: "baseline".to_string(),
            operator_pubkey: fix.graph.parameters.operator_pubkey.to_string(),
            ..Default::default()
        })
        .await
        .unwrap();
    btc_mock2.set_tx(complete_txid, to_esplora_tx(&complete, true, Some(100)));
    btc_mock2.set_tx(
        fix.commit_pubin_tx.compute_txid(),
        to_esplora_tx(&fix.commit_pubin_tx, true, Some(98)),
    );
    btc_mock2.set_tx(fix.ack_tx.compute_txid(), to_esplora_tx(&fix.ack_tx, true, Some(97)));
    btc_mock2.set_tx(
        fix.reveal_zero_tx.compute_txid(),
        to_esplora_tx(&fix.reveal_zero_tx, true, Some(99)),
    );
    let mut bad_reveal_one = fix.reveal_one_tx.clone();
    bad_reveal_one.input[0].witness = Witness::from_slice(&[b"corrupt"]);
    btc_mock2
        .set_tx(fix.reveal_one_tx.compute_txid(), to_esplora_tx(&bad_reveal_one, true, Some(99)));
    match disprove(&deps2, &fix.graph, complete_txid).await.unwrap() {
        Step::Retry { reason, .. } => assert!(reason.contains("Disprove"), "{reason}"),
        Step::Plan(_) => panic!("broadcasted Leaf 2 Disprove must wait for confirmation"),
    }
    let sent2 = btc_mock2.broadcasted_txs();
    assert_eq!(sent2.len(), 1);
    assert!(is_disprove(&sent2[0], fix.graph.publication.connector_d()));
}
