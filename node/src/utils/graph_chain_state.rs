//! What both chains say about a graph: its stage and challenge branches.

use anyhow::{Result, anyhow, bail};
use bitcoin::{OutPoint, Transaction, Txid};
use bitvm_lib::stark_gc::publication::is_disprove;
use bitvm_lib::types::BitvmGcGraph;
use client::{btc_chain::BTCClient, goat_chain::GOATClient};
use goat::transactions::base::output_topology;
use goat::transactions::pre_signed::PreSignedTransaction;
use store::localdb::LocalDB;

use crate::aggregates::graph_scan::ChallengeSubStatus;
use client::goat_chain::DisproveTxType;
use store::{GraphStatus, GraphStatusTransitionOutcome};
use tracing::warn;
use uuid::Uuid;

use super::btc::{outpoint_spent_confirmed, outpoint_spent_txid, tx_confirmed, tx_visible};
use super::graph_store::update_graph_status;

/// Re-derive the graph's stage from both chains and record it
/// (ChainReconcile); a stale stage is ignored with a warning.
pub(crate) async fn refresh_graph(
    local_db: &LocalDB,
    btc_client: &BTCClient,
    goat_client: &GOATClient,
    instance_id: Uuid,
    graph_id: Uuid,
    graph: &BitvmGcGraph,
) -> Result<()> {
    if graph.parameters.instance_parameters.instance_id != instance_id
        || graph.parameters.graph_id != graph_id
    {
        bail!(
            "refuse to refresh graph {instance_id}:{graph_id} with mismatched graph parameters {}:{}",
            graph.parameters.instance_parameters.instance_id,
            graph.parameters.graph_id
        );
    }

    let scan = scan_graph_chain_state(btc_client, goat_client, graph).await?;
    let outcome = update_graph_status(
        local_db,
        instance_id,
        graph_id,
        scan.status,
        Some(scan.sub_status.clone()),
    )
    .await?;
    match outcome {
        GraphStatusTransitionOutcome::Applied | GraphStatusTransitionOutcome::AlreadyCurrent => {
            let d = scan.disprove.filter(|d| d.disprove_type == DisproveTxType::Disprove);
            local_db
                .acquire()
                .await?
                .reconcile_graph_spends(
                    graph_id,
                    scan.challenge_txid,
                    d.map(|d| d.challenge_finish_txid),
                )
                .await?;
        }
        GraphStatusTransitionOutcome::Rejected { current } => warn!(
            "ignore stale chain scan for graph {instance_id}:{graph_id}: candidate={}, current={current}",
            scan.status
        ),
        GraphStatusTransitionOutcome::NotFound => {
            warn!("graph {instance_id}:{graph_id} disappeared while applying chain scan")
        }
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub(crate) struct DetectedDisprove {
    pub(crate) disprove_type: DisproveTxType,
    pub(crate) index: usize,
    pub(crate) challenge_finish_txid: Txid,
}

/// What both chains say about a graph's transactions: the stage it reached
/// and, in a challenge, how far each branch got.
#[derive(Clone, Debug)]
pub(crate) struct GraphChainScan {
    pub(crate) status: GraphStatus,
    pub(crate) sub_status: ChallengeSubStatus,
    pub(crate) challenge_txid: Option<Txid>,
    pub(crate) disprove: Option<DetectedDisprove>,
}

#[cfg(test)]
impl GraphChainScan {
    pub(crate) fn for_test(status: GraphStatus) -> Self {
        Self {
            status,
            sub_status: ChallengeSubStatus::default(),
            challenge_txid: None,
            disprove: None,
        }
    }
}

fn initial_challenge_sub_status(watchtower_num: usize) -> ChallengeSubStatus {
    let mut sub_status = ChallengeSubStatus::default();
    sub_status.watchtower_challenge_status.resize(watchtower_num, false);
    sub_status
}

fn connector_a_outpoint(graph: &BitvmGcGraph) -> Result<OutPoint> {
    graph
        .kickoff
        .connector_a_input()
        .map(|input| input.outpoint)
        .map_err(|e| anyhow!("failed to get connector-a input: {e}"))
}

/// Read the actual confirmed spender, including its broadcast-time outputs.
/// Missing or inconsistent backend data must not become a terminal graph fact.
async fn confirmed_connector_spend(
    client: &BTCClient,
    outpoint: OutPoint,
) -> Result<Option<Transaction>> {
    let Some(txid) = outpoint_spent_confirmed(client, &outpoint.txid, outpoint.vout as u64).await?
    else {
        return Ok(None);
    };
    let tx = client
        .get_tx(&txid)
        .await?
        .ok_or_else(|| anyhow!("confirmed connector spender {txid} is unavailable"))?;
    anyhow::ensure!(
        tx.compute_txid() == txid,
        "connector spender transaction hash mismatch: {txid}"
    );
    anyhow::ensure!(
        tx.input.iter().any(|input| input.previous_output == outpoint),
        "transaction {txid} does not spend connector {outpoint}"
    );
    Ok(Some(tx))
}

/// SIGHASH_NONE commits to version, locktime and the input structure, while
/// allowing the broadcaster to choose outputs. Witnesses are not template data.
fn matches_presigned_inputs(actual: &Transaction, template: &Transaction) -> bool {
    actual.version == template.version
        && actual.lock_time == template.lock_time
        && actual.input.len() == template.input.len()
        && actual.input.iter().zip(&template.input).all(|(a, b)| {
            a.previous_output == b.previous_output
                && a.sequence == b.sequence
                && a.script_sig == b.script_sig
        })
}

fn classify_connector_spend(
    tx: &Transaction,
    candidates: &[(DisproveTxType, usize, &Transaction)],
    takes: &[Txid],
    connector_d: Option<OutPoint>,
) -> Result<Option<DetectedDisprove>> {
    let txid = tx.compute_txid();
    if takes.contains(&txid) {
        return Ok(None);
    }
    if let Some(d) = connector_d {
        anyhow::ensure!(
            is_disprove(tx, d),
            "unrecognized Complete:D spend {txid}, settlement suspended"
        );
        return Ok(Some(DetectedDisprove {
            disprove_type: DisproveTxType::Disprove,
            index: 0,
            challenge_finish_txid: txid,
        }));
    }
    for (kind, index, template) in candidates {
        if matches_presigned_inputs(tx, template) {
            return Ok(Some(DetectedDisprove {
                disprove_type: *kind,
                index: *index,
                challenge_finish_txid: txid,
            }));
        }
    }
    warn!(
        event = "graph_scan",
        txid = %txid,
        "connector spent by an unrecognized transaction; not treated as a disprove"
    );
    Ok(None)
}

async fn detect_guardian_disprove(
    btc_client: &BTCClient,
    graph: &BitvmGcGraph,
) -> Result<Option<DetectedDisprove>> {
    let guardian = graph
        .kickoff
        .guardian_connector_input()
        .map_err(|error| anyhow!("failed to get guardian connector input: {error}"))?
        .outpoint;
    let Some(tx) = confirmed_connector_spend(btc_client, guardian).await? else {
        return Ok(None);
    };
    classify_connector_spend(
        &tx,
        &[
            (DisproveTxType::QuickChallenge, 0, graph.quick_challenge.tx()),
            (
                DisproveTxType::ChallengeIncompleteKickoff,
                0,
                graph.challenge_incomplete_kickoff.tx(),
            ),
        ],
        &[graph.take1.tx().compute_txid(), graph.take2.tx().compute_txid()],
        None,
    )
}

async fn detect_connector_d_disprove(
    btc_client: &BTCClient,
    graph: &BitvmGcGraph,
) -> Result<Option<DetectedDisprove>> {
    let d = graph.publication.connector_d();
    let Some(tx) = confirmed_connector_spend(btc_client, d).await? else { return Ok(None) };
    classify_connector_spend(&tx, &[], &[graph.take2.tx().compute_txid()], Some(d))
}

async fn detect_watchtower_flow_disprove(
    btc_client: &BTCClient,
    graph: &BitvmGcGraph,
) -> Result<Option<DetectedDisprove>> {
    for (index, nack) in graph.operator_challenge_nacks.iter().enumerate() {
        let txid = nack.tx().compute_txid();
        if tx_confirmed(btc_client, &txid).await? {
            return Ok(Some(DetectedDisprove {
                disprove_type: DisproveTxType::OperatorChallengeNack,
                index,
                challenge_finish_txid: txid,
            }));
        }
    }

    let txid = graph.operator_commit_timeout.tx().compute_txid();
    if tx_confirmed(btc_client, &txid).await? {
        return Ok(Some(DetectedDisprove {
            disprove_type: DisproveTxType::OperatorCommitTimeout,
            index: 0,
            challenge_finish_txid: txid,
        }));
    }

    Ok(None)
}

async fn initial_graph_stage(
    goat_client: &GOATClient,
    graph_id: Uuid,
    prekickoff_confirmed: bool,
    committee_presigned: bool,
) -> Result<GraphStatus> {
    if prekickoff_confirmed {
        return Ok(GraphStatus::PreKickoff);
    }
    // Before Bitcoin progress, GraphData is still needed to recognize an L2-posted graph.
    let graph_data = goat_client.gateway_get_graph_data(&graph_id).await?;
    Ok(if graph_data.operator_pubkey != [0; 32] {
        GraphStatus::OperatorDataPushed
    } else if committee_presigned {
        GraphStatus::CommitteePresigned
    } else {
        GraphStatus::OperatorPresigned
    })
}

#[cfg(test)]
mod liveness_tests;

pub(crate) async fn scan_graph_chain_state(
    btc_client: &BTCClient,
    goat_client: &GOATClient,
    graph: &BitvmGcGraph,
) -> Result<GraphChainScan> {
    let graph_id = graph.parameters.graph_id;
    let watchtower_num = graph.parameters.watchtower_pubkeys.len();
    let mut sub_status = initial_challenge_sub_status(watchtower_num);
    // Derive the candidate from the graph and both chains, rather than using
    // the locally persisted status as the scan start. The stored status is a
    // projection and can be stale after a restart or missed listener event.
    let prekickoff_txid = graph.cur_prekickoff.tx().compute_txid();
    let kickoff_txid = graph.kickoff.tx().compute_txid();
    let take1_txid = graph.take1.tx().compute_txid();
    let take2_txid = graph.take2.tx().compute_txid();
    let prekickoff_confirmed = tx_confirmed(btc_client, &prekickoff_txid).await?;
    let mut current_status = initial_graph_stage(
        goat_client,
        graph_id,
        prekickoff_confirmed,
        graph.committee_pre_signed(),
    )
    .await?;
    if !prekickoff_confirmed {
        return Ok(GraphChainScan {
            status: current_status,
            sub_status,
            challenge_txid: None,
            disprove: None,
        });
    }
    // check Kickoff/SkipKickoff. Only a confirmed spend decides: Skipped is
    // closed and never scanned again, so a Skip-Kickoff that is only in the
    // mempool must not hide the Kickoff that replaces it, and a mempool
    // Kickoff replaced by the Skip must not strand the graph at OperatorKickOff.
    let kickoff_connector_vout = output_topology::prekickoff::kickoff_connector() as u64;
    let kickoff_connector_spent =
        outpoint_spent_confirmed(btc_client, &prekickoff_txid, kickoff_connector_vout).await?;
    match kickoff_connector_spent {
        Some(spent_txid) if spent_txid != kickoff_txid => {
            return Ok(GraphChainScan {
                status: GraphStatus::Skipped,
                sub_status,
                challenge_txid: None,
                disprove: None,
            });
        }
        Some(_) => current_status = GraphStatus::OperatorKickOff,
        None => {
            return Ok(GraphChainScan {
                status: GraphStatus::PreKickoff,
                sub_status,
                challenge_txid: None,
                disprove: None,
            });
        }
    }

    let publication = &graph.publication;
    let a = confirmed_connector_spend(btc_client, connector_a_outpoint(graph)?).await?;
    let challenge_txid = a
        .as_ref()
        .filter(|tx| publication.funding_for_challenge(Some(tx)).is_ok())
        .map(Transaction::compute_txid);
    if a.as_ref().is_some_and(|tx| tx.compute_txid() == take1_txid) {
        return Ok(GraphChainScan {
            status: GraphStatus::OperatorTake1,
            sub_status,
            challenge_txid: None,
            disprove: None,
        });
    }

    // A reorg can remove Challenge while C and the entire publication remain confirmed.
    let timeout = publication.timeout.unsigned().compute_txid();
    let failure = if let Some(d) = detect_guardian_disprove(btc_client, graph).await? {
        Some(d)
    } else if tx_confirmed(btc_client, &timeout).await? {
        Some(DetectedDisprove {
            disprove_type: DisproveTxType::AssertTimeout,
            index: 0,
            challenge_finish_txid: timeout,
        })
    } else if let Some(d) = detect_connector_d_disprove(btc_client, graph).await? {
        Some(d)
    } else {
        detect_watchtower_flow_disprove(btc_client, graph).await?
    };
    if let Some(disprove) = failure {
        sub_status.disprove_type = Some(disprove.disprove_type);
        sub_status.disprove_index = disprove.index as i32;
        return Ok(GraphChainScan {
            status: GraphStatus::Disprove,
            sub_status,
            challenge_txid,
            disprove: Some(disprove),
        });
    }
    if tx_confirmed(btc_client, &take2_txid).await? {
        return Ok(GraphChainScan {
            status: GraphStatus::OperatorTake2,
            sub_status,
            challenge_txid,
            disprove: None,
        });
    }
    sub_status.funding_confirmed =
        tx_confirmed(btc_client, &publication.unsigned_funding().compute_txid()).await?;
    if sub_status.funding_confirmed || challenge_txid.is_some() {
        current_status = GraphStatus::Challenge;
        let watchtower_challenge_init_txid = graph.watchtower_challenge_init.tx().compute_txid();
        let watchtower_challenge_init_on_chain =
            tx_visible(btc_client, &watchtower_challenge_init_txid).await?;
        if watchtower_challenge_init_on_chain {
            for watchtower_index in 0..watchtower_num {
                let watchtower_vout =
                    output_topology::watchtower_challenge_init::watchtower_connector(
                        watchtower_index,
                    ) as u64;
                let spent = outpoint_spent_txid(
                    btc_client,
                    &watchtower_challenge_init_txid,
                    watchtower_vout,
                )
                .await?
                .is_some();
                if let Some(status) =
                    sub_status.watchtower_challenge_status.get_mut(watchtower_index)
                {
                    *status = spent;
                }
            }
        }
    }

    Ok(GraphChainScan { status: current_status, sub_status, challenge_txid, disprove: None })
}

#[cfg(test)]
mod disprove_tests {
    use super::*;
    use bitcoin::{Amount, ScriptBuf, TxIn, TxOut, hashes::Hash};

    fn outpoint(tag: u8) -> OutPoint {
        OutPoint { txid: Txid::from_byte_array([tag; 32]), vout: u32::from(tag) }
    }
    fn template(inputs: &[OutPoint]) -> Transaction {
        Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: inputs
                .iter()
                .map(|outpoint| TxIn { previous_output: *outpoint, ..Default::default() })
                .collect(),
            output: vec![],
        }
    }
    fn output(script: &[u8]) -> TxOut {
        TxOut {
            value: Amount::from_sat(330),
            script_pubkey: ScriptBuf::from_bytes(script.to_vec()),
        }
    }
    fn api_tx(tx: &Transaction, confirmed: bool) -> esplora_client::Tx {
        esplora_client::Tx {
            txid: tx.compute_txid(),
            version: tx.version.0,
            locktime: tx.lock_time.to_consensus_u32(),
            vin: tx
                .input
                .iter()
                .map(|input| esplora_client::Vin {
                    txid: input.previous_output.txid,
                    vout: input.previous_output.vout,
                    prevout: None,
                    scriptsig: input.script_sig.clone(),
                    witness: input.witness.to_vec(),
                    sequence: input.sequence.0,
                    is_coinbase: false,
                })
                .collect(),
            vout: tx
                .output
                .iter()
                .map(|o| esplora_client::Vout {
                    value: o.value.to_sat(),
                    scriptpubkey: o.script_pubkey.clone(),
                })
                .collect(),
            size: tx.total_size(),
            weight: tx.weight().to_wu(),
            fee: 0,
            status: esplora_client::TxStatus {
                confirmed,
                block_height: confirmed.then_some(10),
                block_hash: None,
                block_time: None,
            },
        }
    }
    fn spend_status(txid: Txid) -> esplora_client::OutputStatus {
        esplora_client::OutputStatus { spent: true, txid: Some(txid), vin: Some(0), status: None }
    }

    #[test]
    fn guardian_challenges_ignore_change_and_anchor_outputs_and_keep_actual_txid() {
        let guardian = outpoint(1);
        let quick = template(&[guardian, outpoint(2)]);
        let incomplete = template(&[guardian, outpoint(3)]);
        let candidates = [
            (DisproveTxType::QuickChallenge, 0, &quick),
            (DisproveTxType::ChallengeIncompleteKickoff, 0, &incomplete),
        ];
        for (kind, source) in [
            (DisproveTxType::QuickChallenge, &quick),
            (DisproveTxType::ChallengeIncompleteKickoff, &incomplete),
        ] {
            for outputs in
                [vec![output(&[0x51])], vec![output(&[0x51]), output(&[0x51, 0x02, 0x4e, 0x73])]]
            {
                let mut actual = source.clone();
                actual.output = outputs;
                assert_ne!(actual.compute_txid(), source.compute_txid());
                let result =
                    classify_connector_spend(&actual, &candidates, &[], None).unwrap().unwrap();
                assert_eq!(result.disprove_type, kind);
                assert_eq!(result.challenge_finish_txid, actual.compute_txid());
            }
        }
    }

    #[test]
    fn both_evidence_paths_require_only_the_unique_time_based_d_input() {
        let d = outpoint(5);
        let mut tx = template(&[outpoint(1), d]);
        for seq in [0x00400000, 0x00400012, 0x7fffffff] {
            tx.input[1].sequence = bitcoin::Sequence(seq);
            let result = classify_connector_spend(&tx, &[], &[], Some(d)).unwrap().unwrap();
            assert_eq!(result.disprove_type, DisproveTxType::Disprove);
            assert_eq!(result.challenge_finish_txid, tx.compute_txid());
        }
        tx.input[0].sequence = bitcoin::Sequence(0x00400000);
        for seq in [1, 0x80400000] {
            tx.input[1].sequence = bitcoin::Sequence(seq);
            assert!(classify_connector_spend(&tx, &[], &[], Some(d)).is_err());
        }
        assert!(
            classify_connector_spend(&tx, &[], &[tx.compute_txid()], Some(d)).unwrap().is_none()
        );
        tx.input[1].sequence = bitcoin::Sequence(0x00400000);
        tx.version = bitcoin::transaction::Version::ONE;
        assert!(!is_disprove(&tx, d));
        tx.version = bitcoin::transaction::Version::TWO;
        tx.input[0].previous_output = d;
        assert!(!is_disprove(&tx, d));
    }

    #[test]
    fn takes_are_excluded_and_unknown_or_changed_inputs_are_not_disproves() {
        let candidate = template(&[outpoint(1), outpoint(2)]);
        let candidates = [(DisproveTxType::QuickChallenge, 0, &candidate)];
        for tag in [3, 4] {
            let take = template(&[outpoint(1), outpoint(tag)]);
            assert!(
                classify_connector_spend(&take, &candidates, &[take.compute_txid()], None)
                    .unwrap()
                    .is_none()
            );
            // An operator key-path spend looks like this: ignored, never an error.
            assert!(classify_connector_spend(&take, &candidates, &[], None).unwrap().is_none());
        }
        let mut changed = candidate.clone();
        changed.input[0].sequence = bitcoin::Sequence(10);
        assert!(classify_connector_spend(&changed, &candidates, &[], None).unwrap().is_none());
        changed = candidate.clone();
        changed.input.swap(0, 1);
        assert!(classify_connector_spend(&changed, &candidates, &[], None).unwrap().is_none());
    }

    #[tokio::test]
    async fn only_confirmed_actual_connector_spends_are_loaded() {
        let (btc, mock) = BTCClient::new_mock_client();
        let connector = outpoint(1);
        assert!(confirmed_connector_spend(&btc, connector).await.unwrap().is_none());
        let mut tx = template(&[connector, outpoint(2)]);
        tx.output.push(output(&[0x51]));
        mock.set_tx(tx.compute_txid(), api_tx(&tx, false));
        mock.set_output_status(
            connector.txid,
            connector.vout as u64,
            spend_status(tx.compute_txid()),
        );
        assert!(confirmed_connector_spend(&btc, connector).await.unwrap().is_none());
        mock.set_tx(tx.compute_txid(), api_tx(&tx, true));
        let actual = confirmed_connector_spend(&btc, connector).await.unwrap().unwrap();
        assert_eq!(actual, tx);
    }

    #[tokio::test]
    async fn unavailable_or_inconsistent_spender_data_returns_error_for_retry() {
        let (btc, mock) = BTCClient::new_mock_client();
        let connector = outpoint(1);
        let missing = Txid::from_byte_array([99; 32]);
        mock.set_output_status(connector.txid, connector.vout as u64, spend_status(missing));
        assert!(confirmed_connector_spend(&btc, connector).await.is_err());
        let tx = template(&[outpoint(2)]);
        mock.set_tx(missing, api_tx(&tx, true));
        assert!(
            confirmed_connector_spend(&btc, connector)
                .await
                .unwrap_err()
                .to_string()
                .contains("hash mismatch")
        );
        mock.set_tx(tx.compute_txid(), api_tx(&tx, true));
        mock.set_output_status(
            connector.txid,
            connector.vout as u64,
            spend_status(tx.compute_txid()),
        );
        assert!(
            confirmed_connector_spend(&btc, connector)
                .await
                .unwrap_err()
                .to_string()
                .contains("does not spend connector")
        );
    }
}
