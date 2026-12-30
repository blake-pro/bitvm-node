//! Jobs for kickoff, challenges and withdraw settlement.
//!
//! Jobs query chain state before taking action. A mempool spend does not settle
//! a slot; pending transactions are checked again until confirmed, and local
//! broadcasts can be repeated if the transaction disappears.

use super::graph::{GraphPlan, graph_pulled_event, slot_ref};
use super::graph_fetch::fetch_and_store_graph;
use super::graph_jobs::Step;
use super::graph_pegout::{
    JOB_ASSERT_TIMEOUT, JOB_CHALLENGE_ACK, JOB_CHALLENGE_KICKOFF, JOB_CHALLENGE_NACK,
    JOB_COMMIT_PUBIN, JOB_COMMIT_TIMEOUT, JOB_DISPROVE, JOB_ENFORCE_PREVIOUS_SLOT,
    JOB_FINISH_DISPROVED, JOB_FINISH_HAPPY, JOB_FINISH_UNHAPPY, JOB_KICKOFF, JOB_PROCEED_WITHDRAW,
    JOB_PROVER_ASSERT, JOB_SETTLE_PREDECESSORS, JOB_TAKE1, JOB_TAKE2, JOB_WATCHTOWER_CHALLENGE,
    JOB_WATCHTOWER_CHALLENGE_INIT, JOB_WATCHTOWER_PROOF_TIMEOUT, JOB_WATCHTOWER_TIMEOUT,
    KickoffConnectorSpend, KickoffParams, LocalSlot, PegoutSignal, SlotFacts, SlotVerdict,
    decide_slot,
};
use super::graph_scan::{connector_zero_taken, prekickoff_input_spent};
use super::instance::{PeginDeadlines, TxFact};
use super::jobs::{JobDeps, Plan, local_operator};
use crate::engine_bridge::submit_event;
use crate::env::{get_bitvm_key, get_network};
use crate::gc_artifact_store::StarkRuntime;
use crate::metrics_service::node_metrics_state;
use crate::utils::*;
use anyhow::{Context, Result, anyhow, bail};
use bitvm_lib::stark_gc::publication::Evidence;
use goat::connectors::base::TaprootConnector;
use std::collections::{HashMap, HashSet};

use bitcoin::{Amount, Txid};
use bitvm_lib::actors::Actor;
use bitvm_lib::challenger::*;
use bitvm_lib::keys::{ChallengerMasterKey, WatchtowerMasterKey};
use bitvm_lib::operator::*;
use bitvm_lib::types::BitvmGcGraph;
use client::goat_chain::{DisproveTxType, WithdrawStatus};
use goat::transactions::base::output_topology;
use goat::transactions::pre_signed::PreSignedTransaction;
use goat::wots::{Wots, Wots96};
use std::str::FromStr;
use store::localdb::{GraphQuery, LocalDB};
use store::{Graph, GraphStatus, InstanceBridgeInStatus, SerializableTxid};
use tracing::{error, info, warn};
use uuid::Uuid;

pub(super) async fn run_pegout_step(
    deps: &JobDeps,
    action: &str,
    graph_id: Uuid,
    params: &[u8],
) -> Result<Step> {
    match action {
        JOB_KICKOFF => kickoff(deps, graph_id, params).await,
        JOB_SETTLE_PREDECESSORS => settle_predecessors(deps, graph_id, params).await,
        _ => {
            let signal = PegoutSignal::decode(params).context("decode peg-out signal")?;
            let Some((row, graph)) = load_graph(&deps.local_db, graph_id).await? else {
                return Step::ignore("graph not stored locally");
            };
            settlement_step(deps, action, &row, graph, signal).await
        }
    }
}

async fn settlement_step(
    deps: &JobDeps,
    action: &str,
    row: &Graph,
    graph: BitvmGcGraph,
    signal: PegoutSignal,
) -> Result<Step> {
    use PegoutSignal::*;
    // A closed graph's branches are over; it may still owe the relayer's Goat
    // call, and its Pre-Kickoff still asks about the previous slot.
    let after_close = matches!(
        action,
        JOB_PROCEED_WITHDRAW
            | JOB_FINISH_HAPPY
            | JOB_FINISH_UNHAPPY
            | JOB_FINISH_DISPROVED
            | JOB_ENFORCE_PREVIOUS_SLOT
    );
    if closed(row) && !after_close {
        return Step::ignore(format!("graph is {}", row.status));
    }
    match (action, signal) {
        (JOB_ENFORCE_PREVIOUS_SLOT, _) => enforce_previous_slot(deps, &graph).await,
        (JOB_PROCEED_WITHDRAW, _) => proceed_withdraw(deps, row, &graph).await,
        (JOB_CHALLENGE_KICKOFF, _) => challenge_kickoff(deps, &graph).await,
        (JOB_WATCHTOWER_CHALLENGE_INIT, ChallengeSent { challenge_txid }) => {
            watchtower_challenge_init(deps, row, graph, challenge_txid).await
        }
        (JOB_WATCHTOWER_CHALLENGE, _) => watchtower_challenge(deps, row, &graph).await,
        (JOB_WATCHTOWER_PROOF_TIMEOUT, _) => watchtower_proof_timeout(row, &graph).await,
        (JOB_CHALLENGE_ACK, WatchtowerChallengeSent { watchtower_index }) => {
            challenge_ack(deps, row, &graph, watchtower_index).await
        }
        (JOB_WATCHTOWER_TIMEOUT, _) => watchtower_timeout(deps, row, graph).await,
        (JOB_CHALLENGE_NACK, NackReady { watchtower_index }) => {
            challenge_nack(deps, row, &graph, watchtower_index).await
        }
        (JOB_COMMIT_PUBIN, _) => commit_pubin(deps, &graph).await,
        (JOB_COMMIT_TIMEOUT, _) => commit_timeout(deps, row, &graph).await,
        (JOB_PROVER_ASSERT, _) => prover_assert(deps, graph).await,
        (JOB_ASSERT_TIMEOUT, AssertTimeoutReady) => assert_timeout(deps, &graph).await,
        (JOB_DISPROVE, AssertSent { assert_txid }) => disprove(deps, &graph, assert_txid).await,
        (
            JOB_FINISH_DISPROVED,
            DisproveSent { disprove_type, index, challenge_finish_txid, .. },
        ) => {
            if matches!(disprove_type, DisproveTxType::Disprove | DisproveTxType::AssertTimeout) {
                let tx = graph.publication.timeout.unsigned();
                let output = if disprove_type == DisproveTxType::Disprove {
                    graph.publication.connector_d()
                } else {
                    anyhow::ensure!(
                        tx.compute_txid() == challenge_finish_txid,
                        "wrong AssertTimeout"
                    );
                    tx.input[0].previous_output
                };
                if outpoint_spent_confirmed(&deps.btc_client, &output.txid, output.vout.into())
                    .await?
                    != Some(challenge_finish_txid)
                {
                    return Step::ignore("disconnected challenge finish");
                }
            }
            finish_disproved(
                deps,
                graph.parameters.graph_id,
                graph.kickoff.tx().compute_txid(),
                graph.take1.tx().compute_txid(),
                disprove_type,
                index,
                challenge_finish_txid,
            )
            .await
        }
        (JOB_TAKE1, _) => take1(deps, row, graph).await,
        (JOB_FINISH_HAPPY, _) => finish_happy(deps, &graph).await,
        (JOB_TAKE2, _) => take2(deps, row, graph).await,
        (JOB_FINISH_UNHAPPY, _) => finish_unhappy(deps, &graph).await,
        (action, signal) => bail!("{action} does not act on {signal:?}"),
    }
}

// ------------------------------------------------------------------ helpers

/// The graph row with its validated definition.
async fn load_graph(local_db: &LocalDB, graph_id: Uuid) -> Result<Option<(Graph, BitvmGcGraph)>> {
    let mut storage = local_db.acquire().await?;
    let Some(row) = storage.find_graph(&graph_id).await? else {
        return Ok(None);
    };
    let Some(definition) =
        load_validated_graph_definition(&mut storage, row.instance_id, graph_id).await?
    else {
        return Ok(None);
    };
    Ok(Some((row, BitvmGcGraph::from_simplified(&definition)?)))
}

fn status_of(row: &Graph) -> Option<GraphStatus> {
    GraphStatus::from_str(&row.status).ok()
}

/// Closed graphs only owe the relayer's Goat call; their branches are over.
fn closed(row: &Graph) -> bool {
    status_of(row).is_some_and(|status| status.is_closed())
}

fn block_secs(deps: &JobDeps) -> i64 {
    avg_block_time_secs(deps.btc_client.network()) as i64
}

/// Retry after `blocks` blocks (at least one).
fn after_blocks(deps: &JobDeps, reason: impl Into<String>, blocks: u64) -> Result<Step> {
    Step::retry(reason, block_secs(deps) * blocks.max(1) as i64)
}

/// What the chain says about an outpoint: a spend that is only in the mempool can still be
/// replaced, so a job waits on it instead of deciding on it.
enum Spend {
    Unspent,
    Pending(Txid),
    Confirmed(Txid),
}

async fn spend_of(btc: &client::btc_chain::BTCClient, txid: &Txid, vout: u64) -> Result<Spend> {
    Ok(match outpoint_spent_txid(btc, txid, vout).await? {
        None => Spend::Unspent,
        Some(spender) if btc.get_tx_status(&spender).await?.confirmed => Spend::Confirmed(spender),
        Some(spender) => Spend::Pending(spender),
    })
}

/// The step a connector's spend settles, `None` while it is unspent: a
/// confirmed spend ends the job, a pending one is looked at again.
fn settled_by(deps: &JobDeps, spend: &Spend, what: &str) -> Option<Result<Step>> {
    match spend {
        Spend::Unspent => None,
        Spend::Confirmed(by) => Some(Step::ignore(format!("{what} already spent by {by}"))),
        Spend::Pending(by) => {
            Some(after_blocks(deps, format!("{what} spent by unconfirmed {by}"), 1))
        }
    }
}

/// Whether one of the graph's transactions is confirmed, in the mempool or
/// nowhere.
enum Presence {
    Absent,
    Mempool,
    Confirmed,
}

async fn presence_of(btc: &client::btc_chain::BTCClient, txid: &Txid) -> Result<Presence> {
    Ok(match btc.get_tx_info(txid).await? {
        None => Presence::Absent,
        Some(tx) if tx.status.confirmed => Presence::Confirmed,
        Some(_) => Presence::Mempool,
    })
}

/// The step an own transaction's presence settles, `None` while it is absent.
fn present(deps: &JobDeps, presence: &Presence, what: &str) -> Option<Result<Step>> {
    match presence {
        Presence::Absent => None,
        Presence::Confirmed => Some(Step::ignore(format!("{what} is confirmed"))),
        Presence::Mempool => Some(after_blocks(deps, format!("{what} is in the mempool"), 1)),
    }
}

/// After a broadcast: look again next block, so a transaction that fell out
/// of the mempool is sent again and a confirmed one ends the job.
fn broadcast_pending(deps: &JobDeps, what: &str) -> Result<Step> {
    after_blocks(deps, format!("{what} broadcast; waiting for its confirmation"), 1)
}

/// The run's anchor bumper. Losing it costs only fee bumps, so an error is logged and the
/// transactions still go out at their template fee.
async fn anchor_bumper(btc: &client::btc_chain::BTCClient) -> Option<AnchorBumper> {
    AnchorBumper::new(btc).await.unwrap_or_else(|error| {
        alert("anchor_bump_unavailable");
        warn!(%error, "anchor children unavailable; using template fees");
        None
    })
}

/// Give an own transaction that sits in the mempool a child if the fee rate has outgrown it.
async fn bump_stuck(
    btc: &client::btc_chain::BTCClient,
    bumper: &mut Option<AnchorBumper>,
    txid: &Txid,
    input: Amount,
) {
    if let Err(error) = bump_pending(btc, bumper, txid, input).await {
        alert("anchor_bump_failed");
        warn!(%txid, %error, "could not add an anchor child");
    }
}

fn alert(reason: &str) {
    if let Some(metrics) = node_metrics_state() {
        metrics.record_instance_alert(reason);
    }
}

/// The step that ends an operator's kickoff job unless its withdraw is live
/// on Goat. `None` is a lagging Goat node (the `InitWithdraw` came from a
/// finalized block), so it is looked at again; any other status is over.
async fn step_unless_withdraw_live(
    deps: &JobDeps,
    graph_id: Uuid,
    tx_hash: &str,
) -> Result<Option<Step>> {
    Ok(match deps.goat_client.gateway_get_withdraw_data(&graph_id).await?.status {
        WithdrawStatus::Initialized => None,
        WithdrawStatus::None => {
            Some(after_blocks(deps, format!("withdraw {tx_hash} is not visible on Goat yet"), 1)?)
        }
        other => Some(Step::ignore(format!("withdraw {tx_hash} is {other:?}"))?),
    })
}

// ------------------------------------------------------------------- kickoff

/// Pre-Kickoff + Kickoff of the operator's graph; the apply queued it once
/// the previous slot settled.
async fn kickoff(deps: &JobDeps, graph_id: Uuid, params: &[u8]) -> Result<Step> {
    let params: KickoffParams = serde_json::from_slice(params).context("decode kickoff params")?;
    let Some((_, mut graph)) = load_graph(&deps.local_db, graph_id).await? else {
        return Step::ignore("graph not stored locally");
    };
    let (_, operator_pubkey) = local_operator()?;
    if graph.parameters.operator_pubkey != operator_pubkey {
        return Step::ignore("not this operator's graph");
    }
    if let Some(step) = step_unless_withdraw_live(deps, graph_id, &params.tx_hash).await? {
        return Ok(step);
    }
    let kickoff_txid = graph.kickoff.tx().compute_txid();
    let prekickoff_txid = graph.cur_prekickoff.tx().compute_txid();
    let kickoff_connector = output_topology::prekickoff::kickoff_connector() as u64;
    match outpoint_spent_txid(&deps.btc_client, &prekickoff_txid, kickoff_connector).await? {
        Some(spent_by) if spent_by != kickoff_txid => {
            if !deps.btc_client.get_tx_status(&spent_by).await?.confirmed {
                return after_blocks(
                    deps,
                    format!("kickoff connector spent by unconfirmed {spent_by}"),
                    1,
                );
            }
            return Step::ignore(format!("kickoff connector already spent by {spent_by}"));
        }
        // Broadcast but not confirmed: the retry below re-sends the CPFP
        // children an earlier attempt may not have reached.
        Some(_) if deps.btc_client.get_tx_status(&kickoff_txid).await?.confirmed => {
            return Step::ignore("already kicked off");
        }
        _ => {}
    }
    if let Some((outpoint, spent_by)) = prekickoff_input_spent(&deps.btc_client, &graph).await? {
        alert("operator_chain_dead");
        return Step::ignore(format!(
            "Pre-Kickoff can never confirm: {outpoint} was spent by {spent_by}"
        ));
    }
    operator_kickoff(&deps.btc_client, &mut graph).await?;
    info!(event = "graph_kickoff", graph_id = %graph_id, tx_hash = %params.tx_hash, "Pre-Kickoff and Kickoff broadcast");
    broadcast_pending(deps, &format!("Pre-Kickoff and Kickoff for withdraw {}", params.tx_hash))
}

/// Settle earlier operator slots in order: skip eligible slots, fetch missing
/// definitions and wait for unresolved slots. Completion unblocks kickoff.
async fn settle_predecessors(deps: &JobDeps, graph_id: Uuid, params: &[u8]) -> Result<Step> {
    let params: KickoffParams = serde_json::from_slice(params).context("decode kickoff params")?;
    let Some(row) = deps.local_db.acquire().await?.find_graph(&graph_id).await? else {
        return Step::ignore("graph not stored locally");
    };
    let (_, operator_pubkey) = local_operator()?;
    if row.operator_pubkey != operator_pubkey.to_string() {
        return Step::ignore("not this operator's graph");
    }
    if let Some(step) = step_unless_withdraw_live(deps, graph_id, &params.tx_hash).await? {
        return Ok(step);
    }
    let graph_nonce = row.kickoff_index as u64;
    let chain = ChainClock {
        height: i64::from(deps.btc_client.get_height().await?),
        deadlines: PeginDeadlines::from_env(),
    };
    for slot in first_open_slot(&deps.local_db, &row).await?..graph_nonce {
        let mut facts = slot_facts(deps, &row.operator_pubkey, slot, &chain).await?;
        let mut verdict = decide_slot(&facts, &row.operator_pubkey);
        if let SlotVerdict::Pull(lookup) = &verdict {
            match fetch_and_store_graph(
                &deps.local_db,
                &deps.btc_client,
                &deps.goat_client,
                &deps.publisher,
                lookup,
            )
            .await
            {
                Ok(Some(found)) => {
                    submit_event(
                        &deps.local_db,
                        graph_pulled_event(found.graph_id, found.instance_id, found.finalized)?,
                    )
                    .await?;
                    facts = slot_facts(deps, &row.operator_pubkey, slot, &chain).await?;
                    verdict = decide_slot(&facts, &row.operator_pubkey);
                }
                Ok(None) => {
                    return Step::retry(format!("slot {slot}: no peer served {lookup:?}"), 60);
                }
                Err(error) => {
                    return Step::retry(format!("slot {slot}: pull failed: {error:#}"), 60);
                }
            }
        }
        match verdict {
            SlotVerdict::Settled => continue,
            SlotVerdict::Pull(lookup) => {
                return Step::retry(format!("slot {slot}: still missing {lookup:?}"), 60);
            }
            SlotVerdict::Skip(premise) => {
                let Some(local) = facts.local else {
                    bail!("slot {slot} has no local copy to skip");
                };
                let Some((_, mut skipped)) = load_graph(&deps.local_db, local.graph_id).await?
                else {
                    bail!("slot {slot} definition disappeared");
                };
                if !operator_skip_graph(&deps.btc_client, &mut skipped).await? {
                    let reason = format!(
                        "slot {slot}: Kickoff connector cannot pay the Skip-Kickoff fee at the current rate"
                    );
                    warn!(event = "graph_skip", graph_id = %graph_id, skipped_graph_id = %local.graph_id, slot, reason = %reason, "earlier slot cannot be skipped yet");
                    alert("pegout_predecessor_stuck");
                    return after_blocks(deps, reason, 10);
                }
                info!(
                    event = "graph_skip",
                    graph_id = %graph_id,
                    skipped_graph_id = %local.graph_id,
                    slot,
                    premise,
                    "Pre-Kickoff and Skip-Kickoff of an earlier slot broadcast"
                );
                return after_blocks(deps, format!("skipped slot {slot} ({premise})"), 1);
            }
            SlotVerdict::Wait(reason) => return after_blocks(deps, reason, 1),
            SlotVerdict::Stuck(reason) => {
                warn!(event = "graph_skip", graph_id = %graph_id, slot, reason = %reason, "earlier slot needs manual handling");
                alert("pegout_predecessor_stuck");
                return after_blocks(deps, reason, 10);
            }
        }
    }
    let mut plan = GraphPlan::noted("every earlier slot is settled on chain");
    if graph_nonce > 0 {
        plan.wake_refs.push(slot_ref(&row.operator_pubkey, graph_nonce - 1));
    }
    Step::done(plan)
}

/// One past the operator's highest closed slot below this graph: the slots
/// under it were settled when it advanced.
async fn first_open_slot(local_db: &LocalDB, row: &Graph) -> Result<u64> {
    let closed: Vec<String> =
        GraphStatus::get_closed_status().iter().map(ToString::to_string).collect();
    let highest = local_db
        .acquire()
        .await?
        .get_operator_graphs(
            GraphQuery::default()
                .with_operator_pubkey(row.operator_pubkey.clone())
                .with_statuses(closed)
                .with_raw_condition(format!("kickoff_index < {}", row.kickoff_index))
                .with_order("kickoff_index DESC".to_string())
                .with_limit(1),
        )
        .await?
        .pop();
    Ok(highest.map(|graph| graph.kickoff_index as u64 + 1).unwrap_or(0))
}

/// Facts about one slot: the local copy, then the chain.
/// The Bitcoin height and peg-in deadlines a settle run judges every slot by.
struct ChainClock {
    height: i64,
    deadlines: PeginDeadlines,
}

async fn slot_facts(
    deps: &JobDeps,
    operator_pubkey: &str,
    slot: u64,
    chain: &ChainClock,
) -> Result<SlotFacts> {
    let mut facts = SlotFacts { slot, ..Default::default() };
    let (row, instance, definition) = {
        let mut storage = deps.local_db.acquire().await?;
        let Some(row) = storage.find_graph_by_operator_slot(operator_pubkey, slot as i64).await?
        else {
            return Ok(facts);
        };
        let instance = storage.find_instance(&row.instance_id).await?;
        let definition =
            load_validated_graph_definition(&mut storage, row.instance_id, row.graph_id).await?;
        (row, instance, definition)
    };
    let Some(definition) = definition else {
        return Ok(facts);
    };
    let graph = BitvmGcGraph::from_simplified(&definition)?;
    let btc = &deps.btc_client;
    let prekickoff_txid = graph.cur_prekickoff.tx().compute_txid();
    let kickoff_connector = output_topology::prekickoff::kickoff_connector() as u64;
    facts.kickoff_connector =
        match outpoint_spent_txid(btc, &prekickoff_txid, kickoff_connector).await? {
            Some(spent_by) if spent_by == graph.kickoff.tx().compute_txid() => {
                KickoffConnectorSpend::ByKickoff
            }
            // Settled only once the Skip / Force-Skip confirmed.
            Some(spent_by) if btc.get_tx_status(&spent_by).await?.confirmed => {
                KickoffConnectorSpend::ByOther
            }
            _ => KickoffConnectorSpend::Unspent,
        };
    if facts.kickoff_connector == KickoffConnectorSpend::Unspent
        && !tx_visible(btc, &prekickoff_txid).await?
    {
        facts.prekickoff_dead = prekickoff_input_spent(btc, &graph).await?.is_some();
    }
    facts.posted =
        deps.goat_client.gateway_get_graph_data(&row.graph_id).await?.operator_pubkey != [0u8; 32];
    facts.connector_zero_taken = connector_zero_taken(btc, &graph).await?.is_some();
    if let Some(instance) = &instance {
        if let Some(cancel) = &instance.pegin_cancel_txid {
            facts.cancel_confirmed = btc.get_tx_status(&cancel.0).await?.confirmed;
        }
        if let Some(confirm) = &instance.pegin_confirm_txid {
            facts.confirm = match btc.get_tx_info(&confirm.0).await? {
                None => TxFact::UNKNOWN,
                Some(tx) if tx.status.confirmed => TxFact {
                    confirmed: true,
                    block_height: tx.status.block_height.map(i64::from),
                    in_mempool: false,
                },
                Some(_) => TxFact::mempool(),
            };
        }
    }
    let finalized = graph.committee_pre_signed();
    if let Some(instance) = &instance {
        facts.past_abandon_height = chain
            .deadlines
            .abandon_height(instance.btc_height)
            .is_some_and(|abandon_height| chain.height >= abandon_height);
    }
    facts.local = Some(LocalSlot {
        graph_id: row.graph_id,
        instance_id: row.instance_id,
        status: GraphStatus::from_str(&row.status).map_err(|error| anyhow!("{error}"))?,
        finalized,
        instance_status: instance
            .as_ref()
            .and_then(|instance| InstanceBridgeInStatus::from_str(&instance.status).ok()),
    });
    Ok(facts)
}

// ---------------------------------------------------------------- challenger

/// Pre-Kickoff-N is on chain: the previous slot must have been kicked off and
/// settled, or skipped. Force-Skip it if Kickoff-(N−1) never appeared,
/// Quick-Challenge it if it is still unsettled. The previous definition comes
/// from the store or, if missing, from the relayer / committee.
async fn enforce_previous_slot(deps: &JobDeps, graph: &BitvmGcGraph) -> Result<Step> {
    let graph_nonce = graph.parameters.graph_nonce;
    if graph_nonce == 0 {
        return Step::ignore("first slot of the operator");
    }
    let btc = &deps.btc_client;
    // The scan saw the Pre-Kickoff confirmed; a read that disagrees (a lagging
    // backend, a reorg) is looked at again rather than ending the job.
    let prekickoff_txid = graph.cur_prekickoff.tx().compute_txid();
    if !tx_confirmed(btc, &prekickoff_txid).await? {
        return after_blocks(deps, "pre-kickoff is not confirmed yet", 1);
    }
    // Quick-Challenge and Force-Skip-Kickoff both spend this Pre-Kickoff's
    // force-skip connector, so a spent connector means one of them already ran.
    let force_skip_connector = output_topology::prekickoff::force_skip_connector() as u64;
    let spend = spend_of(btc, &prekickoff_txid, force_skip_connector).await?;
    if let Some(step) = settled_by(deps, &spend, "force-skip connector") {
        return step;
    }
    let operator_pubkey = graph.parameters.operator_pubkey.to_string();
    let previous_slot = graph_nonce - 1;
    let previous_id = deps
        .local_db
        .acquire()
        .await?
        .find_graph_by_operator_slot(&operator_pubkey, previous_slot as i64)
        .await?
        .map(|row| row.graph_id);
    let previous = match previous_id {
        Some(previous_id) => load_graph(&deps.local_db, previous_id).await?,
        None => None,
    };
    let (previous_row, previous) = match previous {
        Some(previous) => previous,
        None => {
            // Only a committee-signed copy may define the slot; an operator
            // could otherwise serve one that hides its real previous graph.
            let lookup = super::graph_fetch::GraphLookup::FinalizedSlot {
                operator_pubkey: operator_pubkey.clone(),
                graph_nonce: previous_slot,
            };
            match fetch_and_store_graph(
                &deps.local_db,
                btc,
                &deps.goat_client,
                &deps.publisher,
                &lookup,
            )
            .await
            {
                Ok(Some(found)) => {
                    submit_event(
                        &deps.local_db,
                        graph_pulled_event(found.graph_id, found.instance_id, found.finalized)?,
                    )
                    .await?;
                    match load_graph(&deps.local_db, found.graph_id).await? {
                        Some(previous) => previous,
                        None => return Step::retry("pulled previous graph is not readable", 60),
                    }
                }
                Ok(None) => return Step::retry("no peer served the previous graph", 60),
                Err(error) => {
                    return Step::retry(
                        format!("pulling the previous graph failed: {error:#}"),
                        60,
                    );
                }
            }
        }
    };
    let stage = scan_graph_chain_state(btc, &deps.goat_client, &previous).await?.status;
    let previous_kickoff = previous.kickoff.tx().compute_txid();
    if !tx_visible(btc, &previous_kickoff).await? {
        let previous_prekickoff = previous.cur_prekickoff.tx().compute_txid();
        let kickoff_connector = output_topology::prekickoff::kickoff_connector() as u64;
        let spend = spend_of(btc, &previous_prekickoff, kickoff_connector).await?;
        if let Some(step) = settled_by(deps, &spend, "previous slot's kickoff connector") {
            return step;
        }
        if !previous.committee_pre_signed() {
            return Step::retry("previous graph has no committee pre-signatures", 600);
        }
        let txid = challenger_force_skip_kickoff(btc, &previous).await?;
        info!(event = "graph_punish", graph_id = %previous_row.graph_id, txid = %txid, "Force-Skip-Kickoff broadcast");
        return broadcast_pending(deps, &format!("Force-Skip-Kickoff {txid}"));
    }
    if stage.is_closed() {
        return Step::ignore(format!("previous slot is {stage}"));
    }
    let guardian = output_topology::kickoff::guardian_connector() as u64;
    let spend = spend_of(btc, &previous_kickoff, guardian).await?;
    if let Some(step) = settled_by(deps, &spend, "previous slot's guardian connector") {
        return step;
    }
    if !previous.committee_pre_signed() {
        return Step::retry("previous graph has no committee pre-signatures", 600);
    }
    let txid = challenger_quick_challenge(btc, &previous).await?;
    info!(event = "graph_punish", graph_id = %previous_row.graph_id, txid = %txid, "Quick-Challenge broadcast");
    broadcast_pending(deps, &format!("Quick-Challenge {txid}"))
}

/// Kickoff confirmed: challenge it when Goat shows no live withdraw.
async fn challenge_kickoff(deps: &JobDeps, graph: &BitvmGcGraph) -> Result<Step> {
    let btc = &deps.btc_client;
    let graph_id = graph.parameters.graph_id;
    let kickoff_txid = graph.kickoff.tx().compute_txid();
    let take1_txid = graph.take1.tx().compute_txid();
    let (challenge_tx, _) = export_challenge_tx(graph)?;
    let outpoint = challenge_tx.input[0].previous_output;
    if let Some(step) =
        kickoff_challenge_preflight(deps, graph_id, kickoff_txid, take1_txid, outpoint).await?
    {
        return Ok(step);
    }
    // Challenge only needs the confirmed kickoff and L2 withdraw state.
    // GOAT SPV coverage is required later for L2 settlement, not this broadcast.
    // The connector is unspent, so no Challenge of ours is pending.
    let txid = send_challenge_tx(btc, graph).await?;
    info!(event = "graph_challenge", graph_id = %graph_id, txid = %txid, "Challenge broadcast");
    broadcast_pending(deps, &format!("Challenge {txid}"))
}

/// `None` means the confirmed kickoff is eligible for immediate Challenge broadcast.
async fn kickoff_challenge_preflight(
    deps: &JobDeps,
    graph_id: Uuid,
    kickoff_txid: Txid,
    take1_txid: Txid,
    outpoint: bitcoin::OutPoint,
) -> Result<Option<Step>> {
    let btc = &deps.btc_client;
    if !btc.get_tx_status(&kickoff_txid).await?.confirmed {
        return Ok(Some(after_blocks(deps, "kickoff is not confirmed yet", 1)?));
    }
    if let Some(spent_txid) =
        outpoint_spent_txid(btc, &outpoint.txid, u64::from(outpoint.vout)).await?
    {
        // Only a confirmed spend settles it: a Challenge in the mempool may be
        // ours (resent below if it is evicted) or a decoy an operator replaces.
        if !btc.get_tx_status(&spent_txid).await?.confirmed {
            return Ok(Some(after_blocks(
                deps,
                format!("challenge connector spent by unconfirmed {spent_txid}"),
                1,
            )?));
        }
        let spender = if spent_txid == take1_txid { "Take-1" } else { "Challenge" };
        return Ok(Some(Step::ignore(format!(
            "challenge connector already spent by {spender} {spent_txid}"
        ))?));
    }
    match deps.goat_client.gateway_get_withdraw_data(&graph_id).await?.status {
        WithdrawStatus::None | WithdrawStatus::Canceled => {}
        // Passing: the relayer's proceedWithdraw makes it Processing, a
        // cancel makes it Canceled. Decided on the next look, not dropped.
        WithdrawStatus::Initialized => {
            return Ok(Some(after_blocks(
                deps,
                "withdraw is initialized; waiting for proceedWithdraw or a cancel",
                1,
            )?));
        }
        other => return Ok(Some(Step::ignore(format!("withdraw is {other:?}"))?)),
    }
    Ok(None)
}

#[cfg(test)]
mod challenge_entry_tests;

/// An ACK-Connector unspent past `T5` after a watchtower challenge: NACK.
async fn challenge_nack(
    deps: &JobDeps,
    row: &Graph,
    graph: &BitvmGcGraph,
    watchtower_index: usize,
) -> Result<Step> {
    let btc = &deps.btc_client;
    let watchtower_num = validate_watchtower_branches(graph)?;
    if watchtower_index >= watchtower_num {
        bail!("watchtower index {watchtower_index} out of range for {watchtower_num} slots");
    }
    let wci_txid = graph.watchtower_challenge_init.tx().compute_txid();
    let connector_f =
        output_topology::watchtower_challenge_init::connector_f(watchtower_num) as u64;
    if let Some(step) =
        settled_by(deps, &spend_of(btc, &wci_txid, connector_f).await?, "connector-F")
    {
        return step;
    }
    // The scan saw this watchtower's challenge confirmed; a read that disagrees
    // is looked at again.
    let watchtower_vout =
        output_topology::watchtower_challenge_init::watchtower_connector(watchtower_index) as u64;
    let Some(watchtower_spent) = outpoint_spent_txid(btc, &wci_txid, watchtower_vout).await? else {
        return after_blocks(
            deps,
            format!("watchtower connector {watchtower_index} is not spent"),
            1,
        );
    };
    if watchtower_spent == graph.watchtower_challenge_timeouts[watchtower_index].tx().compute_txid()
    {
        return Step::ignore(format!("watchtower {watchtower_index} timed out"));
    }
    // ACK or NACK (ours included) spend the ACK-Connector: confirmed, the
    // branch is settled; pending, it is looked at again.
    let ack_vout =
        output_topology::watchtower_challenge_init::ack_connector(watchtower_index) as u64;
    if let Some(step) = settled_by(
        deps,
        &spend_of(btc, &wci_txid, ack_vout).await?,
        &format!("ack connector {watchtower_index}"),
    ) {
        return step;
    }
    let nack = graph
        .operator_challenge_nacks
        .get(watchtower_index)
        .ok_or_else(|| anyhow!("invalid watchtower index {watchtower_index}"))?;
    let nack_tx = nack.tx().clone();
    let nack_txid = nack_tx.compute_txid();
    let input_amount = nack.prev_outs().iter().map(|o| o.value).sum::<Amount>();
    broadcast_tx_with_cpfp(btc, nack_tx, input_amount).await?;
    info!(event = "graph_challenge", graph_id = %row.graph_id, watchtower_index, txid = %nack_txid, "Operator-Challenge-NACK broadcast");
    broadcast_pending(deps, &format!("Operator-Challenge-NACK {nack_txid}"))
}

/// Commit-pubin missing past `T6`: Operator-Commit-Timeout.
async fn commit_timeout(deps: &JobDeps, row: &Graph, graph: &BitvmGcGraph) -> Result<Step> {
    let btc = &deps.btc_client;
    let wci_txid = graph.watchtower_challenge_init.tx().compute_txid();
    let watchtower_num = graph.parameters.watchtower_pubkeys.len();
    let connector_e =
        output_topology::watchtower_challenge_init::connector_e(watchtower_num) as u64;
    let connector_f =
        output_topology::watchtower_challenge_init::connector_f(watchtower_num) as u64;
    for (vout, what) in [(connector_e, "connector-E"), (connector_f, "connector-F")] {
        // A pending commit must not prevent attempting the competing timeout.
        if let Spend::Confirmed(by) = spend_of(btc, &wci_txid, vout).await? {
            return Step::ignore(format!("{what} already spent by {by}"));
        }
    }
    let timeout_tx = graph.operator_commit_timeout.tx().clone();
    let timeout_txid = timeout_tx.compute_txid();
    let input_amount =
        graph.operator_commit_timeout.prev_outs().iter().map(|o| o.value).sum::<Amount>();
    broadcast_tx_with_cpfp(btc, timeout_tx, input_amount).await?;
    info!(event = "graph_challenge", graph_id = %row.graph_id, txid = %timeout_txid, "Operator-Commit-Timeout broadcast");
    broadcast_pending(deps, &format!("Operator-Commit-Timeout {timeout_txid}"))
}

async fn assert_timeout(deps: &JobDeps, graph: &BitvmGcGraph) -> Result<Step> {
    let btc = &deps.btc_client;
    let timeout = &graph.publication.timeout;
    let gate = timeout.unsigned().input[0].previous_output;
    let status = btc.get_tx_status(&gate.txid).await?;
    let Some(height) = status.block_height.filter(|_| status.confirmed) else {
        return after_blocks(deps, "Funding not confirmed", 1);
    };
    let spend = spend_of(btc, &gate.txid, gate.vout.into()).await?;
    let mut bumper = match spend {
        Spend::Confirmed(_) => None,
        _ => anchor_bumper(btc).await,
    };
    if let Spend::Pending(by) = &spend
        && *by == timeout.unsigned().compute_txid()
    {
        bump_stuck(btc, &mut bumper, by, timeout.input_amount()).await;
    }
    if let Some(step) = settled_by(deps, &spend, "completion gate") {
        return step;
    }
    let blocks = timeout.unsigned().input[0].sequence.0;
    if btc.get_height().await?.saturating_add(1) < height.saturating_add(blocks) {
        return after_blocks(deps, "AssertTimeout immature", 1);
    }
    let sig = graph.assert_sigs.last().context("missing timeout signature")?;
    let tx = timeout.finalize(std::slice::from_ref(sig), &[])?;
    broadcast_bumped(btc, &mut bumper, &tx, timeout.input_amount()).await?;
    broadcast_pending(deps, "AssertTimeout")
}

/// What CommitPubin, the ACKs and Reveal 0 say about the public inputs.
enum PublicInputs {
    Mismatch {
        acks: Vec<Vec<u8>>,
        guest: Vec<Vec<u8>>,
    },
    Consistent,
    /// The evidence is not final yet: no confirmed CommitPubin, or ACK branches still open.
    Pending(&'static str),
    Failed(anyhow::Error),
}

async fn public_inputs(
    btc: &client::btc_chain::BTCClient,
    graph: &BitvmGcGraph,
    reveal_zero: &[Vec<u8>],
) -> Result<PublicInputs> {
    let e =
        graph.watchtower_challenge_init.connector_e_input().map_err(|e| anyhow!("{e}"))?.outpoint;
    let Some((spent, _, input)) = outpoint_spent_txin(btc, &e.txid, e.vout.into()).await? else {
        return Ok(PublicInputs::Pending("waiting for CommitPubin"));
    };
    if spent == graph.operator_commit_timeout.tx().compute_txid()
        || input.previous_output != e
        || !tx_confirmed(btc, &spent).await?
    {
        return Ok(PublicInputs::Pending("no confirmed CommitPubin"));
    }
    let timeouts = graph
        .watchtower_challenge_timeouts
        .iter()
        .map(|t| t.tx().compute_txid())
        .collect::<Vec<_>>();
    let (inputs, settled) = collect_ack_txins(btc, &e.txid, &timeouts).await?;
    let (acks, guest) = public_evidence(graph, &input, &inputs)?;
    Ok(if public_mismatch(graph, &acks, &guest, reveal_zero)? {
        PublicInputs::Mismatch { acks, guest }
    } else if settled {
        PublicInputs::Consistent
    } else {
        PublicInputs::Pending("waiting for ACK evidence")
    })
}

async fn disprove(deps: &JobDeps, graph: &BitvmGcGraph, complete: Txid) -> Result<Step> {
    let btc = &deps.btc_client;
    let p = &graph.publication;
    let d = p.connector_d();
    if deps.actor != Actor::Challenger || complete != d.txid {
        return Step::ignore("expected a challenger and the graph's Complete");
    }
    if !tx_confirmed(btc, &complete).await? {
        return after_blocks(deps, "Complete disconnected", 1);
    }
    match spend_of(btc, &complete, d.vout.into()).await? {
        Spend::Unspent => {}
        Spend::Confirmed(by) => {
            let mut plan = GraphPlan::noted(format!("Complete:D already spent by {by}"));
            plan.state.observed_d_spent = Some(true);
            return Step::done(plan);
        }
        Spend::Pending(by) => {
            return after_blocks(deps, format!("Complete:D spent by unconfirmed {by}"), 1);
        }
    }
    let id = graph.parameters.graph_id;
    // D is unspent again after a reorg or a mempool eviction. A Disprove built earlier stays
    // valid while its fee coins are unspent, so it is sent again before paying for another
    // evaluation, which may no longer be possible once the tables are reclaimed.
    for tx in deps.local_db.acquire().await?.disprove_candidates(id).await? {
        if tx.input.first().map(|i| i.previous_output) == Some(d)
            && broadcast_tx(btc, &tx).await.is_ok()
        {
            info!(graph_id=%id, txid=%tx.compute_txid(), "recorded Disprove broadcast again");
            return broadcast_pending(deps, "Disprove");
        }
    }
    let reveal_zero_template = p.reveals.first().context("graph has no Reveal transactions")?;
    let reveal_zero_id = reveal_zero_template.unsigned().compute_txid();
    let reveal_zero =
        btc.get_tx(&reveal_zero_id).await?.context("confirmed Reveal 0 unavailable")?;
    let mut stacks = p.reveal_tx_stacks(0, &reveal_zero)?;
    let reveal_zero_shard = stacks.first().context("Reveal 0 has no shards")?;
    // Leaf 2 needs only Reveal 0, CommitPubin and the ACKs. Decide it first and
    // on its own, so neither missing/unparsable non-zero Reveals nor GC
    // evaluation failures can keep a public-input mismatch from spending D.
    let public = match public_inputs(btc, graph, reveal_zero_shard).await {
        Ok(public) => public,
        Err(error) => {
            alert("public_evidence_failed");
            warn!(graph_id=%id, %error, "public-input evidence unavailable");
            PublicInputs::Failed(error)
        }
    };
    let (label, evidence) = if let PublicInputs::Mismatch { acks, guest } = &public {
        (None, Evidence::PublicMismatch { acks, guest, reveal_zero: &reveal_zero })
    } else {
        for (index, t) in p.reveals.iter().enumerate().skip(1) {
            let txid = t.unsigned().compute_txid();
            let tx = btc
                .get_tx(&txid)
                .await?
                .with_context(|| format!("confirmed Reveal {index} ({txid}) unavailable"))?;
            stacks.extend(p.reveal_tx_stacks(index, &tx)?);
        }
        let rt = StarkRuntime::get()?;
        match rt.verify_async(graph.parameters.clone(), stacks).await {
            Ok(Some(label)) => (Some(label), Evidence::Reject(label)),
            Ok(None) => {
                return match public {
                    PublicInputs::Pending(reason) => after_blocks(deps, reason, 1),
                    PublicInputs::Failed(error) => Err(error),
                    _ => {
                        info!(graph_id=%id,"valid proof and matching public inputs");
                        Step::ignore("valid proof and matching public inputs")
                    }
                };
            }
            Err(error) => {
                alert("gc_evaluation_failed");
                warn!(graph_id=%id, %error, "GC evaluation failed; the reject-label path is unavailable");
                return Err(error.context("GC evaluation failed"));
            }
        }
    };
    let key = ChallengerMasterKey::new(get_bitvm_key()?).master_keypair();
    let address = node_p2wsh_address(get_network(), &key.public_key().into());
    let rate = get_fee_rate(btc).await?.max(1.0);
    let base = if label.is_some() { 220 } else { 60_000 };
    let (coins, fee, _) = get_proper_utxo_set(btc, base, address.clone(), Amount::ZERO, rate)
        .await?
        .context("insufficient Disprove fees")?;
    let value = p.complete.unsigned().output[d.vout as usize].value
        + coins.iter().map(|i| i.amount).sum::<Amount>()
        - fee;
    let mut tx = p.disprove(
        evidence,
        &coins,
        bitcoin::TxOut { value, script_pubkey: address.script_pubkey() },
    )?;
    for (i, coin) in coins.iter().enumerate() {
        node_sign(&mut tx, i + 1, coin.amount, bitcoin::EcdsaSighashType::All, &key)?;
    }
    anyhow::ensure!(
        tx.weight().to_wu() <= 400_000 && fee.to_sat() >= tx.vsize() as u64,
        "nonstandard Disprove"
    );
    deps.local_db
        .acquire()
        .await?
        .record_disprove_candidate(graph.parameters.graph_id, &tx)
        .await?;
    broadcast_tx(btc, &tx).await?;
    broadcast_pending(deps, "Disprove")
}

// ---------------------------------------------------------------- operator

// SINGLE|ANYONECANPAY permits moving the connector input and its paired output.
fn challenge_spends_connector_a(
    transaction: &bitcoin::Transaction,
    connector_a: bitcoin::OutPoint,
) -> bool {
    transaction.input.iter().any(|input| input.previous_output == connector_a)
}

/// Challenge on Connector-A: Watchtower-Challenge-Init.
async fn watchtower_challenge_init(
    deps: &JobDeps,
    row: &Graph,
    mut graph: BitvmGcGraph,
    challenge_txid: Txid,
) -> Result<Step> {
    let btc = &deps.btc_client;
    let wci_txid = graph.watchtower_challenge_init.tx().compute_txid();
    if let Some(step) =
        present(deps, &presence_of(btc, &wci_txid).await?, "Watchtower-Challenge-Init")
    {
        return step;
    }
    let Some(challenge_tx) = btc.get_tx(&challenge_txid).await? else {
        return after_blocks(deps, "challenge tx is not available", 1);
    };
    let connector_a = graph
        .kickoff
        .connector_a_input()
        .map_err(|e| anyhow!("failed to get connector-a input: {e}"))?
        .outpoint;
    if outpoint_spent_confirmed(btc, &connector_a.txid, connector_a.vout.into()).await?
        != Some(challenge_txid)
        || challenge_tx.compute_txid() != challenge_txid
        || graph.publication.funding_for_challenge(Some(&challenge_tx)).is_err()
        || !challenge_spends_connector_a(&challenge_tx, connector_a)
    {
        return Step::ignore("challenge does not spend connector-A");
    }
    let (master, _) = local_operator()?;
    let wci_tx = operator_sign_watchtower_challenge_init(master.master_keypair(), &mut graph)?;
    let anchor_vout = wci_tx.output.len() as u64 - 1;
    let input_amount = graph.watchtower_challenge_init.prev_outs().iter().map(|o| o.value).sum();
    match build_cpfp_txns(btc, &wci_tx, anchor_vout, input_amount).await? {
        Some(child) => broadcast_package(btc, &[wci_tx, child], true).await?,
        None => broadcast_tx(btc, &wci_tx).await?,
    };
    info!(event = "graph_challenge", graph_id = %row.graph_id, txid = %wci_txid, "Watchtower-Challenge-Init broadcast");
    broadcast_pending(deps, &format!("Watchtower-Challenge-Init {wci_txid}"))
}

/// A watchtower challenged: reveal the ACK preimage.
async fn challenge_ack(
    deps: &JobDeps,
    row: &Graph,
    graph: &BitvmGcGraph,
    watchtower_index: usize,
) -> Result<Step> {
    let btc = &deps.btc_client;
    let watchtower_num = validate_watchtower_branches(graph)?;
    if watchtower_index >= watchtower_num {
        bail!("watchtower index {watchtower_index} out of range for {watchtower_num} slots");
    }
    let wci_txid = graph.watchtower_challenge_init.tx().compute_txid();
    let watchtower_vout =
        output_topology::watchtower_challenge_init::watchtower_connector(watchtower_index) as u64;
    // The scan saw this watchtower's challenge confirmed; a read that disagrees
    // is looked at again rather than ending the only ACK job of the branch.
    let Some((spent_txid, _, _)) = outpoint_spent_txin(btc, &wci_txid, watchtower_vout).await?
    else {
        return after_blocks(
            deps,
            format!("watchtower connector {watchtower_index} is not spent"),
            1,
        );
    };
    let timeout_txid = graph.watchtower_challenge_timeouts[watchtower_index].tx().compute_txid();
    if spent_txid == timeout_txid {
        return Step::ignore(format!("watchtower {watchtower_index} timed out"));
    }
    let ack_vout =
        output_topology::watchtower_challenge_init::ack_connector(watchtower_index) as u64;
    if let Some(step) = settled_by(
        deps,
        &spend_of(btc, &wci_txid, ack_vout).await?,
        &format!("ack connector {watchtower_index}"),
    ) {
        return step;
    }
    let (master, _) = local_operator()?;
    let preimage = master.preimage_for_graph(row.graph_id, watchtower_index);
    let ack_connector = graph
        .watchtower_challenge_init
        .ack_connector_input(watchtower_index)
        .map_err(|e| anyhow!("failed to get ack connector input: {e}"))?;
    let ack_input = operator_sign_challenge_ack(graph, watchtower_index, &preimage)?;
    let ack_txid = build_sign_and_broadcast_tx(
        btc,
        master.master_keypair(),
        vec![ack_input],
        ack_connector.amount,
        vec![goat::scripts::p2a_output()],
    )
    .await?;
    info!(event = "graph_challenge", graph_id = %row.graph_id, watchtower_index, txid = %ack_txid, "Operator-Challenge-ACK broadcast");
    broadcast_pending(deps, &format!("Operator-Challenge-ACK {ack_txid}"))
}

/// Watchtowers silent past `T4`: their timeouts.
async fn watchtower_timeout(deps: &JobDeps, row: &Graph, mut graph: BitvmGcGraph) -> Result<Step> {
    let btc = &deps.btc_client;
    let watchtower_num = validate_watchtower_branches(&graph)?;
    let wci_txid = graph.watchtower_challenge_init.tx().compute_txid();
    let (master, _) = local_operator()?;
    let mut sent = 0;
    let mut pending = 0;
    for index in 0..watchtower_num {
        let watchtower_vout =
            output_topology::watchtower_challenge_init::watchtower_connector(index) as u64;
        let ack_vout = output_topology::watchtower_challenge_init::ack_connector(index) as u64;
        // A challenge, or a timeout of ours, spends the watchtower connector:
        // confirmed, the branch is settled; pending, it is looked at again.
        let mut settled = false;
        for vout in [watchtower_vout, ack_vout] {
            match spend_of(btc, &wci_txid, vout).await? {
                Spend::Confirmed(_) => settled = true,
                Spend::Pending(_) => {
                    settled = true;
                    pending += 1;
                }
                Spend::Unspent => {}
            }
        }
        if settled {
            continue;
        }
        let timeout_tx =
            operator_sign_watchtower_challenge_timeout(master.master_keypair(), &mut graph, index)?;
        let timeout_txid = timeout_tx.compute_txid();
        let input_amount = graph.watchtower_challenge_timeouts[index]
            .prev_outs()
            .iter()
            .map(|o| o.value)
            .sum::<Amount>();
        broadcast_tx_with_cpfp(btc, timeout_tx, input_amount).await?;
        info!(event = "graph_challenge", graph_id = %row.graph_id, watchtower_index = index, txid = %timeout_txid, "Watchtower-Challenge-Timeout broadcast");
        sent += 1;
    }
    if sent + pending > 0 {
        return after_blocks(
            deps,
            format!("{sent} watchtower timeouts broadcast, {pending} branches pending"),
            1,
        );
    }
    Step::ignore("every watchtower branch is settled")
}

/// Every watchtower branch resolved: Operator-Commit-Pubin.
async fn commit_pubin(deps: &JobDeps, graph: &BitvmGcGraph) -> Result<Step> {
    let btc = &deps.btc_client;
    let graph_id = graph.parameters.graph_id;
    let wci = graph.watchtower_challenge_init.tx().compute_txid();
    let watchtower_num = graph.parameters.watchtower_pubkeys.len();
    // Commit-Pubin and Commit-Timeout both spend Connector-E.
    let connector_e =
        output_topology::watchtower_challenge_init::connector_e(watchtower_num) as u64;
    if let Some(step) = settled_by(deps, &spend_of(btc, &wci, connector_e).await?, "connector-E") {
        return step;
    }
    let wci_txid = SerializableTxid::from(wci);
    let timeout_txids: Vec<Txid> =
        graph.watchtower_challenge_timeouts.iter().map(|tx| tx.tx().compute_txid()).collect();
    let WatchtowerChallengeInfo {
        included_watchtowers: included_bits, resolved_branch_txids, ..
    } = match get_watchtower_challenge_info(btc, &wci_txid, &timeout_txids, watchtower_num).await {
        Ok(info) => info,
        Err(error) => {
            return after_blocks(deps, format!("challenge info is not ready: {error}"), 1);
        }
    };
    let (best_block_hash, included_bitmap) = match compute_operator_pubin_blockhash_and_bitmap(
        btc,
        &resolved_branch_txids,
        &included_bits,
    )
    .await
    {
        Ok(inputs) => inputs,
        Err(error) => {
            return after_blocks(deps, format!("operator pubin inputs are not ready: {error}"), 1);
        }
    };
    let guest_pubin =
        build_operator_guest_pubin(&best_block_hash, &graph.publication.constant, &included_bitmap);
    let (master, _) = local_operator()?;
    let wots_secret = master.commit_pubin_wots_keypair_for_graph(graph_id).0;
    let input = graph.watchtower_challenge_init.connector_e_input().map_err(|e| anyhow!("{e}"))?;
    anyhow::ensure!(
        Wots96::generate_public_key(&wots_secret)
            == graph.parameters.operator_commit_pubin_wots_pubkey,
        "wrong guest key"
    );
    let signing = signing_context(deps, graph)?;
    let scope = signing.commit_pubin(&wots_secret, &guest_pubin, input.outpoint).await?;
    let pending = signing.pending(scope, &HashSet::new()).await?;
    let shard = pending.first().context("missing frozen guest witness")?;
    anyhow::ensure!(shard.outpoint == input.outpoint, "wrong guest prevout");
    let e = graph.connector_e();
    let connector_e_amount = input.amount;
    let mut signed_input = e.generate_taproot_leaf_tx_in(0, &input);
    goat::transactions::signing::populate_taproot_txin_witness(
        &mut signed_input,
        &e.generate_taproot_spend_info(),
        &e.generate_taproot_leaf_script(0),
        bincode::deserialize(&shard.witness)?,
    );
    let txid = build_sign_and_broadcast_tx(
        btc,
        master.master_keypair(),
        vec![signed_input],
        connector_e_amount,
        vec![],
    )
    .await?;
    info!(event = "graph_challenge", graph_id = %graph_id, txid = %txid, "Operator-Commit-Pubin broadcast");
    broadcast_pending(deps, &format!("Operator-Commit-Pubin {txid}"))
}

fn signing_context<'a>(deps: &'a JobDeps, graph: &'a BitvmGcGraph) -> Result<StarkSigning<'a>> {
    let runtime = StarkRuntime::get()?;
    let m = &graph.parameters.gc_manifest;
    StarkSigning::new(
        &deps.local_db,
        &runtime.store,
        &m.statement.graph,
        &runtime.circuit,
        m,
        m.commitment,
        m.statement.reject_hash,
    )
}

/// Rebuild publication progress from active-chain transactions after every retry.
async fn prover_assert(deps: &JobDeps, graph: BitvmGcGraph) -> Result<Step> {
    let btc = &deps.btc_client;
    let id = graph.parameters.graph_id;
    let (operator, pk) = local_operator()?;
    anyhow::ensure!(
        graph.parameters.operator_pubkey == pk && graph.committee_pre_signed(),
        "unauthorized publication"
    );
    let graph = StarkRuntime::get()?.prepare_reveals(graph).await?;
    let p = &graph.publication;
    let key = operator.master_keypair();
    let funding = p.unsigned_funding().compute_txid();
    let complete = p.complete.unsigned().compute_txid();
    let presence = presence_of(btc, &complete).await?;
    // Every transaction below pays a fixed 1 sat/vB; a child on its anchor covers the rest.
    let mut bumper = match presence {
        Presence::Confirmed => None,
        _ => anchor_bumper(btc).await,
    };
    if matches!(presence, Presence::Mempool) {
        bump_stuck(btc, &mut bumper, &complete, p.complete.input_amount()).await;
    }
    match presence {
        Presence::Absent => {}
        Presence::Confirmed => {
            let mut plan = GraphPlan::noted("Complete is confirmed");
            plan.state.observed_assert_complete = Some(true);
            return Step::done(plan);
        }
        Presence::Mempool => {
            return after_blocks(deps, "Complete is in the mempool", 1);
        }
    }
    // Funding starts the AssertTimeout clock and delaying it carries no penalty, so it
    // is built here but broadcast only once the proof is checked, frozen and signed.
    let unfunded = match presence_of(btc, &funding).await? {
        Presence::Absent => {
            let a = graph.kickoff.connector_a_input().map_err(|e| anyhow!("{e}"))?.outpoint;
            let Some(spender) = outpoint_spent_confirmed(btc, &a.txid, a.vout.into()).await? else {
                return after_blocks(deps, "waiting for confirmed Challenge", 1);
            };
            if spender == graph.take1.tx().compute_txid() {
                return Step::ignore("Take1 confirmed");
            }
            let challenge = btc.get_tx(&spender).await?.filter(|tx| tx.compute_txid() == spender);
            let template = p.funding_for_challenge(challenge.as_ref())?;
            Some(template.finalize(&template.sign(&key)?, &[])?)
        }
        Presence::Mempool => {
            bump_stuck(btc, &mut bumper, &funding, p.funding_amount()).await;
            return after_blocks(deps, "waiting for Funding", 1);
        }
        Presence::Confirmed => {
            let gate = p.timeout.unsigned().input[0].previous_output;
            match spend_of(btc, &funding, gate.vout.into()).await? {
                Spend::Unspent => None,
                Spend::Confirmed(by) => {
                    let mut plan =
                        GraphPlan::noted(format!("completion gate already spent by {by}"));
                    plan.state.observed_assert_complete = Some(true);
                    return Step::done(plan);
                }
                Spend::Pending(by) => {
                    return after_blocks(
                        deps,
                        format!("completion gate spent by unconfirmed {by}"),
                        1,
                    );
                }
            }
        }
    };
    let signing = signing_context(deps, &graph)?;
    let mut confirmed = HashSet::new();
    let mut outpoints = Vec::new();
    let mut missing = HashSet::new();
    let mut pending = Vec::new();
    for reveal in &p.reveals {
        let tx = reveal.unsigned();
        let presence = presence_of(btc, &tx.compute_txid()).await?;
        match presence {
            Presence::Absent => {
                missing.insert(tx.compute_txid());
            }
            Presence::Mempool => pending.push(reveal),
            Presence::Confirmed => {}
        }
        for input in &tx.input {
            outpoints.push(input.previous_output);
            if matches!(presence, Presence::Confirmed) {
                confirmed.insert(input.previous_output);
            }
        }
    }
    let e =
        graph.watchtower_challenge_init.connector_e_input().map_err(|e| anyhow!("{e}"))?.outpoint;
    let Some(commit) = outpoint_spent_confirmed(btc, &e.txid, e.vout.into()).await? else {
        return after_blocks(deps, "waiting for confirmed CommitPubin", 1);
    };
    if commit == graph.operator_commit_timeout.tx().compute_txid() {
        return Step::ignore("CommitTimeout confirmed");
    }
    if !signing.assert_started().await? {
        // The WOTS keys are derived from the master key and outlive the journal. A
        // Reveal that is already public without a journal row (database rolled back,
        // restored from a snapshot or wiped) was signed over bytes this node no longer
        // has: freezing a fresh proof would sign a second message with the same keys.
        if missing.len() != p.reveals.len() {
            alert("wots_journal_missing");
            error!(graph_id=%id, published = p.reveals.len() - missing.len(), "Reveal already published but the Assert signing record is missing; refusing to sign");
            bail!("Assert signing record missing for a published Reveal; manual recovery required");
        }
        let proof = match get_operator_proof(
            &deps.local_db,
            &deps.http_client,
            &graph,
            btc,
            graph.parameters.instance_parameters.instance_id,
            id,
        )
        .await?
        {
            ProofPoll::Ready(proof) => proof,
            ProofPoll::NotReady(wait) => {
                return Step::retry("operator proof pending", wait.max(1) as i64);
            }
            ProofPoll::Failed(reason) => {
                alert("operator_proof_failed");
                return Step::ignore(reason);
            }
            ProofPoll::Cancelled => return Step::ignore("operator proof cancelled"),
        };
        let freeze = AssertFreeze {
            proof: &proof.proof,
            tape: &proof.tape,
            public: &proof.public,
            outpoints: &outpoints,
        };
        // Evaluate the candidate before it is frozen: once frozen, the one-time keys
        // are bound to these bytes and a rejected assignment could not be replaced.
        let stacks = signing.candidate(&freeze, &key.secret_key().secret_bytes())?;
        if StarkRuntime::get()?.verify_async(graph.parameters.clone(), stacks).await?.is_some() {
            alert("operator_proof_rejected");
            error!(graph_id=%id, "operator proof is rejected by the garbled verifier; not frozen");
            return Step::ignore("operator proof rejected by local GC evaluation");
        }
        signing.freeze_assert(freeze).await?;
    }
    let scope = signing.sign_assert(&key.secret_key().secret_bytes()).await?;
    let shards = signing
        .pending(scope, &confirmed)
        .await?
        .into_iter()
        .map(|s| (s.outpoint, s.witness))
        .collect::<HashMap<_, _>>();
    if let Some(funding) = unfunded {
        broadcast_bumped(btc, &mut bumper, &funding, p.funding_amount()).await?;
        return broadcast_pending(deps, "Funding");
    }
    // Each shard checks the Operator's own key, so a Reveal needs no committee signature.
    let mut missing_reveals = Vec::with_capacity(missing.len());
    for t in &p.reveals {
        let tx = t.unsigned();
        if !missing.contains(&tx.compute_txid()) {
            continue;
        }
        let stacks = tx
            .input
            .iter()
            .map(|i| -> Result<_> {
                Ok(bincode::deserialize(
                    shards.get(&i.previous_output).context("missing frozen shard")?,
                )?)
            })
            .collect::<Result<Vec<_>>>()?;
        let reveal = t.finalize(&t.sign(&key)?, &stacks)?;
        missing_reveals.push((reveal, t.input_amount()));
    }
    let pending_reveals: Vec<(Txid, Amount)> =
        pending.into_iter().map(|t| (t.unsigned().compute_txid(), t.input_amount())).collect();
    let batch =
        broadcast_reveal_batch(btc, &mut bumper, id, &missing_reveals, &pending_reveals).await;
    if batch.broadcast > 0 {
        info!(
            graph_id = %id,
            broadcast = batch.broadcast,
            failed = batch.failed.len(),
            "Reveal batch broadcast"
        );
    }
    if !batch.failed.is_empty() {
        let summary = batch
            .failed
            .iter()
            .map(|(txid, error)| format!("{txid}: {error:#}"))
            .collect::<Vec<_>>()
            .join("; ");
        return Step::retry(
            format!("{} Reveal broadcast(s) failed: {summary}", batch.failed.len()),
            block_secs(deps).min(30).max(1),
        );
    }
    if confirmed.len() != outpoints.len()
        || !tx_confirmed(btc, &graph.watchtower_challenge_init.tx().compute_txid()).await?
    {
        return after_blocks(deps, "waiting for Reveal and WCI confirmations", 1);
    }
    let (row, rest) = graph
        .assert_sigs
        .split_at_checked(p.complete.unsigned().input.len())
        .context("missing Complete signatures")?;
    anyhow::ensure!(rest.len() == 1, "wrong timeout signature count");
    let tx = p.complete.finalize(row, &[])?;
    broadcast_bumped(btc, &mut bumper, &tx, p.complete.input_amount()).await?;
    info!(graph_id=%id,"Complete broadcast");
    broadcast_pending(deps, "Complete")
}

struct RevealBatchOutcome {
    broadcast: usize,
    failed: Vec<(Txid, anyhow::Error)>,
}

/// Broadcast every missing Reveal and bump pending Reveals without letting a
/// single Reveal broadcast failure block the rest of the batch.
async fn broadcast_reveal_batch(
    btc: &client::btc_chain::BTCClient,
    bumper: &mut Option<AnchorBumper>,
    graph_id: Uuid,
    missing_reveals: &[(bitcoin::Transaction, Amount)],
    pending_reveals: &[(Txid, Amount)],
) -> RevealBatchOutcome {
    let mut broadcast = 0;
    let mut failed = Vec::new();
    for (reveal, input_amount) in missing_reveals {
        let txid = reveal.compute_txid();
        match broadcast_bumped(btc, bumper, reveal, *input_amount).await {
            Ok(()) => broadcast += 1,
            Err(error) => {
                warn!(
                    graph_id = %graph_id,
                    %txid,
                    %error,
                    "Reveal broadcast failed; continuing with remaining Reveals and fee bumps"
                );
                failed.push((txid, error));
            }
        }
    }
    for (txid, input_amount) in pending_reveals {
        bump_stuck(btc, bumper, txid, *input_amount).await;
    }
    RevealBatchOutcome { broadcast, failed }
}

async fn take1(deps: &JobDeps, row: &Graph, mut graph: BitvmGcGraph) -> Result<Step> {
    let btc = &deps.btc_client;
    let kickoff_txid = graph.kickoff.tx().compute_txid();
    let connector_a = output_topology::kickoff::connector_a() as u64;
    let guardian = output_topology::kickoff::guardian_connector() as u64;
    for (vout, what) in [(connector_a, "connector-A"), (guardian, "guardian connector")] {
        if let Some(step) = settled_by(deps, &spend_of(btc, &kickoff_txid, vout).await?, what) {
            return step;
        }
    }
    let Some(kickoff_height) = btc.get_tx_status(&kickoff_txid).await?.block_height else {
        return after_blocks(deps, "kickoff is not confirmed yet", 1);
    };
    if !is_take1_timelock_expired(btc, kickoff_height, &graph.parameters.timelock_config).await? {
        return after_blocks(deps, "take-1 timelock has not expired", 1);
    }
    let (master, _) = local_operator()?;
    let take1_tx = operator_sign_take1(master.master_keypair(), &mut graph)?;
    let take1_txid = take1_tx.compute_txid();
    let anchor_vout = take1_tx.output.len() as u64 - 1;
    let input_amount = graph.take1.prev_outs().iter().map(|o| o.value).sum();
    match build_cpfp_txns(btc, &take1_tx, anchor_vout, input_amount).await? {
        Some(child) => broadcast_package(btc, &[take1_tx, child], true).await?,
        None => broadcast_tx(btc, &take1_tx).await?,
    };
    info!(event = "graph_take", graph_id = %row.graph_id, txid = %take1_txid, "Take-1 broadcast");
    broadcast_pending(deps, &format!("Take-1 {take1_txid}"))
}

/// Challenge answered and `T3` / `T7` elapsed: Take-2.
async fn take2(deps: &JobDeps, row: &Graph, mut graph: BitvmGcGraph) -> Result<Step> {
    let btc = &deps.btc_client;
    // Take-2 spends Connector-0, Connector-D, Connector-F and the Guardian
    // Connector: recheck every input before signing.
    for input in graph.take2.tx().input.iter().map(|txin| txin.previous_output) {
        if let Some(step) = settled_by(
            deps,
            &spend_of(btc, &input.txid, u64::from(input.vout)).await?,
            &format!("take-2 input {input}"),
        ) {
            return step;
        }
    }
    let assert_txid = graph.publication.connector_d().txid;
    let wci_txid = graph.watchtower_challenge_init.tx().compute_txid();
    let Some(assert_height) = btc.get_tx_status(&assert_txid).await?.block_height else {
        return after_blocks(deps, "prover assert is not confirmed yet", 1);
    };
    let Some(wci_height) = btc.get_tx_status(&wci_txid).await?.block_height else {
        return after_blocks(deps, "watchtower challenge init is not confirmed yet", 1);
    };
    if !is_take2_timelock_expired(btc, assert_height, wci_height, &graph.parameters.timelock_config)
        .await?
    {
        return after_blocks(deps, "take-2 timelock has not expired", 1);
    }
    let (master, _) = local_operator()?;
    let take2_tx = operator_sign_take2(master.master_keypair(), &mut graph)?;
    let take2_txid = take2_tx.compute_txid();
    let anchor_vout = take2_tx.output.len() as u64 - 1;
    let input_amount = graph.take2.prev_outs().iter().map(|o| o.value).sum();
    match build_cpfp_txns(btc, &take2_tx, anchor_vout, input_amount).await? {
        Some(child) => broadcast_package(btc, &[take2_tx, child], true).await?,
        None => broadcast_tx(btc, &take2_tx).await?,
    };
    info!(event = "graph_take", graph_id = %row.graph_id, txid = %take2_txid, "Take-2 broadcast");
    broadcast_pending(deps, &format!("Take-2 {take2_txid}"))
}

// --------------------------------------------------------------- watchtower

fn watchtower_index(graph: &BitvmGcGraph) -> Result<Option<usize>> {
    let keypair = WatchtowerMasterKey::new(get_bitvm_key()?).master_keypair();
    let local = keypair.public_key().x_only_public_key().0;
    Ok(graph.parameters.watchtower_pubkeys.iter().position(|pubkey| *pubkey == local))
}

/// Watchtower-Challenge-Init confirmed: challenge with the watchtower proof.
async fn watchtower_challenge(deps: &JobDeps, row: &Graph, graph: &BitvmGcGraph) -> Result<Step> {
    let btc = &deps.btc_client;
    let Some(index) = watchtower_index(graph)? else {
        return Step::ignore("not a watchtower of this graph");
    };
    let wci_txid = graph.watchtower_challenge_init.tx().compute_txid();
    if !tx_visible(btc, &wci_txid).await? {
        return after_blocks(deps, "watchtower challenge init is not on chain", 1);
    }
    let vout = output_topology::watchtower_challenge_init::watchtower_connector(index) as u64;
    if let Some(step) =
        settled_by(deps, &spend_of(btc, &wci_txid, vout).await?, "watchtower challenge connector")
    {
        return step;
    }
    let instance_id = graph.parameters.instance_parameters.instance_id;
    let proof = match get_watchtower_commitment(
        &deps.local_db,
        btc,
        &deps.http_client,
        instance_id,
        row.graph_id,
    )
    .await?
    {
        ProofPoll::Ready(proof) => proof,
        ProofPoll::NotReady(wait_secs) => {
            return Step::retry(
                "watchtower proof commitment is not ready",
                (wait_secs as i64).max(1),
            );
        }
        ProofPoll::Failed(reason) => {
            error!(event = "graph_challenge", graph_id = %row.graph_id, watchtower_index = index, %reason, "the proof builder cannot produce the watchtower proof; no challenge");
            alert("watchtower_proof_failed");
            return Step::ignore(format!("watchtower proof failed: {reason}"));
        }
        // This node's own timeout: the operator asserted, so the challenge is moot.
        ProofPoll::Cancelled => return Step::ignore("watchtower proof task cancelled"),
    };
    match send_watchtower_challenge_tx(btc, graph, index, proof).await {
        Ok(txid) => {
            info!(event = "graph_challenge", graph_id = %row.graph_id, watchtower_index = index, txid = %txid, "Watchtower-Challenge broadcast");
            broadcast_pending(deps, &format!("Watchtower-Challenge {txid}"))
        }
        Err(error) => Step::retry(format!("watchtower challenge broadcast failed: {error:#}"), 30),
    }
}

/// The operator asserted: stop the watchtower proof this node still waits on.
async fn watchtower_proof_timeout(row: &Graph, graph: &BitvmGcGraph) -> Result<Step> {
    if watchtower_index(graph)?.is_none() {
        return Step::ignore("not a watchtower of this graph");
    }
    let cancelled = notify_watchtower_proof_timeout(row.instance_id, row.graph_id).await?;
    Step::done(GraphPlan::noted(format!("watchtower proof timeout sent: {cancelled}")))
}

// ------------------------------------------------------------------ relayer

/// Kickoff confirmed and covered by the SPV client: `proceedWithdraw`.
/// Bitcoin blocks past the settling transaction a relayer job waits for a
/// lagging Goat node to show the withdraw before it gives up on it.
const WITHDRAW_LAG_BLOCKS: u64 = 30;
/// Bitcoin blocks past the settling transaction a finish job waits for
/// `proceedWithdraw` to land.
const WITHDRAW_PROCEED_BLOCKS: u64 = 360;

/// Confirmations of `txid`, or None while it is unconfirmed. The give-up
/// windows below count chain depth, not job attempts: a Goat or Bitcoin RPC
/// outage retries the job many times without the chain moving.
async fn confirmations(deps: &JobDeps, txid: &Txid) -> Result<Option<u64>> {
    let Some(height) = deps.btc_client.get_tx_status(txid).await?.block_height else {
        return Ok(None);
    };
    let tip = deps.btc_client.get_height().await?;
    Ok(Some(u64::from(tip.saturating_add(1).saturating_sub(height))))
}

/// For proceed/happy/unhappy jobs, wait for the withdraw to become visible.
/// Disproved settlement must not use this gate: it also handles rogue kickoffs
/// without initWithdraw. These jobs run once per graph, so an early
/// `ignore` would leave the Goat side behind for good.
fn withdraw_missing(
    deps: &JobDeps,
    graph_id: Uuid,
    call: &str,
    depth: Option<u64>,
) -> Result<Step> {
    if depth.is_none_or(|depth| depth < WITHDRAW_LAG_BLOCKS) {
        return after_blocks(deps, format!("withdraw is not visible on Goat yet; {call} waits"), 1);
    }
    warn!(event = "graph_withdraw", graph_id = %graph_id, call, ?depth, "withdraw never appeared on Goat; giving up");
    alert("pegout_withdraw_missing");
    Step::ignore(format!("withdraw not on Goat {depth:?} blocks after settlement; {call} skipped"))
}

/// `proceedWithdraw` has not landed: wait for it, but not forever.
fn withdraw_not_proceeded(
    deps: &JobDeps,
    graph_id: Uuid,
    call: &str,
    depth: Option<u64>,
) -> Result<Step> {
    if depth.is_none_or(|depth| depth < WITHDRAW_PROCEED_BLOCKS) {
        return after_blocks(deps, "withdraw is initialized but the kickoff is not posted", 6);
    }
    warn!(event = "graph_withdraw", graph_id = %graph_id, call, ?depth, "proceedWithdraw never landed; giving up");
    alert("pegout_withdraw_stuck");
    Step::ignore(format!(
        "withdraw still Initialized {depth:?} blocks after settlement; {call} skipped"
    ))
}

/// Goat shows a status the chain contradicts: report it, nothing to send.
fn withdraw_inconsistent(
    graph_id: Uuid,
    call: &str,
    status: WithdrawStatus,
    settled_by: &str,
) -> Result<Step> {
    warn!(event = "graph_withdraw", graph_id = %graph_id, call, status = ?status, "withdraw status on Goat contradicts the {settled_by} on Bitcoin");
    alert("pegout_withdraw_inconsistent");
    Step::ignore(format!("withdraw is {status:?} although {settled_by} confirmed; {call} skipped"))
}

async fn proceed_withdraw(deps: &JobDeps, row: &Graph, graph: &BitvmGcGraph) -> Result<Step> {
    if !deps.relayer {
        return Step::ignore("not a relayer");
    }
    let btc = &deps.btc_client;
    let graph_id = graph.parameters.graph_id;
    let withdraw_status = deps.goat_client.gateway_get_withdraw_data(&graph_id).await?.status;
    match withdraw_status {
        WithdrawStatus::Initialized => {}
        WithdrawStatus::None if closed(row) => {
            return Step::ignore("graph closed without a withdraw on Goat");
        }
        WithdrawStatus::None => {
            let depth = confirmations(deps, &graph.kickoff.tx().compute_txid()).await?;
            return withdraw_missing(deps, graph_id, "proceedWithdraw", depth);
        }
        WithdrawStatus::Canceled => {
            // Cancelling needs the committee; a cancelled withdraw is handled by hand.
            info!(event = "graph_withdraw", graph_id = %graph_id, "withdraw cancelled on Goat; nothing to proceed");
            return Step::ignore("withdraw is Canceled");
        }
        other => return Step::ignore(format!("withdraw is already {other:?}")),
    }
    let kickoff_txid = graph.kickoff.tx().compute_txid();
    let Some(kickoff_tx) = btc.get_tx(&kickoff_txid).await? else {
        return after_blocks(deps, "kickoff tx is not available", 1);
    };
    let Some(kickoff_height) = btc.get_tx_status(&kickoff_txid).await?.block_height else {
        return after_blocks(deps, "kickoff is not confirmed yet", 1);
    };
    let kickoff_height = u64::from(kickoff_height);
    let spv_height = deps.goat_client.btc_spv_latest_height().await?;
    if spv_height < kickoff_height {
        return after_blocks(
            deps,
            "kickoff block is not available through GOAT SPV",
            kickoff_height - spv_height,
        );
    }
    deps.goat_client.gateway_process_withdraw(btc, &graph_id, &kickoff_tx).await?;
    info!(event = "graph_withdraw", graph_id = %graph_id, "proceedWithdraw sent");
    Step::done(GraphPlan::noted("proceedWithdraw sent"))
}

/// The SPV height covering `txid`, or a retry while it does not.
async fn spv_covered(deps: &JobDeps, txid: &Txid, what: &str) -> Result<Option<Step>> {
    let Some(height) = deps.btc_client.get_tx_status(txid).await?.block_height else {
        return after_blocks(deps, format!("{what} is not confirmed yet"), 1).map(Some);
    };
    let height = u64::from(height);
    let spv_height = deps.goat_client.btc_spv_latest_height().await?;
    if spv_height < height {
        return after_blocks(
            deps,
            format!("{what} block is not available through GOAT SPV"),
            height - spv_height,
        )
        .map(Some);
    }
    Ok(None)
}

/// Take-1 confirmed: `finishWithdrawHappyPath`.
async fn finish_happy(deps: &JobDeps, graph: &BitvmGcGraph) -> Result<Step> {
    if !deps.relayer {
        return Step::ignore("not a relayer");
    }
    let graph_id = graph.parameters.graph_id;
    let take1_txid = graph.take1.tx().compute_txid();
    let Some(take1_tx) = deps.btc_client.get_tx(&take1_txid).await? else {
        return after_blocks(deps, "take-1 tx is not available", 1);
    };
    let withdraw_status = deps.goat_client.gateway_get_withdraw_data(&graph_id).await?.status;
    match withdraw_status {
        WithdrawStatus::Processing => {}
        WithdrawStatus::Initialized => {
            let depth = confirmations(deps, &take1_txid).await?;
            return withdraw_not_proceeded(deps, graph_id, "finishWithdrawHappyPath", depth);
        }
        WithdrawStatus::None => {
            let depth = confirmations(deps, &take1_txid).await?;
            return withdraw_missing(deps, graph_id, "finishWithdrawHappyPath", depth);
        }
        WithdrawStatus::Complete => return Step::ignore("withdraw already complete on Goat"),
        other => {
            return withdraw_inconsistent(graph_id, "finishWithdrawHappyPath", other, "Take-1");
        }
    }
    if let Some(retry) = spv_covered(deps, &take1_txid, "take-1").await? {
        return Ok(retry);
    }
    deps.goat_client
        .gateway_finish_withdraw_happy_path(&deps.btc_client, &graph_id, &take1_tx)
        .await?;
    info!(event = "graph_withdraw", graph_id = %graph_id, "finishWithdrawHappyPath sent");
    Step::done(GraphPlan::noted("finishWithdrawHappyPath sent"))
}

/// Take-2 confirmed: `finishWithdrawUnhappyPath`.
async fn finish_unhappy(deps: &JobDeps, graph: &BitvmGcGraph) -> Result<Step> {
    if !deps.relayer {
        return Step::ignore("not a relayer");
    }
    let graph_id = graph.parameters.graph_id;
    let take2_txid = graph.take2.tx().compute_txid();
    let Some(take2_tx) = deps.btc_client.get_tx(&take2_txid).await? else {
        return after_blocks(deps, "take-2 tx is not available", 1);
    };
    let withdraw_status = deps.goat_client.gateway_get_withdraw_data(&graph_id).await?.status;
    match withdraw_status {
        WithdrawStatus::Processing => {}
        WithdrawStatus::Initialized => {
            let depth = confirmations(deps, &take2_txid).await?;
            return withdraw_not_proceeded(deps, graph_id, "finishWithdrawUnhappyPath", depth);
        }
        WithdrawStatus::None => {
            let depth = confirmations(deps, &take2_txid).await?;
            return withdraw_missing(deps, graph_id, "finishWithdrawUnhappyPath", depth);
        }
        WithdrawStatus::Complete => return Step::ignore("withdraw already complete on Goat"),
        other => {
            return withdraw_inconsistent(graph_id, "finishWithdrawUnhappyPath", other, "Take-2");
        }
    }
    if let Some(retry) = spv_covered(deps, &take2_txid, "take-2").await? {
        return Ok(retry);
    }
    deps.goat_client
        .gateway_finish_withdraw_unhappy_path(&deps.btc_client, &graph_id, &take2_tx)
        .await?;
    info!(event = "graph_withdraw", graph_id = %graph_id, "finishWithdrawUnhappyPath sent");
    Step::done(GraphPlan::noted("finishWithdrawUnhappyPath sent"))
}

#[cfg(test)]
mod disprove_settlement_tests;
#[cfg(test)]
mod stark_remediation_tests;

/// A challenge succeeded on Bitcoin: `finishWithdrawDisproved`.
async fn finish_disproved(
    deps: &JobDeps,
    graph_id: Uuid,
    kickoff_txid: Txid,
    take1_txid: Txid,
    disprove_type: DisproveTxType,
    index: usize,
    challenge_finish_txid: Txid,
) -> Result<Step> {
    if !deps.relayer {
        return Step::ignore("not a relayer");
    }
    let btc = &deps.btc_client;
    let withdraw_status = deps.goat_client.gateway_get_withdraw_data(&graph_id).await?.status;
    // A malicious operator can skip initWithdraw/proceedWithdraw. None is a
    // valid settlement state; only an already applied disprove is a no-op.
    if withdraw_status == WithdrawStatus::Disproved {
        return Step::ignore("already disproved on Goat");
    }
    let connector_a = output_topology::kickoff::connector_a() as u64;
    let challenge_start_tx = match outpoint_spent_confirmed(btc, &kickoff_txid, connector_a).await?
    {
        Some(spent_txid) if spent_txid == take1_txid => {
            return Step::ignore(format!("graph already settled by Take-1 {spent_txid}"));
        }
        Some(spent_txid) => btc.get_tx(&spent_txid).await?.filter(|tx| {
            tx.compute_txid() == spent_txid
                && tx.input.first().is_some_and(|i| {
                    i.previous_output == bitcoin::OutPoint::new(kickoff_txid, connector_a as u32)
                })
                && tx.output.get(1).is_some_and(|o| {
                    o.script_pubkey.len() == 22
                        && o.script_pubkey.as_bytes().starts_with(&[0x6a, 20])
                })
        }),
        None => None,
    };
    let Some(challenge_finish_tx) = btc.get_tx(&challenge_finish_txid).await? else {
        return after_blocks(
            deps,
            format!("challenge finish tx {challenge_finish_txid} is not available"),
            1,
        );
    };
    if let Some(retry) = spv_covered(deps, &challenge_finish_txid, "challenge finish").await? {
        return Ok(retry);
    }
    let result = deps
        .goat_client
        .gateway_finish_withdraw_disproved(
            btc,
            &graph_id,
            disprove_type,
            index as u64,
            challenge_start_tx.as_ref(),
            &challenge_finish_tx,
        )
        .await;
    deps.metrics_state.record_withdraw_finalize(result.is_ok());
    result?;
    info!(event = "graph_withdraw", graph_id = %graph_id, disprove_type = %disprove_type, index, "finishWithdrawDisproved sent");
    Step::done(GraphPlan::noted("finishWithdrawDisproved sent"))
}

// -------------------------------------------------------------- validation

fn validate_watchtower_branches(graph: &BitvmGcGraph) -> Result<usize> {
    let watchtower_num = graph.parameters.watchtower_pubkeys.len();
    if watchtower_num == 0 {
        bail!("graph has no watchtower slots");
    }
    if graph.parameters.watchtower_ack_hashlocks.len() != watchtower_num
        || graph.watchtower_challenge_timeouts.len() != watchtower_num
        || graph.operator_challenge_nacks.len() != watchtower_num
    {
        bail!(
            "graph watchtower branch lengths differ: watchtowers={}, ack_hashlocks={}, timeouts={}, nacks={}",
            watchtower_num,
            graph.parameters.watchtower_ack_hashlocks.len(),
            graph.watchtower_challenge_timeouts.len(),
            graph.operator_challenge_nacks.len()
        );
    }
    Ok(watchtower_num)
}

/// The ACK inputs of every watchtower that ACKed, and whether every ACK
/// connector is settled: ACKed (the preimage is public once in the mempool)
/// or spent by a confirmed watchtower timeout.
async fn collect_ack_txins(
    btc_client: &client::btc_chain::BTCClient,
    wci_txid: &Txid,
    watchtower_timeout_txids: &[Txid],
) -> Result<(Vec<bitcoin::TxIn>, bool)> {
    let mut ack_txins = Vec::new();
    let mut settled = true;
    for (i, timeout_txid) in watchtower_timeout_txids.iter().enumerate() {
        let ack_vout = output_topology::watchtower_challenge_init::ack_connector(i) as u64;
        let Some(ack_spent_txid) = outpoint_spent_txid(btc_client, wci_txid, ack_vout).await?
        else {
            settled = false;
            continue;
        };
        if &ack_spent_txid == timeout_txid {
            settled &= btc_client.get_tx_status(timeout_txid).await?.confirmed;
            continue;
        }
        let Some((_, _, txin)) = outpoint_spent_txin(btc_client, wci_txid, ack_vout).await? else {
            bail!("ACK spending tx {ack_spent_txid} for watchtower {i} is unavailable");
        };
        ack_txins.push(txin);
    }
    Ok((ack_txins, settled))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash;

    // ── collect_ack_txins ─────────────────────────────────────────────────────

    pub(super) fn make_txid(byte: u8) -> Txid {
        Txid::from_byte_array([byte; 32])
    }

    pub(super) fn make_confirmed_ack_tx(
        ack_txid: Txid,
        wci_txid: Txid,
        ack_vout: u32,
    ) -> esplora_client::Tx {
        use esplora_client::{TxStatus, Vin};
        let preimage = b"test-ack-preimage".to_vec();
        esplora_client::Tx {
            txid: ack_txid,
            version: 2,
            locktime: 0,
            vin: vec![Vin {
                txid: wci_txid,
                vout: ack_vout,
                prevout: None,
                scriptsig: bitcoin::ScriptBuf::default(),
                witness: vec![preimage],
                sequence: 1,
                is_coinbase: false,
            }],
            vout: vec![],
            size: 1,
            weight: 1,
            status: TxStatus {
                confirmed: true,
                block_height: Some(800_000),
                block_hash: None,
                block_time: Some(1_000_000),
            },
            fee: 0,
        }
    }

    #[tokio::test]
    async fn collect_ack_txins_returns_only_spent_connectors() {
        let (btc_client, mock) = client::btc_chain::BTCClient::new_mock_client();
        let wci_txid = make_txid(0x00);
        let ack_txid_0 = make_txid(0x01);
        let timeout_txid_1 = make_txid(0x03);
        let timeout_txids = vec![make_txid(0x10), timeout_txid_1, make_txid(0x12)];

        // Watchtower 0 ACKed
        let vout_0 = output_topology::watchtower_challenge_init::ack_connector(0) as u32;
        mock.set_tx(ack_txid_0, make_confirmed_ack_tx(ack_txid_0, wci_txid, vout_0));

        // Watchtower 1 timed out; the timeout spend must not count as an ACK.
        let vout_1 = output_topology::watchtower_challenge_init::ack_connector(1) as u32;
        mock.set_tx(timeout_txid_1, make_confirmed_ack_tx(timeout_txid_1, wci_txid, vout_1));

        // Watchtower 2 ACKed
        let ack_txid_2 = make_txid(0x02);
        let vout_2 = output_topology::watchtower_challenge_init::ack_connector(2) as u32;
        mock.set_tx(ack_txid_2, make_confirmed_ack_tx(ack_txid_2, wci_txid, vout_2));

        let (txins, settled) =
            collect_ack_txins(&btc_client, &wci_txid, &timeout_txids).await.unwrap();

        assert!(settled);
        assert_eq!(txins.len(), 2);
        assert_eq!(txins[0].previous_output.vout, vout_0);
        assert_eq!(txins[1].previous_output.vout, vout_2);
    }

    /// `tx` as unconfirmed, with the output statuses the mock only derives
    /// for confirmed transactions.
    fn mempool_spend(
        txid: Txid,
        mut tx: esplora_client::Tx,
    ) -> (esplora_client::Tx, Vec<(Txid, u64, esplora_client::OutputStatus)>) {
        tx.status.confirmed = false;
        tx.status.block_height = None;
        let statuses = tx
            .vin
            .iter()
            .enumerate()
            .map(|(index, vin)| {
                let status = esplora_client::OutputStatus {
                    spent: true,
                    txid: Some(txid),
                    vin: Some(index as u64),
                    status: Some(tx.status.clone()),
                };
                (vin.txid, vin.vout as u64, status)
            })
            .collect();
        (tx, statuses)
    }

    #[tokio::test]
    async fn collect_ack_txins_waits_for_every_connector_to_settle() {
        let (btc_client, mock) = client::btc_chain::BTCClient::new_mock_client();
        let wci_txid = make_txid(0x00);
        let ack_txid_0 = make_txid(0x01);
        let timeout_txid_1 = make_txid(0x11);
        let timeout_txids = vec![make_txid(0x10), timeout_txid_1];
        let vout_0 = output_topology::watchtower_challenge_init::ack_connector(0) as u32;
        let vout_1 = output_topology::watchtower_challenge_init::ack_connector(1) as u32;

        // Watchtower 0 ACKed in the mempool, watchtower 1 is still open.
        let set_mempool_spend = |txid, tx| {
            let (tx, statuses) = mempool_spend(txid, tx);
            for (prev_txid, prev_vout, status) in statuses {
                mock.set_output_status(prev_txid, prev_vout, status);
            }
            mock.set_tx(txid, tx);
        };
        set_mempool_spend(ack_txid_0, make_confirmed_ack_tx(ack_txid_0, wci_txid, vout_0));
        let (txins, settled) =
            collect_ack_txins(&btc_client, &wci_txid, &timeout_txids).await.unwrap();
        assert!(!settled);
        assert_eq!(txins.len(), 1);

        // A mempool timeout may still be replaced by an ACK.
        let timeout_tx = make_confirmed_ack_tx(timeout_txid_1, wci_txid, vout_1);
        set_mempool_spend(timeout_txid_1, timeout_tx.clone());
        let (_, settled) = collect_ack_txins(&btc_client, &wci_txid, &timeout_txids).await.unwrap();
        assert!(!settled);

        mock.set_tx(timeout_txid_1, timeout_tx);
        let (txins, settled) =
            collect_ack_txins(&btc_client, &wci_txid, &timeout_txids).await.unwrap();
        assert!(settled);
        assert_eq!(txins.len(), 1);
        assert_eq!(txins[0].previous_output.vout, vout_0);
    }

    #[tokio::test]
    async fn commit_pubin_input_is_found_by_spent_outpoint() {
        let (btc_client, mock) = client::btc_chain::BTCClient::new_mock_client();
        let wci_txid = make_txid(0x00);
        let connector_e_vout = 7;
        let commit_pubin_txid = make_txid(0x20);
        let mut commit_pubin = make_confirmed_ack_tx(commit_pubin_txid, wci_txid, connector_e_vout);
        // The operator puts a fee input in front of Connector-E.
        let mut fee_vin = commit_pubin.vin[0].clone();
        fee_vin.txid = make_txid(0x30);
        fee_vin.vout = 0;
        commit_pubin.vin.insert(0, fee_vin);
        mock.set_tx(commit_pubin_txid, commit_pubin);

        let (txid, vin, txin) =
            outpoint_spent_txin(&btc_client, &wci_txid, u64::from(connector_e_vout))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(txid, commit_pubin_txid);
        assert_eq!(vin, 1);
        assert_eq!(txin.previous_output, bitcoin::OutPoint::new(wci_txid, connector_e_vout));
    }
}
