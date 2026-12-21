//! Only the owning operator removes shared tables, after both chains agree.
use crate::{
    aggregates::graph::GRAPH_KIND,
    env::get_node_pubkey,
    gc_artifact_store::{Retention, Settlement, StarkRuntime},
    utils::{read_graph_definition, scan_graph_chain_state},
};
use anyhow::Result;
use bitcoin::hashes::Hash;
use client::{
    btc_chain::BTCClient,
    goat_chain::{DisproveTxType, GOATClient, WithdrawStatus},
};
use store::{
    GoatTxType, Graph, GraphStatus,
    localdb::{GraphQuery, LocalDB},
};

pub(super) async fn reclaim_settled(
    db: &LocalDB,
    btc: &BTCClient,
    goat: &GOATClient,
) -> Result<()> {
    use GraphStatus::*;
    let rows = db
        .acquire()
        .await?
        .get_operator_graphs(
            GraphQuery::default()
                .with_operator_pubkey(get_node_pubkey()?.to_string())
                .with_statuses(
                    [OperatorTake1, OperatorTake2, Disprove].map(|s| s.to_string()).into(),
                ),
        )
        .await?;
    for row in rows {
        if let Err(error) = check_terminal(db, btc, goat, &row).await {
            tracing::warn!(%error,graph_id=%row.graph_id,"retaining STARK artifacts");
        }
    }
    Ok(())
}

async fn check_terminal(
    db: &LocalDB,
    btc: &BTCClient,
    goat: &GOATClient,
    row: &Graph,
) -> Result<()> {
    use GraphStatus::*;
    let id = row.graph_id;
    let (kind, expected) = match row.status.parse::<GraphStatus>()? {
        OperatorTake1 => (GoatTxType::WithdrawHappyPath, WithdrawStatus::Complete),
        OperatorTake2 => (GoatTxType::WithdrawUnhappyPath, WithdrawStatus::Complete),
        Disprove => (GoatTxType::WithdrawDisproved, WithdrawStatus::Disproved),
        _ => return Ok(()),
    };
    let (raw, event) = {
        let mut store = db.acquire().await?;
        let Some(event) =
            store.find_graph_goat_tx_record(&row.instance_id, &id, &kind.to_string()).await?
        else {
            return Ok(());
        };
        if event.is_local
            || store
                .list_engine_jobs_for_aggregate(GRAPH_KIND, &id.to_string())
                .await?
                .iter()
                .any(|j| !matches!(j.state.as_str(), "Done" | "Cancelled"))
        {
            return Ok(());
        }
        let Some(raw) = read_graph_definition(&mut store, row.instance_id, id).await? else {
            return Ok(());
        };
        (raw, event)
    };
    let rt = StarkRuntime::get()?;
    if !rt.store.has_tables(id)? {
        return Ok(());
    }
    if goat.gateway_get_withdraw_data(&id).await?.status != expected {
        return Ok(());
    }
    let graph = tokio::task::spawn_blocking(move || raw.build()).await??;
    let scan = scan_graph_chain_state(btc, goat, &graph).await?;
    if scan.status.to_string() != row.status {
        return Ok(());
    }
    let (terminal, finish) = match (scan.status, scan.disprove) {
        (OperatorTake1, _) => (Settlement::Take1, row.take1_txid.as_ref().map(|t| t.0)),
        (OperatorTake2, _) => (Settlement::Take2, row.take2_txid.as_ref().map(|t| t.0)),
        (Disprove, Some(d)) => {
            let Some(extra) = event.extra else { return Ok(()) };
            let (ordinal, txid): (i64, String) = serde_json::from_str(&extra)?;
            if ordinal != d.disprove_type as i64
                || hex::decode(txid.trim_start_matches("0x"))?
                    != d.challenge_finish_txid.to_byte_array()
            {
                return Ok(());
            }
            let branch = match d.disprove_type {
                DisproveTxType::Disprove => Settlement::Disprove,
                DisproveTxType::AssertTimeout => Settlement::AssertTimeout,
                DisproveTxType::QuickChallenge | DisproveTxType::ChallengeIncompleteKickoff => {
                    Settlement::Guardian
                }
                DisproveTxType::OperatorChallengeNack | DisproveTxType::OperatorCommitTimeout => {
                    Settlement::Watchtower
                }
            };
            (branch, Some(d.challenge_finish_txid))
        }
        _ => return Ok(()),
    };
    let Some(txid) = finish else { return Ok(()) };
    let status = btc.get_tx_status(&txid).await?;
    let Some(height) = status.block_height.filter(|_| status.confirmed) else { return Ok(()) };
    let locks = &graph.parameters.timelock_config;
    let window = locks
        .connector_d
        .max(locks.connector_f)
        .max(u32::from(bitvm_lib::stark_gc::publication::ASSERT_TIMEOUT_BLOCKS));
    let state = Retention {
        terminal: Some((terminal, height)),
        tip: btc.get_height().await?,
        challenge_until: height.saturating_add(window),
        settled: true,
        recovery_pending: false,
    };
    let manifest = graph.parameters.gc_data[0].manifest.clone();
    if tokio::task::spawn_blocking(move || rt.store.reclaim(&manifest, state)).await?? {
        tracing::info!(graph_id=%id,"reclaimed settled STARK tables");
    }
    Ok(())
}
