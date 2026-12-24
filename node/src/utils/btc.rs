//! Bitcoin transactions: fees, broadcasts, CPFP, UTXO selection, outpoint and
//! confirmation checks.

use crate::env::*;
use crate::error::SpecialError;
use anyhow::{Result, anyhow, bail};
use bitcoin::hashes::Hash;
use bitcoin::key::Keypair;
use bitcoin::{
    Address, Amount, EcdsaSighashType, Network, OutPoint, PublicKey, ScriptBuf, Sequence,
    Transaction, TxIn, TxOut, Txid, Witness,
};
use bitvm::treepp::*;
use bitvm_lib::operator::*;
use bitvm_lib::timelocks::connector_f_timelock_blocks;
use client::btc_chain::BTCClient;
use esplora_client::Utxo;
use goat::constants::TimelockConfig;
use goat::scripts::{generate_opreturn_script, p2a_output};
use goat::transactions::base::Input;
use goat::transactions::signing::populate_p2wsh_witness;
use std::time::Instant;

pub async fn is_take1_timelock_expired(
    client: &BTCClient,
    kickoff_height: u32,
    timelock_config: &TimelockConfig,
) -> Result<bool> {
    let lock_blocks = take1_timelock_with_config(get_network(), timelock_config);
    let current_height = client.get_height().await?;
    Ok(current_height >= kickoff_height + lock_blocks)
}

pub async fn is_take2_timelock_expired(
    client: &BTCClient,
    operator_assert_height: u32,
    watchtower_challenge_init_height: u32,
    timelock_config: &TimelockConfig,
) -> Result<bool> {
    let network = get_network();
    let connector_d_lock_blocks = take2_timelock_with_config(network, timelock_config);
    let connector_f_lock_blocks = connector_f_timelock_blocks(network, timelock_config);
    let current_height = client.get_height().await?;
    Ok(current_height >= operator_assert_height + connector_d_lock_blocks
        && current_height >= watchtower_challenge_init_height + connector_f_lock_blocks)
}

pub async fn get_fee_rate(client: &BTCClient) -> Result<f64> {
    if let Some(rate) = get_btc_fee_rate()? {
        return Ok(rate);
    }
    match client.network() {
        //TODO mempool api /fee-estimates failed, fix it latter
        Network::Testnet | Network::Testnet4 | Network::Regtest => Ok(5.0),
        _ => {
            let res = client.get_fee_estimates().await?;
            Ok(*res.get(&DEFAULT_CONFIRMATION_TARGET).ok_or(anyhow!(
                "fee for {DEFAULT_CONFIRMATION_TARGET} confirmation target not found"
            ))?)
        }
    }
}

/// Broadcasts a raw transaction to the Bitcoin network using the mempool API.
///
/// Requirements:
/// - The mempool API URL must be configured.
/// - The transaction should already be fully signed.
pub async fn broadcast_tx(client: &BTCClient, tx: &Transaction) -> Result<()> {
    let txid = tx.compute_txid();
    let started_at = Instant::now();
    match client.broadcast(tx).await {
        Ok(()) => {
            if let Some(metrics_state) = crate::metrics_service::node_metrics_state() {
                metrics_state.record_btc_tx_broadcast(true);
            }
            tracing::info!(
                event = "btc_tx_broadcast",
                outcome = "broadcasted",
                txid = %txid,
                input_count = tx.input.len(),
                output_count = tx.output.len(),
                elapsed_ms = started_at.elapsed().as_millis() as u64,
                "bitcoin transaction broadcast accepted by client"
            );
            Ok(())
        }
        Err(err) => {
            if let Some(metrics_state) = crate::metrics_service::node_metrics_state() {
                metrics_state.record_btc_tx_broadcast(false);
            }
            tracing::warn!(
                event = "btc_tx_broadcast",
                outcome = "failed",
                txid = %txid,
                input_count = tx.input.len(),
                output_count = tx.output.len(),
                elapsed_ms = started_at.elapsed().as_millis() as u64,
                error = %err,
                "bitcoin transaction broadcast failed"
            );
            Err(err)
        }
    }
}

pub async fn broadcast_package(
    client: &BTCClient,
    txns: &[Transaction],
    fallback_on_failure: bool,
) -> Result<()> {
    let txids: Vec<Txid> = txns.iter().map(Transaction::compute_txid).collect();
    let started_at = Instant::now();
    match client.broadcast_package(txns).await {
        Ok(_) => {
            if let Some(metrics_state) = crate::metrics_service::node_metrics_state() {
                metrics_state.record_btc_tx_broadcast(true);
            }
            tracing::info!(
                event = "btc_tx_package_broadcast",
                outcome = "broadcasted",
                transaction_count = txids.len(),
                txids = ?txids,
                elapsed_ms = started_at.elapsed().as_millis() as u64,
                "bitcoin transaction package broadcast accepted by client"
            );
        }
        Err(e) => {
            if fallback_on_failure {
                tracing::warn!(
                    event = "btc_tx_package_broadcast",
                    outcome = "fallback_to_individual_broadcast",
                    transaction_count = txids.len(),
                    txids = ?txids,
                    elapsed_ms = started_at.elapsed().as_millis() as u64,
                    error = %e,
                    "bitcoin transaction package broadcast failed; falling back to individual broadcasts"
                );
                for tx in txns {
                    broadcast_tx(client, tx).await?;
                }
            } else {
                if let Some(metrics_state) = crate::metrics_service::node_metrics_state() {
                    metrics_state.record_btc_tx_broadcast(false);
                }
                // Surface the original error when fallback is disabled
                return Err(e);
            }
        }
    }
    Ok(())
}

pub async fn fund_address(
    client: &BTCClient,
    node_keypair: Keypair,
    address: Address,
    amount: Amount,
) -> Result<OutPoint> {
    let txins = Vec::new();
    let txouts = vec![TxOut { script_pubkey: address.script_pubkey(), value: amount }];
    let txid =
        build_sign_and_broadcast_tx(client, node_keypair, txins, Amount::ZERO, txouts).await?;
    Ok(OutPoint { txid, vout: 0 })
}

pub async fn build_sign_and_broadcast_tx(
    client: &BTCClient,
    node_keypair: Keypair,
    txins: Vec<TxIn>,
    total_input_amount: Amount,
    txouts: Vec<TxOut>,
) -> Result<Txid> {
    let txouts = if txouts.is_empty() {
        // bitcoin network does not allow a transaction without outputs
        vec![TxOut { value: Amount::ZERO, script_pubkey: generate_opreturn_script(vec![]) }]
    } else {
        txouts
    };
    let mut tx = Transaction {
        version: bitcoin::transaction::Version(2),
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: txins,
        output: txouts,
    };
    let fixed_inputs_num = tx.input.len();
    let total_output_amount: Amount = tx.output.iter().map(|o| o.value).sum();
    let fee_rate = get_fee_rate(client).await?;
    let node_address = node_p2wsh_address(get_network(), &node_keypair.public_key().into());
    let shortfall =
        Amount::from_sat(total_output_amount.to_sat().saturating_sub(total_input_amount.to_sat()));
    match get_proper_utxo_set(
        client,
        tx.weight().to_vbytes_ceil(),
        node_address.clone(),
        shortfall,
        fee_rate,
    )
    .await?
    {
        Some((inputs, _, change_amount)) => {
            for input in &inputs {
                tx.input.push(TxIn {
                    previous_output: input.outpoint,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::default(),
                });
            }
            if change_amount > Amount::from_sat(DUST_AMOUNT) {
                tx.output.push(TxOut {
                    script_pubkey: node_address.script_pubkey(),
                    value: change_amount,
                });
            }
            for (i, input) in inputs.iter().enumerate() {
                node_sign(
                    &mut tx,
                    i + fixed_inputs_num,
                    input.amount,
                    EcdsaSighashType::All,
                    &node_keypair,
                )?;
            }
            broadcast_tx(client, &tx).await?;
            Ok(tx.compute_txid())
        }
        None => {
            let current_balance = client
                .get_address_utxo(node_address)
                .await?
                .iter()
                .map(|u| u.value)
                .sum::<Amount>();
            bail!(SpecialError::InsufficientBalance(format!(
                "Not enough balance to complete the transaction, current_balance: {current_balance} < shortfall: {shortfall}"
            )));
        }
    }
}

/// Regtest and the testnets have no fee estimates, so a child is built there only for an
/// operator-set `BTC_FEE_RATE`. Elsewhere the network's estimate decides.
fn anchor_children_enabled(network: Network) -> Result<bool> {
    Ok(!matches!(network, Network::Regtest | Network::Testnet | Network::Testnet4)
        || get_btc_fee_rate()?.is_some())
}

pub async fn build_cpfp_txns(
    btc_client: &BTCClient,
    parent_tx: &Transaction,
    anchor_vout: u64,
    parent_tx_total_input_amount: Amount,
) -> Result<Option<Transaction>> {
    let network = get_network();
    if !anchor_children_enabled(network)? {
        return Ok(None);
    }
    let node_master_keypair = get_bitvm_key()?;
    let node_address = node_p2wsh_address(network, &node_master_keypair.public_key().into());
    let total_output_amount: Amount = parent_tx.output.iter().map(|o| o.value).sum();
    let fee_rate = get_fee_rate(btc_client).await?;
    let fee_amount =
        Amount::from_sat((parent_tx.weight().to_vbytes_ceil() as f64 * fee_rate).ceil() as u64);
    if total_output_amount + fee_amount <= parent_tx_total_input_amount {
        return Ok(None);
    };
    let shortfall = total_output_amount + fee_amount - parent_tx_total_input_amount;
    match get_proper_utxo_set(
        btc_client,
        ANCHOR_CHILD_BASE_VBYTES,
        node_address.clone(),
        shortfall,
        fee_rate,
    )
    .await?
    {
        Some((inputs, _, change_amount)) => {
            let mut child_tx = Transaction {
                version: bitcoin::transaction::Version(2),
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: vec![],
                output: vec![],
            };
            if change_amount > Amount::from_sat(DUST_AMOUNT) {
                child_tx.output.push(TxOut {
                    script_pubkey: node_address.script_pubkey(),
                    value: change_amount,
                });
            } else {
                // add an op_return output to avoid no-output transaction
                child_tx.output.push(TxOut {
                    script_pubkey: generate_opreturn_script(vec![]),
                    value: Amount::ZERO,
                });
            }
            for input in &inputs {
                child_tx.input.push(TxIn {
                    previous_output: input.outpoint,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::default(),
                });
            }
            child_tx.input.push(TxIn {
                previous_output: OutPoint {
                    txid: parent_tx.compute_txid(),
                    vout: anchor_vout as u32,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::default(),
            });
            for (i, input) in inputs.iter().enumerate() {
                node_sign(
                    &mut child_tx,
                    i,
                    input.amount,
                    EcdsaSighashType::All,
                    &node_master_keypair,
                )?;
            }
            Ok(Some(child_tx))
        }
        None => {
            let current_balance = btc_client
                .get_address_utxo(node_address)
                .await?
                .iter()
                .map(|u| u.value)
                .sum::<Amount>();
            bail!(SpecialError::InsufficientBalance(format!(
                "Not enough balance to complete the transaction, current_balance: {current_balance}"
            )))
        }
    }
}

pub async fn broadcast_tx_with_cpfp(
    btc_client: &BTCClient,
    parent_tx: Transaction,
    parent_tx_total_input_amount: Amount,
) -> Result<()> {
    let anchor_output = p2a_output();
    let anchor_vout = parent_tx
        .output
        .iter()
        .position(|output| output == &anchor_output)
        .ok_or_else(|| anyhow!("cannot CPFP transaction without a P2A anchor output"))?;
    if let Some(duplicate_vout) = parent_tx
        .output
        .iter()
        .enumerate()
        .skip(anchor_vout + 1)
        .find_map(|(vout, output)| if output == &anchor_output { Some(vout) } else { None })
    {
        bail!("transaction has multiple P2A anchor outputs at {anchor_vout} and {duplicate_vout}");
    };
    let child_tx =
        build_cpfp_txns(btc_client, &parent_tx, anchor_vout as u64, parent_tx_total_input_amount)
            .await?;
    match child_tx {
        Some(tx) => broadcast_package(btc_client, &[parent_tx, tx], true).await?,
        None => broadcast_tx(btc_client, &parent_tx).await?,
    };
    Ok(())
}

/// Children on P2A anchors for a run of transactions whose own fees are fixed.
///
/// One bumper serves one job run. Every child takes a confirmed wallet coin that no other
/// child of the run uses: a child spending another child's change would put two parents in
/// one package, and two full-size Reveals exceed the 101 kvB package limit.
pub struct AnchorBumper {
    rate: f64,
    coins: Vec<Utxo>,
    key: Keypair,
    address: Address,
}

impl AnchorBumper {
    /// `None` where no child is ever built: a network without fee estimates and no
    /// operator-set rate.
    pub async fn new(btc: &BTCClient) -> Result<Option<Self>> {
        let network = get_network();
        if !anchor_children_enabled(network)? {
            return Ok(None);
        }
        let key = get_bitvm_key()?;
        let address = node_p2wsh_address(network, &key.public_key().into());
        let mut coins = btc.get_address_utxo(address.clone()).await?;
        coins.retain(|coin| coin.status.confirmed);
        coins.sort_by_key(|coin| coin.value);
        Ok(Some(Self { rate: get_fee_rate(btc).await?, coins, key, address }))
    }

    /// The child that lifts `parent` to the current rate, or `None` when the fee `parent`
    /// already pays out of `input` meets it.
    pub fn child(&mut self, parent: &Transaction, input: Amount) -> Result<Option<Transaction>> {
        let fee_at = |vbytes: u64| Amount::from_sat((vbytes as f64 * self.rate).ceil() as u64);
        let paid = input
            .checked_sub(parent.output.iter().map(|o| o.value).sum())
            .ok_or_else(|| anyhow!("parent spends more than its inputs"))?;
        let wanted = fee_at(parent.weight().to_vbytes_ceil());
        if paid >= wanted {
            return Ok(None);
        }
        let anchor = parent
            .output
            .iter()
            .position(|output| output == &p2a_output())
            .ok_or_else(|| anyhow!("cannot bump a transaction without a P2A anchor"))?;
        let own = fee_at(
            ANCHOR_CHILD_BASE_VBYTES + CHECKSIG_P2WSH_INPUT_VBYTES_ESTIMATE + P2WSH_OUTPUT_VBYTES,
        );
        let need =
            (wanted - paid + own).checked_sub(parent.output[anchor].value).unwrap_or(Amount::ZERO);
        // The smallest coin that pays for it, so large coins stay available for large parents.
        let at = self.coins.iter().position(|coin| coin.value >= need).ok_or_else(|| {
            SpecialError::InsufficientBalance(format!(
                "no confirmed coin of {need} left for an anchor child"
            ))
        })?;
        let coin = self.coins.remove(at);
        let change = coin.value - need;
        let txin = |previous_output| TxIn {
            previous_output,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::default(),
        };
        let mut child = Transaction {
            version: bitcoin::transaction::Version(2),
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![
                txin(OutPoint { txid: coin.txid, vout: coin.vout }),
                txin(OutPoint { txid: parent.compute_txid(), vout: anchor as u32 }),
            ],
            output: vec![if change > Amount::from_sat(DUST_AMOUNT) {
                TxOut { script_pubkey: self.address.script_pubkey(), value: change }
            } else {
                // Too small to keep: leave it to the fee, behind an output relay still accepts.
                TxOut { script_pubkey: generate_opreturn_script(vec![]), value: Amount::ZERO }
            }],
        };
        node_sign(&mut child, 0, coin.value, EcdsaSighashType::All, &self.key)?;
        Ok(Some(child))
    }
}

/// Broadcast `parent`, with a child on its anchor when the fee rate asks for more than it
/// pays. A child that cannot be built or relayed costs only the bump: a transaction with a
/// deadline is better off in the mempool at its own rate than unsent.
pub async fn broadcast_bumped(
    btc: &BTCClient,
    bumper: &mut Option<AnchorBumper>,
    parent: &Transaction,
    input: Amount,
) -> Result<()> {
    let child = match bumper.as_mut().map(|b| b.child(parent, input)) {
        Some(Ok(child)) => child,
        Some(Err(error)) => {
            tracing::warn!(txid = %parent.compute_txid(), %error, "no anchor child; broadcasting at the template fee");
            None
        }
        None => None,
    };
    let Some(child) = child else { return broadcast_tx(btc, parent).await };
    if broadcast_package(btc, &[parent.clone(), child.clone()], false).await.is_ok() {
        return Ok(());
    }
    broadcast_tx(btc, parent).await?;
    if let Err(error) = broadcast_tx(btc, &child).await {
        tracing::warn!(txid = %parent.compute_txid(), %error, "anchor child not relayed");
    }
    Ok(())
}

/// Give a transaction that is already in the mempool a child, unless its anchor is spent.
/// An existing child is left alone; replacing it is not attempted.
pub async fn bump_pending(
    btc: &BTCClient,
    bumper: &mut Option<AnchorBumper>,
    txid: &Txid,
    input: Amount,
) -> Result<()> {
    let Some(bumper) = bumper.as_mut() else { return Ok(()) };
    let Some(parent) = btc.get_tx(txid).await? else { return Ok(()) };
    let Some(anchor) = parent.output.iter().position(|output| output == &p2a_output()) else {
        return Ok(());
    };
    if outpoint_spent_txid(btc, txid, anchor as u64).await?.is_some() {
        return Ok(());
    }
    if let Some(child) = bumper.child(&parent, input)? {
        broadcast_tx(btc, &child).await?;
        tracing::info!(%txid, child = %child.compute_txid(), "anchor child added to a pending transaction");
    }
    Ok(())
}

/// Returns:
/// - `Ok(None)` if given address does not have enough btc,
/// - `Ok(Some((utxos, fee_amount, change_amount)))`
pub async fn get_proper_utxo_set(
    client: &BTCClient,
    base_vbytes: u64,
    address: Address,
    target_amount: Amount,
    fee_rate: f64,
) -> Result<Option<(Vec<Input>, Amount, Amount)>> {
    fn estimate_tx_vbytes(base_vbytes: u64, extra_inputs: usize, extra_outputs: usize) -> u64 {
        // p2wsh inputs/outputs
        base_vbytes
            + (extra_inputs as u64 * CHECKSIG_P2WSH_INPUT_VBYTES_ESTIMATE)
            + (extra_outputs as u64 * P2WSH_OUTPUT_VBYTES)
    }
    fn to_input(utxos: Vec<Utxo>) -> Vec<Input> {
        utxos
            .into_iter()
            .map(|utxo| Input {
                outpoint: OutPoint { txid: utxo.txid, vout: utxo.vout },
                amount: utxo.value,
            })
            .collect()
    }
    tracing::debug!("get utxos from: {address}");

    let utxos = client.get_address_utxo(address).await?;
    let mut sorted_utxos = utxos;
    sorted_utxos.sort_by(|a, b| b.value.cmp(&a.value));

    let mut selected = Vec::new();
    let mut total_value = Amount::ZERO;

    for utxo in sorted_utxos.into_iter().take(MAX_CUSTOM_INPUTS) {
        selected.push(utxo.clone());
        total_value += utxo.value;

        let num_inputs = selected.len();
        let num_outputs = 1; // change
        let tx_vbytes = estimate_tx_vbytes(base_vbytes, num_inputs, num_outputs);
        let fee = Amount::from_sat((tx_vbytes as f64 * fee_rate).ceil() as u64);

        if total_value >= target_amount + fee {
            let change = total_value - target_amount - fee;
            return Ok(Some((to_input(selected), fee, change)));
        }
    }

    Ok(None)
}

pub fn node_p2wsh_script(pubkey: &PublicKey) -> ScriptBuf {
    script! {
        { *pubkey }
        OP_CHECKSIG
    }
    .compile()
}

pub fn node_p2wsh_address(network: Network, pubkey: &PublicKey) -> Address {
    Address::p2wsh(&node_p2wsh_script(pubkey), network)
}

pub fn node_sign(
    tx: &mut Transaction,
    input_index: usize,
    input_value: Amount,
    sighash_type: EcdsaSighashType,
    node_keypair: &Keypair,
) -> Result<()> {
    let node_pubkey = node_keypair.public_key();
    populate_p2wsh_witness(
        tx,
        input_index,
        sighash_type,
        &node_p2wsh_script(&node_pubkey.into()),
        input_value,
        &vec![node_keypair],
    );
    Ok(())
}

/// Whether the backend knows the transaction: confirmed, or still in its mempool.
pub async fn tx_visible(client: &BTCClient, txid: &Txid) -> Result<bool> {
    match client.get_tx(txid).await? {
        Some(_) => Ok(true),
        _ => Ok(false),
    }
}

pub async fn tx_confirmed(client: &BTCClient, txid: &Txid) -> Result<bool> {
    Ok(client.get_tx_status(txid).await?.confirmed)
}

/// The confirmed spender of an outpoint. A spend that is only in the mempool can be replaced,
/// so nothing irreversible is decided on it.
pub async fn outpoint_spent_confirmed(
    client: &BTCClient,
    txid: &Txid,
    vout: u64,
) -> Result<Option<Txid>> {
    match outpoint_spent_txid(client, txid, vout).await? {
        Some(spent_txid) if client.get_tx_status(&spent_txid).await?.confirmed => {
            Ok(Some(spent_txid))
        }
        _ => Ok(None),
    }
}

pub async fn outpoint_available(client: &BTCClient, txid: &Txid, vout: u64) -> Result<bool> {
    match client.get_output_status(txid, vout).await? {
        Some(status) => Ok(!status.spent),
        _ => Ok(false),
    }
}

pub async fn outpoint_spent_txid(
    client: &BTCClient,
    txid: &Txid,
    vout: u64,
) -> Result<Option<Txid>> {
    match client.get_output_status(txid, vout).await? {
        Some(status) => Ok(status.txid),
        _ => Ok(None),
    }
}

pub async fn outpoint_spent_txin(
    client: &BTCClient,
    txid: &Txid,
    vout: u64,
) -> Result<Option<(Txid, u64, TxIn)>> {
    match client.get_output_status(txid, vout).await? {
        Some(status) => {
            if let Some(spent_txid) = status.txid
                && let Some(vin) = status.vin
                && let Some(spent_tx) = client.get_tx(&spent_txid).await?
            {
                Ok(spent_tx.input.get(vin as usize).cloned().map(|txin| (spent_txid, vin, txin)))
            } else {
                Ok(None)
            }
        }
        _ => Ok(None),
    }
}

/// Returns:
/// - `Ok(true)` tx confirmed,
/// - `Ok(false)` tx not confirmed, exceeds the maximum waiting time
pub async fn wait_tx_confirmation(
    btc_client: &BTCClient,
    txid: &Txid,
    interval: u64,
    max_wait_secs: u64,
) -> Result<bool> {
    use std::{
        thread,
        time::{Duration, Instant},
    };
    let start_time = Instant::now();
    loop {
        if start_time.elapsed().as_secs() > max_wait_secs {
            // println!("Timeout: Transaction not confirmed after {} seconds", max_wait_secs);
            return Ok(false);
        };
        // FIXME: should not use esplora directly
        match btc_client.get_tx_status(txid).await {
            Ok(status) => {
                if let Some(_height) = status.block_height {
                    // println!("Transaction confirmed in block {}", height);
                    return Ok(true);
                } else {
                    // println!("Transaction unconfirmed, polling again...");
                }
            }
            Err(e) => {
                bail!("Failed to fetch transaction status: {e}");
            }
        }
        thread::sleep(Duration::from_secs(interval));
    }
}

/// Returns false only when an input is spent by a confirmed transaction other
/// than `target_txid`. A mempool spend can still be replaced or dropped, and
/// one stale backend answer must not discard the instance and its keys.
pub async fn check_bridge_in_uxto_available_or_self_spent(
    btc_client: &BTCClient,
    target_txid: Option<String>,
    utxos: &[client::Utxo],
) -> Result<bool> {
    for utxo in utxos {
        let Ok(txid) = Txid::from_slice(&utxo.txid) else { continue };
        let Ok(Some(status)) = btc_client.get_output_status(&txid, utxo.vout as u64).await else {
            continue;
        };
        if !status.spent {
            continue;
        }
        let self_spent = target_txid
            .as_deref()
            .is_some_and(|target| status.txid.is_some_and(|spender| spender.to_string() == target));
        let confirmed = status.status.as_ref().is_some_and(|tx_status| tx_status.confirmed);
        if !self_spent && confirmed {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether a committee member can answer a peg-in request with these inputs.
/// Only a confirmed spend by another transaction rules the request out (an
/// [`SpecialError::InvalidPeginRequest`]). An outpoint the backend does not know
/// yet, or a spend still in the mempool, may change: `Some(reason)` asks the
/// caller to look again later.
pub async fn pegin_inputs_answerable(
    btc_client: &BTCClient,
    inputs: &[goat::transactions::base::Input],
) -> Result<Option<String>> {
    for input in inputs {
        let (txid, vout) = (input.outpoint.txid, input.outpoint.vout);
        match btc_client.get_output_status(&txid, u64::from(vout)).await? {
            Some(status) if !status.spent => {}
            Some(status) if status.status.as_ref().is_some_and(|tx_status| tx_status.confirmed) => {
                anyhow::bail!(crate::error::SpecialError::InvalidPeginRequest(format!(
                    "input {txid}:{vout} is spent by confirmed transaction {:?}",
                    status.txid
                )));
            }
            Some(_) => return Ok(Some(format!("input {txid}:{vout} is spent in the mempool"))),
            None => {
                return Ok(Some(format!(
                    "input {txid}:{vout} is not known to the Bitcoin backend"
                )));
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod input_availability_tests {
    use super::*;
    use bitcoin::hashes::Hash;
    use esplora_client::{OutputStatus, TxStatus};

    fn spend(spender: Txid, confirmed: bool) -> OutputStatus {
        OutputStatus {
            spent: true,
            txid: Some(spender),
            vin: Some(0),
            status: Some(TxStatus {
                confirmed,
                block_height: confirmed.then_some(10),
                block_hash: None,
                block_time: None,
            }),
        }
    }

    #[tokio::test]
    async fn only_a_confirmed_conflicting_spend_makes_inputs_unavailable() {
        let (btc, mock) = BTCClient::new_mock_client();
        let funding = Txid::from_byte_array([1; 32]);
        let prepare = Txid::from_byte_array([2; 32]);
        let other = Txid::from_byte_array([3; 32]);
        let utxos = [client::Utxo { txid: funding.to_byte_array(), vout: 0, amount_sats: 1 }];
        let check = || {
            check_bridge_in_uxto_available_or_self_spent(&btc, Some(prepare.to_string()), &utxos)
        };

        assert!(check().await.unwrap(), "unspent input");
        mock.set_output_status(funding, 0, spend(prepare, false));
        assert!(check().await.unwrap(), "spent by Prepare itself");
        mock.set_output_status(funding, 0, spend(other, false));
        assert!(check().await.unwrap(), "a mempool conflict can still be replaced");
        mock.set_output_status(funding, 0, spend(other, true));
        assert!(!check().await.unwrap(), "a confirmed conflict discards the request");
    }

    #[tokio::test]
    async fn committee_answers_wait_for_unknown_or_mempool_spent_inputs() {
        use goat::transactions::base::Input;
        let (btc, mock) = BTCClient::new_mock_client();
        let funding = Txid::from_byte_array([4; 32]);
        let other = Txid::from_byte_array([5; 32]);
        let inputs = [Input {
            outpoint: bitcoin::OutPoint { txid: funding, vout: 0 },
            amount: bitcoin::Amount::from_sat(1),
        }];

        assert!(pegin_inputs_answerable(&btc, &inputs).await.unwrap().is_some(), "unknown");
        mock.set_output_status(funding, 0, spend(other, false));
        assert!(pegin_inputs_answerable(&btc, &inputs).await.unwrap().is_some(), "mempool spend");
        mock.set_output_status(funding, 0, spend(other, true));
        let error = pegin_inputs_answerable(&btc, &inputs).await.unwrap_err();
        assert!(matches!(
            crate::error::classify_failure(&error),
            crate::error::FailureClass::Permanent(_)
        ));
    }
}

#[cfg(test)]
mod anchor_child_tests {
    use super::*;
    use bitcoin::secp256k1::{SECP256K1, SecretKey};
    use esplora_client::TxStatus;

    fn bumper(rate: f64, coins: &[u64]) -> AnchorBumper {
        let key = Keypair::from_secret_key(SECP256K1, &SecretKey::from_slice(&[7; 32]).unwrap());
        let mut coins: Vec<_> = coins
            .iter()
            .enumerate()
            .map(|(i, sats)| Utxo {
                txid: Txid::from_byte_array([i as u8 + 1; 32]),
                vout: 0,
                value: Amount::from_sat(*sats),
                status: TxStatus {
                    confirmed: true,
                    block_height: Some(1),
                    block_hash: None,
                    block_time: None,
                },
            })
            .collect();
        coins.sort_by_key(|coin| coin.value);
        AnchorBumper {
            rate,
            coins,
            address: node_p2wsh_address(Network::Regtest, &key.public_key().into()),
            key,
        }
    }

    /// A parent of about `vbytes` that pays `fee` out of `input`, with an anchor at index 1.
    fn parent(vbytes: usize, input: u64, fee: u64) -> Transaction {
        let anchor = p2a_output();
        Transaction {
            version: bitcoin::transaction::Version(2),
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![
                TxOut {
                    value: Amount::from_sat(input - fee) - anchor.value,
                    script_pubkey: ScriptBuf::from_bytes(vec![0x6a; vbytes]),
                },
                anchor,
            ],
        }
    }

    #[test]
    fn a_parent_that_meets_the_rate_gets_no_child() {
        let tx = parent(1_000, 100_000, 5_000);
        let mut b = bumper(2.0, &[50_000]);
        assert!(b.child(&tx, Amount::from_sat(100_000)).unwrap().is_none());
        assert_eq!(b.coins.len(), 1, "no coin is set aside");
    }

    #[test]
    fn the_child_lifts_the_package_to_the_rate_with_one_coin_of_its_own() {
        let tx = parent(98_000, 200_000, 98_100);
        let vbytes = tx.weight().to_vbytes_ceil();
        let mut b = bumper(3.0, &[10_000_000, 400_000, 1_000]);
        let input = Amount::from_sat(200_000);
        let first = b.child(&tx, input).unwrap().unwrap();
        // The coin and the parent's anchor, nothing else.
        assert_eq!(first.input.len(), 2);
        assert_eq!(first.input[1].previous_output, OutPoint { txid: tx.compute_txid(), vout: 1 });
        // The smallest sufficient coin is taken; the large one stays for the next parent.
        assert_eq!(
            b.coins.iter().map(|c| c.value.to_sat()).collect::<Vec<_>>(),
            [1_000, 10_000_000]
        );
        let child_fee = 400_000 + p2a_output().value.to_sat() - first.output[0].value.to_sat();
        let package_vbytes = vbytes + first.weight().to_vbytes_ceil();
        assert!(98_100 + child_fee >= 3 * package_vbytes, "{child_fee} for {package_vbytes} vB");
        // A second parent gets a different coin.
        let second = b.child(&tx, input).unwrap().unwrap();
        assert_ne!(first.input[0].previous_output, second.input[0].previous_output);
        // With only the dust coin left, there is no child and the coin is kept.
        assert!(b.child(&tx, input).is_err());
        assert_eq!(b.coins.len(), 1);
    }
}
