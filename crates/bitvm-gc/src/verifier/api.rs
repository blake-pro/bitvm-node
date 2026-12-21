use crate::{
    timelocks::{default_timelock_config, disprove_timelock_blocks},
    types::BitvmGcGraph,
};
use anyhow::{Result, bail};
use bitcoin::{
    Address, Amount, Network, ScriptBuf, Transaction, TxIn, TxOut, Witness, script::read_scriptint,
};
use bitvm::chunk::api::type_conversion_utils::RawWitness;
use goat::{
    assert_scripts::PROVER_SIG_LEN,
    connectors::base::TaprootConnector,
    constants::TimelockConfig,
    scripts::p2a_output,
    transactions::{
        base::{DUST_AMOUNT, output_topology},
        pre_signed::PreSignedTransaction,
        watchtower_challenge::extract_operator_preimage_from_ack_txin,
    },
};

/// challenge has a pre-signed SinglePlusAnyoneCanPay input and output
/// get incomplete tx here, add inputs with enough amount, then broadcast it to start challnege progress
pub fn export_challenge_tx(graph: &BitvmGcGraph) -> Result<(Transaction, Amount)> {
    if !graph.committee_pre_signed() {
        bail!("missing pre-signatures from committee")
    };
    Ok((graph.challenge.tx().clone(), graph.challenge.challenge_amount))
}

/// return true if anchor output is added
/// return false if change output is added or no output is added
fn add_change_or_anchor_output(
    tx: &mut Transaction,
    total_input_amount: Amount,
    change_address: Address,
    fee_rate: f64,
) -> Result<bool> {
    let dust_amount = Amount::from_sat(DUST_AMOUNT);
    let output_amount = tx.output.iter().map(|o| o.value).sum();
    tx.output.push(TxOut { value: Amount::ZERO, script_pubkey: change_address.script_pubkey() });
    let min_relay_fee = 1.0;
    let min_fee_amount =
        Amount::from_sat((tx.weight().to_vbytes_ceil() as f64 * min_relay_fee).ceil() as u64);
    let fee_amount =
        Amount::from_sat((tx.weight().to_vbytes_ceil() as f64 * fee_rate).ceil() as u64);
    if min_fee_amount + dust_amount + output_amount > total_input_amount {
        bail!("insufficient input amount to cover min relay fee");
    }
    if fee_amount + output_amount + dust_amount < total_input_amount {
        // add change output
        let change_amount = total_input_amount - fee_amount - output_amount;
        tx.output.last_mut().unwrap().value = change_amount;
        Ok(false)
    } else if fee_amount + output_amount > total_input_amount {
        // add anchor output
        tx.output.pop();
        tx.output.push(p2a_output());
        Ok(true)
    } else {
        // not add any output since remaining is just enough to cover fee
        tx.output.pop();
        Ok(false)
    }
}

/// return (tx, true) if anchor output is added, subsequently challenger need to cover fee via CPFP
/// return (tx, false) if change output is added or no output is added, challenger can directly broadcast it
pub fn build_force_skip_kickoff_tx(
    graph: &BitvmGcGraph,
    verifier_receive_address: Address,
    fee_rate: f64,
) -> Result<(Transaction, bool)> {
    if !graph.operator_pre_signed() {
        bail!("missing pre-signatures from operator")
    };
    // Input 1 spends the force-skip connector, which only the committee signs.
    if !graph.committee_pre_signed() {
        bail!("missing pre-signatures from committee")
    };
    let mut tx = graph.force_skip_kickoff.tx().clone();
    let total_input_amount = graph.force_skip_kickoff.prev_outs().iter().map(|o| o.value).sum();
    let anchor_added = add_change_or_anchor_output(
        &mut tx,
        total_input_amount,
        verifier_receive_address,
        fee_rate,
    )?;
    Ok((tx, anchor_added))
}

/// return (tx, true) if anchor output is added, subsequently challenger need to cover fee via CPFP
/// return (tx, false) if change output is added or no output is added, challenger can directly broadcast it
pub fn build_quick_challenge_tx(
    graph: &BitvmGcGraph,
    verifier_receive_address: Address,
    fee_rate: f64,
) -> Result<(Transaction, bool)> {
    if !graph.operator_pre_signed() {
        bail!("missing pre-signatures from operator")
    };
    // Input 1 spends the force-skip connector, which only the committee signs.
    if !graph.committee_pre_signed() {
        bail!("missing pre-signatures from committee")
    };
    let mut tx = graph.quick_challenge.tx().clone();
    let total_input_amount = graph.quick_challenge.prev_outs().iter().map(|o| o.value).sum();
    let anchor_added = add_change_or_anchor_output(
        &mut tx,
        total_input_amount,
        verifier_receive_address,
        fee_rate,
    )?;
    Ok((tx, anchor_added))
}

/// return (tx, true) if anchor output is added, subsequently challenger need to cover fee via CPFP
/// return (tx, false) if change output is added or no output is added, challenger can directly broadcast it
pub fn build_challenge_incomplete_kickoff_tx(
    graph: &BitvmGcGraph,
    verifier_receive_address: Address,
    fee_rate: f64,
) -> Result<(Transaction, bool)> {
    if !graph.operator_pre_signed() {
        bail!("missing pre-signatures from operator")
    };
    let mut tx = graph.challenge_incomplete_kickoff.tx().clone();
    let total_input_amount =
        graph.challenge_incomplete_kickoff.prev_outs().iter().map(|o| o.value).sum();
    let anchor_added = add_change_or_anchor_output(
        &mut tx,
        total_input_amount,
        verifier_receive_address,
        fee_rate,
    )?;
    Ok((tx, anchor_added))
}

/// `txin` as a script-path spend of `leaf_script`, with any BIP341 annex
/// dropped so the goat extractors see exactly `[data.., script, control block]`.
fn script_path_txin(txin: &TxIn, leaf_script: &ScriptBuf) -> Result<TxIn> {
    let mut witness = txin.witness.to_vec();
    if txin.witness.taproot_annex().is_some() {
        witness.pop();
    }
    if witness.len() < 2 || witness[witness.len() - 2] != leaf_script.as_bytes() {
        bail!("input does not spend the expected leaf script");
    }
    Ok(TxIn { witness: Witness::from_slice(&witness), ..txin.clone() })
}

fn operator_commit_pubin_raw_witness(
    graph: &BitvmGcGraph,
    commit_pubin_txin: &TxIn,
) -> Result<RawWitness> {
    let connector_e = graph.connector_e();
    let txin = script_path_txin(commit_pubin_txin, &connector_e.generate_taproot_leaf_script(0))?;
    connector_e
        .extract_leaf_0_raw_witness(&txin)
        .map_err(|e| anyhow::anyhow!("failed to extract operator commit pubin witness: {e}"))
}

pub fn public_evidence(
    graph: &BitvmGcGraph,
    operator_commit_pubin_txin: &TxIn,
    operator_ack_txins: &[TxIn],
) -> Result<(RawWitness, RawWitness)> {
    let watchtower_num = graph.parameters.watchtower_pubkeys.len();
    let mut ack_preimages = vec![vec![]; watchtower_num];
    for txin in operator_ack_txins {
        let vout = txin.previous_output.vout as usize;
        if vout % 2 != 1 {
            bail!("invalid ack txin in operator_ack_txins, unexpected vout: {vout}");
        }
        let watchtower_index = vout / 2;
        if watchtower_index >= watchtower_num
            || vout != output_topology::watchtower_challenge_init::ack_connector(watchtower_index)
        {
            bail!("invalid ack txin in operator_ack_txins, unexpected vout: {vout}");
        }
        let preimage = extract_operator_preimage_from_ack_txin(txin)
            .map_err(|e| anyhow::anyhow!("failed to extract preimage from ack txin: {e}"))?;
        ack_preimages[watchtower_index] = preimage;
    }

    let operator_commit_pubin_witness =
        operator_commit_pubin_raw_witness(graph, operator_commit_pubin_txin)?;

    Ok((ack_preimages, operator_commit_pubin_witness))
}

/// Compare the guest witness with all 256 digest bits and the ACKs available so far.
pub fn public_mismatch(
    graph: &BitvmGcGraph,
    acks: &[Vec<u8>],
    guest: &[Vec<u8>],
    first: &[Vec<u8>],
) -> Result<bool> {
    use crate::stark_gc::input_scheme::AssertInputScheme;
    use bitcoin::hashes::{Hash, hash160};
    anyhow::ensure!(
        guest.len() == PROVER_SIG_LEN && acks.len() == graph.parameters.watchtower_pubkeys.len(),
        "incomplete guest evidence"
    );
    let mut public = [0u8; 96];
    for (byte, pair) in public.iter_mut().rev().zip(guest.chunks_exact(2)) {
        *byte = read_scriptint(&pair[1])?.try_into()?;
    }
    if public[32..64] != graph.publication.constant {
        return Ok(true);
    }
    for (i, ack) in acks.iter().enumerate() {
        if public[64 + i / 8] & (1 << (i % 8)) == 0
            && hash160::Hash::hash(ack).to_byte_array()
                == graph.parameters.watchtower_ack_hashlocks[i]
        {
            return Ok(true);
        }
    }
    let sig = graph.parameters.gc_data[0].manifest.statement.layout.parse_shard(0, first)?;
    let digest = blake3::hash(&public);
    Ok((0..256).any(|i| {
        ((sig.values[i / 24][i % 24 / 3] >> (i % 3)) & 1)
            != ((digest.as_bytes()[i / 8] >> (i % 8)) & 1)
    }))
}

pub fn disprove_timelock(network: Network) -> u32 {
    disprove_timelock_with_config(network, &default_timelock_config(network))
}

pub fn disprove_timelock_with_config(network: Network, timelock_config: &TimelockConfig) -> u32 {
    disprove_timelock_blocks(network, timelock_config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{
        OutPoint, XOnlyPublicKey,
        secp256k1::{Keypair, SECP256K1, SecretKey},
    };
    use goat::{
        transactions::base::Input,
        wots::{Wots, Wots96},
    };

    #[test]
    fn script_path_txin_drops_annex_and_checks_leaf_script() {
        let leaf_script = ScriptBuf::from_bytes(vec![0x51]);
        let data = vec![vec![1u8; 20], vec![2u8]];
        let txin_with = |extra: &[Vec<u8>]| {
            let mut items = data.clone();
            items.extend_from_slice(extra);
            TxIn { witness: Witness::from_slice(&items), ..Default::default() }
        };
        let expected = txin_with(&[leaf_script.to_bytes(), vec![0xc0; 33]]);

        assert_eq!(script_path_txin(&expected, &leaf_script).unwrap(), expected);
        let annexed = txin_with(&[leaf_script.to_bytes(), vec![0xc0; 33], vec![0x50, 0xaa]]);
        assert_eq!(script_path_txin(&annexed, &leaf_script).unwrap(), expected);

        let other_leaf = txin_with(&[vec![0x52], vec![0xc0; 33]]);
        assert!(script_path_txin(&other_leaf, &leaf_script).is_err());
        let too_short =
            TxIn { witness: Witness::from_slice(&[vec![0xc0; 33]]), ..Default::default() };
        assert!(script_path_txin(&too_short, &leaf_script).is_err());
    }

    #[test]
    fn honest_commit_pubin_witness_extracts_with_or_without_annex() {
        use goat::{
            connectors::connector_e::ConnectorE,
            transactions::watchtower_challenge::operator_commit_pubin,
        };

        let committee_secret = SecretKey::from_slice(&[2; 32]).expect("valid committee secret");
        let committee_keypair = Keypair::from_secret_key(SECP256K1, &committee_secret);
        let committee_key =
            XOnlyPublicKey::from(bitcoin::PublicKey::from(committee_keypair.public_key()));
        let wots_secret = Wots96::generate_secret_key();
        let wots_public_key = Wots96::generate_public_key(&wots_secret);
        let connector_e = ConnectorE::new(
            Network::Testnet4,
            &committee_key,
            &wots_public_key,
            &default_timelock_config(Network::Testnet4),
        );
        let input = Input { outpoint: OutPoint::null(), amount: Amount::from_sat(1_000) };
        let mut txin = operator_commit_pubin(&connector_e, &[0x11; 96], &wots_secret, input)
            .expect("honest commit-pubin");
        let leaf_script = connector_e.generate_taproot_leaf_script(0);

        let plain = script_path_txin(&txin, &leaf_script).expect("honest witness");
        assert_eq!(connector_e.extract_leaf_0_raw_witness(&plain).unwrap().len(), PROVER_SIG_LEN);

        txin.witness.push([0x50]);
        assert!(connector_e.extract_leaf_0_raw_witness(&txin).is_err());
        assert_eq!(script_path_txin(&txin, &leaf_script).unwrap(), plain);
    }
}
