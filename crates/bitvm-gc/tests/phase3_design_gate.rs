//! Offline checks for Phase 3 template decisions. No keys or chain state from a node.
use TapSighashType::{All, SinglePlusAnyoneCanPay};
use bitcoin::{
    Amount, Network, OutPoint, Script, ScriptBuf, TapLeafHash, TapSighash, TapSighashType,
    Transaction, TxIn, TxOut, Txid, Witness,
    hashes::Hash,
    secp256k1::{Keypair, Message, SECP256K1, SecretKey},
    sighash::{Prevouts, SighashCache},
    taproot::{LeafVersion, TaprootBuilder},
};
use bitvm_gc as bitvm_lib;
use bitvm_gc::{
    connectors::base::TaprootConnector,
    operator::generate_bitvm_graph,
    scripts::generate_pay_to_pubkey_taproot_script,
    transactions::{
        base::{DUST_AMOUNT, max_watchtower_challenge_cost},
        pre_signed::PreSignedTransaction,
    },
};

include!("fixtures/admission.rs");
include!("fixtures/isolate.rs");

fn digest(
    tx: &Transaction,
    prev: &[TxOut],
    i: usize,
    leaf: &Script,
    mode: TapSighashType,
) -> TapSighash {
    let prevouts = match mode {
        SinglePlusAnyoneCanPay => Prevouts::One(i, prev[i].clone()),
        _ => Prevouts::All(prev),
    };
    SighashCache::new(tx)
        .taproot_script_spend_signature_hash(
            i,
            &prevouts,
            TapLeafHash::from_script(leaf, LeafVersion::TapScript),
            mode,
        )
        .unwrap()
}

fn input(txid: Txid, vout: u32) -> TxIn {
    TxIn { previous_output: OutPoint::new(txid, vout), ..TxIn::default() }
}

#[test]
fn dynamic_challenge_payment_preserves_c_only_funding() {
    if isolate() {
        return;
    }
    let graph = generate_bitvm_graph(admission_parameters(Network::Regtest, 1)).unwrap();
    let challenge = &graph.challenge;
    let a = &challenge.prev_scripts()[0];
    let acp = |tx: &Transaction| digest(tx, challenge.prev_outs(), 0, a, SinglePlusAnyoneCanPay);
    let template = challenge.tx();
    let payout = &template.output[0];
    assert_eq!(payout.value.to_sat(), 20_000);
    assert_eq!(challenge.prev_outs()[0].value.to_sat(), DUST_AMOUNT);

    // Two choices of a native segwit payer and a subsequent change adjustment.
    let mut first = template.clone();
    first.input.push(input(Txid::from_byte_array([51; 32]), 0));
    first
        .output
        .push(TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::new_op_return([7; 20]) });
    first.output.push(TxOut { value: Amount::from_sat(8_000), ..payout.clone() });
    let mut second = first.clone();
    second.input[1].previous_output.vout = 1;
    let mut repriced = first.clone();
    repriced.output[2].value -= Amount::from_sat(200);
    let mut fixed = first.clone();
    fixed.input[1].witness.push([1; 64]);
    assert_eq!(first.compute_txid(), fixed.compute_txid());
    assert_ne!(first.compute_wtxid(), fixed.compute_wtxid());
    assert_eq!(acp(template), acp(&first));
    let mut changed = first.clone();
    changed.output[0].value -= Amount::ONE_SAT;
    assert_ne!(acp(&first), acp(&changed));

    // Model the fixed non-witness Funding template before the operator signs C.
    let kickoff_a = graph.kickoff.connector_a_input().unwrap().outpoint;
    let c = graph.kickoff.connector_c_input().unwrap().outpoint;
    assert_ne!(kickoff_a, c);
    for outpoint in [kickoff_a, c] {
        assert!(graph.take1.tx().input.iter().any(|i| i.previous_output == outpoint));
    }
    let c_leaf = bitvm_lib::connectors::stark::StarkConnector::funding(
        graph.parameters.network(),
        &graph.parameters.n_of_n_taproot_public_key(),
        &graph.parameters.operator_taproot_public_key(),
    )
    .generate_taproot_leaf_script(1);
    let funding = Transaction {
        input: vec![input(c.txid, c.vout)],
        output: vec![TxOut { value: Amount::from_sat(DUST_AMOUNT), ..payout.clone() }],
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
    };
    let parents = [graph.kickoff.tx().output[c.vout as usize].clone(), payout.clone()];
    let c_only = digest(&funding, &parents[..1], 0, &c_leaf, All);
    let mut signed = funding.clone();
    signed.input[0].witness.push([1; 65]);
    assert_eq!(funding.compute_txid(), signed.compute_txid());
    assert_ne!(funding.compute_wtxid(), signed.compute_wtxid());

    // Negative control: consuming Challenge output 0 would bind its dynamic txid.
    let with_receipt = |challenge: &Transaction| {
        let mut child = funding.clone();
        child.input.push(input(challenge.compute_txid(), 0));
        (child.compute_txid(), digest(&child, &parents, 0, &c_leaf, All))
    };
    let (dependent_id, bound) = with_receipt(&first);
    assert_ne!(c_only, bound);
    for other in [&second, &repriced] {
        assert_eq!(acp(other), acp(&first));
        assert_ne!(first.compute_txid(), other.compute_txid());
        assert_eq!(other.input[0].previous_output, kickoff_a);
        assert!(other.input.iter().all(|i| i.previous_output != c));
        let (next_id, next_hash) = with_receipt(other);
        assert_ne!(bound, next_hash);
        assert_ne!(dependent_id, next_id);
    }
    println!(
        "payer 0 {}, payer 1 {}, repriced {}",
        first.compute_txid(),
        second.compute_txid(),
        repriced.compute_txid()
    );
}

#[test]
fn wci_precedes_the_operator_constant_and_has_no_unassigned_output() {
    if isolate() {
        return;
    }
    let mut params = admission_parameters(Network::Regtest, 1);
    let graph = generate_bitvm_graph(params.clone()).unwrap();
    let init = &graph.watchtower_challenge_init;
    let n = params.watchtower_pubkeys.len();
    let wci = init.tx();
    let id = wci.compute_txid();
    let b = graph.kickoff.connector_b_input().unwrap();
    assert_eq!(wci.input[0].previous_output, b.outpoint);
    assert_eq!(b.amount.to_sat(), max_watchtower_challenge_cost(n) + DUST_AMOUNT);
    assert_eq!(wci.output.len(), 2 * n + 4);
    assert_eq!(init.connector_e_input().unwrap().outpoint, OutPoint::new(id, (2 * n) as u32));
    assert_eq!(init.connector_f_input().unwrap().outpoint, OutPoint::new(id, (2 * n + 1) as u32));
    assert_eq!(init.anchor_input().unwrap().outpoint, OutPoint::new(id, (2 * n + 3) as u32));
    params.genesis = [0x42; 32];
    let rebuilt = generate_bitvm_graph(params).unwrap();
    assert_eq!(id, rebuilt.watchtower_challenge_init.tx().compute_txid());
    assert_ne!(
        graph.publication.complete.unsigned().compute_txid(),
        rebuilt.publication.complete.unsigned().compute_txid()
    );
    let mut expanded = wci.clone();
    expanded.output.insert(
        2 * n + 2,
        TxOut {
            value: Amount::from_sat(DUST_AMOUNT),
            script_pubkey: graph.challenge.tx().output[0].script_pubkey.clone(),
        },
    );
    assert_ne!(id, expanded.compute_txid());
    assert_ne!(
        digest(wci, init.prev_outs(), 0, &init.prev_scripts()[0], All),
        digest(&expanded, init.prev_outs(), 0, &init.prev_scripts()[0], All)
    );
}

#[test]
fn gateway_txid_projection_does_not_identify_a_tapleaf() {
    // Two simple authorized test leaves isolate the Bitcoin serialization rule.
    let keys = [11, 12]
        .map(|b| Keypair::from_secret_key(SECP256K1, &SecretKey::from_slice(&[b; 32]).unwrap()));
    let leaves =
        keys.each_ref().map(|k| generate_pay_to_pubkey_taproot_script(&k.x_only_public_key().0));
    let tree = TaprootBuilder::new()
        .add_leaf(1, leaves[0].clone())
        .unwrap()
        .add_leaf(1, leaves[1].clone())
        .unwrap()
        .finalize(SECP256K1, keys[0].x_only_public_key().0)
        .unwrap();
    let prev = TxOut {
        value: Amount::from_sat(10_000),
        script_pubkey: ScriptBuf::new_p2tr_tweaked(tree.output_key()),
    };
    let spends = [0, 1].map(|i| {
        let mut tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![input(Txid::from_byte_array([42; 32]), 0)],
            output: vec![TxOut { value: Amount::from_sat(9_000), ..prev.clone() }],
        };
        let leaf = &leaves[i];
        let hash = digest(&tx, std::slice::from_ref(&prev), 0, leaf, All);
        let msg = Message::from_digest(hash.to_byte_array());
        let signature = SECP256K1.sign_schnorr_no_aux_rand(&msg, &keys[i]);
        SECP256K1.verify_schnorr(&signature, &msg, &keys[i].x_only_public_key().0).unwrap();
        let block = tree.control_block(&(leaf.clone(), LeafVersion::TapScript)).unwrap();
        assert!(block.verify_taproot_commitment(
            SECP256K1,
            tree.output_key().to_x_only_public_key(),
            leaf
        ));
        let sig = bitcoin::taproot::Signature { signature, sighash_type: All };
        tx.input[0].witness =
            Witness::from_slice(&[sig.to_vec(), leaf.to_bytes(), block.serialize()]);
        tx
    });
    assert_eq!(spends[0].compute_txid(), spends[1].compute_txid());
    assert_ne!(spends[0].compute_wtxid(), spends[1].compute_wtxid());
    println!(
        "same txid {}, wtxids {} and {}",
        spends[0].compute_txid(),
        spends[0].compute_wtxid(),
        spends[1].compute_wtxid()
    );
}

#[test]
fn stark_d_classifies_only_the_authenticated_spent_leaf() {
    use bitcoin::{
        hashes::hash160,
        opcodes::all::{OP_EQUAL, OP_EQUALVERIFY, OP_HASH160},
        script::Builder,
        taproot::ControlBlock,
    };
    use bitvm_gc::scripts::{UNSPENDABLE_TAPROOT_PUBLIC_KEY, generate_timelock_taproot_script};

    let params = admission_parameters(Network::Regtest, 1);
    let operator = params.operator_pubkey.inner.x_only_public_key().0;
    let take2 = generate_timelock_taproot_script(&operator, params.timelock_config.connector_d);
    let label = [7u8; 16];
    let reject = Builder::new()
        .push_opcode(OP_HASH160)
        .push_slice(hash160::Hash::hash(&label).to_byte_array())
        .push_opcode(OP_EQUAL)
        .into_script();
    // A short test predicate stands in for the full WOTS public-input script.
    let pubin =
        Builder::new().push_slice([8u8; 32]).push_opcode(OP_EQUALVERIFY).push_int(1).into_script();
    let leaves = [take2, reject, pubin];
    let tree = TaprootBuilder::new()
        .add_leaf(2, leaves[0].clone())
        .unwrap()
        .add_leaf(2, leaves[1].clone())
        .unwrap()
        .add_leaf(1, leaves[2].clone())
        .unwrap()
        .finalize(SECP256K1, *UNSPENDABLE_TAPROOT_PUBLIC_KEY)
        .unwrap();
    let hashes = leaves.each_ref().map(|s| TapLeafHash::from_script(s, LeafVersion::TapScript));
    let d = OutPoint::new(Txid::from_byte_array([42; 32]), 0);
    let spend = |index: usize, argument: &[u8]| {
        let script = &leaves[index];
        let block = tree.control_block(&(script.clone(), LeafVersion::TapScript)).unwrap();
        let mut tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![input(Txid::from_byte_array([10; 32]), 0), input(d.txid, d.vout)],
            output: vec![TxOut {
                value: Amount::ZERO,
                script_pubkey: ScriptBuf::new_op_return([1]),
            }],
        };
        tx.input[1].witness =
            Witness::from_slice(&[argument, script.as_bytes(), &block.serialize()]);
        tx
    };
    // The supplied wtxid models the result of a separate BIP141 inclusion check.
    let classify = |tx: &Transaction, authenticated, expected: OutPoint| {
        if tx.compute_wtxid() != authenticated {
            return None;
        }
        let mut matches = tx.input.iter().filter(|i| i.previous_output == expected);
        let wit = &matches.next()?.witness;
        if matches.next().is_some() {
            return None;
        }
        let leaf = wit.taproot_leaf_script()?;
        let control = ControlBlock::decode(wit.taproot_control_block()?).ok()?;
        if leaf.version != LeafVersion::TapScript
            || !control.verify_taproot_commitment(
                SECP256K1,
                tree.output_key().to_x_only_public_key(),
                leaf.script,
            )
        {
            return None;
        }
        let hash = TapLeafHash::from_script(leaf.script, leaf.version);
        match hash {
            h if h == hashes[1] => Some("Disprove"),
            h if h == hashes[2] => Some("Disprove"),
            _ => None,
        }
    };
    let reject_tx = spend(1, &label);
    let mut pubin_tx = spend(2, &[8; 32]);
    let take2_path = spend(0, &[0; 65]);
    assert_eq!(reject_tx.compute_txid(), pubin_tx.compute_txid());
    assert_ne!(reject_tx.compute_wtxid(), pubin_tx.compute_wtxid());
    let id = reject_tx.compute_wtxid();
    assert_eq!(classify(&reject_tx, id, d), Some("Disprove"));
    assert_eq!(classify(&pubin_tx, id, d), None);
    assert_eq!(classify(&reject_tx, id, OutPoint::new(d.txid, 1)), None);
    assert_eq!(classify(&take2_path, take2_path.compute_wtxid(), d), None);
    pubin_tx.input[1].witness.push([0x50, 1]);
    assert_eq!(classify(&pubin_tx, pubin_tx.compute_wtxid(), d), Some("Disprove"));
    let mut bad = reject_tx.clone();
    let witness = &reject_tx.input[1].witness;
    let mut block = witness.taproot_control_block().unwrap().to_vec();
    block[33] ^= 1;
    bad.input[1].witness = Witness::from_slice(&[&label[..], leaves[1].as_bytes(), &block]);
    assert_eq!(classify(&bad, bad.compute_wtxid(), d), None);
}

#[test]
fn funding_weight_floor_counts_reveal_inputs_not_transactions() {
    if isolate() {
        return;
    }
    use bitcoin::policy::MAX_STANDARD_TX_WEIGHT;
    use bitvm_gc::stark_gc::input_scheme::{
        AssertInputScheme, Layout, MAX_CHUNKS_PER_INPUT, PUBLIC_CHUNKS, VERSION,
    };

    let graph = generate_bitvm_graph(admission_parameters(Network::Regtest, 1)).unwrap();
    let c = graph.kickoff.connector_c_input().unwrap().outpoint;
    let anchor = graph.kickoff.anchor_input().unwrap().outpoint;
    let p2tr = &graph.kickoff.tx().output[c.vout as usize];
    assert!(p2tr.script_pubkey.is_p2tr());

    // One C input, a completion gate and an anchor. Exclude the C witness.
    let fanout = |count: usize| {
        let mut output = vec![p2tr.clone(); count + 1];
        output.push(graph.kickoff.tx().output[anchor.vout as usize].clone());
        Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![input(c.txid, c.vout)],
            output,
        }
    };
    let floor = |count| fanout(count).weight().to_wu();

    // v0.3.3 at BitVM 26b0bd61: 18 WOTS32 and 367 WOTS16, with 991 stack slots.
    // The mixed output holds the last four WOTS32 and six WOTS16.
    let legacy_chunks = 2 + 1 + (367usize - 6).div_ceil(13);
    let mut init = fanout(legacy_chunks);
    assert_eq!(init.output.len(), 33); // 31 commits, D, P2A
    // Match the lengths of SIGHASH_ALL, CHECKSIG script and single-leaf control block.
    init.input[0].witness = Witness::from_slice(&[&[0u8; 65][..], &[0; 34], &[0; 33]]);
    assert_eq!(init.weight().to_wu(), 5_898);
    assert_eq!(init.vsize(), 1_475);

    let limit = u64::from(MAX_STANDARD_TX_WEIGHT);
    for (input_bits, overweight) in [(3_726_240, true), (564_552, false)] {
        let layout = Layout { input_bits, gates: 1, version: VERSION };
        let ranges = layout.shard_ranges();
        let separate = 1 + (layout.chunks() - PUBLIC_CHUNKS).div_ceil(MAX_CHUNKS_PER_INPUT);
        println!(
            "{input_bits} bits, {} chunks, {} inputs ({} WU), separate public input {separate} ({} WU)",
            layout.chunks(),
            ranges.len(),
            floor(ranges.len()),
            floor(separate)
        );
        assert_eq!(floor(ranges.len()) > limit, overweight);
        assert_eq!(floor(separate) > limit, overweight);
    }
}
