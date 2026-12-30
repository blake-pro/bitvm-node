//! Full-size script and signature fixtures without GPU proving or allocating a garbled table.
#[path = "fixtures/stark_core.rs"]
mod stark_core;
use bitcoin::{
    Amount, Network, OutPoint, PublicKey,
    TapSighashType::{self, All, SinglePlusAnyoneCanPay},
    Transaction, TxOut, Txid,
    hashes::{Hash, hash160},
    secp256k1::{Keypair, SECP256K1, SecretKey},
    taproot::Signature,
};
use bitcoin_light_client_circuit::{PUBLIC_INPUTS_SIZE, watchtower_envelope::*};
use bitvm_gc::committee::{stark_aggregate_signature, stark_partial_signature};
use bitvm_gc::{
    stark_gc::{
        Graph,
        input_scheme::{AssertInputScheme, Layout},
        publication::*,
        validity_proof::*,
        watchtower::{EnvelopeCommit, Payment},
        wots_translation as w,
    },
    timelocks::default_timelock_config,
};
use goat::transactions::signing_musig2::generate_nonce;
use goat::{
    connectors::{
        base::{TaprootConnector, generate_default_tx_in},
        connector_0::Connector0,
        connector_a::ConnectorA,
        connector_b::ConnectorB,
        connector_e::ConnectorE,
        connector_f::ConnectorF,
        kickoff_connectors::*,
        stark::StarkConnector,
        watchtower_connectors::{AckConnector, WatchtowerChallengeConnector},
    },
    transactions::{
        base::*,
        challenge::ChallengeTransaction,
        pre_signed::PreSignedTransaction,
        prekickoff::PrekickoffTransaction,
        signing::populate_taproot_input_witness_default,
        watchtower_challenge::{
            OperatorChallengeNackTransaction, OperatorCommitTimeoutTransaction,
            WatchtowerChallengeTimeoutTransaction, operator_challenge_ack, operator_commit_pubin,
        },
    },
    wots::{Wots, Wots96},
};
use stark_core::Core;
use uuid::Uuid;

fn key(i: u8) -> Keypair {
    Keypair::from_secret_key(SECP256K1, &SecretKey::from_slice(&[i; 32]).unwrap())
}
fn sign(
    tx: &mut Transaction,
    prev: &[TxOut],
    i: usize,
    c: &dyn TaprootConnector,
    leaf: u32,
    key: &Keypair,
    scope: TapSighashType,
) {
    populate_taproot_input_witness_default(
        tx,
        prev,
        i,
        scope,
        &c.generate_taproot_spend_info(),
        &c.generate_taproot_leaf_script(leaf),
        &vec![key],
    );
}
fn signed(t: &Template, operator: Option<&Keypair>, stacks: &[Vec<Vec<u8>>]) -> Transaction {
    let sigs = (0..t.unsigned().input.len())
        .map(|i| {
            if let Some(key) = operator {
                return Signature {
                    signature: SECP256K1.sign_schnorr_no_aux_rand(&t.message(i).unwrap(), key),
                    sighash_type: All,
                };
            }
            let members = [key(2), key(6)];
            let keys = members.map(|m| PublicKey::new(m.public_key()));
            let secret = [generate_nonce(), generate_nonce()];
            let nonces = secret.each_ref().map(|nonce| nonce.public_nonce());
            let aggregate = musig2::AggNonce::sum(&nonces);
            let parts = members
                .iter()
                .zip(secret)
                .map(|(k, nonce)| {
                    stark_partial_signature(t, i, &keys, k, nonce, &aggregate).unwrap()
                })
                .collect::<Vec<_>>();
            stark_aggregate_signature(t, i, &keys, &nonces, &parts).unwrap()
        })
        .collect::<Vec<_>>();
    let tx = t.finalize(&sigs, stacks).unwrap();
    assert_eq!(tx.compute_txid(), t.unsigned().compute_txid());
    tx
}

#[test]
fn single_funding_limit() {
    assert!(
        kickoff_budget(Layout { input_bits: 3_726_240, ..PAPER_LAYOUT }, 2)
            .unwrap_err()
            .to_string()
            .contains("WU")
    );
    assert_eq!(PAPER_LAYOUT.chunks(), 21_702);
    assert_eq!(sizes(PAPER_LAYOUT), [4_340_400, 953_151_856, 2_806_576_128]);
}

#[test]
fn signed_paper_templates() {
    exercise(None);
}

#[test]
#[ignore = "requires BITCOIN_BIN with Bitcoin Core 31.0"]
fn strict_regtest() {
    exercise(Some(&Core::start()));
}

fn exercise(core: Option<&Core>) {
    let layout = PAPER_LAYOUT;
    let net = Network::Regtest;
    let locks = default_timelock_config(net);
    // The test-only aggregate secret signs the existing Take1, Take2 and Challenge paths.
    let members = [key(2), key(6)];
    let ctx = musig2::KeyAggContext::new(members.map(|k| k.public_key())).unwrap();
    let secret: SecretKey = ctx.aggregated_seckey(members.map(|k| k.secret_key().into())).unwrap();
    let (op, n, tower) = (key(1), Keypair::from_secret_key(SECP256K1, &secret), key(3));
    let (o, committee) = (op.x_only_public_key().0, n.x_only_public_key().0);
    let graph = Graph::new(
        Some("regtest"),
        net,
        Uuid::from_u128(42),
        PublicKey::new(op.public_key()),
        [1; 32],
    )
    .unwrap();
    let guest = Wots96::generate_secret_key();
    let public = Wots96::generate_public_key(&guest);
    let preimage = [7; 20];
    let towers = [
        (tower.x_only_public_key().0, hash160::Hash::hash(&preimage).to_byte_array()),
        (key(4).x_only_public_key().0, [2; 20]),
    ];
    let terms = Terms {
        committee,
        towers: &towers,
        guest: &public,
        genesis: Txid::all_zeros(),
        gateway: [1; 20],
        locks,
    };
    let mut keys = vec![];
    let mut nodes = vec![];
    let mut values = vec![];
    for i in 0..layout.chunks() {
        let mut digits = [2, 1, 1, 1, 1, 1, 1, 1, 5, 7];
        if i == 10 || i == layout.chunks() - 1 {
            digits = w::chunk_values(&[false; 24]);
        }
        let starts: w::ChunkKey = std::array::from_fn(|j| {
            hash160::Hash::hash(&((10 * i + j) as u64).to_le_bytes()).to_byte_array()
        });
        keys.push(starts.map(|s| w::forward(&s, 7)));
        nodes.push(std::array::from_fn(|j| w::forward(&starts[j], digits[j] as usize)));
        values.push(digits);
    }
    let stacks = layout
        .shard_ranges()
        .into_iter()
        .map(|r| w::stack(&values[r.clone()], &nodes[r]))
        .collect::<Vec<_>>();
    let label = [42; 16];
    let mut objects = sizes(layout).map(|bytes| Object { bytes, hash: [0; 32] });
    objects[0].hash = *blake3::hash(keys.as_flattened().as_flattened()).as_bytes();
    let statement = Statement {
        graph: graph.clone(),
        layout,
        objects,
        constants: [[0; 16]; 2],
        reject_hash: hash160::Hash::hash(&label).to_byte_array(),
    };
    let manifest = Manifest { commitment: M1.commit(&statement).unwrap(), statement };
    let budget = kickoff_budget(layout, towers.len()).unwrap();
    let pk = PrekickoffConnector::new(net, &o);
    let kickoff = KickoffConnector::new(net, &o);
    let zero = Connector0::new(net, &committee);
    let a = ConnectorA::new(net, &o, &committee, &locks);
    let b = ConnectorB::new(net, &o);
    let c = StarkConnector::funding(net, &committee, &o);
    let guardian = GuardianConnector::new(net, &o);
    let f = ConnectorF::new(net, &o, &committee, &locks);
    let wt = WatchtowerChallengeConnector::new(net, &o, &towers[0].0, &locks);
    let addr = pk.generate_taproot_address();
    let coin = |path: &dyn TaprootConnector, sat: u64, id: u32| {
        let amount = Amount::from_sat(sat);
        let outpoint = core.map_or(OutPoint::new(Txid::all_zeros(), id), |rpc| {
            rpc.coin(&path.generate_taproot_address(), amount)
        });
        Input { outpoint, amount }
    };
    let coin0 = || coin(&zero, 1_000_000, 1);
    // The challenger joins after setup and funds both public spends from its own wallet.
    let challenger = key(7);
    let wallet = PrekickoffConnector::new(net, &challenger.x_only_public_key().0);
    let challenger_output =
        |value| TxOut { value, script_pubkey: wallet.generate_taproot_address().script_pubkey() };
    let payer = coin(&wallet, 21_000, 2);
    let fee = coin(&wallet, 80_000, 3);
    let wt_funds = coin(&pk, 100_000, 4);
    let pre = PrekickoffTransaction::with_pegout_budget(
        &pk,
        &ForceSkipConnector::new(net, &committee),
        &kickoff,
        &pk,
        coin(&pk, budget + 3_000, 5),
        vec![],
        vec![],
        1000,
        budget,
    )
    .unwrap();
    let mut pre_tx = pre.tx().clone();
    sign(&mut pre_tx, pre.prev_outs(), 0, &pk, 0, &op, All);
    let commitments = RevealCommitments::from_keys(&manifest, &keys).unwrap();
    assert!(serde_json::to_vec(&commitments).unwrap().len() < 80 * 1024);
    let rebuild = |plan: &RevealCommitments| {
        Publication::from_commitments(
            Some("regtest"),
            &graph,
            layout,
            &manifest,
            plan,
            pre.kickoff_connector_input().unwrap(),
            &terms,
        )
    };
    let mut bad = commitments.clone();
    bad.remaining.swap(0, 1);
    assert!(rebuild(&bad).unwrap().attach_reveal_keys(&graph, &keys).is_err());
    bad.remaining.pop();
    assert!(rebuild(&bad).is_err());
    let mut bad = commitments.clone();
    bad.first.clear();
    assert!(rebuild(&bad).is_err());

    let compact = rebuild(&commitments).unwrap();
    assert!(compact.reveals[0].sign(&op).is_err());
    assert!(compact.reveals[0].finalize(&[], &[]).is_err());
    let mut p = compact.clone();
    p.attach_reveal_keys(&graph, &keys).unwrap();
    for ((tx, i), (signed, j)) in compact.committee_inputs().zip(p.committee_inputs()) {
        assert_eq!(tx.message(i).unwrap(), signed.message(j).unwrap());
    }
    let mut kick = p.kickoff.tx().clone();
    sign(&mut kick, p.kickoff.prev_outs(), 0, &kickoff, 0, &op, All);
    let mut wci = p.wci.tx().clone();
    sign(&mut wci, p.wci.prev_outs(), 0, &b, 0, &op, All);
    assert_eq!(p.wci.completion_input().unwrap().outpoint.vout, 6);
    assert_eq!(p.wci.connector_f_input().unwrap().outpoint.vout, 5);
    assert_eq!(p.wci.anchor_input().unwrap().outpoint.vout, 7);
    let peg = coin0();
    let t1 = p.take1(peg.clone(), &addr).unwrap();
    let mut take1 = t1.tx().clone();
    let paths: [(&dyn TaprootConnector, &Keypair); 5] =
        [(&zero, &n), (&a, &op), (&b, &op), (&c, &n), (&guardian, &op)];
    for (i, (path, key)) in paths.into_iter().enumerate() {
        sign(&mut take1, t1.prev_outs(), i, path, 0, key, All);
    }
    let ch = ChallengeTransaction::new_for_validation(
        &a,
        p.kickoff.connector_a_input().unwrap(),
        Amount::from_sat(20_000),
        &addr,
    );
    let mut challenge = ch.tx().clone();
    sign(&mut challenge, ch.prev_outs(), 0, &a, 1, &n, SinglePlusAnyoneCanPay);
    challenge.input.push(generate_default_tx_in(&payer));
    let pay_coin = |amount| TxOut { value: amount, script_pubkey: addr.script_pubkey() };
    sign(
        &mut challenge,
        &[kick.output[0].clone(), challenger_output(payer.amount)],
        1,
        &wallet,
        0,
        &challenger,
        All,
    );
    assert!(p.funding_for_challenge(None).is_err());
    assert!(p.funding_for_challenge(Some(&take1)).is_err());
    assert!(p.funding_for_challenge(Some(&kick)).is_err());
    let funding = signed(p.funding_for_challenge(Some(&challenge)).unwrap(), Some(&op), &[]);
    assert_eq!(funding.input[0].previous_output, take1.input[3].previous_output);
    assert_eq!(funding.output.len(), 445);
    assert_eq!(funding.base_size() * 4, 76_632);
    assert_eq!(p.reveals.len(), 41);
    let timeout = signed(&p.timeout, None, &[]);
    let complete = signed(&p.complete, None, &[]);
    assert_eq!(complete.input.len(), 43);
    assert_eq!(complete.input[41].previous_output, timeout.input[0].previous_output);
    assert_eq!(complete.input[42].previous_output, p.wci.completion_input().unwrap().outpoint);
    let mut offset = 0;
    let reveals = p
        .reveals
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let end = offset + r.unsigned().input.len();
            let tx = signed(r, Some(&op), &stacks[offset..end]);
            assert_eq!(complete.input[i].previous_output, OutPoint::new(tx.compute_txid(), 0));
            for (j, input) in tx.input.iter().enumerate() {
                assert_eq!(
                    input.previous_output,
                    OutPoint::new(funding.compute_txid(), (offset + j) as u32)
                );
            }
            offset = end;
            tx
        })
        .collect::<Vec<_>>();
    assert_eq!(offset, 443);
    assert!(p.reveal_stacks(&reveals[..40]).is_err());
    assert_eq!(compact.reveal_stacks(&reveals).unwrap(), stacks);
    let mut wrong = reveals.clone();
    let mut witness = wrong[0].input[0].witness.to_vec();
    witness.last_mut().unwrap()[0] ^= 1;
    wrong[0].input[0].witness = bitcoin::Witness::from_slice(&witness);
    assert!(compact.reveal_stacks(&wrong).is_err());
    let d = tx_output_input(&complete, 0).unwrap();
    let dp = d.outpoint;
    // Either challenger can spend the same D output with the public evidence.
    let [mut reject, other_reject] = [key(7), key(8)].map(|challenger| {
        let script = bitcoin::ScriptBuf::new_p2pk(&PublicKey::new(challenger.public_key()));
        let payout =
            TxOut { value: d.amount - Amount::from_sat(500), script_pubkey: script.to_p2wsh() };
        p.disprove(Evidence::Reject(label), &[], payout).unwrap()
    });
    assert_ne!(reject.compute_txid(), other_reject.compute_txid());
    assert!(is_disprove(&other_reject, dp));
    assert!(p.disprove(Evidence::Reject([1; 16]), &[], pay_coin(Amount::from_sat(500))).is_err());
    let ack = AckConnector::new(net, &committee, towers[0].1, &locks);
    let e = ConnectorE::new(net, &committee, &public, &locks);
    let watch_timeout = WatchtowerChallengeTimeoutTransaction::new_for_validation(
        &wt,
        &ack,
        p.wci.watchtower_connector_input(0).unwrap(),
        p.wci.ack_connector_input(0).unwrap(),
    );
    let mut wt_timeout = watch_timeout.tx().clone();
    sign(&mut wt_timeout, watch_timeout.prev_outs(), 0, &wt, 1, &op, All);
    sign(&mut wt_timeout, watch_timeout.prev_outs(), 1, &ack, 0, &n, TapSighashType::None);
    let no_ack = OperatorChallengeNackTransaction::new_for_validation(
        &ack,
        &f,
        p.wci.ack_connector_input(0).unwrap(),
        p.wci.connector_f_input().unwrap(),
    );
    let mut nack = no_ack.tx().clone();
    sign(&mut nack, no_ack.prev_outs(), 0, &ack, 2, &n, All);
    sign(&mut nack, no_ack.prev_outs(), 1, &f, 1, &n, All);
    let no_commit = OperatorCommitTimeoutTransaction::new_for_validation(
        &e,
        &f,
        p.wci.connector_e_input().unwrap(),
        p.wci.connector_f_input().unwrap(),
    );
    let mut commit_timeout = no_commit.tx().clone();
    sign(&mut commit_timeout, no_commit.prev_outs(), 0, &e, 1, &n, All);
    sign(&mut commit_timeout, no_commit.prev_outs(), 1, &f, 1, &n, All);
    // A single wallet fee input pays for ACK and the Wots96 commitment.
    let extra = coin(&pk, 20_000, 6);
    let commit_input =
        operator_commit_pubin(&e, &[0; 96], &guest, p.wci.connector_e_input().unwrap()).unwrap();
    let witness = e.extract_leaf_0_raw_witness(&commit_input).unwrap();
    let mut commit_ack = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![
            commit_input,
            operator_challenge_ack(&ack, &preimage, p.wci.ack_connector_input(0).unwrap()).unwrap(),
            generate_default_tx_in(&extra),
        ],
        output: vec![pay_coin(Amount::from_sat(5000))],
    };
    sign(
        &mut commit_ack,
        &[wci.output[4].clone(), wci.output[1].clone(), pay_coin(extra.amount)],
        2,
        &pk,
        0,
        &op,
        All,
    );

    let mut mismatch = p
        .disprove(
            Evidence::PublicMismatch {
                guest: &witness,
                acks: &[preimage.to_vec(), vec![]],
                reveal_zero: &reveals[0],
            },
            std::slice::from_ref(&fee),
            challenger_output(d.amount),
        )
        .unwrap();
    sign(
        &mut mismatch,
        &[complete.output[0].clone(), challenger_output(fee.amount)],
        1,
        &wallet,
        0,
        &challenger,
        All,
    );
    assert!(is_disprove(&reject, dp) && is_disprove(&mismatch, dp));
    let mut shifted = mismatch.clone();
    shifted.input.swap(0, 1);
    assert!(is_disprove(&shifted, dp));
    assert!(!is_disprove(&shifted, OutPoint::new(dp.txid, 1)));
    shifted.version = bitcoin::transaction::Version::ONE;
    assert!(!is_disprove(&shifted, dp));
    let t2 = p.take2(peg, &addr).unwrap();
    let mut take2 = t2.tx().clone();
    let paths: [(&dyn TaprootConnector, &Keypair); 4] =
        [(&zero, &n), (&p.d, &op), (&f, &op), (&guardian, &op)];
    for (i, (path, key)) in paths.into_iter().enumerate() {
        sign(&mut take2, t2.prev_outs(), i, path, 0, key, All);
    }
    assert!(!is_disprove(&take2, dp));
    assert_eq!(take2.input[1].sequence.0, locks.connector_d);
    assert_eq!(take2.input[2].sequence.0, locks.connector_f);
    let mut wrong = reject.clone();
    for seq in [5, 0x8040_0000, u32::MAX] {
        wrong.input[0].sequence.0 = seq;
        assert!(!is_disprove(&wrong, dp));
    }
    let proof = vec![3; 270_481];
    let wallet_coin = pay_coin(wt_funds.amount);
    let commit = EnvelopeCommit::new(
        *graph.id().as_bytes(),
        towers[0].0,
        &[0; PUBLIC_INPUTS_SIZE],
        &[9; 32],
        "test",
        &proof,
        Payment {
            payer_inputs: &[(wt_funds.outpoint, wallet_coin.clone())],
            change: &addr,
            fee: Amount::from_sat(500),
        },
    )
    .unwrap();
    let mut commit_tx = commit.unsigned().clone();
    sign(&mut commit_tx, &[wallet_coin], 0, &pk, 0, &op, All);
    let change = commit_tx.output[1].clone();
    let mut watch = commit
        .reveal(
            &tower,
            &wt,
            &wci,
            0,
            Payment {
                payer_inputs: &[(OutPoint::new(commit_tx.compute_txid(), 1), change.clone())],
                change: &addr,
                fee: Amount::from_sat(70_000),
            },
        )
        .unwrap();
    let prev = [wci.output[0].clone(), commit_tx.output[0].clone(), change];
    sign(&mut watch, &prev, 2, &pk, 0, &op, All);
    let header = parse_watchtower_stark_header(&watch).unwrap();
    let bytes = extract_authenticated_envelope_payload(
        &watch,
        &prev,
        0,
        header.envelope_input_index,
        header.envelope_inputs,
    )
    .unwrap();
    assert_eq!(
        bytes,
        encode_compact_envelope_payload(&[0; PUBLIC_INPUTS_SIZE], &[9; 32], "test", &proof)
    );
    assert_eq!(header.payload_digest, *blake3::hash(&bytes).as_bytes());
    assert_eq!(watch.output[0].script_pubkey.len(), 58);
    let weights = reveals.iter().map(|t| t.weight().to_wu()).collect::<Vec<_>>();
    eprintln!(
        "Kickoff budget {budget} sat, Reveal first/max/tail/sum {}/{}/{}/{} WU",
        weights[0],
        weights.iter().max().unwrap(),
        weights[40],
        weights.iter().sum::<u64>()
    );
    for (name, tx) in [
        ("Prekickoff", &pre_tx),
        ("Kickoff", &kick),
        ("Challenge", &challenge),
        ("WCI", &wci),
        ("Funding", &funding),
        ("Complete", &complete),
        ("Timeout", &timeout),
        ("Reject", &reject),
        ("Mismatch", &mismatch),
        ("Take1", &take1),
        ("Take2", &take2),
        ("EnvelopeCommit", &commit_tx),
        ("Watchtower", &watch),
        ("WatchtowerTimeout", &wt_timeout),
        ("Nack", &nack),
        ("CommitTimeout", &commit_timeout),
        ("CommitAndAck", &commit_ack),
    ] {
        eprintln!("{name} {} WU", tx.weight().to_wu());
        assert!(tx.weight().to_wu() <= 400_000);
    }
    if let Some(rpc) = core {
        rpc.submit(&pre_tx);
        rpc.submit(&kick);
        rpc.mine(2);
        rpc.check(&take1, true);
        rpc.submit(&challenge);
        rpc.mine(1);
        rpc.check(&take1, false);
        rpc.submit(&funding);
        rpc.mine(1);
        let funded = rpc.tip();
        rpc.mine(11);
        rpc.check(&timeout, true);
        rpc.disconnect(&funded);
        rpc.submit(&funding);
        rpc.check(&timeout, false);
        rpc.mine(1);
        rpc.check(&timeout, false);
        // The shard checks the Operator's key: the committee's signature does not open it, and
        // a copied witness does not authorize another transaction.
        let mut foreign = reveals[0].clone();
        for (i, input) in foreign.input.iter_mut().enumerate() {
            let mut stack = input.witness.to_vec();
            let at = stack.len() - 3;
            stack[at] = Signature {
                signature: SECP256K1
                    .sign_schnorr_no_aux_rand(&p.reveals[0].message(i).unwrap(), &n),
                sighash_type: All,
            }
            .to_vec();
            input.witness = bitcoin::Witness::from_slice(&stack);
        }
        rpc.check(&foreign, false);
        let mut copied = reveals[0].clone();
        copied.output[0] = pay_coin(copied.output[0].value);
        rpc.check(&copied, false);
        rpc.check(&reveals[0], true);
        for batch in reveals.chunks(10) {
            for tx in batch {
                rpc.submit(tx);
            }
            rpc.mine(1);
        }
        rpc.check(&complete, false);
        rpc.mine(8);
        rpc.check(&timeout, true);
        rpc.submit(&wci);
        rpc.mine(1);
        rpc.check(&wt_timeout, true);
        rpc.check(&nack, false);
        rpc.check(&commit_timeout, false);
        rpc.submit(&commit_tx);
        rpc.submit(&watch);
        rpc.check(&timeout, true);
        let mut missing = complete.clone();
        missing.input.remove(0);
        rpc.check(&missing, false);
        rpc.submit(&complete);
        rpc.mine(1);
        rpc.check(&timeout, false);
        rpc.check(&take2, false);
        rpc.check(&reject, true);
        rpc.check(&other_reject, true);
        rpc.check(&mismatch, true);
        rpc.check(&wt_timeout, false);
        rpc.check(&nack, true);
        rpc.check(&commit_timeout, false);
        rpc.mine(1);
        rpc.check(&commit_timeout, true);
        rpc.submit(&commit_ack);
        rpc.mine(4);
        rpc.check(&nack, false);
        rpc.check(&commit_timeout, false);
        rpc.check(&take2, true);
        rpc.check(&wrong, false);
        let mut wrong_csv = reject.clone();
        wrong_csv.input[0].sequence.0 = locks.connector_d;
        rpc.check(&wrong_csv, false);
        let mut altered = mismatch.clone();
        altered.input[0].sequence.0 = locks.connector_d;
        sign(
            &mut altered,
            &[complete.output[0].clone(), challenger_output(fee.amount)],
            1,
            &wallet,
            0,
            &challenger,
            All,
        );
        rpc.check(&altered, false);
        let mut early = t2.tx().clone();
        early.input[1].sequence.0 = 1 << 22;
        for (i, (path, key)) in paths.into_iter().enumerate() {
            sign(&mut early, t2.prev_outs(), i, path, 0, key, All);
        }
        rpc.check(&early, false);
        rpc.submit(&mismatch);
        rpc.mine(1);
        rpc.check(&take2, false);
        rpc.check(&reject, false);
    }
    reject.input.push(reject.input[0].clone());
    assert!(!is_disprove(&reject, dp));
}
