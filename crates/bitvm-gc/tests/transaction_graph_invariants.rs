//! Checks actual graph templates; no Bitcoin node or proof generation is required.
use bitcoin::{Network, OutPoint, ScriptBuf, Transaction, script::Builder};
use bitvm_gc as bitvm_lib;
use bitvm_gc::{
    operator::generate_bitvm_graph,
    transactions::{base::Input, pre_signed::PreSignedTransaction},
    types::BitvmGcGraph,
};

include!("fixtures/admission.rs");
include!("fixtures/isolate.rs");

fn graphs() -> impl Iterator<Item = BitvmGcGraph> {
    std::iter::once(generate_bitvm_graph(admission_parameters(Network::Regtest)).unwrap())
}

fn spends(tx: &Transaction, expected: &[Input]) {
    let mut actual: Vec<_> = tx.input.iter().map(|input| input.previous_output).collect();
    let mut expected: Vec<_> = expected.iter().map(|input| input.outpoint).collect();
    actual.sort();
    expected.sort();
    assert_eq!(actual, expected, "unexpected parents for {}", tx.compute_txid());
    assert!(actual.windows(2).all(|pair| pair[0] != pair[1]), "duplicate input");
}

#[test]
fn critical_connectors_and_competing_spends_match() {
    if isolate() {
        return;
    }
    for graph in graphs() {
        let (deposit, confirm, refund) =
            graph.parameters.instance_parameters.build_pegin_tx().unwrap();
        let z = deposit.connector_z_input().unwrap();
        spends(confirm.tx(), std::slice::from_ref(&z));
        spends(refund.tx(), &[z]);
        let c0 = confirm.connector_0_input().unwrap();
        let a = graph.kickoff.connector_a_input().unwrap();
        let b = graph.kickoff.connector_b_input().unwrap();
        let c = graph.kickoff.connector_c_input().unwrap();
        let guardian = graph.kickoff.guardian_connector_input().unwrap();
        let d = Input {
            outpoint: graph.publication.connector_d(),
            amount: graph.publication.complete.unsigned().output[0].value,
        };
        let e = graph.watchtower_challenge_init.connector_e_input().unwrap();
        let f = graph.watchtower_challenge_init.connector_f_input().unwrap();
        spends(graph.challenge.tx(), std::slice::from_ref(&a));
        spends(graph.take1.tx(), &[c0.clone(), a, b.clone(), c.clone(), guardian.clone()]);
        spends(graph.watchtower_challenge_init.tx(), &[b]);
        spends(graph.publication.unsigned_funding(), &[c]);
        spends(graph.take2.tx(), &[c0, d.clone(), f.clone(), guardian]);
        spends(graph.operator_commit_timeout.tx(), &[e, f.clone()]);
        let wci = &graph.watchtower_challenge_init;
        let n = graph.parameters.watchtower_pubkeys.len();
        assert_eq!(graph.watchtower_challenge_timeouts.len(), n);
        assert_eq!(graph.operator_challenge_nacks.len(), n);
        for i in 0..n {
            let w = wci.watchtower_connector_input(i).unwrap();
            let ack = wci.ack_connector_input(i).unwrap();
            spends(graph.watchtower_challenge_timeouts[i].tx(), &[w, ack.clone()]);
            spends(graph.operator_challenge_nacks[i].tx(), &[ack, f.clone()]);
        }
        let complete = graph.publication.complete.unsigned();
        let timeout = graph.publication.timeout.unsigned();
        assert!(
            complete.input.iter().any(|i| i.previous_output == timeout.input[0].previous_output)
        );
        assert_eq!(
            complete.input.last().unwrap().previous_output,
            wci.completion_input().unwrap().outpoint
        );
        // The signing metadata must describe the actual producing output, not
        // merely agree with another helper's outpoint or amount calculation.
        let mut transactions: Vec<&dyn PreSignedTransaction> = vec![
            &confirm,
            &refund,
            &graph.cur_prekickoff,
            &graph.next_prekickoff,
            &graph.kickoff,
            &graph.force_skip_kickoff,
            &graph.quick_challenge,
            &graph.challenge_incomplete_kickoff,
            &graph.challenge,
            &graph.take1,
            &graph.take2,
            &graph.watchtower_challenge_init,
            &graph.operator_commit_timeout,
        ];
        transactions.extend(
            graph.watchtower_challenge_timeouts.iter().map(|tx| tx as &dyn PreSignedTransaction),
        );
        transactions.extend(
            graph.operator_challenge_nacks.iter().map(|tx| tx as &dyn PreSignedTransaction),
        );
        for transaction in &transactions {
            assert_eq!(transaction.prev_outs().len(), transaction.tx().input.len());
            for (input, prevout) in transaction.tx().input.iter().zip(transaction.prev_outs()) {
                let parent = if input.previous_output.txid == deposit.tx().compute_txid() {
                    Some(deposit.tx())
                } else if input.previous_output.txid == complete.compute_txid() {
                    Some(complete)
                } else {
                    transactions
                        .iter()
                        .find(|parent| parent.tx().compute_txid() == input.previous_output.txid)
                        .map(|parent| parent.tx())
                };
                if let Some(parent) = parent {
                    assert_eq!(prevout, &parent.output[input.previous_output.vout as usize]);
                } else {
                    // The initial PreKickoff is funded outside this graph.
                    assert_eq!(transaction.tx(), graph.cur_prekickoff.tx());
                }
            }
        }
    }
}

#[test]
fn prekickoff_dependencies_match() {
    if isolate() {
        return;
    }
    for graph in graphs() {
        let k = graph.cur_prekickoff.kickoff_connector_input().unwrap();
        let guardian = graph.kickoff.guardian_connector_input().unwrap();
        let next_fs = graph.next_prekickoff.force_skip_connector_input().unwrap();
        let next_p = graph.next_prekickoff.prekickoff_connector_input().unwrap();
        spends(
            graph.next_prekickoff.tx(),
            &[graph.cur_prekickoff.prekickoff_connector_input().unwrap()],
        );
        spends(graph.kickoff.tx(), std::slice::from_ref(&k));
        spends(graph.force_skip_kickoff.tx(), &[k, next_fs.clone()]);
        spends(graph.quick_challenge.tx(), &[guardian.clone(), next_fs]);
        spends(graph.challenge_incomplete_kickoff.tx(), &[guardian, next_p]);
    }
}

fn csv(tx: &impl PreSignedTransaction, outpoint: OutPoint, blocks: u32) {
    let index = tx.tx().input.iter().position(|input| input.previous_output == outpoint).unwrap();
    // Exact sequence equality also rejects the disable and time-based flags.
    assert_eq!(tx.tx().input[index].sequence.to_consensus_u32(), blocks);
    let prefix: ScriptBuf = Builder::new()
        .push_int(i64::from(blocks))
        .push_opcode(bitcoin::opcodes::all::OP_CSV)
        .into_script();
    assert!(
        tx.prev_scripts()[index].as_bytes().starts_with(prefix.as_bytes()),
        "CSV script mismatch"
    );
}

#[test]
fn csv_inputs_and_scripts_match_network_parameters() {
    if isolate() {
        return;
    }
    for graph in graphs() {
        let t = &graph.parameters.timelock_config;
        let (deposit, _, refund) = graph.parameters.instance_parameters.build_pegin_tx().unwrap();
        csv(&refund, deposit.connector_z_input().unwrap().outpoint, t.connector_z);
        csv(&graph.take1, graph.kickoff.connector_a_input().unwrap().outpoint, t.connector_a);
        csv(&graph.take2, graph.publication.connector_d(), t.connector_d);
        csv(
            &graph.take2,
            graph.watchtower_challenge_init.connector_f_input().unwrap().outpoint,
            t.connector_f,
        );
        csv(
            &graph.operator_commit_timeout,
            graph.watchtower_challenge_init.connector_e_input().unwrap().outpoint,
            t.operator_commit,
        );
        for (i, timeout) in graph.watchtower_challenge_timeouts.iter().enumerate() {
            csv(
                timeout,
                graph.watchtower_challenge_init.watchtower_connector_input(i).unwrap().outpoint,
                t.watchtower_challenge,
            );
            csv(
                &graph.operator_challenge_nacks[i],
                graph.watchtower_challenge_init.ack_connector_input(i).unwrap().outpoint,
                t.operator_ack,
            );
        }
    }
}

#[test]
fn committee_signs_both_spends_of_the_force_skip_connector() {
    if isolate() {
        return;
    }
    use bitcoin::{
        TapSighashType, XOnlyPublicKey,
        key::Keypair,
        secp256k1::{SECP256K1, SecretKey},
    };
    use bitvm_lib::{committee::*, connectors::base::TaprootConnector, operator::*};

    let mut graph = generate_bitvm_graph(admission_parameters(Network::Regtest)).unwrap();
    let mut seed = [0u8; 32];
    seed[28..].copy_from_slice(&1u32.to_be_bytes());
    let keypair = Keypair::from_secret_key(SECP256K1, &SecretKey::from_slice(&seed).unwrap());
    let committee_pubkeys = graph.parameters.instance_parameters.committee_pubkeys.clone();

    let force_skip = graph.parameters.force_skip_connector();
    assert_eq!(force_skip.n_of_n_taproot_public_key, graph.parameters.n_of_n_taproot_public_key());
    assert_eq!(
        graph.next_prekickoff.tx().output[0].script_pubkey,
        force_skip.generate_taproot_address().script_pubkey()
    );

    let witnesses = operator_pre_sign(keypair, &mut graph).unwrap();
    assert_eq!(witnesses.len(), operator_presig_num());
    verify_graph_operator_pre_signatures(&graph).unwrap();

    let (pub_nonces, sec_nonces, _) = generate_nonce_from_seed(
        "seed".into(),
        0,
        keypair,
        1,
        graph.publication.committee_inputs().count(),
    );
    let agg_nonces = nonces_aggregation(std::slice::from_ref(&pub_nonces)).unwrap();
    let partial = committee_pre_sign(keypair, sec_nonces, agg_nonces.clone(), &mut graph).unwrap();
    verify_graph_committee_partial_sigs(
        &graph,
        &committee_pubkeys,
        &committee_pubkeys[0],
        &pub_nonces,
        &agg_nonces,
        &partial,
    )
    .unwrap();
    let sigs = signature_aggregation(&vec![partial], &agg_nonces, &graph).unwrap();
    push_committee_pre_signatures(&mut graph, &sigs).unwrap();
    verify_graph_committee_pre_signatures(&graph).unwrap();

    // The operator's key cannot spend the connector.
    let operator = XOnlyPublicKey::from(graph.parameters.operator_pubkey);
    for tx in [graph.quick_challenge.tx(), graph.force_skip_kickoff.tx()] {
        assert_eq!(tx.input[1].witness.len(), 3);
    }
    assert!(
        verify_taproot_pre_signed_input(&graph.quick_challenge, &operator, 1, TapSighashType::None)
            .is_err()
    );

    let wire = serde_json::to_vec(&graph.to_simplified().unwrap()).unwrap();
    assert!(wire.len() < 2 << 20);
    assert!(!std::str::from_utf8(&wire).unwrap().contains("wots.bin"));
    let restored =
        bitvm_lib::types::BitvmGcGraph::from_simplified(&serde_json::from_slice(&wire).unwrap())
            .unwrap();
    verify_graph_operator_pre_signatures(&restored).unwrap();
    verify_graph_committee_pre_signatures(&restored).unwrap();
    let mut changed = graph.to_simplified().unwrap();
    changed.parameters.reveal_commitments.remaining[0] = bitcoin::taproot::TapNodeHash::from_script(
        &ScriptBuf::new(),
        bitcoin::taproot::LeafVersion::TapScript,
    );
    assert_ne!(
        changed.canonical_graph_params_hash().unwrap(),
        graph.parameters.canonical_graph_params_hash().unwrap()
    );
    let changed = BitvmGcGraph::from_simplified(&changed).unwrap();
    assert!(verify_graph_committee_pre_signatures(&changed).is_err());
    assert_eq!(restored.quick_challenge.tx(), graph.quick_challenge.tx());
    assert_eq!(restored.force_skip_kickoff.tx(), graph.force_skip_kickoff.tx());
}
