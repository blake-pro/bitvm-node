//! Authenticated challenge evidence and real guest regression tests.

use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Instant;

use alloy_primitives::U256;
use bitcoin::absolute::LockTime;
use bitcoin::blockdata::constants::genesis_block;
use bitcoin::hashes::Hash as _;
use bitcoin::key::Keypair;
use bitcoin::opcodes::all::OP_CHECKSIG;
use bitcoin::script::Builder;
use bitcoin::secp256k1::{Message as SecpMessage, Secp256k1, XOnlyPublicKey};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{LeafVersion, Signature as TaprootSignature, TapLeafHash, TaprootBuilder};
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, Block, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
};
use bitcoin_light_client_circuit::{
    IndexedWatchtowerStarkChallenge, PUBLIC_INPUTS_SIZE, WatchtowerBatchError,
    WatchtowerChallengeVerdict, WatchtowerEvidenceError, WatchtowerIgnoreReason,
    WatchtowerPublicOutputs, bip341_nums_xonly, build_compact_op_return_output,
    build_envelope_taproot, build_envelope_tapscript, build_witness_spv,
    encode_compact_envelope_payload, encode_compact_op_return_header,
    verify_watchtower_stark_challenges,
};
use header_chain::{
    BitcoinMerkleTree, CircuitBlockHeader, CircuitTransaction, MMRGuest, WitnessSPV,
    WitnessSpvError,
};
use header_chain::{WITNESS_COMMITMENT_HEADER, utils::calculate_double_sha256};
use zkm_sdk::poseidon2::{HashableKey, ProofWithPublicValues, ProverClient, ZKMVerifyingKey};
use zkm_sdk::{ZKM_CIRCUIT_VERSION, ZKMStdin};

const TEST_GRAPH_ID: [u8; 16] = [0x42; 16];
const TEST_GENESIS: [u8; 32] = [0x11; 32];
const DUST_SATS: u64 = 546;

struct RealProofFixture {
    client: ProverClient,
    vk: ZKMVerifyingKey,
    vk_hash_packed: [u8; 32],
    program_id: [u8; 32],
    public_inputs: [u8; PUBLIC_INPUTS_SIZE],
    proof_bytes: Vec<u8>,
    prove_elapsed_ms: u128,
}

fn guest_elf(rel_path: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/elf-compilation/mipsel-zkm-zkvm-elf/release")
        .join(rel_path);
    std::fs::read(&path).unwrap_or_else(|e| panic!("missing guest ELF {}: {e}", path.display()))
}

fn real_proof_fixture() -> &'static RealProofFixture {
    static FIXTURE: OnceLock<RealProofFixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        // Commit the exact 68-byte output layout in a small guest.
        let client = ProverClient::cpu();
        let elf = guest_elf("examples/watchtower_output_vector");
        let (pk, vk) = client.setup(&elf);

        let claim = WatchtowerPublicOutputs {
            total_work: U256::from(200u64).to_be_bytes(),
            consensus_block_height: 50u32.to_le_bytes(),
            genesis_sequencer_commit_txid: TEST_GENESIS,
        };
        let public_inputs: [u8; PUBLIC_INPUTS_SIZE] =
            bincode::serialize(&claim).unwrap().try_into().unwrap();

        let mut stdin = ZKMStdin::new();
        stdin.write(&public_inputs.to_vec());
        let start = Instant::now();
        let (bundle, _): (ProofWithPublicValues, u64) =
            client.prove_compressed(&pk, &stdin).unwrap();
        let prove_elapsed_ms = start.elapsed().as_millis();
        let proof_bytes = bundle.bytes().unwrap();
        assert_eq!(bundle.public_values.as_slice(), &public_inputs);

        let vk_hash_str = vk.bytes32();
        let mut vk_hash_packed = [0u8; 32];
        hex::decode_to_slice(&vk_hash_str.as_bytes()[2..], &mut vk_hash_packed).unwrap();
        let program_id = verifier::program_id(vk_hash_str.as_bytes(), ZKM_CIRCUIT_VERSION).unwrap();

        eprintln!(
            "0B Watchtower real STARK fixture ready: {} proof bytes, VK {vk_hash_str}",
            proof_bytes.len(),
        );

        RealProofFixture {
            client,
            vk,
            vk_hash_packed,
            program_id,
            public_inputs,
            proof_bytes,
            prove_elapsed_ms,
        }
    })
}

fn build_witness_spv_for_block(
    target_block_pos: u32,
    tx_index: usize,
    mut block: Block,
    witness_reserved_value: [u8; 32],
    block_headers_before: &[CircuitBlockHeader],
) -> (Block, WitnessSPV) {
    assert!(tx_index > 0 && tx_index < block.txdata.len(), "target tx must have non-zero index");

    // BIP141: wtxid tree has [0; 32] at index 0 (coinbase) and compute_wtxid() for tx 1..n.
    let mut wtxids = Vec::with_capacity(block.txdata.len());
    wtxids.push([0u8; 32]);
    for tx in &block.txdata[1..] {
        wtxids.push(tx.compute_wtxid().to_byte_array());
    }
    let wtxid_tree = BitcoinMerkleTree::new(wtxids);
    let wtxid_root = wtxid_tree.root();
    let mut preimage = [0u8; 64];
    preimage[..32].copy_from_slice(&wtxid_root);
    preimage[32..].copy_from_slice(&witness_reserved_value);
    let commitment = calculate_double_sha256(&preimage);

    let mut script_bytes = Vec::with_capacity(38);
    script_bytes.extend_from_slice(&WITNESS_COMMITMENT_HEADER);
    script_bytes.extend_from_slice(&commitment);
    block.txdata[0]
        .output
        .push(TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::from_bytes(script_bytes) });
    block.txdata[0].input[0].witness = Witness::from_slice(&[&witness_reserved_value[..]]);

    // Recompute txid Merkle root and mine PoW on regtest.
    block.header.merkle_root = block.compute_merkle_root().unwrap();
    while block.header.validate_pow(block.header.target()).is_err() {
        block.header.nonce = block.header.nonce.wrapping_add(1);
    }

    let mut all_headers = block_headers_before.to_vec();
    all_headers.push(block.header.into());
    assert_eq!(all_headers.len() - 1, target_block_pos as usize);

    let spv =
        build_witness_spv(&block.txdata[tx_index], target_block_pos, &block, &all_headers).unwrap();
    (block, spv)
}

fn make_watchtower_keypair(
    seed_byte: u8,
) -> (Keypair, XOnlyPublicKey, ScriptBuf, bitcoin::taproot::TaprootSpendInfo) {
    let secp = Secp256k1::new();
    let kp = Keypair::from_seckey_slice(&secp, &[seed_byte; 32]).unwrap();
    let (xonly, _) = kp.x_only_public_key();
    let script = Builder::new().push_x_only_key(&xonly).push_opcode(OP_CHECKSIG).into_script();
    let taproot = TaprootBuilder::new()
        .add_leaf(0, script.clone())
        .unwrap()
        .finalize(&secp, bip341_nums_xonly())
        .unwrap();
    (kp, xonly, script, taproot)
}

fn build_init_tx(
    watchtower_count: usize,
) -> (Transaction, Vec<(Keypair, XOnlyPublicKey, ScriptBuf, bitcoin::taproot::TaprootSpendInfo)>) {
    let mut keys = Vec::new();
    let mut outputs = Vec::new();
    for i in 0..watchtower_count {
        let k = make_watchtower_keypair((i as u8) + 10);
        // vout = 2*i is WatchtowerChallengeConnector[i], vout = 2*i+1 is AckConnector[i]
        outputs.push(TxOut {
            value: Amount::from_sat(10_000),
            script_pubkey: bitcoin::Address::p2tr_tweaked(k.3.output_key(), Network::Regtest)
                .script_pubkey(),
        });
        outputs.push(TxOut {
            value: Amount::from_sat(DUST_SATS),
            script_pubkey: ScriptBuf::new_op_return([i as u8]),
        });
        keys.push(k);
    }
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid: Txid::from_byte_array([0xAA; 32]), vout: 0 },
            ..Default::default()
        }],
        output: outputs,
    };
    (tx, keys)
}

fn sign_tapscript_input(
    tx: &mut Transaction,
    prev_outs: &[TxOut],
    input_index: usize,
    script: &ScriptBuf,
    taproot: &bitcoin::taproot::TaprootSpendInfo,
    kp: &Keypair,
    sighash_type: TapSighashType,
) {
    let secp = Secp256k1::new();
    let leaf_hash = TapLeafHash::from_script(script, LeafVersion::TapScript);
    let sighash = SighashCache::new(&*tx)
        .taproot_script_spend_signature_hash(
            input_index,
            &Prevouts::All(prev_outs),
            leaf_hash,
            sighash_type,
        )
        .unwrap();
    let sig = TaprootSignature {
        signature: secp.sign_schnorr_no_aux_rand(&SecpMessage::from(sighash), kp),
        sighash_type,
    };
    let cb = taproot.control_block(&(script.clone(), LeafVersion::TapScript)).unwrap().serialize();
    tx.input[input_index].witness = Witness::from(vec![sig.to_vec(), script.to_bytes(), cb]);
}

/// Build Watchtower Commit + Reveal transactions with realistic payer fee input and change output.
fn build_watchtower_commit_and_reveal(
    node_index: usize,
    init_tx: &Transaction,
    wt_key: &(Keypair, XOnlyPublicKey, ScriptBuf, bitcoin::taproot::TaprootSpendInfo),
    graph_id: [u8; 16],
    fixture: &RealProofFixture,
) -> (Transaction, Transaction, Transaction, Vec<Transaction>) {
    let (kp, xonly, connector_script, connector_taproot) = wt_key;
    let payload = encode_compact_envelope_payload(
        &fixture.public_inputs,
        &fixture.vk_hash_packed,
        ZKM_CIRCUIT_VERSION,
        &fixture.proof_bytes,
    );
    let payload_digest = *blake3::hash(&payload).as_bytes();
    let envelope_script = build_envelope_tapscript(&payload, xonly);
    let envelope_taproot = build_envelope_taproot(&envelope_script);

    // WatchtowerEnvelopeCommit tx: creates 1 P2TR Envelope output + change.
    let commit_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([0xBB + node_index as u8; 32]),
                vout: 0,
            },
            ..Default::default()
        }],
        output: vec![
            TxOut {
                value: Amount::from_sat(DUST_SATS),
                script_pubkey: bitcoin::Address::p2tr_tweaked(
                    envelope_taproot.output_key(),
                    Network::Regtest,
                )
                .script_pubkey(),
            },
            TxOut {
                value: Amount::from_sat(500_000),
                script_pubkey: bitcoin::Address::p2tr_tweaked(
                    connector_taproot.output_key(),
                    Network::Regtest,
                )
                .script_pubkey(),
            },
        ],
    };

    // Payer UTXO funding the ~67-69 kvB Reveal fee (Way 1: Watchtower payer_inputs).
    let payer_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([0xCC + node_index as u8; 32]),
                vout: 0,
            },
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(1_000_000),
            script_pubkey: bitcoin::Address::p2tr_tweaked(
                connector_taproot.output_key(),
                Network::Regtest,
            )
            .script_pubkey(),
        }],
    };

    let header = encode_compact_op_return_header(&graph_id, &payload_digest, 1, 1);
    let mut outputs = vec![build_compact_op_return_output(&header)];
    // Change output to Watchtower (after paying fee).
    outputs.push(TxOut {
        value: Amount::from_sat(900_000),
        script_pubkey: bitcoin::Address::p2tr_tweaked(
            connector_taproot.output_key(),
            Network::Regtest,
        )
        .script_pubkey(),
    });

    let mut reveal_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![
            // Input 0: WatchtowerChallengeConnector[node_index]
            TxIn {
                previous_output: OutPoint {
                    txid: init_tx.compute_txid(),
                    vout: (node_index as u32) * 2,
                },
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                ..Default::default()
            },
            // Input 1: P2TR Witness Envelope output from Commit tx
            TxIn {
                previous_output: OutPoint { txid: commit_tx.compute_txid(), vout: 0 },
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                ..Default::default()
            },
            // Input 2: Watchtower payer input
            TxIn {
                previous_output: OutPoint { txid: payer_tx.compute_txid(), vout: 0 },
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                ..Default::default()
            },
        ],
        output: outputs,
    };

    let prev_outs = vec![
        init_tx.output[node_index * 2].clone(),
        commit_tx.output[0].clone(),
        payer_tx.output[0].clone(),
    ];

    sign_tapscript_input(
        &mut reveal_tx,
        &prev_outs,
        0,
        connector_script,
        connector_taproot,
        kp,
        TapSighashType::AllPlusAnyoneCanPay,
    );
    sign_tapscript_input(
        &mut reveal_tx,
        &prev_outs,
        1,
        &envelope_script,
        &envelope_taproot,
        kp,
        TapSighashType::All,
    );
    sign_tapscript_input(
        &mut reveal_tx,
        &prev_outs,
        2,
        connector_script,
        connector_taproot,
        kp,
        TapSighashType::All,
    );

    let prev_txs = vec![init_tx.clone(), commit_tx.clone(), payer_tx.clone()];
    (commit_tx, reveal_tx, payer_tx, prev_txs)
}

/// Build a malicious Watchtower Reveal tx that uses a plain P2TR key-path input (NO Envelope!).
fn build_malicious_keypath_challenge(
    node_index: usize,
    init_tx: &Transaction,
    wt_key: &(Keypair, XOnlyPublicKey, ScriptBuf, bitcoin::taproot::TaprootSpendInfo),
    graph_id: [u8; 16],
) -> (Transaction, Vec<Transaction>) {
    let secp = Secp256k1::new();
    let (kp, xonly, connector_script, connector_taproot) = wt_key;

    let keypath_prev_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid: Txid::from_byte_array([0xDD; 32]), vout: 0 },
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: bitcoin::Address::p2tr(&secp, *xonly, None, Network::Regtest)
                .script_pubkey(),
        }],
    };

    let header = encode_compact_op_return_header(&graph_id, &[0x99; 32], 1, 1);
    let mut reveal_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![
            TxIn {
                previous_output: OutPoint {
                    txid: init_tx.compute_txid(),
                    vout: (node_index as u32) * 2,
                },
                ..Default::default()
            },
            // Input 1 claims to be the envelope input, but spends via 1-item key-path witness!
            TxIn {
                previous_output: OutPoint { txid: keypath_prev_tx.compute_txid(), vout: 0 },
                ..Default::default()
            },
        ],
        output: vec![
            build_compact_op_return_output(&header),
            TxOut {
                value: Amount::from_sat(90_000),
                script_pubkey: keypath_prev_tx.output[0].script_pubkey.clone(),
            },
        ],
    };

    let prev_outs = vec![init_tx.output[node_index * 2].clone(), keypath_prev_tx.output[0].clone()];
    sign_tapscript_input(
        &mut reveal_tx,
        &prev_outs,
        0,
        connector_script,
        connector_taproot,
        kp,
        TapSighashType::AllPlusAnyoneCanPay,
    );
    // Single 64-byte Schnorr sig = P2TR key-path spend (no script, no control block, no envelope).
    reveal_tx.input[1].witness = Witness::from(vec![vec![0xAA; 64]]);

    (reveal_tx, vec![init_tx.clone(), keypath_prev_tx])
}

fn make_block_with_txs(txs: Vec<Transaction>) -> (Block, Vec<CircuitBlockHeader>, MMRGuest) {
    let genesis = genesis_block(Network::Regtest);
    let mut txdata = vec![genesis.txdata[0].clone()];
    txdata.extend(txs);
    let mut block = Block { header: genesis.header, txdata };
    block.header.prev_blockhash = genesis.block_hash();
    block.header.time += 600;
    let headers_before = vec![CircuitBlockHeader::from(genesis.header)];
    (block, headers_before, MMRGuest::new())
}

fn finalize_mmr(headers: &[CircuitBlockHeader]) -> MMRGuest {
    let mut mmr = MMRGuest::new();
    for h in headers {
        mmr.append(h.compute_block_hash());
    }
    mmr
}

fn build_single_challenge_env(
    tx: Transaction,
    prev_txs: Vec<Transaction>,
    node_index: u16,
) -> (Block, IndexedWatchtowerStarkChallenge, MMRGuest) {
    let (block, headers_before, _) = make_block_with_txs(vec![tx]);
    let (mined_block, witness_spv) =
        build_witness_spv_for_block(1, 1, block, [0x55; 32], &headers_before);
    let mut all_headers = headers_before;
    all_headers.push(mined_block.header.into());
    let mmr = finalize_mmr(&all_headers);
    let challenge = IndexedWatchtowerStarkChallenge {
        node_index,
        witness_spv,
        previous_transactions: prev_txs,
    };
    (mined_block, challenge, mmr)
}

#[test]
fn missing_or_invalid_operator_evidence_is_rejected() {
    let (init_tx, keys) = build_init_tx(1);
    let xonlys: Vec<[u8; 32]> = keys.iter().map(|k| k.1.serialize()).collect();
    let (malicious_tx, prev_txs) =
        build_malicious_keypath_challenge(0, &init_tx, &keys[0], TEST_GRAPH_ID);
    let (_, challenge, mmr) = build_single_challenge_env(malicious_tx, prev_txs, 0);

    let mut bits = [false; 256];
    bits[0] = true;

    // 1. Missing challenge-init transaction -> Evidence error.
    let err = verify_watchtower_stark_challenges(
        &bits,
        std::slice::from_ref(&challenge),
        &mmr,
        1,
        init_tx.compute_txid().to_byte_array(),
        None,
        &xonlys,
        TEST_GRAPH_ID,
        [0x77; 32],
        TEST_GENESIS,
        U256::from(500u64).to_be_bytes(),
        100,
    )
    .unwrap_err();
    assert_eq!(
        err,
        WatchtowerBatchError::Evidence(WatchtowerEvidenceError::MissingChallengeInitTx)
    );

    // 2. Missing previous transactions -> Evidence error.
    let mut missing_prev = challenge.clone();
    missing_prev.previous_transactions.pop();
    let err = verify_watchtower_stark_challenges(
        &bits,
        &[missing_prev],
        &mmr,
        1,
        init_tx.compute_txid().to_byte_array(),
        Some(&init_tx),
        &xonlys,
        TEST_GRAPH_ID,
        [0x77; 32],
        TEST_GENESIS,
        U256::from(500u64).to_be_bytes(),
        100,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        WatchtowerBatchError::Evidence(WatchtowerEvidenceError::InvalidPreviousTransactions(_))
    ));

    // 3. Challenge height exceeds header chain -> Evidence error.
    let err = verify_watchtower_stark_challenges(
        &bits,
        &[challenge],
        &mmr,
        0,
        init_tx.compute_txid().to_byte_array(),
        Some(&init_tx),
        &xonlys,
        TEST_GRAPH_ID,
        [0x77; 32],
        TEST_GENESIS,
        U256::from(500u64).to_be_bytes(),
        100,
    )
    .unwrap_err();
    assert_eq!(
        err,
        WatchtowerBatchError::Evidence(
            WatchtowerEvidenceError::ChallengeHeightExceedsHeaderChain {
                challenge_height: 1,
                header_height: 0,
            }
        )
    );
}

#[test]
fn malicious_watchtower_keypath_dos_is_deterministically_ignored() {
    let (init_tx, keys) = build_init_tx(1);
    let xonlys: Vec<[u8; 32]> = keys.iter().map(|k| k.1.serialize()).collect();
    let (malicious_tx, prev_txs) =
        build_malicious_keypath_challenge(0, &init_tx, &keys[0], TEST_GRAPH_ID);
    let (_, challenge, mmr) = build_single_challenge_env(malicious_tx, prev_txs, 0);

    let mut bits = [false; 256];
    bits[0] = true;

    let verdicts = verify_watchtower_stark_challenges(
        &bits,
        &[challenge],
        &mmr,
        1,
        init_tx.compute_txid().to_byte_array(),
        Some(&init_tx),
        &xonlys,
        TEST_GRAPH_ID,
        [0x77; 32],
        TEST_GENESIS,
        U256::from(100u64).to_be_bytes(),
        10,
    )
    .unwrap();
    assert_eq!(
        verdicts,
        vec![WatchtowerChallengeVerdict::Ignored(WatchtowerIgnoreReason::NotEnvelopeScriptPath)]
    );
}

/// A Watchtower cannot make the Operator pay for the previous transactions of a
/// challenge with many inputs: the guest ignores it and accepts no such evidence.
#[test]
fn oversized_challenge_is_ignored_without_previous_transactions() {
    use bitcoin_light_client_circuit::watchtower_envelope::MAX_WATCHTOWER_CHALLENGE_INPUTS;

    let (init_tx, keys) = build_init_tx(1);
    let xonlys: Vec<[u8; 32]> = keys.iter().map(|k| k.1.serialize()).collect();
    let (mut oversized, prev_txs) =
        build_malicious_keypath_challenge(0, &init_tx, &keys[0], TEST_GRAPH_ID);
    while oversized.input.len() <= MAX_WATCHTOWER_CHALLENGE_INPUTS {
        oversized.input.push(TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([0xEE; 32]),
                vout: oversized.input.len() as u32,
            },
            ..Default::default()
        });
    }
    let (_, challenge, mmr) = build_single_challenge_env(oversized, vec![], 0);

    let mut bits = [false; 256];
    bits[0] = true;
    let verify = |challenge: &IndexedWatchtowerStarkChallenge| {
        verify_watchtower_stark_challenges(
            &bits,
            std::slice::from_ref(challenge),
            &mmr,
            1,
            init_tx.compute_txid().to_byte_array(),
            Some(&init_tx),
            &xonlys,
            TEST_GRAPH_ID,
            [0x77; 32],
            TEST_GENESIS,
            U256::from(100u64).to_be_bytes(),
            10,
        )
    };
    assert_eq!(
        verify(&challenge).unwrap(),
        vec![WatchtowerChallengeVerdict::Ignored(WatchtowerIgnoreReason::TooManyInputs)]
    );

    // The Operator may not smuggle evidence in for a challenge the guest ignores.
    let mut with_evidence = challenge.clone();
    with_evidence.previous_transactions = prev_txs;
    assert!(matches!(
        verify(&with_evidence).unwrap_err(),
        WatchtowerBatchError::Evidence(WatchtowerEvidenceError::InvalidPreviousTransactions(_))
    ));
}

#[test]
fn malicious_operator_stripping_witness_or_forging_wtxid_is_rejected() {
    let (init_tx, keys) = build_init_tx(1);
    let xonlys: Vec<[u8; 32]> = keys.iter().map(|k| k.1.serialize()).collect();
    let (malicious_tx, prev_txs) =
        build_malicious_keypath_challenge(0, &init_tx, &keys[0], TEST_GRAPH_ID);
    let (_, challenge, mmr) = build_single_challenge_env(malicious_tx, prev_txs, 0);

    let mut bits = [false; 256];
    bits[0] = true;

    // 1. Operator strips/alters witness of input 1 while keeping the same txid!
    // Old txid-only SPV would accept this; BIP141 wtxid SPV MUST reject it (anti-censorship).
    let mut stripped = challenge.clone();
    stripped.witness_spv.spv.transaction.0.input[1].witness = Witness::new();
    assert_eq!(
        stripped.witness_spv.spv.transaction.txid(),
        challenge.witness_spv.spv.transaction.txid(),
        "txid is unchanged when witness is stripped"
    );
    assert_ne!(
        stripped.witness_spv.spv.transaction.wtxid(),
        challenge.witness_spv.spv.transaction.wtxid(),
        "wtxid changes when witness is stripped"
    );
    let err = verify_watchtower_stark_challenges(
        &bits,
        &[stripped],
        &mmr,
        1,
        init_tx.compute_txid().to_byte_array(),
        Some(&init_tx),
        &xonlys,
        TEST_GRAPH_ID,
        [0x77; 32],
        TEST_GENESIS,
        U256::from(100u64).to_be_bytes(),
        10,
    )
    .unwrap_err();
    assert_eq!(
        err,
        WatchtowerBatchError::Evidence(WatchtowerEvidenceError::WitnessSpv(
            WitnessSpvError::WitnessCommitmentMismatch
        ))
    );

    // 2. Operator supplies a wrong witness_reserved_value (nonce).
    let mut bad_nonce = challenge.clone();
    bad_nonce.witness_spv.witness_reserved_value[0] ^= 0x01;
    let err = verify_watchtower_stark_challenges(
        &bits,
        &[bad_nonce],
        &mmr,
        1,
        init_tx.compute_txid().to_byte_array(),
        Some(&init_tx),
        &xonlys,
        TEST_GRAPH_ID,
        [0x77; 32],
        TEST_GENESIS,
        U256::from(100u64).to_be_bytes(),
        10,
    )
    .unwrap_err();
    assert_eq!(
        err,
        WatchtowerBatchError::Evidence(WatchtowerEvidenceError::WitnessSpv(
            WitnessSpvError::WitnessCommitmentMismatch
        ))
    );
}

#[test]
fn non_coinbase_spoofing_and_merkle_index_depth_mismatches_are_rejected() {
    let (init_tx, keys) = build_init_tx(1);
    let xonlys: Vec<[u8; 32]> = keys.iter().map(|k| k.1.serialize()).collect();
    let (tx1, prev_txs) = build_malicious_keypath_challenge(0, &init_tx, &keys[0], TEST_GRAPH_ID);

    // Build a block with 3 txs: coinbase (0), challenge tx (1), and a malicious ordinary tx (2)
    // carrying a forged BIP141 witness commitment output.
    let forged_non_coinbase = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid: Txid::from_byte_array([0xEE; 32]), vout: 0 },
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::from_bytes(
                [&header_chain::WITNESS_COMMITMENT_HEADER[..], &[0xAB; 32]].concat(),
            ),
        }],
    };

    let (block, headers_before, _) =
        make_block_with_txs(vec![tx1.clone(), forged_non_coinbase.clone()]);
    let (mined_block, witness_spv) =
        build_witness_spv_for_block(1, 1, block, [0x55; 32], &headers_before);
    let mut all_headers = headers_before;
    all_headers.push(mined_block.header.into());
    let mmr = finalize_mmr(&all_headers);

    let txids: Vec<[u8; 32]> =
        mined_block.txdata.iter().map(|t| t.compute_txid().to_byte_array()).collect();
    let txid_tree = BitcoinMerkleTree::new(txids);

    let mut bits = [false; 256];
    bits[0] = true;

    // Case A (R11): Non-coinbase tx at idx=2 masquerading as coinbase.
    let mut spoofed = IndexedWatchtowerStarkChallenge {
        node_index: 0,
        witness_spv: WitnessSPV {
            coinbase_tx: CircuitTransaction(forged_non_coinbase),
            coinbase_proof: txid_tree.generate_proof(2),
            ..witness_spv.clone()
        },
        previous_transactions: prev_txs.clone(),
    };
    let err = verify_watchtower_stark_challenges(
        &bits,
        &[spoofed.clone()],
        &mmr,
        1,
        init_tx.compute_txid().to_byte_array(),
        Some(&init_tx),
        &xonlys,
        TEST_GRAPH_ID,
        [0x77; 32],
        TEST_GENESIS,
        U256::from(100u64).to_be_bytes(),
        10,
    )
    .unwrap_err();
    assert_eq!(
        err,
        WatchtowerBatchError::Evidence(WatchtowerEvidenceError::WitnessSpv(
            WitnessSpvError::CoinbaseNotCoinbase
        ))
    );

    // Case B (R11): Real coinbase tx structure, but coinbase_proof.idx() != 0.
    spoofed.witness_spv = WitnessSPV {
        coinbase_proof: header_chain::BlockInclusionProof::new(1, vec![[0u8; 32]; 2]),
        ..witness_spv.clone()
    };
    let err = verify_watchtower_stark_challenges(
        &bits,
        &[spoofed.clone()],
        &mmr,
        1,
        init_tx.compute_txid().to_byte_array(),
        Some(&init_tx),
        &xonlys,
        TEST_GRAPH_ID,
        [0x77; 32],
        TEST_GENESIS,
        U256::from(100u64).to_be_bytes(),
        10,
    )
    .unwrap_err();
    assert_eq!(
        err,
        WatchtowerBatchError::Evidence(WatchtowerEvidenceError::WitnessSpv(
            WitnessSpvError::CoinbaseIndexNonZero(1)
        ))
    );

    // Case C (R11): wtxid_proof.idx() != txid_proof.idx().
    spoofed.witness_spv = WitnessSPV {
        wtxid_proof: header_chain::BlockInclusionProof::new(2, vec![[0u8; 32]; 2]),
        ..witness_spv.clone()
    };
    let err = verify_watchtower_stark_challenges(
        &bits,
        &[spoofed.clone()],
        &mmr,
        1,
        init_tx.compute_txid().to_byte_array(),
        Some(&init_tx),
        &xonlys,
        TEST_GRAPH_ID,
        [0x77; 32],
        TEST_GENESIS,
        U256::from(100u64).to_be_bytes(),
        10,
    )
    .unwrap_err();
    assert_eq!(
        err,
        WatchtowerBatchError::Evidence(WatchtowerEvidenceError::WitnessSpv(
            WitnessSpvError::WtxidIndexMismatch { txid_idx: 1, wtxid_idx: 2 }
        ))
    );

    // Case D (R11): wtxid_proof depth != txid_proof depth.
    spoofed.witness_spv = WitnessSPV {
        wtxid_proof: header_chain::BlockInclusionProof::new(1, vec![[0u8; 32]; 1]),
        ..witness_spv.clone()
    };
    let err = verify_watchtower_stark_challenges(
        &bits,
        &[spoofed.clone()],
        &mmr,
        1,
        init_tx.compute_txid().to_byte_array(),
        Some(&init_tx),
        &xonlys,
        TEST_GRAPH_ID,
        [0x77; 32],
        TEST_GENESIS,
        U256::from(100u64).to_be_bytes(),
        10,
    )
    .unwrap_err();
    assert_eq!(
        err,
        WatchtowerBatchError::Evidence(WatchtowerEvidenceError::WitnessSpv(
            WitnessSpvError::MerkleDepthMismatch {
                txid_depth: 2,
                wtxid_depth: 1,
                coinbase_depth: 2
            }
        ))
    );

    // Case E (R11): witness commitment script shorter than 38 bytes (37 bytes) is rejected.
    let mut short_coinbase = mined_block.txdata[0].clone();
    short_coinbase.output.pop(); // remove real 38-byte commitment
    short_coinbase.output.push(TxOut {
        value: Amount::ZERO,
        script_pubkey: ScriptBuf::from_bytes(
            [&header_chain::WITNESS_COMMITMENT_HEADER[..], &[0xAA; 31]].concat(),
        ),
    });
    assert_eq!(short_coinbase.output.last().unwrap().script_pubkey.len(), 37);
    assert!(header_chain::extract_coinbase_witness_commitment(&short_coinbase).is_none());
}

#[test]
#[ignore = "generates real compressed STARK proof and executes MIPS guest for 0B benchmark"]
fn mixed_challenges_and_real_mips_guest_execution_report() {
    zkm_sdk::setup_logger();
    let f = real_proof_fixture();
    let (init_tx, keys) = build_init_tx(3);
    let xonlys: Vec<[u8; 32]> = keys.iter().map(|k| k.1.serialize()).collect();

    // Challenge 0: Valid real STARK proof using Compact 56B OP_RETURN mode.
    let (commit_compact, reveal_compact, _, prev_compact) =
        build_watchtower_commit_and_reveal(0, &init_tx, &keys[0], TEST_GRAPH_ID, f);

    // Challenge 1: Valid real STARK proof using a second compact envelope.
    let (commit_second, reveal_second, _, prev_second) =
        build_watchtower_commit_and_reveal(1, &init_tx, &keys[1], TEST_GRAPH_ID, f);

    // Challenge 2: Malicious Watchtower key-path spend without Envelope (must be Ignored, anti-DoS).
    let (malicious_tx, prev_malicious) =
        build_malicious_keypath_challenge(2, &init_tx, &keys[2], TEST_GRAPH_ID);

    // Mine all 3 challenge transactions into one BIP141 regtest block.
    let (block, headers_before, _) = make_block_with_txs(vec![
        reveal_compact.clone(),
        reveal_second.clone(),
        malicious_tx.clone(),
    ]);
    let (mined_block, wspv0) =
        build_witness_spv_for_block(1, 1, block, [0x77; 32], &headers_before);

    // Build WitnessSPVs for tx 2 and tx 3 from the same mined block.
    let mut all_headers = headers_before;
    all_headers.push(mined_block.header.into());
    let mmr = finalize_mmr(&all_headers);
    let make_wspv = |tx_idx: usize| {
        build_witness_spv(&mined_block.txdata[tx_idx], 1, &mined_block, &all_headers).unwrap()
    };
    let c0 = IndexedWatchtowerStarkChallenge {
        node_index: 0,
        witness_spv: wspv0.clone(),
        previous_transactions: prev_compact,
    };
    let c1 = IndexedWatchtowerStarkChallenge {
        node_index: 1,
        witness_spv: make_wspv(2),
        previous_transactions: prev_second,
    };
    let c2 = IndexedWatchtowerStarkChallenge {
        node_index: 2,
        witness_spv: make_wspv(3),
        previous_transactions: prev_malicious,
    };

    // --- Host verification: mixed valid + ignored, order permutations ---
    let mut bits_all = [false; 256];
    bits_all[0] = true;
    bits_all[1] = true;
    bits_all[2] = true;

    // Operator has HIGHER work (500 > 200) and HIGHER height (100 > 50) -> survives!
    let verdicts_fwd = verify_watchtower_stark_challenges(
        &bits_all,
        &[c0.clone(), c1.clone(), c2.clone()],
        &mmr,
        1,
        init_tx.compute_txid().to_byte_array(),
        Some(&init_tx),
        &xonlys,
        TEST_GRAPH_ID,
        f.program_id,
        TEST_GENESIS,
        U256::from(500u64).to_be_bytes(),
        100,
    )
    .unwrap();
    assert!(matches!(verdicts_fwd[0], WatchtowerChallengeVerdict::Valid(_)));
    assert!(matches!(verdicts_fwd[1], WatchtowerChallengeVerdict::Valid(_)));
    assert_eq!(
        verdicts_fwd[2],
        WatchtowerChallengeVerdict::Ignored(WatchtowerIgnoreReason::NotEnvelopeScriptPath)
    );

    // Reverse order permutation yields the exact corresponding verdicts.
    let verdicts_rev = verify_watchtower_stark_challenges(
        &bits_all,
        &[c2.clone(), c1.clone(), c0.clone()],
        &mmr,
        1,
        init_tx.compute_txid().to_byte_array(),
        Some(&init_tx),
        &xonlys,
        TEST_GRAPH_ID,
        f.program_id,
        TEST_GENESIS,
        U256::from(500u64).to_be_bytes(),
        100,
    )
    .unwrap();
    assert_eq!(
        verdicts_rev[0],
        WatchtowerChallengeVerdict::Ignored(WatchtowerIgnoreReason::NotEnvelopeScriptPath)
    );
    assert!(matches!(verdicts_rev[1], WatchtowerChallengeVerdict::Valid(_)));
    assert!(matches!(verdicts_rev[2], WatchtowerChallengeVerdict::Valid(_)));

    // Operator has LOWER work (100 < 200) -> defeated by valid challenge 0!
    let defeated = verify_watchtower_stark_challenges(
        &bits_all,
        &[c0.clone(), c1.clone(), c2.clone()],
        &mmr,
        1,
        init_tx.compute_txid().to_byte_array(),
        Some(&init_tx),
        &xonlys,
        TEST_GRAPH_ID,
        f.program_id,
        TEST_GENESIS,
        U256::from(100u64).to_be_bytes(),
        100,
    )
    .unwrap_err();
    assert!(matches!(defeated, WatchtowerBatchError::DefeatedByChallenge { node_index: 0, .. }));

    // --- Real `mipsel-zkm-zkvm-elf` guest execution benchmark (1 valid + 1 ignored, and 2 valid + 1 ignored) ---
    let guest_bytes = guest_elf("examples/watchtower_spv_guest");
    let run_guest = |label: &str, chs: &[IndexedWatchtowerStarkChallenge], active: &[usize]| {
        let mut bits = vec![false; 256];
        for &i in active {
            bits[i] = true;
        }
        let mut stdin = ZKMStdin::new();
        stdin.write(&bits);
        stdin.write(&chs.to_vec());
        stdin.write(&mmr);
        stdin.write(&1u32);
        stdin.write(&init_tx.compute_txid().to_byte_array());
        stdin.write(&Some(init_tx.clone()));
        stdin.write(&xonlys);
        stdin.write(&TEST_GRAPH_ID);
        stdin.write(&f.program_id);
        stdin.write(&TEST_GENESIS);
        stdin.write(&U256::from(500u64).to_be_bytes::<32>());
        stdin.write(&100u32);

        let evidence_bytes: usize = chs.iter().map(|c| bincode::serialize(c).unwrap().len()).sum();
        let t0 = Instant::now();
        let (pv, report) = f.client.execute(&guest_bytes, &stdin).unwrap();
        let elapsed_ms = t0.elapsed().as_millis();
        let summary: (u8, u32, u32) = bincode::deserialize(pv.as_slice()).unwrap();
        eprintln!(
            "0B MIPS guest [{label}]: elf={} B, evidence={} B, instructions={}, elapsed={} ms, summary={summary:?}",
            guest_bytes.len(),
            evidence_bytes,
            report.total_instruction_count(),
            elapsed_ms
        );
        summary
    };

    // 1 valid (Compact OP_RETURN) + 0 ignored
    assert_eq!(run_guest("1_valid_compact", std::slice::from_ref(&c0), &[0]), (0, 1, 0));
    // 1 valid + 1 malicious key-path ignored
    assert_eq!(run_guest("1_valid_1_ignored", &[c0.clone(), c2.clone()], &[0, 2]), (0, 1, 1));
    // 2 valid (two compact envelopes) + 1 malicious key-path ignored
    assert_eq!(run_guest("2_valid_1_ignored", &[c0, c1, c2], &[0, 1, 2]), (0, 2, 1));

    // --- §8.1 Per-role transaction weight, vbytes, and fee comparison report ---
    let fee_rate_sat_per_vb = 10u64;
    let print_tx = |name: &str, tx: &Transaction| {
        let wu = tx.weight().to_wu();
        let vb = tx.vsize() as u64;
        let dust_outputs: u64 = tx
            .output
            .iter()
            .filter(|o| o.value > Amount::ZERO && o.value.to_sat() <= 1000)
            .map(|o| o.value.to_sat())
            .sum();
        eprintln!(
            "0B TX [{name}]: inputs={}, outputs={}, weight={} WU (std<=400000: {}), vsize={} vB, dust_sats={}, fee@10sat/vB={} sats",
            tx.input.len(),
            tx.output.len(),
            wu,
            wu <= 400_000,
            vb,
            dust_outputs,
            vb * fee_rate_sat_per_vb
        );
        assert!(wu <= 400_000, "{name} exceeds standard 400,000 WU tx limit: {wu}");
    };
    print_tx("compact_commit", &commit_compact);
    print_tx("compact_reveal", &reveal_compact);
    print_tx("second_commit", &commit_second);
    print_tx("second_reveal", &reveal_second);
    eprintln!(
        "0B Fixture summary: vk_bytes={} (not on-chain; 32B vk_hash used), proof_bytes={}, prove_ms={}",
        bincode::serialize(&f.vk).unwrap().len(),
        f.proof_bytes.len(),
        f.prove_elapsed_ms
    );
}
