use std::{fs, path::PathBuf, sync::OnceLock};

use bitcoin::{
    Amount, Block, Network, ScriptBuf, Transaction, TxIn, TxOut, absolute::LockTime,
    blockdata::constants::genesis_block, hashes::Hash as _, transaction::Version,
};
use bitcoin_light_client_circuit::{build_spv, decode_watchtower_public_outputs};
use commit_chain::{
    AuthorizedProgramIds, CircuitCommit, CommitChainCircuitInput, CommitChainPrevProofType, Hash,
    commit_chain_commitment_digest, create_sequencer_update_script, sequencer_hash,
};
use header_chain::{
    HeaderChainCircuitInput, HeaderChainPrevProofType, NETWORK, decode_header_chain_circuit_output,
};
use proof_builder::{artifacts::publish_artifacts, chain_proof::ChainProof};
use state_chain::{CircuitStateBlock, LightBlock, StateChainCircuitInput, StateChainPrevProofType};
use verifier::{ProgramId, ProgramType, finalize_history, initial_history};
use zkm_sdk::{
    ZKM_CIRCUIT_VERSION, ZKMStdin,
    poseidon2::{HashableKey, ProverClient, ZKMProvingKey},
};
use zkm_verifier::StarkVerifier;

fn guest(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../target/elf-compilation/mipsel-zkm-zkvm-elf/release")
        .join(name);
    fs::read(path).unwrap()
}

fn setup(client: &ProverClient, name: &str) -> (ZKMProvingKey, ProgramId) {
    let (pk, vk) = client.setup(&guest(name));
    let id = verifier::program_id(vk.bytes32().as_bytes(), ZKM_CIRCUIT_VERSION).unwrap();
    eprintln!("{name} ProgramId {}", hex::encode(id));
    (pk, id)
}

#[test]
#[ignore = "requires the program_id_vector and regtest guest ELFs"]
fn program_id_v2_matches_guest() {
    let client = ProverClient::cpu();
    let elf = guest("examples/program_id_vector");
    let check = |hash: &[u8], version: &str, expected: Option<ProgramId>| {
        assert_eq!(verifier::program_id(hash, version).ok(), expected);
        let mut stdin = ZKMStdin::new();
        stdin.write(&(hash, version));
        let (pv, _) = client.execute(&elf, &stdin).unwrap();
        assert_eq!(pv.as_slice(), bincode::serialize(&expected).unwrap());
    };
    let valid = b"0x0000000002000000080000001800000040000000a000000180000003ff000000";
    let expected = hex::decode("9678523c70767338ddb80d1e98cc415b8b4659051a32a45f7d324308cee8c534")
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(ZKM_CIRCUIT_VERSION, "v2.2.0");
    check(valid, ZKM_CIRCUIT_VERSION, Some(expected));
    check(valid, "v2.2.0\0", None);
    check(&valid[2..], ZKM_CIRCUIT_VERSION, None);
    let mut bad = *valid;
    for (index, byte) in [(2, b'1'), (65, b'1'), (58, b'F'), (3, b'g'), (4, 0xff)] {
        bad[index] = byte;
        check(&bad, ZKM_CIRCUIT_VERSION, None);
        bad[index] = valid[index];
    }
    for name in [
        "commit-chain-guest",
        "header-chain-guest",
        "state-chain-guest",
        "watchtower-guest",
        "operator-guest",
    ] {
        let (pk, id) = setup(&client, name);
        let hash = pk.vk.bytes32();
        eprintln!("{name} VK {hash}");
        check(hash.as_bytes(), ZKM_CIRCUIT_VERSION, Some(id));
    }
}

#[test]
#[ignore = "requires regtest guest ELFs"]
fn malformed_artifacts_leave_deferred_stream_untouched() {
    let client = ProverClient::cpu();
    let (commit, _) = setup(&client, "commit-chain-guest");
    let (header, _) = setup(&client, "header-chain-guest");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("commit");
    let mut stdin = ZKMStdin::new();
    let key = bincode::serialize(&commit.vk).unwrap();
    let hash = commit.vk.bytes32();
    let core = bincode::serialize(&zkm_sdk::ZKMProof::Core(vec![])).unwrap();
    let mut reject = |vk: &[u8], digest: &str, version: &str, reason: &str| {
        publish_artifacts(
            &path,
            &core,
            &[
                (".public_inputs.bin", b""),
                (".vk.bin", vk),
                (".vk_hash.bin", digest.as_bytes()),
                (".zkm_version.bin", version.as_bytes()),
            ],
        )
        .unwrap();
        let err = ChainProof::read_for_guest(path.to_str().unwrap(), &mut stdin).unwrap_err();
        assert!(format!("{err:#}").contains(reason), "{err:#}");
        assert!(stdin.proofs.is_empty());
        let err = ChainProof::read_verified(path.to_str().unwrap()).unwrap_err();
        assert!(format!("{err:#}").contains(reason), "{err:#}");
    };
    reject(&key, &hash, "v0.0.0", "expected v2.2.0");
    reject(&key, &header.vk.bytes32(), ZKM_CIRCUIT_VERSION, "VK hash mismatch");
    reject(&key, &hash, ZKM_CIRCUIT_VERSION, "expected compressed proof");
    let mut trailing = key;
    trailing.push(0);
    reject(&trailing, &hash, ZKM_CIRCUIT_VERSION, "decode core verifying key");
}

fn state_block() -> CircuitStateBlock {
    let blocks: Vec<CircuitStateBlock> =
        serde_json::from_slice(include_bytes!("../../data/state-chain/10346758-10.blocks"))
            .unwrap();
    blocks.into_iter().next().unwrap()
}

fn commitment(state: &CircuitStateBlock, ids: AuthorizedProgramIds) -> CircuitCommit {
    let light: LightBlock = serde_json::from_slice(&state.cosmos_block).unwrap();
    state_chain::verify_sequencer_commit(&light);
    let sequencers: Vec<_> =
        light.validators.validators().iter().cloned().map(Into::into).collect();
    let Hash::Sha256(hash) = sequencer_hash(&sequencers) else { panic!("missing validator hash") };
    let genesis_evm_block_hash = state.evm_block.current_block.hash_slow().into();
    let program_history_root = verifier::program_history_root(
        finalize_history(ProgramType::Header, initial_history(ProgramType::Header), ids.header),
        finalize_history(ProgramType::State, initial_history(ProgramType::State), ids.state),
    );
    let proof_checkpoint_root = verifier::proof_checkpoint_root([0; 32], [0; 32]);
    let digest = commit_chain_commitment_digest(
        hash,
        genesis_evm_block_hash,
        program_history_root,
        proof_checkpoint_root,
        ids,
    );
    let keys = vec![bitcoin::secp256k1::PublicKey::from_slice(&sequencers[0].pub_key).unwrap()];
    let script = create_sequencer_update_script(&keys, 1);
    let commit_txn = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn::default()],
        output: vec![
            TxOut { value: Amount::from_sat(100_000), script_pubkey: script.to_p2wsh() },
            TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::new_op_return(digest) },
        ],
    };
    CircuitCommit {
        genesis_txid: commit_txn.compute_txid().to_byte_array(),
        commit_txn,
        publisher_public_keys: keys,
        threshold: 1,
        next_publisher_public_keys: None,
        next_threshold: None,
        sequencers,
        genesis_evm_block_hash,
        program_history_root,
        block_height: 1,
        proof_checkpoint_root,
        authorized_program_ids: ids,
    }
}

fn regtest_block(transaction: Transaction) -> Block {
    assert_eq!(NETWORK, Network::Regtest);
    let genesis = genesis_block(NETWORK);
    let mut block =
        Block { header: genesis.header, txdata: vec![genesis.txdata[0].clone(), transaction] };
    block.header.prev_blockhash = genesis.block_hash();
    block.header.time += 600;
    block.header.merkle_root = block.compute_merkle_root().unwrap();
    while block.header.validate_pow(block.header.target()).is_err() {
        block.header.nonce += 1;
    }
    block
}

fn prove(
    client: &ProverClient,
    pk: &ZKMProvingKey,
    name: &str,
    stdin: &ZKMStdin,
) -> zkm_sdk::poseidon2::ProofWithPublicValues {
    let (pv, report) = client.execute(&pk.elf, stdin).unwrap();
    eprintln!("{name} executed {} instructions", report.total_instruction_count());
    let (proof, cycles) = client.prove_compressed(pk, stdin).unwrap();
    assert_eq!(pv.as_slice(), proof.public_values.as_slice());
    assert_eq!(pv.hash_blake3(), *blake3::hash(pv.as_slice()).as_bytes());
    client.verify(&proof, &pk.vk).unwrap();
    let bytes = proof.bytes().unwrap();
    StarkVerifier::verify_blake3(&bytes, pv.as_slice(), &bincode::serialize(&pk.vk).unwrap())
        .unwrap();
    eprintln!("{name} verified {cycles} cycles, {} bytes", bytes.len());
    proof
}

fn upstream(
    client: &ProverClient,
    pk: &ZKMProvingKey,
    name: &str,
    input: &impl serde::Serialize,
    downstream: &mut ZKMStdin,
) -> ChainProof {
    let mut stdin = ZKMStdin::new();
    stdin.write(input);
    let proof = prove(client, pk, name, &stdin);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(name);
    publish_artifacts(
        &path,
        &proof.bytes().unwrap(),
        &[
            (".public_inputs.bin", proof.public_values.as_slice()),
            (".vk.bin", &bincode::serialize(&pk.vk).unwrap()),
            (".vk_hash.bin", pk.vk.bytes32().as_bytes()),
            (".zkm_version.bin", proof.zkm_version.as_bytes()),
        ],
    )
    .unwrap();
    let path = path.to_str().unwrap();
    let (values, id) = ChainProof::read_verified(path).unwrap();
    assert_eq!(values, proof.public_values.as_slice());
    assert_eq!(id, verifier::program_id(pk.vk.bytes32().as_bytes(), ZKM_CIRCUIT_VERSION).unwrap());
    ChainProof::read_for_guest(path, downstream).unwrap()
}

struct Fixture {
    client: ProverClient,
    watchtower: ZKMProvingKey,
    stdin: ZKMStdin,
    work: [u8; 32],
    genesis: [u8; 32],
}

struct Inputs {
    client: ProverClient,
    commit_pk: ZKMProvingKey,
    header_pk: ZKMProvingKey,
    state_pk: ZKMProvingKey,
    watchtower_pk: ZKMProvingKey,
    c: CommitChainCircuitInput,
    h: HeaderChainCircuitInput,
    s: StateChainCircuitInput,
    genesis: [u8; 32],
    spv: header_chain::SPV,
}

fn inputs() -> Inputs {
    let client = ProverClient::cpu();
    let (commit_pk, commit) = setup(&client, "commit-chain-guest");
    let (header_pk, header) = setup(&client, "header-chain-guest");
    let (state_pk, state) = setup(&client, "state-chain-guest");
    let (watchtower_pk, watchtower) = setup(&client, "watchtower-guest");
    let block = state_block();
    let tx = commitment(&block, AuthorizedProgramIds { commit, header, state, watchtower });
    let genesis = tx.genesis_txid;
    let btc = regtest_block(tx.commit_txn.clone());
    let headers = vec![genesis_block(NETWORK).header.into(), btc.header.into()];
    let spv = build_spv(&tx.commit_txn, 1, btc, &headers);
    let c = CommitChainCircuitInput {
        prev_proof: CommitChainPrevProofType::GenesisBlock,
        self_program_id: commit,
        commits: vec![tx],
        zkm_proof: vec![],
        zkm_public_values: vec![],
        zkm_vk_hash: vec![],
        zkm_version: String::new(),
    };
    let h = HeaderChainCircuitInput {
        prev_proof: HeaderChainPrevProofType::GenesisBlock,
        self_program_id: header,
        block_headers: headers,
        zkm_proof: vec![],
        zkm_public_values: vec![],
        zkm_vk_hash: vec![],
        zkm_version: String::new(),
    };
    let s = StateChainCircuitInput {
        prev_proof: StateChainPrevProofType::GenesisBlock,
        self_program_id: state,
        blocks: vec![block],
        zkm_proof: vec![],
        zkm_public_values: vec![],
        zkm_vk_hash: vec![],
        zkm_version: String::new(),
    };

    Inputs { client, commit_pk, header_pk, state_pk, watchtower_pk, c, h, s, genesis, spv }
}

#[test]
#[ignore = "requires regtest guest ELFs"]
fn upstream_guests_execute() {
    let f = inputs();
    let run = |pk: &ZKMProvingKey, data: Vec<u8>| {
        let mut stdin = ZKMStdin::new();
        stdin.write_vec(data);
        let (pv, report) = f.client.execute(&pk.elf, &stdin).unwrap();
        assert_eq!(pv.hash_blake3(), *blake3::hash(pv.as_slice()).as_bytes());
        eprintln!(
            "{} instructions, {} public bytes, BLAKE3 {}",
            report.total_instruction_count(),
            pv.as_slice().len(),
            hex::encode(pv.hash_blake3())
        );
        pv.to_vec()
    };
    let commit = run(&f.commit_pk, bincode::serialize(&f.c).unwrap());
    assert_eq!(
        commit_chain::decode_commit_chain_circuit_output(&commit).self_program_id,
        f.c.self_program_id
    );
    let header = run(&f.header_pk, bincode::serialize(&f.h).unwrap());
    let header = decode_header_chain_circuit_output(&header);
    assert_eq!(header.self_program_id, f.h.self_program_id);
    assert_eq!(f.spv.verify(&header.chain_state.block_hashes_mmr), Some(1));
    let state = run(&f.state_pk, bincode::serialize(&f.s).unwrap());
    assert_eq!(
        state_chain::decode_state_chain_circuit_output(&state).self_program_id,
        f.s.self_program_id
    );
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let Inputs {
            client,
            commit_pk,
            header_pk,
            state_pk,
            watchtower_pk,
            mut c,
            mut h,
            mut s,
            genesis,
            spv,
        } = inputs();
        let mut stdin = ZKMStdin::new();
        // Watchtower reads Header first, but consumes the Commit proof first.
        let cp = upstream(&client, &commit_pk, "commit", &c, &mut stdin);
        let hp = upstream(&client, &header_pk, "header", &h, &mut stdin);
        let sp = upstream(&client, &state_pk, "state", &s, &mut stdin);
        let work = decode_header_chain_circuit_output(&hp.zkm_public_values).chain_state.total_work;
        c.commits.clear();
        c.prev_proof = CommitChainPrevProofType::PrevProof;
        c.zkm_public_values = cp.zkm_public_values;
        c.zkm_vk_hash = cp.zkm_vk_hash;
        c.zkm_version = cp.zkm_version;
        h.block_headers.clear();
        h.prev_proof = HeaderChainPrevProofType::PrevProof;
        h.zkm_public_values = hp.zkm_public_values;
        h.zkm_vk_hash = hp.zkm_vk_hash;
        h.zkm_version = hp.zkm_version;
        s.blocks.clear();
        s.prev_proof = StateChainPrevProofType::PrevProof;
        s.zkm_public_values = sp.zkm_public_values;
        s.zkm_vk_hash = sp.zkm_vk_hash;
        s.zkm_version = sp.zkm_version;
        stdin.write(&genesis);
        stdin.write(&h);
        stdin.write(&c);
        stdin.write(&s);
        stdin.write(&spv);
        assert_eq!(stdin.proofs.len(), 3);
        Fixture { client, watchtower: watchtower_pk, stdin, work, genesis }
    })
}

#[test]
#[ignore = "requires regtest guest ELFs and CPU proving"]
fn watchtower_verifies_three_chains() {
    let f = fixture();
    let proof = prove(&f.client, &f.watchtower, "watchtower", &f.stdin);
    let output = decode_watchtower_public_outputs(proof.public_values.as_slice()).unwrap();
    assert_eq!(output.total_work, f.work);
    assert_eq!(output.consensus_block_height, 1u32.to_le_bytes());
    assert_eq!(output.genesis_sequencer_commit_txid, f.genesis);
}

#[test]
#[ignore = "requires regtest guest ELFs and CPU proving"]
fn wrong_chain_key_is_rejected() {
    let f = fixture();
    f.client.execute(&f.watchtower.elf, &f.stdin).unwrap();
    let mut wrong = f.stdin.clone();
    wrong.proofs[0].1 = wrong.proofs[1].1.clone();
    assert!(f.client.execute(&f.watchtower.elf, &wrong).is_err());
}

#[test]
#[ignore = "requires the public_values_vector ELF and CPU proving"]
fn core_commits_full_blake3_digest() {
    use p3_field::PrimeField32;
    use std::borrow::Borrow;
    use zkm_pcs::{Word, air::PublicValues};
    use zkm_prover::ZKMProver;

    let fields: [[u8; 32]; 3] =
        std::array::from_fn(|i| std::array::from_fn(|j| (32 * i + j) as u8));
    let mut stdin = ZKMStdin::new();
    stdin.write(&fields);
    let prover: ZKMProver = ZKMProver::uninitialized();
    let (_, pk, program, vk) = prover.setup(&guest("examples/public_values_vector"));
    let core =
        prover.prove_core(&pk, program, &stdin, Default::default(), Default::default()).unwrap();
    prover.verify(&core.proof, &vk).unwrap();

    let expected = *blake3::hash(fields.as_flattened()).as_bytes();
    assert_eq!(
        hex::encode(expected),
        "fd3748482969397a57dc96fa5646af44bb4928dcbebb795be6d61975c3766bd6"
    );
    assert_eq!(core.public_values.as_slice(), fields.as_flattened());
    assert_eq!(core.public_values.hash_blake3(), expected);
    let last = core.proof.0.last().unwrap();
    let pv: &PublicValues<Word<_>, _> = last.public_values.as_slice().borrow();
    let digest = pv
        .committed_value_digest
        .iter()
        .flat_map(|word| word.0.iter().map(|x| x.as_canonical_u32()));
    assert!(digest.eq(expected.map(u32::from)));
    eprintln!("verified core, {} cycles, 96 bytes, BLAKE3 {}", core.cycles, hex::encode(expected));
}
