//! The Operator publishes a two-round Narrow proof and retains its GC tape locally.
use anyhow::{Result, ensure};
use zkm_prover::ZKMProver;
use zkm_prover::binary::shrink_backend::{
    Blake3BridgeShrinkData, cpu_narrow_schedule, encode_ztap_tape, prove_and_record_narrow_round,
    prove_binary_stage_from_shrink, prove_blake3_bridge_shrink, record_binary_stage_verifier_tape,
    setup_binary_stage_from_shrink, setup_narrow_round, verify_binary_stage,
    verify_blake3_bridge_shrink,
};
use zkm_sdk::poseidon2::{ProofWithPublicValues, ZKMVerifyingKey};

#[derive(Debug)]
pub struct NarrowProof {
    pub(crate) bytes: Vec<u8>,
    pub(crate) tape: Vec<u8>,
    pub(crate) public_values: Vec<u8>,
}

/// Convert a locally verified compressed proof, preserving all 256 digest bits at each round.
pub(crate) fn finish(bundle: ProofWithPublicValues, vk: &ZKMVerifyingKey) -> Result<NarrowProof> {
    bitcoin_light_client_circuit::decode_operator_public_outputs(bundle.public_values.as_slice())
        .map_err(anyhow::Error::msg)?;
    let prover: ZKMProver = ZKMProver::uninitialized();
    let shrink = prove_blake3_bridge_shrink(&prover, bundle.proof, Default::default())?;
    // Only the local bridge generates this key. Never accept a shrink key from a peer.
    let key = Blake3BridgeShrinkData::from_trusted_key(shrink.vk.clone());
    let statement = verify_blake3_bridge_shrink(&prover, &shrink, vk, &key, &bundle.public_values)
        .map_err(|err| anyhow::anyhow!("verify bridge shrink: {err:?}"))?;
    drop(prover);
    let mut tape = {
        let mut stage = setup_binary_stage_from_shrink(&shrink, &key, Default::default())
            .map_err(anyhow::Error::msg)?;
        let binary = prove_binary_stage_from_shrink(&shrink, &statement, &stage)
            .map_err(anyhow::Error::msg)?;
        verify_binary_stage(&binary, &stage, &statement).map_err(anyhow::Error::msg)?;
        stage.machine.drop_proving_key();
        record_binary_stage_verifier_tape(&stage, &binary).map_err(anyhow::Error::msg)?
    };
    let mut bytes = Vec::new();
    for round in 1..=2 {
        let verifier =
            setup_narrow_round(&tape, cpu_narrow_schedule(round)).map_err(anyhow::Error::msg)?;
        let (proof, next, report) =
            prove_and_record_narrow_round(round, &tape, &verifier, &statement.public_values_digest)
                .map_err(anyhow::Error::msg)?;
        ensure!(
            report.num_public_slots == 2 && report.tape_version == 2,
            "unexpected Narrow tape layout"
        );
        if round == 2 {
            bytes = bincode::serialize(&proof)?;
            verifier
                .verify(&bincode::deserialize(&bytes)?, &statement.public_values_digest)
                .map_err(anyhow::Error::msg)?;
        }
        tape = next;
    }
    Ok(NarrowProof {
        bytes,
        tape: encode_ztap_tape(&tape),
        public_values: bundle.public_values.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use zkm_sdk::{ZKMStdin, poseidon2::ProverClient};

    #[test]
    #[ignore = "requires the 96-byte MIPS fixture and two CPU Narrow rounds"]
    fn round_trip_operator_output() {
        let elf = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"),
            "/../../target/elf-compilation/mipsel-zkm-zkvm-elf/release/examples/public_values_vector")).unwrap();
        let client = ProverClient::cpu();
        let (pk, vk) = client.setup(&elf);
        let fields = [[0x11u8; 32], [0x22; 32], [0x33; 32]];
        let mut stdin = ZKMStdin::new();
        stdin.write(&fields);
        let (bundle, _) = client.prove_compressed(&pk, &stdin).unwrap();
        client.verify(&bundle, &vk).unwrap();
        let result = finish(bundle, &vk).unwrap();
        assert_eq!(result.public_values, fields.concat());
        assert!(result.tape.starts_with(b"ZTAP\x02\x00\x00\x00"));
        assert!(!result.bytes.is_empty());
    }
}
