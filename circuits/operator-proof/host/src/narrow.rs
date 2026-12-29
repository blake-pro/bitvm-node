//! The Operator publishes a four-round Binary/Narrow proof and retains its GC tape locally.
//!
//! The rounds after compression run on the Operator's GPU server when one is configured
//! ([`ENV_NARROW_ENDPOINT`] or [`set_narrow_endpoint`]), and in this process on the CPU
//! otherwise. The folding grinds in rounds three and four are 40 and 42 bits, respectively.
use std::sync::OnceLock;

use anyhow::{Result, ensure};
use p3_multi_stark::config::MultiStarkConfig;
use zkm_binary_recursion::mmcs::set_deep_cap;
use zkm_binary_stark::{BinarySchedule, NarrowOptions, WhirRegime};
use zkm_prover::ZKMProver;
use zkm_prover::binary::shrink_backend::{
    Blake3BridgeShrinkData, encode_ztap_tape, prove_and_record_narrow_round,
    prove_binary_stage_from_shrink, prove_blake3_bridge_shrink, record_binary_stage_verifier_tape,
    setup_binary_stage_from_shrink, setup_narrow_round, verify_binary_stage,
    verify_blake3_bridge_shrink,
};
use zkm_sdk::poseidon2::{ProofWithPublicValues, ZKMVerifyingKey};

mod remote;

/// The GPU server that proves the stages after compression: its origin, or the Twirp base
/// the SDK client takes (`CUDA_ENDPOINT`). Its proof and tape are taken as this process's own
/// prover output, so it must be the Operator's server on loopback or a private link.
pub const ENV_NARROW_ENDPOINT: &str = "ZKM_NARROW_ENDPOINT";

static NARROW_ENDPOINT: OnceLock<String> = OnceLock::new();

/// Prove the stages after compression on the GPU server at `endpoint`, whatever
/// [`ENV_NARROW_ENDPOINT`] says. A worker whose GPU server is assigned to it calls this once.
pub fn set_narrow_endpoint(endpoint: &str) -> Result<()> {
    let origin = remote::origin(endpoint)?;
    ensure!(
        NARROW_ENDPOINT.get_or_init(|| origin.clone()) == &origin,
        "narrow endpoint is already set to another server"
    );
    Ok(())
}

fn narrow_endpoint() -> Result<Option<String>> {
    if let Some(origin) = NARROW_ENDPOINT.get() {
        return Ok(Some(origin.clone()));
    }
    match std::env::var(ENV_NARROW_ENDPOINT) {
        Ok(endpoint) if !endpoint.trim().is_empty() => remote::origin(endpoint.trim()).map(Some),
        _ => Ok(None),
    }
}

#[derive(Debug)]
pub struct NarrowProof {
    pub(crate) bytes: Vec<u8>,
    pub(crate) tape: Vec<u8>,
    pub(crate) public_values: Vec<u8>,
}

const FINAL_DEPTH: usize = 18;
const FOLDS: [u8; 4] = [4, 4, 4, 4];
// The paper folds round three by four throughout and round four by 4, 5, 4, 4. These folds
// keep the last oracles one rate bit higher, which cuts the folding grinds from 41 and 43 bits
// to 40 and 42 without growing the final proof or its verifier.
const THIRD_FOLDS: [u8; 4] = [5, 4, 4, 4];

/// Pin the four post-root Johnson rounds; they must equal the GPU server's schedule.
fn paper_rounds() -> [BinarySchedule; 4] {
    [(5, 3), (5, 4), (8, 4), (10, 5)].map(|(log_inv_rate, folding)| {
        let mut schedule = BinarySchedule {
            regime: WhirRegime::Johnson,
            log_inv_rate,
            folding,
            ..Default::default()
        };
        schedule.budget.max_grinding_bits = 50;
        if log_inv_rate >= 8 {
            schedule.narrow = NarrowOptions {
                merge_claims: true,
                forms: true,
                digest_bytes: 25,
                joint_switch: true,
                factored_bus: true,
                half_rounds: true,
                closing: log_inv_rate == 10,
                ..Default::default()
            };
        }
        if log_inv_rate == 8 {
            schedule.narrow.round_folds[..4].copy_from_slice(&THIRD_FOLDS);
        }
        if schedule.narrow.closing {
            schedule.narrow.round_folds[..4].copy_from_slice(&FOLDS);
            schedule.narrow.kept_domains = 0;
        }
        schedule
    })
}

// The recorder stores its preprocessed tree layer in process-global state.
static RECORDING: std::sync::Mutex<()> = std::sync::Mutex::new(());
struct ResetCap;
impl Drop for ResetCap {
    fn drop(&mut self) {
        set_deep_cap(None);
    }
}

/// Convert a locally verified compressed proof, preserving all 256 digest bits at each round.
pub(crate) fn finish(bundle: ProofWithPublicValues, vk: &ZKMVerifyingKey) -> Result<NarrowProof> {
    let Some(origin) = narrow_endpoint()? else {
        tracing::warn!(
            "{ENV_NARROW_ENDPOINT} is not set: proving the narrow rounds on the CPU, whose \
             grinds take hours"
        );
        return run_rounds(bundle, vk, paper_rounds());
    };
    bitcoin_light_client_circuit::decode_operator_public_outputs(bundle.public_values.as_slice())
        .map_err(anyhow::Error::msg)?;
    // The server verifies each round natively; here its rounds are held to this build's.
    let schedules = paper_rounds().map(|schedule| format!("{schedule:?}"));
    remote::finish(&origin, &bundle, vk, &schedules)
}

/// Keep the CPU fixture on the same bridge and verification path.
fn run_rounds<const N: usize>(
    bundle: ProofWithPublicValues,
    vk: &ZKMVerifyingKey,
    rounds: [BinarySchedule; N],
) -> Result<NarrowProof> {
    let _lock = RECORDING.lock().map_err(|_| anyhow::anyhow!("operator recorder poisoned"))?;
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
    for (index, schedule) in rounds.into_iter().enumerate() {
        let round = index + 1;
        let verifier = setup_narrow_round(&tape, schedule).map_err(anyhow::Error::msg)?;
        let _cap = if verifier.schedule.narrow.closing {
            let whir = verifier.machine.config().pcs().inner().inner();
            ensure!(
                round == N
                    && whir.folding_schedule() == FOLDS.map(usize::from)
                    && whir.rs_reduction_factor(0) == 1,
                "unexpected closing schedule"
            );
            let layer = verifier
                .machine
                .preprocessed_tree_layer(FINAL_DEPTH)
                .ok_or_else(|| anyhow::anyhow!("missing depth-18 preprocessed tree layer"))?;
            set_deep_cap(Some((FINAL_DEPTH, layer)));
            Some(ResetCap)
        } else {
            None
        };
        let (proof, next, report) =
            prove_and_record_narrow_round(round, &tape, &verifier, &statement.public_values_digest)
                .map_err(anyhow::Error::msg)?;
        ensure!(
            report.num_public_slots == 2 && report.tape_version == 2,
            "unexpected Narrow tape layout"
        );
        if round == N {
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
    fn paper_schedule_matches_four_post_root_rounds() {
        let rounds = paper_rounds();
        for (s, (rate, fold)) in rounds.iter().zip([(5, 3), (5, 4), (8, 4), (10, 5)]) {
            assert_eq!(s.regime, WhirRegime::Johnson);
            assert_eq!((s.log_inv_rate, s.folding), (rate, fold));
            assert_eq!(s.budget.max_grinding_bits, 50);
            assert_eq!(s.narrow.closing, rate == 10);
            if rate < 8 {
                assert_eq!(s.narrow, NarrowOptions::default());
            } else {
                assert!(
                    s.narrow.merge_claims
                        && s.narrow.forms
                        && s.narrow.joint_switch
                        && s.narrow.factored_bus
                        && s.narrow.half_rounds
                );
                assert_eq!(s.narrow.digest_bytes, 25);
            }
        }
        assert_eq!(rounds[0].narrow.round_folds, [0; 8]);
        assert_eq!(rounds[1].narrow.round_folds, [0; 8]);
        assert_eq!(rounds[2].narrow.round_folds, [5, 4, 4, 4, 0, 0, 0, 0]);
        assert_eq!(rounds[3].narrow.round_folds, [4, 4, 4, 4, 0, 0, 0, 0]);
        assert_eq!(rounds[3].narrow.kept_domains, 0);
    }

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
        let result = run_rounds(
            bundle,
            &vk,
            [1, 2].map(zkm_prover::binary::shrink_backend::cpu_narrow_schedule),
        )
        .unwrap();
        assert_eq!(result.public_values, fields.concat());
        assert!(result.tape.starts_with(b"ZTAP\x02\x00\x00\x00"));
        assert!(!result.bytes.is_empty());
    }
}
