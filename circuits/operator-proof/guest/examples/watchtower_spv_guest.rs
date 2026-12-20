#![no_main]
zkm_zkvm::entrypoint!(main);

use bitcoin::Transaction;
use bitcoin_light_client_circuit::{
    verify_watchtower_stark_challenges, IndexedWatchtowerStarkChallenge, WatchtowerBatchError,
    WatchtowerChallengeVerdict, GRAPH_ID_SIZE,
};
use header_chain::MMRGuest;

pub fn main() {
    let included_bits: Vec<bool> = zkm_zkvm::io::read();
    let challenges: Vec<IndexedWatchtowerStarkChallenge> = zkm_zkvm::io::read();
    let mmr_guest: MMRGuest = zkm_zkvm::io::read();
    let header_block_height: u32 = zkm_zkvm::io::read();
    let init_txid: [u8; 32] = zkm_zkvm::io::read();
    let init_txn: Option<Transaction> = zkm_zkvm::io::read();
    let graph_watchtower_xonly_public_keys: Vec<[u8; 32]> = zkm_zkvm::io::read();
    let graph_id: [u8; GRAPH_ID_SIZE] = zkm_zkvm::io::read();
    let authorized_watchtower_program_id: [u8; 32] = zkm_zkvm::io::read();
    let operator_genesis: [u8; 32] = zkm_zkvm::io::read();
    let operator_total_work: [u8; 32] = zkm_zkvm::io::read();
    let operator_consensus_height: u32 = zkm_zkvm::io::read();

    let bits: [bool; 256] = included_bits.try_into().expect("256 bits");
    let outcome = verify_watchtower_stark_challenges(
        &bits,
        &challenges,
        &mmr_guest,
        header_block_height,
        init_txid,
        init_txn.as_ref(),
        &graph_watchtower_xonly_public_keys,
        graph_id,
        authorized_watchtower_program_id,
        operator_genesis,
        operator_total_work,
        operator_consensus_height,
    );

    // Commit a compact summary (status_code, valid_count, ignored_count):
    // 0 = Ok, 1 = EvidenceError, 2 = DefeatedByChallenge
    let summary: (u8, u32, u32) = match outcome {
        Ok(verdicts) => {
            let valid = verdicts
                .iter()
                .filter(|v| matches!(v, WatchtowerChallengeVerdict::Valid(_)))
                .count() as u32;
            let ignored = verdicts.len() as u32 - valid;
            (0, valid, ignored)
        }
        Err(WatchtowerBatchError::Evidence(_)) => (1, 0, 0),
        Err(WatchtowerBatchError::DefeatedByChallenge { .. }) => (2, 0, 0),
    };
    zkm_zkvm::io::commit(&summary);
}
