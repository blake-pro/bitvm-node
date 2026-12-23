//! Watchtower STARK Taproot Witness Envelope, BIP141 `wtxid` SPV authentication,
//! and deterministic fallible STARK verification for `operator-guest` (Phase 0B / N5).

use bitcoin::hashes::Hash as _;
use bitcoin::opcodes::all::{OP_CHECKSIG, OP_ENDIF, OP_IF, OP_RETURN};
use bitcoin::script::{Builder, Instruction, PushBytesBuf};
use bitcoin::secp256k1::{Secp256k1, XOnlyPublicKey};
use bitcoin::taproot::{ControlBlock, LeafVersion, TaprootBuilder, TaprootSpendInfo};
use bitcoin::{Amount, Block, ScriptBuf, Transaction, TxOut};

use header_chain::{
    BitcoinMerkleTree, CircuitBlockHeader, CircuitTransaction, MMRGuest, MMRHost, SPV, WitnessSPV,
    WitnessSpvError,
};
use serde::{Deserialize, Serialize};
use zkm_verifier::StarkVerifier;

use crate::{
    GRAPH_ID_SIZE, PUBLIC_INPUTS_SIZE, WatchtowerPublicOutputs,
    check_watchtower_claim_against_operator, checked_challenge_init_transaction,
    checked_transaction_prevouts, decode_watchtower_public_outputs,
    validate_watchtower_challenge_indices, verify_taproot_leaf_schnorr_signature,
};

/// Magic prefix for Watchtower STARK v2 protocol headers and Taproot envelopes.
pub const WATCHTOWER_STARK_MAGIC: [u8; 4] = *b"GWT2";

/// BIP341 provably unspendable NUMS internal key (`H = lift_x(SHA256(G))`).
pub const BIP341_NUMS_XONLY_BYTES: [u8; 32] = [
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e,
    0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0,
];

/// Maximum single pushdata chunk allowed in Tapscript (BIP342 consensus rule).
pub const MAX_TAPSCRIPT_PUSH_BYTES: usize = 520;

/// Maximum Watchtower envelope payload accepted by `operator-guest` (512 KiB).
pub const MAX_WATCHTOWER_ENVELOPE_BYTES: usize = 512 * 1024;

/// Maximum number of inputs of a WatchtowerChallenge the `operator-guest` will examine.
///
/// The guest needs the full previous transaction of every input to check the connector
/// signature, so the Operator's evidence grows with the input count. The honest layout
/// uses three inputs (connector, envelope, one fee input). A Watchtower that publishes
/// a challenge with more inputs than this has it ignored, with no previous transactions
/// supplied, instead of making the Operator pay for them.
pub const MAX_WATCHTOWER_CHALLENGE_INPUTS: usize = 8;

/// Compact single-`OP_RETURN` header length (56 bytes <= 80B standard `OP_RETURN` limit):
/// `magic(4) || graph_id(16) || envelope_blake3(32) || envelope_input_index(2) || envelope_inputs(2)`.
pub const COMPACT_OP_RETURN_HEADER_LEN: usize = 4 + GRAPH_ID_SIZE + 32 + 2 + 2;

/// Watchtower challenge evidence submitted by the Operator to `operator-guest`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedWatchtowerStarkChallenge {
    pub node_index: u16,
    pub witness_spv: WitnessSPV,
    /// Each distinct previous transaction of the WatchtowerChallenge tx once, in the order
    /// its inputs first spend them (see `checked_transaction_prevouts`). Empty when the
    /// transaction has more than `MAX_WATCHTOWER_CHALLENGE_INPUTS` inputs.
    pub previous_transactions: Vec<Transaction>,
}

/// Compact commitment to the concatenated envelope payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchtowerStarkHeader {
    pub graph_id: [u8; GRAPH_ID_SIZE],
    pub envelope_input_index: u16,
    pub envelope_inputs: u16,
    pub payload_digest: [u8; 32],
}

/// Operator-side evidence / authentication error: proving MUST FAIL (prevents Operator censorship).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WatchtowerEvidenceError {
    InvalidChallengeIndices(String),
    MissingChallengeInitTx,
    ChallengeInitTxidMismatch,
    WitnessSpv(WitnessSpvError),
    ChallengeHeightExceedsHeaderChain { challenge_height: u32, header_height: u32 },
    MissingConnectorSpend,
    InvalidPreviousTransactions(&'static str),
    MissingConnectorPrevout,
    ConnectorPrevoutMismatch,
    InvalidWatchtowerSignature(String),
}

/// Reason a cryptographically authenticated on-chain challenge is deterministically ignored
/// (prevents malicious Watchtower DoS).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WatchtowerIgnoreReason {
    TooManyInputs,
    MissingOrMalformedHeader,
    InvalidEnvelopeInputRange,
    EnvelopeOverlapsConnector,
    EnvelopePrevoutNotP2tr,
    NotEnvelopeScriptPath,
    InvalidEnvelopeTaprootCommitment,
    MalformedEnvelopeScript,
    EnvelopeTooLarge,
    EnvelopeDigestMismatch,
    MalformedEnvelopeMetadata,
    InvalidProgramId,
    UnauthorizedProgramOrWrongGraph,
    InvalidStarkProof,
}

/// Result of verifying a single authenticated Watchtower challenge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WatchtowerChallengeVerdict {
    Ignored(WatchtowerIgnoreReason),
    Valid(WatchtowerPublicOutputs),
}

/// Result of verifying a full batch of Watchtower challenges against the Operator's chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WatchtowerBatchError {
    Evidence(WatchtowerEvidenceError),
    DefeatedByChallenge { node_index: u16, reason: &'static str },
}

/// Internal key for the single-leaf envelope output.
pub fn bip341_nums_xonly() -> XOnlyPublicKey {
    XOnlyPublicKey::from_slice(&BIP341_NUMS_XONLY_BYTES).expect("valid BIP341 NUMS x-only key")
}

/// Encode the compact 56-byte `OP_RETURN` Watchtower STARK header.
pub fn encode_compact_op_return_header(
    graph_id: &[u8; GRAPH_ID_SIZE],
    envelope_digest: &[u8; 32],
    envelope_input_index: u16,
    envelope_inputs: u16,
) -> [u8; COMPACT_OP_RETURN_HEADER_LEN] {
    let mut out = [0u8; COMPACT_OP_RETURN_HEADER_LEN];
    out[0..4].copy_from_slice(&WATCHTOWER_STARK_MAGIC);
    out[4..20].copy_from_slice(graph_id);
    out[20..52].copy_from_slice(envelope_digest);
    out[52..54].copy_from_slice(&envelope_input_index.to_le_bytes());
    out[54..56].copy_from_slice(&envelope_inputs.to_le_bytes());
    out
}

/// Encode the envelope payload used with the compact header.
pub fn encode_compact_envelope_payload(
    public_inputs: &[u8; PUBLIC_INPUTS_SIZE],
    vk_hash_packed: &[u8; 32],
    zkm_version: &str,
    stark_proof_bytes: &[u8],
) -> Vec<u8> {
    let ver_bytes = zkm_version.as_bytes();
    let ver_len = u16::try_from(ver_bytes.len()).expect("zkm_version fits in u16");
    let mut out =
        Vec::with_capacity(PUBLIC_INPUTS_SIZE + 32 + 2 + ver_bytes.len() + stark_proof_bytes.len());
    out.extend_from_slice(public_inputs);
    out.extend_from_slice(vk_hash_packed);
    out.extend_from_slice(&ver_len.to_le_bytes());
    out.extend_from_slice(ver_bytes);
    out.extend_from_slice(stark_proof_bytes);
    out
}

/// Build a single-output `OP_RETURN` `TxOut` for the compact 56-byte header.
pub fn build_compact_op_return_output(header: &[u8; COMPACT_OP_RETURN_HEADER_LEN]) -> TxOut {
    let push = PushBytesBuf::try_from(header.to_vec()).expect("56B fits in OP_RETURN");
    TxOut {
        value: Amount::ZERO,
        script_pubkey: Builder::new().push_opcode(OP_RETURN).push_slice(push).into_script(),
    }
}

/// Build the Taproot Witness Envelope Tapscript:
/// `OP_FALSE OP_IF <"GWT2"> <chunk_0> ... <chunk_n> OP_ENDIF <watchtower_xonly> OP_CHECKSIG`
pub fn build_envelope_tapscript(payload: &[u8], watchtower_xonly: &XOnlyPublicKey) -> ScriptBuf {
    let mut builder =
        Builder::new().push_int(0).push_opcode(OP_IF).push_slice(WATCHTOWER_STARK_MAGIC);
    for chunk in payload.chunks(MAX_TAPSCRIPT_PUSH_BYTES) {
        let push = PushBytesBuf::try_from(chunk.to_vec()).expect("chunk <= 520B");
        builder = builder.push_slice(push);
    }
    builder
        .push_opcode(OP_ENDIF)
        .push_x_only_key(watchtower_xonly)
        .push_opcode(OP_CHECKSIG)
        .into_script()
}

/// Construct the 1-leaf BIP341 NUMS Taproot spend info for a Watchtower Envelope Commit output.
pub fn build_envelope_taproot(envelope_script: &ScriptBuf) -> TaprootSpendInfo {
    let secp = Secp256k1::new();
    TaprootBuilder::new()
        .add_leaf(0, envelope_script.clone())
        .expect("valid single leaf")
        .finalize(&secp, bip341_nums_xonly())
        .expect("valid NUMS taproot tree")
}

/// Build both Merkle branches from the same unmodified, confirmed block.
pub fn build_witness_spv(
    transaction: &Transaction,
    height: u32,
    block: &Block,
    headers: &[CircuitBlockHeader],
) -> Result<WitnessSPV, &'static str> {
    let header = headers.get(height as usize).ok_or("missing header")?;
    if header.compute_block_hash() != block.block_hash().to_byte_array()
        || !block.check_merkle_root()
        || !block.check_witness_commitment()
    {
        return Err("block commitments do not match the authenticated header");
    }
    let coinbase = block.txdata.first().filter(|tx| tx.is_coinbase()).ok_or("missing coinbase")?;
    let nonce = &coinbase.input[0].witness;
    if nonce.len() != 1 {
        return Err("invalid coinbase witness");
    }
    let reserved = nonce[0].try_into().map_err(|_| "invalid witness reserved value")?;
    let index = block
        .txdata
        .iter()
        .position(|tx| tx == transaction)
        .filter(|i| *i > 0)
        .ok_or("missing challenge or mismatched witness")? as u32;
    let txids = BitcoinMerkleTree::new(
        block.txdata.iter().map(|tx| tx.compute_txid().to_byte_array()).collect(),
    );
    let wtxids = BitcoinMerkleTree::new(
        std::iter::once([0; 32])
            .chain(block.txdata.iter().skip(1).map(|tx| tx.compute_wtxid().to_byte_array()))
            .collect(),
    );
    let mut mmr = MMRHost::new();
    for h in headers {
        mmr.append(h.compute_block_hash());
    }
    let spv = SPV::new(
        CircuitTransaction(transaction.clone()),
        txids.generate_proof(index),
        header.clone(),
        mmr.generate_proof(height).1,
    );
    Ok(WitnessSPV::new(
        spv,
        CircuitTransaction(coinbase.clone()),
        txids.generate_proof(0),
        wtxids.generate_proof(index),
        reserved,
    ))
}

/// Extract and parse a Watchtower STARK v2 header from a Reveal transaction's outputs.
pub fn parse_watchtower_stark_header(tx: &Transaction) -> Option<WatchtowerStarkHeader> {
    let script = tx.output.first()?.script_pubkey.as_bytes();
    if script.len() != COMPACT_OP_RETURN_HEADER_LEN + 2
        || script[..2] != [OP_RETURN.to_u8(), COMPACT_OP_RETURN_HEADER_LEN as u8]
        || script[2..6] != WATCHTOWER_STARK_MAGIC
    {
        return None;
    }
    let raw = &script[2..];
    Some(WatchtowerStarkHeader {
        graph_id: raw[4..20].try_into().ok()?,
        payload_digest: raw[20..52].try_into().ok()?,
        envelope_input_index: u16::from_le_bytes([raw[52], raw[53]]),
        envelope_inputs: u16::from_le_bytes([raw[54], raw[55]]),
    })
}

/// Parse one Taproot Envelope script (`OP_FALSE OP_IF <"GWT2"> <chunks...> OP_ENDIF ...`) and
/// append its payload chunks into `out`, enforcing `MAX_WATCHTOWER_ENVELOPE_BYTES`.
fn parse_envelope_tapscript(
    script: &ScriptBuf,
    out: &mut Vec<u8>,
) -> Result<(), WatchtowerIgnoreReason> {
    let mut iter = script.instructions();
    // OP_FALSE encodes as empty push (`PushBytes(empty)`).
    match iter.next() {
        Some(Ok(Instruction::PushBytes(b))) if b.is_empty() => {}
        _ => return Err(WatchtowerIgnoreReason::MalformedEnvelopeScript),
    }
    match iter.next() {
        Some(Ok(Instruction::Op(op))) if op == OP_IF => {}
        _ => return Err(WatchtowerIgnoreReason::MalformedEnvelopeScript),
    }
    match iter.next() {
        Some(Ok(Instruction::PushBytes(magic))) if magic.as_bytes() == WATCHTOWER_STARK_MAGIC => {}
        _ => return Err(WatchtowerIgnoreReason::MalformedEnvelopeScript),
    }

    let start = out.len();
    let mut saw_endif = false;
    for item in iter.by_ref() {
        let instr = item.map_err(|_| WatchtowerIgnoreReason::MalformedEnvelopeScript)?;
        match instr {
            Instruction::PushBytes(chunk) => {
                if chunk.len() > MAX_TAPSCRIPT_PUSH_BYTES {
                    return Err(WatchtowerIgnoreReason::MalformedEnvelopeScript);
                }
                if out.len().saturating_add(chunk.len()) > MAX_WATCHTOWER_ENVELOPE_BYTES {
                    return Err(WatchtowerIgnoreReason::EnvelopeTooLarge);
                }
                out.extend_from_slice(chunk.as_bytes());
            }
            Instruction::Op(op) if op == OP_ENDIF => {
                saw_endif = true;
                break;
            }
            _ => return Err(WatchtowerIgnoreReason::MalformedEnvelopeScript),
        }
    }
    if !saw_endif
        || out.len() == start
        || !matches!(iter.next(), Some(Ok(Instruction::PushBytes(key))) if key.len() == 32)
        || !matches!(iter.next(), Some(Ok(Instruction::Op(OP_CHECKSIG))))
        || iter.next().is_some()
    {
        return Err(WatchtowerIgnoreReason::MalformedEnvelopeScript);
    }
    Ok(())
}

/// Extract and Taproot-authenticate the concatenated envelope payload across
/// `tx.input[start..start+count]`.
pub fn extract_authenticated_envelope_payload(
    tx: &Transaction,
    prev_outs: &[TxOut],
    connector_input_index: usize,
    envelope_input_index: u16,
    envelope_inputs: u16,
) -> Result<Vec<u8>, WatchtowerIgnoreReason> {
    let start = usize::from(envelope_input_index);
    let count = usize::from(envelope_inputs);
    if count == 0 {
        return Err(WatchtowerIgnoreReason::InvalidEnvelopeInputRange);
    }
    let end = start.checked_add(count).ok_or(WatchtowerIgnoreReason::InvalidEnvelopeInputRange)?;
    if end > tx.input.len() || end > prev_outs.len() {
        return Err(WatchtowerIgnoreReason::InvalidEnvelopeInputRange);
    }
    if connector_input_index >= start && connector_input_index < end {
        return Err(WatchtowerIgnoreReason::EnvelopeOverlapsConnector);
    }

    let secp = Secp256k1::verification_only();
    let mut payload = Vec::new();
    for (input, prev_out) in tx.input[start..end].iter().zip(&prev_outs[start..end]) {
        let prev_spk = prev_out.script_pubkey.as_bytes();
        if prev_spk.len() != 34 || prev_spk[0] != 0x51 || prev_spk[1] != 0x20 {
            return Err(WatchtowerIgnoreReason::EnvelopePrevoutNotP2tr);
        }
        let output_key = XOnlyPublicKey::from_slice(&prev_spk[2..])
            .map_err(|_| WatchtowerIgnoreReason::EnvelopePrevoutNotP2tr)?;

        let mut stack: Vec<&[u8]> = input.witness.iter().collect();
        if stack.len() >= 2 && stack.last().is_some_and(|item| item.first() == Some(&0x50)) {
            stack.pop();
        }
        // Key-path P2TR spend has 1 stack element (signature); script-path requires at least
        // [..., script, control_block]. Reject key-path or empty witnesses deterministically.
        if stack.len() < 2 {
            return Err(WatchtowerIgnoreReason::NotEnvelopeScriptPath);
        }
        let control_block_bytes = stack.pop().unwrap();
        let script_bytes = stack.pop().unwrap();
        let control_block = ControlBlock::decode(control_block_bytes)
            .map_err(|_| WatchtowerIgnoreReason::InvalidEnvelopeTaprootCommitment)?;
        if control_block.leaf_version != LeafVersion::TapScript
            || control_block.internal_key != bip341_nums_xonly()
            || !control_block.merkle_branch.is_empty()
        {
            return Err(WatchtowerIgnoreReason::InvalidEnvelopeTaprootCommitment);
        }
        let script = ScriptBuf::from_bytes(script_bytes.to_vec());
        if !control_block.verify_taproot_commitment(&secp, output_key, &script) {
            return Err(WatchtowerIgnoreReason::InvalidEnvelopeTaprootCommitment);
        }

        parse_envelope_tapscript(&script, &mut payload)?;
    }

    Ok(payload)
}

/// Verify a single Watchtower STARK challenge with strict separation between:
/// - `Err(WatchtowerEvidenceError)`: Operator evidence/authentication failure (MUST reject proving)
/// - `Ok(WatchtowerChallengeVerdict::Ignored(_))`: Authenticated on-chain tx with invalid/missing
///   challenge payload or STARK proof (deterministically ignored to prevent Watchtower DoS)
/// - `Ok(WatchtowerChallengeVerdict::Valid(outputs))`: Authenticated valid challenge.
#[allow(clippy::too_many_arguments)]
pub fn verify_watchtower_stark_challenge(
    challenge: &IndexedWatchtowerStarkChallenge,
    mmr_guest: &MMRGuest,
    header_block_height: u32,
    watchtower_challenge_init_txid: [u8; 32],
    watchtower_challenge_init_txn: Option<&Transaction>,
    graph_watchtower_xonly_public_keys: &[[u8; 32]],
    graph_id: [u8; GRAPH_ID_SIZE],
    authorized_watchtower_program_id: verifier::ProgramId,
) -> Result<WatchtowerChallengeVerdict, WatchtowerEvidenceError> {
    let i = usize::from(challenge.node_index);
    if i >= graph_watchtower_xonly_public_keys.len() {
        return Err(WatchtowerEvidenceError::InvalidChallengeIndices(format!(
            "watchtower challenge index {i} out of bounds"
        )));
    }

    // Step 1: BIP141 wtxid SPV — authenticates both txid AND exact witness bytes on chain.
    let challenge_height =
        challenge.witness_spv.verify(mmr_guest).map_err(WatchtowerEvidenceError::WitnessSpv)?;
    if challenge_height > header_block_height {
        return Err(WatchtowerEvidenceError::ChallengeHeightExceedsHeaderChain {
            challenge_height,
            header_height: header_block_height,
        });
    }

    // Step 2: Authenticate connector outpoint, prevouts, and Watchtower Schnorr signature.
    let tx = &challenge.witness_spv.spv.transaction.0;
    let expected_vout = u32::from(challenge.node_index) * 2;
    let expected_outpoint = bitcoin::OutPoint {
        txid: bitcoin::Txid::from_byte_array(watchtower_challenge_init_txid),
        vout: expected_vout,
    };
    let connector_input_index = tx
        .input
        .iter()
        .position(|input| input.previous_output == expected_outpoint)
        .ok_or(WatchtowerEvidenceError::MissingConnectorSpend)?;
    // The transaction is authenticated by wtxid and spends the Watchtower's connector. The
    // Watchtower signs that input with SIGHASH_ALL, which fixes the input list, so the
    // input count is the Watchtower's own choice and nobody else can raise it. Ignore an
    // oversized transaction before asking for any previous transaction: that evidence
    // would otherwise be the Operator's cost.
    if tx.input.len() > MAX_WATCHTOWER_CHALLENGE_INPUTS {
        if !challenge.previous_transactions.is_empty() {
            return Err(WatchtowerEvidenceError::InvalidPreviousTransactions(
                "previous transactions supplied for an oversized challenge",
            ));
        }
        return Ok(WatchtowerChallengeVerdict::Ignored(WatchtowerIgnoreReason::TooManyInputs));
    }
    let prev_outs = checked_transaction_prevouts(tx, &challenge.previous_transactions)
        .map_err(WatchtowerEvidenceError::InvalidPreviousTransactions)?;

    let init_tx =
        watchtower_challenge_init_txn.ok_or(WatchtowerEvidenceError::MissingChallengeInitTx)?;
    let prev_out = init_tx
        .output
        .get(expected_vout as usize)
        .ok_or(WatchtowerEvidenceError::MissingConnectorPrevout)?;
    if &prev_outs[connector_input_index] != prev_out {
        return Err(WatchtowerEvidenceError::ConnectorPrevoutMismatch);
    }

    let xonly = XOnlyPublicKey::from_slice(&graph_watchtower_xonly_public_keys[i])
        .map_err(|e| WatchtowerEvidenceError::InvalidWatchtowerSignature(e.to_string()))?;
    let connector_script =
        Builder::new().push_x_only_key(&xonly).push_opcode(OP_CHECKSIG).into_script();
    verify_taproot_leaf_schnorr_signature(
        &connector_script,
        tx,
        connector_input_index,
        &prev_outs,
        &xonly,
    )
    .map_err(|e| WatchtowerEvidenceError::InvalidWatchtowerSignature(e.to_string()))?;

    // === Everything below operates on wtxid-authenticated on-chain transaction data. ===
    // Any malformed payload, missing envelope, key-path input, or invalid STARK proof is
    // deterministically ignored rather than aborting Operator proving.

    let Some(header) = parse_watchtower_stark_header(tx) else {
        return Ok(WatchtowerChallengeVerdict::Ignored(
            WatchtowerIgnoreReason::MissingOrMalformedHeader,
        ));
    };

    let payload = match extract_authenticated_envelope_payload(
        tx,
        &prev_outs,
        connector_input_index,
        header.envelope_input_index,
        header.envelope_inputs,
    ) {
        Ok(bytes) => bytes,
        Err(reason) => return Ok(WatchtowerChallengeVerdict::Ignored(reason)),
    };

    if *blake3::hash(&payload).as_bytes() != header.payload_digest {
        return Ok(WatchtowerChallengeVerdict::Ignored(
            WatchtowerIgnoreReason::EnvelopeDigestMismatch,
        ));
    }

    let (public_inputs, vk_hash_packed, zkm_version, stark_proof_bytes): (
        [u8; PUBLIC_INPUTS_SIZE],
        [u8; 32],
        String,
        &[u8],
    ) = {
        let min_meta = PUBLIC_INPUTS_SIZE + 32 + 2;
        if payload.len() < min_meta {
            return Ok(WatchtowerChallengeVerdict::Ignored(
                WatchtowerIgnoreReason::MalformedEnvelopeMetadata,
            ));
        }
        let mut public_inputs = [0u8; PUBLIC_INPUTS_SIZE];
        public_inputs.copy_from_slice(&payload[..PUBLIC_INPUTS_SIZE]);
        let mut vk_hash_packed = [0u8; 32];
        vk_hash_packed.copy_from_slice(&payload[PUBLIC_INPUTS_SIZE..PUBLIC_INPUTS_SIZE + 32]);
        let ver_len = u16::from_le_bytes([
            payload[PUBLIC_INPUTS_SIZE + 32],
            payload[PUBLIC_INPUTS_SIZE + 33],
        ]) as usize;
        let ver_end = match min_meta.checked_add(ver_len) {
            Some(end) if ver_len > 0 && end <= payload.len() => end,
            _ => {
                return Ok(WatchtowerChallengeVerdict::Ignored(
                    WatchtowerIgnoreReason::MalformedEnvelopeMetadata,
                ));
            }
        };
        let Ok(zkm_version) = String::from_utf8(payload[min_meta..ver_end].to_vec()) else {
            return Ok(WatchtowerChallengeVerdict::Ignored(
                WatchtowerIgnoreReason::MalformedEnvelopeMetadata,
            ));
        };
        (public_inputs, vk_hash_packed, zkm_version, &payload[ver_end..])
    };

    let Ok(outputs) = decode_watchtower_public_outputs(&public_inputs) else {
        return Ok(WatchtowerChallengeVerdict::Ignored(
            WatchtowerIgnoreReason::MalformedEnvelopeMetadata,
        ));
    };

    let vk_hash_str = format!("0x{}", hex::encode(vk_hash_packed));
    let Ok(program_id) = verifier::program_id(vk_hash_str.as_bytes(), &zkm_version) else {
        return Ok(WatchtowerChallengeVerdict::Ignored(WatchtowerIgnoreReason::InvalidProgramId));
    };
    if program_id != authorized_watchtower_program_id || header.graph_id != graph_id {
        return Ok(WatchtowerChallengeVerdict::Ignored(
            WatchtowerIgnoreReason::UnauthorizedProgramOrWrongGraph,
        ));
    }

    if StarkVerifier::verify_blake3_lightweight_with_packed_vk_hash(
        stark_proof_bytes,
        &public_inputs,
        &vk_hash_packed,
    )
    .is_err()
    {
        return Ok(WatchtowerChallengeVerdict::Ignored(WatchtowerIgnoreReason::InvalidStarkProof));
    }

    Ok(WatchtowerChallengeVerdict::Valid(outputs))
}

/// Verify a batch of Watchtower STARK challenges against the Operator's chain state.
/// Returns the per-challenge verdicts when no challenge has missing/invalid Operator evidence
/// and no valid challenge defeats the Operator.
#[allow(clippy::too_many_arguments)]
pub fn verify_watchtower_stark_challenges(
    included_watchtowers_bits: &[bool; 256],
    challenges: &[IndexedWatchtowerStarkChallenge],
    mmr_guest: &MMRGuest,
    header_block_height: u32,
    watchtower_challenge_init_txid: [u8; 32],
    watchtower_challenge_init_txn: Option<&Transaction>,
    graph_watchtower_xonly_public_keys: &[[u8; 32]],
    graph_id: [u8; GRAPH_ID_SIZE],
    authorized_watchtower_program_id: verifier::ProgramId,
    operator_genesis: [u8; 32],
    operator_total_work: [u8; 32],
    operator_consensus_height: u32,
) -> Result<Vec<WatchtowerChallengeVerdict>, WatchtowerBatchError> {
    let indices: Vec<u16> = challenges.iter().map(|c| c.node_index).collect();
    validate_watchtower_challenge_indices(
        included_watchtowers_bits,
        graph_watchtower_xonly_public_keys.len(),
        &indices,
    )
    .map_err(|e| {
        WatchtowerBatchError::Evidence(WatchtowerEvidenceError::InvalidChallengeIndices(e))
    })?;

    if let Some(tx) = watchtower_challenge_init_txn {
        if tx.compute_txid().to_byte_array() != watchtower_challenge_init_txid {
            return Err(WatchtowerBatchError::Evidence(
                WatchtowerEvidenceError::ChallengeInitTxidMismatch,
            ));
        }
    } else if !challenges.is_empty() {
        return Err(WatchtowerBatchError::Evidence(
            WatchtowerEvidenceError::MissingChallengeInitTx,
        ));
    }
    let init_tx = checked_challenge_init_transaction(
        watchtower_challenge_init_txid,
        watchtower_challenge_init_txn,
        !challenges.is_empty(),
    );

    let mut verdicts = Vec::with_capacity(challenges.len());
    for challenge in challenges {
        let verdict = verify_watchtower_stark_challenge(
            challenge,
            mmr_guest,
            header_block_height,
            watchtower_challenge_init_txid,
            init_tx,
            graph_watchtower_xonly_public_keys,
            graph_id,
            authorized_watchtower_program_id,
        )
        .map_err(WatchtowerBatchError::Evidence)?;

        if let WatchtowerChallengeVerdict::Valid(ref claim) = verdict {
            check_watchtower_claim_against_operator(
                claim,
                operator_genesis,
                operator_total_work,
                operator_consensus_height,
            )
            .map_err(|reason| WatchtowerBatchError::DefeatedByChallenge {
                node_index: challenge.node_index,
                reason,
            })?;
        }
        verdicts.push(verdict);
    }

    Ok(verdicts)
}
