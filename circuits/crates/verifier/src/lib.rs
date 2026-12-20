use sha2::{Digest, Sha256};
use zkm_verifier::decode_zkm_vkey_hash;

pub type ProgramId = [u8; 32];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProgramType {
    Header = 1,
    State = 2,
}

fn tagged_hash(tag: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(tag);
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// Derives the v2 ID from the application key's canonical Ziren bytes32 string and circuit version.
pub fn program_id(vk_hash: &[u8], version: &str) -> Result<ProgramId, String> {
    stark_identity(vk_hash, version).map(|(id, _)| id)
}

/// Decode the application key once for both the program ID and the deferred verification syscall.
fn stark_identity(vk_hash: &[u8], version: &str) -> Result<(ProgramId, [u32; 8]), String> {
    if version != "v2.2.0" {
        return Err("unsupported STARK circuit version".into());
    }
    if vk_hash.len() != 66
        || !vk_hash.starts_with(b"0x")
        || vk_hash.iter().any(u8::is_ascii_uppercase)
    {
        return Err("expected canonical Ziren bytes32".into());
    }
    let encoded = std::str::from_utf8(vk_hash).map_err(|e| e.to_string())?;
    let packed = decode_zkm_vkey_hash(encoded).map_err(|e| format!("{e:?}"))?;
    let words = unpack_vk_hash(packed)?;
    let len = u16::try_from(version.len()).map_err(|e| e.to_string())?.to_be_bytes();
    let id = tagged_hash(b"bitvm/program-id/v2", &[&packed, &len, version.as_bytes()]);
    Ok((id, words))
}

pub fn initial_history(program_type: ProgramType) -> [u8; 32] {
    tagged_hash(b"bitvm/vk-history-seed/v1", &[&[program_type as u8]])
}

pub fn next_history(
    program_type: ProgramType,
    previous_history: [u8; 32],
    previous_program_id: ProgramId,
    current_program_id: ProgramId,
) -> [u8; 32] {
    if previous_program_id == current_program_id {
        previous_history
    } else {
        tagged_hash(
            b"bitvm/vk-history-step/v1",
            &[&[program_type as u8], &previous_history, &previous_program_id],
        )
    }
}

pub fn finalize_history(
    program_type: ProgramType,
    history: [u8; 32],
    current_program_id: ProgramId,
) -> [u8; 32] {
    tagged_hash(
        b"bitvm/vk-history-final/v1",
        &[&[program_type as u8], &history, &current_program_id],
    )
}

pub fn program_history_root(header_history: [u8; 32], state_history: [u8; 32]) -> [u8; 32] {
    tagged_hash(b"bitvm/program-history/v1", &[&header_history, &state_history])
}

/// Extends a circuit checkpoint with the authenticated predecessor output at an upgrade.
pub fn proof_checkpoint(
    program_type: ProgramType,
    previous_checkpoint: [u8; 32],
    previous_program_id: ProgramId,
    current_program_id: ProgramId,
    previous_public_values: &[u8],
) -> [u8; 32] {
    let public_values_hash: [u8; 32] = Sha256::digest(previous_public_values).into();
    tagged_hash(
        b"bitvm/proof-upgrade/v1",
        &[
            &[program_type as u8],
            &previous_checkpoint,
            &previous_program_id,
            &current_program_id,
            &public_values_hash,
        ],
    )
}

/// Combines the Header and State upgrade checkpoints committed by the Publisher.
pub fn proof_checkpoint_root(header_checkpoint: [u8; 32], state_checkpoint: [u8; 32]) -> [u8; 32] {
    tagged_hash(b"bitvm/proof-checkpoint-root/v1", &[&header_checkpoint, &state_checkpoint])
}

/// Consume the next deferred proof in guest verification order. Inline proofs are forbidden.
pub fn verify_chain_proof(
    proof: &[u8],
    public_values: &[u8],
    vk_hash: &[u8],
    version: &str,
) -> Result<ProgramId, String> {
    if !proof.is_empty() {
        return Err("expected a deferred chain proof".into());
    }
    let (id, vk_words) = stark_identity(vk_hash, version)?;
    let digest = *blake3::hash(public_values).as_bytes();
    #[cfg(target_os = "zkvm")]
    {
        zkm_zkvm::lib::verify::verify_zkm_proof(&vk_words, &digest);
        Ok(id)
    }
    #[cfg(not(target_os = "zkvm"))]
    {
        let _ = (id, vk_words, digest);
        Err("deferred chain proofs require a Ziren guest".into())
    }
}

/// Reverses Ziren's BN254 encoding of eight 31-bit KoalaBear digest words.
fn unpack_vk_hash(packed: [u8; 32]) -> Result<[u32; 8], String> {
    if packed[0] != 0 {
        return Err("non-canonical compressed proof VK hash".into());
    }
    let mut words = [0u32; 8];
    for (i, word) in words.iter_mut().enumerate() {
        let start = i * 31;
        for bit in start..start + 31 {
            *word = (*word << 1) | u32::from((packed[1 + bit / 8] >> (7 - bit % 8)) & 1);
        }
        if *word >= 0x7f00_0001 {
            return Err("non-canonical KoalaBear VK digest word".into());
        }
    }
    Ok(words)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_ziren_version_is_an_error() {
        assert!(program_id(b"0x00", "v0.0.0-unknown").is_err());
        assert!(verify_chain_proof(&[0; 260], &[], b"0x00", "v0.0.0-unknown").is_err());
    }

    #[test]
    fn unpacks_vk_digest_words_in_ziren_order() {
        let mut packed = [0; 32];
        packed[4] = 2;
        packed[31] = 3;
        assert_eq!(unpack_vk_hash(packed).unwrap(), [1, 0, 0, 0, 0, 0, 0, 3]);
        packed[0] = 1;
        assert!(unpack_vk_hash(packed).is_err());
    }

    #[test]
    fn program_history_root_binds_header_then_state() {
        assert_eq!(
            program_history_root([1; 32], [2; 32]),
            [
                0x50, 0x25, 0x7c, 0x01, 0xae, 0x8d, 0x1e, 0x79, 0x07, 0x4f, 0x76, 0xf6, 0x21, 0xfd,
                0x4f, 0x0c, 0x63, 0x24, 0xc0, 0x71, 0xd2, 0x79, 0x92, 0xce, 0xc7, 0xc9, 0x31, 0x4d,
                0x7c, 0xf1, 0xe3, 0xe7,
            ]
        );
    }

    #[test]
    fn proof_checkpoint_binds_predecessor_and_upgrade_ids() {
        let checkpoint =
            proof_checkpoint(ProgramType::Header, [1; 32], [2; 32], [3; 32], b"public values");
        assert_ne!(
            checkpoint,
            proof_checkpoint(ProgramType::Header, [1; 32], [2; 32], [4; 32], b"public values",)
        );
        assert_ne!(
            checkpoint,
            proof_checkpoint(
                ProgramType::Header,
                [1; 32],
                [2; 32],
                [3; 32],
                b"other public values",
            )
        );
    }
}
