use crate::{
    assert_scripts::{LabelHash, OperatorCommitPubinPublicKey},
    wots::{Wots, Wots96},
};
use bitvm::{bigint::U256, hash::blake3::blake3_compute_script_with_limb, treepp::*};

pub const GUEST_PUBIN_NUM: usize = 3;
pub const GUEST_PUBIN_BLOCKHASH_INDEX: usize = 0;
pub const GUEST_PUBIN_CONSTANT_INDEX: usize = 1;
pub const GUEST_PUBIN_INCLUDED_MAP_INDEX: usize = 2;

pub fn verify_constant_pubin_segment_dup(
    segment_index: usize,
    constant_value: &[u8; 32],
) -> Script {
    script! {
        { copy_guest_pubin_segment_to_top(segment_index) }
        { verify_constant_pubin_script_inner(constant_value) }
    }
}

pub fn verify_constant_pubin_script_inner(constant_value: &[u8; 32]) -> Script {
    script! {
        { 1 }
        for byte in *constant_value {
            OP_SWAP
            { byte }
            OP_NUMEQUAL
            OP_BOOLAND
        }
    }
}

pub fn verify_hashlock_pubin_segment_dup(segment_index: usize, hashes: &[LabelHash]) -> Script {
    let preimage_roll_depths = hashlock_preimage_roll_depths(hashes.len());
    script! {
        for depth in preimage_roll_depths {
            { depth } OP_ROLL OP_TOALTSTACK
        }
        { copy_guest_pubin_segment_to_top(segment_index) }
        { verify_hashlock_pubin_script_inner(hashes) }
    }
}

fn hashlock_preimage_roll_depths(hash_count: usize) -> Vec<usize> {
    let mut consume_order = Vec::with_capacity(hash_count);
    for chunk_start in (0..hash_count).step_by(8) {
        let chunk_end = (chunk_start + 8).min(hash_count);
        for index in (chunk_start..chunk_end).rev() {
            consume_order.push(index);
        }
    }

    let mut remaining: Vec<usize> = (0..hash_count).collect();
    consume_order
        .into_iter()
        .rev()
        .map(|target| {
            let position = remaining
                .iter()
                .position(|index| *index == target)
                .expect("target preimage index must exist");
            let depth = Wots96::MSG_BYTE_LEN as usize + remaining.len() - 1 - position;
            remaining.remove(position);
            depth
        })
        .collect()
}

fn verify_hashlock_pubin_script_inner(hashes: &[LabelHash]) -> Script {
    fn chunk_count(len: usize, chunk_size: usize) -> usize {
        len.div_ceil(chunk_size)
    }

    script! {
        { 1 }
        for chunk in hashes.chunks(8) {
            OP_SWAP
            for i in (1..8).rev() {
                if i >= chunk.len() {
                    { 1 << i } OP_2DUP
                    OP_GREATERTHANOREQUAL
                    OP_IF
                        OP_SUB
                    OP_ELSE
                        OP_DROP
                    OP_ENDIF
                } else {
                    { 1 << i } OP_2DUP
                    OP_GREATERTHANOREQUAL
                    OP_IF
                        OP_SUB OP_FROMALTSTACK OP_DROP
                    OP_ELSE
                        OP_DROP
                        OP_SWAP
                        OP_FROMALTSTACK
                        OP_HASH160
                        { chunk[i].to_vec() }
                        OP_EQUAL
                        OP_NOT
                        OP_BOOLAND
                        OP_SWAP
                    OP_ENDIF
                }
            }
            OP_IF
                OP_FROMALTSTACK OP_DROP
            OP_ELSE
                OP_FROMALTSTACK
                OP_HASH160
                { chunk[0].to_vec() }
                OP_EQUAL
                OP_NOT
                OP_BOOLAND
            OP_ENDIF
        }
        for _ in 0..(32 - chunk_count(hashes.len(), 8)) {
            OP_NIP
        }
    }
}

fn copy_guest_pubin_segment_to_top(segment_index: usize) -> Script {
    script! {
        for i in 0..32 {
            { segment_index * 32 + i } OP_PICK
            OP_TOALTSTACK
        }
        for _ in 0..32 {
            OP_FROMALTSTACK
        }
    }
}

fn generate_guest_pubin_blake3_input() -> Script {
    script! {
        // Build the four U256s in reverse final-stack order on the alt stack.
        // The witness has byte 0 at the top. Roll block0.part1 out first, then
        // consume block0.part0 and block1.part0 from the top of the main stack.
        // Restoring the four U256s leaves the BLAKE3 format required by the
        // helper: block1.p0 | block1.p1 | block0.p0 | block0.p1 (top).

        // block 0, part 1.
        for word_index in 0..8 {
            for _ in 0..4 {
                { 32 + 4 * word_index + 3 } OP_ROLL
            }
        }
        { bytes32_to_u4() }
        for _ in 0..64 {
            OP_TOALTSTACK
        }

        // block 0, part 0.
        for word_index in 0..8 {
            for _ in 0..4 {
                { 4 * word_index + 3 } OP_ROLL
            }
        }
        { bytes32_to_u4() }
        for _ in 0..64 {
            OP_TOALTSTACK
        }

        // block 1, part 1: zero padding in compact nibble form.
        for _ in 0..32 {
            OP_0 OP_0
        }
        for _ in 0..64 {
            OP_TOALTSTACK
        }

        // block 1, part 0.
        for word_index in 0..8 {
            for _ in 0..4 {
                { 4 * word_index + 3 } OP_ROLL
            }
        }
        { bytes32_to_u4() }
        for _ in 0..64 {
            OP_TOALTSTACK
        }

        for _ in 0..4 * 64 {
            OP_FROMALTSTACK
        }
    }
}

fn roll(d: usize) -> Script {
    match d {
        0 => script! {},
        1 => script! { OP_SWAP },
        2 => script! { OP_ROT },
        _ => script! { { d } OP_ROLL },
    }
}

fn bytes32_to_u4() -> Script {
    script! {
        { U256::transform_limbsize(8, 4) }
    }
}

fn lift_and_reverse_bytes_u4(depth: usize, num_bytes: usize) -> Script {
    script! {
        for i in 0..num_bytes {
            { roll(depth + 2 * i + 1) }
            { roll(depth + 2 * i + 1) }
        }
    }
}

fn reverse_bytes_u4(num_bytes: usize) -> Script {
    lift_and_reverse_bytes_u4(0, num_bytes)
}

fn zip_nibbles_bytes32() -> Script {
    script! {
        { U256::transform_limbsize(4, 8) }
    }
}

pub const PUBIN_WOTS_TRANSLATION_CHUNKS: usize = 11;
pub const WOTS_TRANSLATION_CHAINS: usize = 10;
pub const WOTS_TRANSLATION_K: usize = 7;
pub const WOTS_TRANSLATION_W_MAX: usize = 56;
pub type WotsTranslationNode = [u8; 20];
pub type WotsTranslationChunkPubkey = [WotsTranslationNode; WOTS_TRANSLATION_CHAINS];

/// Hash all 96 guest bytes without the legacy field mask.
fn generate_guest_pubin_full_blake3_commitment() -> Script {
    script! {
        { generate_guest_pubin_blake3_input() }
        { blake3_compute_script_with_limb(GUEST_PUBIN_NUM * 32, 4) }
        { reverse_bytes_u4(32) }
    }
}

/// Check the digit before OP_PICK can reach unrelated ACK or WOTS data.
fn verify_wots_translation_chain_checked(end: &WotsTranslationNode) -> Script {
    let w = WOTS_TRANSLATION_K + 1;
    script! {
        OP_DUP OP_0 OP_8 OP_WITHIN OP_VERIFY
        OP_DUP OP_TOALTSTACK
        OP_SWAP
        for _ in 0..WOTS_TRANSLATION_K {
            OP_DUP OP_HASH160
        }
        { w as u32 } OP_ROLL OP_PICK
        { end.to_vec() } OP_EQUALVERIFY
        for _ in 0..(w / 2) {
            OP_2DROP
        }
    }
}

/// Pack eight little-endian digits and require zero padding in the final chunk.
fn verify_wots_translation_chunk_to_bytes(
    ends: &WotsTranslationChunkPubkey,
    keep_third_byte: bool,
) -> Script {
    script! {
        for end in ends {
            { verify_wots_translation_chain_checked(end) }
        }

        OP_FROMALTSTACK OP_FROMALTSTACK
        OP_DUP OP_ADD OP_DUP OP_ADD OP_DUP OP_ADD OP_ADD

        OP_FROMALTSTACK
        OP_DUP OP_ROT OP_ADD OP_SWAP // stack = acc' | d7
        OP_FROMALTSTACK
        OP_DUP { 3 } OP_ROLL OP_ADD // stack = d7 | d6 | acc''
        OP_ROT OP_ROT // stack = acc'' | d7 | d6
        OP_SWAP OP_DUP OP_ADD OP_DUP OP_ADD OP_DUP OP_ADD OP_ADD
        OP_DUP OP_ADD OP_DUP OP_ADD // stack = acc'' | b2_hi (top)

        OP_FROMALTSTACK // stack = acc | b2_hi | d5
        OP_DUP { 3 } OP_ROLL OP_ADD // stack = b2_hi | d5 | acc'
        OP_ROT OP_ROT // stack = acc' | b2_hi | d5
        { 0 } OP_SWAP // stack = acc | b2_hi | c5=0 | rem=d5
        OP_DUP { 4 } OP_GREATERTHANOREQUAL OP_IF
            { 4 } OP_SUB OP_SWAP { 2 } OP_ADD OP_SWAP
        OP_ENDIF
        OP_DUP { 2 } OP_GREATERTHANOREQUAL OP_IF
            { 2 } OP_SUB OP_SWAP { 1 } OP_ADD OP_SWAP
        OP_ENDIF
        OP_SWAP OP_ROT OP_ADD // stack = acc | d5_bit0 | b2 (top)
        OP_ROT // stack = d5_bit0 | b2 | acc
        OP_ROT // stack = b2 | acc | d5_bit0 (top)

        OP_DUP OP_ADD OP_DUP OP_ADD OP_DUP OP_ADD // stack = b2 | acc | 8*d5_bit0
        OP_FROMALTSTACK // stack = b2 | acc | 8*d5_bit0 | d4
        OP_DUP { 3 } OP_ROLL OP_ADD // stack = b2 | 8*d5_bit0 | d4 | acc'
        OP_ROT OP_ROT // stack = b2 | acc' | 8*d5_bit0 | d4
        OP_ADD // stack = b2 | acc' | (8*d5_bit0 + d4)
        OP_DUP OP_ADD OP_DUP OP_ADD OP_DUP OP_ADD // stack = b2 | acc' | (64*d5_bit0 + 8*d4)
        OP_FROMALTSTACK // stack = b2 | acc' | (64*d5_bit0 + 8*d4) | d3
        OP_DUP { 3 } OP_ROLL OP_ADD // stack = b2 | (64*d5_bit0 + 8*d4) | d3 | acc''
        OP_ROT OP_ROT // stack = b2 | acc'' | (64*d5_bit0 + 8*d4) | d3
        OP_ADD OP_DUP OP_ADD // stack = b2 | acc'' | b1_hi (top)

        OP_FROMALTSTACK // stack = b2 | acc | b1_hi | d2
        OP_DUP { 3 } OP_ROLL OP_ADD // stack = b2 | b1_hi | d2 | acc'
        OP_ROT OP_ROT // stack = b2 | acc' | b1_hi | d2
        OP_DUP { 4 } OP_GREATERTHANOREQUAL OP_IF
            { 4 } OP_SUB { 1 }
        OP_ELSE
            { 0 }
        OP_ENDIF
        OP_ROT OP_ADD // stack = b2 | acc' | d2_lo2 | b1 (top)
        OP_ROT // stack = b2 | d2_lo2 | b1 | acc'
        OP_ROT // stack = b2 | b1 | acc' | d2_lo2 (top)

        OP_DUP OP_ADD OP_DUP OP_ADD OP_DUP OP_ADD // 8*d2_lo2
        OP_FROMALTSTACK // stack = b2 | b1 | acc | 8*d2_lo2 | d1
        OP_DUP { 3 } OP_ROLL OP_ADD // stack = b2 | b1 | 8*d2_lo2 | d1 | acc'
        OP_ROT OP_ROT // stack = b2 | b1 | acc' | 8*d2_lo2 | d1
        OP_ADD OP_DUP OP_ADD OP_DUP OP_ADD OP_DUP OP_ADD // 64*d2_lo2 + 8*d1
        OP_FROMALTSTACK // stack = b2 | b1 | acc' | (64*d2_lo2 + 8*d1) | d0
        OP_DUP { 3 } OP_ROLL OP_ADD // stack = b2 | b1 | (64*d2_lo2 + 8*d1) | d0 | acc_final
        { WOTS_TRANSLATION_W_MAX as u32 } OP_EQUALVERIFY
        OP_ADD // stack = b2 | b1 | b0 (top)

        if !keep_third_byte {
            OP_ROT OP_0 OP_EQUALVERIFY
        }
    }
}

/// Accept a signed digest mismatch, wrong graph constant or a proven ACK omission.
pub fn stark_public_input_mismatch(
    guest_pubin_wots_pubkey: &OperatorCommitPubinPublicKey,
    reveal0_pubin_chunks: &[WotsTranslationChunkPubkey; PUBIN_WOTS_TRANSLATION_CHUNKS],
    constant_value: &[u8; 32],
    hashes: &[LabelHash],
) -> Script {
    let chunk_scripts: Vec<Script> = reveal0_pubin_chunks
        .iter()
        .enumerate()
        .map(|(idx, chunk_pk)| {
            let keep_third = idx + 1 < PUBIN_WOTS_TRANSLATION_CHUNKS;
            script! {
                { verify_wots_translation_chunk_to_bytes(chunk_pk, keep_third) }
                OP_TOALTSTACK // b0
                OP_TOALTSTACK // b1
                if keep_third {
                    OP_TOALTSTACK // b2
                }
            }
        })
        .collect();

    script! {
        for chunk_script in chunk_scripts {
            { chunk_script }
        }

        { Wots96::checksig_verify(guest_pubin_wots_pubkey) }

        { 1 } OP_TOALTSTACK

        { verify_hashlock_pubin_segment_dup(GUEST_PUBIN_INCLUDED_MAP_INDEX, hashes) }
        OP_FROMALTSTACK OP_BOOLAND OP_TOALTSTACK

        { verify_constant_pubin_segment_dup(GUEST_PUBIN_CONSTANT_INDEX, constant_value) }
        OP_FROMALTSTACK OP_BOOLAND OP_TOALTSTACK


        { generate_guest_pubin_full_blake3_commitment() }
        { zip_nibbles_bytes32() }

        // Roll computed bytes in the same order as the revealed digest on the altstack.
        OP_FROMALTSTACK
        for i in (0..32).rev() {
            { i + 1 } OP_ROLL
            OP_FROMALTSTACK // pops revealed_byte_i (starting at 31 down to 0)
            OP_NUMEQUAL
            OP_BOOLAND
        }

        OP_NOT
    }
}
