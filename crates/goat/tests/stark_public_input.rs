use bitcoin::hashes::{hash160, Hash as _};
use bitvm::execute_script;
use bitvm::treepp::*;
use goat::assert_scripts::{label_hash, LabelHash};
use goat::pubin_disprove_scripts::{
    stark_public_input_mismatch, WotsTranslationChunkPubkey, WotsTranslationNode,
    PUBIN_WOTS_TRANSLATION_CHUNKS, WOTS_TRANSLATION_CHAINS, WOTS_TRANSLATION_K,
    WOTS_TRANSLATION_W_MAX,
};
use goat::wots::{Wots, Wots96};

fn hash160_node(node: &WotsTranslationNode) -> WotsTranslationNode {
    hash160::Hash::hash(node).to_byte_array()
}

fn forward(node: &WotsTranslationNode, steps: usize) -> WotsTranslationNode {
    (0..steps).fold(*node, |acc, _| hash160_node(&acc))
}

struct WotsTranslation11Secret {
    starts: [[WotsTranslationNode; WOTS_TRANSLATION_CHAINS]; PUBIN_WOTS_TRANSLATION_CHUNKS],
    ends: [WotsTranslationChunkPubkey; PUBIN_WOTS_TRANSLATION_CHUNKS],
}

impl WotsTranslation11Secret {
    fn generate(seed: u8) -> Self {
        let mut starts = [[[0u8; 20]; WOTS_TRANSLATION_CHAINS]; PUBIN_WOTS_TRANSLATION_CHUNKS];
        let mut ends = [[[0u8; 20]; WOTS_TRANSLATION_CHAINS]; PUBIN_WOTS_TRANSLATION_CHUNKS];
        for c in 0..PUBIN_WOTS_TRANSLATION_CHUNKS {
            for i in 0..WOTS_TRANSLATION_CHAINS {
                let mut pre = [0u8; 32];
                pre[0] = seed;
                pre[1] = c as u8;
                pre[2] = i as u8;
                let s: WotsTranslationNode = hash160::Hash::hash(&pre).to_byte_array();
                starts[c][i] = s;
                ends[c][i] = forward(&s, WOTS_TRANSLATION_K);
            }
        }
        Self { starts, ends }
    }

    /// Encode a 32-byte digest into 11 exclusive 24-bit WOTS-translation chunks (LE bit order,
    /// bits 256..264 = 0) and sign every chain.
    /// Returns witness items in stack order (bottom -> top, so chunk 0 chain 0 digit is on top).
    fn sign_digest(
        &self,
        digest: &[u8; 32],
    ) -> (
        [[u8; WOTS_TRANSLATION_CHAINS]; PUBIN_WOTS_TRANSLATION_CHUNKS],
        [[WotsTranslationNode; WOTS_TRANSLATION_CHAINS]; PUBIN_WOTS_TRANSLATION_CHUNKS],
    ) {
        let mut values = [[0u8; WOTS_TRANSLATION_CHAINS]; PUBIN_WOTS_TRANSLATION_CHUNKS];
        let mut nodes = [[[0u8; 20]; WOTS_TRANSLATION_CHAINS]; PUBIN_WOTS_TRANSLATION_CHUNKS];

        for c in 0..PUBIN_WOTS_TRANSLATION_CHUNKS {
            let b0 = digest[3 * c];
            let b1 = digest[3 * c + 1];
            let b2 = if 3 * c + 2 < 32 { digest[3 * c + 2] } else { 0u8 };
            let word24 = u32::from(b0) | (u32::from(b1) << 8) | (u32::from(b2) << 16);

            let mut sum = 0u32;
            for (j, slot) in values[c][..8].iter_mut().enumerate() {
                let digit = ((word24 >> (3 * j)) & 0b111) as u8;
                *slot = digit;
                sum += u32::from(digit);
            }
            let checksum = (WOTS_TRANSLATION_W_MAX as u32) - sum;
            let u = (checksum / 8) as u8;
            let r = (checksum % 8) as u8;
            values[c][8] = u;
            values[c][9] = r;

            for i in 0..WOTS_TRANSLATION_CHAINS {
                let d = values[c][i] as usize;
                nodes[c][i] = forward(&self.starts[c][i], d);
            }
        }
        (values, nodes)
    }
}

fn push_wots_translation_witness(
    values: &[[u8; WOTS_TRANSLATION_CHAINS]; PUBIN_WOTS_TRANSLATION_CHUNKS],
    nodes: &[[WotsTranslationNode; WOTS_TRANSLATION_CHAINS]; PUBIN_WOTS_TRANSLATION_CHUNKS],
) -> Script {
    // Push in reverse order so chunk 0, chain 0 is on top (`node` below `digit`).
    script! {
        for c in (0..PUBIN_WOTS_TRANSLATION_CHUNKS).rev() {
            for i in (0..WOTS_TRANSLATION_CHAINS).rev() {
                { nodes[c][i].to_vec() }
                { values[c][i] as u32 }
            }
        }
    }
}

fn guest_pubin(blockhash: &[u8; 32], constant: &[u8; 32], included_map: &[u8; 32]) -> [u8; 96] {
    let mut msg = [0u8; 96];
    msg[0..32].copy_from_slice(blockhash);
    msg[32..64].copy_from_slice(constant);
    msg[64..96].copy_from_slice(included_map);
    msg
}

fn run_mismatch(
    guest_msg: &[u8; 96],
    revealed_digest: &[u8; 32],
    constant: &[u8; 32],
    hashes: &[LabelHash],
    preimages: &[Vec<u8>],
) -> (bool, usize, usize) {
    let guest_secret = Wots96::generate_secret_key();
    let guest_pubkey = Wots96::generate_public_key(&guest_secret);
    let wt_secret = WotsTranslation11Secret::generate(0x5A);
    let (wt_vals, wt_nodes) = wt_secret.sign_digest(revealed_digest);

    let lock_script = stark_public_input_mismatch(&guest_pubkey, &wt_secret.ends, constant, hashes);
    let script_len = lock_script.len();

    let full_script = script! {
        // Bottom -> top: ACK preimages | Wots96 witness | 11 WOTS-translation chunks (top)
        { preimages.to_vec() }
        { Wots96::sign_to_raw_witness(&guest_secret, guest_msg) }
        { push_wots_translation_witness(&wt_vals, &wt_nodes) }
        { lock_script }
    };
    let result = execute_script(full_script);
    assert_eq!(result.error, None, "unexpected script error: {result}");
    assert!(
        result.stats.max_nb_stack_items <= 1000,
        "Public mismatch exceeded Bitcoin 1000-item stack limit: {}",
        result.stats.max_nb_stack_items
    );
    (result.success, result.stats.max_nb_stack_items, script_len)
}

#[test]
fn public_mismatch_consistent_rejects_and_inconsistent_accepts_under_1000_stack() {
    // Use the exact 0A/0C 96-byte test vector `00..5f` whose full BLAKE3 starts with 0xfd
    // (top 3 bits 0b111 = non-zero, verifying NO BN254 masking!).
    let blockhash: [u8; 32] = std::array::from_fn(|i| i as u8);
    let constant: [u8; 32] = std::array::from_fn(|i| (32 + i) as u8);
    let mut included_map = [0u8; 32];
    included_map[0] = 0b0000_0011; // watchtowers 0 and 1 included
    let guest_msg = guest_pubin(&blockhash, &constant, &included_map);
    let full_digest = *blake3::hash(&guest_msg).as_bytes();

    let preimages = vec![b"wt-ack-0".to_vec(), b"wt-ack-1".to_vec()];
    let hashes: Vec<LabelHash> = preimages.iter().map(label_hash).collect();

    // 1. Consistent case: disprove MUST FAIL (`success == false`) and peak stack <= 1000.
    let (ok, max_stack, script_bytes) =
        run_mismatch(&guest_msg, &full_digest, &constant, &hashes, &preimages);
    eprintln!(
        "Public mismatch (2 watchtowers, consistent): success={ok}, max_stack={max_stack}/1000, script_bytes={script_bytes}"
    );
    assert!(!ok, "honest consistent Operator must not be disproved");

    // 2. Single-bit digest mismatch across all key positions (including MSB of byte 0 and byte 31).
    for bit in [0usize, 7, 127, 128, 255] {
        let mut wrong_digest = full_digest;
        wrong_digest[bit / 8] ^= 1 << (bit % 8);
        let (ok, stack, _) =
            run_mismatch(&guest_msg, &wrong_digest, &constant, &hashes, &preimages);
        assert!(ok, "disprove must succeed when digest bit {bit} differs");
        assert!(stack <= 1000);
    }

    // 3. Constant mismatch -> disprove MUST SUCCEED.
    let mut wrong_constant = constant;
    wrong_constant[15] ^= 0x01;
    let (ok, stack, _) =
        run_mismatch(&guest_msg, &full_digest, &wrong_constant, &hashes, &preimages);
    assert!(ok, "disprove must succeed on constant mismatch");
    assert!(stack <= 1000);

    // 4. Withheld ACK inclusion (included_map bit 0 = 0 while Challenger supplies ACK preimage 0)
    // -> disprove MUST SUCCEED.
    let mut omitted_map = included_map;
    omitted_map[0] &= !0b0000_0001;
    let omitted_msg = guest_pubin(&blockhash, &constant, &omitted_map);
    let omitted_digest = *blake3::hash(&omitted_msg).as_bytes();
    let (ok, stack, _) =
        run_mismatch(&omitted_msg, &omitted_digest, &constant, &hashes, &preimages);
    assert!(ok, "disprove must succeed when ACK'd watchtower is omitted from included_map");
    assert!(stack <= 1000);

    // 5. Larger watchtower set (16 watchtowers) -> still well under 1000 stack items!
    let preimages16: Vec<Vec<u8>> =
        (0..16).map(|i| format!("watchtower-ack-preimage-{i}").into_bytes()).collect();
    let hashes16: Vec<LabelHash> = preimages16.iter().map(label_hash).collect();
    let mut map16 = [0u8; 32];
    map16[0] = 0xff;
    map16[1] = 0xff;
    let msg16 = guest_pubin(&blockhash, &constant, &map16);
    let digest16 = *blake3::hash(&msg16).as_bytes();
    let (ok16, stack16, bytes16) =
        run_mismatch(&msg16, &digest16, &constant, &hashes16, &preimages16);
    eprintln!(
        "Public mismatch (16 watchtowers, consistent): success={ok16}, max_stack={stack16}/1000, script_bytes={bytes16}"
    );
    assert!(!ok16);
    assert!(stack16 <= 1000);

    let all = guest_pubin(&blockhash, &constant, &[0xff; 32]);
    let acks: Vec<_> = (0..=255u8).map(|i| vec![i; 20]).collect();
    let hashes: Vec<_> = acks.iter().map(label_hash).collect();
    let (ok, peak, size) =
        run_mismatch(&all, blake3::hash(&all).as_bytes(), &constant, &hashes, &acks);
    assert!(!ok && peak <= 1000 && size < 400_000);
    eprintln!("256 watchtowers: peak {peak}, script {size} bytes");
}

#[test]
fn public_mismatch_rejects_digit_gt_7_and_forged_ack_slot_false_disprove() {
    let blockhash = [0x11; 32];
    let constant = [0x22; 32];
    let mut included_map = [0u8; 32];
    included_map[0] = 0b0000_0011; // both watchtowers included -> ACK slots unchecked in legacy!
    let guest_msg = guest_pubin(&blockhash, &constant, &included_map);
    let honest_digest = *blake3::hash(&guest_msg).as_bytes();

    let guest_secret = Wots96::generate_secret_key();
    let guest_pubkey = Wots96::generate_public_key(&guest_secret);
    let wt_secret = WotsTranslation11Secret::generate(0x99);
    let (honest_vals, honest_nodes) = wt_secret.sign_digest(&honest_digest);

    let real_preimages = vec![b"wt-0".to_vec(), b"wt-1".to_vec()];
    let hashes: Vec<LabelHash> = real_preimages.iter().map(label_hash).collect();

    // Attack 1: Malicious Challenger plants chunk 0's `end[0]` hash inside an unchecked ACK slot
    // and passes `digit > 7` (trying to OP_PICK down into the witness/ACK stack AND overflow
    // the 3-bit digit into a false digest mismatch!).
    let forged_ack_preimages = vec![wt_secret.ends[0][0].to_vec(), wt_secret.ends[0][1].to_vec()];

    for bad_digit in [8i64, 9, 15, 56, -1] {
        let lock_script =
            stark_public_input_mismatch(&guest_pubkey, &wt_secret.ends, &constant, &hashes);
        // Build witness with chunk 0 chain 0 digit replaced by `bad_digit` (and checksum adjusted if possible).
        let forged_witness = script! {
            for c in (0..PUBIN_WOTS_TRANSLATION_CHUNKS).rev() {
                for i in (0..WOTS_TRANSLATION_CHAINS).rev() {
                    if c == 0 && i == 0 {
                        { honest_nodes[0][0].to_vec() }
                        { bad_digit }
                    } else {
                        { honest_nodes[c][i].to_vec() }
                        { honest_vals[c][i] as u32 }
                    }
                }
            }
        };
        let s = script! {
            { forged_ack_preimages.clone() }
            { Wots96::sign_to_raw_witness(&guest_secret, &guest_msg) }
            { forged_witness }
            { lock_script }
        };
        let res = execute_script(s);
        assert!(
            !res.success && res.error.is_some(),
            "Attack with bad_digit={bad_digit} must fail with script error, got: {res}"
        );
    }

    // Attack 2: Malicious Challenger supplies a 20-byte hash as `digit` (non-ScriptNum).
    let lock_script =
        stark_public_input_mismatch(&guest_pubkey, &wt_secret.ends, &constant, &hashes);
    let bad_type_witness = script! {
        for c in (0..PUBIN_WOTS_TRANSLATION_CHUNKS).rev() {
            for i in (0..WOTS_TRANSLATION_CHAINS).rev() {
                if c == 0 && i == 0 {
                    { honest_nodes[0][0].to_vec() }
                    { wt_secret.ends[0][0].to_vec() }
                } else {
                    { honest_nodes[c][i].to_vec() }
                    { honest_vals[c][i] as u32 }
                }
            }
        }
    };
    let res = execute_script(script! {
        { forged_ack_preimages }
        { Wots96::sign_to_raw_witness(&guest_secret, &guest_msg) }
        { bad_type_witness }
        { lock_script }
    });
    assert!(
        !res.success && res.error.is_some(),
        "20-byte digit attack must fail with script error, got: {res}"
    );

    // Attack 3: Non-zero trailing 8 padding bits in chunk 10 (byte[32] != 0) MUST fail with script error.
    let mut padded_vals = honest_vals;
    let mut padded_nodes = honest_nodes;
    // Bit 16 is the second bit of digit five.
    padded_vals[10][5] |= 2;
    let w10: usize = padded_vals[10][..8].iter().map(|&d| 7 - d as usize).sum();
    padded_vals[10][8] = (w10 / 8) as u8;
    padded_vals[10][9] = (w10 % 8) as u8;
    for i in 0..WOTS_TRANSLATION_CHAINS {
        padded_nodes[10][i] = forward(&wt_secret.starts[10][i], padded_vals[10][i] as usize);
    }
    let bad_pad_witness = script! {
        for c in (0..PUBIN_WOTS_TRANSLATION_CHUNKS).rev() {
            for i in (0..WOTS_TRANSLATION_CHAINS).rev() {
                { padded_nodes[c][i].to_vec() }
                { padded_vals[c][i] as u32 }
            }
        }
    };
    let lock_script3 =
        stark_public_input_mismatch(&guest_pubkey, &wt_secret.ends, &constant, &hashes);
    let res3 = execute_script(script! {
        { real_preimages }
        { Wots96::sign_to_raw_witness(&guest_secret, &guest_msg) }
        { bad_pad_witness }
        { lock_script3 }
    });
    assert!(
        !res3.success && res3.error.is_some(),
        "non-zero trailing 8 padding bits in chunk 10 must fail with script error, got: {res3}"
    );
}

#[test]
fn public_mismatch_two_real_96b_vectors_preserve_all_256_bits() {
    // Vector 1: exact 0A/0C 96-byte sequence `00..5f` -> `fd374848...6bd6` (MSB = 0xfd).
    let v1: [u8; 96] = std::array::from_fn(|i| i as u8);
    let d1 = *blake3::hash(&v1).as_bytes();
    assert_eq!(hex::encode(d1), "fd3748482969397a57dc96fa5646af44bb4928dcbebb795be6d61975c3766bd6");

    // Vector 2: distinct 96-byte Operator input.
    let v2: [u8; 96] = std::array::from_fn(|i| (0xa0u8).wrapping_add(i as u8));
    let d2 = *blake3::hash(&v2).as_bytes();
    assert_ne!(d1, d2);

    let wt_secret = WotsTranslation11Secret::generate(0x33);
    for (idx, (msg, digest)) in [(v1, d1), (v2, d2)].iter().enumerate() {
        // Verify 11-chunk encoding maps bits 0..256 identically to LE bytes and bits 256..264 == 0.
        let (vals, _) = wt_secret.sign_digest(digest);
        let mut reconstructed = [0u8; 32];
        for c in 0..PUBIN_WOTS_TRANSLATION_CHUNKS {
            let mut w24 = 0u32;
            for (j, &digit) in vals[c][..8].iter().enumerate() {
                assert!(digit <= 7);
                w24 |= u32::from(digit) << (3 * j);
            }
            reconstructed[3 * c] = (w24 & 0xff) as u8;
            reconstructed[3 * c + 1] = ((w24 >> 8) & 0xff) as u8;
            if 3 * c + 2 < 32 {
                reconstructed[3 * c + 2] = ((w24 >> 16) & 0xff) as u8;
            } else {
                assert_eq!((w24 >> 16) & 0xff, 0, "chunk 10 trailing 8 padding bits must be 0");
            }
        }
        assert_eq!(&reconstructed, digest);

        // Execute full Public mismatch script on this vector with constant matching bytes 32..64
        // and no watchtower omission.
        let constant: [u8; 32] = msg[32..64].try_into().unwrap();
        let (ok, stack, _) = run_mismatch(msg, digest, &constant, &[], &[]);
        eprintln!(
            "Digest vector {idx}: BLAKE3={}, consistent disprove={ok}, max_stack={stack}/1000",
            hex::encode(digest)
        );
        assert!(!ok, "vector {idx}: consistent 256-bit digest must reject disprove");
        let mut flipped_msb = *digest;
        flipped_msb[0] ^= 0x80;
        let (ok_flip, _, _) = run_mismatch(msg, &flipped_msb, &constant, &[], &[]);
        assert!(ok_flip, "vector {idx}: flipping top MSB must trigger disprove");
    }
}
