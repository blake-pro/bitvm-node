use crate::wots::{Wots, Wots96};
use bitvm::{signatures::WinternitzSecret, treepp::*};
pub const PROVER_SIG_LEN: usize = 2 * Wots96::TOTAL_DIGIT_LEN as usize;
pub type OperatorCommitPubinSecretKey = WinternitzSecret;
pub type OperatorCommitPubinPublicKey = <Wots96 as Wots>::PublicKey;
pub type Label = Vec<u8>;
pub type LabelHash = [u8; 20];
pub fn label_hash(label: &Label) -> LabelHash {
    use bitcoin::hashes::{hash160, Hash};
    hash160::Hash::hash(label).to_byte_array()
}

pub fn verify_prover_pubin_script(prover_wots_pubkey: &<Wots96 as Wots>::PublicKey) -> Script {
    script! {
        { Wots96::checksig_verify_and_clear_stack(prover_wots_pubkey) }
        OP_TRUE
    }
}
