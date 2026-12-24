//! STARK script paths. The aggregate key authorizes the fixed Complete and timeout templates;
//! the Operator signs Funding and each Reveal.
use super::base::{generate_default_tx_in, TaprootConnector};
use crate::{
    assert_scripts::{LabelHash, OperatorCommitPubinPublicKey},
    pubin_disprove_scripts::{
        stark_public_input_mismatch, WotsTranslationChunkPubkey, PUBIN_WOTS_TRANSLATION_CHUNKS,
    },
    scripts::{
        generate_pay_to_pubkey_taproot_script as checksig,
        generate_timelock_taproot_script as delayed, UNSPENDABLE_TAPROOT_PUBLIC_KEY,
    },
    transactions::base::Input,
};
use bitcoin::{
    opcodes::all::*,
    script::Builder,
    secp256k1::SECP256K1,
    taproot::{TaprootBuilder, TaprootSpendInfo},
    Address, Network, ScriptBuf, Sequence, TxIn, XOnlyPublicKey,
};

pub const DISPROVE_SEQUENCE: u32 = 1 << 22;
pub const TAKE2: u32 = 0;
pub const REJECT: u32 = 1;
pub const PUBLIC_MISMATCH: u32 = 2;

#[derive(Clone)]
pub struct StarkConnector {
    network: Network,
    leaves: Vec<(ScriptBuf, Sequence)>,
    info: TaprootSpendInfo,
}

impl StarkConnector {
    // The last leaf is shallower only in the three-leaf D tree.
    fn build(network: Network, leaves: Vec<(ScriptBuf, Sequence)>) -> Self {
        let mut tree = TaprootBuilder::new();
        for (i, (script, _)) in leaves.iter().enumerate() {
            let depth = match leaves.len() {
                1 => 0,
                2 => 1,
                3 if i == 2 => 1,
                3 => 2,
                _ => unreachable!(),
            };
            tree = tree.add_leaf(depth, script.clone()).expect("fixed STARK tree");
        }
        let info =
            tree.finalize(SECP256K1, *UNSPENDABLE_TAPROOT_PUBLIC_KEY).expect("complete STARK tree");
        Self { network, leaves, info }
    }

    /// C keeps the committee Take1 leaf and lets the operator fund after Challenge.
    pub fn funding(
        network: Network,
        committee: &XOnlyPublicKey,
        operator: &XOnlyPublicKey,
    ) -> Self {
        Self::build(
            network,
            vec![(checksig(committee), Sequence::MAX), (checksig(operator), Sequence::MAX)],
        )
    }

    /// Require a fixed aggregate signature on each Done and WCI join input.
    pub fn done(network: Network, committee: &XOnlyPublicKey) -> Self {
        Self::build(network, vec![(checksig(committee), Sequence::MAX)])
    }

    /// Complete and the height-delayed timeout compete for a single Funding output.
    pub fn gate(
        network: Network,
        committee: &XOnlyPublicKey,
        blocks: std::num::NonZeroU16,
    ) -> Self {
        let n = u32::from(blocks.get());
        Self::build(
            network,
            vec![(checksig(committee), Sequence::MAX), (delayed(committee, n), Sequence(n))],
        )
    }

    /// Bind one publication input to its Reveal before checking the shard's WOTS stack.
    ///
    /// A WOTS stack does not commit to the spending transaction, so without a signature anyone
    /// could copy it from a broadcast Reveal and spend the shard elsewhere. The Operator's key is
    /// enough: only the fixed Reveal creates the Done output that Complete needs.
    pub fn reveal(
        network: Network,
        operator: &XOnlyPublicKey,
        keys: &[WotsTranslationChunkPubkey],
        first: bool,
    ) -> Self {
        let mut b = Builder::new().push_x_only_key(operator).push_opcode(OP_CHECKSIGVERIFY);
        // Only WOTS pairs remain. Setup checks all ends together, including other shards.
        // The public-input dispute leaf also checks digit bounds above unrelated items.
        for (chunk, key) in keys.iter().enumerate() {
            for (chain, end) in key.iter().enumerate() {
                // Public digits must also be spendable under the dispute script.
                if first && chunk < PUBIN_WOTS_TRANSLATION_CHUNKS {
                    let upper = match (chunk, chain) {
                        (10, 5) => 2,
                        (10, 6 | 7) => 1,
                        _ => 8,
                    };
                    b = b
                        .push_opcode(OP_DUP)
                        .push_int(0)
                        .push_int(upper)
                        .push_opcode(OP_WITHIN)
                        .push_opcode(OP_VERIFY);
                }
                b = b.push_opcode(OP_DUP).push_opcode(OP_TOALTSTACK).push_opcode(OP_SWAP);
                for _ in 0..7 {
                    b = b.push_opcode(OP_DUP).push_opcode(OP_HASH160);
                }
                b = b
                    .push_int(8)
                    .push_opcode(OP_ROLL)
                    .push_opcode(OP_PICK)
                    .push_slice(end)
                    .push_opcode(OP_EQUALVERIFY);
                for _ in 0..4 {
                    b = b.push_opcode(OP_2DROP);
                }
            }
            b = b.push_opcode(OP_FROMALTSTACK).push_opcode(OP_FROMALTSTACK);
            for _ in 0..3 {
                b = b.push_opcode(OP_DUP).push_opcode(OP_ADD);
            }
            b = b.push_opcode(OP_ADD);
            for _ in 0..8 {
                b = b.push_opcode(OP_FROMALTSTACK).push_opcode(OP_ADD);
            }
            b = b.push_int(56).push_opcode(OP_EQUALVERIFY);
        }
        Self::build(network, vec![(b.push_int(1).into_script(), Sequence::MAX)])
    }

    /// D permits delayed Take2 or either dispute witness under the same time-type CSV.
    #[allow(clippy::too_many_arguments)]
    pub fn dispute(
        network: Network,
        operator: &XOnlyPublicKey,
        blocks: std::num::NonZeroU16,
        reject: LabelHash,
        guest: &OperatorCommitPubinPublicKey,
        public: &[WotsTranslationChunkPubkey; PUBIN_WOTS_TRANSLATION_CHUNKS],
        constant: &[u8; 32],
        acks: &[LabelHash],
    ) -> Self {
        let n = u32::from(blocks.get());
        let prefix = Builder::new()
            .push_int(DISPROVE_SEQUENCE as i64)
            .push_opcode(OP_CSV)
            .push_opcode(OP_DROP);
        let lock = prefix.clone().push_opcode(OP_HASH160).push_slice(reject).push_opcode(OP_EQUAL);
        let mut mismatch = prefix.into_bytes();
        mismatch.extend(
            stark_public_input_mismatch(guest, public, constant, acks).compile().into_bytes(),
        );
        Self::build(
            network,
            vec![
                (delayed(operator, n), Sequence(n)),
                (lock.into_script(), Sequence(DISPROVE_SEQUENCE)),
                (ScriptBuf::from_bytes(mismatch), Sequence(DISPROVE_SEQUENCE)),
            ],
        )
    }
}

impl TaprootConnector for StarkConnector {
    fn generate_taproot_leaf_script(&self, index: u32) -> ScriptBuf {
        self.leaves[index as usize].0.clone()
    }
    fn generate_taproot_leaf_tx_in(&self, index: u32, input: &Input) -> TxIn {
        TxIn { sequence: self.leaves[index as usize].1, ..generate_default_tx_in(input) }
    }
    fn generate_taproot_spend_info(&self) -> TaprootSpendInfo {
        self.info.clone()
    }
    fn generate_taproot_address(&self) -> Address {
        Address::p2tr_tweaked(self.info.output_key(), self.network)
    }
}
