//! Single-envelope Regtest Watchtower publication using the guest's wire format.
use anyhow::{Context, Result, ensure};
use bitcoin::{
    Address, Amount, Network, OutPoint, ScriptBuf, TapSighashType, Transaction, TxOut, absolute,
    key::Keypair, transaction::Version,
};
use bitcoin_light_client_circuit::{PUBLIC_INPUTS_SIZE, watchtower_envelope::*};
use goat::{
    connectors::{
        base::{TaprootConnector, generate_default_tx_in},
        watchtower_connectors::WatchtowerChallengeConnector,
    },
    transactions::{
        base::{DUST_AMOUNT, Input},
        signing::populate_taproot_input_witness_default,
    },
};

/// Wallet-selected native SegWit inputs. The wallet adds its witnesses after construction.
pub struct Payment<'a> {
    pub payer_inputs: &'a [(OutPoint, TxOut)],
    pub change: &'a Address,
    pub fee: Amount,
}

impl Payment<'_> {
    /// Fix all prevouts and change before either script-path signature is created.
    fn fund(&self, tx: &mut Transaction, prev: &mut Vec<TxOut>) -> Result<()> {
        ensure!(
            self.fee > Amount::ZERO && self.change.script_pubkey().is_witness_program(),
            "invalid fee or change"
        );
        for (outpoint, coin) in self.payer_inputs {
            ensure!(
                coin.script_pubkey.is_witness_program()
                    && !tx.input.iter().any(|i| i.previous_output == *outpoint),
                "invalid payer input"
            );
            tx.input
                .push(generate_default_tx_in(&Input { outpoint: *outpoint, amount: coin.value }));
            prev.push(coin.clone());
        }
        let available = prev
            .iter()
            .try_fold(Amount::ZERO, |sum, o| sum.checked_add(o.value))
            .context("payment overflow")?;
        let change = tx
            .output
            .iter()
            .try_fold(available, |left, o| left.checked_sub(o.value))
            .and_then(|v| v.checked_sub(self.fee))
            .context("insufficient payment")?;
        if change.to_sat() >= DUST_AMOUNT {
            tx.output.push(TxOut { value: change, script_pubkey: self.change.script_pubkey() });
        }
        Ok(())
    }
}

pub struct EnvelopeCommit {
    tx: Transaction,
    script: ScriptBuf,
    digest: [u8; 32],
    graph: [u8; 16],
    key: bitcoin::XOnlyPublicKey,
}

impl EnvelopeCommit {
    /// Commit metadata and proof bytes to a single NUMS output funded by the Watchtower.
    pub fn new(
        graph: [u8; 16],
        key: bitcoin::XOnlyPublicKey,
        public: &[u8; PUBLIC_INPUTS_SIZE],
        vk: &[u8; 32],
        version: &str,
        proof: &[u8],
        payment: Payment<'_>,
    ) -> Result<Self> {
        ensure!(
            !proof.is_empty()
                && !version.is_empty()
                && version.len() <= u16::MAX as usize
                && proof.len() <= MAX_WATCHTOWER_ENVELOPE_BYTES,
            "invalid envelope metadata"
        );
        let payload = encode_compact_envelope_payload(public, vk, version, proof);
        let script = build_envelope_tapscript(&payload, &key);
        ensure!(script.len() < 400_000, "envelope exceeds single transaction limit");
        let coin = TxOut {
            value: Amount::from_sat(DUST_AMOUNT),
            script_pubkey: ScriptBuf::new_p2tr_tweaked(
                build_envelope_taproot(&script).output_key(),
            ),
        };
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![],
            output: vec![coin],
        };
        payment.fund(&mut tx, &mut vec![])?;
        ensure!(tx.weight().to_wu() <= 400_000, "oversized Commit");
        Ok(Self { tx, script, digest: *blake3::hash(&payload).as_bytes(), graph, key })
    }

    pub fn unsigned(&self) -> &Transaction {
        &self.tx
    }

    /// Spend WCI at index zero and the committed script at index one, then append wallet coins.
    pub fn reveal(
        &self,
        key: &Keypair,
        connector: &WatchtowerChallengeConnector,
        wci: &Transaction,
        index: u16,
        payment: Payment<'_>,
    ) -> Result<Transaction> {
        ensure!(
            connector.network == Network::Regtest
                && self.key == key.x_only_public_key().0
                && self.key == connector.watchtower_taproot_public_key,
            "wrong Watchtower"
        );
        let vout = 2 * u32::from(index);
        let coin = wci.output.get(vout as usize).context("missing WCI challenge output")?;
        ensure!(
            coin.script_pubkey == connector.generate_taproot_address().script_pubkey(),
            "wrong Watchtower output"
        );
        let input = Input { outpoint: OutPoint::new(wci.compute_txid(), vout), amount: coin.value };
        let envelope = Input {
            outpoint: OutPoint::new(self.tx.compute_txid(), 0),
            amount: self.tx.output[0].value,
        };
        let header = encode_compact_op_return_header(&self.graph, &self.digest, 1, 1);
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![
                connector.generate_taproot_leaf_tx_in(0, &input),
                generate_default_tx_in(&envelope),
            ],
            output: vec![build_compact_op_return_output(&header)],
        };
        let mut prev = vec![coin.clone(), self.tx.output[0].clone()];
        payment.fund(&mut tx, &mut prev)?;
        // The proof lives in input 1's witness, so the connector signature must commit
        // to every input. Under ANYONECANPAY anyone could lift this witness onto a
        // transaction without the envelope, spend the connector and have the guest
        // ignore the challenge.
        populate_taproot_input_witness_default(
            &mut tx,
            &prev,
            0,
            TapSighashType::All,
            &connector.generate_taproot_spend_info(),
            &connector.generate_taproot_leaf_script(0),
            &vec![key],
        );
        populate_taproot_input_witness_default(
            &mut tx,
            &prev,
            1,
            TapSighashType::All,
            &build_envelope_taproot(&self.script),
            &self.script,
            &vec![key],
        );
        ensure!(
            tx.input.len() <= MAX_WATCHTOWER_CHALLENGE_INPUTS,
            "too many WatchtowerChallenge inputs: the Operator guest would ignore it"
        );
        ensure!(tx.weight().to_wu() <= 400_000, "oversized WatchtowerChallenge");
        Ok(tx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{
        TapLeafHash,
        hashes::Hash,
        secp256k1::{Message, SECP256K1, SecretKey},
        sighash::{Prevouts, SighashCache},
        taproot::LeafVersion,
    };

    /// Replacing the envelope input must invalidate the connector signature.
    #[test]
    fn connector_signature_commits_to_the_envelope_input() {
        let tower = Keypair::from_secret_key(SECP256K1, &SecretKey::from_slice(&[7; 32]).unwrap());
        let key = tower.x_only_public_key().0;
        let locks = crate::timelocks::default_timelock_config(Network::Regtest);
        let connector = WatchtowerChallengeConnector::new(Network::Regtest, &key, &key, &locks);
        let address =
            Address::p2wpkh(&bitcoin::CompressedPublicKey(tower.public_key()), Network::Regtest);
        let coin =
            |sat| TxOut { value: Amount::from_sat(sat), script_pubkey: address.script_pubkey() };
        let wci = Transaction {
            version: Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![],
            output: vec![TxOut {
                value: Amount::from_sat(DUST_AMOUNT),
                script_pubkey: connector.generate_taproot_address().script_pubkey(),
            }],
        };
        let funds = (OutPoint::new(bitcoin::Txid::from_byte_array([1; 32]), 0), coin(100_000));
        let commit = EnvelopeCommit::new(
            [3; 16],
            key,
            &[0; PUBLIC_INPUTS_SIZE],
            &[9; 32],
            "test",
            &[5; 64],
            Payment { payer_inputs: &[funds], change: &address, fee: Amount::from_sat(500) },
        )
        .unwrap();
        let change = commit.unsigned().output[1].clone();
        let payer = (OutPoint::new(commit.unsigned().compute_txid(), 1), change.clone());
        let tx = commit
            .reveal(
                &tower,
                &connector,
                &wci,
                0,
                Payment { payer_inputs: &[payer], change: &address, fee: Amount::from_sat(1_000) },
            )
            .unwrap();

        let item = tx.input[0].witness.iter().next().unwrap();
        let signature = bitcoin::taproot::Signature::from_slice(item).unwrap();
        assert_eq!(signature.sighash_type, TapSighashType::All);

        let script = connector.generate_taproot_leaf_script(0);
        let leaf = TapLeafHash::from_script(&script, LeafVersion::TapScript);
        let verifies = |tx: &Transaction, prev: &[TxOut]| {
            let hash = SighashCache::new(tx)
                .taproot_script_spend_signature_hash(
                    0,
                    &Prevouts::All(prev),
                    leaf,
                    signature.sighash_type,
                )
                .unwrap();
            SECP256K1
                .verify_schnorr(
                    &signature.signature,
                    &Message::from_digest(hash.to_byte_array()),
                    &key,
                )
                .is_ok()
        };
        let prev = [wci.output[0].clone(), commit.unsigned().output[0].clone(), change];
        assert!(verifies(&tx, &prev));

        // The stripping attempt: same connector witness and outputs, but the envelope
        // and payer inputs replaced by one of the attacker's own.
        let mut stripped = tx.clone();
        stripped.input.truncate(1);
        stripped.input.push(generate_default_tx_in(&Input {
            outpoint: OutPoint::new(bitcoin::Txid::from_byte_array([2; 32]), 0),
            amount: Amount::from_sat(50_000),
        }));
        assert!(!verifies(&stripped, &[wci.output[0].clone(), coin(50_000)]));
    }
}
