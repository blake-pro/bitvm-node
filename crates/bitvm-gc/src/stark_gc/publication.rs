//! Fixed STARK templates. Large WOTS keys stay outside the graph parameters.
use super::{
    Graph,
    input_scheme::{AssertInputScheme, Layout, MAX_CHUNKS_PER_INPUT, PUBLIC_CHUNKS, VERSION},
    validity_proof::Manifest,
    wots_translation::{self as w, ChunkKey},
};
use anyhow::{Context, Result, ensure};
use bitcoin::{
    Amount, OutPoint, ScriptBuf, TapSighashType, Transaction, TxOut, Txid, Witness, XOnlyPublicKey,
    absolute,
    hashes::{Hash, hash160},
    secp256k1::{Keypair, Message, SECP256K1},
    sighash::{Prevouts, SighashCache},
    taproot::{self, LeafVersion, TapLeafHash, TapNodeHash},
    transaction::Version,
};
use goat::{
    assert_scripts::{LabelHash, OperatorCommitPubinPublicKey},
    connectors::{
        base::TaprootConnector,
        connector_a::ConnectorA,
        connector_b::ConnectorB,
        connector_e::ConnectorE,
        connector_f::ConnectorF,
        kickoff_connectors::{GuardianConnector, KickoffConnector},
        stark::{DISPROVE_SEQUENCE, PUBLIC_MISMATCH, REJECT, StarkConnector},
        watchtower_connectors::{AckConnector, WatchtowerChallengeConnector},
    },
    scripts::{UNSPENDABLE_TAPROOT_PUBLIC_KEY, p2a_output},
    transactions::{
        base::*, kickoff::KickoffTransaction, pre_signed::PreSignedTransaction,
        watchtower_challenge::WatchtowerChallengeInitTransaction,
    },
};
use std::num::NonZeroU16;

pub const PAPER_LAYOUT: Layout =
    Layout { version: VERSION, input_bits: 520_832, gates: 175_411_008 };
const GROUP: usize = 11;
const MAX_WEIGHT: u64 = 400_000;
// At 1 sat/vB these bounds include all script paths, anchors and transaction overhead.
const SHARD_FEE: u64 = 9_100;
const GATE: u64 = P2A_AMOUNT + 200;
const DONE: u64 = DUST_AMOUNT;
const SHARD: u64 = SHARD_FEE + DONE + P2A_AMOUNT;
const JOIN: u64 = DUST_AMOUNT;

/// Sats required at Prekickoff.1 for one standard Funding and the WCI join.
pub fn kickoff_budget(layout: Layout, towers: usize) -> Result<u64> {
    layout.validate()?;
    ensure!((1..=256).contains(&towers), "invalid watchtower count");
    let m = layout.chunks().div_ceil(MAX_CHUNKS_PER_INPUT) as u64;
    // Version, input, compact output count, P2TR outputs, anchor, locktime and C witness.
    let count_bytes = if m + 2 >= 253 { 3 } else { 1 };
    let weight = 4 * (4 + 1 + 41 + count_bytes + 43 * (m + 1) + 13 + 4) + 2 + 1 + 66 + 35 + 66;
    ensure!(weight <= MAX_WEIGHT, "single Funding requires {weight} WU");
    let c = m * SHARD_FEE
        + m.div_ceil(GROUP as u64) * (DONE + P2A_AMOUNT)
        + GATE
        + P2A_AMOUNT
        + weight.div_ceil(4);
    Ok(c + max_watchtower_challenge_cost(towers)
        + JOIN
        + MIN_RELAY_FEE_KICKOFF
        + 2 * DUST_AMOUNT
        + P2A_AMOUNT)
}

/// Pay an exact script path amount in satoshis.
fn output(path: &impl TaprootConnector, sats: u64) -> TxOut {
    TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: path.generate_taproot_address().script_pubkey(),
    }
}

#[derive(Clone)]
struct Spend {
    prev: TxOut,
    script: ScriptBuf,
    control: Vec<u8>,
}

/// Derive the witness suffix from the same tree as the previous output.
fn spend(connector: &impl TaprootConnector, leaf: u32, amount: Amount) -> Result<Spend> {
    let script = connector.generate_taproot_leaf_script(leaf);
    let control = connector
        .generate_taproot_spend_info()
        .control_block(&(script.clone(), LeafVersion::TapScript))
        .context("missing leaf")?
        .serialize();
    Ok(Spend { prev: output(connector, amount.to_sat()), script, control })
}

#[derive(Clone)]
pub struct Template {
    tx: Transaction,
    signer: XOnlyPublicKey,
    input_amount: Amount,
    paths: Vec<Spend>,
    keys: Vec<Vec<ChunkKey>>,
}

impl Template {
    /// Prepare one fixed transaction for its signer, the committee or the Operator.
    fn new(signer: XOnlyPublicKey, outputs: Vec<TxOut>) -> Self {
        Self {
            tx: Transaction {
                version: Version::TWO,
                lock_time: absolute::LockTime::ZERO,
                input: vec![],
                output: outputs,
            },
            signer,
            input_amount: Amount::ZERO,
            paths: vec![],
            keys: vec![],
        }
    }

    /// Fix a parent, leaf and sequence before computing any signature.
    fn add(&mut self, source: Input, path: &impl TaprootConnector, leaf: u32) -> Result<()> {
        self.input_amount += source.amount;
        self.tx.input.push(path.generate_taproot_leaf_tx_in(leaf, &source));
        self.paths.push(spend(path, leaf, source.amount)?);
        Ok(())
    }

    /// Expected x-only key for this template’s ALL signatures.
    pub(crate) fn signer(&self) -> XOnlyPublicKey {
        self.signer
    }

    pub fn unsigned(&self) -> &Transaction {
        &self.tx
    }

    /// Total value of the outputs this template spends.
    pub fn input_amount(&self) -> Amount {
        self.input_amount
    }

    /// Return the ALL signing message shared by every participant for this input.
    pub fn message(&self, index: usize) -> Result<Message> {
        let path = self.paths.get(index).context("unknown input")?;
        let prev: Vec<_> = self.paths.iter().map(|p| &p.prev).collect();
        let digest = SighashCache::new(&self.tx).taproot_script_spend_signature_hash(
            index,
            &Prevouts::All(&prev),
            TapLeafHash::from_script(&path.script, LeafVersion::TapScript),
            TapSighashType::All,
        )?;
        Ok(Message::from_digest(digest.to_byte_array()))
    }

    /// Sign every input with the template's own key, as the Operator does for Funding and Reveal.
    pub fn sign(&self, key: &Keypair) -> Result<Vec<taproot::Signature>> {
        ensure!(key.x_only_public_key().0 == self.signer, "wrong template signer");
        (0..self.tx.input.len())
            .map(|index| {
                Ok(taproot::Signature {
                    signature: SECP256K1.sign_schnorr(&self.message(index)?, key),
                    sighash_type: TapSighashType::All,
                })
            })
            .collect()
    }

    /// Verify the signer's signatures and append exactly one frozen WOTS stack per Reveal input.
    pub fn finalize(
        &self,
        sigs: &[taproot::Signature],
        stacks: &[Vec<Vec<u8>>],
    ) -> Result<Transaction> {
        ensure!(
            sigs.len() == self.tx.input.len()
                && sigs.len() == self.paths.len()
                && stacks.len() == self.keys.len(),
            "incomplete signatures or shards"
        );
        let mut tx = self.tx.clone();
        for (i, (path, sig)) in self.paths.iter().zip(sigs).enumerate() {
            ensure!(sig.sighash_type == TapSighashType::All, "wrong signature scope");
            SECP256K1.verify_schnorr(&sig.signature, &self.message(i)?, &self.signer)?;
            let wit = &mut tx.input[i].witness;
            if let Some(keys) = self.keys.get(i) {
                let proof = w::Signature::from_stack(&stacks[i], keys.len())
                    .context("bad WOTS encoding")?;
                ensure!(
                    keys.iter().enumerate().all(|(j, key)| w::chunk_verifies(
                        key,
                        &proof.values[j],
                        &proof.nodes[j]
                    )),
                    "invalid WOTS shard"
                );
                *wit = Witness::from_slice(&stacks[i]);
            }
            wit.push(sig.to_vec());
            wit.push(path.script.as_bytes());
            wit.push(&path.control);
        }
        let total = self.input_amount();
        let paid = tx.output.iter().map(|o| o.value).sum::<Amount>();
        ensure!(
            tx.base_size() >= 65
                && tx.weight().to_wu() <= MAX_WEIGHT
                && total >= paid + Amount::from_sat(tx.vsize() as u64),
            "nonstandard weight or insufficient fee"
        );
        Ok(tx)
    }
}

/// Graph-specific inputs required before deriving WCI and its committed constant.
pub struct Terms<'a> {
    pub committee: XOnlyPublicKey,
    pub towers: &'a [(XOnlyPublicKey, LabelHash)],
    pub guest: &'a OperatorCommitPubinPublicKey,
    pub genesis: Txid,
    pub gateway: [u8; 20],
    /// The graph's own timelocks, including the Assert-Timeout delay.
    pub locks: goat::constants::TimelockConfig,
}

#[derive(Clone)]
pub struct Publication {
    pub kickoff: KickoffTransaction,
    pub wci: WatchtowerChallengeInitTransaction,
    pub constant: [u8; 32],
    funding: Template,
    challenge: Spend,
    a: ConnectorA,
    b: ConnectorB,
    pub(crate) c: StarkConnector,
    f: ConnectorF,
    guardian: GuardianConnector,
    pub reveals: Vec<Template>,
    pub complete: Template,
    pub timeout: Template,
    pub d: StarkConnector,
    reject: LabelHash,
    towers: usize,
}

/// The first shard binds the public WOTS keys in D to Reveal 0. Later shards
/// only need their Taproot roots to fix Funding and every descendant txid.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevealCommitments {
    pub first: Vec<ChunkKey>,
    pub remaining: Vec<TapNodeHash>,
}

impl RevealCommitments {
    pub fn validate(&self, layout: Layout) -> Result<()> {
        layout.validate()?;
        ensure!(
            self.first.len() == layout.chunks().min(MAX_CHUNKS_PER_INPUT)
                && self.remaining.len() + 1 == layout.chunks().div_ceil(MAX_CHUNKS_PER_INPUT),
            "invalid Reveal commitment count"
        );
        Ok(())
    }

    pub fn from_keys(manifest: &Manifest, keys: &[ChunkKey]) -> Result<Self> {
        let layout = manifest.statement.layout;
        layout.validate()?;
        ensure!(
            keys.len() == layout.chunks()
                && blake3::hash(keys.as_flattened().as_flattened()).as_bytes()
                    == &manifest.statement.objects[0].hash,
            "wrong WOTS object"
        );
        w::check_key(keys).map_err(|pair| anyhow::anyhow!("overlapping WOTS ends {pair:?}"))?;
        Self::from_checked_keys(&manifest.statement.graph, keys)
    }

    pub(super) fn from_checked_keys(graph: &Graph, keys: &[ChunkKey]) -> Result<Self> {
        let op = graph.operator().inner.x_only_public_key().0;
        let mut shards = keys.chunks(MAX_CHUNKS_PER_INPUT);
        let first = shards.next().context("missing first shard")?.to_vec();
        let remaining = shards
            .map(|shard| {
                StarkConnector::reveal(graph.network(), &op, shard, false)
                    .generate_taproot_spend_info()
                    .merkle_root()
                    .context("missing Reveal root")
            })
            .collect::<Result<_>>()?;
        Ok(Self { first, remaining })
    }
}

impl Publication {
    /// Build signing templates from the full WOTS object.
    pub fn build(
        configured: Option<&str>,
        graph: &Graph,
        layout: Layout,
        manifest: &Manifest,
        keys: &[ChunkKey],
        kickoff_input: Input,
        terms: &Terms<'_>,
    ) -> Result<Self> {
        let commitments = RevealCommitments::from_keys(manifest, keys)?;
        let mut publication = Self::from_commitments(
            configured,
            graph,
            layout,
            manifest,
            &commitments,
            kickoff_input,
            terms,
        )?;
        publication.attach_reveal_keys(graph, keys)?;
        Ok(publication)
    }

    /// Only the Operator needs the full scripts to sign Reveal inputs.
    pub fn attach_reveal_keys(&mut self, graph: &Graph, keys: &[ChunkKey]) -> Result<()> {
        let op = graph.operator().inner.x_only_public_key().0;
        let mut shards = keys.chunks(MAX_CHUNKS_PER_INPUT);
        let mut reveals = self.reveals.clone();
        for reveal in &mut reveals {
            ensure!(reveal.paths.is_empty(), "Reveal keys already attached");
            for input in &reveal.tx.input {
                let i = input.previous_output.vout as usize;
                let prev = &self.funding.tx.output[i];
                let shard = shards.next().context("missing Reveal keys")?;
                let connector = StarkConnector::reveal(graph.network(), &op, shard, i == 0);
                let path = spend(&connector, 0, prev.value)?;
                ensure!(path.prev == *prev, "Reveal keys disagree with Funding");
                reveal.paths.push(path);
                reveal.keys.push(shard.to_vec());
            }
        }
        ensure!(shards.next().is_none(), "extra Reveal keys");
        self.reveals = reveals;
        Ok(())
    }

    /// Reconstruct the transactions and all committee signing paths without GC files.
    pub fn from_commitments(
        configured: Option<&str>,
        graph: &Graph,
        layout: Layout,
        manifest: &Manifest,
        commitments: &RevealCommitments,
        kickoff_input: Input,
        terms: &Terms<'_>,
    ) -> Result<Self> {
        manifest.check(configured, graph, layout)?;
        commitments.validate(layout)?;
        let towers = terms.towers.len();
        let budget = kickoff_budget(layout, towers)?;
        ensure!(kickoff_input.amount.to_sat() == budget, "wrong Prekickoff.1 amount");
        let op = graph.operator().inner.x_only_public_key().0;
        let n = terms.committee;
        ensure!(n != op, "operator must not control committee paths");
        let net = graph.network();
        let locks = terms.locks;
        crate::timelocks::validate_stark_timelocks(net, &locks)?;
        let a = ConnectorA::new(net, &op, &n, &locks);
        let challenge = spend(&a, 1, Amount::from_sat(DUST_AMOUNT))?;
        let b = ConnectorB::new(net, &op);
        let c = StarkConnector::funding(net, &n, &op);
        let guardian = GuardianConnector::new(net, &op);
        let f = ConnectorF::new(net, &op, &n, &locks);
        let kickoff = KickoffTransaction::with_budget(
            &KickoffConnector::new(net, &op),
            &a,
            &b,
            &c,
            &guardian,
            &kickoff_input,
            max_watchtower_challenge_cost(towers) + JOIN,
            budget,
        )
        .map_err(err)?;
        let done = StarkConnector::done(net, &n);
        let mut challenges = vec![];
        let mut acks = vec![];
        for (i, &(tower, hash)) in terms.towers.iter().enumerate() {
            ensure!(
                !terms.towers[..i].iter().any(|(k, h)| k == &tower || h == &hash),
                "duplicate Watchtower or ACK lock"
            );
            challenges.push(WatchtowerChallengeConnector::new(net, &op, &tower, &locks));
            acks.push(AckConnector::new(net, &n, hash, &locks));
        }
        let wci = WatchtowerChallengeInitTransaction::with_completion(
            &b,
            &ConnectorE::new(net, &n, terms.guest, &locks),
            &f,
            &challenges,
            &acks,
            kickoff.connector_b_input().map_err(err)?,
            output(&done, JOIN),
        )
        .map_err(err)?;
        let constant = bitcoin_light_client_circuit::hash_operator_constant(
            *graph.id().as_bytes(),
            terms.genesis.to_byte_array(),
            terms.gateway,
            wci.tx().compute_txid().to_byte_array(),
            &terms.towers.iter().map(|(k, _)| k.serialize()).collect::<Vec<_>>(),
        );
        let reject = manifest.statement.reject_hash;
        let d = StarkConnector::dispute(
            net,
            &op,
            NonZeroU16::new(locks.connector_d.try_into()?).context("zero Take2 lock")?,
            reject,
            terms.guest,
            commitments.first[..PUBLIC_CHUNKS].try_into()?,
            &constant,
            &terms.towers.iter().map(|(_, h)| *h).collect::<Vec<_>>(),
        );
        let ranges = layout.shard_ranges();
        // The timeout must leave room for every Reveal and Complete at this layout's size.
        crate::timelocks::validate_assert_timeout(net, &locks, ranges.len().div_ceil(GROUP))?;
        let timeout = NonZeroU16::new(locks.assert_timeout.try_into()?).context("zero timeout")?;
        let gate = StarkConnector::gate(net, &n, timeout);
        let mut funding = Template::new(op, vec![]);
        funding.add(kickoff.connector_c_input().map_err(err)?, &c, 1)?;
        let first = StarkConnector::reveal(net, &op, &commitments.first, true);
        funding.tx.output.push(output(&first, SHARD));
        for (i, root) in commitments.remaining.iter().enumerate() {
            let sats = if (i + 1).is_multiple_of(GROUP) { SHARD } else { SHARD_FEE };
            funding.tx.output.push(TxOut {
                value: Amount::from_sat(sats),
                script_pubkey: ScriptBuf::new_p2tr(
                    SECP256K1,
                    *UNSPENDABLE_TAPROOT_PUBLIC_KEY,
                    Some(*root),
                ),
            });
        }
        funding.tx.output.extend([output(&gate, GATE), p2a_output()]);
        let mut reveals = vec![];
        let k = ranges.len().div_ceil(GROUP);
        let complete_fee = 100 + 80 * (k as u64 + 2);
        let balance = GATE + JOIN + k as u64 * DONE;
        ensure!(balance >= complete_fee + P2A_AMOUNT + DUST_AMOUNT, "insufficient Done balance");
        let mut complete =
            Template::new(n, vec![output(&d, balance - complete_fee - P2A_AMOUNT), p2a_output()]);
        for (group, parts) in ranges.chunks(GROUP).enumerate() {
            let mut reveal = Template::new(op, vec![output(&done, DONE), p2a_output()]);
            for j in 0..parts.len() {
                let source = tx_output_input(&funding.tx, group * GROUP + j).map_err(err)?;
                reveal.input_amount += source.amount;
                reveal.tx.input.push(goat::connectors::base::generate_default_tx_in(&source));
            }
            complete.add(tx_output_input(&reveal.tx, 0).map_err(err)?, &done, 0)?;
            reveals.push(reveal);
        }
        complete.add(tx_output_input(&funding.tx, ranges.len()).map_err(err)?, &gate, 0)?;
        complete.add(wci.completion_input().map_err(err)?, &done, 0)?;
        // A single P2A would leave only 64 non-witness bytes, below relay policy.
        let marker = TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::new_op_return([]) };
        let mut timeout = Template::new(n, vec![marker, p2a_output()]);
        timeout.add(tx_output_input(&funding.tx, ranges.len()).map_err(err)?, &gate, 1)?;
        Ok(Self {
            kickoff,
            wci,
            constant,
            challenge,
            a,
            b,
            c,
            f,
            guardian,
            funding,
            reveals,
            complete,
            timeout,
            d,
            reject,
            towers,
        })
    }
}
/// Convert the legacy goat error without dropping its transaction context.
fn err(e: goat::error::Error) -> anyhow::Error {
    anyhow::anyhow!("{e}")
}

/// Both witnesses spend the same D output and have one external settlement type.
pub enum Evidence<'a> {
    Reject([u8; 16]),
    PublicMismatch { acks: &'a [Vec<u8>], guest: &'a [Vec<u8>], reveal_zero: &'a Transaction },
}

impl Publication {
    /// Use the same A through C and Guardian outputs as Funding and WCI.
    pub fn take1(
        &self,
        peg_in: Input,
        recipient: &bitcoin::Address,
    ) -> Result<goat::transactions::take1::Take1Transaction> {
        let zero = goat::connectors::connector_0::Connector0::new(
            self.a.network,
            &self.a.n_of_n_taproot_public_key,
        );
        goat::transactions::take1::Take1Transaction::new_for_validation(
            &zero,
            &self.a,
            &self.b,
            &self.c,
            &self.guardian,
            peg_in,
            self.kickoff.connector_a_input().map_err(err)?,
            self.kickoff.connector_b_input().map_err(err)?,
            self.kickoff.connector_c_input().map_err(err)?,
            self.kickoff.guardian_connector_input().map_err(err)?,
            recipient,
        )
        .map_err(err)
    }

    /// Freeze the dual-lock template. The Operator signs D, F and Guardian at runtime.
    pub fn take2(
        &self,
        peg_in: Input,
        recipient: &bitcoin::Address,
    ) -> Result<goat::transactions::take2::Take2Transaction> {
        let zero = goat::connectors::connector_0::Connector0::new(
            self.a.network,
            &self.a.n_of_n_taproot_public_key,
        );
        goat::transactions::take2::Take2Transaction::new_for_validation(
            &zero,
            &self.d,
            &self.f,
            &self.guardian,
            peg_in,
            tx_output_input(&self.complete.tx, 0).map_err(err)?,
            self.wci.connector_f_input().map_err(err)?,
            self.kickoff.guardian_connector_input().map_err(err)?,
            recipient,
        )
        .map_err(err)
    }

    /// The nonce, signature and replay order is fixed across all roles. The Operator signs
    /// Funding and every Reveal itself, so the committee signs only Complete and the timeout.
    pub fn committee_inputs(&self) -> impl Iterator<Item = (&Template, usize)> {
        [&self.complete, &self.timeout]
            .into_iter()
            .flat_map(|tx| (0..tx.unsigned().input.len()).map(move |index| (tx, index)))
    }

    pub fn connector_d(&self) -> OutPoint {
        OutPoint::new(self.complete.unsigned().compute_txid(), 0)
    }

    /// Reveal inputs spend this txid, which is fixed before the Operator signs Funding.
    pub fn unsigned_funding(&self) -> &Transaction {
        self.funding.unsigned()
    }

    /// Value of Kickoff.C, the only input of Funding.
    pub fn funding_amount(&self) -> Amount {
        self.funding.input_amount()
    }

    /// The caller supplies the current active-chain A spend, or None after disconnection.
    pub fn funding_for_challenge(&self, confirmed: Option<&Transaction>) -> Result<&Template> {
        let tx = confirmed.context("Challenge not confirmed")?;
        let outpoint = self.kickoff.connector_a_input().map_err(err)?.outpoint;
        let input =
            tx.input.iter().find(|i| i.previous_output == outpoint).context("wrong Kickoff.A")?;
        ensure!(
            input
                .witness
                .taproot_leaf_script()
                .is_some_and(|leaf| leaf.version == LeafVersion::TapScript
                    && leaf.script == self.challenge.script.as_script())
                && input.witness.taproot_control_block() == Some(self.challenge.control.as_slice()),
            "wrong Challenge leaf"
        );
        Ok(&self.funding)
    }

    /// Recover the witness stacks of one Reveal transaction in shard order.
    pub fn reveal_tx_stacks(&self, index: usize, tx: &Transaction) -> Result<Vec<Vec<Vec<u8>>>> {
        let expected = self.reveals.get(index).context("Reveal index out of range")?;
        ensure!(tx.compute_txid() == expected.tx.compute_txid(), "wrong Reveal template");
        let mut stacks = Vec::with_capacity(tx.input.len());
        for input in &tx.input {
            let mut stack = input.witness.to_vec();
            let control = stack.pop().context("missing Reveal control block")?;
            let script = ScriptBuf::from_bytes(stack.pop().context("missing Reveal script")?);
            // Each Reveal spends a single-leaf tree with the fixed internal key.
            let info = taproot::TaprootBuilder::new()
                .add_leaf(0, script.clone())?
                .finalize(SECP256K1, *UNSPENDABLE_TAPROOT_PUBLIC_KEY)
                .map_err(|_| anyhow::anyhow!("invalid Reveal tree"))?;
            let prev = self
                .funding
                .tx
                .output
                .get(input.previous_output.vout as usize)
                .context("Reveal input out of range")?;
            ensure!(
                prev.script_pubkey == ScriptBuf::new_p2tr_tweaked(info.output_key())
                    && info
                        .control_block(&(script, LeafVersion::TapScript))
                        .is_some_and(|block| block.serialize() == control)
                    && stack.pop().is_some(),
                "wrong Reveal witness"
            );
            stacks.push(stack);
        }
        Ok(stacks)
    }

    /// Recover the exact shard order for the accepted GC evaluator.
    pub fn reveal_stacks(&self, txs: &[Transaction]) -> Result<Vec<Vec<Vec<u8>>>> {
        ensure!(txs.len() == self.reveals.len(), "incomplete Reveal set");
        let mut stacks = vec![];
        for (index, tx) in txs.iter().enumerate() {
            stacks.extend(self.reveal_tx_stacks(index, tx)?);
        }
        Ok(stacks)
    }

    /// Build a D spend with optional wallet inputs. Sign wallet inputs after fixing the payout.
    pub fn disprove(
        &self,
        evidence: Evidence<'_>,
        payers: &[Input],
        payout: TxOut,
    ) -> Result<Transaction> {
        let (leaf, mut stack) = match evidence {
            Evidence::Reject(label) => {
                ensure!(
                    hash160::Hash::hash(&label).to_byte_array() == self.reject,
                    "wrong reject label"
                );
                (REJECT, vec![label.to_vec()])
            }
            Evidence::PublicMismatch { acks, guest, reveal_zero } => {
                ensure!(
                    acks.len() == self.towers
                        && guest.len() == goat::assert_scripts::PROVER_SIG_LEN,
                    "incomplete public evidence"
                );
                ensure!(
                    reveal_zero.compute_txid() == self.reveals[0].tx.compute_txid(),
                    "wrong Reveal parent"
                );
                let witness = reveal_zero.input[0].witness.to_vec();
                let end = witness.len().checked_sub(3).context("missing Reveal signature")?;
                let start = end
                    .checked_sub(2 * w::CHAINS * PUBLIC_CHUNKS)
                    .context("missing public chunks")?;
                (PUBLIC_MISMATCH, [acks, guest, &witness[start..end]].concat())
            }
        };
        ensure!(
            stack.len() <= 1000 && stack.iter().all(|item| item.len() <= 520),
            "invalid witness item"
        );
        let source = tx_output_input(&self.complete.tx, 0).map_err(err)?;
        let path = spend(&self.d, leaf, source.amount)?;
        stack.extend([path.script.into_bytes(), path.control]);
        let mut input = self.d.generate_taproot_leaf_tx_in(leaf, &source);
        input.witness = Witness::from_slice(&stack);
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![input],
            output: vec![payout],
        };
        let mut total = source.amount;
        for payer in payers {
            ensure!(
                !tx.input.iter().any(|i| i.previous_output == payer.outpoint),
                "duplicate fee input"
            );
            total = total.checked_add(payer.amount).context("amount overflow")?;
            tx.input.push(goat::connectors::base::generate_default_tx_in(payer));
        }
        ensure!(
            tx.base_size() >= 65
                && tx.weight().to_wu() <= MAX_WEIGHT
                && total
                    >= tx.output[0]
                        .value
                        .checked_add(Amount::from_sat(tx.vsize() as u64))
                        .context("payout overflow")?,
            "invalid Disprove budget"
        );
        Ok(tx)
    }
}

/// Classify an authenticated spend using only txid-committed fields, independent of input order.
pub fn is_disprove(tx: &Transaction, d: OutPoint) -> bool {
    let mut matched = tx.input.iter().filter(|i| i.previous_output == d);
    tx.version.0 >= 2
        && matched
            .next()
            .is_some_and(|i| i.sequence.0 & (0x8000_0000 | DISPROVE_SEQUENCE) == DISPROVE_SEQUENCE)
        && matched.next().is_none()
}
