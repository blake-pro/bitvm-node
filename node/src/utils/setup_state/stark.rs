//! The only publishable result is the witness read back from a committed journal.
use crate::{env::stark_network, gc_artifact_store::GcArtifactStore};
use anyhow::{Result, ensure};
use bitcoin::{
    OutPoint,
    hashes::{Hash, sha256},
};
use bitvm_lib::stark_gc::{
    Digest, Graph,
    adapter::{Circuit, Operator},
    input_scheme::{AssertInputScheme, VERSION},
    validity_proof::Manifest,
};
use goat::{
    assert_scripts::OperatorCommitPubinSecretKey,
    wots::{Wots, Wots96},
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use store::{WotsPurpose, WotsScope, WotsShard, localdb::LocalDB};

pub struct StarkSigning<'a> {
    db: &'a LocalDB,
    store: &'a GcArtifactStore,
    circuit: &'a Circuit,
    graph: &'a Graph,
    manifest: &'a Manifest,
}

/// The order of outpoints is also the order of the frozen WOTS key ranges.
pub struct AssertFreeze<'a> {
    pub proof: &'a [u8],
    pub tape: &'a [u8],
    pub public: &'a [u8; 96],
    pub outpoints: &'a [OutPoint],
}

#[derive(Serialize, Deserialize)]
struct Record {
    manifest: Digest,
    version: u16,
    public: Vec<u8>,
    proof: Vec<u8>,
    message: Vec<u8>,
    ranges: Vec<std::ops::Range<usize>>,
    outpoints: Vec<OutPoint>,
}

impl Record {
    /// Both independent signing domains must bind the same setup and 96 public bytes.
    fn binding(&self) -> Digest {
        let mut h = blake3::Hasher::new_derive_key("GOAT STARK WOTS shared binding v1");
        h.update(&self.manifest);
        h.update(&self.public);
        *h.finalize().as_bytes()
    }
}

impl<'a> StarkSigning<'a> {
    /// Match the independently accepted setup before authorizing either WOTS domain.
    pub fn new(
        db: &'a LocalDB,
        store: &'a GcArtifactStore,
        graph: &'a Graph,
        circuit: &'a Circuit,
        manifest: &'a Manifest,
        agreed: Digest,
        lock: [u8; 20],
    ) -> Result<Self> {
        store.verify(graph, circuit, manifest, agreed, lock, None)?;
        Ok(Self { db, store, circuit, graph, manifest })
    }

    fn scope(&self, purpose: WotsPurpose, key_id: Digest) -> WotsScope {
        WotsScope { network: self.graph.network(), graph: self.graph.id(), purpose, key_id }
    }

    /// Freeze CommitPubin independently of the proof, which is not known yet.
    pub async fn commit_pubin(
        &self,
        key: &OperatorCommitPubinSecretKey,
        public: &[u8; 96],
        outpoint: OutPoint,
    ) -> Result<WotsScope> {
        self.graph.validate(Some(&stark_network()?))?;
        let id =
            sha256::Hash::hash(Wots96::generate_public_key(key).as_flattened()).to_byte_array();
        let scope = self.scope(WotsPurpose::CommitPubin, id);
        let record = Record {
            manifest: self.manifest.commitment,
            version: VERSION,
            public: public.to_vec(),
            proof: vec![],
            message: vec![],
            ranges: vec![],
            outpoints: vec![outpoint],
        };
        let bytes = bincode::serialize(&record)?;
        if !self.db.freeze_wots(scope, &bytes, 1, record.binding()).await?.ready {
            let witness = Wots96::sign_to_raw_witness(key, public).to_vec();
            let shard =
                WotsShard { outpoint, witness: bincode::serialize(&witness)?, confirmed: false };
            self.db.persist_wots(scope, &bytes, &[shard]).await?;
        }
        Ok(scope)
    }

    /// Sign a candidate in memory so the caller can evaluate it before `freeze_assert`.
    /// Nothing is persisted and the stacks must not leave the process: the only
    /// publishable witness is still the one read back from the journal.
    pub fn candidate(
        &self,
        input: &AssertFreeze<'_>,
        master: &Digest,
    ) -> Result<Vec<Vec<Vec<u8>>>> {
        let network = stark_network()?;
        self.graph.validate(Some(&network))?;
        let message = self.circuit.encode(input.tape, input.public)?;
        Operator::derive(Some(&network), self.graph, master)?.sign_frozen(
            Some(&network),
            self.manifest,
            input.public,
            &message,
        )
    }

    pub async fn freeze_assert(&self, input: AssertFreeze<'_>) -> Result<WotsScope> {
        self.graph.validate(Some(&stark_network()?))?;
        ensure!(!input.proof.is_empty(), "empty final proof");
        let layout = self.manifest.statement.layout;
        let ranges = layout.shard_ranges();
        ensure!(
            input.outpoints.len() == ranges.len()
                && input.outpoints.iter().collect::<HashSet<_>>().len() == ranges.len(),
            "wrong reveal outpoints"
        );
        let message = self.circuit.encode(input.tape, input.public)?;
        let record = Record {
            manifest: self.manifest.commitment,
            version: VERSION,
            public: input.public.to_vec(),
            proof: input.proof.to_vec(),
            message,
            ranges,
            outpoints: input.outpoints.to_vec(),
        };
        let scope = self.scope(WotsPurpose::Assert, self.manifest.statement.objects[0].hash);
        self.db
            .freeze_wots(
                scope,
                &bincode::serialize(&record)?,
                record.ranges.len().try_into()?,
                record.binding(),
            )
            .await?;
        Ok(scope)
    }

    pub async fn assert_started(&self) -> Result<bool> {
        self.db
            .wots_used(self.scope(WotsPurpose::Assert, self.manifest.statement.objects[0].hash))
            .await
    }

    /// Recover after a crash from the private record, without calling the prover.
    pub async fn sign_assert(&self, master: &Digest) -> Result<WotsScope> {
        let network = stark_network()?;
        let scope = self.scope(WotsPurpose::Assert, self.manifest.statement.objects[0].hash);
        let frozen = self.db.frozen_wots(scope).await?;
        let record = self.decode(scope, &frozen.bytes)?;
        if !frozen.ready {
            let op = Operator::derive(Some(&network), self.graph, master)?;
            let public = record.public.as_slice().try_into()?;
            let stacks = op.sign_frozen(Some(&network), self.manifest, public, &record.message)?;
            let mut shards = Vec::with_capacity(stacks.len());
            for (stack, outpoint) in stacks.iter().zip(record.outpoints) {
                shards.push(WotsShard {
                    outpoint,
                    witness: bincode::serialize(stack)?,
                    confirmed: false,
                });
            }
            self.db.persist_wots(scope, &frozen.bytes, &shards).await?;
        }
        Ok(scope)
    }

    /// Refuse missing, stale or cross-graph recovery material before replay.
    fn decode(&self, scope: WotsScope, bytes: &[u8]) -> Result<Record> {
        let r: Record = bincode::deserialize(bytes)?;
        ensure!(
            r.manifest == self.manifest.commitment && r.version == VERSION && r.public.len() == 96,
            "wrong signing domain"
        );
        if scope.purpose == WotsPurpose::Assert {
            let layout = self.manifest.statement.layout;
            ensure!(
                scope.key_id == self.manifest.statement.objects[0].hash
                    && !r.proof.is_empty()
                    && r.ranges == layout.shard_ranges()
                    && r.ranges.len() == r.outpoints.len(),
                "inconsistent frozen layout"
            );
            layout.check(&r.message, r.public.as_slice().try_into()?)?;
        } else {
            ensure!(r.outpoints.len() == 1 && r.proof.is_empty(), "wrong CommitPubin record");
        }
        Ok(r)
    }

    /// Only return missing inputs. Confirmations may regress, signatures cannot.
    pub async fn pending(
        &self,
        scope: WotsScope,
        confirmed: &HashSet<OutPoint>,
    ) -> Result<Vec<WotsShard>> {
        self.graph.validate(Some(&stark_network()?))?;
        ensure!(scope.graph == self.graph.id(), "wrong signing graph");
        let frozen = self.db.frozen_wots(scope).await?;
        let record = self.decode(scope, &frozen.bytes)?;
        self.store.verify(
            self.graph,
            self.circuit,
            self.manifest,
            self.manifest.commitment,
            self.manifest.statement.reject_hash,
            None,
        )?;
        let shards = self.db.reconcile_wots(scope, confirmed).await?;
        ensure!(shards.iter().map(|s| s.outpoint).eq(record.outpoints), "wrong signed outpoints");
        Ok(shards.into_iter().filter(|s| !s.confirmed).collect())
    }
}
