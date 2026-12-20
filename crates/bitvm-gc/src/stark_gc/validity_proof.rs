//! M=1 binds a transcript for agreement only. It cannot certify correct garbling.
use super::{Digest, Graph, input_scheme::Layout, wots_translation::TABLE_BYTES};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Object {
    pub bytes: u64,
    pub hash: Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Statement {
    pub graph: Graph,
    pub layout: Layout,
    /// In order: public WOTS ends, translation records and gate ciphertexts.
    pub objects: [Object; 3],
    pub constants: [[u8; 16]; 2],
    pub reject_hash: [u8; 20],
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub statement: Statement,
    pub commitment: Digest,
}

/// The graph UUID and commitment are the relative object namespace.
impl Manifest {
    pub fn prefix(&self) -> String {
        format!("{}/{}", self.statement.graph.id(), hex::encode(self.commitment))
    }

    /// Compare the complete statement against the locally authorized graph and layout.
    pub fn check(&self, configured: Option<&str>, graph: &Graph, layout: Layout) -> Result<()> {
        graph.validate(configured)?;
        layout.validate()?;
        ensure!(
            &self.statement.graph == graph && self.statement.layout == layout,
            "wrong graph, circuit or layout"
        );
        ensure!(self.statement.objects.map(|o| o.bytes) == sizes(layout), "wrong GC object sizes");
        M1.verify(self)
    }
}

/// Exact lengths allow admission before the first chunk is generated or fetched.
pub fn sizes(layout: Layout) -> [u64; 3] {
    let n = layout.chunks() as u64;
    [n * 200, 16 + n * TABLE_BYTES as u64, u64::from(layout.gates) * 16]
}

pub trait GarblingValidityProof {
    fn commit(&self, statement: &Statement) -> Result<Digest>;
    fn verify(&self, manifest: &Manifest) -> Result<()>;
}

pub struct M1;
impl GarblingValidityProof for M1 {
    fn commit(&self, statement: &Statement) -> Result<Digest> {
        let mut h = blake3::Hasher::new_derive_key("GOAT STARK GC M=1 transcript v1");
        h.update(&bincode::serialize(statement)?);
        Ok(*h.finalize().as_bytes())
    }
    fn verify(&self, manifest: &Manifest) -> Result<()> {
        ensure!(
            self.commit(&manifest.statement)? == manifest.commitment,
            "M=1 transcript mismatch"
        );
        Ok(())
    }
}
