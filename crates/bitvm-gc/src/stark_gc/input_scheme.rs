//! The first eleven chunks contain only the public digest and eight zero bits.
use super::wots_translation::CHUNK_BITS;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

pub const PUBLIC_CHUNKS: usize = 11;
pub const MAX_CHUNKS_PER_INPUT: usize = 49;
pub const VERSION: u16 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Layout {
    pub version: u16,
    pub input_bits: u32,
    pub gates: u32,
}

impl Layout {
    /// Count the public and witness chunks separately to prevent a shared signing key.
    pub fn chunks(self) -> usize {
        PUBLIC_CHUNKS + (self.input_bits as usize).saturating_sub(256).div_ceil(CHUNK_BITS)
    }

    /// Validate the locally compiled size before deriving any remote allocation.
    pub fn validate(self) -> Result<()> {
        ensure!(
            self.version == VERSION
                && (257..=16_777_216).contains(&self.input_bits)
                && self.gates > 0,
            "unsupported STARK input layout"
        );
        Ok(())
    }

    /// Encode little-endian circuit inputs with zeroes in both padding regions.
    pub fn encode(self, bits: &[bool]) -> Result<Vec<u8>> {
        self.validate()?;
        ensure!(bits.len() == self.input_bits as usize, "wrong circuit input length");
        let mut bytes = vec![0; self.chunks() * 3];
        for (i, bit) in bits.iter().enumerate() {
            let offset = if i >= 256 { i + 8 } else { i };
            bytes[offset / 8] |= u8::from(*bit) << (offset % 8);
        }
        Ok(bytes)
    }

    /// Check a frozen message against the Operator's complete 96-byte output.
    pub fn check(self, bytes: &[u8], public: &[u8; 96]) -> Result<()> {
        self.validate()?;
        ensure!(
            bytes.len() == self.chunks() * 3 && bytes[..32] == *blake3::hash(public).as_bytes(),
            "wrong digest or message length"
        );
        ensure!(
            bytes[32] == 0
                && (self.input_bits as usize + 8..bytes.len() * 8)
                    .all(|i| bytes[i / 8] & (1 << (i % 8)) == 0),
            "nonzero WOTS padding"
        );
        Ok(())
    }
}

/// Bind the Reveal chunk ordering to the signature and its chain witness.
pub trait AssertInputScheme {
    fn shard_ranges(&self) -> Vec<std::ops::Range<usize>>;
    fn parse_shard(
        &self,
        part: usize,
        items: &[Vec<u8>],
    ) -> Result<super::wots_translation::Signature>;
}

impl AssertInputScheme for Layout {
    fn shard_ranges(&self) -> Vec<std::ops::Range<usize>> {
        (0..self.chunks())
            .step_by(MAX_CHUNKS_PER_INPUT)
            .map(|i| i..(i + MAX_CHUNKS_PER_INPUT).min(self.chunks()))
            .collect()
    }
    fn parse_shard(
        &self,
        part: usize,
        items: &[Vec<u8>],
    ) -> Result<super::wots_translation::Signature> {
        self.validate()?;
        let start = part
            .checked_mul(MAX_CHUNKS_PER_INPUT)
            .filter(|i| *i < self.chunks())
            .ok_or_else(|| anyhow::anyhow!("unknown shard"))?;
        super::wots_translation::Signature::from_stack(
            items,
            (self.chunks() - start).min(MAX_CHUNKS_PER_INPUT),
        )
        .ok_or_else(|| anyhow::anyhow!("invalid WOTS stack"))
    }
}
