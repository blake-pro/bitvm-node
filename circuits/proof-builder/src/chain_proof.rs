use anyhow::{Context, Result, ensure};
use bincode::Options;
use std::fs;
use zkm_sdk::poseidon2::{CompressedProof, HashableKey, ZKMVerifyingKey, decode_compressed};
use zkm_sdk::{ZKM_CIRCUIT_VERSION, ZKMStdin};

/// Proof bytes and the sidecars needed to authenticate the chain's public output.
#[derive(Debug)]
pub struct ChainProof {
    pub zkm_proof: Vec<u8>,
    pub zkm_public_values: Vec<u8>,
    pub zkm_vk_hash: Vec<u8>,
    pub zkm_version: String,
}

impl ChainProof {
    /// Loads the proof at `path` and the metadata committed alongside it.
    fn read(path: &str) -> Result<Self> {
        let read = |suffix: &str| {
            fs::read(format!("{path}{suffix}")).with_context(|| format!("read {path}{suffix}"))
        };
        Ok(Self {
            zkm_proof: read("")?,
            zkm_public_values: read(".public_inputs.bin")?,
            zkm_vk_hash: read(".vk_hash.bin")?,
            zkm_version: String::from_utf8(read(".zkm_version.bin")?)
                .with_context(|| format!("invalid Ziren version at {path}"))?,
        })
    }

    /// Enforce the same key binding and exact proof framing for host and deferred verification.
    fn compressed_parts(&self, path: &str) -> Result<(Vec<u8>, ZKMVerifyingKey, CompressedProof)> {
        ensure!(
            self.zkm_version == ZKM_CIRCUIT_VERSION,
            "compressed chain proof {path} uses Ziren {}, expected {ZKM_CIRCUIT_VERSION}",
            self.zkm_version
        );
        let vk_path = format!("{path}.vk.bin");
        let bytes = fs::read(&vk_path).with_context(|| format!("read {vk_path}"))?;
        let vk: ZKMVerifyingKey = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .reject_trailing_bytes()
            .with_limit(bytes.len() as u64)
            .deserialize(&bytes)
            .with_context(|| format!("decode core verifying key at {vk_path}"))?;
        ensure!(vk.bytes32().as_bytes() == self.zkm_vk_hash, "VK hash mismatch at {path}");
        let proof = decode_compressed(&self.zkm_proof)
            .with_context(|| format!("decode compressed chain proof at {path}"))?;
        Ok((bytes, vk, proof))
    }

    /// Loads `path` for a guest and appends any compressed proof to its deferred proof stream.
    /// Call in the same order as the guest verifies its inputs.
    pub fn read_for_guest(path: &str, stdin: &mut ZKMStdin) -> Result<Self> {
        let mut artifact = Self::read(path)?;
        let (_, vk, proof) = artifact.compressed_parts(path)?;
        stdin.write_proof(proof, vk.vk);
        artifact.zkm_proof = Vec::new();
        Ok(artifact)
    }

    /// Verifies the artifact at `path` on the host before returning the public values and ProgramId.
    pub fn read_verified(path: &str) -> Result<(Vec<u8>, verifier::ProgramId)> {
        let artifact = Self::read(path)?;
        let program_id = {
            let (vk_bytes, _, _) = artifact.compressed_parts(path)?;
            zkm_verifier::StarkVerifier::verify_blake3(
                &artifact.zkm_proof,
                &artifact.zkm_public_values,
                &vk_bytes,
            )
            .map_err(|err| anyhow::anyhow!("verify compressed chain proof at {path}: {err:?}"))?;
            verifier::program_id(&artifact.zkm_vk_hash, &artifact.zkm_version)
                .map_err(anyhow::Error::msg)?
        };
        Ok((artifact.zkm_public_values, program_id))
    }
}
