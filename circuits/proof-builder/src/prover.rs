//! Use the native Poseidon2 proving keys on both CPU and CUDA.
use anyhow::Result;
use zkm_cuda::{ZKMCudaProver, ZKMGpuServer};
use zkm_sdk::poseidon2::{
    ProofWithPublicValues, ProverClient as Cpu, ZKMProvingKey, ZKMVerifyingKey,
};
use zkm_sdk::{ZKM_CIRCUIT_VERSION, ZKMStdin};

pub struct ProverClient {
    pub(crate) cpu: Cpu,
    pub(crate) gpu: Option<ZKMCudaProver>,
}

impl std::fmt::Debug for ProverClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProverClient").field("cuda", &self.gpu.is_some()).finish_non_exhaustive()
    }
}

impl ProverClient {
    /// Select the local backend for standalone proof builders.
    pub fn from_env() -> Self {
        match std::env::var("ZKM_PROVER").unwrap_or_else(|_| "cpu".into()).to_lowercase().as_str() {
            "cpu" | "local" => Self::cpu(),
            "cuda" => Self::cuda(ZKMGpuServer::default()).expect("initialize CUDA prover"),
            other => panic!("unsupported Poseidon2 prover {other}"),
        }
    }

    /// Derive and verify application keys locally even when a GPU performs proving.
    pub fn cpu() -> Self {
        Self { cpu: Cpu::cpu(), gpu: None }
    }

    /// Connect to the assigned server for stateless core proving and compression.
    pub fn cuda(server: ZKMGpuServer) -> Result<Self> {
        let gpu = ZKMCudaProver::new(server).map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(Self { gpu: Some(gpu), ..Self::cpu() })
    }

    /// Bind the application key to the embedded ELF.
    pub fn setup(&self, elf: &[u8]) -> (ZKMProvingKey, ZKMVerifyingKey) {
        self.cpu.setup(elf)
    }

    /// Prove the guest input and preserve the deferred proof order across the CUDA boundary.
    pub(crate) fn prove(
        &self,
        pk: &ZKMProvingKey,
        stdin: &ZKMStdin,
    ) -> Result<(ProofWithPublicValues, u64)> {
        let Some(gpu) = &self.gpu else { return self.cpu.prove_compressed(pk, stdin) };
        let core = gpu.prove_core_stateless(pk, stdin)?;
        let cycles = core.cycles;
        let public_values = core.public_values.clone();
        let deferred = stdin.proofs.iter().map(|(proof, _)| proof.clone()).collect();
        let proof = gpu.compress(&pk.vk, core, deferred)?;
        Ok((
            ProofWithPublicValues { proof, public_values, zkm_version: ZKM_CIRCUIT_VERSION.into() },
            cycles,
        ))
    }

    /// Check the full public digest, version and application key before publication.
    pub fn verify(&self, proof: &ProofWithPublicValues, vk: &ZKMVerifyingKey) -> Result<()> {
        self.cpu.verify(proof, vk)
    }

    /// Drain accumulated CUDA timings between attempts.
    pub(crate) fn take_prove_ms(&self) -> Option<u64> {
        self.gpu.as_ref()?.take_server_prove_ms()
    }
}
