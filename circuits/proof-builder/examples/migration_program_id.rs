use anyhow::{Context, Result};
use zkm_sdk::{
    ZKM_CIRCUIT_VERSION,
    poseidon2::{HashableKey, ProverClient},
};

fn main() -> Result<()> {
    let elf = std::fs::read(std::env::args_os().nth(1).context("expected a guest ELF path")?)?;
    let (_, vk) = ProverClient::cpu().setup(&elf);
    let id = verifier::program_id(vk.bytes32().as_bytes(), ZKM_CIRCUIT_VERSION)
        .map_err(anyhow::Error::msg)?;
    println!("{}", hex::encode(id));
    Ok(())
}
