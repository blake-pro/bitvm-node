//! Single-verifier STARK disputes on the networks `dev` accepts. Legacy graph callers remain
//! separate until node cutover.
pub mod adapter;
pub mod input_scheme;
pub mod publication;
mod stream;
pub mod validity_proof;
pub mod watchtower;
pub mod wots_translation;
use anyhow::{Result, ensure};
use bitcoin::{Network, PublicKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub type Digest = [u8; 32];

/// Set to `1` to let the M=1 prototype run on Bitcoin mainnet.
pub const ENV_ALLOW_MAINNET: &str = "STARK_GC_ALLOW_MAINNET";

/// Require an explicit runtime network and an independently checked graph network that agree.
///
/// With M=1 the verifier cannot tell whether the Operator garbled the right circuit, so mainnet
/// is refused unless [`ENV_ALLOW_MAINNET`] is set.
pub fn require_network(configured: Option<&str>, graph: Network) -> Result<()> {
    let network = match configured {
        Some("bitcoin") => Network::Bitcoin,
        Some("testnet4") => Network::Testnet4,
        Some("signet") => Network::Signet,
        Some("regtest") => Network::Regtest,
        Some(other) => anyhow::bail!("unknown BITCOIN_NETWORK {other:?}"),
        None => anyhow::bail!("M=1 requires an explicit BITCOIN_NETWORK"),
    };
    ensure!(network == graph, "graph network {graph} differs from BITCOIN_NETWORK {network}");
    ensure!(
        network != Network::Bitcoin || std::env::var(ENV_ALLOW_MAINNET).as_deref() == Ok("1"),
        "the M=1 prototype refuses mainnet unless {ENV_ALLOW_MAINNET}=1"
    );
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Graph {
    network: Network,
    id: Uuid,
    operator: PublicKey,
    verifier: PublicKey,
    circuit: Digest,
}

impl Graph {
    /// Bind the circuit and the single distinct verifier before creating any keys.
    pub fn new(
        configured: Option<&str>,
        network: Network,
        id: Uuid,
        operator: PublicKey,
        verifiers: &[PublicKey],
        circuit: Digest,
    ) -> Result<Self> {
        require_network(configured, network)?;
        let [verifier] = verifiers else { anyhow::bail!("expected exactly one verifier") };
        ensure!(
            !id.is_nil()
                && verifier.inner.x_only_public_key().0 != operator.inner.x_only_public_key().0
                && operator.compressed
                && verifier.compressed,
            "invalid graph identity"
        );
        Ok(Self { network, id, operator, verifier: *verifier, circuit })
    }

    /// Recheck a deserialized graph against the local configuration.
    pub fn validate(&self, configured: Option<&str>) -> Result<()> {
        Self::new(configured, self.network, self.id, self.operator, &[self.verifier], self.circuit)
            .map(|_| ())
    }

    pub fn id(&self) -> Uuid {
        self.id
    }
    pub fn circuit(&self) -> Digest {
        self.circuit
    }
    pub fn operator(&self) -> PublicKey {
        self.operator
    }
    pub fn verifier(&self) -> PublicKey {
        self.verifier
    }
    pub fn network(&self) -> Network {
        self.network
    }
}

/// Small binary-field equality program exercising the same translation and gate stream as Narrow.
#[cfg(any(test, feature = "test-fixtures"))]
pub fn sample_tape(public: &[u8; 96], valid: bool) -> Vec<u8> {
    let mut tape = b"ZTAP\x02\0\0\0".to_vec();
    // Eleven inputs span two Reveal shards, including an incomplete last shard.
    const WORDS: u32 = 11;
    tape.extend(u64::from(2 * WORDS - 1).to_le_bytes());
    for i in 0..WORDS {
        tape.push(0);
        tape.extend(u64::from(i).to_le_bytes());
    }
    let mut acc = 0;
    for i in 1..WORDS {
        let op = if i == WORDS - 1 { 4 } else { 1 };
        tape.extend([op, 0]);
        tape.extend(u32::to_le_bytes(acc));
        tape.push(0);
        tape.extend(i.to_le_bytes());
        acc = WORDS + i - 1;
    }
    let h = *blake3::hash(public).as_bytes();
    let mut words = [0u128; WORDS as usize];
    words[0] = u128::from_le_bytes(h[..16].try_into().unwrap());
    words[1] = u128::from_le_bytes(h[16..].try_into().unwrap());
    words[WORDS as usize - 1] = words[0] ^ words[1] ^ u128::from(!valid);
    tape.extend(u64::from(WORDS).to_le_bytes());
    for word in words {
        tape.extend(word.to_le_bytes());
    }
    tape.extend(u64::from(2 * WORDS - 2).to_le_bytes());
    for word in words {
        tape.extend(word.to_le_bytes());
    }
    let mut sum = words[0];
    for word in &words[1..WORDS as usize - 1] {
        sum ^= word;
        tape.extend(sum.to_le_bytes());
    }
    tape
}

#[cfg(test)]
mod tests;
