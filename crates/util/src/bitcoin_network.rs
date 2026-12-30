//! Configuration and release manifests use "mainnet" where rust-bitcoin uses "bitcoin".
use bitcoin::Network;
use serde::{Deserialize, Deserializer, Serializer};

pub fn parse(network: &str) -> anyhow::Result<Network> {
    match network {
        "mainnet" => Ok(Network::Bitcoin),
        "testnet4" => Ok(Network::Testnet4),
        "signet" => Ok(Network::Signet),
        "regtest" => Ok(Network::Regtest),
        _ => anyhow::bail!(
            "unknown Bitcoin network {network:?}: expected mainnet, testnet4, signet or regtest"
        ),
    }
}

pub fn name(network: Network) -> &'static str {
    match network {
        Network::Bitcoin => "mainnet",
        Network::Testnet => "testnet",
        Network::Testnet4 => "testnet4",
        Network::Signet => "signet",
        Network::Regtest => "regtest",
    }
}

pub fn serialize<S: Serializer>(network: &Network, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(name(*network))
}

pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Network, D::Error> {
    parse(&String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
}
