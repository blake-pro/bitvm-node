use anyhow::Context;
use proof_builder::LongRunning;
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct ProofBuilderConfig {
    pub header_chain: header_chain_proof::Args,
    pub commit_chain: commit_chain_proof::Args,
    pub state_chain: state_chain_proof::Args,
    pub watchtower: watchtower_proof::Args,
    pub operator: operator_proof::Args,
}

impl ProofBuilderConfig {
    pub(crate) fn new(url: &str) -> anyhow::Result<Self> {
        Self::load(url)
    }

    fn load(url: &str) -> anyhow::Result<Self> {
        let content =
            std::fs::read_to_string(url).context(format!("Failed to read config file: {url}"))?;
        Ok(toml::from_str(&content)?)
    }

    pub(crate) fn run_next<R: LongRunning + serde::Serialize>(
        args: R,
        name: String,
    ) -> anyhow::Result<R> {
        let new_args = args.rotate();
        let contents = toml::to_string_pretty(&new_args)?;
        std::fs::write(format!("{name}.ckpt"), contents)?;
        Ok(new_args)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitcoin_network_round_trips_across_proof_hosts() {
        let example = include_str!("../proof-builder.toml.example");
        for name in ["mainnet", "testnet4", "signet", "regtest"] {
            let input = example.replace("regtest", name);
            let config: ProofBuilderConfig = toml::from_str(&input).unwrap();
            let network = util::bitcoin_network::parse(name).unwrap();
            assert_eq!(config.header_chain.bitcoin_network, network);
            assert_eq!(config.commit_chain.bitcoin_network, network);
            assert_eq!(config.watchtower.bitcoin_network, network);
            assert_eq!(config.operator.bitcoin_network, network);
            let saved = toml::to_string(&config).unwrap();
            assert_eq!(saved.matches(&format!(r#"bitcoin_network = "{name}""#)).count(), 4);
        }
        assert!(
            toml::from_str::<ProofBuilderConfig>(&example.replace("regtest", "bitcoin")).is_err()
        );
    }

    #[test]
    fn header_chain_local_preference_is_optional() {
        let example = include_str!("../proof-builder.toml.example");
        let without_option = example.replace("prefer_local_headers_on_init = false", "");
        let config: ProofBuilderConfig = toml::from_str(&without_option).unwrap();
        assert!(!config.header_chain.prefer_local_headers_on_init);

        let enabled = example
            .replace("prefer_local_headers_on_init = false", "prefer_local_headers_on_init = true");
        let config: ProofBuilderConfig = toml::from_str(&enabled).unwrap();
        assert!(config.header_chain.prefer_local_headers_on_init);
    }
}
