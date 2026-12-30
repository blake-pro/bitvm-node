use serde::{Deserialize, Serialize};
use strum::{Display, EnumString};

#[derive(Debug, Serialize, Deserialize, Clone, Hash, Eq, PartialEq, Display, EnumString)]
pub enum Actor {
    Committee,
    Operator,
    #[serde(alias = "Verifier")]
    #[strum(to_string = "Challenger", serialize = "Verifier")]
    Challenger,
    Watchtower,
    Publisher,
    All,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenger_accepts_the_old_name_but_emits_the_new_one() {
        for name in ["Challenger", "Verifier"] {
            assert_eq!(name.parse::<Actor>().unwrap(), Actor::Challenger);
            assert_eq!(serde_json::from_value::<Actor>(name.into()).unwrap(), Actor::Challenger);
        }
        assert_eq!(Actor::Challenger.to_string(), "Challenger");
        assert_eq!(serde_json::to_value(Actor::Challenger).unwrap(), "Challenger");
    }
}
