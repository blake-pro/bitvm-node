//! Keep private signing state separate from the shared setup artifacts.
mod stark;
pub use stark::{AssertFreeze, StarkSigning};
