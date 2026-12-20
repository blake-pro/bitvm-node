#![no_std]
#![no_main]
zkm_zkvm::entrypoint!(main);
use state_chain::{state_chain_circuit, StateChainCircuitInput};

pub fn main() {
    let input: StateChainCircuitInput = zkm_zkvm::io::read();
    let output = state_chain_circuit(input);
    zkm_zkvm::io::commit(&output);
}
