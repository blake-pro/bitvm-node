#![no_main]
zkm_zkvm::entrypoint!(main);

pub fn main() {
    let bytes: Vec<u8> = zkm_zkvm::io::read();
    assert_eq!(bytes.len(), 68);
    zkm_zkvm::io::commit_slice(&bytes);
}
