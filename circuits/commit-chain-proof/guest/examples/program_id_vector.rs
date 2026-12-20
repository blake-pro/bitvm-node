#![no_main]
zkm_zkvm::entrypoint!(main);

pub fn main() {
    let (vk_hash, version): (Vec<u8>, String) = zkm_zkvm::io::read();
    zkm_zkvm::io::commit(&verifier::program_id(&vk_hash, &version).ok());
}
