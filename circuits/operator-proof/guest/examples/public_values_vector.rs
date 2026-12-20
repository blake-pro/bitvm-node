#![no_main]
zkm_zkvm::entrypoint!(main);

pub fn main() {
    let fields: [[u8; 32]; 3] = zkm_zkvm::io::read();
    for field in fields {
        zkm_zkvm::io::commit(&field);
    }
}
