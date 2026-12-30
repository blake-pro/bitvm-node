use zkm_build::{BuildArgs, build_program_with_args};

fn main() {
    println!("cargo:rerun-if-env-changed=BITCOIN_NETWORK");
    println!("cargo:rerun-if-env-changed=BITVM_COMPRESSED_COMMIT_PROGRAM_ID");
    build_program_with_args("../guest", BuildArgs { locked: true, ..Default::default() });
}
