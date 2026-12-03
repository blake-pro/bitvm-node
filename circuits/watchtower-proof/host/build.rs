use zkm_build::build_program;

fn main() {
    println!("cargo:rerun-if-env-changed=BITVM_COMPRESSED_COMMIT_PROGRAM_ID");
    build_program("../guest");
}
