use zkm_build::{BuildArgs, build_program_with_args};

fn main() {
    build_program_with_args("../guest", BuildArgs { locked: true, ..Default::default() });
}
