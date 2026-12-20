# Source from the repository root before building the Watchtower or Operator.
# The Commit guest has no dependency on the authorization value it supplies.
unset ZKM_IMM_WRAP_VK BITVM_COMPRESSED_COMMIT_PROGRAM_ID
if [[ "${ZKM_SKIP_PROGRAM_BUILD:-}" == true ]]; then
    echo "STARK builds require fresh guests" >&2
    return 1
fi
BITVM_COMPRESSED_COMMIT_PROGRAM_ID="$(
    RUST_LOG=off ZKM_PROVER=cpu cargo run --quiet --locked --release \
        -p commit-chain-proof --bin commit-chain-proof -- --print-program-id
)" || return 1
if [[ ! "$BITVM_COMPRESSED_COMMIT_PROGRAM_ID" =~ ^[0-9a-f]{64}$ ]]; then
    echo "Invalid Commit ProgramId" >&2
    return 1
fi
export BITVM_COMPRESSED_COMMIT_PROGRAM_ID
