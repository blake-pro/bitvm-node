#!/usr/bin/env bash
# The authenticated prover is managed independently of the node processes.
set -euo pipefail
source "$(cd "$(dirname "$0")" && pwd)/localnet.env"
case ${1:-status} in
  check)
    [[ $BITCOIN_NETWORK == regtest && $GOAT_BACKEND == anvil && $MIN_REQUIRED_VERIFIER == 1 ]] || {
      echo "STARK localnet requires regtest, anvil and one verifier" >&2; exit 1; }
    [[ $STARK_CIRCUIT_TAPE == /* && -s $STARK_CIRCUIT_TAPE && -f $STARK_CIRCUIT_TAPE &&
       $STARK_OPERATOR_PROOF_DIR == /* && -d $STARK_OPERATOR_PROOF_DIR &&
       $OPERATOR_VK_HASH =~ ^(0x)?[[:xdigit:]]{64}$ && -n $OPERATOR_ZKM_VERSION ]] || {
      echo "Set STARK_CIRCUIT_TAPE, STARK_OPERATOR_PROOF_DIR, OPERATOR_VK_HASH and OPERATOR_ZKM_VERSION" >&2; exit 1; }
    curl --fail --silent --show-error --max-time 5 "${GOAT_PROOF_BUILD_URL%/}/" >/dev/null ;;
  status) echo "proof-builder external" ;;
  *) echo "Usage: proof-builder.sh check|status" >&2; exit 2 ;;
esac
