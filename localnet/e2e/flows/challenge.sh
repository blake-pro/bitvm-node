#!/usr/bin/env bash
source "$(cd "$(dirname "$0")/.." && pwd)/lib.sh"
gid=${1:?graph id}; MODE=${2:-valid}
[[ $MODE == valid ]] || { echo "Use the strict Core fixture for negative evidence" >&2; exit 2; }
"$ROOT/scripts/miner.sh" stop >/dev/null 2>&1 || true
topup_pegbtc
log "tip $(tip); MODE=$MODE; initWithdraw on graph $gid"
( set -a; source "$CLI_ENV/operator.env"; set +a; "$BIN_DIR/pegout" --rpc-url "$(rpc_url operator_0)" once --graph-id "$gid" 2>&1 ) | tail -2
exec "$ROOT/e2e/flows/challenge-continue.sh" "$gid" "$MODE"
