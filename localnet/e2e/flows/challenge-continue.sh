#!/usr/bin/env bash
# Challenge flow continuation: the withdraw is already initialized (kickoff queued or broadcast). Same steps as
# flows/challenge.sh from the kickoff broadcast on.
source "$(cd "$(dirname "$0")/.." && pwd)/lib.sh"
gid=${1:?graph id}; MODE=${2:-valid}
"$ROOT/scripts/miner.sh" stop >/dev/null 2>&1 || true
wait_log operator_0 "Pre-Kickoff and Kickoff broadcast.*$gid\|$gid.*Pre-Kickoff and Kickoff broadcast" 240 || { engine_summary; exit 1; }
wait_mempool 60 || exit 1
mine 1; K=$(tip)
wait_all graph "$gid" OperatorKickOff 180 || exit 1
mine 1
wait_log committee_0 "$gid.*proceedWithdraw sent\|proceedWithdraw sent.*$gid" 180 || { engine_summary; exit 1; }
log "challenger_0 submitting Challenge at tip=$(tip) (< K+2=$((K+2)))"
out=$(set -a; source "$CLI_ENV/challenger.env" && "$BIN_DIR/challenge" --rpc-url "$(rpc_url challenger_0)" --graph-id "$gid" 2>&1) || { echo "$out" >&2; exit 1; }
txid=$(sed -nE 's/^Challenge tx broadcasted: ([[:xdigit:]]{64})$/\1/p' <<<"$out")
[[ -n $txid ]] || { log "missing challenge txid in CLI output: $out"; exit 1; }
mine 1
block=$($BCLI getbestblockhash) || exit 1
$BCLI getblock "$block" 1 | jq -e --arg txid "$txid" '.tx | index($txid) != null' >/dev/null || { log "challenge $txid missing from block $block"; exit 1; }
log "confirmed Challenge $txid for graph $gid"
wait_log operator_0 "$gid.*Watchtower-Challenge-Init broadcast\|Watchtower-Challenge-Init broadcast.*$gid" 240 || { engine_summary; exit 1; }
wait_mempool 60 || exit 1
mine 1; W=$(tip); log "WCI confirmed at W=$W; waiting for the Watchtower proof"
wait_log watchtower_0 "$gid.*Watchtower-Challenge broadcast\|Watchtower-Challenge broadcast.*$gid" 300 || { engine_summary; exit 1; }
wait_mempool 60 || exit 1
mine 1
wait_log operator_0 "$gid.*Operator-Challenge-ACK broadcast\|Operator-Challenge-ACK broadcast.*$gid" 240 || { engine_summary; exit 1; }
wait_mempool 60 || exit 1
mine 1
# commit-pubin needs the watchtower challenge buried 2 blocks (= challenger commit timeout at W+3): keep the
# challenger out of the race, as the runbook does.
"$ROOT/scripts/nodes.sh" stop challenger_0 >/dev/null 2>&1; log "challenger_0 stopped for the pubin block"
mine 1; log "tip $(tip) = W+3"
wait_log operator_0 "$gid.*Operator-Commit-Pubin broadcast\|Operator-Commit-Pubin broadcast.*$gid" 240 || { engine_summary; NODES_SH start challenger_0 >/dev/null 2>&1; exit 1; }
wait_mempool 60 || exit 1
mine 1
NODES_SH start challenger_0 >/dev/null 2>&1
wait_log operator_0 "$gid.*Reveal batch broadcast" 900 || { engine_summary; exit 1; }
# Each block can include only part of the Reveal set.
for i in $(seq 1 10); do
  [[ -n "$(mempool)" ]] || break
  mine 1
done
wait_log operator_0 "$gid.*Complete broadcast" 300 || { engine_summary; exit 1; }
mine 1
  wait_log challenger_0 "$gid.*valid proof and matching public inputs\|valid proof and matching public inputs.*$gid" 240 || { engine_summary; exit 1; }
  for i in $(seq 1 15); do
    if fresh_log operator_0 | grep -q "Take-2 broadcast"; then break; fi
    sleep 20; mine 1
  done
  wait_log operator_0 "$gid.*Take-2 broadcast\|Take-2 broadcast.*$gid" 120 || { engine_summary; exit 1; }
  [[ -n "$(mempool)" ]] && mine 1
  wait_all graph "$gid" OperatorTake2 180 || exit 1
  mine 1
  wait_log committee_0 "$gid.*finishWithdrawUnhappyPath sent\|finishWithdrawUnhappyPath sent.*$gid" 240 || { engine_summary; exit 1; }
engine_summary
log "CHALLENGE FLOW ($MODE) DONE graph=$gid tip=$(tip)"
