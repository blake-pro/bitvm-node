#!/usr/bin/env bash
source "$(cd "$(dirname "$0")/.." && pwd)/lib.sh"
"$ROOT/scripts/miner.sh" stop >/dev/null 2>&1 || true
req() { local out id; out=$( set -a; source "$CLI_ENV/user.env"; set +a; "$BIN_DIR/pegin-request" --network regtest --esplora-url "$BTC_CHAIN_URL" request --pegin-amount-sats 1000000 --receiver-evm-address "$OP0_GOAT_ADDRESS" 2>&1 ) || { echo "$out" >&2; return 1; }
  grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' <<<"$out" | head -1; }
prep() { ( set -a; source "$CLI_ENV/user.env"; set +a; "$BIN_DIR/pegin-request" --network regtest --esplora-url "$BTC_CHAIN_URL" prepare --instance-id "$1" 2>&1 ) | tail -1; }
A=$(req) || exit 1; log "instance A $A"
wait_all inst "$A" CommitteesAnswered 600 || exit 1
prep "$A"; wait_mempool 60 || exit 1; mine 1
wait_all inst "$A" UserBroadcastPeginPrepare 240 || exit 1
B=$(req) || exit 1; log "instance B $B (requested while A's setup runs)"
wait_all inst "$B" CommitteesAnswered 600 || exit 1
prep "$B"; wait_mempool 60 || exit 1; mine 1
wait_all inst "$B" UserBroadcastPeginPrepare 240 || exit 1
sA=$(all_inst "$A"); log "A: $sA"
[[ $(grep -o "=UserBroadcastPeginPrepare " <<<"$sA " | wc -l) -eq ${#NODES[@]} ]] || { log "FAIL: A left its ceremony before B's Prepare confirmed, no overlap: $sA"; exit 1; }
log "operator sessions: $(db operator_0 "select substr(hex(instance_id),1,8)||':'||substr(hex(graph_id),1,8) from pending_graph_init" | tr '\n' ' ')"
log "operator build jobs: $(db operator_0 "select substr(aggregate_id,1,8)||':'||action||':'||state from engine_job where action in ('build_graph','ingest_verifier_ready','verifier_setup') and state in ('Pending','Running')" | tr '\n' ' ')"
# each instance: wait for the relayer's Peg-In-Confirm to be broadcast, then confirm it with a block (the fast
# poll otherwise mines before B's confirm reaches the mempool and B stays Presigned with the miner stopped)
confirm() { wait_log committee_0 "Peg-In-Confirm broadcast.*$1\|$1.*Peg-In-Confirm broadcast" 300 || return 1; wait_mempool 120 || return 1; mine 1; }
wait_all inst "$A" Presigned 1500 || { engine_summary; exit 1; }
confirm "$A" || exit 1
wait_all inst "$B" Presigned 1500 || { engine_summary; exit 1; }
confirm "$B" || exit 1
wait_all inst "$A" RelayerL1Broadcasted 240 || exit 1
wait_all inst "$B" RelayerL1Broadcasted 240 || exit 1
mine 1
wait_all inst "$A" RelayerL2Minted 600 || exit 1
wait_all inst "$B" RelayerL2Minted 600 || exit 1
graphsA=$(graph_of_instance "$A") || exit 1
graphsB=$(graph_of_instance "$B") || exit 1
read -r gA kA _ <<<"$graphsA"
read -r gB kB _ <<<"$graphsB"
[[ -n "$gA" && -n "$gB" ]] || { log "FAIL: missing graph for A=$A or B=$B"; exit 1; }
log "graphs: A $(tr '\n' ';' <<<"$graphsA") B $(tr '\n' ';' <<<"$graphsB")"
wait_all graph "$gA" L2Recorded 300 || exit 1
wait_all graph "$gB" L2Recorded 300 || exit 1
echo "$gB" > "$E2E_RUN/graph.txt"
rc=0
[[ -n $kA && -n $kB && $kB -eq $((kA + 1)) ]] || { log "FAIL: graphs not in consecutive slots (A=$kA B=$kB)"; rc=1; }
engine_summary
(( rc == 0 )) || exit 1
log "BACK-TO-BACK DONE A=$A/$gA B=$B/$gB tip=$(tip)"
