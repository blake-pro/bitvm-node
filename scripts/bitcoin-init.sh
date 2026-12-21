#!/bin/bash
set -euo pipefail
RPC_USER=111111
RPC_PSWD=111111

bitcoind -daemon \
   -server=1  \
   -acceptnonstdtxn=0 \
   -datadir=/bitcoin \
   -regtest=1 \
   -txindex=1 \
   -listen=0 -networkactive=0 -minrelaytxfee=0.00001 -fallbackfee=0.00002 \
   -rpcallowip=0.0.0.0/0 \
   -rpcbind=0.0.0.0 \
   -rpcuser=$RPC_USER \
   -rpcpassword=$RPC_PSWD


btc() { bitcoin-cli -regtest -datadir=/bitcoin -rpcuser="$RPC_USER" -rpcpassword="$RPC_PSWD" "$@"; }
trap 'btc stop || true' TERM INT EXIT
btc -rpcwait -rpcwaittimeout=60 getblockcount
btc getnetworkinfo | grep '"version": 310000,'
if ! btc -rpcwallet=alice getwalletinfo >/dev/null 2>&1; then
    btc loadwallet alice || btc -named createwallet wallet_name=alice load_on_startup=true
fi
if (( $(btc getblockcount) < 101 )); then
    btc -rpcwallet=alice -generate 101
    btc -rpcwallet=alice sendtoaddress bcrt1qhnmlpxyxdntekge4u24m4a7yk6elc3zs4v89e7fqja8vagfnrs8sq28cwd 20
fi
while btc -rpcwallet=alice -generate 1; do sleep 60; done
