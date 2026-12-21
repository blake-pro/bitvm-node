#!/usr/bin/env bash
# Match the Rust IGateway tuple and event before broadcasting a local deployment.
set -euo pipefail
jq -e '
  def abi($name): [.abi[] | select(.name == $name)] | select(length == 1) | .[0];
  def fields: map(.name + ":" + .type) | join(",");
  (abi("postGraphData").inputs[2].components | fields) as $graph |
  $graph == "operatorPubkeyPrefix:bytes1,operatorPubkey:bytes32,peginTxid:bytes32,kickoffTxid:bytes32,take1Txid:bytes32,take2Txid:bytes32,watchtowerChallengeInitTxid:bytes32,assertFundingTxid:bytes32,assertCompleteTxid:bytes32,connectorDVout:uint32,connectorDKey:bytes32,assertTimeoutTxid:bytes32,watchtowerChallengeTimeoutTxids:bytes32[],operatorChallengeNackTxids:bytes32[],operatorCommitTimeoutTxid:bytes32" and
  (abi("getGraphData").outputs[0].components | fields) == $graph and
  (abi("WithdrawDisproved").inputs | fields) == "instanceId:bytes16,graphId:bytes16,disproveTxType:uint8,txnIndex:uint256,challengeStartTxid:bytes32,challengeFinishTxid:bytes32,challengerAddress:address,disproverAddress:address,challengerRewardAmount:uint256,disproverRewardAmount:uint256" and
  (abi("WithdrawDisproved").inputs | map(select(.indexed).name)) == ["instanceId","graphId"] and
  (abi("finishWithdrawDisproved").inputs | map(.type)) == ["bytes16","uint8","uint256","tuple","tuple","tuple","tuple"]
' "${1:?GatewayLocal artifact required}" >/dev/null
