// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BitvmTxParser as Parser} from "bitvm-l2/libraries/BitvmTxParser.sol";
import {IGateway} from "bitvm-l2/interfaces/IGateway.sol";

contract StarkTest {
    bytes32 constant COMPLETE = bytes32(uint256(8));

    function testDisprove() external pure {
        bytes memory d = abi.encodePacked(COMPLETE, hex"000000000012004000");
        bytes memory fee = abi.encodePacked(bytes32(uint256(3)), hex"010000000151ffffffff");
        Parser.BitcoinTx memory t;
        t.version = hex"02000000";
        t.inputVector = abi.encodePacked(hex"02", fee, d);
        require(Parser._isDisprove(t, COMPLETE, 0));
        require(!Parser._isDisprove(t, COMPLETE, 1));
        require(!Parser._isDisprove(t, bytes32(uint256(9)), 0));
        t.version = hex"01000000";
        require(!Parser._isDisprove(t, COMPLETE, 0));
        t.version = hex"02000080";
        require(!Parser._isDisprove(t, COMPLETE, 0));
        t.version = hex"03000000";
        t.inputVector = abi.encodePacked(hex"02", d, fee);
        require(Parser._isDisprove(t, COMPLETE, 0));
        t.inputVector = abi.encodePacked(hex"02", d, d);
        require(!Parser._isDisprove(t, COMPLETE, 0));
        t.inputVector = abi.encodePacked(hex"02", bytes32(uint256(3)), hex"000000000000004000", COMPLETE, hex"000000000012000000");
        require(!Parser._isDisprove(t, COMPLETE, 0));
        t.inputVector = abi.encodePacked(hex"01", COMPLETE, hex"000000000000004080");
        require(!Parser._isDisprove(t, COMPLETE, 0));
    }

    function testDigest() external pure {
        require(uint8(IGateway.DisproveTxType.Disprove) == 0);
        require(uint8(IGateway.DisproveTxType.AssertTimeout) == 3);
        IGateway.GraphData memory g;
        g.operatorPubkeyPrefix = 0x03;
        g.operatorPubkey = bytes32(uint256(1));
        g.peginTxid = bytes32(uint256(2));
        g.kickoffTxid = bytes32(uint256(3));
        g.take1Txid = bytes32(uint256(4));
        g.take2Txid = bytes32(uint256(5));
        g.watchtowerChallengeInitTxid = bytes32(uint256(6));
        g.assertFundingTxid = bytes32(uint256(7));
        g.assertCompleteTxid = COMPLETE;
        g.connectorDKey = bytes32(uint256(0xd1));
        g.assertTimeoutTxid = bytes32(uint256(0xd2));
        g.watchtowerChallengeTimeoutTxids = new bytes32[](1);
        g.watchtowerChallengeTimeoutTxids[0] = bytes32(uint256(0xe1));
        g.operatorCommitTimeoutTxid = bytes32(uint256(9));
        require(keccak256(abi.encode(
            keccak256("POST_GRAPH_DATA(address contract,bytes16 instanceId,bytes16 graphId,bytes32 graphDataHash)"),
            0x5615dEB798BB3E4dFa0139dFa1b3D433Cc23b72f, bytes16(hex"00112233445566778899aabbccddeeff"),
            bytes16(hex"ffeeddccbbaa99887766554433221100"), keccak256(abi.encode(g))
        )) == 0x5cf07b34af0b46737b9ced675c4c9d3f6add8681ad2c5d94c25509fc9109b3d8);
    }
}

import {GatewayLocal} from "../src/GatewayLocal.sol";
import {ICommitteeManagement} from "bitvm-l2/interfaces/ICommitteeManagement.sol";
import {IBitcoinSPV} from "bitvm-l2/interfaces/IBitcoinSPV.sol";
import {IStakeManagement} from "bitvm-l2/interfaces/IStakeManagement.sol";
import {MerkleProof} from "bitvm-l2/libraries/MerkleProof.sol";

// Exercise the actual settlement entry point with an isolated SPV and stake ledger.
contract SettlementTest is GatewayLocal {
    bytes16 constant GRAPH = bytes16(uint128(1));
    bytes32 constant COMPLETE = bytes32(uint256(8));
    mapping(uint256 => bytes32) public blockHash;
    uint256 public slashed;
    uint256 public paid;

    function setUp() public {
        committeeManagement = ICommitteeManagement(address(this));
        stakeManagement = IStakeManagement(address(this));
        bitcoinSPV = IBitcoinSPV(address(this));
        graphDataMap[GRAPH].assertCompleteTxid = COMPLETE;
        graphDataMap[GRAPH].kickoffTxid = bytes32(uint256(7));
        minSlashAmount = 5;
        minChallengerReward = 2;
    }

    function isCommitteeMember(address caller) external view returns (bool) { return caller == address(this); }
    function stakeTokenAddress() external view returns (address) { return address(this); }
    function pubkeyToAddress(bytes32) external view returns (address) { return address(this); }
    function stakeOf(address) external pure returns (uint256) { return 5; }
    function slashStake(address, uint256 amount) external { slashed += amount; }
    function transfer(address recipient, uint256 amount) external returns (bool) {
        require(recipient == address(77));
        paid += amount;
        return true;
    }

    function includeTx(Parser.BitcoinTx memory t, uint256 height) internal returns (MerkleProof.BitcoinTxProof memory p) {
        p.height = height;
        p.rawHeader = abi.encodePacked(bytes32(0), bytes4(0), Parser._computeTxid(t), bytes12(0));
        blockHash[height] = Parser._hash256(p.rawHeader);
    }

    function spend() internal pure returns (Parser.BitcoinTx memory t) {
        t.version = hex"02000000";
        t.inputVector = abi.encodePacked(hex"01", COMPLETE, hex"000000000001004000");
        t.outputVector = hex"010000000000000000016a";
    }

    function testMissingChallengeAndDuplicate() external {
        Parser.BitcoinTx memory empty;
        MerkleProof.BitcoinTxProof memory none;
        Parser.BitcoinTx memory t = spend();
        MerkleProof.BitcoinTxProof memory p = includeTx(t, 2);
        this.finishWithdrawDisproved(GRAPH, DisproveTxType.Disprove, 0, empty, none, t, p);
        require(withdrawDataMap[GRAPH].status == WithdrawStatus.Disproved && slashed == 5 && paid == 0);
        try this.finishWithdrawDisproved(GRAPH, DisproveTxType.Disprove, 0, empty, none, t, p) {
            revert("duplicate settlement");
        } catch { require(slashed == 5); }
    }

    function testChallengeReward() external {
        Parser.BitcoinTx memory t = spend();
        Parser.BitcoinTx memory c;
        c.version = hex"02000000";
        c.inputVector = abi.encodePacked(hex"01", bytes32(uint256(7)), hex"0000000000ffffffff");
        c.outputVector = abi.encodePacked(hex"02010000000000000001510000000000000000166a14", address(77));
        this.finishWithdrawDisproved(GRAPH, DisproveTxType.Disprove, 0, c, includeTx(c, 1), t, includeTx(t, 2));
        require(paid == 2 && slashed == 5);
    }

    function testInvalidHeaderAndTimeout() external {
        Parser.BitcoinTx memory empty;
        MerkleProof.BitcoinTxProof memory none;
        Parser.BitcoinTx memory t = spend();
        MerkleProof.BitcoinTxProof memory p = includeTx(t, 2);
        try this.finishWithdrawDisproved(GRAPH, DisproveTxType.AssertTimeout, 0, empty, none, t, p) {
            revert("unregistered timeout");
        } catch { require(slashed == 0); }
        graphDataMap[GRAPH].assertTimeoutTxid = Parser._computeTxid(t);
        delete blockHash[2];
        try this.finishWithdrawDisproved(GRAPH, DisproveTxType.AssertTimeout, 0, empty, none, t, p) {
            revert("invalid header");
        } catch { require(slashed == 0); }
        this.finishWithdrawDisproved(GRAPH, DisproveTxType.AssertTimeout, 0, empty, none, t, includeTx(t, 2));
        require(slashed == 5 && paid == 0);
    }
}
