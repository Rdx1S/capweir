// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

// Enum through Safe.sol: it moved from common/ (v1.4.1) to libraries/ (v1.5.0).
import {Enum, Safe} from "@safe-global/safe-contracts/Safe.sol";
import {SafeProxy} from "@safe-global/safe-contracts/proxies/SafeProxy.sol";
import {SafeProxyFactory} from "@safe-global/safe-contracts/proxies/SafeProxyFactory.sol";
import {Vm} from "forge-std/Vm.sol";
import {PQTestBase} from "./PQTestBase.sol";

/// @notice Deploys real Safe contracts and signs Safe transactions with ECDSA and SLH-DSA owners. The suite runs on
/// Safe v1.4.1, the pinned submodule, and on v1.5.0 through scripts/test-safe-1.5.0.sh.
abstract contract SafeTestBase is PQTestBase {
    struct OwnerSig {
        address signer;
        bool isContract;
        bytes data;
    }

    Safe internal singleton;
    SafeProxyFactory internal factory;
    uint256 private _saltNonce;

    function _deploySafeInfra() internal {
        singleton = new Safe();
        factory = new SafeProxyFactory();
    }

    function _createSafe(address[] memory owners, uint256 threshold, address setupTo, bytes memory setupData)
        internal
        returns (Safe)
    {
        bytes memory initializer = abi.encodeCall(
            Safe.setup, (owners, threshold, setupTo, setupData, address(0), address(0), 0, payable(address(0)))
        );
        SafeProxy proxy = factory.createProxyWithNonce(address(singleton), initializer, _saltNonce++);
        return Safe(payable(address(proxy)));
    }

    /// @dev The gas the test's last call used as a transaction. With `isolate = true` (foundry.toml) that call ran as a
    /// transaction of its own, so this is what its receipt would show: the 21,000 base and the calldata included,
    /// refunds deducted, and none of the gas the test itself spends around the call. Exact under Cancun, the rules the
    /// tests run on. Under a fork with a calldata floor, `gasTotalUsed` already holds the floor when it binds, while
    /// the sender pays the larger of the floor and the gas after refunds, EIP-8037's state gas included: there this
    /// sum can overstate the receipt.
    function _lastTxGas() internal view returns (uint256) {
        assertTrue(vm.isIsolateMode(), "transaction gas needs isolate = true");
        Vm.Gas memory gas = vm.lastFrameGas();
        int256 used = int256(uint256(gas.gasTotalUsed)) + gas.gasStateUsed;
        int256 refund = gas.gasRefunded > 0 ? int256(gas.gasRefunded) : int256(0);
        if (refund > used / 5) refund = used / 5;
        return uint256(used - refund);
    }

    function _txHash(Safe safe, address to, uint256 value, bytes memory data) internal view returns (bytes32) {
        return
            safe.getTransactionHash(to, value, data, Enum.Operation.Call, 0, 0, 0, address(0), address(0), safe.nonce());
    }

    function _exec(Safe safe, address to, uint256 value, bytes memory data, bytes memory signatures)
        internal
        returns (bool)
    {
        return safe.execTransaction(
            to, value, data, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), signatures
        );
    }

    /// @dev Expects the next Safe transaction to revert because its call fails (safeTxGas and gasPrice are 0): Safe
    /// v1.4.1 reverts with GS013, v1.5.0 with the call's own revert data.
    function _expectCallRevert(bytes memory reason) internal {
        if (keccak256(bytes(singleton.VERSION())) == keccak256("1.4.1")) vm.expectRevert(bytes("GS013"));
        else vm.expectRevert(reason);
    }

    function _ecdsa(uint256 key, bytes32 hash) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, hash);
        return abi.encodePacked(r, s, v);
    }

    /// @dev Same layout as the SDK's packSafeSignatures: sorted by owner, contract data appended.
    function _pack(OwnerSig[] memory sigs) internal pure returns (bytes memory) {
        for (uint256 i = 1; i < sigs.length; ++i) {
            OwnerSig memory key = sigs[i];
            uint256 j = i;
            while (j > 0 && sigs[j - 1].signer > key.signer) {
                sigs[j] = sigs[j - 1];
                --j;
            }
            sigs[j] = key;
        }
        bytes memory statics;
        bytes memory dynamics;
        uint256 offset = 65 * sigs.length;
        for (uint256 i; i < sigs.length; ++i) {
            if (!sigs[i].isContract) {
                statics = bytes.concat(statics, sigs[i].data);
                continue;
            }
            statics = bytes.concat(statics, abi.encodePacked(uint256(uint160(sigs[i].signer)), offset, uint8(0)));
            bytes memory chunk = abi.encodePacked(sigs[i].data.length, sigs[i].data);
            dynamics = bytes.concat(dynamics, chunk);
            offset += chunk.length;
        }
        return bytes.concat(statics, dynamics);
    }

    function _one(address signer, bool isContract, bytes memory data) internal pure returns (OwnerSig[] memory s) {
        s = new OwnerSig[](1);
        s[0] = OwnerSig(signer, isContract, data);
    }

    function _two(OwnerSig memory a, OwnerSig memory b) internal pure returns (OwnerSig[] memory s) {
        s = new OwnerSig[](2);
        s[0] = a;
        s[1] = b;
    }
}
