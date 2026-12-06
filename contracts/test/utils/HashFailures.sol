// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";

/// @notice The SHA-256 precompile failing under a verifier. A call that fails leaves its output where it was, which
///         is the hash before it: a verifier that went on would be checking a signature against stale values.
abstract contract HashFailures is Test {
    address private constant SHA256_PRECOMPILE = address(2);

    /// @dev Takes a call that verifies a signature, and repeats it once for each of the first `limit` hashes it asks
    ///      the precompile for, with that one hash failing. Every repeat has to revert. Returns the number of hashes
    ///      one verification takes.
    function _failEachHash(address verifier, bytes memory verification, uint256 limit)
        internal
        returns (uint256 hashes)
    {
        vm.startStateDiffRecording();
        (bool ok, bytes memory answer) = verifier.staticcall(verification);
        Vm.AccountAccess[] memory accesses = vm.stopAndReturnStateDiff();
        assertTrue(ok && abi.decode(answer, (bool)), "the signature verifies");
        for (uint256 i; i < accesses.length; ++i) {
            if (accesses[i].account != SHA256_PRECOMPILE) continue;
            if (++hashes > limit) continue;
            vm.mockCallRevert(SHA256_PRECOMPILE, accesses[i].data, "");
            (ok, answer) = verifier.staticcall(verification);
            assertFalse(ok, string.concat("went on after hash ", vm.toString(hashes), " failed"));
            vm.clearMockedCalls();
        }
    }
}
