// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import {EscapeHatchModule} from "../src/EscapeHatchModule.sol";
import {HybridVaultBase} from "./HybridVault.t.sol";

contract EscapeHatchModuleTest is HybridVaultBase {
    address internal bob = makeAddr("bob");

    function _initiateSig(uint256 deadline) internal returns (bytes memory) {
        return _pqSign(pqSecretKey, pqOwner.digest(hatch.initiateDigest(address(safe), deadline)));
    }

    function test_migratesToPqOnlyKeepingTheAddress() public {
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _initiateSig(deadline);
        vm.prank(makeAddr("relayer"));
        hatch.initiate(address(safe), deadline, sig);

        vm.warp(vm.getBlockTimestamp() + ESCAPE_DELAY);
        hatch.execute(address(safe));

        address[] memory owners = safe.getOwners();
        assertEq(owners.length, 1);
        assertEq(owners[0], address(pqOwner));
        assertEq(safe.getThreshold(), 1);

        // Same Safe, same funds: the post-quantum key alone now approves transactions.
        bytes32 txHash = _txHash(safe, bob, 1 ether, "");
        bytes memory signatures = _pack(_one(address(pqOwner), true, _pqSign(pqSecretKey, pqOwner.digest(txHash))));
        assertTrue(_exec(safe, bob, 1 ether, "", signatures));
        assertEq(bob.balance, 1 ether);

        // The old ECDSA key is gone for good.
        txHash = _txHash(safe, bob, 1 ether, "");
        vm.expectRevert(bytes("GS026"));
        _exec(safe, bob, 1 ether, "", _ecdsa(aliceKey, txHash));
    }

    function test_ecdsaKeyCannotInitiate() public {
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _ecdsa(aliceKey, hatch.initiateDigest(address(safe), deadline));
        vm.expectRevert(EscapeHatchModule.InvalidSignature.selector);
        hatch.initiate(address(safe), deadline, sig);
    }

    function test_executeWaitsForTheDelay() public {
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        hatch.initiate(address(safe), deadline, _initiateSig(deadline));
        vm.warp(vm.getBlockTimestamp() + ESCAPE_DELAY - 1);
        vm.expectRevert(EscapeHatchModule.TooEarly.selector);
        hatch.execute(address(safe));
    }

    function test_aMigrationNotExecutedInTimeLapses() public {
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        hatch.initiate(address(safe), deadline, _initiateSig(deadline));
        (,, uint64 readyAt,) = hatch.configs(address(safe));
        // Ready for one more delay after readyAt, then lapsed: it can no longer run by surprise, and can be started anew.
        vm.warp(uint256(readyAt) + ESCAPE_DELAY + 1);
        vm.expectRevert(EscapeHatchModule.Lapsed.selector);
        hatch.execute(address(safe));
        deadline = vm.getBlockTimestamp() + 1 hours;
        hatch.initiate(address(safe), deadline, _initiateSig(deadline));
        vm.warp(vm.getBlockTimestamp() + ESCAPE_DELAY);
        hatch.execute(address(safe));
        assertEq(safe.getOwners().length, 1);
    }

    function test_cancelNeedsBothKeys() public {
        // Everyone saw the signature when it was relayed, and its deadline is far off: only its nonce stops it from
        // starting the migration again.
        uint256 deadline = vm.getBlockTimestamp() + 30 days;
        bytes memory sig = _initiateSig(deadline);
        hatch.initiate(address(safe), deadline, sig);

        // The ECDSA key alone (e.g. derived by a quantum attacker) cannot stop the migration.
        vm.prank(alice);
        vm.expectRevert(EscapeHatchModule.NotPending.selector);
        hatch.cancel();

        // The owner holding both keys cancels it through the Safe; the consumed signature cannot restart it.
        assertTrue(_execHybrid(address(hatch), 0, abi.encodeCall(EscapeHatchModule.cancel, ())));
        vm.expectRevert(EscapeHatchModule.InvalidSignature.selector);
        hatch.initiate(address(safe), deadline, sig);

        vm.warp(vm.getBlockTimestamp() + ESCAPE_DELAY);
        vm.expectRevert(EscapeHatchModule.NotPending.selector);
        hatch.execute(address(safe));
        assertEq(safe.getOwners().length, 2);
    }

    function test_initiateRejectsExpiredAndDuplicate() public {
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _initiateSig(deadline);
        vm.warp(deadline + 1);
        vm.expectRevert(EscapeHatchModule.SignatureExpired.selector);
        hatch.initiate(address(safe), deadline, sig);

        deadline = vm.getBlockTimestamp() + 1 hours;
        hatch.initiate(address(safe), deadline, _initiateSig(deadline));
        vm.expectRevert(EscapeHatchModule.AlreadyPending.selector);
        hatch.initiate(address(safe), deadline, sig);
    }

    function test_initiateNeedsAConfiguredSafe() public {
        vm.expectRevert(EscapeHatchModule.NotConfigured.selector);
        hatch.initiate(makeAddr("a-safe-that-never-configured"), vm.getBlockTimestamp() + 1 hours, "");
    }

    function test_aMigrationDoesNotRunOnceThePqOwnerIsNoLongerAnOwner() public {
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        hatch.initiate(address(safe), deadline, _initiateSig(deadline));
        // Both keys take the PQOwner out of the Safe by hand; the escape hatch still names it.
        bytes memory remove =
            abi.encodeWithSignature("removeOwner(address,address,uint256)", alice, address(pqOwner), 1);
        assertTrue(_execHybrid(address(safe), 0, remove));
        assertFalse(safe.isOwner(address(pqOwner)));

        vm.warp(vm.getBlockTimestamp() + ESCAPE_DELAY);
        // Executing removes every owner but the PQOwner, which is not among them any more.
        vm.expectRevert(EscapeHatchModule.InvalidConfig.selector);
        hatch.execute(address(safe));
        assertTrue(safe.isOwner(alice));
        assertEq(safe.getOwners().length, 1);
    }

    function test_initiateDigestMatchesSdk() public {
        (,,, uint64 nonce) = hatch.configs(address(safe));
        uint256 deadline = 1_800_000_000;
        string[] memory p = new string[](5);
        p[0] = vm.toString(block.chainid);
        p[1] = vm.toString(address(hatch));
        p[2] = vm.toString(address(safe));
        p[3] = vm.toString(uint256(nonce));
        p[4] = vm.toString(deadline);
        assertEq(hatch.initiateDigest(address(safe), deadline), _sdkBytes32("initiate-digest", p));
    }
}
