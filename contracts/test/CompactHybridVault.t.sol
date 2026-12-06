// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import {Safe} from "@safe-global/safe-contracts/Safe.sol";
import {PQOwner} from "../src/PQOwner.sol";
import {SlhDsaSha2_128_24Verifier} from "../src/verifiers/SlhDsaSha2_128_24Verifier.sol";
import {SafeTestBase} from "./utils/SafeTestBase.sol";

/// @notice The hybrid root with the compact SP 800-230 (draft) parameter set: a Safe v1.4.1 with owners
///         {ECDSA key, PQOwner(SLH-DSA-SHA2-128-24)} and threshold 2. Keys and signatures come from the Rust signer
///         (tools/slh-dsa); the test is skipped when it is not built. Expect ~5 s: the signer needs ~4 s for the
///         key, then ~1 s for the signature thanks to the key's tree cache.
contract CompactHybridVaultTest is SafeTestBase {
    string internal constant SIGNER = "../tools/slh-dsa/target/release/slhdsa";
    string internal constant SET = "sha2-128-24";
    /// The key's public XMSS nodes (16 KiB), written by keygen; with them a signature skips rebuilding the tree.
    string internal constant TREE_CACHE = "../tools/slh-dsa/target/compact-root.cache";

    Safe internal safe;
    PQOwner internal pqOwner;
    bytes internal secretKey;
    address internal alice;
    uint256 internal aliceKey;
    address internal bob = makeAddr("bob");

    function test_transferNeedsEcdsaAndCompactPq() public {
        if (!_setUpVault()) return;

        bytes32 txHash = _txHash(safe, bob, 1 ether, "");
        bytes memory pqSig = _sign(pqOwner.digest(txHash));
        assertEq(pqSig.length, 3856);
        bytes memory signatures = _signatures(txHash, pqSig);

        uint256 before = gasleft();
        assertTrue(_exec(safe, bob, 1 ether, "", signatures));
        emit log_named_uint("hybrid execTransaction (ECDSA + SLH-DSA-SHA2-128-24), transaction gas", before - gasleft());
        emit log_named_uint("packed signatures, bytes", signatures.length);
        assertEq(bob.balance, 1 ether);

        // A fresh ECDSA signature for the next transaction does not carry the old SLH-DSA signature with it.
        bytes memory replay = _signatures(_txHash(safe, bob, 1 ether, ""), pqSig);
        vm.expectRevert(bytes("GS024"));
        this.execAgain(replay);
    }

    function execAgain(bytes memory signatures) external {
        _exec(safe, bob, 1 ether, "", signatures);
    }

    /// @return built false when the signer is missing (the test is then skipped).
    function _setUpVault() internal returns (bool built) {
        bytes memory seed = abi.encodePacked(keccak256("compact-root"), bytes16(keccak256("compact-root#2")));
        string[] memory cmd = new string[](7);
        (cmd[0], cmd[1], cmd[2], cmd[3], cmd[4]) = (SIGNER, "keygen", SET, vm.toString(seed), "abi");
        (cmd[5], cmd[6]) = ("--cache", TREE_CACHE);
        bytes memory keys;
        try vm.ffi(cmd) returns (bytes memory out) {
            keys = out;
        } catch {
            vm.skip(true, "build tools/slh-dsa first: cargo build --release");
            return false;
        }
        bytes32 publicKey;
        (publicKey, secretKey) = abi.decode(keys, (bytes32, bytes));

        _deploySafeInfra();
        pqOwner = new PQOwner(new SlhDsaSha2_128_24Verifier(), publicKey);
        (alice, aliceKey) = makeAddrAndKey("alice");
        address[] memory owners = new address[](2);
        (owners[0], owners[1]) = (alice, address(pqOwner));
        safe = _createSafe(owners, 2, address(0), "");
        vm.deal(address(safe), 2 ether);
        return true;
    }

    function _sign(bytes32 message) internal returns (bytes memory) {
        string[] memory cmd = new string[](8);
        (cmd[0], cmd[1], cmd[2], cmd[3], cmd[4], cmd[5]) =
        (SIGNER, "sign", SET, vm.toString(secretKey), vm.toString(message), "det");
        (cmd[6], cmd[7]) = ("--cache", TREE_CACHE);
        return vm.ffi(cmd);
    }

    function _signatures(bytes32 txHash, bytes memory pqSig) internal view returns (bytes memory) {
        return _pack(_two(OwnerSig(alice, false, _ecdsa(aliceKey, txHash)), OwnerSig(address(pqOwner), true, pqSig)));
    }
}
