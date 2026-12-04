// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.28;

import {IPQVerifier} from "../src/interfaces/IPQVerifier.sol";
import {PQOwner} from "../src/PQOwner.sol";
import {SlhDsaSha2_128sVerifier} from "../src/verifiers/SlhDsaSha2_128sVerifier.sol";
import {PQTestBase} from "./utils/PQTestBase.sol";

contract PQOwnerTest is PQTestBase {
    SlhDsaSha2_128sVerifier internal verifier;
    PQOwner internal owner;
    bytes32 internal publicKey;
    bytes internal secretKey;

    function setUp() public {
        verifier = new SlhDsaSha2_128sVerifier();
        (publicKey, secretKey) = _pqKeygen("pq-owner");
        owner = new PQOwner(verifier, publicKey);
    }

    function test_digestMatchesSdk() public {
        bytes32 hash = keccak256("some safe tx");
        string[] memory p = new string[](3);
        p[0] = vm.toString(block.chainid);
        p[1] = vm.toString(address(owner));
        p[2] = vm.toString(hash);
        assertEq(owner.digest(hash), _sdkBytes32("owner-digest", p));
    }

    function test_validSignature_bothErc1271Forms() public {
        bytes memory data = bytes("EIP-712 preimage of a Safe transaction");
        bytes32 hash = keccak256(data);
        bytes memory sig = _pqSign(secretKey, owner.digest(hash));
        assertEq(owner.isValidSignature(hash, sig), bytes4(0x1626ba7e));
        assertEq(owner.isValidSignature(data, sig), bytes4(0x20c13b0b));
    }

    function test_rejectsSignatureOverAnotherHash() public {
        bytes memory sig = _pqSign(secretKey, owner.digest(keccak256("a")));
        assertEq(owner.isValidSignature(keccak256("b"), sig), bytes4(0xffffffff));
    }

    function test_rejectsRawSignatureWithoutDomain() public {
        bytes32 hash = keccak256("a");
        bytes memory sig = _pqSign(secretKey, hash); // signs the hash itself, not owner.digest(hash)
        assertEq(owner.isValidSignature(hash, sig), bytes4(0xffffffff));
    }

    function test_signatureDoesNotReplayAcrossOwnersWithSameKey() public {
        PQOwner twin = new PQOwner(verifier, publicKey);
        bytes32 hash = keccak256("a");
        bytes memory sig = _pqSign(secretKey, owner.digest(hash));
        assertEq(owner.isValidSignature(hash, sig), bytes4(0x1626ba7e));
        assertEq(twin.isValidSignature(hash, sig), bytes4(0xffffffff));
    }

    function test_rejectsEcdsaSizedSignature() public view {
        assertEq(owner.isValidSignature(keccak256("a"), new bytes(65)), bytes4(0xffffffff));
    }

    function test_constructorChecks() public {
        vm.expectRevert(PQOwner.InvalidVerifier.selector);
        new PQOwner(IPQVerifier(address(0xdead)), publicKey);
        vm.expectRevert(PQOwner.InvalidPublicKey.selector);
        new PQOwner(verifier, bytes32(0));
    }
}
