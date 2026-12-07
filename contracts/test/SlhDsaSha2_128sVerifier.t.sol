// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import {SlhDsaSha2_128sVerifier} from "../src/verifiers/SlhDsaSha2_128sVerifier.sol";
import {HashFailures} from "./utils/HashFailures.sol";

/// @notice Known-answer tests against signatures from an independent FIPS 205 implementation
///         (noble-post-quantum, see test/fixtures and sdk/scripts/gen-fixtures.ts).
contract SlhDsaSha2_128sVerifierTest is HashFailures {
    uint256 internal constant VECTORS = 4;
    uint256 internal constant SIG_BYTES = 7856;

    SlhDsaSha2_128sVerifier internal verifier;
    string internal json;

    function setUp() public {
        verifier = new SlhDsaSha2_128sVerifier();
        json = vm.readFile("test/fixtures/slh-dsa-sha2-128s.json");
    }

    function _vector(uint256 i) internal view returns (bytes memory pk, bytes32 message, bytes memory sig) {
        string memory path = string.concat(".vectors[", vm.toString(i), "]");
        pk = vm.parseJsonBytes(json, string.concat(path, ".publicKey"));
        message = vm.parseJsonBytes32(json, string.concat(path, ".message"));
        sig = vm.parseJsonBytes(json, string.concat(path, ".signature"));
    }

    function test_scheme() public view {
        assertEq(verifier.scheme(), keccak256("SLH-DSA-SHA2-128s"));
    }

    function test_acceptsKnownAnswerVectors() public view {
        for (uint256 i; i < VECTORS; ++i) {
            (bytes memory pk, bytes32 message, bytes memory sig) = _vector(i);
            assertEq(sig.length, SIG_BYTES);
            assertTrue(verifier.verify(pk, message, sig), string.concat("vector ", vm.toString(i)));
        }
    }

    function test_rejectsWrongMessage() public view {
        (bytes memory pk, bytes32 message, bytes memory sig) = _vector(0);
        assertFalse(verifier.verify(pk, message ^ bytes32(uint256(1)), sig));
    }

    function test_rejectsWrongPublicKey() public view {
        (, bytes32 message, bytes memory sig) = _vector(0);
        (bytes memory otherPk,,) = _vector(1);
        assertFalse(verifier.verify(otherPk, message, sig));
    }

    function test_rejectsMalformedLengths() public view {
        (bytes memory pk, bytes32 message, bytes memory sig) = _vector(0);
        bytes memory shortSig = new bytes(SIG_BYTES - 1);
        bytes memory longSig = bytes.concat(sig, hex"00");
        assertFalse(verifier.verify(pk, message, shortSig));
        assertFalse(verifier.verify(pk, message, longSig));
        assertFalse(verifier.verify(new bytes(31), message, sig));
        assertFalse(verifier.verify(new bytes(33), message, sig));
        assertFalse(verifier.verify(pk, message, ""));
    }

    /// @dev Every byte of an SLH-DSA signature feeds a hash chain that ends in PK.root, so any flipped bit
    ///      (in R, FORS secrets, FORS paths, WOTS chains or XMSS paths) must invalidate it.
    function testFuzz_rejectsAnySingleBitFlip(uint256 position, uint8 vectorIndex) public view {
        (bytes memory pk, bytes32 message, bytes memory sig) = _vector(vectorIndex % VECTORS);
        position = bound(position, 0, SIG_BYTES * 8 - 1);
        sig[position / 8] = sig[position / 8] ^ bytes1(uint8(1 << (position % 8)));
        assertFalse(verifier.verify(pk, message, sig));
    }

    function test_rejectsFlipsInEverySection() public view {
        (bytes memory pk, bytes32 message, bytes memory sig) = _vector(2);
        // R, first FORS secret, a FORS auth node, first WOTS chain, an XMSS auth node, last byte.
        uint256[6] memory offsets = [uint256(0), 16, 100, 2928, 2928 + 560, SIG_BYTES - 1];
        for (uint256 i; i < offsets.length; ++i) {
            bytes memory tampered = bytes.concat(sig);
            tampered[offsets[i]] = tampered[offsets[i]] ^ 0x80;
            assertFalse(verifier.verify(pk, message, tampered), string.concat("offset ", vm.toString(offsets[i])));
        }
    }

    function test_stopsWhicheverOfItsHashesFails() public {
        (bytes memory pk, bytes32 message, bytes memory sig) = _vector(1);
        // The first of the seven layers is done within 750 hashes: 185 for the digest and FORS, at most 35 chains of
        // 15 steps, 10 more. By then each kind of hash has been asked for. The layers above run the same code, and
        // failing every hash of all seven would take most of the gas a test is given.
        bytes memory verification = abi.encodeCall(verifier.verify, (pk, message, sig));
        uint256 hashes = _failEachHash(address(verifier), verification, 750);
        // Before any step of a WOTS+ chain: 2 for the message digest, 14 FORS trees of 13, their root, and for each
        // of the 7 layers a WOTS+ key and 9 up its tree.
        assertGt(hashes, 255);
    }

    function test_gas_verify() public {
        (bytes memory pk, bytes32 message, bytes memory sig) = _vector(0);
        assertTrue(verifier.verify(pk, message, sig));
        // The verifier's own execution. It depends on the message: gas/VerifyGas.t.sol samples many.
        emit log_named_uint("SLH-DSA-SHA2-128s verifier execution gas, this vector", vm.lastFrameGas().gasTotalUsed);
    }
}
