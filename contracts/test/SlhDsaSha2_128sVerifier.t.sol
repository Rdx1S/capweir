// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import {SlhDsaSha2_128sVerifier} from "../src/verifiers/SlhDsaSha2_128sVerifier.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {CalldataEncodings} from "./utils/CalldataEncodings.sol";
import {HashFailures} from "./utils/HashFailures.sol";

/// @notice Known-answer tests against signatures from an independent FIPS 205 implementation
///         (noble-post-quantum, see test/fixtures and sdk/scripts/gen-fixtures.ts).
contract SlhDsaSha2_128sVerifierTest is HashFailures, CalldataEncodings {
    uint256 internal constant VECTORS = 4;
    uint256 internal constant SIG_BYTES = 7856;
    uint256 private constant LEAVES = (1 << 9) - 1; // a layer's leaf index has h' = 9 bits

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
        assertFalse(verifier.verify(bytes.concat(pk, hex"00"), message, sig)); // the right key, then a byte more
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

    /// @dev Up a tree each level is written out twice, once for each value of its bit of the layer's leaf index, and
    ///      one signature takes one of them in each layer. A verification goes on after a failed hash, so failing the
    ///      third hash, the first of FORS, runs all seven climbs of a signature after a failure: over the vectors, both
    ///      versions of each level.
    function test_stopsAfterAFailedHashOnBothSidesOfEveryLevel() public {
        uint256 ones;
        uint256 zeros;
        for (uint256 i; i < VECTORS; ++i) {
            (bytes memory pk, bytes32 message, bytes memory sig) = _vector(i);
            _failEachHash(address(verifier), abi.encodeCall(verifier.verify, (pk, message, sig)), 3);
            (uint256 tree, uint256 leaf) = _indices(pk, message, sig);
            for (uint256 layer; layer < 7; ++layer) {
                ones |= leaf;
                zeros |= ~leaf & LEAVES;
                leaf = tree & LEAVES;
                tree >>= 9;
            }
        }
        assertEq(ones, LEAVES, "a bit of the leaf index that no layer of any vector sets");
        assertEq(zeros, LEAVES, "a bit of the leaf index that every layer of every vector sets");
    }

    /// @dev idx_tree and idx_leaf: the 54 and 9 bits of H_msg after md's 21 bytes (FIPS 205, Algorithm 20; m = 30
    ///      bytes, one MGF1 block).
    function _indices(bytes memory pk, bytes32 message, bytes memory sig)
        private
        pure
        returns (uint256 tree, uint256 leaf)
    {
        bytes16 r = bytes16(bytes32(sig));
        bytes32 inner = sha256(abi.encodePacked(r, pk, bytes2(0), message));
        uint256 digest = uint256(sha256(abi.encodePacked(r, bytes16(bytes32(pk)), inner, bytes4(0))));
        tree = (digest >> 32) & ((1 << 54) - 1);
        leaf = (digest >> 16) & LEAVES;
    }

    function test_revertsWhereThePrecompileIsMissing() public {
        (bytes memory pk, bytes32 message, bytes memory sig) = _vector(0);
        _withoutThePrecompile(address(verifier), abi.encodeCall(verifier.verify, (pk, message, sig)));
    }

    /// @dev Exactly one ABI word comes back: a caller that checks the size of the return data, as assembly callers
    ///      often do, gets the 32 bytes it expects.
    function test_returnsOneWord() public view {
        (bytes memory pk, bytes32 message, bytes memory sig) = _vector(0);
        (bool ok, bytes memory result) =
            address(verifier).staticcall(abi.encodeCall(verifier.verify, (pk, message, sig)));
        assertTrue(ok);
        assertEq(result, abi.encode(true));
    }

    /// @dev Other encoders may put the tails elsewhere, pad with other bytes or end the calldata with the signature.
    ///      Every vector, since which branch reads a node depends on the indices.
    function test_answersAlikeInOtherCalldataEncodings() public view {
        for (uint256 i; i < VECTORS; ++i) {
            (bytes memory pk, bytes32 message, bytes memory sig) = _vector(i);
            _checkEncodings(address(verifier), pk, message, sig);
        }
    }

    /// @dev The verifier's own execution gas on each vector, pinned. It depends on the message, so the published
    ///      figures sample many more (gas/VerifyGas.t.sol), but any change to what verification costs fails here,
    ///      work whose result nothing reads included. Coverage instruments the code, so the test skips there.
    function test_gas_verify() public {
        vm.skip(vm.isContext(VmSafe.ForgeContext.Coverage), "coverage instruments the code");
        uint256[VECTORS] memory pinned = [uint256(606_437), 588_245, 613_692, 581_856];
        for (uint256 i; i < VECTORS; ++i) {
            (bytes memory pk, bytes32 message, bytes memory sig) = _vector(i);
            assertTrue(verifier.verify(pk, message, sig));
            assertEq(
                vm.lastFrameGas().gasTotalUsed,
                pinned[i],
                string.concat("SLH-DSA-SHA2-128s verifier gas, vector ", vm.toString(i))
            );
        }
    }
}
