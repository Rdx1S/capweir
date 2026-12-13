// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import {PQOwner} from "../src/PQOwner.sol";
import {SlhDsaSha2_128_24Verifier} from "../src/verifiers/SlhDsaSha2_128_24Verifier.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {CalldataEncodings} from "./utils/CalldataEncodings.sol";
import {HashFailures} from "./utils/HashFailures.sol";

/// @notice Known-answer tests for the SP 800-230 (draft) parameter set. noble-post-quantum supports only w = 16, so the
///         vectors come from tools/slh-dsa, which sdk/scripts/gen-fixtures-128-24.ts first checks byte for byte
///         against noble on SLH-DSA-SHA2-128s. One more vector comes from another project's implementations
///         (test/fixtures/slh-dsa-sha2-128-24-third-party.json names its source, license and provenance), and
///         tools/slh-dsa reproduces it byte for byte.
contract SlhDsaSha2_128_24VerifierTest is HashFailures, CalldataEncodings {
    uint256 internal constant VECTORS = 16;
    uint256 internal constant SIG_BYTES = 3856;
    uint256 private constant LEAVES = (1 << 22) - 1; // idx_leaf has h' = 22 bits

    SlhDsaSha2_128_24Verifier internal verifier;
    string internal json;

    function setUp() public {
        verifier = new SlhDsaSha2_128_24Verifier();
        json = vm.readFile("test/fixtures/slh-dsa-sha2-128-24.json");
    }

    function _vector(uint256 i) internal view returns (bytes memory pk, bytes32 message, bytes memory sig) {
        string memory path = string.concat(".vectors[", vm.toString(i), "]");
        pk = vm.parseJsonBytes(json, string.concat(path, ".publicKey"));
        message = vm.parseJsonBytes32(json, string.concat(path, ".message"));
        sig = vm.parseJsonBytes(json, string.concat(path, ".signature"));
    }

    function test_scheme() public view {
        assertEq(verifier.scheme(), keccak256("SLH-DSA-SHA2-128-24"));
    }

    function test_acceptsKnownAnswerVectors() public view {
        for (uint256 i; i < VECTORS; ++i) {
            (bytes memory pk, bytes32 message, bytes memory sig) = _vector(i);
            assertEq(sig.length, SIG_BYTES);
            assertTrue(verifier.verify(pk, message, sig), string.concat("vector ", vm.toString(i)));
        }
    }

    function test_acceptsAThirdPartyVector() public view {
        string memory vector = vm.readFile("test/fixtures/slh-dsa-sha2-128-24-third-party.json");
        bytes memory pk = vm.parseJsonBytes(vector, ".publicKey");
        bytes32 message = vm.parseJsonBytes32(vector, ".message");
        bytes memory sig = vm.parseJsonBytes(vector, ".signature");
        assertEq(sig.length, SIG_BYTES);
        assertTrue(verifier.verify(pk, message, sig));
        sig[SIG_BYTES - 1] ^= 0x01;
        assertFalse(verifier.verify(pk, message, sig));
    }

    function test_rejectsWrongMessage() public view {
        (bytes memory pk, bytes32 message, bytes memory sig) = _vector(0);
        assertFalse(verifier.verify(pk, message ^ bytes32(uint256(1)), sig));
    }

    function test_rejectsWrongPublicKey() public view {
        (, bytes32 message, bytes memory sig) = _vector(0);
        (bytes memory otherPk,,) = _vector(2); // vectors 2 and 3 use the second key
        assertFalse(verifier.verify(otherPk, message, sig));
    }

    function test_rejectsSignatureForAnotherMessageOfTheSameKey() public view {
        (bytes memory pk, bytes32 message,) = _vector(0);
        (,, bytes memory otherSig) = _vector(1);
        assertFalse(verifier.verify(pk, message, otherSig));
    }

    function test_rejectsMalformedLengths() public view {
        (bytes memory pk, bytes32 message, bytes memory sig) = _vector(0);
        assertFalse(verifier.verify(pk, message, new bytes(SIG_BYTES - 1)));
        assertFalse(verifier.verify(pk, message, bytes.concat(sig, hex"00")));
        assertFalse(verifier.verify(pk, message, new bytes(7856))); // an SLH-DSA-SHA2-128s-sized signature
        assertFalse(verifier.verify(new bytes(31), message, sig));
        assertFalse(verifier.verify(new bytes(33), message, sig));
        assertFalse(verifier.verify(bytes.concat(pk, hex"00"), message, sig)); // the right key, then a byte more
        assertFalse(verifier.verify(pk, message, ""));
    }

    /// @dev Every byte of an SLH-DSA signature feeds a hash chain that ends in PK.root, so any flipped bit
    ///      (in R, FORS secrets, FORS paths, WOTS chains or the XMSS path) must invalidate it.
    function testFuzz_rejectsAnySingleBitFlip(uint256 position, uint8 vectorIndex) public view {
        (bytes memory pk, bytes32 message, bytes memory sig) = _vector(vectorIndex % VECTORS);
        position = bound(position, 0, SIG_BYTES * 8 - 1);
        sig[position / 8] = sig[position / 8] ^ bytes1(uint8(1 << (position % 8)));
        assertFalse(verifier.verify(pk, message, sig));
    }

    function test_rejectsFlipsInEverySection() public view {
        (bytes memory pk, bytes32 message, bytes memory sig) = _vector(2);
        // R, first FORS secret, a FORS auth node, last FORS auth node, first WOTS chain, last WOTS chain,
        // first XMSS auth node, last byte.
        uint256[8] memory offsets = [uint256(0), 16, 100, 2415, 2416, 2416 + 1087, 2416 + 1088, SIG_BYTES - 1];
        for (uint256 i; i < offsets.length; ++i) {
            bytes memory tampered = bytes.concat(sig);
            tampered[offsets[i]] = tampered[offsets[i]] ^ 0x80;
            assertFalse(verifier.verify(pk, message, tampered), string.concat("offset ", vm.toString(offsets[i])));
        }
    }

    /// @dev The fixture signs PQOwner.digest(hash) for an owner at a fixed address on chain 31337, so the test places
    ///      the owner's runtime code (immutables included) at that address.
    function test_pqOwnerAcceptsCompactSignatures() public {
        address at = vm.parseJsonAddress(json, ".pqOwner.address");
        bytes32 publicKey = vm.parseJsonBytes32(json, ".pqOwner.publicKey");
        bytes32 hash = vm.parseJsonBytes32(json, ".pqOwner.hash");
        bytes memory sig = vm.parseJsonBytes(json, ".pqOwner.signature");
        assertEq(block.chainid, vm.parseJsonUint(json, ".pqOwner.chainId"));

        vm.etch(at, address(new PQOwner(verifier, publicKey)).code);
        PQOwner owner = PQOwner(at);
        assertEq(owner.isValidSignature(hash, sig), bytes4(0x1626ba7e));
        assertEq(owner.isValidSignature(hash ^ bytes32(uint256(1)), sig), bytes4(0xffffffff));
    }

    function test_stopsWhicheverOfItsHashesFails() public {
        (bytes memory pk, bytes32 message, bytes memory sig) = _vector(1);
        bytes memory verification = abi.encodeCall(verifier.verify, (pk, message, sig));
        uint256 hashes = _failEachHash(address(verifier), verification, type(uint256).max);
        // Before any step of a WOTS+ chain: 2 for the message digest, 6 FORS trees of 25, their root, one for the
        // WOTS+ key and 22 up the tree.
        assertGt(hashes, 176);
    }

    /// @dev Up the tree each level is written out twice, once for each value of its bit of idx_leaf, and one signature
    ///      takes one of them. A verification goes on after a failed hash, so failing the third hash, the first of
    ///      FORS, runs the whole climb of a signature after a failure: over every vector, both versions of each level.
    function test_stopsAfterAFailedHashOnBothSidesOfEveryLevel() public {
        uint256 ones;
        uint256 zeros;
        for (uint256 i; i < VECTORS; ++i) {
            (bytes memory pk, bytes32 message, bytes memory sig) = _vector(i);
            _failEachHash(address(verifier), abi.encodeCall(verifier.verify, (pk, message, sig)), 3);
            uint256 leaf = _leafIndex(pk, message, sig);
            ones |= leaf;
            zeros |= ~leaf & LEAVES;
        }
        assertEq(ones, LEAVES, "a bit of idx_leaf that no vector sets");
        assertEq(zeros, LEAVES, "a bit of idx_leaf that every vector sets");
    }

    /// @dev idx_leaf: the 22 bits of H_msg after md's 18 bytes (FIPS 205, Algorithm 20; m = 21 bytes, one MGF1 block).
    function _leafIndex(bytes memory pk, bytes32 message, bytes memory sig) private pure returns (uint256) {
        bytes16 r = bytes16(bytes32(sig));
        bytes32 inner = sha256(abi.encodePacked(r, pk, bytes2(0), message));
        bytes32 digest = sha256(abi.encodePacked(r, bytes16(bytes32(pk)), inner, bytes4(0)));
        return (uint256(digest) >> 88) & LEAVES;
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
        uint256[VECTORS] memory pinned = [
            uint256(92_245),
            93_650,
            93_633,
            92_762,
            94_318,
            90_650,
            94_234,
            90_106,
            87_273,
            92_098,
            93_566,
            88_668,
            92_106,
            92_232,
            93_655,
            90_743
        ];
        for (uint256 i; i < VECTORS; ++i) {
            (bytes memory pk, bytes32 message, bytes memory sig) = _vector(i);
            assertTrue(verifier.verify(pk, message, sig));
            assertEq(
                vm.lastFrameGas().gasTotalUsed,
                pinned[i],
                string.concat("SLH-DSA-SHA2-128-24 verifier gas, vector ", vm.toString(i))
            );
        }
    }
}
