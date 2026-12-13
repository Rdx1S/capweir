// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {IPQVerifier} from "../../src/interfaces/IPQVerifier.sol";

/// @notice `verify` called with calldata that other encoders could send. The ABI fixes what each offset points to, but
///         not where the tails sit, what fills their padding or what follows them, and the decoder accepts all of it.
///         The answer must depend on pk, message and sig alone: a verifier that read calldata at fixed positions, or
///         used bytes past the end of the signature, would answer some callers differently.
abstract contract CalldataEncodings is Test {
    /// @dev Checks the answer for the signature, and for the signature with its last byte flipped, in each encoding.
    function _checkEncodings(address verifier, bytes memory pk, bytes32 message, bytes memory sig) internal view {
        bytes memory flipped = bytes.concat(sig);
        flipped[flipped.length - 1] ^= 0x01;
        bytes[] memory valid = _encodings(pk, message, sig);
        bytes[] memory invalid = _encodings(pk, message, flipped);
        assertEq(valid[0], abi.encodeCall(IPQVerifier.verify, (pk, message, sig)), "the standard encoding");
        for (uint256 i; i < valid.length; ++i) {
            assertTrue(_verify(verifier, valid[i]), string.concat("the signature, encoding ", vm.toString(i)));
            assertFalse(_verify(verifier, invalid[i]), string.concat("a flipped last byte, encoding ", vm.toString(i)));
        }
    }

    /// @dev The standard encoding written out, then five others.
    function _encodings(bytes memory pk, bytes32 message, bytes memory sig)
        private
        pure
        returns (bytes[] memory calls)
    {
        bytes4 selector = IPQVerifier.verify.selector;
        bytes memory pkTail = abi.encodePacked(pk.length, pk);
        bytes memory sigTail = abi.encodePacked(sig.length, sig);
        uint256 pad = (32 - sig.length % 32) % 32; // what the standard encoding fills with zeros
        bytes memory ones = _ones(pad);
        bytes memory word = _ones(32);
        uint256 head = 0x60; // pk's offset, message, sig's offset
        calls = new bytes[](6);
        // The head, pk's tail, then sig's, padded with zeros.
        calls[0] = abi.encodePacked(selector, head, message, head + pkTail.length, pkTail, sigTail, new bytes(pad));
        // Padding of ones, and one more word at the end.
        calls[1] = abi.encodePacked(selector, head, message, head + pkTail.length, pkTail, sigTail, ones, word);
        // The tails in the other order: pk's length and pk follow the signature.
        calls[2] = abi.encodePacked(selector, head + sigTail.length + pad, message, head, sigTail, ones, pkTail);
        // A word of ones before each tail.
        calls[3] = abi.encodePacked(
            selector, head + 32, message, head + 32 + pkTail.length + 32, word, pkTail, word, sigTail, ones
        );
        // sig's tail off the word grid, one byte after pk's.
        calls[4] = abi.encodePacked(selector, head, message, head + pkTail.length + 1, pkTail, hex"ff", sigTail, ones);
        // The calldata ends at the signature's last byte.
        calls[5] = abi.encodePacked(selector, head, message, head + pkTail.length, pkTail, sigTail);
    }

    function _verify(address verifier, bytes memory data) private view returns (bool) {
        (bool ok, bytes memory answer) = verifier.staticcall(data);
        assertTrue(ok, "verify reverted");
        return abi.decode(answer, (bool));
    }

    function _ones(uint256 size) private pure returns (bytes memory b) {
        b = new bytes(size);
        for (uint256 i; i < size; ++i) {
            b[i] = 0xff;
        }
    }
}
