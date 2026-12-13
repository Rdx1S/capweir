// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {SlhDsaSha2_128sReference} from "./reference/SlhDsaSha2_128sReference.sol";
import {SlhDsaSha2_128sTwin} from "./reference/SlhDsaSha2_128sTwin.sol";
import {SlhDsaSha2_128_24Reference} from "./reference/SlhDsaSha2_128_24Reference.sol";
import {SlhDsaSha2_128_24Twin} from "./reference/SlhDsaSha2_128_24Twin.sol";

/// @notice The generated verifiers against the loop-based ones they replaced, root for root. Known-answer vectors only
///         show that valid signatures verify; here random signatures take every written-out branch with values no
///         valid signature fixes, and chosen messages give WOTS+ digits and checksums that no signature reaches. The
///         twins run the verifiers' own assembly (scripts/gen-verifiers.mts writes both), returning the root.
contract GeneratedVerifiersTest is Test {
    SlhDsaSha2_128sTwin internal twin128s;
    SlhDsaSha2_128sReference internal reference128s;
    SlhDsaSha2_128_24Twin internal twin128_24;
    SlhDsaSha2_128_24Reference internal reference128_24;

    function setUp() public {
        twin128s = new SlhDsaSha2_128sTwin();
        reference128s = new SlhDsaSha2_128sReference();
        twin128_24 = new SlhDsaSha2_128_24Twin();
        reference128_24 = new SlhDsaSha2_128_24Reference();
    }

    function testFuzz_128sMatchesTheLoopVerifier(bytes32 seed, bool inject, bytes32 forced) public view {
        (bytes memory pk, bytes32 message, bytes memory sig) = _random(seed, 7856);
        assertEq(
            twin128s.rootOf(pk, message, sig, inject, forced), reference128s.rootOf(pk, message, sig, inject, forced)
        );
    }

    function testFuzz_128_24MatchesTheLoopVerifier(bytes32 seed, bool inject, bytes32 forced) public view {
        (bytes memory pk, bytes32 message, bytes memory sig) = _random(seed, 3856);
        assertEq(
            twin128_24.rootOf(pk, message, sig, inject, forced),
            reference128_24.rootOf(pk, message, sig, inject, forced)
        );
    }

    /// @dev Messages whose digits are all 0, all w - 1 or alternating: checksums at both ends of their range.
    function test_bothMatchTheLoopVerifiersOnExtremeMessages() public view {
        bytes32[9] memory messages = [
            bytes32(0),
            bytes32(type(uint256).max),
            bytes32(0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f),
            bytes32(0xf0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0),
            bytes32(0x3333333333333333333333333333333333333333333333333333333333333333),
            bytes32(0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc),
            bytes32(0x5555555555555555555555555555555555555555555555555555555555555555),
            bytes32(0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa),
            bytes32(0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee)
        ];
        for (uint256 i; i < messages.length; ++i) {
            (bytes memory pk, bytes32 message, bytes memory sig) = _random(bytes32(i), 7856);
            assertEq(
                twin128s.rootOf(pk, message, sig, true, messages[i]),
                reference128s.rootOf(pk, message, sig, true, messages[i]),
                "128s"
            );
            (pk, message, sig) = _random(bytes32(i), 3856);
            assertEq(
                twin128_24.rootOf(pk, message, sig, true, messages[i]),
                reference128_24.rootOf(pk, message, sig, true, messages[i]),
                "128-24"
            );
        }
    }

    /// @dev A public key, message and signature of `sigBytes` bytes drawn from `seed`.
    function _random(bytes32 seed, uint256 sigBytes)
        internal
        pure
        returns (bytes memory pk, bytes32 message, bytes memory sig)
    {
        pk = abi.encodePacked(keccak256(abi.encode(seed, "pk")));
        message = keccak256(abi.encode(seed, "message"));
        sig = new bytes(sigBytes);
        for (uint256 i; i < sigBytes; i += 32) {
            bytes32 word = keccak256(abi.encode(seed, i));
            assembly {
                mstore(add(add(sig, 0x20), i), word)
            }
        }
        assembly {
            mstore(add(add(sig, 0x20), sigBytes), 0) // the last word spilled past the end
        }
    }
}
