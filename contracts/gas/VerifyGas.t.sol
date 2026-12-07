// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {IPQVerifier} from "../src/interfaces/IPQVerifier.sol";
import {SlhDsaSha2_128sVerifier} from "../src/verifiers/SlhDsaSha2_128sVerifier.sol";
import {SlhDsaSha2_128_24Verifier} from "../src/verifiers/SlhDsaSha2_128_24Verifier.sol";

/// @notice Verification gas over many messages. It depends on the message, through the lengths of the WOTS+ chains
///         the verifier completes, so a single vector says little. Signs with the Rust signer (tools/slh-dsa) and is
///         skipped when it is not built. It stays out of the suite because the compact set takes about a second per
///         signature: run it with `FOUNDRY_PROFILE=gas forge test -vv`.
contract VerifyGasTest is Test {
    string internal constant SIGNER = "../tools/slh-dsa/target/release/slhdsa";
    string internal constant CACHE = "../tools/slh-dsa/target/gas-sample.cache";

    function test_gas_verify128s() public {
        _sample("sha2-128s", IPQVerifier(address(new SlhDsaSha2_128sVerifier())), 64);
    }

    function test_gas_verify128_24() public {
        _sample("sha2-128-24", IPQVerifier(address(new SlhDsaSha2_128_24Verifier())), 32);
    }

    function _sample(string memory set, IPQVerifier verifier, uint256 count) internal {
        bool compact = keccak256(bytes(set)) == keccak256("sha2-128-24");
        bytes memory seed = abi.encodePacked(keccak256(bytes(set)), bytes16(keccak256(abi.encodePacked(set, "#2"))));
        string[] memory keygen = new string[](compact ? 7 : 5);
        (keygen[0], keygen[1], keygen[2], keygen[3], keygen[4]) = (SIGNER, "keygen", set, vm.toString(seed), "abi");
        if (compact) (keygen[5], keygen[6]) = ("--cache", CACHE);
        bytes memory keys;
        try vm.ffi(keygen) returns (bytes memory out) {
            keys = out;
        } catch {
            vm.skip(true, "build tools/slh-dsa first: cargo build --release");
            return;
        }
        (bytes32 publicKey, bytes memory secretKey) = abi.decode(keys, (bytes32, bytes));

        uint256 lowest = type(uint256).max;
        uint256 highest;
        uint256 total;
        for (uint256 i; i < count; i++) {
            bytes32 message = keccak256(abi.encode(set, i));
            string[] memory sign = new string[](compact ? 8 : 6);
            (sign[0], sign[1], sign[2], sign[3], sign[4], sign[5]) =
            (SIGNER, "sign", set, vm.toString(secretKey), vm.toString(message), "det");
            if (compact) (sign[6], sign[7]) = ("--cache", CACHE);
            bytes memory signature = vm.ffi(sign);
            assertTrue(verifier.verify(abi.encodePacked(publicKey), message, signature));
            // The verifier's own execution, without the caller's cost of the call.
            uint256 used = vm.lastFrameGas().gasTotalUsed;
            if (used < lowest) lowest = used;
            if (used > highest) highest = used;
            total += used;
        }
        emit log_named_string("verifier execution gas", set);
        emit log_named_uint("  messages", count);
        emit log_named_uint("  lowest", lowest);
        emit log_named_uint("  mean", total / count);
        emit log_named_uint("  highest", highest);
    }
}
