// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {SlhDsaSha2_128_24Verifier} from "../src/verifiers/SlhDsaSha2_128_24Verifier.sol";
import {SLH_DSA_SHA2_128_24_Verifier as SphincsMinusVerifier} from "./vendor/SphincsMinus128_24.sol";

/// @notice SPHINCS-'s SLH-DSA-SHA2-128-24 verifier and this repository's, on the same 17 signatures: the 16 vectors in
///         test/fixtures and the one from SPHINCS-'s own known-answer vectors. Each figure is the verify call's own
///         execution gas, as in the verifier's suite. Run scripts/bench-sphincs-minus.sh, which fetches SPHINCS-'s
///         verifier at a pinned commit first.
contract SphincsMinusBench is Test {
    uint256 internal constant VECTORS = 16;
    bytes32 internal constant HIGH_HALF = bytes32(~uint256(type(uint128).max));

    function test_sameSignatures() public {
        SphincsMinusVerifier theirs = new SphincsMinusVerifier();
        SlhDsaSha2_128_24Verifier ours = new SlhDsaSha2_128_24Verifier();
        string memory fixtures = vm.readFile("test/fixtures/slh-dsa-sha2-128-24.json");
        string memory thirdParty = vm.readFile("test/fixtures/slh-dsa-sha2-128-24-third-party.json");
        uint256[2] memory lowest = [type(uint256).max, type(uint256).max];
        uint256[2] memory highest;
        uint256[2] memory total;
        for (uint256 i; i <= VECTORS; ++i) {
            string memory json = i < VECTORS ? fixtures : thirdParty;
            string memory path = i < VECTORS ? string.concat(".vectors[", vm.toString(i), "]") : "";
            bytes memory pk = vm.parseJsonBytes(json, string.concat(path, ".publicKey"));
            bytes32 message = vm.parseJsonBytes32(json, string.concat(path, ".message"));
            bytes memory sig = vm.parseJsonBytes(json, string.concat(path, ".signature"));

            // SPHINCS- takes PK.seed and PK.root each in the high half of a word.
            assertTrue(theirs.verify(bytes32(pk) & HIGH_HALF, bytes32(pk) << 128, message, sig));
            uint256[2] memory gas = [uint256(vm.lastFrameGas().gasTotalUsed), 0];
            assertTrue(ours.verify(pk, message, sig));
            gas[1] = vm.lastFrameGas().gasTotalUsed;
            assertLt(gas[1], gas[0], "this verifier costs less on every signature");

            for (uint256 v; v < 2; ++v) {
                if (gas[v] < lowest[v]) lowest[v] = gas[v];
                if (gas[v] > highest[v]) highest[v] = gas[v];
                total[v] += gas[v];
            }
            emit log_string(string.concat(
                    i < VECTORS ? string.concat("vector ", vm.toString(i)) : "SPHINCS-'s vector",
                    ": SPHINCS- ",
                    vm.toString(gas[0]),
                    ", here ",
                    vm.toString(gas[1])
                ));
        }
        string[2] memory names = ["SPHINCS-", "here"];
        for (uint256 v; v < 2; ++v) {
            emit log_string(string.concat(
                    names[v],
                    ": lowest ",
                    vm.toString(lowest[v]),
                    ", mean ",
                    vm.toString(total[v] / (VECTORS + 1)),
                    ", highest ",
                    vm.toString(highest[v])
                ));
        }
    }
}
