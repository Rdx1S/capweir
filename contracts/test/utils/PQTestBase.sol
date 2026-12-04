// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";

/// @notice Real SLH-DSA keys and signatures through the TypeScript SDK (vm.ffi -> node ../sdk/scripts/ffi.ts).
abstract contract PQTestBase is Test {
    string internal constant FFI_SCRIPT = "../sdk/scripts/ffi.ts";

    function _ffi(string[] memory args) internal returns (bytes memory) {
        string[] memory cmd = new string[](args.length + 2);
        cmd[0] = "node";
        cmd[1] = FFI_SCRIPT;
        for (uint256 i; i < args.length; ++i) {
            cmd[i + 2] = args[i];
        }
        return vm.ffi(cmd);
    }

    function _pqKeygen(string memory label) internal returns (bytes32 publicKey, bytes memory secretKey) {
        bytes memory seed = abi.encodePacked(keccak256(bytes(label)), bytes16(keccak256(abi.encodePacked(label, "#2"))));
        string[] memory args = new string[](2);
        args[0] = "keygen";
        args[1] = vm.toString(seed);
        (publicKey, secretKey) = abi.decode(_ffi(args), (bytes32, bytes));
    }

    function _pqSign(bytes memory secretKey, bytes32 message) internal returns (bytes memory) {
        string[] memory args = new string[](4);
        args[0] = "sign";
        args[1] = vm.toString(secretKey);
        args[2] = vm.toString(message);
        args[3] = "deterministic";
        return _ffi(args);
    }

    function _sdkBytes32(string memory command, string[] memory params) internal returns (bytes32) {
        string[] memory args = new string[](params.length + 1);
        args[0] = command;
        for (uint256 i; i < params.length; ++i) {
            args[i + 1] = params[i];
        }
        return bytes32(_ffi(args));
    }
}
