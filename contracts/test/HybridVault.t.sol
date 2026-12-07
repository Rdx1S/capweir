// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import {Safe} from "@safe-global/safe-contracts/Safe.sol";
import {EscapeHatchModule} from "../src/EscapeHatchModule.sol";
import {PocketModule} from "../src/PocketModule.sol";
import {PQOwner} from "../src/PQOwner.sol";
import {VaultSetup} from "../src/VaultSetup.sol";
import {SlhDsaSha2_128sVerifier} from "../src/verifiers/SlhDsaSha2_128sVerifier.sol";
import {SafeTestBase} from "./utils/SafeTestBase.sol";

/// @notice A Safe v1.4.1 with owners {hardware-wallet ECDSA key, PQOwner} and threshold 2, created and fully
///         configured in one transaction through VaultSetup.
abstract contract HybridVaultBase is SafeTestBase {
    SlhDsaSha2_128sVerifier internal verifier;
    PQOwner internal pqOwner;
    bytes internal pqSecretKey;
    PocketModule internal pockets;
    EscapeHatchModule internal hatch;
    VaultSetup internal vaultSetup;
    Safe internal safe;

    address internal alice; // the human's ECDSA key (hardware wallet)
    uint256 internal aliceKey;
    uint32 internal constant ESCAPE_DELAY = 7 days;

    function setUp() public virtual {
        _deploySafeInfra();
        verifier = new SlhDsaSha2_128sVerifier();
        bytes32 publicKey;
        (publicKey, pqSecretKey) = _pqKeygen("vault-root");
        pqOwner = new PQOwner(verifier, publicKey);
        (alice, aliceKey) = makeAddrAndKey("alice");
        pockets = new PocketModule();
        hatch = new EscapeHatchModule();
        vaultSetup = new VaultSetup();

        address[] memory owners = new address[](2);
        owners[0] = alice;
        owners[1] = address(pqOwner);
        address[] memory guardians = new address[](2);
        guardians[0] = alice;
        guardians[1] = address(pqOwner);
        bytes memory setupData = abi.encodeCall(
            VaultSetup.setup, (pockets, hatch, address(pqOwner), ESCAPE_DELAY, address(0), guardians, address(0))
        );
        safe = _createSafe(owners, 2, address(vaultSetup), setupData);
        vm.deal(address(safe), 10 ether);
    }

    function _pqSafeSig(bytes32 txHash) internal returns (OwnerSig memory) {
        return OwnerSig(address(pqOwner), true, _pqSign(pqSecretKey, pqOwner.digest(txHash)));
    }

    /// @dev Signatures of both owners (ECDSA AND SLH-DSA) for the Safe's next transaction.
    function _hybridSignatures(address to, uint256 value, bytes memory data) internal returns (bytes memory) {
        bytes32 txHash = _txHash(safe, to, value, data);
        return _pack(_two(OwnerSig(alice, false, _ecdsa(aliceKey, txHash)), _pqSafeSig(txHash)));
    }

    function _execHybrid(address to, uint256 value, bytes memory data) internal returns (bool) {
        return _exec(safe, to, value, data, _hybridSignatures(to, value, data));
    }
}

contract HybridVaultTest is HybridVaultBase {
    address internal bob = makeAddr("bob");

    function test_vaultIsBornConfigured() public view {
        assertEq(safe.getThreshold(), 2);
        assertTrue(safe.isOwner(alice));
        assertTrue(safe.isOwner(address(pqOwner)));
        assertTrue(safe.isModuleEnabled(address(pockets)));
        assertTrue(safe.isModuleEnabled(address(hatch)));
        (address configuredPqOwner, uint32 delay,,) = hatch.configs(address(safe));
        assertEq(configuredPqOwner, address(pqOwner));
        assertEq(delay, ESCAPE_DELAY);
        assertTrue(pockets.isGuardian(address(safe), alice));
        assertTrue(pockets.isGuardian(address(safe), address(pqOwner)));
    }

    function test_setupHelperRejectsDirectCalls() public {
        vm.expectRevert(VaultSetup.OnlyDelegateCall.selector);
        vaultSetup.setup(pockets, hatch, address(pqOwner), ESCAPE_DELAY, address(0), new address[](0), address(0));
    }

    function test_transferNeedsEcdsaAndPq() public {
        bytes32 txHash = _txHash(safe, bob, 1 ether, "");
        bytes memory signatures = _pack(_two(OwnerSig(alice, false, _ecdsa(aliceKey, txHash)), _pqSafeSig(txHash)));
        assertTrue(_exec(safe, bob, 1 ether, "", signatures));
        assertEq(bob.balance, 1 ether);
    }

    /// @dev The steady cost of a root transaction: a transfer to an account that exists, from a Safe that has
    /// transacted before. A Safe's first transaction also creates its nonce slot, and a transfer to a never-used
    /// address creates that account; both cost more. Verification depends on the message signed, so its share is
    /// logged for this signature.
    function test_gas_transfer() public {
        vm.deal(bob, 1);
        assertTrue(_execHybrid(bob, 1 ether, ""));

        bytes32 txHash = _txHash(safe, bob, 1 ether, "");
        bytes memory pqSig = _pqSign(pqSecretKey, pqOwner.digest(txHash));
        bytes memory signatures =
            _pack(_two(OwnerSig(alice, false, _ecdsa(aliceKey, txHash)), OwnerSig(address(pqOwner), true, pqSig)));
        assertTrue(_exec(safe, bob, 1 ether, "", signatures));
        uint256 txGas = _lastTxGas();
        assertTrue(verifier.verify(abi.encodePacked(pqOwner.publicKey()), pqOwner.digest(txHash), pqSig));
        uint256 verification = vm.lastFrameGas().gasTotalUsed;

        emit log_named_uint("hybrid Safe transfer (ECDSA + SLH-DSA-SHA2-128s), transaction gas", txGas);
        emit log_named_uint("  of which the verifier's execution, for this signature", verification);
        emit log_named_uint("  the rest of the transaction", txGas - verification);
        emit log_named_uint("packed signatures, bytes", signatures.length);
    }

    function test_ecdsaAloneCannotMoveFunds() public {
        bytes32 txHash = _txHash(safe, bob, 1 ether, "");
        bytes memory signatures = _pack(_one(alice, false, _ecdsa(aliceKey, txHash)));
        vm.expectRevert(bytes("GS020"));
        _exec(safe, bob, 1 ether, "", signatures);
    }

    function test_pqAloneCannotMoveFunds() public {
        bytes32 txHash = _txHash(safe, bob, 1 ether, "");
        OwnerSig memory pq = _pqSafeSig(txHash);
        bytes memory signatures = _pack(_one(pq.signer, true, pq.data));
        vm.expectRevert(bytes("GS021"));
        _exec(safe, bob, 1 ether, "", signatures);
    }

    function test_tamperedPqSignatureIsRejected() public {
        bytes32 txHash = _txHash(safe, bob, 1 ether, "");
        OwnerSig memory pq = _pqSafeSig(txHash);
        pq.data[100] = pq.data[100] ^ 0x01;
        bytes memory signatures = _pack(_two(OwnerSig(alice, false, _ecdsa(aliceKey, txHash)), pq));
        vm.expectRevert(bytes("GS024"));
        _exec(safe, bob, 1 ether, "", signatures);
    }

    function test_pqSignatureForAnotherTransactionIsRejected() public {
        bytes32 txHash = _txHash(safe, bob, 1 ether, "");
        bytes32 otherHash = _txHash(safe, bob, 2 ether, "");
        bytes memory signatures = _pack(_two(OwnerSig(alice, false, _ecdsa(aliceKey, txHash)), _pqSafeSig(otherHash)));
        vm.expectRevert(bytes("GS024"));
        _exec(safe, bob, 1 ether, "", signatures);
    }

    function test_sdkPackingMatchesSolidity() public {
        bytes32 txHash = _txHash(safe, bob, 1 ether, "");
        bytes memory ecdsa = _ecdsa(aliceKey, txHash);
        OwnerSig memory pq = _pqSafeSig(txHash);
        string[] memory args = new string[](7);
        args[0] = "pack";
        args[1] = vm.toString(alice);
        args[2] = "ecdsa";
        args[3] = vm.toString(ecdsa);
        args[4] = vm.toString(address(pqOwner));
        args[5] = "contract";
        args[6] = vm.toString(pq.data);
        assertEq(_ffi(args), _pack(_two(OwnerSig(alice, false, ecdsa), pq)));
    }
}
