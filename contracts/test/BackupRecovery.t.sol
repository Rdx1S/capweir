// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.28;

import {Safe} from "@safe-global/safe-contracts/Safe.sol";
import {EscapeHatchModule} from "../src/EscapeHatchModule.sol";
import {PQOwner} from "../src/PQOwner.sol";
import {VaultSetup} from "../src/VaultSetup.sol";
import {SlhDsaSha2_128_24Verifier} from "../src/verifiers/SlhDsaSha2_128_24Verifier.sol";
import {HybridVaultBase} from "./HybridVault.t.sol";

/// @dev Answers every ERC-1271 check with yes, even for an empty signature: never fit to be a backup.
contract YesSigner {
    function isValidSignature(bytes32, bytes calldata) external pure returns (bytes4) {
        return 0x1626ba7e;
    }

    function isValidSignature(bytes calldata, bytes calldata) external pure returns (bytes4) {
        return 0x20c13b0b;
    }
}

/// @dev Has only the bytes32 form, which Safe v1.4.1 does not call on its owners.
contract Bytes32OnlySigner {
    function isValidSignature(bytes32, bytes calldata) external pure returns (bytes4) {
        return 0xffffffff;
    }
}

/// @notice The backup post-quantum key. Kept offline and not an owner, it approves nothing day to day; when the
///         PQ key is lost it replaces it after the escape hatch's delay, unless the owner holding both keys cancels.
contract BackupRecoveryTest is HybridVaultBase {
    string internal constant COMPACT_SIGNER = "../tools/slh-dsa/target/release/slhdsa";
    string internal constant COMPACT_SET = "sha2-128-24";
    /// The compact key's public XMSS nodes, written by keygen: with them a signature skips rebuilding the tree.
    string internal constant COMPACT_CACHE = "../tools/slh-dsa/target/compact-backup.cache";

    PQOwner internal backup;
    bytes internal backupSecretKey;
    address internal bob = makeAddr("bob");

    function setUp() public override {
        super.setUp();
        bytes32 publicKey;
        (publicKey, backupSecretKey) = _pqKeygen("vault-backup");
        backup = new PQOwner(verifier, publicKey);
        assertTrue(_execHybrid(address(hatch), 0, abi.encodeCall(EscapeHatchModule.setBackup, (address(backup)))));
    }

    function _recoverSig(uint256 deadline) internal returns (bytes memory) {
        return _pqSign(backupSecretKey, backup.digest(hatch.recoverDigest(address(safe), deadline)));
    }

    function _startRecovery() internal returns (uint64 readyAt) {
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _recoverSig(deadline);
        vm.prank(makeAddr("relayer"));
        hatch.initiateRecovery(address(safe), deadline, sig);
        (, readyAt,) = hatch.recoveries(address(safe));
    }

    function _backupSafeSig(bytes32 txHash) internal returns (OwnerSig memory) {
        return OwnerSig(address(backup), true, _pqSign(backupSecretKey, backup.digest(txHash)));
    }

    function _pendingRecovery() internal view returns (uint64 readyAt) {
        (, readyAt,) = hatch.recoveries(address(safe));
    }

    function test_theBackupReplacesALostPqKey() public {
        uint64 readyAt = _startRecovery();
        assertEq(readyAt, vm.getBlockTimestamp() + ESCAPE_DELAY);
        vm.warp(readyAt);
        vm.prank(makeAddr("anyone"));
        hatch.executeRecovery(address(safe));

        // The backup stands where the lost key stood: an owner, the key the escape hatch names, threshold 2.
        assertFalse(safe.isOwner(address(pqOwner)));
        assertTrue(safe.isOwner(address(backup)));
        assertTrue(safe.isOwner(alice));
        assertEq(safe.getOwners().length, 2);
        assertEq(safe.getThreshold(), 2);
        (address named,,,) = hatch.configs(address(safe));
        assertEq(named, address(backup));
        (address slot, uint64 pending,) = hatch.recoveries(address(safe));
        assertEq(slot, address(0), "the backup is used up");
        assertEq(pending, 0);

        // ECDSA AND the backup approve transactions...
        bytes32 txHash = _txHash(safe, bob, 1 ether, "");
        OwnerSig memory backupSig = _backupSafeSig(txHash);
        bytes memory signatures = _pack(_two(OwnerSig(alice, false, _ecdsa(aliceKey, txHash)), backupSig));
        assertTrue(_exec(safe, bob, 1 ether, "", signatures));
        assertEq(bob.balance, 1 ether);

        // ...and the lost key, should it turn up in someone else's hands, no longer counts.
        txHash = _txHash(safe, bob, 1 ether, "");
        OwnerSig memory lostSig = _pqSafeSig(txHash);
        signatures = _pack(_two(OwnerSig(alice, false, _ecdsa(aliceKey, txHash)), lostSig));
        vm.expectRevert(bytes("GS026"));
        _exec(safe, bob, 1 ether, "", signatures);
    }

    function test_recoveryWaitsForTheDelay() public {
        uint64 readyAt = _startRecovery();
        vm.warp(readyAt - 1);
        vm.expectRevert(EscapeHatchModule.TooEarly.selector);
        hatch.executeRecovery(address(safe));
    }

    function test_theOwnerCancelsARecoveryStartedWithACopiedBackup() public {
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _recoverSig(deadline);
        hatch.initiateRecovery(address(safe), deadline, sig);

        // The ECDSA key alone (e.g. derived by a quantum attacker) cannot stop it: the Safe wants both signatures.
        bytes memory cancel = abi.encodeCall(EscapeHatchModule.cancelRecovery, ());
        bytes memory ecdsaOnly = _ecdsa(aliceKey, _txHash(safe, address(hatch), 0, cancel));
        vm.expectRevert(bytes("GS020"));
        _exec(safe, address(hatch), 0, cancel, ecdsaOnly);

        // The owner holding both keys cancels it through the Safe; the consumed signature cannot restart it.
        assertTrue(_execHybrid(address(hatch), 0, abi.encodeCall(EscapeHatchModule.cancelRecovery, ())));
        assertEq(_pendingRecovery(), 0);
        vm.expectRevert(EscapeHatchModule.InvalidSignature.selector);
        hatch.initiateRecovery(address(safe), deadline, sig);

        vm.warp(vm.getBlockTimestamp() + ESCAPE_DELAY);
        vm.expectRevert(EscapeHatchModule.NotPending.selector);
        hatch.executeRecovery(address(safe));
        assertTrue(safe.isOwner(address(pqOwner)));
    }

    function test_onlyTheBackupStartsARecovery() public {
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes32 digest = hatch.recoverDigest(address(safe), deadline);
        bytes memory ecdsa = _ecdsa(aliceKey, digest);
        bytes memory primary = _pqSign(pqSecretKey, pqOwner.digest(digest));
        bytes memory backupForEscape =
            _pqSign(backupSecretKey, backup.digest(hatch.initiateDigest(address(safe), deadline)));

        // Neither the ECDSA key nor the PQ key that the backup would replace...
        vm.expectRevert(EscapeHatchModule.InvalidSignature.selector);
        hatch.initiateRecovery(address(safe), deadline, ecdsa);
        vm.expectRevert(EscapeHatchModule.InvalidSignature.selector);
        hatch.initiateRecovery(address(safe), deadline, primary);
        // ...nor the backup signing the escape hatch's message, which does not start the escape hatch either: the
        // backup is not the PQOwner.
        vm.expectRevert(EscapeHatchModule.InvalidSignature.selector);
        hatch.initiateRecovery(address(safe), deadline, backupForEscape);
        vm.expectRevert(EscapeHatchModule.InvalidSignature.selector);
        hatch.initiate(address(safe), deadline, backupForEscape);
    }

    function test_theBackupApprovesNoTransactionBeforeARecovery() public {
        bytes32 txHash = _txHash(safe, bob, 1 ether, "");
        OwnerSig memory backupSig = _backupSafeSig(txHash);
        bytes memory withEcdsa = _pack(_two(OwnerSig(alice, false, _ecdsa(aliceKey, txHash)), backupSig));
        vm.expectRevert(bytes("GS026"));
        _exec(safe, bob, 1 ether, "", withEcdsa);
    }

    function test_expiredAndDuplicateStartsAreRefused() public {
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _recoverSig(deadline);
        vm.warp(deadline + 1);
        vm.expectRevert(EscapeHatchModule.SignatureExpired.selector);
        hatch.initiateRecovery(address(safe), deadline, sig);

        deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory fresh = _recoverSig(deadline);
        hatch.initiateRecovery(address(safe), deadline, fresh);
        vm.expectRevert(EscapeHatchModule.AlreadyPending.selector);
        hatch.initiateRecovery(address(safe), deadline, fresh);
    }

    function test_theBackupMustBeAContractOutsideTheOwners() public {
        // A contract among the owners: it would approve transactions next to the ECDSA key by itself.
        (bytes32 otherKey,) = _pqKeygen("another-owner");
        PQOwner otherOwner = new PQOwner(verifier, otherKey);
        assertTrue(
            _execHybrid(
                address(safe),
                0,
                abi.encodeWithSignature("addOwnerWithThreshold(address,uint256)", address(otherOwner), 2)
            )
        );
        address delegated = makeAddr("delegated");
        vm.etch(delegated, abi.encodePacked(hex"ef0100", address(backup)));
        address[7] memory refused = [
            makeAddr("an-account"), // no code
            alice, // an owner without code
            address(pqOwner), // the PQOwner itself
            address(otherOwner), // a contract owner
            delegated, // an EIP-7702 delegation, which an ECDSA key controls
            address(new YesSigner()), // accepts an empty signature
            address(new Bytes32OnlySigner()) // Safe v1.4.1 could not ask it to sign
        ];
        bytes memory invalidConfig = abi.encodeWithSelector(EscapeHatchModule.InvalidConfig.selector);
        for (uint256 i; i < refused.length; ++i) {
            bytes memory data = abi.encodeCall(EscapeHatchModule.setBackup, (refused[i]));
            bytes memory signatures = _hybridSignatures(address(hatch), 0, data);
            _expectCallRevert(invalidConfig);
            _exec(safe, address(hatch), 0, data, signatures);
        }
        (address slot,,) = hatch.recoveries(address(safe));
        assertEq(slot, address(backup));

        // Only a Safe whose escape hatch is armed names a backup.
        vm.prank(bob);
        vm.expectRevert(EscapeHatchModule.NotConfigured.selector);
        hatch.setBackup(address(backup));
    }

    function test_namingAnotherBackupOrNoneClearsAPendingRecovery() public {
        (bytes32 publicKey,) = _pqKeygen("vault-backup-2");
        PQOwner replacement = new PQOwner(verifier, publicKey);
        _startRecovery();
        bytes memory rename = abi.encodeCall(EscapeHatchModule.setBackup, (address(replacement)));
        bytes memory signatures = _hybridSignatures(address(hatch), 0, rename);
        vm.expectEmit(address(hatch));
        emit EscapeHatchModule.RecoveryCancelled(address(safe));
        assertTrue(_exec(safe, address(hatch), 0, rename, signatures));
        assertEq(_pendingRecovery(), 0);
        (address slot,,) = hatch.recoveries(address(safe));
        assertEq(slot, address(replacement));

        // The old backup's signatures are worthless now; with no backup named, nothing starts a recovery.
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory oldBackup = _recoverSig(deadline);
        vm.expectRevert(EscapeHatchModule.InvalidSignature.selector);
        hatch.initiateRecovery(address(safe), deadline, oldBackup);
        assertTrue(_execHybrid(address(hatch), 0, abi.encodeCall(EscapeHatchModule.setBackup, (address(0)))));
        vm.expectRevert(EscapeHatchModule.NotConfigured.selector);
        hatch.initiateRecovery(address(safe), deadline, oldBackup);
    }

    function test_reconfiguringThePqOwnerClearsAPendingRecovery() public {
        _startRecovery();
        bytes memory configure = abi.encodeCall(EscapeHatchModule.configure, (address(pqOwner), ESCAPE_DELAY));
        bytes memory signatures = _hybridSignatures(address(hatch), 0, configure);
        vm.expectEmit(address(hatch));
        emit EscapeHatchModule.RecoveryCancelled(address(safe));
        assertTrue(_exec(safe, address(hatch), 0, configure, signatures));
        assertEq(_pendingRecovery(), 0);
        vm.warp(vm.getBlockTimestamp() + ESCAPE_DELAY);
        vm.expectRevert(EscapeHatchModule.NotPending.selector);
        hatch.executeRecovery(address(safe));
    }

    function test_promotingTheBackupByHandUsesItUp() public {
        // The owner, holding both keys, makes the backup the PQOwner without waiting: swap, then configure.
        address prev = address(0x1);
        address[] memory owners = safe.getOwners();
        for (uint256 i; owners[i] != address(pqOwner); ++i) {
            prev = owners[i];
        }
        assertTrue(
            _execHybrid(
                address(safe),
                0,
                abi.encodeWithSignature("swapOwner(address,address,address)", prev, address(pqOwner), address(backup))
            )
        );
        bytes memory configure = abi.encodeCall(EscapeHatchModule.configure, (address(backup), ESCAPE_DELAY));
        bytes32 txHash = _txHash(safe, address(hatch), 0, configure);
        OwnerSig memory backupSig = _backupSafeSig(txHash);
        bytes memory signatures = _pack(_two(OwnerSig(alice, false, _ecdsa(aliceKey, txHash)), backupSig));
        vm.expectEmit(address(hatch));
        emit EscapeHatchModule.BackupSet(address(safe), address(0));
        assertTrue(_exec(safe, address(hatch), 0, configure, signatures));
        (address slot,,) = hatch.recoveries(address(safe));
        assertEq(slot, address(0));
    }

    function test_theEscapeHatchComesFirst() public {
        // A thief who copied the backup starts a recovery; the owner, who lost the ECDSA key, escapes with the PQ key.
        // The thief started first, yet the escape wins: the backup must not weaken the way out.
        uint64 recoveryReady = _startRecovery();
        vm.warp(vm.getBlockTimestamp() + 1 hours);
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _pqSign(pqSecretKey, pqOwner.digest(hatch.initiateDigest(address(safe), deadline)));
        hatch.initiate(address(safe), deadline, sig);

        vm.warp(recoveryReady);
        vm.expectRevert(EscapeHatchModule.MigrationPending.selector);
        hatch.executeRecovery(address(safe));

        (,, uint64 migrationReady,) = hatch.configs(address(safe));
        vm.warp(migrationReady);
        vm.expectEmit(address(hatch));
        emit EscapeHatchModule.RecoveryCancelled(address(safe));
        hatch.execute(address(safe));
        vm.expectRevert(EscapeHatchModule.NotPending.selector);
        hatch.executeRecovery(address(safe));
        address[] memory owners = safe.getOwners();
        assertEq(owners.length, 1);
        assertEq(owners[0], address(pqOwner));
    }

    function test_whenBothAreReadyTogetherTheEscapeStillWins() public {
        // Started in the same block, both are ready in the same block: a recovery cannot run first and swap out the
        // new sole owner before it can react.
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory initiateSig = _pqSign(pqSecretKey, pqOwner.digest(hatch.initiateDigest(address(safe), deadline)));
        hatch.initiate(address(safe), deadline, initiateSig);
        uint64 readyAt = _startRecovery();
        vm.warp(readyAt);
        vm.expectRevert(EscapeHatchModule.MigrationPending.selector);
        hatch.executeRecovery(address(safe));
        hatch.execute(address(safe));
        vm.expectRevert(EscapeHatchModule.NotPending.selector);
        hatch.executeRecovery(address(safe));
        assertTrue(safe.isOwner(address(pqOwner)));
        assertFalse(safe.isOwner(address(backup)));
    }

    function test_aRecoveryNotExecutedInTimeLapses() public {
        uint64 readyAt = _startRecovery();
        vm.warp(uint256(readyAt) + ESCAPE_DELAY + 1);
        vm.expectRevert(EscapeHatchModule.Lapsed.selector);
        hatch.executeRecovery(address(safe));
        // It can be started again, with a fresh signature and a fresh delay.
        uint64 again = _startRecovery();
        assertEq(again, vm.getBlockTimestamp() + ESCAPE_DELAY);
        vm.warp(again);
        hatch.executeRecovery(address(safe));
        assertTrue(safe.isOwner(address(backup)));
    }

    function test_aRecoveryStartedWhileTheModuleIsOffDoesNotFireWhenItComesBack() public {
        // The owner disables the module, thinking a leaked backup is harmless now; the thief starts a recovery anyway.
        address prev = address(0x1);
        (address[] memory modules,) = safe.getModulesPaginated(address(0x1), 10);
        for (uint256 i; modules[i] != address(hatch); ++i) {
            prev = modules[i];
        }
        assertTrue(
            _execHybrid(
                address(safe), 0, abi.encodeWithSignature("disableModule(address,address)", prev, address(hatch))
            )
        );
        uint64 readyAt = _startRecovery();
        vm.warp(readyAt);
        vm.expectRevert(bytes("GS104")); // the Safe takes no module transaction from a disabled module
        hatch.executeRecovery(address(safe));

        // Weeks later the owner enables the module again: the old start has lapsed.
        vm.warp(vm.getBlockTimestamp() + 30 days);
        assertTrue(_execHybrid(address(safe), 0, abi.encodeWithSignature("enableModule(address)", address(hatch))));
        vm.expectRevert(EscapeHatchModule.Lapsed.selector);
        hatch.executeRecovery(address(safe));
        assertTrue(safe.isOwner(address(pqOwner)));
    }

    function test_aLapsedMigrationDoesNotBlockARecovery() public {
        // An old escape-hatch start that nobody executed in time stands in no one's way: an owner who lost the PQ key
        // still recovers.
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _pqSign(pqSecretKey, pqOwner.digest(hatch.initiateDigest(address(safe), deadline)));
        hatch.initiate(address(safe), deadline, sig);
        (,, uint64 migrationReady,) = hatch.configs(address(safe));
        vm.warp(uint256(migrationReady) + ESCAPE_DELAY + 1);
        uint64 readyAt = _startRecovery();
        vm.warp(readyAt);
        hatch.executeRecovery(address(safe));
        assertTrue(safe.isOwner(address(backup)));
        vm.expectRevert(EscapeHatchModule.Lapsed.selector);
        hatch.execute(address(safe));
    }

    function test_aStartRunsUntilExactlyDelayAfterReadyAt() public {
        uint64 readyAt = _startRecovery();
        uint256 snapshot = vm.snapshotState();
        vm.warp(uint256(readyAt) + ESCAPE_DELAY + 1);
        vm.expectRevert(EscapeHatchModule.Lapsed.selector);
        hatch.executeRecovery(address(safe));
        vm.revertToState(snapshot);
        vm.warp(uint256(readyAt) + ESCAPE_DELAY); // the last second it can run
        hatch.executeRecovery(address(safe));
        assertTrue(safe.isOwner(address(backup)));
    }

    function test_aRecoveryConsumesTheEscapeStartsTheBackupSignedBefore() public {
        // Before taking over, the backup key signs an escape-hatch start for the nonce of the day.
        uint256 deadline = vm.getBlockTimestamp() + 30 days;
        bytes memory early = _pqSign(backupSecretKey, backup.digest(hatch.initiateDigest(address(safe), deadline)));
        vm.warp(_startRecovery());
        hatch.executeRecovery(address(safe));
        vm.expectRevert(EscapeHatchModule.InvalidSignature.selector);
        hatch.initiate(address(safe), deadline, early);
        // Signed now, against the new nonce, it works.
        bytes memory fresh = _pqSign(backupSecretKey, backup.digest(hatch.initiateDigest(address(safe), deadline)));
        hatch.initiate(address(safe), deadline, fresh);
    }

    function test_aPqOwnerOfTheCompactSetCanBeNamed() public {
        // The checks a backup must pass when it is named hold for the compact verifier too (no signature is made).
        PQOwner compact = new PQOwner(new SlhDsaSha2_128_24Verifier(), keccak256("compact backup key"));
        assertTrue(_execHybrid(address(hatch), 0, abi.encodeCall(EscapeHatchModule.setBackup, (address(compact)))));
        (address slot,,) = hatch.recoveries(address(safe));
        assertEq(slot, address(compact));
    }

    /// @dev Another parameter set for the backup, so that a fault in one scheme does not lock both keys: a compact
    ///      (SP 800-230 draft) key recovers a vault whose PQOwner is SLH-DSA-SHA2-128s, then signs for it. Keys and
    ///      signatures come from the Rust signer (tools/slh-dsa); skipped when it is not built. Expect ~6 s.
    function test_aBackupOfTheCompactSetRecoversTheVaultAndSignsForIt() public {
        (bool built, bytes32 publicKey, bytes memory secretKey) = _compactKey();
        if (!built) return;
        PQOwner compact = new PQOwner(new SlhDsaSha2_128_24Verifier(), publicKey);
        assertTrue(_execHybrid(address(hatch), 0, abi.encodeCall(EscapeHatchModule.setBackup, (address(compact)))));

        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory start = _compactSign(secretKey, compact.digest(hatch.recoverDigest(address(safe), deadline)));
        assertEq(start.length, 3856);
        hatch.initiateRecovery(address(safe), deadline, start);
        vm.warp(_pendingRecovery());
        hatch.executeRecovery(address(safe));
        assertTrue(safe.isOwner(address(compact)));
        assertFalse(safe.isOwner(address(pqOwner)));
        (address named,,,) = hatch.configs(address(safe));
        assertEq(named, address(compact));

        // ECDSA AND the compact key approve transactions; the lost key no longer does.
        bytes32 txHash = _txHash(safe, bob, 1 ether, "");
        OwnerSig memory compactSig = OwnerSig(address(compact), true, _compactSign(secretKey, compact.digest(txHash)));
        bytes memory signatures = _pack(_two(OwnerSig(alice, false, _ecdsa(aliceKey, txHash)), compactSig));
        assertTrue(_exec(safe, bob, 1 ether, "", signatures));
        assertEq(bob.balance, 1 ether);
        txHash = _txHash(safe, bob, 1 ether, "");
        OwnerSig memory lostSig = _pqSafeSig(txHash);
        signatures = _pack(_two(OwnerSig(alice, false, _ecdsa(aliceKey, txHash)), lostSig));
        vm.expectRevert(bytes("GS026"));
        _exec(safe, bob, 1 ether, "", signatures);
    }

    /// @return built false when the Rust signer is missing (the test is then skipped).
    function _compactKey() internal returns (bool built, bytes32 publicKey, bytes memory secretKey) {
        bytes memory seed = abi.encodePacked(keccak256("compact-backup"), bytes16(keccak256("compact-backup#2")));
        string[] memory cmd = new string[](7);
        (cmd[0], cmd[1], cmd[2], cmd[3], cmd[4]) = (COMPACT_SIGNER, "keygen", COMPACT_SET, vm.toString(seed), "abi");
        (cmd[5], cmd[6]) = ("--cache", COMPACT_CACHE);
        try vm.ffi(cmd) returns (bytes memory keys) {
            (publicKey, secretKey) = abi.decode(keys, (bytes32, bytes));
            return (true, publicKey, secretKey);
        } catch {
            vm.skip(true, "build tools/slh-dsa first: cargo build --release");
        }
    }

    function _compactSign(bytes memory secretKey, bytes32 message) internal returns (bytes memory) {
        string[] memory cmd = new string[](8);
        (cmd[0], cmd[1], cmd[2], cmd[3]) = (COMPACT_SIGNER, "sign", COMPACT_SET, vm.toString(secretKey));
        (cmd[4], cmd[5], cmd[6], cmd[7]) = (vm.toString(message), "det", "--cache", COMPACT_CACHE);
        return vm.ffi(cmd);
    }

    function test_namingTheBackupAgainOrReconfiguringConsumesUnsentSignatures() public {
        // A recovery start signed ahead of time (an emergency kit) and never relayed.
        uint256 deadline = vm.getBlockTimestamp() + 30 days;
        bytes memory kit = _recoverSig(deadline);
        assertTrue(_execHybrid(address(hatch), 0, abi.encodeCall(EscapeHatchModule.setBackup, (address(backup)))));
        vm.expectRevert(EscapeHatchModule.InvalidSignature.selector);
        hatch.initiateRecovery(address(safe), deadline, kit);

        kit = _recoverSig(deadline);
        bytes memory escapeKit = _pqSign(pqSecretKey, pqOwner.digest(hatch.initiateDigest(address(safe), deadline)));
        assertTrue(
            _execHybrid(
                address(hatch), 0, abi.encodeCall(EscapeHatchModule.configure, (address(pqOwner), ESCAPE_DELAY))
            )
        );
        vm.expectRevert(EscapeHatchModule.InvalidSignature.selector);
        hatch.initiateRecovery(address(safe), deadline, kit);
        vm.expectRevert(EscapeHatchModule.InvalidSignature.selector);
        hatch.initiate(address(safe), deadline, escapeKit);
    }

    function test_aRecoverySignatureWorksForOneSafeOnly() public {
        address[] memory owners = new address[](2);
        owners[0] = alice;
        owners[1] = address(pqOwner);
        Safe other = _createSafe(
            owners,
            2,
            address(vaultSetup),
            abi.encodeCall(
                VaultSetup.setup,
                (pockets, hatch, address(pqOwner), ESCAPE_DELAY, address(backup), new address[](0), address(0))
            )
        );
        (,, uint64 nonce) = hatch.recoveries(address(safe));
        (,, uint64 otherNonce) = hatch.recoveries(address(other));
        assertEq(nonce, otherNonce, "same backup, same nonce: only the Safe tells the signatures apart");
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _recoverSig(deadline);
        vm.expectRevert(EscapeHatchModule.InvalidSignature.selector);
        hatch.initiateRecovery(address(other), deadline, sig);
        hatch.initiateRecovery(address(safe), deadline, sig);
    }

    function test_withBothKeysLostTheBackupRecoversThenEscapes() public {
        vm.warp(_startRecovery());
        hatch.executeRecovery(address(safe));

        // The backup is now the PQOwner, so it alone starts the escape hatch away from the lost ECDSA key.
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _pqSign(backupSecretKey, backup.digest(hatch.initiateDigest(address(safe), deadline)));
        hatch.initiate(address(safe), deadline, sig);
        vm.warp(vm.getBlockTimestamp() + ESCAPE_DELAY);
        hatch.execute(address(safe));

        address[] memory owners = safe.getOwners();
        assertEq(owners.length, 1);
        assertEq(owners[0], address(backup));
        assertEq(safe.getThreshold(), 1);
        bytes32 txHash = _txHash(safe, bob, 1 ether, "");
        OwnerSig memory backupSig = _backupSafeSig(txHash);
        assertTrue(_exec(safe, bob, 1 ether, "", _pack(_one(backupSig.signer, true, backupSig.data))));
        assertEq(bob.balance, 1 ether);
    }

    function test_aBackupThatBecameAnOwnerIsNotRecoveredTo() public {
        _startRecovery();
        // The owners add the backup as an owner by hand; the recovery must not swap the PQ key for it.
        assertTrue(
            _execHybrid(
                address(safe), 0, abi.encodeWithSignature("addOwnerWithThreshold(address,uint256)", address(backup), 2)
            )
        );
        vm.warp(vm.getBlockTimestamp() + ESCAPE_DELAY);
        vm.expectRevert(EscapeHatchModule.InvalidConfig.selector);
        hatch.executeRecovery(address(safe));
        assertTrue(safe.isOwner(address(pqOwner)));
    }

    function test_cancellingNeedsARecoveryToCancel() public {
        vm.prank(address(safe));
        vm.expectRevert(EscapeHatchModule.NotPending.selector);
        hatch.cancelRecovery();
    }

    function test_aRecoveryDoesNotRunOnceTheLostKeyIsNoLongerAnOwner() public {
        _startRecovery();
        // Both keys take the PQOwner out of the Safe by hand; the escape hatch still names it.
        bytes memory remove =
            abi.encodeWithSignature("removeOwner(address,address,uint256)", alice, address(pqOwner), 1);
        assertTrue(_execHybrid(address(safe), 0, remove));

        vm.warp(vm.getBlockTimestamp() + ESCAPE_DELAY);
        // There is no owner left for the backup to take the place of.
        vm.expectRevert(EscapeHatchModule.InvalidConfig.selector);
        hatch.executeRecovery(address(safe));
        assertFalse(safe.isOwner(address(backup)));
        assertEq(safe.getOwners().length, 1);
        assertEq(_pendingRecovery(), vm.getBlockTimestamp(), "still pending: nothing was changed");
    }

    function test_vaultSetupNamesTheBackupAtBirth() public {
        address[] memory owners = new address[](2);
        owners[0] = alice;
        owners[1] = address(pqOwner);
        Safe born = _createSafe(
            owners,
            2,
            address(vaultSetup),
            abi.encodeCall(
                VaultSetup.setup,
                (pockets, hatch, address(pqOwner), ESCAPE_DELAY, address(backup), new address[](0), address(0))
            )
        );
        (address slot,,) = hatch.recoveries(address(born));
        assertEq(slot, address(backup));

        // A backup among the owners would approve transactions next to the ECDSA key: the vault is not created.
        address[] memory three = new address[](3);
        (three[0], three[1], three[2]) = (alice, address(pqOwner), address(backup));
        bytes memory refused = abi.encodeCall(
            VaultSetup.setup,
            (pockets, hatch, address(pqOwner), ESCAPE_DELAY, address(backup), new address[](0), address(0))
        );
        vm.expectRevert();
        this.createSafe(three, refused);
        // The same owners with a backup outside them: created, so the backup was the reason.
        (bytes32 outsideKey,) = _pqKeygen("backup-outside-the-owners");
        PQOwner outside = new PQOwner(verifier, outsideKey);
        bytes memory accepted = abi.encodeCall(
            VaultSetup.setup,
            (pockets, hatch, address(pqOwner), ESCAPE_DELAY, address(outside), new address[](0), address(0))
        );
        Safe created = this.createSafe(three, accepted);
        (address named,,) = hatch.recoveries(address(created));
        assertEq(named, address(outside));
    }

    function createSafe(address[] memory owners, bytes memory setupData) external returns (Safe) {
        return _createSafe(owners, 2, address(vaultSetup), setupData);
    }

    function test_recoverDigestMatchesSdk() public {
        _startRecovery(); // a nonce other than zero
        (,, uint64 nonce) = hatch.recoveries(address(safe));
        uint256 deadline = 1_800_000_000;
        string[] memory p = new string[](5);
        p[0] = vm.toString(block.chainid);
        p[1] = vm.toString(address(hatch));
        p[2] = vm.toString(address(safe));
        p[3] = vm.toString(uint256(nonce));
        p[4] = vm.toString(deadline);
        assertEq(hatch.recoverDigest(address(safe), deadline), _sdkBytes32("recover-digest", p));
    }
}
