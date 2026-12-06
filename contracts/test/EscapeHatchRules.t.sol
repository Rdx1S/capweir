// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {Safe} from "@safe-global/safe-contracts/Safe.sol";
import {EscapeHatchModule} from "../src/EscapeHatchModule.sol";
import {PocketModule} from "../src/PocketModule.sol";
import {VaultSetup} from "../src/VaultSetup.sol";
import {Answer, FixedSigner, OddSigner, StubbornSafe} from "./utils/EscapeHatchMocks.sol";
import {SafeTestBase} from "./utils/SafeTestBase.sol";

/// @notice The escape hatch's rules that do not depend on a post-quantum key: who can be named, the time limits,
///         the order of the owners, what is reported. A FixedSigner stands in for every PQOwner, so nothing here
///         signs. What a signature covers is in EscapeHatchModule.t.sol and BackupRecovery.t.sol, with real keys.
contract EscapeHatchRulesTest is SafeTestBase {
    uint32 internal constant DELAY = 7 days;
    /// A date as a chain has it: a test starts at second 1.
    uint256 internal constant A_REAL_DATE = 1_800_000_000;

    PocketModule internal pockets;
    EscapeHatchModule internal hatch;
    VaultSetup internal vaultSetup;
    FixedSigner internal key;
    FixedSigner internal spare;
    /// What both stand-ins take for their key's signature.
    bytes internal signed;

    function setUp() public {
        _deploySafeInfra();
        pockets = new PocketModule();
        hatch = new EscapeHatchModule();
        vaultSetup = new VaultSetup();
        key = new FixedSigner(0xffffffff);
        spare = new FixedSigner(0xffffffff);
        signed = key.SIGNATURE();
        vm.warp(A_REAL_DATE);
    }

    /// @dev A vault of `others` ECDSA owners and `pqOwner`, which stands at `position` among them. All of them sign;
    ///      its escape hatch names `pqOwner`, and `backup` (or none) as the backup.
    function _vault(address pqOwner, address backup, uint256 others, uint256 position) internal returns (Safe) {
        address[] memory owners = new address[](others + 1);
        for (uint256 i; i <= others; ++i) {
            owners[i] = i == position ? pqOwner : makeAddr(string.concat("owner ", vm.toString(i)));
        }
        bytes memory setupData =
            abi.encodeCall(VaultSetup.setup, (pockets, hatch, pqOwner, DELAY, backup, new address[](0), address(0)));
        return _createSafe(owners, owners.length, address(vaultSetup), setupData);
    }

    /// @dev The usual vault: an ECDSA owner, then `key`, with `spare` as the backup.
    function _vault() internal returns (Safe) {
        return _vault(address(key), address(spare), 1, 1);
    }

    function _startMigration(Safe vault) internal returns (uint64 readyAt) {
        hatch.initiate(address(vault), vm.getBlockTimestamp() + 1 hours, signed);
        (,, readyAt,) = hatch.configs(address(vault));
    }

    function _startRecovery(Safe vault) internal returns (uint64 readyAt) {
        hatch.initiateRecovery(address(vault), vm.getBlockTimestamp() + 1 hours, signed);
        (, readyAt,) = hatch.recoveries(address(vault));
    }

    /// @dev Every way an account fails to sign as a PQOwner must: one form of ERC-1271 answers oddly, the other well.
    function _oddSigners() internal returns (address[10] memory odd) {
        Answer[5] memory answers =
            [Answer.Accepts, Answer.Reverts, Answer.RevertsWithAWord, Answer.FourBytes, Answer.TwoWords];
        for (uint256 i; i < answers.length; ++i) {
            odd[2 * i] = address(new OddSigner(answers[i], Answer.Refuses));
            odd[2 * i + 1] = address(new OddSigner(Answer.Refuses, answers[i]));
        }
    }

    /// @dev How many events the escape hatch emitted since this was last asked, after vm.recordLogs().
    function _reported() internal view returns (uint256 count) {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == address(hatch)) ++count;
        }
    }

    // Who can be named.

    function test_theShortestDelayIsOneDay() public {
        Safe vault = _vault();
        assertEq(hatch.MIN_DELAY(), 86_400);
        vm.startPrank(address(vault));
        vm.expectRevert(EscapeHatchModule.InvalidConfig.selector);
        hatch.configure(address(key), 86_399);
        hatch.configure(address(key), 86_400);
        (, uint32 delay,,) = hatch.configs(address(vault));
        assertEq(delay, 86_400);
    }

    function test_thePqOwnerMustBeAContractAmongTheOwnersThatSignsBothWays() public {
        Safe vault = _vault();
        FixedSigner outsider = new FixedSigner(0xffffffff);
        address[3] memory refused = [
            makeAddr("an account"), // no code, and no owner
            vault.getOwners()[0], // an owner without code
            address(outsider) // signs as a PQOwner must, and is no owner
        ];
        vm.startPrank(address(vault));
        for (uint256 i; i < refused.length; ++i) {
            vm.expectRevert(EscapeHatchModule.InvalidConfig.selector);
            hatch.configure(refused[i], DELAY);
        }
        // The same contract once it is an owner: nothing else stood in its way.
        vault.addOwnerWithThreshold(address(outsider), 2);
        hatch.configure(address(outsider), DELAY);

        // An owner with code, and one of the two forms of ERC-1271 does not answer as it must.
        address[10] memory odd = _oddSigners();
        for (uint256 i; i < odd.length; ++i) {
            vault.addOwnerWithThreshold(odd[i], 2);
            vm.expectRevert(EscapeHatchModule.InvalidConfig.selector);
            hatch.configure(odd[i], DELAY);
        }
        // With both forms refusing an empty signature in one word, the same contract is named.
        address sound = address(new OddSigner(Answer.Refuses, Answer.Refuses));
        vault.addOwnerWithThreshold(sound, 2);
        hatch.configure(sound, DELAY);
        (address named,,,) = hatch.configs(address(vault));
        assertEq(named, sound);
    }

    function test_theBackupMustBeAContractOutsideTheOwnersThatSignsBothWays() public {
        Safe vault = _vault(address(key), address(0), 1, 1);
        FixedSigner another = new FixedSigner(0xffffffff);
        address[3] memory refused = [
            makeAddr("an account"), // no code
            vault.getOwners()[0], // an owner without code
            address(another) // a contract among the owners: it would approve transactions next to the ECDSA key
        ];
        vm.startPrank(address(vault));
        vault.addOwnerWithThreshold(address(another), 2);
        for (uint256 i; i < refused.length; ++i) {
            vm.expectRevert(EscapeHatchModule.InvalidConfig.selector);
            hatch.setBackup(refused[i]);
        }
        address[10] memory odd = _oddSigners();
        for (uint256 i; i < odd.length; ++i) {
            vm.expectRevert(EscapeHatchModule.InvalidConfig.selector);
            hatch.setBackup(odd[i]);
        }
        (address slot,,) = hatch.recoveries(address(vault));
        assertEq(slot, address(0), "none of them was named");
        address sound = address(new OddSigner(Answer.Refuses, Answer.Refuses));
        hatch.setBackup(sound);
        (slot,,) = hatch.recoveries(address(vault));
        assertEq(slot, sound);
        vm.stopPrank();

        // Only a Safe whose escape hatch is armed names a backup.
        vm.prank(makeAddr("a safe that never configured"));
        vm.expectRevert(EscapeHatchModule.NotConfigured.selector);
        hatch.setBackup(address(spare));
    }

    function test_aPrecompileIsNeitherAPqOwnerNorABackup() public {
        // SHA-256 at address 2 has no code, and answers every call with one word that is hardly ever the magic value:
        // to the two questions a PQOwner is asked it looks like one. A signature it accepts takes 2^32 tries to find.
        address sha256Precompile = address(2);
        (bool ok, bytes memory answer) =
            sha256Precompile.staticcall(abi.encodeWithSignature("isValidSignature(bytes32,bytes)", bytes32(0), ""));
        assertTrue(ok && answer.length == 32 && bytes4(answer) != 0x1626ba7e, "it answers as a PQOwner would");
        (ok, answer) = sha256Precompile.staticcall(abi.encodeWithSignature("isValidSignature(bytes,bytes)", "", ""));
        assertTrue(ok && answer.length == 32 && bytes4(answer) != 0x20c13b0b, "in both forms");

        Safe vault = _vault(address(key), address(0), 1, 1);
        vm.startPrank(address(vault));
        vm.expectRevert(EscapeHatchModule.InvalidConfig.selector);
        hatch.setBackup(sha256Precompile);
        vault.addOwnerWithThreshold(sha256Precompile, 2);
        vm.expectRevert(EscapeHatchModule.InvalidConfig.selector);
        hatch.configure(sha256Precompile, DELAY);
    }

    function test_thePqOwnerIsNotItsOwnBackupEvenOnceItIsNoLongerAnOwner() public {
        Safe vault = _vault(address(key), address(0), 1, 1);
        address ecdsaOwner = vault.getOwners()[0];
        vm.startPrank(address(vault));
        vault.removeOwner(ecdsaOwner, address(key), 1);
        assertFalse(vault.isOwner(address(key)));
        // Outside the owners now, a contract, and it signs both ways: only being the PQOwner stands in its way.
        vm.expectRevert(EscapeHatchModule.InvalidConfig.selector);
        hatch.setBackup(address(key));
        hatch.setBackup(address(spare));
    }

    function test_anAccountDelegatingToAPqOwnersCodeIsNeitherAPqOwnerNorABackup() public {
        // EIP-7702: such an account answers as the code it points at does, and its ECDSA key can point it elsewhere.
        vm.setEvmVersion("prague");
        address delegated = makeAddr("delegated");
        vm.etch(delegated, abi.encodePacked(hex"ef0100", address(key)));
        assertEq(FixedSigner(delegated).isValidSignature(bytes32(0), signed), bytes4(0x1626ba7e), "signs as the code");
        assertEq(FixedSigner(delegated).isValidSignature(bytes32(0), ""), bytes4(0xffffffff));
        assertEq(FixedSigner(delegated).isValidSignature(bytes(""), signed), bytes4(0x20c13b0b));
        assertEq(FixedSigner(delegated).isValidSignature(bytes(""), ""), bytes4(0xffffffff));

        Safe vault = _vault(address(key), address(0), 1, 1);
        vm.startPrank(address(vault));
        // Outside the owners, and signing both ways: as a backup, only the delegation stands in its way.
        vm.expectRevert(EscapeHatchModule.InvalidConfig.selector);
        hatch.setBackup(delegated);
        // An owner, and signing both ways: the same as a PQOwner.
        vault.addOwnerWithThreshold(delegated, 2);
        vm.expectRevert(EscapeHatchModule.InvalidConfig.selector);
        hatch.configure(delegated, DELAY);
    }

    // What starts a migration or a recovery, and until when.

    function test_anyAnswerButTheMagicValueRefusesAStart() public {
        // Below the magic value, next to it on both sides, and above.
        bytes4[4] memory refusals = [bytes4(0), 0x1626ba7d, 0x1626ba7f, 0xffffffff];
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        for (uint256 i; i < refusals.length; ++i) {
            FixedSigner pqOwner = new FixedSigner(refusals[i]);
            Safe vault = _vault(address(pqOwner), address(new FixedSigner(refusals[i])), 1, 1);
            vm.expectRevert(EscapeHatchModule.InvalidSignature.selector);
            hatch.initiate(address(vault), deadline, "not the key's signature");
            vm.expectRevert(EscapeHatchModule.InvalidSignature.selector);
            hatch.initiateRecovery(address(vault), deadline, "not the key's signature");
            hatch.initiate(address(vault), deadline, signed);
            hatch.initiateRecovery(address(vault), deadline, signed);
        }
    }

    function test_aStartIsGoodThroughItsDeadlineAndNoLonger() public {
        Safe vault = _vault();
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        uint256 snapshot = vm.snapshotState();
        vm.warp(deadline + 1);
        vm.expectRevert(EscapeHatchModule.SignatureExpired.selector);
        hatch.initiate(address(vault), deadline, signed);
        vm.expectRevert(EscapeHatchModule.SignatureExpired.selector);
        hatch.initiateRecovery(address(vault), deadline, signed);

        vm.revertToState(snapshot);
        vm.warp(deadline); // its last second
        hatch.initiate(address(vault), deadline, signed);
        hatch.initiateRecovery(address(vault), deadline, signed);
        (,, uint64 migration,) = hatch.configs(address(vault));
        (, uint64 recovery,) = hatch.recoveries(address(vault));
        assertEq(migration, deadline + DELAY);
        assertEq(recovery, deadline + DELAY);
    }

    function test_startsAfterTheYear2106AreReadyOneDelayLater() public {
        vm.warp(uint256(type(uint32).max) + 1 days);
        Safe vault = _vault();
        uint256 start = vm.getBlockTimestamp();
        assertEq(_startRecovery(vault), start + DELAY);
        assertEq(_startMigration(vault), start + DELAY);
        vm.warp(start + DELAY);
        hatch.execute(address(vault));
        assertEq(vault.getOwners().length, 1);
    }

    // From readyAt until one delay after it.

    function test_aMigrationRunsFromReadyAtUntilExactlyOneDelayAfterIt() public {
        Safe vault = _vault();
        uint64 readyAt = _startMigration(vault);
        assertEq(readyAt, vm.getBlockTimestamp() + DELAY);
        vm.warp(readyAt - 1);
        vm.expectRevert(EscapeHatchModule.TooEarly.selector);
        hatch.execute(address(vault));
        vm.warp(uint256(readyAt) + DELAY + 1);
        vm.expectRevert(EscapeHatchModule.Lapsed.selector);
        hatch.execute(address(vault));

        uint256 snapshot = vm.snapshotState();
        vm.warp(readyAt); // the first second it can run
        hatch.execute(address(vault));
        assertEq(vault.getOwners().length, 1);
        vm.revertToState(snapshot);
        vm.warp(uint256(readyAt) + DELAY); // the last
        hatch.execute(address(vault));
        assertEq(vault.getOwners().length, 1);
    }

    function test_aStartStandsInTheWayOfAnotherUntilItLapsesAndNotASecondLonger() public {
        Safe vault = _vault();
        uint64 migration = _startMigration(vault);
        uint64 recovery = _startRecovery(vault);
        assertEq(migration, recovery);
        vm.warp(uint256(migration) + DELAY); // the last second either can run
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        vm.expectRevert(EscapeHatchModule.AlreadyPending.selector);
        hatch.initiate(address(vault), deadline, signed);
        vm.expectRevert(EscapeHatchModule.AlreadyPending.selector);
        hatch.initiateRecovery(address(vault), deadline, signed);

        vm.warp(uint256(migration) + DELAY + 1);
        hatch.initiate(address(vault), deadline, signed);
        hatch.initiateRecovery(address(vault), deadline, signed);
        (,, migration,) = hatch.configs(address(vault));
        (, recovery,) = hatch.recoveries(address(vault));
        assertEq(migration, vm.getBlockTimestamp() + DELAY, "started anew");
        assertEq(recovery, vm.getBlockTimestamp() + DELAY, "started anew");
    }

    function test_aMigrationHoldsARecoveryBackUntilItLapsesAndNotASecondLonger() public {
        Safe vault = _vault();
        uint64 migration = _startMigration(vault);
        vm.warp(vm.getBlockTimestamp() + 1 hours);
        _startRecovery(vault);
        vm.warp(uint256(migration) + DELAY); // the last second the migration can run; the recovery is ready
        vm.expectRevert(EscapeHatchModule.MigrationPending.selector);
        hatch.executeRecovery(address(vault));
        vm.warp(uint256(migration) + DELAY + 1);
        hatch.executeRecovery(address(vault));
        assertTrue(vault.isOwner(address(spare)));
    }

    // What a step leaves behind.

    function test_reconfiguringClearsAPendingMigrationAndKeepsTheBackup() public {
        Safe vault = _vault();
        _startMigration(vault);
        vm.prank(address(vault));
        hatch.configure(address(key), 2 days);
        (address named, uint32 delay, uint64 readyAt,) = hatch.configs(address(vault));
        assertEq(named, address(key));
        assertEq(delay, 2 days);
        assertEq(readyAt, 0);
        (address slot,,) = hatch.recoveries(address(vault));
        assertEq(slot, address(spare), "the backup is another key: it stays");

        vm.warp(vm.getBlockTimestamp() + DELAY);
        vm.expectRevert(EscapeHatchModule.NotPending.selector);
        hatch.execute(address(vault));
        assertEq(vault.getOwners().length, 2);
    }

    function test_aMigrationRunsOnce() public {
        Safe vault = _vault();
        vm.warp(_startMigration(vault));
        hatch.execute(address(vault));
        (,, uint64 readyAt,) = hatch.configs(address(vault));
        assertEq(readyAt, 0);

        // The sole owner takes a second key again, within the time the migration could have run.
        address second = makeAddr("a second key");
        vm.prank(address(vault));
        vault.addOwnerWithThreshold(second, 2);
        vm.expectRevert(EscapeHatchModule.NotPending.selector);
        hatch.execute(address(vault));
        assertTrue(vault.isOwner(second));
        assertEq(vault.getThreshold(), 2);
    }

    function test_aBackupWhoseCodeIsGoneDoesNotTakeOver() public {
        Safe vault = _vault();
        vm.warp(_startRecovery(vault));
        // Where a contract can still destroy itself, the backup may be an empty address by now. As an owner it
        // would sign nothing, and the vault would wait for a signature that nobody can give.
        vm.etch(address(spare), "");
        vm.expectRevert(EscapeHatchModule.InvalidConfig.selector);
        hatch.executeRecovery(address(vault));
        assertTrue(vault.isOwner(address(key)));
        assertFalse(vault.isOwner(address(spare)));
    }

    function test_cancellingNeedsAMigrationToCancel() public {
        Safe vault = _vault();
        vm.prank(address(vault));
        vm.expectRevert(EscapeHatchModule.NotPending.selector);
        hatch.cancel();
    }

    // The order of the owners.

    function test_aMigrationLeavesThePqOwnerAloneWhereverItStoodAmongTheOwners() public {
        for (uint256 others = 1; others <= 4; ++others) {
            for (uint256 position; position <= others; ++position) {
                Safe vault = _vault(address(key), address(0), others, position);
                assertEq(vault.getOwners()[position], address(key));
                vm.warp(_startMigration(vault));
                hatch.execute(address(vault));
                address[] memory owners = vault.getOwners();
                assertEq(owners.length, 1);
                assertEq(owners[0], address(key));
                assertEq(vault.getThreshold(), 1);
            }
        }
    }

    function test_theBackupTakesTheLostKeysPlaceWhereverItStoodAmongTheOwners() public {
        for (uint256 others = 1; others <= 4; ++others) {
            for (uint256 position; position <= others; ++position) {
                Safe vault = _vault(address(key), address(spare), others, position);
                address[] memory before = vault.getOwners();
                assertEq(before[position], address(key));
                vm.warp(_startRecovery(vault));
                hatch.executeRecovery(address(vault));
                before[position] = address(spare);
                assertEq(vault.getOwners(), before);
                assertEq(vault.getThreshold(), others + 1);
            }
        }
    }

    function test_whenTheSafeRefusesTheOwnerChangeNothingIsMarkedDone() public {
        address[] memory owners = new address[](2);
        (owners[0], owners[1]) = (makeAddr("owner 0"), address(key));
        address stubborn = address(new StubbornSafe(owners));
        vm.startPrank(stubborn);
        hatch.configure(address(key), DELAY);
        hatch.setBackup(address(spare));
        vm.stopPrank();

        hatch.initiateRecovery(stubborn, vm.getBlockTimestamp() + 1 hours, signed);
        vm.warp(vm.getBlockTimestamp() + DELAY);
        vm.expectRevert(EscapeHatchModule.ExecutionFailed.selector);
        hatch.executeRecovery(stubborn);
        (address named,,,) = hatch.configs(stubborn);
        (address slot, uint64 recovery,) = hatch.recoveries(stubborn);
        assertEq(named, address(key));
        assertEq(slot, address(spare));
        assertEq(recovery, vm.getBlockTimestamp(), "still pending");

        hatch.initiate(stubborn, vm.getBlockTimestamp() + 1 hours, signed);
        vm.warp(vm.getBlockTimestamp() + DELAY);
        vm.expectRevert(EscapeHatchModule.ExecutionFailed.selector);
        hatch.execute(stubborn);
        (,, uint64 migration,) = hatch.configs(stubborn);
        (, recovery,) = hatch.recoveries(stubborn);
        assertEq(migration, vm.getBlockTimestamp(), "still pending");
        assertEq(recovery, vm.getBlockTimestamp() - DELAY, "and the recovery it would have dropped");
    }

    // What is reported.

    function test_eachStepIsReportedOnceAndNothingElseIs() public {
        Safe vault = _vault(address(key), address(0), 1, 1);
        address safe = address(vault);
        vm.recordLogs();

        vm.expectEmit(address(hatch));
        emit EscapeHatchModule.Configured(safe, address(key), 2 days);
        vm.prank(safe);
        hatch.configure(address(key), 2 days);
        assertEq(_reported(), 1, "configure");

        vm.expectEmit(address(hatch));
        emit EscapeHatchModule.BackupSet(safe, address(spare));
        vm.prank(safe);
        hatch.setBackup(address(spare));
        assertEq(_reported(), 1, "setBackup");

        uint256 deadline = vm.getBlockTimestamp() + 30 days;
        vm.expectEmit(address(hatch));
        emit EscapeHatchModule.Initiated(safe, uint64(vm.getBlockTimestamp() + 2 days));
        hatch.initiate(safe, deadline, signed);
        assertEq(_reported(), 1, "initiate");

        vm.expectEmit(address(hatch));
        emit EscapeHatchModule.Cancelled(safe);
        vm.prank(safe);
        hatch.cancel();
        assertEq(_reported(), 1, "cancel");

        vm.expectEmit(address(hatch));
        emit EscapeHatchModule.RecoveryInitiated(safe, address(spare), uint64(vm.getBlockTimestamp() + 2 days));
        hatch.initiateRecovery(safe, deadline, signed);
        assertEq(_reported(), 1, "initiateRecovery");

        vm.expectEmit(address(hatch));
        emit EscapeHatchModule.RecoveryCancelled(safe);
        vm.prank(safe);
        hatch.cancelRecovery();
        assertEq(_reported(), 1, "cancelRecovery");

        hatch.initiateRecovery(safe, deadline, signed);
        vm.warp(vm.getBlockTimestamp() + 2 days);
        _reported();
        vm.expectEmit(address(hatch));
        emit EscapeHatchModule.RecoveryExecuted(safe, address(key), address(spare));
        hatch.executeRecovery(safe);
        assertEq(_reported(), 1, "executeRecovery");

        // The backup is the PQOwner now. No recovery is pending when its migration runs, so none is reported dropped.
        hatch.initiate(safe, deadline, signed);
        vm.warp(vm.getBlockTimestamp() + 2 days);
        _reported();
        vm.expectEmit(address(hatch));
        emit EscapeHatchModule.Executed(safe, address(spare));
        hatch.execute(safe);
        assertEq(_reported(), 1, "execute");
    }
}
