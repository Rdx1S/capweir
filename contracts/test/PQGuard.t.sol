// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {Enum, Safe} from "@safe-global/safe-contracts/Safe.sol";
import {CompatibilityFallbackHandler} from "@safe-global/safe-contracts/handler/CompatibilityFallbackHandler.sol";
import {MultiSendCallOnly} from "@safe-global/safe-contracts/libraries/MultiSendCallOnly.sol";
import {SafeProxy} from "@safe-global/safe-contracts/proxies/SafeProxy.sol";
import {EscapeHatchModule} from "../src/EscapeHatchModule.sol";
import {PocketModule} from "../src/PocketModule.sol";
import {ISafeTransactionGuard, PQGuard} from "../src/PQGuard.sol";
import {PQOwner} from "../src/PQOwner.sol";
import {VaultSetup} from "../src/VaultSetup.sol";
import {SlhDsaSha2_128sVerifier} from "../src/verifiers/SlhDsaSha2_128sVerifier.sol";
import {FixedSigner} from "./utils/EscapeHatchMocks.sol";
import {SafeTestBase} from "./utils/SafeTestBase.sol";

/// @dev An escape hatch without the real one's checks: it names whichever owner it is told to.
contract PermissiveHatch {
    mapping(address safe => address) internal _named;

    function configure(address pqOwner, uint32) external {
        _named[msg.sender] = pqOwner;
    }

    function configs(address safe) external view returns (address, uint32, uint64, uint64) {
        return (_named[safe], 0, 0, 0);
    }
}

/// @notice A treasury multisig: three ECDSA owners and a PQOwner, threshold 3, on Safe v1.4.1. Without PQGuard the
///         three ECDSA keys meet the threshold on their own, so a quantum attacker who derives them owns the vault;
///         with it, every Safe transaction must count the PQOwner's SLH-DSA signature.
contract PQGuardTest is SafeTestBase {
    bytes32 internal constant GUARD_SLOT = keccak256("guard_manager.guard.address");
    uint32 internal constant ESCAPE_DELAY = 7 days;

    SlhDsaSha2_128sVerifier internal verifier;
    PQOwner internal pqOwner;
    bytes internal pqSecretKey;
    PocketModule internal pockets;
    EscapeHatchModule internal hatch;
    PQGuard internal guard;
    VaultSetup internal vaultSetup;
    MultiSendCallOnly internal multiSend;
    Safe internal safe;
    /// The same treasury without the guard.
    Safe internal unguarded;

    /// ECDSA owners whose addresses sort below the PQOwner's, so that the PQOwner's signature comes last.
    address[3] internal signers;
    uint256[3] internal keys;
    address internal bob = makeAddr("bob");

    function setUp() public {
        _deploySafeInfra();
        verifier = new SlhDsaSha2_128sVerifier();
        bytes32 publicKey;
        (publicKey, pqSecretKey) = _pqKeygen("treasury-root");
        pqOwner = new PQOwner(verifier, publicKey);
        pockets = new PocketModule();
        hatch = new EscapeHatchModule();
        guard = new PQGuard(address(hatch));
        vaultSetup = new VaultSetup();
        multiSend = new MultiSendCallOnly();
        uint256 found;
        for (uint256 i; found < 3 && i < 100; ++i) {
            (address signer, uint256 key) = makeAddrAndKey(string.concat("ecdsa-owner-", vm.toString(i)));
            if (signer < address(pqOwner)) (signers[found], keys[found], found) = (signer, key, found + 1);
        }
        require(found == 3, "no ECDSA owners below the PQOwner");
        safe = _treasury(address(guard));
        unguarded = _treasury(address(0));
        vm.deal(address(safe), 10 ether);
        vm.deal(address(unguarded), 10 ether);
    }

    function _owners() internal view returns (address[] memory owners) {
        owners = new address[](4);
        (owners[0], owners[1], owners[2], owners[3]) = (signers[0], signers[1], signers[2], address(pqOwner));
    }

    function _treasury(address guard_) internal returns (Safe) {
        bytes memory setupData = abi.encodeCall(
            VaultSetup.setup, (pockets, hatch, address(pqOwner), ESCAPE_DELAY, address(0), new address[](0), guard_)
        );
        return _createSafe(_owners(), 3, address(vaultSetup), setupData);
    }

    /// @dev `count` ECDSA signatures and, with `withPq`, the PQOwner's, packed for the Safe.
    function _sigs(bytes32 txHash, uint256 count, bool withPq) internal returns (bytes memory) {
        OwnerSig[] memory sigs = new OwnerSig[](count + (withPq ? 1 : 0));
        for (uint256 i; i < count; ++i) {
            sigs[i] = OwnerSig(signers[i], false, _ecdsa(keys[i], txHash));
        }
        if (withPq) sigs[count] = OwnerSig(address(pqOwner), true, _pqSign(pqSecretKey, pqOwner.digest(txHash)));
        return _pack(sigs);
    }

    function _prevOwner(Safe s, address owner) internal view returns (address prev) {
        address[] memory owners = s.getOwners();
        prev = address(0x1); // SENTINEL_OWNERS
        for (uint256 i; owners[i] != owner; ++i) {
            prev = owners[i];
        }
    }

    function _batchCall(address to, bytes memory data) internal pure returns (bytes memory) {
        return abi.encodePacked(uint8(0), to, uint256(0), data.length, data);
    }

    /// @dev Expects the next call to be refused for want of `owner`'s signature. Sign before calling it: the
    ///      expectation applies to the next external call, and a PQ signature calls `digest` on the PQOwner.
    function _requiresPq(address owner) internal {
        vm.expectRevert(abi.encodeWithSelector(PQGuard.PQSignatureRequired.selector, owner));
    }

    function test_vaultSetupInstallsTheGuard() public view {
        assertEq(vm.load(address(safe), GUARD_SLOT), bytes32(uint256(uint160(address(guard)))));
        assertEq(guard.pqOwnerOf(address(safe)), address(pqOwner));
        assertTrue(guard.supportsInterface(type(ISafeTransactionGuard).interfaceId));
        assertEq(type(ISafeTransactionGuard).interfaceId, bytes4(0xe6d7a83a), "Safe's Guard interface id");
        assertTrue(guard.supportsInterface(type(IERC165).interfaceId));
        assertFalse(guard.supportsInterface(0xffffffff));
    }

    function test_withoutTheGuardThreeEcdsaKeysMoveFunds() public {
        assertTrue(_exec(unguarded, bob, 1 ether, "", _sigs(_txHash(unguarded, bob, 1 ether, ""), 3, false)));
        assertEq(bob.balance, 1 ether);
    }

    function test_ecdsaOwnersAloneCannotTransact() public {
        bytes32 txHash = _txHash(safe, bob, 1 ether, "");
        _requiresPq(address(pqOwner));
        _exec(safe, bob, 1 ether, "", _sigs(txHash, 3, false));
    }

    function test_twoEcdsaKeysAndThePqKeyTransact() public {
        bytes memory signatures = _sigs(_txHash(safe, bob, 1 ether, ""), 2, true);
        assertTrue(_exec(safe, bob, 1 ether, "", signatures));
        emit log_named_uint(
            "guarded Safe transfer (2 ECDSA + SLH-DSA), the Safe's first, to a new account, transaction gas",
            _lastTxGas()
        );
        assertEq(bob.balance, 1 ether);
    }

    function test_aPqSignatureTheSafeDoesNotCheckDoesNotCount() public {
        // Four signatures for threshold 3: the Safe checks the first three, sorted by owner, and the PQOwner's
        // comes fourth, so it was never verified.
        bytes memory signatures = _sigs(_txHash(safe, bob, 1 ether, ""), 3, true);
        _requiresPq(address(pqOwner));
        _exec(safe, bob, 1 ether, "", signatures);
    }

    /// @dev One entry of a Safe signature blob: r, s and v.
    function _entry(uint256 r, uint256 s, uint8 v) internal pure returns (bytes memory) {
        return abi.encodePacked(r, s, v);
    }

    /// @dev What the Safe asks of the guard before a transaction, with these signatures.
    function _guardChecks(bytes memory signatures) internal {
        vm.prank(address(safe));
        guard.checkTransaction(
            bob, 0, "", uint8(0), 0, 0, 0, address(0), payable(address(0)), signatures, address(this)
        );
    }

    function test_onlyAContractSignatureAmongTheFirstThresholdCounts() public {
        uint256 pq = uint256(uint160(address(pqOwner)));
        bytes memory ecdsa = _entry(1, 1, 27);
        // The guard reads the blob after the Safe has checked it, so here the blob alone decides. The PQOwner's
        // address in r with v = 0 is a contract signature, the only kind the PQOwner can give.
        _guardChecks(bytes.concat(ecdsa, ecdsa, _entry(pq, 195, 0)));
        _guardChecks(bytes.concat(_entry(pq, 195, 0), ecdsa, ecdsa));

        // v = 1 would be a hash the owner approved on chain, v = 27 or 28 an ECDSA signature: not the PQOwner's.
        uint8[3] memory others = [1, 27, 28];
        for (uint256 i; i < others.length; ++i) {
            bytes memory signatures = bytes.concat(ecdsa, ecdsa, _entry(pq, 195, others[i]));
            _requiresPq(address(pqOwner));
            this.guardChecks(signatures);
        }
        // A contract signature of any other address is not the PQOwner's.
        bytes memory another = bytes.concat(ecdsa, ecdsa, _entry(uint256(uint160(address(hatch))), 195, 0));
        _requiresPq(address(pqOwner));
        this.guardChecks(another);
        // An entry after the first three (the threshold) was not checked by the Safe.
        bytes memory late = bytes.concat(ecdsa, ecdsa, ecdsa, _entry(pq, 260, 0));
        _requiresPq(address(pqOwner));
        this.guardChecks(late);
        // A blob too short for three entries does not hold the three the Safe checks, whatever its tail looks like.
        bytes memory short = bytes.concat(ecdsa, ecdsa, abi.encodePacked(pq, uint64(0)));
        _requiresPq(address(pqOwner));
        this.guardChecks(short);
        _requiresPq(address(pqOwner));
        this.guardChecks("");
    }

    function guardChecks(bytes memory signatures) external {
        _guardChecks(signatures);
    }

    function test_aContractSignatureOfAnotherOwnerIsNotThePqOwners() public {
        // One more co-signer that is a contract, as a Safe or a smart account among the owners would be.
        FixedSigner cosigner = new FixedSigner(0xffffffff);
        bytes memory cosignature = cosigner.SIGNATURE();
        bytes memory add = abi.encodeWithSignature("addOwnerWithThreshold(address,uint256)", address(cosigner), 3);
        assertTrue(_exec(safe, address(safe), 0, add, _sigs(_txHash(safe, address(safe), 0, add), 2, true)));
        assertTrue(
            _exec(
                unguarded, address(unguarded), 0, add, _sigs(_txHash(unguarded, address(unguarded), 0, add), 3, false)
            )
        );

        // Two ECDSA keys and that contract: three signatures the Safe takes, one of them a contract's.
        Safe[2] memory treasuries = [safe, unguarded];
        bytes[2] memory signatures;
        for (uint256 i; i < 2; ++i) {
            bytes32 txHash = _txHash(treasuries[i], bob, 1 ether, "");
            OwnerSig[] memory sigs = new OwnerSig[](3);
            sigs[0] = OwnerSig(signers[0], false, _ecdsa(keys[0], txHash));
            sigs[1] = OwnerSig(signers[1], false, _ecdsa(keys[1], txHash));
            sigs[2] = OwnerSig(address(cosigner), true, cosignature);
            signatures[i] = _pack(sigs);
        }
        _requiresPq(address(pqOwner));
        _exec(safe, bob, 1 ether, "", signatures[0]);
        // Without the guard the same three move the funds: nothing but the guard stood in their way.
        assertTrue(_exec(unguarded, bob, 1 ether, "", signatures[1]));
        assertEq(bob.balance, 1 ether);
    }

    function test_removingTheGuardNeedsThePqKey() public {
        bytes memory removal = abi.encodeWithSignature("setGuard(address)", address(0));
        bytes32 txHash = _txHash(safe, address(safe), 0, removal);
        _requiresPq(address(pqOwner));
        _exec(safe, address(safe), 0, removal, _sigs(txHash, 3, false));
        assertTrue(_exec(safe, address(safe), 0, removal, _sigs(txHash, 2, true)));
        assertEq(vm.load(address(safe), GUARD_SLOT), bytes32(0));
    }

    function test_thePqOwnerStaysWhileTheEscapeHatchNamesIt() public {
        bytes memory removal = abi.encodeWithSignature(
            "removeOwner(address,address,uint256)", _prevOwner(safe, address(pqOwner)), address(pqOwner), 3
        );
        bytes memory signatures = _sigs(_txHash(safe, address(safe), 0, removal), 2, true);
        vm.expectRevert(abi.encodeWithSelector(PQGuard.PQOwnerRemoved.selector, address(pqOwner)));
        _exec(safe, address(safe), 0, removal, signatures);
        assertTrue(safe.isOwner(address(pqOwner)));
    }

    function test_rotatingThePqKeyRepointsTheEscapeHatchInOneTransaction() public {
        (bytes32 newPublicKey, bytes memory newSecretKey) = _pqKeygen("treasury-root-rotated");
        PQOwner rotated = new PQOwner(verifier, newPublicKey);
        bytes memory batch = bytes.concat(
            _batchCall(
                address(safe),
                abi.encodeWithSignature(
                    "swapOwner(address,address,address)",
                    _prevOwner(safe, address(pqOwner)),
                    address(pqOwner),
                    address(rotated)
                )
            ),
            _batchCall(address(hatch), abi.encodeCall(EscapeHatchModule.configure, (address(rotated), ESCAPE_DELAY)))
        );
        bytes memory data = abi.encodeCall(MultiSendCallOnly.multiSend, (batch));
        bytes32 txHash = safe.getTransactionHash(
            address(multiSend), 0, data, Enum.Operation.DelegateCall, 0, 0, 0, address(0), address(0), safe.nonce()
        );
        assertTrue(
            safe.execTransaction(
                address(multiSend),
                0,
                data,
                Enum.Operation.DelegateCall,
                0,
                0,
                0,
                address(0),
                payable(address(0)),
                _sigs(txHash, 2, true)
            )
        );
        assertEq(guard.pqOwnerOf(address(safe)), address(rotated));

        // From now on the rotated key is the one the guard requires.
        txHash = _txHash(safe, bob, 1 ether, "");
        _requiresPq(address(rotated));
        _exec(safe, bob, 1 ether, "", _sigs(txHash, 3, false));
        OwnerSig[] memory sigs = new OwnerSig[](3);
        sigs[0] = OwnerSig(signers[0], false, _ecdsa(keys[0], txHash));
        sigs[1] = OwnerSig(signers[1], false, _ecdsa(keys[1], txHash));
        sigs[2] = OwnerSig(address(rotated), true, _pqSign(newSecretKey, rotated.digest(txHash)));
        assertTrue(_exec(safe, bob, 1 ether, "", _pack(sigs)));
        assertEq(bob.balance, 1 ether);
    }

    function test_theEscapeHatchStillMigratesToThePqKeyAlone() public {
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        hatch.initiate(
            address(safe), deadline, _pqSign(pqSecretKey, pqOwner.digest(hatch.initiateDigest(address(safe), deadline)))
        );
        vm.warp(vm.getBlockTimestamp() + ESCAPE_DELAY);
        hatch.execute(address(safe)); // module transactions do not pass through the guard
        assertEq(safe.getOwners().length, 1);
        assertEq(safe.getThreshold(), 1);

        bytes32 txHash = _txHash(safe, bob, 1 ether, "");
        bytes memory signatures = _pack(_one(address(pqOwner), true, _pqSign(pqSecretKey, pqOwner.digest(txHash))));
        assertTrue(_exec(safe, bob, 1 ether, "", signatures));
        assertEq(bob.balance, 1 ether);
    }

    function test_aRecoveryToTheBackupKeyRepointsTheGuard() public {
        (bytes32 backupPublicKey, bytes memory backupSecretKey) = _pqKeygen("treasury-backup");
        PQOwner backup = new PQOwner(verifier, backupPublicKey);
        bytes memory name = abi.encodeCall(EscapeHatchModule.setBackup, (address(backup)));
        assertTrue(_exec(safe, address(hatch), 0, name, _sigs(_txHash(safe, address(hatch), 0, name), 2, true)));

        // The PQ key is lost: the backup starts a recovery, and after the delay anyone completes it.
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        hatch.initiateRecovery(
            address(safe),
            deadline,
            _pqSign(backupSecretKey, backup.digest(hatch.recoverDigest(address(safe), deadline)))
        );
        vm.warp(vm.getBlockTimestamp() + ESCAPE_DELAY);
        hatch.executeRecovery(address(safe)); // a module transaction: the guard does not see it
        assertEq(guard.pqOwnerOf(address(safe)), address(backup));
        assertFalse(safe.isOwner(address(pqOwner)));

        // The guard now requires the backup's signature, and passes the transactions that carry it.
        bytes32 txHash = _txHash(safe, bob, 1 ether, "");
        bytes memory ecdsaOnly = _sigs(txHash, 3, false);
        _requiresPq(address(backup));
        _exec(safe, bob, 1 ether, "", ecdsaOnly);
        OwnerSig[] memory sigs = new OwnerSig[](3);
        sigs[0] = OwnerSig(signers[0], false, _ecdsa(keys[0], txHash));
        sigs[1] = OwnerSig(signers[1], false, _ecdsa(keys[1], txHash));
        sigs[2] = OwnerSig(address(backup), true, _pqSign(backupSecretKey, backup.digest(txHash)));
        assertTrue(_exec(safe, bob, 1 ether, "", _pack(sigs)));
        assertEq(bob.balance, 1 ether);
    }

    function test_aSafeWhoseEscapeHatchNamesNoPqOwnerIsNotLockedOut() public {
        // A Safe set up by hand that installs the guard before arming its escape hatch.
        Safe bare = _createSafe(_owners(), 3, address(0), "");
        vm.deal(address(bare), 1 ether);
        bytes memory install = abi.encodeWithSignature("setGuard(address)", address(guard));
        assertTrue(_exec(bare, address(bare), 0, install, _sigs(_txHash(bare, address(bare), 0, install), 3, false)));
        assertEq(guard.pqOwnerOf(address(bare)), address(0));

        // While the escape hatch names no PQOwner, the guard lets transactions through...
        assertTrue(_exec(bare, bob, 0.5 ether, "", _sigs(_txHash(bare, bob, 0.5 ether, ""), 3, false)));
        // ...and enforces as soon as it does.
        bytes memory arm = abi.encodeCall(EscapeHatchModule.configure, (address(pqOwner), ESCAPE_DELAY));
        assertTrue(_exec(bare, address(hatch), 0, arm, _sigs(_txHash(bare, address(hatch), 0, arm), 3, false)));
        bytes32 txHash = _txHash(bare, bob, 0.5 ether, "");
        _requiresPq(address(pqOwner));
        _exec(bare, bob, 0.5 ether, "", _sigs(txHash, 3, false));
    }

    /// @dev The treasury as Safe{Wallet} creates it: with CompatibilityFallbackHandler, which answers ERC-1271
    ///      checks made in the vault's name.
    function _treasuryWithHandler(address guard_, address handler) internal returns (Safe) {
        bytes memory setupData = abi.encodeCall(
            VaultSetup.setup, (pockets, hatch, address(pqOwner), ESCAPE_DELAY, address(0), new address[](0), guard_)
        );
        bytes memory initializer = abi.encodeCall(
            Safe.setup, (_owners(), 3, address(vaultSetup), setupData, handler, address(0), 0, payable(address(0)))
        );
        SafeProxy proxy = factory.createProxyWithNonce(address(singleton), initializer, uint256(keccak256(setupData)));
        return Safe(payable(address(proxy)));
    }

    function test_aFallbackHandlerWouldSignForTheVaultSoTheGuardRefusesIt() public {
        CompatibilityFallbackHandler handler = new CompatibilityFallbackHandler();
        // VaultSetup refuses the combination outright.
        vm.expectRevert();
        this.createTreasuryWithHandler(address(guard), address(handler));

        // A Safe that has a handler: three ECDSA keys sign a message in the vault's name, say a token
        // authorization, and the handler accepts it without the PQ key.
        Safe retrofitted = _treasuryWithHandler(address(0), address(handler));
        assertEq(guard.fallbackHandlerOf(address(retrofitted)), address(handler));
        assertEq(guard.fallbackHandlerOf(address(safe)), address(0));
        bytes32 digest = keccak256("transferWithAuthorization(vault, attacker, everything)");
        bytes32 messageHash = handler.getMessageHashForSafe(retrofitted, abi.encode(digest));
        bytes memory ecdsaOnly = _sigs(messageHash, 3, false);
        assertEq(
            CompatibilityFallbackHandler(address(retrofitted)).isValidSignature(digest, ecdsaOnly),
            bytes4(0x1626ba7e),
            "the handler answers for the vault"
        );

        // Installing the guard does not stop the handler by itself, so the guard refuses to run beside it: the
        // next Safe transaction must remove the handler.
        bytes memory install = abi.encodeWithSignature("setGuard(address)", address(guard));
        assertTrue(
            _exec(
                retrofitted,
                address(retrofitted),
                0,
                install,
                _sigs(_txHash(retrofitted, address(retrofitted), 0, install), 3, false)
            )
        );
        vm.deal(address(retrofitted), 1 ether);
        bytes memory transfer = _sigs(_txHash(retrofitted, bob, 1 ether, ""), 2, true);
        vm.expectRevert(abi.encodeWithSelector(PQGuard.FallbackHandlerSet.selector, address(handler)));
        _exec(retrofitted, bob, 1 ether, "", transfer);
        bytes memory removal = abi.encodeWithSignature("setFallbackHandler(address)", address(0));
        assertTrue(
            _exec(
                retrofitted,
                address(retrofitted),
                0,
                removal,
                _sigs(_txHash(retrofitted, address(retrofitted), 0, removal), 2, true)
            )
        );
        vm.expectRevert();
        this.isValidSignatureOf(retrofitted, digest, ecdsaOnly);
    }

    function createTreasuryWithHandler(address guard_, address handler) external returns (Safe) {
        return _treasuryWithHandler(guard_, handler);
    }

    function isValidSignatureOf(Safe s, bytes32 hash, bytes memory signatures) external view returns (bytes4) {
        return CompatibilityFallbackHandler(address(s)).isValidSignature(hash, signatures);
    }

    function test_vaultSetupRefusesAGuardForAnotherEscapeHatch() public {
        PQGuard foreign = new PQGuard(address(new EscapeHatchModule()));
        // Bound to another escape hatch, the guard would find no PQOwner and let everything through.
        vm.expectRevert();
        this.createTreasury(address(foreign));
        assertEq(address(_treasury(address(guard))) != address(0), true);
    }

    function createTreasury(address guard_) external returns (Safe) {
        return _treasury(guard_);
    }

    function test_thePqOwnerMustBeAContractThatCanSign() public {
        assertTrue(guard.canSign(address(pqOwner)));
        assertFalse(guard.canSign(signers[0]), "an account without code");
        address delegated = makeAddr("delegated");
        vm.etch(delegated, abi.encodePacked(hex"ef0100", address(pqOwner)));
        assertFalse(guard.canSign(delegated), "an EIP-7702 delegation: its ECDSA key decides");

        // A guarded transaction cannot point the escape hatch at an ECDSA owner, which would lock the Safe.
        bytes memory repoint = abi.encodeCall(EscapeHatchModule.configure, (signers[0], ESCAPE_DELAY));
        bytes memory signatures = _sigs(_txHash(safe, address(hatch), 0, repoint), 2, true);
        _expectCallRevert(abi.encodeWithSelector(EscapeHatchModule.InvalidConfig.selector)); // the hatch refuses it
        _exec(safe, address(hatch), 0, repoint, signatures);
        assertEq(guard.pqOwnerOf(address(safe)), address(pqOwner));
    }

    /// @dev A treasury whose last owner is `pqOwner_`, on an escape hatch that checks nothing and a guard bound to it.
    function createOnPermissiveHatch(PermissiveHatch hatch_, PQGuard guard_, address pqOwner_) external returns (Safe) {
        address[] memory owners = _owners();
        owners[3] = pqOwner_;
        bytes memory setupData = abi.encodeCall(
            VaultSetup.setup,
            (
                pockets,
                EscapeHatchModule(address(hatch_)),
                pqOwner_,
                ESCAPE_DELAY,
                address(0),
                new address[](0),
                address(guard_)
            )
        );
        return _createSafe(owners, 3, address(vaultSetup), setupData);
    }

    // The real escape hatch refuses to name an owner that cannot sign (the test above). VaultSetup and the guard
    // check for themselves all the same, should they ever be given an escape hatch that does not.

    function test_vaultSetupRefusesAPqOwnerThatCannotSignWhateverTheEscapeHatchAllows() public {
        PermissiveHatch permissive = new PermissiveHatch();
        PQGuard lone = new PQGuard(address(permissive));
        // An EIP-7702 delegation: it has code, and an ECDSA key decides what that code is.
        address delegated = makeAddr("delegated");
        vm.etch(delegated, abi.encodePacked(hex"ef0100", address(pqOwner)));
        vm.expectRevert();
        this.createOnPermissiveHatch(permissive, lone, delegated);
        // With a PQOwner that can sign, the same setup goes through: nothing else stood in the way.
        Safe treasury = this.createOnPermissiveHatch(permissive, lone, address(pqOwner));
        assertEq(lone.pqOwnerOf(address(treasury)), address(pqOwner));
        assertEq(address(uint160(uint256(vm.load(address(treasury), GUARD_SLOT)))), address(lone));
    }

    function test_theGuardRefusesAPqOwnerThatCannotSignWhateverTheEscapeHatchAllows() public {
        PermissiveHatch permissive = new PermissiveHatch();
        PQGuard lone = new PQGuard(address(permissive));
        Safe treasury = this.createOnPermissiveHatch(permissive, lone, address(pqOwner));

        // The full quorum, PQ key included, points the escape hatch at an ECDSA owner. This hatch lets it; the
        // guard does not, or the Safe would wait for a post-quantum signature that nobody can give.
        bytes memory repoint = abi.encodeCall(PermissiveHatch.configure, (signers[0], ESCAPE_DELAY));
        bytes memory signatures = _sigs(_txHash(treasury, address(permissive), 0, repoint), 2, true);
        vm.expectRevert(abi.encodeWithSelector(PQGuard.PQOwnerCannotSign.selector, signers[0]));
        _exec(treasury, address(permissive), 0, repoint, signatures);
        assertEq(lone.pqOwnerOf(address(treasury)), address(pqOwner));

        // Nor at an owner whose account delegates to code (EIP-7702), the PQOwner's own code even: the account's
        // ECDSA key decides what that code is.
        vm.etch(signers[1], abi.encodePacked(hex"ef0100", address(pqOwner)));
        repoint = abi.encodeCall(PermissiveHatch.configure, (signers[1], ESCAPE_DELAY));
        signatures = _sigs(_txHash(treasury, address(permissive), 0, repoint), 2, true);
        vm.expectRevert(abi.encodeWithSelector(PQGuard.PQOwnerCannotSign.selector, signers[1]));
        _exec(treasury, address(permissive), 0, repoint, signatures);
        assertEq(lone.pqOwnerOf(address(treasury)), address(pqOwner));
    }

    function test_constructorWantsAnEscapeHatchContract() public {
        vm.expectRevert(PQGuard.InvalidEscapeHatch.selector);
        new PQGuard(makeAddr("not-a-contract"));
    }
}
