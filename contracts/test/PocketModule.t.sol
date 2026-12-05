// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.28;

import {Safe} from "@safe-global/safe-contracts/Safe.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ERC20Mock} from "@openzeppelin/contracts/mocks/token/ERC20Mock.sol";
import {ERC20NoReturnMock} from "@openzeppelin/contracts/mocks/token/ERC20NoReturnMock.sol";
import {ERC20ReturnFalseMock} from "@openzeppelin/contracts/mocks/token/ERC20ReturnFalseMock.sol";
import {PocketModule} from "../src/PocketModule.sol";
import {PQOwner} from "../src/PQOwner.sol";
import {SlhDsaSha2_128sVerifier} from "../src/verifiers/SlhDsaSha2_128sVerifier.sol";
import {SafeTestBase} from "./utils/SafeTestBase.sol";

contract NoReturnToken is ERC20NoReturnMock {
    constructor() ERC20("NoReturn", "NR") {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

contract ReturnFalseToken is ERC20ReturnFalseMock {
    constructor() ERC20("ReturnFalse", "RF") {}
}

/// @notice Pocket logic on a single-owner Safe (the hybrid threshold is covered in HybridVault.t.sol).
contract PocketModuleTest is SafeTestBase {
    PocketModule internal pockets;
    ERC20Mock internal usdc;
    Safe internal safe;
    address internal alice;
    uint256 internal aliceKey;
    address internal agent = makeAddr("agent");
    address internal merchant = makeAddr("merchant");
    address internal guardian;
    uint256 internal guardianKey;

    bytes32 internal constant ID = keccak256("research-agent");
    uint96 internal constant CAP = 100e6;
    uint32 internal constant DAY = 1 days;

    function setUp() public {
        _deploySafeInfra();
        (alice, aliceKey) = makeAddrAndKey("alice");
        (guardian, guardianKey) = makeAddrAndKey("guardian");
        address[] memory owners = new address[](1);
        owners[0] = alice;
        safe = _createSafe(owners, 1, address(0), "");
        pockets = new PocketModule();
        usdc = new ERC20Mock();
        usdc.mint(address(safe), 1_000e6);

        _asSafe(address(safe), abi.encodeWithSignature("enableModule(address)", address(pockets)));
        _asSafe(address(pockets), abi.encodeCall(PocketModule.setGuardian, (guardian, true)));
        _asSafe(address(pockets), abi.encodeCall(PocketModule.setPocket, (ID, agent, address(usdc), CAP, DAY)));
    }

    function _asSafe(address to, bytes memory data) internal {
        bytes32 txHash = _txHash(safe, to, 0, data);
        assertTrue(_exec(safe, to, 0, data, _ecdsa(aliceKey, txHash)));
    }

    function _spend(uint256 amount) internal {
        vm.prank(agent);
        usdc.transfer(merchant, amount);
    }

    // ----- refill -------------------------------------------------------------------------------------------

    function test_refill_topsUpToCap() public {
        vm.expectEmit(address(pockets));
        emit PocketModule.Refilled(address(safe), ID, agent, CAP);
        uint256 before = gasleft();
        assertEq(pockets.refill(address(safe), ID), CAP);
        emit log_named_uint("pocket refill (ERC-20), execution gas", before - gasleft());
        assertEq(usdc.balanceOf(agent), CAP);
        assertEq(usdc.balanceOf(address(safe)), 1_000e6 - CAP);
    }

    function test_refill_budgetIsPerWindow() public {
        pockets.refill(address(safe), ID);
        _spend(30e6);
        assertEq(pockets.refill(address(safe), ID), 0, "window budget already used");
        assertEq(usdc.balanceOf(agent), 70e6);

        vm.warp(vm.getBlockTimestamp() + DAY);
        assertEq(pockets.refillable(address(safe), ID), 30e6);
        assertEq(pockets.refill(address(safe), ID), 30e6, "new window tops the pocket back up");
        assertEq(usdc.balanceOf(agent), CAP);
    }

    function test_refill_partialTopUpsShareTheWindow() public {
        usdc.mint(agent, 40e6); // the agent already holds funds from elsewhere
        assertEq(pockets.refill(address(safe), ID), 60e6);
        _spend(50e6);
        // min(cap - balance = 50, cap - toppedUp = 40)
        assertEq(pockets.refill(address(safe), ID), 40e6);
        assertEq(usdc.balanceOf(agent), 90e6);
        assertEq(pockets.getPocket(address(safe), ID).toppedUp, CAP);
    }

    function test_refill_noopDoesNotMoveTheWindow() public {
        usdc.mint(agent, CAP);
        assertEq(pockets.refill(address(safe), ID), 0);
        assertEq(pockets.getPocket(address(safe), ID).windowStart, 0);
    }

    function test_refill_nativeCoin() public {
        bytes32 gasId = keccak256("gas");
        vm.deal(address(safe), 1 ether);
        _asSafe(address(pockets), abi.encodeCall(PocketModule.setPocket, (gasId, agent, address(0), 0.05 ether, DAY)));
        assertEq(pockets.refill(address(safe), gasId), 0.05 ether);
        assertEq(agent.balance, 0.05 ether);
    }

    function test_refill_tokenWithoutReturnValue() public {
        NoReturnToken token = new NoReturnToken();
        token.mint(address(safe), 10e6);
        bytes32 id = keccak256("no-return");
        _asSafe(address(pockets), abi.encodeCall(PocketModule.setPocket, (id, agent, address(token), 5e6, DAY)));
        assertEq(pockets.refill(address(safe), id), 5e6);
        assertEq(token.balanceOf(agent), 5e6);
    }

    function test_refill_tokenReturningFalseReverts() public {
        ReturnFalseToken token = new ReturnFalseToken();
        bytes32 id = keccak256("return-false");
        _asSafe(address(pockets), abi.encodeCall(PocketModule.setPocket, (id, agent, address(token), 5e6, DAY)));
        vm.expectRevert(PocketModule.TransferFailed.selector);
        pockets.refill(address(safe), id);
    }

    function test_refill_unknownPocketReverts() public {
        vm.expectRevert(PocketModule.UnknownPocket.selector);
        pockets.refill(address(safe), keccak256("nope"));
    }

    function test_setPocket_onlyWritesTheCallersOwnPockets() public {
        // Anyone can call setPocket, but it only configures pockets for msg.sender, never for the Safe.
        address attacker = makeAddr("attacker");
        vm.prank(attacker);
        pockets.setPocket(ID, makeAddr("attacker-agent"), address(usdc), type(uint96).max, 1);
        assertEq(pockets.getPocket(address(safe), ID).agent, agent);
        assertEq(pockets.getPocket(address(safe), ID).cap, CAP);
    }

    function test_setPocket_rejectsInvalidConfig() public {
        vm.startPrank(address(safe));
        vm.expectRevert(PocketModule.InvalidConfig.selector);
        pockets.setPocket(ID, address(0), address(usdc), CAP, DAY);
        vm.expectRevert(PocketModule.InvalidConfig.selector);
        pockets.setPocket(ID, address(safe), address(usdc), CAP, DAY);
        vm.expectRevert(PocketModule.InvalidConfig.selector);
        pockets.setPocket(ID, agent, address(usdc), 0, DAY);
        vm.expectRevert(PocketModule.InvalidConfig.selector);
        pockets.setPocket(ID, agent, address(usdc), CAP, 0);
        vm.expectRevert(PocketModule.InvalidConfig.selector);
        pockets.setPocket(ID, agent, makeAddr("not-a-token"), CAP, DAY);
        vm.stopPrank();
    }

    /// @dev Within one window the Safe never sends more than `cap`, and the pocket never holds more than `cap`
    ///      after a refill, whatever the agent spends in between.
    function testFuzz_windowOutflowIsBoundedByCap(uint256[6] memory spends) public {
        uint256 safeBefore = usdc.balanceOf(address(safe));
        for (uint256 i; i < spends.length; ++i) {
            pockets.refill(address(safe), ID);
            assertLe(usdc.balanceOf(agent), CAP);
            uint256 balance = usdc.balanceOf(agent);
            if (balance > 0) _spend(bound(spends[i], 0, balance));
            vm.warp(vm.getBlockTimestamp() + 1 hours);
        }
        assertLe(safeBefore - usdc.balanceOf(address(safe)), CAP);
    }

    // ----- freezing ----------------------------------------------------------------------------------------

    function test_freeze_byGuardianStopsRefills() public {
        vm.prank(guardian);
        pockets.freeze(address(safe));
        assertTrue(pockets.safeFrozen(address(safe)));
        vm.expectRevert(PocketModule.Frozen.selector);
        pockets.refill(address(safe), ID);
        assertEq(pockets.refillable(address(safe), ID), 0);
    }

    function test_freeze_rejectsStrangers() public {
        vm.prank(makeAddr("stranger"));
        vm.expectRevert(PocketModule.NotAuthorized.selector);
        pockets.freeze(address(safe));
    }

    function test_freezePocket_byItsOwnAgent() public {
        vm.prank(agent);
        pockets.freezePocket(address(safe), ID);
        vm.expectRevert(PocketModule.Frozen.selector);
        pockets.refill(address(safe), ID);

        vm.prank(makeAddr("stranger"));
        vm.expectRevert(PocketModule.NotAuthorized.selector);
        pockets.freezePocket(address(safe), ID);
    }

    function test_unfreeze_onlyThroughTheSafe() public {
        vm.prank(guardian);
        pockets.freeze(address(safe));
        vm.prank(guardian);
        pockets.unfreeze(); // only touches the guardian's own (empty) config
        assertTrue(pockets.safeFrozen(address(safe)));

        _asSafe(address(pockets), abi.encodeCall(PocketModule.unfreeze, ()));
        assertFalse(pockets.safeFrozen(address(safe)));
        assertEq(pockets.freezeNonce(address(safe)), 1);
        assertEq(pockets.refill(address(safe), ID), CAP);
    }

    function test_freezeBySig_eoaGuardian() public {
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes32 digest = pockets.freezeDigest(address(safe), deadline);
        pockets.freezeBySig(address(safe), guardian, deadline, _ecdsa(guardianKey, digest));
        assertTrue(pockets.safeFrozen(address(safe)));
    }

    function test_freezeBySig_postQuantumGuardian() public {
        SlhDsaSha2_128sVerifier verifier = new SlhDsaSha2_128sVerifier();
        (bytes32 publicKey, bytes memory secretKey) = _pqKeygen("pocket-guardian");
        PQOwner pqGuardian = new PQOwner(verifier, publicKey);
        _asSafe(address(pockets), abi.encodeCall(PocketModule.setGuardian, (address(pqGuardian), true)));

        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _pqSign(secretKey, pqGuardian.digest(pockets.freezeDigest(address(safe), deadline)));
        vm.prank(makeAddr("any-relayer"));
        pockets.freezeBySig(address(safe), address(pqGuardian), deadline, sig);
        assertTrue(pockets.safeFrozen(address(safe)));
    }

    function test_freezeBySig_cannotBeReplayedAfterUnfreeze() public {
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _ecdsa(guardianKey, pockets.freezeDigest(address(safe), deadline));
        pockets.freezeBySig(address(safe), guardian, deadline, sig);
        _asSafe(address(pockets), abi.encodeCall(PocketModule.unfreeze, ()));
        vm.expectRevert(PocketModule.InvalidSignature.selector);
        pockets.freezeBySig(address(safe), guardian, deadline, sig);
    }

    function test_freezeBySig_rejectsExpiredAndNonGuardians() public {
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _ecdsa(guardianKey, pockets.freezeDigest(address(safe), deadline));
        vm.warp(deadline + 1);
        vm.expectRevert(PocketModule.SignatureExpired.selector);
        pockets.freezeBySig(address(safe), guardian, deadline, sig);

        (address other, uint256 otherKey) = makeAddrAndKey("other");
        deadline = vm.getBlockTimestamp() + 1 hours;
        sig = _ecdsa(otherKey, pockets.freezeDigest(address(safe), deadline));
        vm.expectRevert(PocketModule.NotAuthorized.selector);
        pockets.freezeBySig(address(safe), other, deadline, sig);
    }

    function test_freezeDigestMatchesSdk() public {
        uint256 deadline = 1_800_000_000;
        string[] memory p = new string[](5);
        p[0] = vm.toString(block.chainid);
        p[1] = vm.toString(address(pockets));
        p[2] = vm.toString(address(safe));
        p[3] = vm.toString(pockets.freezeNonce(address(safe)));
        p[4] = vm.toString(deadline);
        assertEq(pockets.freezeDigest(address(safe), deadline), _sdkBytes32("freeze-digest", p));
    }
}
