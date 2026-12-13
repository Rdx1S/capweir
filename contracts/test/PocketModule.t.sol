// SPDX-License-Identifier: Apache-2.0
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

/// @dev A token whose transfer moves nothing and answers with `size` bytes, the first word 1 (true); when `fails`,
///      it reverts with those bytes instead.
contract OddAnswerToken {
    uint256 internal immutable _size;
    bool internal immutable _fails;

    constructor(uint256 size, bool fails) {
        _size = size;
        _fails = fails;
    }

    function balanceOf(address) external pure returns (uint256) {
        return 0;
    }

    function transfer(address, uint256) external view {
        uint256 size = _size;
        bool fails = _fails;
        assembly ("memory-safe") {
            let answer := mload(0x40)
            mstore(answer, 1)
            mstore(add(answer, 0x20), 0)
            // The last `size` bytes of the word when shorter than one, so that a single byte is 0x01.
            if lt(size, 32) { answer := add(answer, sub(32, size)) }
            if fails { revert(answer, size) }
            return(answer, size)
        }
    }
}

/// @dev A pocket held by a contract, such as a smart account. When the native coin arrives, it passes the coin on and
///      asks for another refill from inside the transfer.
contract ReenteringAgent {
    PocketModule internal immutable _pockets;
    address internal immutable _safe;
    bytes32 internal immutable _id;
    address payable internal immutable _sink;
    bool public entered;
    uint256 public nestedRefill;

    constructor(PocketModule pockets_, address safe_, bytes32 id_, address payable sink_) {
        _pockets = pockets_;
        _safe = safe_;
        _id = id_;
        _sink = sink_;
    }

    receive() external payable {
        (bool ok,) = _sink.call{value: msg.value}("");
        require(ok, "sink");
        if (entered) return;
        entered = true;
        nestedRefill = _pockets.refill(_safe, _id);
    }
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
    /// A date like a real chain's, for tests that follow windows. A window start of 0 means no top-up yet, so a
    /// pocket's first top-up opens its first window at any timestamp, Foundry's default of 1 included.
    uint256 internal constant A_REAL_DATE = 1_800_000_000;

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
        assertEq(pockets.refill(address(safe), ID), CAP);
        // The pocket held nothing, so the transfer creates its balance.
        emit log_named_uint("refill of an empty pocket (ERC-20), transaction gas", _lastTxGas());
        assertEq(usdc.balanceOf(agent), CAP);
        assertEq(usdc.balanceOf(address(safe)), 1_000e6 - CAP);
    }

    function test_gas_refillOfAPocketThatHoldsFunds() public {
        pockets.refill(address(safe), ID);
        _spend(CAP / 2);
        vm.warp(vm.getBlockTimestamp() + DAY);
        assertEq(pockets.refill(address(safe), ID), CAP / 2);
        emit log_named_uint("refill of a pocket that holds funds (ERC-20), transaction gas", _lastTxGas());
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

    function test_refill_aBalanceCarriedIntoTheWindowCountsAgainstIt() public {
        vm.warp(A_REAL_DATE);
        usdc.mint(agent, 40e6); // the agent already holds funds from elsewhere
        assertEq(pockets.refill(address(safe), ID), 60e6, "topped up to the cap");
        assertEq(pockets.getPocket(address(safe), ID).windowStart, A_REAL_DATE, "the top-up opened a window");
        _spend(50e6);
        assertEq(pockets.refillable(address(safe), ID), 0);
        assertEq(pockets.refill(address(safe), ID), 0, "nothing more until the next window");
        assertEq(usdc.balanceOf(agent), 50e6);
    }

    function test_refill_laterRefillsDoNotMoveTheWindow() public {
        vm.warp(A_REAL_DATE);
        usdc.mint(agent, 40e6);
        assertEq(pockets.refill(address(safe), ID), 60e6);
        _spend(50e6);
        // Six hours on, a refill moves nothing, and the window still counts from its first top-up.
        vm.warp(A_REAL_DATE + 6 hours);
        assertEq(pockets.refill(address(safe), ID), 0);
        assertEq(pockets.getPocket(address(safe), ID).windowStart, A_REAL_DATE);
        _spend(50e6);
        vm.warp(A_REAL_DATE + DAY - 1);
        assertEq(pockets.refill(address(safe), ID), 0);
        vm.warp(A_REAL_DATE + DAY);
        assertEq(pockets.refill(address(safe), ID), CAP);
        assertEq(pockets.getPocket(address(safe), ID).windowStart, A_REAL_DATE + DAY);
    }

    function test_refill_anAgentHoldingMoreThanTheCapGetsNothing() public {
        usdc.mint(agent, uint256(CAP) + 1);
        assertEq(pockets.refillable(address(safe), ID), 0);
        assertEq(pockets.refill(address(safe), ID), 0);
        assertEq(usdc.balanceOf(address(safe)), 1_000e6);
        // Once it has spent down below the cap, it is topped up to the cap and no further.
        _spend(31e6);
        assertEq(pockets.refillable(address(safe), ID), 31e6 - 1);
        assertEq(pockets.refill(address(safe), ID), 31e6 - 1);
        assertEq(usdc.balanceOf(agent), CAP);
    }

    function test_refill_theBudgetHoldsInEveryWindow() public {
        _theBudgetHoldsFrom(A_REAL_DATE);
    }

    function test_refill_theBudgetHoldsPastTheYear2106() public {
        // Where a timestamp no longer fits 32 bits; the window's start is kept in 64.
        _theBudgetHoldsFrom(uint256(type(uint32).max) + 1 days);
    }

    function _theBudgetHoldsFrom(uint256 start) internal {
        vm.warp(start);
        assertEq(pockets.refill(address(safe), ID), CAP);
        assertEq(pockets.getPocket(address(safe), ID).windowStart, start, "the first top-up opens a window");
        _spend(CAP);
        assertEq(pockets.refill(address(safe), ID), 0);

        // The next window opens with the first top-up after this one has ended, and has the same budget...
        uint256 second = start + DAY + 3 hours;
        vm.warp(second);
        assertEq(pockets.refill(address(safe), ID), CAP);
        assertEq(pockets.getPocket(address(safe), ID).windowStart, second);
        _spend(CAP);
        // ...which is used up until that window's last second.
        assertEq(pockets.refill(address(safe), ID), 0);
        vm.warp(second + DAY - 1);
        assertEq(pockets.refillable(address(safe), ID), 0);
        assertEq(pockets.refill(address(safe), ID), 0);
        vm.warp(second + DAY);
        assertEq(pockets.refillable(address(safe), ID), CAP);
        assertEq(pockets.refill(address(safe), ID), CAP);
        assertEq(usdc.balanceOf(address(safe)), 1_000e6 - 3 * uint256(CAP));
    }

    function test_refill_noopDoesNotMoveTheWindow() public {
        usdc.mint(agent, CAP);
        assertEq(pockets.refill(address(safe), ID), 0);
        assertEq(pockets.getPocket(address(safe), ID).windowStart, 0);

        // Nor does it open one: the window starts with the first top-up that moves something.
        vm.warp(A_REAL_DATE);
        assertEq(pockets.refill(address(safe), ID), 0);
        assertEq(pockets.getPocket(address(safe), ID).windowStart, 0);
        _spend(10e6);
        vm.warp(A_REAL_DATE + 1 hours);
        assertEq(pockets.refill(address(safe), ID), 10e6);
        assertEq(pockets.getPocket(address(safe), ID).windowStart, A_REAL_DATE + 1 hours);
    }

    function test_refill_nativeCoin() public {
        bytes32 gasId = keccak256("gas");
        vm.deal(address(safe), 1 ether);
        _asSafe(address(pockets), abi.encodeCall(PocketModule.setPocket, (gasId, agent, address(0), 0.05 ether, DAY)));
        assertEq(pockets.refill(address(safe), gasId), 0.05 ether);
        assertEq(agent.balance, 0.05 ether);
    }

    /// @dev The coin reaches an agent that is a contract before refill returns. Passed on, it no longer shows in the
    ///      pocket's balance, so only the window, opened before the transfer, keeps a refill from inside it from paying
    ///      another cap: and that one another, as long as the transaction's gas lasts, window after window.
    function test_refill_anAgentThatReentersGetsNothingMore() public {
        bytes32 gasId = keccak256("gas");
        vm.deal(address(safe), 1 ether);
        address payable sink = payable(makeAddr("sink"));
        ReenteringAgent smartAgent = new ReenteringAgent(pockets, address(safe), gasId, sink);
        _asSafe(
            address(pockets),
            abi.encodeCall(PocketModule.setPocket, (gasId, address(smartAgent), address(0), 0.05 ether, DAY))
        );
        assertEq(pockets.refill(address(safe), gasId), 0.05 ether);
        assertTrue(smartAgent.entered(), "the agent called refill from inside the transfer");
        assertEq(smartAgent.nestedRefill(), 0, "and that refill moved nothing");
        assertEq(sink.balance, 0.05 ether);
        assertEq(address(safe).balance, 0.95 ether);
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

    function test_refill_aTokenAnsweringAnythingButOneWordReverts() public {
        // "True" in one byte or in two words is not an ERC-20 answer; only nothing at all, or one word, is taken.
        uint256[3] memory sizes = [uint256(1), 31, 64];
        for (uint256 i; i < sizes.length; ++i) {
            OddAnswerToken token = new OddAnswerToken(sizes[i], false);
            bytes32 id = keccak256(abi.encode("odd-answer", sizes[i]));
            _asSafe(address(pockets), abi.encodeCall(PocketModule.setPocket, (id, agent, address(token), 5e6, DAY)));
            vm.expectRevert(PocketModule.TransferFailed.selector);
            pockets.refill(address(safe), id);
        }
        // The same token answering one word of true is accepted.
        OddAnswerToken plain = new OddAnswerToken(32, false);
        _asSafe(address(pockets), abi.encodeCall(PocketModule.setPocket, (ID, agent, address(plain), 5e6, DAY)));
        assertEq(pockets.refill(address(safe), ID), 5e6);
    }

    function test_refill_aTransferThatFailsDoesNotCountWhateverItsDataSays() public {
        // The transfer reverts, and its revert data is the one word of true that a transfer answers with.
        OddAnswerToken token = new OddAnswerToken(32, true);
        _asSafe(address(pockets), abi.encodeCall(PocketModule.setPocket, (ID, agent, address(token), 5e6, DAY)));
        vm.expectRevert(PocketModule.TransferFailed.selector);
        pockets.refill(address(safe), ID);
    }

    function test_refill_unknownPocketReverts() public {
        vm.expectRevert(PocketModule.UnknownPocket.selector);
        pockets.refill(address(safe), keccak256("nope"));
    }

    function test_removePocket_endsItsRefills() public {
        assertEq(pockets.refill(address(safe), ID), CAP);
        _spend(40e6);

        // Like setPocket, removePocket only reaches the caller's own pockets: the agent, a guardian or a stranger
        // has none under this id.
        address[3] memory others = [agent, guardian, makeAddr("stranger")];
        for (uint256 i; i < others.length; ++i) {
            vm.prank(others[i]);
            vm.expectRevert(PocketModule.UnknownPocket.selector);
            pockets.removePocket(ID);
        }
        assertEq(pockets.getPocket(address(safe), ID).agent, agent);

        vm.expectEmit(address(pockets));
        emit PocketModule.PocketRemoved(address(safe), ID);
        _asSafe(address(pockets), abi.encodeCall(PocketModule.removePocket, (ID)));
        assertEq(pockets.getPocket(address(safe), ID).agent, address(0));
        assertEq(pockets.getPocket(address(safe), ID).cap, 0);
        assertEq(pockets.refillable(address(safe), ID), 0);
        vm.expectRevert(PocketModule.UnknownPocket.selector);
        pockets.refill(address(safe), ID);
        // Removing stops the top-ups; what the agent already holds stays with the agent.
        assertEq(usdc.balanceOf(agent), CAP - 40e6);

        vm.prank(address(safe));
        vm.expectRevert(PocketModule.UnknownPocket.selector);
        pockets.removePocket(ID);
    }

    function test_removePocket_alsoDropsItsFreeze() public {
        vm.prank(guardian);
        pockets.freezePocket(address(safe), ID);
        _asSafe(address(pockets), abi.encodeCall(PocketModule.removePocket, (ID)));
        // Setting a pocket again under the same id is a new pocket, by the Safe's full threshold: not frozen.
        _asSafe(address(pockets), abi.encodeCall(PocketModule.setPocket, (ID, agent, address(usdc), CAP, DAY)));
        assertFalse(pockets.getPocket(address(safe), ID).frozen);
        assertEq(pockets.refill(address(safe), ID), CAP);
    }

    function test_setPocket_replacingStartsAFreshWindow() public {
        vm.warp(A_REAL_DATE);
        pockets.refill(address(safe), ID);
        _spend(CAP);
        assertEq(pockets.refill(address(safe), ID), 0, "this window's budget is used");

        // Half a day in, the Safe sets the pocket again: its budget counts from the next top-up.
        uint256 reset = A_REAL_DATE + DAY / 2;
        vm.warp(reset);
        vm.expectEmit(address(pockets));
        emit PocketModule.PocketSet(address(safe), ID, agent, address(usdc), CAP, DAY);
        _asSafe(address(pockets), abi.encodeCall(PocketModule.setPocket, (ID, agent, address(usdc), CAP, DAY)));
        assertEq(pockets.getPocket(address(safe), ID).windowStart, 0);
        assertEq(pockets.refill(address(safe), ID), CAP);
        assertEq(pockets.getPocket(address(safe), ID).windowStart, reset);
        _spend(CAP);

        // The window the pocket was in before would end here; the new one runs a full period from its first top-up.
        vm.warp(A_REAL_DATE + DAY);
        assertEq(pockets.refill(address(safe), ID), 0);
        vm.warp(reset + DAY);
        assertEq(pockets.refill(address(safe), ID), CAP);
    }

    function test_setPocket_keepsAFrozenPocketFrozen() public {
        vm.prank(guardian);
        pockets.freezePocket(address(safe), ID);
        _asSafe(address(pockets), abi.encodeCall(PocketModule.setPocket, (ID, agent, address(usdc), CAP / 2, DAY)));
        assertTrue(pockets.getPocket(address(safe), ID).frozen);
        vm.expectRevert(PocketModule.Frozen.selector);
        pockets.refill(address(safe), ID);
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

    function testFuzz_noWindowLetsOutMoreThanTheCap(uint256[12] memory spends, uint256[12] memory waits) public {
        vm.warp(A_REAL_DATE);
        usdc.mint(address(safe), 1_000e6); // enough for a top-up in every window these waits can reach
        // The windows as the top-ups themselves define them: one opens with the first top-up after the last ended.
        uint256 windowStart;
        uint256 inWindow;
        for (uint256 i; i < spends.length; ++i) {
            uint256 amount = pockets.refill(address(safe), ID);
            if (amount > 0) {
                uint256 nowIs = vm.getBlockTimestamp();
                if (windowStart == 0 || nowIs >= windowStart + DAY) (windowStart, inWindow) = (nowIs, 0);
                inWindow += amount;
                assertLe(inWindow, CAP, "top-ups within one window");
            }
            uint256 balance = usdc.balanceOf(agent);
            assertLe(balance, CAP);
            if (balance > 0) _spend(bound(spends[i], 0, balance));
            vm.warp(vm.getBlockTimestamp() + bound(waits[i], 0, 20 hours));
        }
    }

    /// @dev A pocket that enters a window nearly full leaves almost all of that window's allowance unused. Were the
    ///      balance it carried in not counted, a compromised agent could spend that balance, the rest of the
    ///      allowance and the next window's top-up within one second: nearly three caps.
    function test_refill_aBurstAroundAWindowBoundaryIsAtMostTwoCaps() public {
        vm.warp(A_REAL_DATE);
        pockets.refill(address(safe), ID);
        _spend(1);
        vm.warp(A_REAL_DATE + DAY);
        assertEq(pockets.refill(address(safe), ID), 1, "the next window opens with the pocket nearly full");

        // Compromised one second before that window ends: it spends what it holds, then asks for more.
        uint256 merchantBefore = usdc.balanceOf(merchant);
        vm.warp(A_REAL_DATE + 2 * DAY - 1);
        _spend(CAP);
        assertEq(pockets.refill(address(safe), ID), 0, "the balance it carried in used this window's allowance");
        vm.warp(A_REAL_DATE + 2 * DAY);
        assertEq(pockets.refill(address(safe), ID), CAP);
        _spend(CAP);
        assertEq(usdc.balanceOf(merchant) - merchantBefore, 2 * uint256(CAP));
    }

    /// @dev What an agent can spend in a window is the balance it carried in plus the window's top-ups, and that
    ///      never exceeds `cap`. So top-ups land at least a period apart, and no span shorter than a period lets
    ///      more than two caps leave the pocket.
    function testFuzz_anAgentSpendsAtMostTheCapPerWindow(uint256[12] memory spends, uint256[12] memory waits) public {
        vm.warp(A_REAL_DATE);
        usdc.mint(address(safe), 1_000e6); // enough for a top-up in every window these waits can reach
        usdc.mint(agent, bound(waits[0], 0, CAP)); // it may start with funds from elsewhere
        uint256 windowStart;
        uint256 spendable; // the balance carried into the current window, plus its top-ups
        uint256[12] memory spentAt;
        uint256[12] memory spent;
        for (uint256 i; i < spends.length; ++i) {
            uint256 carried = usdc.balanceOf(agent);
            uint256 amount = pockets.refill(address(safe), ID);
            if (amount > 0) {
                uint256 nowIs = vm.getBlockTimestamp();
                if (windowStart == 0 || nowIs >= windowStart + DAY) (windowStart, spendable) = (nowIs, carried);
                spendable += amount;
                assertLe(spendable, CAP, "carried balance plus top-ups within one window");
            }
            uint256 balance = usdc.balanceOf(agent);
            assertLe(balance, CAP);
            (spentAt[i], spent[i]) = (vm.getBlockTimestamp(), bound(spends[i], 0, balance));
            if (spent[i] > 0) _spend(spent[i]);
            vm.warp(vm.getBlockTimestamp() + bound(waits[i], 0, 20 hours));
        }
        for (uint256 i; i < spends.length; ++i) {
            uint256 total;
            for (uint256 j = i; j < spends.length && spentAt[j] < spentAt[i] + DAY; ++j) {
                total += spent[j];
            }
            assertLe(total, 2 * uint256(CAP), "spent within one period");
        }
    }

    // ----- freezing ----------------------------------------------------------------------------------------

    function test_freeze_byGuardianStopsRefills() public {
        vm.expectEmit(address(pockets));
        emit PocketModule.SafeFrozen(address(safe), guardian);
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
        vm.expectEmit(address(pockets));
        emit PocketModule.PocketFrozen(address(safe), ID, agent);
        vm.prank(agent);
        pockets.freezePocket(address(safe), ID);
        vm.expectRevert(PocketModule.Frozen.selector);
        pockets.refill(address(safe), ID);
        assertEq(pockets.refillable(address(safe), ID), 0, "nothing is due to a frozen pocket");

        vm.prank(makeAddr("stranger"));
        vm.expectRevert(PocketModule.NotAuthorized.selector);
        pockets.freezePocket(address(safe), ID);
    }

    function test_theSafeItselfFreezesOnePocketOrAll() public {
        // It is no guardian of its own: the full threshold needs nobody's leave to stop its agents.
        assertFalse(pockets.isGuardian(address(safe), address(safe)));
        vm.expectEmit(address(pockets));
        emit PocketModule.PocketFrozen(address(safe), ID, address(safe));
        _asSafe(address(pockets), abi.encodeCall(PocketModule.freezePocket, (address(safe), ID)));
        assertTrue(pockets.getPocket(address(safe), ID).frozen);
        assertFalse(pockets.safeFrozen(address(safe)));

        vm.expectEmit(address(pockets));
        emit PocketModule.SafeFrozen(address(safe), address(safe));
        _asSafe(address(pockets), abi.encodeCall(PocketModule.freeze, (address(safe))));
        assertTrue(pockets.safeFrozen(address(safe)));
    }

    function test_freezePocket_unknownPocketReverts() public {
        vm.prank(guardian);
        vm.expectRevert(PocketModule.UnknownPocket.selector);
        pockets.freezePocket(address(safe), keccak256("nope"));
    }

    function test_unfreezePocket_onlyThroughTheSafe() public {
        vm.prank(agent);
        pockets.freezePocket(address(safe), ID);
        assertTrue(pockets.getPocket(address(safe), ID).frozen);

        // Whoever may freeze the pocket may not lift the freeze: unfreezePocket only reaches the caller's own
        // pockets, and neither the agent nor a guardian has one under this id.
        address[2] memory others = [agent, guardian];
        for (uint256 i; i < others.length; ++i) {
            vm.prank(others[i]);
            vm.expectRevert(PocketModule.UnknownPocket.selector);
            pockets.unfreezePocket(ID);
        }
        assertTrue(pockets.getPocket(address(safe), ID).frozen);

        vm.expectEmit(address(pockets));
        emit PocketModule.PocketUnfrozen(address(safe), ID);
        _asSafe(address(pockets), abi.encodeCall(PocketModule.unfreezePocket, (ID)));
        assertFalse(pockets.getPocket(address(safe), ID).frozen);
        assertEq(pockets.refill(address(safe), ID), CAP);
    }

    function test_aPocketsFreezeAndTheSafesAreLiftedSeparately() public {
        vm.startPrank(guardian);
        pockets.freezePocket(address(safe), ID);
        pockets.freeze(address(safe));
        vm.stopPrank();

        // Lifting the pocket's freeze leaves the Safe-wide one...
        _asSafe(address(pockets), abi.encodeCall(PocketModule.unfreezePocket, (ID)));
        assertTrue(pockets.safeFrozen(address(safe)));
        vm.expectRevert(PocketModule.Frozen.selector);
        pockets.refill(address(safe), ID);

        // ...and lifting the Safe-wide freeze leaves a frozen pocket frozen.
        vm.prank(guardian);
        pockets.freezePocket(address(safe), ID);
        _asSafe(address(pockets), abi.encodeCall(PocketModule.unfreeze, ()));
        assertFalse(pockets.safeFrozen(address(safe)));
        vm.expectRevert(PocketModule.Frozen.selector);
        pockets.refill(address(safe), ID);

        _asSafe(address(pockets), abi.encodeCall(PocketModule.unfreezePocket, (ID)));
        assertEq(pockets.refill(address(safe), ID), CAP);
    }

    function test_setGuardian_rejectsTheZeroAddress() public {
        vm.prank(address(safe));
        vm.expectRevert(PocketModule.InvalidConfig.selector);
        pockets.setGuardian(address(0), true);
    }

    function test_aGuardianTheSafeDroppedNoLongerFreezes() public {
        // Signed while it still was a guardian, and not yet sent.
        uint256 earlier = vm.getBlockTimestamp() + 1 hours;
        bytes memory signedEarlier = _ecdsa(guardianKey, pockets.freezeDigest(address(safe), earlier));

        vm.expectEmit(address(pockets));
        emit PocketModule.GuardianSet(address(safe), guardian, false);
        _asSafe(address(pockets), abi.encodeCall(PocketModule.setGuardian, (guardian, false)));
        assertFalse(pockets.isGuardian(address(safe), guardian));
        vm.startPrank(guardian);
        vm.expectRevert(PocketModule.NotAuthorized.selector);
        pockets.freeze(address(safe));
        vm.expectRevert(PocketModule.NotAuthorized.selector);
        pockets.freezePocket(address(safe), ID);
        vm.stopPrank();

        // Nor does its signature, whether signed while it was a guardian or after.
        vm.expectRevert(PocketModule.NotAuthorized.selector);
        pockets.freezeBySig(address(safe), guardian, earlier, signedEarlier);
        uint256 deadline = vm.getBlockTimestamp() + 2 hours;
        bytes memory signedAfter = _ecdsa(guardianKey, pockets.freezeDigest(address(safe), deadline));
        vm.expectRevert(PocketModule.NotAuthorized.selector);
        pockets.freezeBySig(address(safe), guardian, deadline, signedAfter);
        assertFalse(pockets.safeFrozen(address(safe)));
    }

    function test_unfreeze_onlyThroughTheSafe() public {
        vm.prank(guardian);
        pockets.freeze(address(safe));
        vm.prank(guardian);
        pockets.unfreeze(); // only touches the guardian's own (empty) config
        assertTrue(pockets.safeFrozen(address(safe)));

        vm.expectEmit(address(pockets));
        emit PocketModule.SafeUnfrozen(address(safe));
        _asSafe(address(pockets), abi.encodeCall(PocketModule.unfreeze, ()));
        assertFalse(pockets.safeFrozen(address(safe)));
        assertEq(pockets.freezeNonce(address(safe)), 1);
        assertEq(pockets.refill(address(safe), ID), CAP);
    }

    function test_freezeBySig_eoaGuardian() public {
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes32 digest = pockets.freezeDigest(address(safe), deadline);
        bytes memory signature = _ecdsa(guardianKey, digest);
        // The event names the guardian that signed, not whoever relayed the signature.
        vm.expectEmit(address(pockets));
        emit PocketModule.SafeFrozen(address(safe), guardian);
        vm.prank(makeAddr("relayer"));
        pockets.freezeBySig(address(safe), guardian, deadline, signature);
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
        // It was good to the deadline's own second.
        vm.warp(deadline);
        pockets.freezeBySig(address(safe), guardian, deadline, sig);
        assertTrue(pockets.safeFrozen(address(safe)));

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
