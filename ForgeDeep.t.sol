// SPDX-License-Identifier: MIT
pragma solidity 0.8.27;

import {ForgeVaultV2} from "../src/forge/ForgeVaultV2.sol";
import {World} from "./ForgeV2.t.sol";

contract ForgeDeepTest is World {
    function setUp() public {
        init();
        fill(); // senior: alice 350k + bob 350k, mezz: alice 200k, equity: alice 100k
    }

    // ---------------- helpers ----------------

    function _status(ForgeVaultV2.Status s) internal view {
        assertEq(uint256(vault.status()), uint256(s), "status");
    }

    /// @dev Under via_ir, block.timestamp may be reused after vm.warp. Move the clock here with
    ///      vm.getBlockTimestamp(), then build the report in a fresh call frame.
    function _next(uint256 i, uint256 p, uint256 dl, uint256 df, uint256 rec)
        internal
        returns (ForgeVaultV2.PerformanceReport memory)
    {
        uint256 d = vm.getBlockTimestamp() / 1 days;
        while (d <= vault.lastCountedDay() || ymd(d) <= vault.lastReportDay()) {
            vm.warp(++d * 1 days);
        }
        return this.newReport(i, p, dl, df, rec);
    }

    function _return(uint256 a) internal {
        vm.prank(originator);
        vault.returnCapital(a);
    }

    function _lose(uint256 amount) internal {
        submit(_next(0, 0, 0, amount, 0));
        vm.warp(vm.getBlockTimestamp() + 1 days);
        vault.realizeLoss();
    }

    function _claim(address who, uint8 t) internal returns (uint256 got) {
        uint256 before = usd.balanceOf(who);
        vm.prank(who);
        got = vault.claimYield(t);
        assertEq(usd.balanceOf(who) - before, got, "claim transfer");
    }

    function _exit(address who, uint8 t) internal {
        uint256 s = vault.sharesOf(t, who);
        vm.prank(who);
        vault.withdraw(t, s);
    }

    // ================= 1. default and recovery =================

    function test_Default_ThinEquityDefaultsAndBlocksJuniors() public {
        draw(1_000_000e6);
        _lose(60_000e6);
        _status(ForgeVaultV2.Status.Defaulted);
        assertEq(vault.trancheNav(2), 40_000e6);
        assertEq(vault.drawable(), 0);
        vm.expectRevert(abi.encodeWithSelector(ForgeVaultV2.WrongStatus.selector, ForgeVaultV2.Status.Defaulted));
        draw(1);

        _return(500_000e6);
        assertEq(vault.withdrawable(0), 500_000e6, "senior first");
        assertEq(vault.withdrawable(1), 0, "mezz behind senior");
        assertEq(vault.withdrawable(2), 0, "equity last");
        assertSolvent();
    }

    function test_Default_FullRecoveryRestoresAndReactivates() public {
        draw(1_000_000e6);
        _lose(60_000e6);
        _return(500_000e6);
        submit(_next(0, 0, 0, 0, 60_000e6));
        _status(ForgeVaultV2.Status.Active);
        assertEq(vault.trancheNav(2), 100_000e6);
        assertEq(vault.writtenDown(2), 0);
        assertEq(vault.totalRestored(), 60_000e6);
        assertEq(vault.totalNav(), 1_000_000e6);
        assertSolvent();
    }

    function testFuzz_Default_PartialRecovery(uint256 rec) public {
        rec = bound(rec, 1, 60_000e6 - 1);
        draw(1_000_000e6);
        _lose(60_000e6);
        submit(_next(0, 0, 0, 0, rec));
        _status(ForgeVaultV2.Status.Defaulted); // any unrestored write-down keeps it Defaulted
        assertEq(vault.trancheNav(2), 40_000e6 + rec);
        assertEq(vault.writtenDown(2), 60_000e6 - rec);
        assertSolvent();
    }

    function testFuzz_Recovery_RestoresSeniorFirst(uint256 rec) public {
        rec = bound(rec, 1, 350_000e6);
        draw(1_000_000e6);
        _lose(400_000e6); // equity 100k, mezz 200k, senior 100k
        submit(_next(0, 0, 0, 0, rec));
        uint256 senior = rec < 100_000e6 ? rec : 100_000e6;
        uint256 mezz = rec - senior < 200_000e6 ? rec - senior : 200_000e6;
        assertEq(vault.writtenDown(0), 100_000e6 - senior);
        assertEq(vault.writtenDown(1), 200_000e6 - mezz);
        assertEq(vault.writtenDown(2), 100_000e6 - (rec - senior - mezz));
        assertSolvent();
    }

    function test_Recovery_BeforeTimelockCancelsLoss() public {
        draw(500_000e6);
        vm.warp((vm.getBlockTimestamp() / 1 days + 1) * 1 days + 12 hours);
        submit(_next(0, 0, 0, 60_000e6, 0));
        _status(ForgeVaultV2.Status.Impaired);
        submit(_next(0, 0, 0, 0, 60_000e6));
        _status(ForgeVaultV2.Status.Active);
        (, uint256 pending,) = vault.pendingLoss();
        assertEq(pending, 0);
        assertEq(vault.gatheredLoss(), 0);
        assertEq(vault.totalNav(), 1_000_000e6);
        assertSolvent();
    }

    // ================= 2. yield payouts =================

    function testFuzz_Yield_AllPaidOut(uint256 interest) public {
        interest = bound(interest, 1e6, 100_000e6);
        draw(500_000e6);
        vm.warp(vm.getBlockTimestamp() + 30 days);
        ForgeVaultV2.PerformanceReport memory r = _next(interest, 0, 0, 0, 0);
        uint256 periodBps = uint256(r.periodDays) * 10_000 / 365;
        submit(r);

        uint256 net = interest - interest * 500 / 10_000;
        uint256 seniorDue = uint256(350_000e6) * 800 * periodBps / 1e8;
        uint256 seniorPaid = net < seniorDue ? net : seniorDue;

        uint256 a = _claim(alice, 0);
        uint256 b = _claim(bob, 0);
        assertEq(a, b, "equal holders, equal yield");
        assertApproxEqAbs(a + b, seniorPaid, 2);

        uint256 total = a + b + _claim(alice, 1) + _claim(alice, 2);
        assertApproxEqAbs(total + vault.feesAccrued(), interest, 10);
        assertEq(_claim(alice, 0), 0, "no double claim");
        assertSolvent();
    }

    function test_Yield_SurvivesPartialAndFullExit() public {
        draw(500_000e6);
        vm.warp(vm.getBlockTimestamp() + 30 days);
        submit(_next(50_000e6, 0, 0, 0, 0));
        uint256 senior = vault.claimableYield(0, alice);
        uint256 mezz = vault.claimableYield(1, alice);
        assertGt(senior, 0);
        assertGt(mezz, 0);

        vm.prank(alice);
        vault.withdraw(0, 1_000e6);
        assertEq(vault.claimableYield(0, alice), senior, "partial exit kept yield");

        _return(500_000e6);
        _exit(alice, 1); // last mezz holder
        assertEq(vault.totalShares(1), 0);
        assertEq(vault.yieldUnsettled(1), 0, "dust went to last holder");
        assertGe(_claim(alice, 1), mezz);
        assertSolvent();
    }

    // ================= 3. delinquency =================

    function test_Delinquency_LocksJuniorsNotSenior() public {
        draw(500_000e6);
        submit(_next(0, 0, 400_000e6, 0, 0));
        assertEq(vault.withdrawable(2), 0, "equity locked");
        assertEq(vault.withdrawable(1), 0, "mezz locked");
        assertEq(vault.withdrawable(0), 350_000e6, "senior unaffected");

        submit(_next(0, 0, 0, 0, 0)); // cured
        assertEq(vault.withdrawable(2), 50_000e6);
        assertEq(vault.withdrawable(1), 100_000e6);
    }

    function test_Delinquency_ReturnAndRedrawBlocked() public {
        draw(500_000e6);
        submit(_next(0, 0, 100_000e6, 0, 0));
        assertGt(vault.drawable(), 0);
        _return(100_000e6);
        assertEq(vault.drawable(), 0);
        vm.expectRevert(abi.encodeWithSelector(ForgeVaultV2.OverDrawable.selector, 0));
        draw(1);
    }

    function testFuzz_Delinquency_AboveDeployedBlocksDraw(uint256 d) public {
        draw(500_000e6);
        submit(_next(0, 0, bound(d, 500_000e6 + 1, type(uint128).max), 0, 0));
        assertEq(vault.drawable(), 0);
    }

    // ================= 4. closing =================

    function _exitAll() internal {
        _exit(alice, 0);
        _exit(bob, 0);
        _exit(alice, 1);
        _exit(alice, 2);
    }

    function test_Close_NeverDrawn() public {
        uint256 a = usd.balanceOf(alice);
        vm.prank(originator);
        vault.close();
        _status(ForgeVaultV2.Status.Matured);
        _exitAll();
        assertEq(usd.balanceOf(alice) - a, 650_000e6);
        assertEq(vault.totalNav(), 0);
        vm.expectRevert(abi.encodeWithSelector(ForgeVaultV2.WrongStatus.selector, ForgeVaultV2.Status.Matured));
        deposit(alice, 0, 1);
    }

    function test_Close_FullLifecycleEveryonePaid() public {
        draw(500_000e6);
        vm.warp(vm.getBlockTimestamp() + 30 days);
        submit(_next(50_000e6, 500_000e6, 0, 0, 0));
        vm.prank(originator);
        vault.close();
        _status(ForgeVaultV2.Status.Matured);

        _exitAll();
        _claim(alice, 0);
        _claim(bob, 0);
        _claim(alice, 1);
        _claim(alice, 2);
        vault.collectFees();
        assertEq(vault.totalNav(), 0);
        assertLe(usd.balanceOf(address(vault)), 10, "only rounding dust left");
        assertSolvent();
    }

    function test_Close_Refusals() public {
        draw(500_000e6);
        vm.prank(originator);
        vm.expectRevert(abi.encodeWithSelector(ForgeVaultV2.CapitalOutstanding.selector, 500_000e6));
        vault.close();

        _return(500_000e6); // returned but the period is not reported
        vm.prank(originator);
        vm.expectRevert(ForgeVaultV2.CouponsOwed.selector);
        vault.close();
    }

    function test_Close_RefusedWithWriteDowns() public {
        draw(500_000e6);
        _lose(10_000e6);
        _return(490_000e6);
        vm.prank(originator);
        vm.expectRevert(ForgeVaultV2.WriteDownsOutstanding.selector);
        vault.close();
    }
}

