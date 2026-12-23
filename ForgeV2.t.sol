// SPDX-License-Identifier: MIT
pragma solidity 0.8.27;

import {Test} from "forge-std/Test.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {PortfolioSeal} from "../src/attest/PortfolioSeal.sol";
import {ForgeVaultV2} from "../src/forge/ForgeVaultV2.sol";
import {WaterfallDistributor} from "../src/libraries/WaterfallDistributor.sol";
import {ForgeFactoryV2, ForgeVaultV2Deployer} from "../src/forge/ForgeFactoryV2.sol";

contract MockUSD is ERC20("Mock USD", "mUSD") {
    bool public takesFee;

    function decimals() public pure override returns (uint8) {
        return 6;
    }

    function mint(address to, uint256 a) external {
        _mint(to, a);
    }

    function setFee(bool on) external {
        takesFee = on;
    }

    function _update(address from, address to, uint256 v) internal override {
        if (takesFee && from != address(0) && v != 0) {
            super._update(from, address(0), 1);
            v -= 1;
        }
        super._update(from, to, v);
    }
}

// =====================================================================================
// Shared world: real PortfolioSeal, factory, token, a sealed 3-loan book and one pool
// =====================================================================================
contract World is Test {
    bytes32 public constant T = keccak256("demo");
    uint256 public constant N = 3;
    uint256 public constant CAP = 1_000_000e6;
    uint256 internal constant PUB_KEY = 0xB0B;

    PortfolioSeal public ps;
    MockUSD public usd;
    ForgeFactoryV2 public factory;
    ForgeVaultV2 public vault;

    address public pub;
    address public inst = address(0x1111);
    address public originator = address(0x2222);
    address public guardian = address(0x3333);
    address public treasury = address(0x4444);
    address public alice = address(0xA11CE);
    address public bob = address(0xB0B0);

    function init() public {
        vm.warp(1_800_000_000);
        pub = vm.addr(PUB_KEY);
        ps = new PortfolioSeal(address(this));
        ps.setTenant(T, pub, inst);
        usd = new MockUSD();
        factory = new ForgeFactoryV2(address(usd), guardian, treasury, 500, 1 days);
        factory.setSealApproved(address(ps), true);

        uint32 day = ymd(today());
        sealBook(day, true);
        vault = ForgeVaultV2(factory.createPool(params(day), proofs(day, 0)));

        address[3] memory who = [alice, bob, originator];
        for (uint256 i; i < 3; ++i) {
            fund(who[i]);
        }
    }

    function fund(address who) public {
        usd.mint(who, 100 * CAP);
        vm.prank(who);
        usd.approve(address(vault), type(uint256).max);
    }

    function params(uint32 day) public view returns (ForgeFactoryV2.CreatePoolParams memory p) {
        p.originator = originator;
        p.seal = address(ps);
        p.tenant = T;
        p.sealDay = day;
        p.capacity = CAP;
        p.allocationBps = [uint16(7000), 2000, 1000];
        p.aprBps = [uint32(800), 1200, 2000];
        p.lossTimelock = 1 days;
    }

    function today() public view returns (uint256) {
        return block.timestamp / 1 days;
    }

    /// @dev Inverse of the vault's _dayNumber (civil_from_days).
    function ymd(uint256 n) public pure returns (uint32) {
        uint256 z = n + 719_468;
        uint256 era = z / 146_097;
        uint256 doe = z - era * 146_097;
        uint256 yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        uint256 doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        uint256 mp = (5 * doy + 2) / 153;
        uint256 d = doy - (153 * mp + 2) / 5 + 1;
        uint256 m = mp < 10 ? mp + 3 : mp - 9;
        uint256 y = yoe + era * 400 + (m <= 2 ? 1 : 0);
        return uint32(y * 10_000 + m * 100 + d);
    }

    // ---------------- book and proofs ----------------

    function pair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a < b ? keccak256(abi.encode(a, b)) : keccak256(abi.encode(b, a));
    }

    /// @dev Salts are firstSalt..firstSalt+2; returned ascending by leaf.
    function sortedLoans(uint32 day, uint256 firstSalt)
        public
        view
        returns (ForgeVaultV2.LoanProof[] memory l, bytes32[] memory leaves)
    {
        l = new ForgeVaultV2.LoanProof[](N);
        leaves = new bytes32[](N);
        for (uint256 i; i < N; ++i) {
            bytes32 salt = bytes32(firstSalt + i + 1);
            bytes32 rec = keccak256(abi.encode("record", salt));
            bytes32 lf = ps.leaf(T, day, salt, rec);
            uint256 j = i;
            for (; j > 0 && leaves[j - 1] > lf; --j) {
                leaves[j] = leaves[j - 1];
                l[j] = l[j - 1];
            }
            leaves[j] = lf;
            l[j] = ForgeVaultV2.LoanProof(salt, rec, new bytes32[](0));
        }
    }

    function proofs(uint32 day, uint256 firstSalt) public view returns (ForgeVaultV2.LoanProof[] memory l) {
        bytes32[] memory x;
        (l, x) = sortedLoans(day, firstSalt);
        bytes32 n01 = pair(x[0], x[1]);
        for (uint256 i; i < N; ++i) {
            l[i].proof = new bytes32[](i == 2 ? 1 : 2);
            if (i == 2) {
                l[i].proof[0] = n01;
            } else {
                l[i].proof[0] = x[i ^ 1];
                l[i].proof[1] = x[2];
            }
        }
    }

    function sealBook(uint32 day, bool cosign) public {
        (, bytes32[] memory x) = sortedLoans(day, 0);
        bytes32 root = pair(pair(x[0], x[1]), x[2]);
        vm.prank(pub);
        ps.publish(T, day, root, 0, "figures", "code", uint32(N), 0);
        if (cosign) {
            bytes32 h = ps.sealHash(T, day, 0);
            vm.prank(inst);
            ps.confirm(T, day, 0, h);
        }
    }

    /// @dev OZ SimpleMerkleTree layout over 3 sorted leaves.
    function loansRoot(uint32 day) public view returns (bytes32) {
        (, bytes32[] memory x) = sortedLoans(day, 0);
        return pair(pair(x[1], x[0]), x[2]);
    }

    // ---------------- reports ----------------

    /// @dev A valid report dated today. Publishes and co-signs today's seal if needed.
    function newReport(uint256 interest, uint256 principal, uint256 delinquent, uint256 defaulted, uint256 recovered)
        public
        returns (ForgeVaultV2.PerformanceReport memory r)
    {
        while (today() <= vault.lastCountedDay() || ymd(today()) <= vault.lastReportDay()) vm.warp((today() + 1) * 1 days);
        r.period = vault.lastPeriod() + 1;
        r.asOfDay = ymd(today());
        r.periodDays = uint16(today() - vault.lastCountedDay());
        r.loanCount = uint32(N);
        r.validUntil = uint64(block.timestamp + 1 hours);
        if (ps.sealCount(T, r.asOfDay) == 0) sealBook(r.asOfDay, true);
        r.loansRoot = loansRoot(r.asOfDay);
        r.interest = interest;
        r.principal = principal;
        r.delinquent = delinquent;
        r.defaulted = defaulted;
        r.recovered = recovered;
    }

    function sign(ForgeVaultV2.PerformanceReport memory r, uint256 key) public view returns (bytes memory) {
        (uint8 v, bytes32 rr, bytes32 s) = vm.sign(key, vault.reportDigest(r));
        return abi.encodePacked(rr, s, v);
    }

    function submit(ForgeVaultV2.PerformanceReport memory r) public {
        bytes memory sig = sign(r, PUB_KEY);
        ForgeVaultV2.LoanProof[] memory l = proofs(r.asOfDay, 0);
        vm.prank(originator);
        vault.submitReport(r, l, sig);
    }

    function deposit(address who, uint8 t, uint256 a) public {
        vm.prank(who);
        vault.deposit(t, a);
    }

    function fill() public {
        deposit(alice, 0, 350_000e6);
        deposit(bob, 0, 350_000e6);
        deposit(alice, 1, 200_000e6);
        deposit(alice, 2, 100_000e6);
    }

    function draw(uint256 a) public {
        vm.prank(originator);
        vault.drawdown(a);
    }

    // ---------------- the vault's documented accounting invariant ----------------

    function assertSolvent() public view {
        assertEq(vault.totalNav(), vault.idleCash() + vault.deployed(), "nav != idle + deployed");
        assertGe(
            usd.balanceOf(address(vault)),
            vault.idleCash() + vault.yieldReserved() + vault.feesAccrued() + vault.residualHeld(),
            "insolvent"
        );
    }
}

// =====================================================================================
// Unit + fuzz tests
// =====================================================================================
/// forge-config: default.fuzz.runs = 256
contract ForgeV2Test is World {
    function setUp() public {
        init();
    }

    // ---------------- deposits, withdrawals, drawdown ----------------

    function testFuzz_DepositWithdraw_RoundTrip(uint8 t, uint256 a) public {
        t = uint8(bound(t, 0, 2));
        uint256 cap = CAP * vault.allocationBps(t) / 10_000;
        a = bound(a, 1, cap);
        uint256 before = usd.balanceOf(alice);
        deposit(alice, t, a);
        vm.prank(alice);
        vault.withdraw(t, a);
        assertEq(usd.balanceOf(alice), before);
        assertSolvent();
    }

    function testFuzz_Deposit_OverCapacity(uint8 t, uint256 extra) public {
        t = uint8(bound(t, 0, 2));
        uint256 cap = CAP * vault.allocationBps(t) / 10_000;
        uint256 a = cap + bound(extra, 1, CAP);
        vm.expectRevert(abi.encodeWithSelector(ForgeVaultV2.OverCapacity.selector, t, cap));
        deposit(alice, t, a);
    }

    function testFuzz_Drawdown_KeepsSubordination(uint256 s, uint256 m, uint256 e, uint256 a) public {
        deposit(alice, 0, bound(s, 1e6, 700_000e6));
        deposit(alice, 1, bound(m, 1e6, 200_000e6));
        deposit(alice, 2, bound(e, 1e6, 100_000e6));
        uint256 limit = vault.drawable();
        draw(bound(a, 1, limit));
        for (uint256 i; i < 3; ++i) {
            assertLe(vault.deployed() * vault.allocationBps(i) / 10_000, vault.trancheNav(i));
        }
        assertSolvent();
    }

    function testFuzz_OnlyOriginator(address who) public {
        vm.assume(who != originator);
        fill();
        vm.startPrank(who);
        vm.expectRevert(ForgeVaultV2.NotOriginator.selector);
        vault.drawdown(1);
        vm.expectRevert(ForgeVaultV2.NotOriginator.selector);
        vault.returnCapital(1);
        vm.expectRevert(ForgeVaultV2.NotOriginator.selector);
        vault.close();
        vm.stopPrank();
    }

    function test_FeeOnTransferTokenRejected() public {
        usd.setFee(true);
        vm.expectRevert(abi.encodeWithSelector(ForgeVaultV2.TokenTookAFee.selector, 100 - 1));
        deposit(alice, 0, 100);
    }

    // ---------------- reports ----------------

    function testFuzz_Report_InterestAndPrincipal(uint256 interest, uint256 principal) public {
        fill();
        draw(500_000e6);
        vm.warp(block.timestamp + 30 days);
        interest = bound(interest, 0, 100_000e6);
        principal = bound(principal, 0, 500_000e6);
        submit(newReport(interest, principal, 0, 0, 0));
        assertEq(vault.deployed(), 500_000e6 - principal);
        assertEq(vault.totalNav(), 1_000_000e6);
        assertSolvent();
    }

    function testFuzz_Loss_HitsJuniorFirst(uint256 loss) public {
        fill();
        draw(1_000_000e6);
        loss = bound(loss, 1_000e6, 1_000_000e6); // at least MIN_LOSS_BPS
        submit(newReport(0, 0, 0, loss, 0));
        assertEq(uint256(vault.status()), uint256(ForgeVaultV2.Status.Impaired));
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ForgeVaultV2.WrongStatus.selector, ForgeVaultV2.Status.Impaired));
        vault.withdraw(0, 1);

        vm.warp(block.timestamp + 1 days);
        vault.realizeLoss();
        uint256 e = loss < 100_000e6 ? loss : 100_000e6;
        uint256 m = loss - e < 200_000e6 ? loss - e : 200_000e6;
        assertEq(vault.trancheNav(2), 100_000e6 - e);
        assertEq(vault.trancheNav(1), 200_000e6 - m);
        assertEq(vault.trancheNav(0), 700_000e6 - (loss - e - m));
        assertSolvent();
    }

    function test_Veto_OnlyGuardianAndOnlyBeforeTimelock() public {
        fill();
        draw(500_000e6);
        submit(newReport(0, 0, 0, 10_000e6, 0));
        uint256 id = vault.lossId();
        vm.expectRevert(ForgeVaultV2.NotGuardian.selector);
        vault.vetoLoss(id);
        vm.prank(guardian);
        vm.expectRevert(abi.encodeWithSelector(ForgeVaultV2.StaleVeto.selector, id));
        vault.vetoLoss(id + 1);

        uint256 snap = vm.snapshotState();
        vm.prank(guardian);
        vault.vetoLoss(id);
        assertEq(vault.gatheredLoss(), 0);
        vm.revertToState(snap);

        vm.warp(block.timestamp + 1 days);
        vm.prank(guardian);
        vm.expectPartialRevert(ForgeVaultV2.VetoExpired.selector);
        vault.vetoLoss(id);
    }

    function testFuzz_Report_WrongSigner(uint256 key) public {
        key = bound(key, 1, type(uint128).max);
        vm.assume(key != PUB_KEY);
        fill();
        draw(1e6);
        ForgeVaultV2.PerformanceReport memory r = newReport(0, 0, 0, 0, 0);
        bytes memory sig = sign(r, key);
        ForgeVaultV2.LoanProof[] memory l = proofs(r.asOfDay, 0);
        vm.expectRevert(abi.encodeWithSelector(ForgeVaultV2.BadSigner.selector, vm.addr(key)));
        vault.submitReport(r, l, sig);
    }

    function test_Report_ReplayExpiredCancelled() public {
        fill();
        draw(1e6);
        ForgeVaultV2.PerformanceReport memory r = newReport(0, 0, 0, 0, 0);
        submit(r);
        vm.expectRevert(abi.encodeWithSelector(ForgeVaultV2.BadPeriod.selector, 2));
        this.submit(r);

        r = newReport(0, 0, 0, 0, 0);
        bytes32 digest = vault.reportDigest(r);
        vm.expectRevert(ForgeVaultV2.NotPublisher.selector);
        vault.cancelReport(digest);
        vm.prank(pub);
        vault.cancelReport(digest);
        vm.expectRevert(ForgeVaultV2.ReportIsCancelled.selector);
        this.submit(r);

        vm.warp(r.validUntil + 1);
        vm.expectRevert(abi.encodeWithSelector(ForgeVaultV2.ReportExpired.selector, r.validUntil));
        this.submit(r);
    }

    function test_Report_NeedsCoSignedSeal() public {
        fill();
        draw(1e6);
        vm.warp(block.timestamp + 1 days);
        uint32 day = ymd(today());
        sealBook(day, false);
        ForgeVaultV2.PerformanceReport memory r = newReport(0, 0, 0, 0, 0);
        vm.expectRevert(abi.encodeWithSelector(ForgeVaultV2.SealNotConfirmed.selector, day));
        this.submit(r);
    }

    function test_Report_OtherLoansRejected() public {
        fill();
        draw(1e6);
        ForgeVaultV2.PerformanceReport memory r = newReport(0, 0, 0, 0, 0);
        ForgeVaultV2.LoanProof[] memory l = proofs(r.asOfDay, 100); // not in the book
        bytes memory sig = sign(r, PUB_KEY);
        vm.expectRevert(abi.encodeWithSelector(ForgeVaultV2.LoanNotSealed.selector, 0));
        vault.submitReport(r, l, sig);
    }

    // ---------------- factory, deployer, ownership ----------------

    function testFuzz_Factory_OwnerOnly(address who) public {
        vm.assume(who != address(this) && who != address(0));
        vm.startPrank(who);
        vm.expectRevert(ForgeFactoryV2.NotOwner.selector);
        factory.setSealApproved(address(1), true);
        vm.expectRevert(ForgeFactoryV2.NotOwner.selector);
        factory.transferOwnership(who);
        vm.expectRevert(ForgeFactoryV2.NotOwner.selector);
        factory.acceptOwnership();
        vm.stopPrank();
    }

    function testFuzz_Factory_OnlyOwnerOrPublisherCreates(address who) public {
        vm.assume(who != address(this) && who != pub);
        ForgeFactoryV2.CreatePoolParams memory p = params(vault.sealDay());
        ForgeVaultV2.LoanProof[] memory l = proofs(p.sealDay, 0);
        vm.prank(who);
        vm.expectRevert(ForgeFactoryV2.NotPoolCreator.selector);
        factory.createPool(p, l);
    }

    function testFuzz_Factory_Terms(uint16 s, uint16 m, uint16 e) public {
        s = uint16(bound(s, 4000, 9000));
        m = uint16(bound(m, 500, 4000));
        e = uint16(bound(e, 0, 2500));
        bool ok = s >= 5000 && s <= 8500 && m >= 1000 && m <= 3500 && e >= 500 && e <= 2000
            && uint256(s) + m + e == 10_000;
        ForgeFactoryV2.CreatePoolParams memory p = params(vault.sealDay());
        p.allocationBps = [s, m, e];
        ForgeVaultV2.LoanProof[] memory l = proofs(p.sealDay, 0);
        try factory.createPool(p, l) {
            assertTrue(false, "loans are already pledged");
        } catch (bytes memory err) {
            // good terms get as far as the loan registry; bad terms stop earlier
            assertEq(bytes4(err) == ForgeFactoryV2.LoanAlreadyInPool.selector, ok);
        }
    }

    function test_Factory_LoanBacksOnePool() public {
        ForgeFactoryV2.CreatePoolParams memory p = params(vault.sealDay());
        ForgeVaultV2.LoanProof[] memory l = proofs(p.sealDay, 0);
        vm.expectRevert(abi.encodeWithSelector(ForgeFactoryV2.LoanAlreadyInPool.selector, 0, address(vault)));
        factory.createPool(p, l);
    }

    function test_BindTapeAndDeployerLocked() public {
        ForgeVaultV2.LoanProof[] memory l = proofs(vault.sealDay(), 0);
        vm.expectRevert(ForgeVaultV2.TapeNotBindable.selector);
        vault.bindTape(l);
        vm.prank(address(factory));
        vm.expectRevert(ForgeVaultV2.TapeNotBindable.selector);
        vault.bindTape(l);
        ForgeVaultV2Deployer d = factory.deployer();
        vm.expectRevert(ForgeVaultV2Deployer.NotFactory.selector);
        d.deploy("");
    }

    // ---------------- findings (PASS = the behaviour exists) ----------------

    /// A 1-unit returnCapital opens a new exit window, so one holder can take the other's share of idle cash.
    function test_Finding_ExitWindowResetByDustReturn() public {
        fill();
        draw(500_000e6);
        uint256 fair = vault.maxWithdrawShares(0, alice);
        assertEq(fair, vault.maxWithdrawShares(0, bob));

        uint256 start = usd.balanceOf(alice);
        for (uint256 i; i < 40; ++i) {
            uint256 s = vault.maxWithdrawShares(0, alice);
            if (s != 0) {
                vm.prank(alice);
                vault.withdraw(0, s);
            }
            vm.prank(originator);
            vault.returnCapital(1);
        }
        assertGt(usd.balanceOf(alice) - start, fair * 19 / 10, "alice took nearly both shares");
        assertLt(vault.maxWithdrawShares(0, bob), fair / 10, "bob has nearly nothing left to take");
    }

    /// periodBps is rounded down, so a 1-day report accrues about 1.45% less coupon than the annual rate.
    function test_Finding_ShortPeriodsUnderpayCoupon() public {
        fill();
        draw(500_000e6);
        ForgeVaultV2.PerformanceReport memory r = newReport(10_000e6, 0, 0, 0, 0);
        r.periodDays = 1;
        submit(r);
        uint256 paid = vault.claimableYield(0, alice) + vault.claimableYield(0, bob);
        uint256 exact = uint256(350_000e6) * 800 / 10_000 / 365;
        assertEq(paid, 75_600_000);
        assertLt(paid, exact * 99 / 100);
    }

    /// The loan registry is per factory: a second factory accepts the same loans again.
    function test_Finding_SameLoansPledgedOnSecondFactory() public {
        ForgeFactoryV2 f2 = new ForgeFactoryV2(address(usd), guardian, treasury, 500, 1 days);
        f2.setSealApproved(address(ps), true);
        address second = f2.createPool(params(vault.sealDay()), proofs(vault.sealDay(), 0));
        assertEq(ForgeVaultV2(second).tapeKey(), vault.tapeKey());
    }
}

// =====================================================================================
// Invariant handler: valid actions must succeed, or it counts a violation
// =====================================================================================
contract ForgeHandler is Test {
    World internal w;
    ForgeVaultV2 internal v;
    uint256 public violations;
    bytes public lastError;
    string public lastAction;

    constructor(World w_) {
        w = w_;
        v = w_.vault();
    }

    function actor(uint256 i) public view returns (address) {
        return i % 2 == 0 ? w.alice() : w.bob();
    }

    function _fail(string memory what, bytes memory err) internal {
        violations++;
        lastAction = what;
        lastError = err;
    }

    function deposit(uint256 who, uint256 t, uint256 a) external {
        uint8 tr = uint8(t % 3);
        uint256 room = w.CAP() * v.allocationBps(tr) / 10_000 - v.trancheNav(tr);
        if (v.status() != ForgeVaultV2.Status.Open || room == 0) return;
        vm.prank(actor(who));
        try v.deposit(tr, bound(a, 1, room)) {} catch (bytes memory e) {
            _fail("deposit", e);
        }
    }

    function withdraw(uint256 who, uint256 t, uint256 s) external {
        uint8 tr = uint8(t % 3);
        address u = actor(who);
        uint256 max = v.maxWithdrawShares(tr, u);
        if (max == 0) return;
        vm.prank(u);
        try v.withdraw(tr, bound(s, 1, max)) {} catch (bytes memory e) {
            _fail("withdraw <= maxWithdrawShares", e);
        }
    }

    function claim(uint256 who, uint256 t) external {
        vm.prank(actor(who));
        try v.claimYield(uint8(t % 3)) {} catch (bytes memory e) {
            _fail("claimYield", e);
        }
    }

    function drawdown(uint256 a) external {
        uint256 max = v.drawable();
        if (max == 0) return;
        vm.prank(w.originator());
        try v.drawdown(bound(a, 1, max)) {} catch (bytes memory e) {
            _fail("drawdown", e);
        }
    }

    function returnCapital(uint256 a) external {
        uint256 max = v.deployed() - v.gatheredLoss();
        if (v.status() == ForgeVaultV2.Status.Impaired || max == 0) return;
        vm.prank(w.originator());
        try v.returnCapital(bound(a, 1, max)) {} catch (bytes memory e) {
            _fail("returnCapital", e);
        }
    }

    function report(uint256 interest, uint256 principal, uint256 delinquent, uint256 defaulted, uint256 recovered)
        external
    {
        ForgeVaultV2.Status s = v.status();
        if (s == ForgeVaultV2.Status.Open || s == ForgeVaultV2.Status.Matured) return;
        uint256 free = v.deployed() - v.gatheredLoss();
        principal = bound(principal, 0, free);
        defaulted = bound(defaulted, 0, free - principal);
        ForgeVaultV2.PerformanceReport memory r = w.newReport(
            bound(interest, 0, 50_000e6),
            principal,
            bound(delinquent, 0, v.deployed()),
            defaulted,
            bound(recovered, 0, 50_000e6)
        );
        try w.submit(r) {} catch (bytes memory e) {
            _fail("valid report rejected", e);
        }
    }

    function realize() external {
        (, uint256 amount, uint64 at) = v.pendingLoss();
        if (amount == 0 || block.timestamp < at) return;
        try v.realizeLoss() {} catch (bytes memory e) {
            _fail("realizeLoss", e);
        }
    }

    function veto() external {
        (, uint256 amount, uint64 at) = v.pendingLoss();
        if (amount == 0 || block.timestamp >= at) return;
        uint256 id = v.lossId();
        vm.prank(w.guardian());
        try v.vetoLoss(id) {} catch (bytes memory e) {
            _fail("veto", e);
        }
    }

    function fees() external {
        if (v.feesAccrued() == 0) return;
        try v.collectFees() {} catch (bytes memory e) {
            _fail("collectFees", e);
        }
    }

    function close() external {
        vm.prank(w.originator());
        try v.close() {} catch {}
    }

    function warp(uint256 dt) external {
        vm.warp(block.timestamp + bound(dt, 1 hours, 40 days));
    }
}

/// forge-config: default.invariant.runs = 64
/// forge-config: default.invariant.depth = 100
/// forge-config: default.invariant.fail-on-revert = false
contract ForgeV2InvariantTest is Test {
    World internal w;
    ForgeVaultV2 internal v;
    ForgeHandler internal h;

    function setUp() public {
        w = new World();
        w.init();
        w.fill();
        v = w.vault();
        h = new ForgeHandler(w);
        targetContract(address(h));
    }

    function invariant_ValidActionsNeverRevert() public view {
        assertEq(h.violations(), 0, string.concat(h.lastAction(), " ", vm.toString(h.lastError())));
    }

    function invariant_Solvent() public view {
        w.assertSolvent();
    }

    function invariant_SharesAddUp() public view {
        for (uint8 t; t < 3; ++t) {
            assertEq(v.sharesOf(t, w.alice()) + v.sharesOf(t, w.bob()), v.totalShares(t));
        }
    }

    function invariant_YieldIsBacked() public view {
        uint256 owed;
        for (uint8 t; t < 3; ++t) {
            owed += v.claimableYield(t, w.alice()) + v.claimableYield(t, w.bob());
        }
        assertLe(owed, v.yieldReserved());
    }

    function invariant_LossBookkeeping() public view {
        (, uint256 pending,) = v.pendingLoss();
        assertLe(pending, v.gatheredLoss());
        assertLe(v.gatheredLoss(), v.deployed());
        assertEq(v.status() == ForgeVaultV2.Status.Impaired, pending != 0);
    }

    function invariant_MaturedHoldsNoLentCapital() public view {
        if (v.status() == ForgeVaultV2.Status.Matured) assertEq(v.deployed(), 0);
    }
}

// =====================================================================================
// WaterfallDistributor, tested directly
// =====================================================================================
contract WaterfallFuzzTest is Test {
    function _v(uint256 x) internal pure returns (uint256) {
        return bound(x, 0, 1e30);
    }

    function testFuzz_Loss_ConservesAndJuniorFirst(uint256 loss, uint256[3] memory nav) public pure {
        loss = _v(loss);
        for (uint256 i; i < 3; ++i) {
            nav[i] = _v(nav[i]);
        }
        WaterfallDistributor.LossResult memory r = WaterfallDistributor.allocateLoss(loss, nav);
        uint256 total = nav[0] + nav[1] + nav[2];
        assertEq(r.totalAbsorbed, loss < total ? loss : total);
        assertEq(r.losses[0] + r.losses[1] + r.losses[2], r.totalAbsorbed);
        for (uint256 i; i < 3; ++i) {
            assertLe(r.losses[i], nav[i]);
        }
        if (r.losses[1] != 0) assertEq(r.losses[2], nav[2]);
        if (r.losses[0] != 0) assertEq(r.losses[1], nav[1]);
    }

    function testFuzz_Yield_ConservesAndSeniorFirst(
        uint256 amount,
        uint256[3] memory value,
        uint256[3] memory arrears,
        uint32 apr,
        uint256 periodBps,
        bool hasShares
    ) public pure {
        amount = _v(amount);
        periodBps = bound(periodBps, 1, 100_000);
        WaterfallDistributor.TrancheState[3] memory t;
        for (uint256 i; i < 3; ++i) {
            arrears[i] = _v(arrears[i]);
            t[i] = WaterfallDistributor.TrancheState(bound(apr, 0, 100_000), hasShares ? 1 : 0, _v(value[i]));
        }
        WaterfallDistributor.DistributionResult memory r =
            WaterfallDistributor.distributeYield(amount, t, periodBps, arrears);
        assertEq(r.amounts[0] + r.amounts[1] + r.amounts[2], amount);
        assertEq(r.unpaid[2], 0);
        for (uint256 i; i < 2; ++i) {
            uint256 due = arrears[i] + (hasShares ? t[i].depositValue * t[i].targetApr * periodBps / 1e8 : 0);
            assertEq(r.amounts[i] + r.unpaid[i], due);
        }
        if (r.unpaid[0] != 0) assertEq(r.amounts[1] + r.amounts[2], 0);
        if (r.unpaid[1] != 0) assertEq(r.amounts[2], 0);
    }

    function testFuzz_PerShare_NeverOverpays(uint256 amount, uint256 a, uint256 b) public pure {
        amount = _v(amount);
        a = bound(a, 1, 1e30);
        b = bound(b, 1, 1e30);
        uint256 d = WaterfallDistributor.calculateYieldPerShareDelta(amount, a + b);
        assertLe(
            WaterfallDistributor.calculateUserYield(a, d, 0) + WaterfallDistributor.calculateUserYield(b, d, 0), amount
        );
        assertEq(WaterfallDistributor.calculateUserYield(a, 0, d), 0);
    }
}
