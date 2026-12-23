// SPDX-License-Identifier: MIT
pragma solidity 0.8.27;

import {Test} from "forge-std/Test.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {PortfolioSeal} from "../src/attest/PortfolioSeal.sol";
import {IPortfolioSeal} from "../src/attest/IPortfolioSeal.sol";

/// @dev Sorted-pair Merkle tree accepted by OZ MerkleProof. An odd node is promoted unchanged.
library Tree {
    function pair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a < b ? keccak256(abi.encode(a, b)) : keccak256(abi.encode(b, a));
    }

    function build(bytes32[] memory leaves, uint256 index)
        internal
        pure
        returns (bytes32 root, bytes32[] memory proof)
    {
        uint256 n = leaves.length;
        bytes32[] memory level = new bytes32[](n);
        for (uint256 i; i < n; ++i) {
            level[i] = leaves[i];
        }
        bytes32[] memory tmp = new bytes32[](32);
        uint256 len;
        while (n > 1) {
            uint256 sib = index ^ 1;
            if (sib < n) tmp[len++] = level[sib];
            for (uint256 i; i < n; i += 2) {
                level[i / 2] = i + 1 < n ? pair(level[i], level[i + 1]) : level[i];
            }
            n = (n + 1) / 2;
            index /= 2;
        }
        root = level[0];
        proof = new bytes32[](len);
        for (uint256 i; i < len; ++i) {
            proof[i] = tmp[i];
        }
    }
}

abstract contract Base is Test {
    PortfolioSeal internal ps;

    address internal owner = makeAddr("owner");
    address internal pub = makeAddr("publisher");
    address internal inst = makeAddr("institution");

    bytes32 internal constant T = keccak256("demo");
    uint32 internal constant DAY = 20261222;

    struct Content {
        bytes32 book;
        bytes32 receipts;
        bytes32 figures;
        bytes32 code;
        uint32 bookCount;
        uint32 receiptCount;
    }

    function setUp() public virtual {
        vm.warp(1_800_000_000);
        ps = new PortfolioSeal(owner);
        vm.prank(owner);
        ps.setTenant(T, pub, inst);
    }

    function _content(uint256 k) internal pure returns (Content memory) {
        return Content(
            keccak256(abi.encode("book", k)),
            keccak256(abi.encode("rcpt", k)),
            keccak256(abi.encode("fig", k)),
            keccak256(abi.encode("code", k)),
            10,
            2
        );
    }

    function _publishAs(address who, bytes32 t, uint32 day, Content memory c) internal returns (uint32) {
        vm.prank(who);
        return ps.publish(t, day, c.book, c.receipts, c.figures, c.code, c.bookCount, c.receiptCount);
    }

    function _publish(Content memory c) internal returns (uint32) {
        return _publishAs(pub, T, DAY, c);
    }

    function _confirm(uint32 seq) internal {
        bytes32 h = ps.sealHash(T, DAY, seq); // before prank: an external call would consume it
        vm.prank(inst);
        ps.confirm(T, DAY, seq, h);
    }

    function _hashOf(Content memory c) internal pure returns (bytes32) {
        return keccak256(abi.encode(c.book, c.receipts, c.figures, c.code, c.bookCount, c.receiptCount));
    }
}

// =====================================================================================
// Unit tests: every revert path, events, and PoCs for the review findings
// =====================================================================================
contract PortfolioSealUnitTest is Base {
    // ---- ownership and tenants ----

    function test_Constructor() public {
        assertEq(ps.owner(), owner);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableInvalidOwner.selector, address(0)));
        new PortfolioSeal(address(0));
    }

    function test_SetTenant_EmitsAndStores() public {
        vm.expectEmit(address(ps));
        emit IPortfolioSeal.TenantSet(bytes32("x"), pub, address(0));
        vm.prank(owner);
        ps.setTenant(bytes32("x"), pub, address(0));
        assertEq(ps.publisherOf(bytes32("x")), pub);
        assertEq(ps.institutionOf(bytes32("x")), address(0));
    }

    function test_SetTenant_Reverts() public {
        vm.startPrank(owner);
        vm.expectRevert(IPortfolioSeal.ZeroTenant.selector);
        ps.setTenant(bytes32(0), pub, inst);
        vm.expectRevert(IPortfolioSeal.ZeroAddress.selector);
        ps.setTenant(T, address(0), inst);
        vm.stopPrank();
    }

    function test_RenounceDisabled() public {
        vm.prank(owner);
        vm.expectRevert(PortfolioSeal.RenounceDisabled.selector);
        ps.renounceOwnership();
        assertEq(ps.owner(), owner);
    }

    function test_TwoStepTransfer() public {
        address next = makeAddr("next");
        vm.prank(owner);
        ps.transferOwnership(next);
        assertEq(ps.owner(), owner);
        assertEq(ps.pendingOwner(), next);
        vm.prank(next);
        ps.acceptOwnership();
        assertEq(ps.owner(), next);
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, owner));
        ps.setTenant(T, pub, inst);
    }

    // ---- publish ----

    function test_Publish_StoresAllFieldsAndEmits() public {
        Content memory c = _content(1);
        vm.expectEmit(address(ps));
        emit IPortfolioSeal.Sealed(T, DAY, 0, c.book, c.receipts, c.figures, c.code, 10, 2, pub);
        assertEq(_publish(c), 0);

        IPortfolioSeal.Seal memory s = ps.seal(T, DAY);
        assertEq(s.bookRoot, c.book);
        assertEq(s.receiptsRoot, c.receipts);
        assertEq(s.figuresDigest, c.figures);
        assertEq(s.codeHash, c.code);
        assertEq(s.bookCount, 10);
        assertEq(s.receiptCount, 2);
        assertEq(s.seq, 0);
        assertEq(s.publishedAt, block.timestamp);
        assertEq(s.confirmedBy, address(0));
        assertEq(s.confirmedAt, 0);
        assertEq(ps.sealHash(T, DAY, 0), _hashOf(c));
    }

    function test_Publish_InputReverts() public {
        Content memory c = _content(1);
        c.book = 0;
        _expectPublishRevert(c, IPortfolioSeal.EmptyBook.selector);
        c = _content(1);
        c.bookCount = 0;
        _expectPublishRevert(c, IPortfolioSeal.EmptyBook.selector);
        c = _content(1);
        c.receipts = 0;
        _expectPublishRevert(c, IPortfolioSeal.BadReceipts.selector);
        c = _content(1);
        c.receiptCount = 0;
        _expectPublishRevert(c, IPortfolioSeal.BadReceipts.selector);
        c = _content(1);
        c.figures = 0;
        _expectPublishRevert(c, IPortfolioSeal.ZeroValue.selector);
        c = _content(1);
        c.code = 0;
        _expectPublishRevert(c, IPortfolioSeal.ZeroValue.selector);
    }

    function _expectPublishRevert(Content memory c, bytes4 sel) internal {
        vm.expectRevert(sel);
        _publish(c);
    }

    function test_Publish_NoReceiptDay() public {
        Content memory c = _content(1);
        c.receipts = 0;
        c.receiptCount = 0;
        _publish(c);
        assertFalse(ps.verifyReceipt(T, DAY, "id", "h", new bytes32[](0)));
        assertFalse(ps.verifyReceiptAt(T, DAY, 0, "id", "h", new bytes32[](0)));
    }

    function test_Publish_UnknownTenantReverts() public {
        bytes32 t = bytes32("nobody");
        vm.expectRevert(abi.encodeWithSelector(IPortfolioSeal.NotPublisher.selector, t));
        _publishAs(address(0), t, DAY, _content(1));
    }

    function test_Publish_DuplicateReverts() public {
        _publish(_content(1));
        vm.expectRevert(abi.encodeWithSelector(IPortfolioSeal.AlreadySealed.selector, T, DAY, uint32(0)));
        _publish(_content(1));
    }

    function test_Publish_EachSingleFieldChangeIsACorrection() public {
        Content memory c = _content(1);
        _publish(c);
        c.book = "b2";
        assertEq(_publish(c), 1);
        c.receipts = "r2";
        assertEq(_publish(c), 2);
        c.figures = "f2";
        assertEq(_publish(c), 3);
        c.code = "c2";
        assertEq(_publish(c), 4);
        c.bookCount = 11;
        assertEq(_publish(c), 5);
        c.receiptCount = 3;
        assertEq(_publish(c), 6);
        assertEq(ps.sealCount(T, DAY), 7);
    }

    function test_Publish_CalendarVectors() public {
        uint32[8] memory good =
            [uint32(20000101), 20000229, 20240229, 24000229, 20260430, 20261231, 29991231, 20260131];
        uint32[10] memory bad =
            [uint32(0), 19991231, 30000101, 20260001, 20261301, 20260100, 20260229, 21000229, 20260431, type(uint32).max];
        for (uint256 i; i < good.length; ++i) {
            _publishAs(pub, T, good[i], _content(1));
        }
        for (uint256 i; i < bad.length; ++i) {
            vm.expectRevert(abi.encodeWithSelector(IPortfolioSeal.BadDay.selector, bad[i]));
            _publishAs(pub, T, bad[i], _content(1));
        }
    }

    // ---- confirm ----

    function test_Confirm_Succeeds() public {
        _publish(_content(1));
        vm.warp(block.timestamp + 1 hours);
        vm.expectEmit(address(ps));
        emit IPortfolioSeal.Confirmed(T, DAY, 0, inst);
        _confirm(0);
        IPortfolioSeal.Seal memory s = ps.seal(T, DAY);
        assertEq(s.confirmedBy, inst);
        assertEq(s.confirmedAt, block.timestamp);
    }

    function test_Confirm_Reverts() public {
        vm.expectRevert(abi.encodeWithSelector(IPortfolioSeal.NotInstitution.selector, T));
        ps.confirm(T, DAY, 0, 0);

        vm.prank(inst);
        vm.expectRevert(abi.encodeWithSelector(IPortfolioSeal.NoSeal.selector, T, DAY));
        ps.confirm(T, DAY, 0, 0);

        _publish(_content(1));
        _publish(_content(2));

        vm.prank(inst);
        vm.expectRevert(abi.encodeWithSelector(IPortfolioSeal.NotLatestSeal.selector, T, DAY, uint32(1)));
        ps.confirm(T, DAY, 0, _hashOf(_content(1)));

        vm.prank(inst);
        vm.expectRevert(abi.encodeWithSelector(IPortfolioSeal.WrongSealHash.selector, T, DAY, uint32(1)));
        ps.confirm(T, DAY, 1, _hashOf(_content(1)));

        _confirm(1);
        vm.prank(inst);
        vm.expectRevert(abi.encodeWithSelector(IPortfolioSeal.AlreadyConfirmed.selector, T, DAY, uint32(1)));
        ps.confirm(T, DAY, 1, _hashOf(_content(2)));
    }

    function test_Confirm_NoInstitution_Reverts() public {
        vm.prank(owner);
        ps.setTenant(T, pub, address(0));
        _publish(_content(1));
        vm.prank(address(0));
        vm.expectRevert(abi.encodeWithSelector(IPortfolioSeal.NotInstitution.selector, T));
        ps.confirm(T, DAY, 0, _hashOf(_content(1)));
    }

    // ---- confirmation across contexts: the hash is not a credential ----

    /// Identical content under another tenant has the same hash, but its institution cannot use it here.
    function test_Confirm_OtherTenantsInstitutionCannotReuseHash() public {
        bytes32 t2 = bytes32("tenant-b");
        address inst2 = makeAddr("institution-b");
        vm.prank(owner);
        ps.setTenant(t2, pub, inst2);
        _publish(_content(1));
        _publishAs(pub, t2, DAY, _content(1));
        bytes32 h = ps.sealHash(t2, DAY, 0);
        assertEq(ps.sealHash(T, DAY, 0), h);

        vm.prank(inst2);
        vm.expectRevert(abi.encodeWithSelector(IPortfolioSeal.NotInstitution.selector, T));
        ps.confirm(T, DAY, 0, h);

        vm.prank(inst2);
        ps.confirm(t2, DAY, 0, h);
        assertEq(ps.seal(T, DAY).confirmedBy, address(0));
    }

    /// One institution, same content on two days and two tenants: only the named seal is confirmed.
    function test_Confirm_OnlyAffectsNamedTenantAndDay() public {
        bytes32 t2 = bytes32("tenant-b");
        vm.prank(owner);
        ps.setTenant(t2, pub, inst);
        _publish(_content(1));
        _publishAs(pub, T, DAY + 1, _content(1));
        _publishAs(pub, t2, DAY, _content(1));
        _confirm(0);
        assertEq(ps.seal(T, DAY).confirmedBy, inst);
        assertEq(ps.seal(T, DAY + 1).confirmedBy, address(0));
        assertEq(ps.seal(t2, DAY).confirmedBy, address(0));
    }

    /// A -> B -> A gives seq 0 and seq 2 the same hash; a confirm naming seq 0 cannot land on seq 2.
    function test_Confirm_SameHashOldSeqRejected() public {
        _publish(_content(1));
        _publish(_content(2));
        _publish(_content(1));
        bytes32 h = ps.sealHash(T, DAY, 0);
        assertEq(ps.sealHash(T, DAY, 2), h);
        vm.prank(inst);
        vm.expectRevert(abi.encodeWithSelector(IPortfolioSeal.NotLatestSeal.selector, T, DAY, uint32(2)));
        ps.confirm(T, DAY, 0, h);
    }

    // ---- reads ----

    function test_Reads_OnEmptyDay() public {
        bytes memory noSeal = abi.encodeWithSelector(IPortfolioSeal.NoSeal.selector, T, DAY);
        vm.expectRevert(noSeal);
        ps.seal(T, DAY);
        vm.expectRevert(noSeal);
        ps.sealAt(T, DAY, 0);
        vm.expectRevert(noSeal);
        ps.sealHash(T, DAY, 0);
        bytes32[] memory p = new bytes32[](0);
        assertEq(ps.sealCount(T, DAY), 0);
        assertFalse(ps.verifyLoan(T, DAY, "s", "r", p));
        assertFalse(ps.verifyLoanAt(T, DAY, 0, "s", "r", p));
        assertFalse(ps.verifyReceipt(T, DAY, "s", "r", p));
        assertFalse(ps.verifyReceiptAt(T, DAY, 0, "s", "r", p));
    }

    function test_Seal_Word0IsBookRoot() public {
        _publish(_content(1));
        (bool ok, bytes memory ret) = address(ps).staticcall(abi.encodeCall(ps.seal, (T, DAY)));
        assertTrue(ok);
        assertEq(abi.decode(ret, (bytes32)), _content(1).book);
    }

    function test_Leaf_MatchesStandardMerkleTreeEncoding() public view {
        bytes32 a = "a";
        bytes32 b = "b";
        assertEq(ps.leaf(T, DAY, a, b), keccak256(bytes.concat(keccak256(abi.encode(T, DAY, a, b)))));
    }

    // ---- findings (these PASS: each one demonstrates the current behaviour) ----

    /// F1: a late retry of a superseded job silently undoes the correction.
    function test_Finding_StaleRetryUndoesCorrection() public {
        _publish(_content(1));
        _publish(_content(2)); // correction
        assertEq(_publish(_content(1)), 2); // stale retry is accepted
        assertEq(ps.seal(T, DAY).bookRoot, _content(1).book);
    }

    /// F2: the owner can take both roles and publish and co-sign a new latest seal.
    function test_Finding_OwnerCanPublishAndCoSign() public {
        _publish(_content(1));
        vm.prank(owner);
        ps.setTenant(T, owner, owner);
        _publishAs(owner, T, DAY, _content(2));
        bytes32 h = ps.sealHash(T, DAY, 1);
        vm.prank(owner);
        ps.confirm(T, DAY, 1, h);
        assertEq(ps.seal(T, DAY).confirmedBy, owner);
        assertEq(ps.seal(T, DAY).bookRoot, _content(2).book);
    }

    /// F3: an unconfirmed correction replaces a co-signed seal in the default reads.
    function test_Finding_UnconfirmedCorrectionReplacesCoSigned() public {
        _publish(_content(1));
        _confirm(0);
        _publish(_content(2));
        assertEq(ps.seal(T, DAY).confirmedBy, address(0));
        assertEq(ps.sealAt(T, DAY, 0).confirmedBy, inst);
    }

    /// F3, consumer impact: unconfirmed data passes the default verifier, confirmed data stops passing.
    function test_Finding_UnconfirmedCorrectionBecomesLatestVerifiedData() public {
        bytes32[] memory proof = new bytes32[](0);
        Content memory a = _content(1);
        a.book = ps.leaf(T, DAY, "loan-A", "record-A");
        a.bookCount = 1;
        _publish(a);
        _confirm(0);
        assertTrue(ps.verifyLoan(T, DAY, "loan-A", "record-A", proof));

        Content memory b = _content(2);
        b.book = ps.leaf(T, DAY, "loan-B", "record-B");
        b.bookCount = 1;
        _publish(b);
        assertEq(ps.seal(T, DAY).confirmedBy, address(0));
        assertTrue(ps.verifyLoan(T, DAY, "loan-B", "record-B", proof));
        assertFalse(ps.verifyLoan(T, DAY, "loan-A", "record-A", proof));
        assertTrue(ps.verifyLoanAt(T, DAY, 0, "loan-A", "record-A", proof));
    }

    /// F4: a confirmation by a rotated (e.g. compromised) key stays and cannot be redone.
    function test_Finding_RotationCannotReplaceConfirmation() public {
        _publish(_content(1));
        _confirm(0);
        address next = makeAddr("newInst");
        vm.prank(owner);
        ps.setTenant(T, pub, next);
        vm.prank(next);
        vm.expectRevert(abi.encodeWithSelector(IPortfolioSeal.AlreadyConfirmed.selector, T, DAY, uint32(0)));
        ps.confirm(T, DAY, 0, _hashOf(_content(1)));
        assertEq(ps.seal(T, DAY).confirmedBy, inst);
    }

    /// F5: one root can hold two conflicting records for the same salt, and both verify.
    function test_Finding_ConflictingRecordsBothVerify() public {
        bytes32[] memory l = new bytes32[](2);
        l[0] = ps.leaf(T, DAY, "salt", "record-A");
        l[1] = ps.leaf(T, DAY, "salt", "record-B");
        (bytes32 root, bytes32[] memory p0) = Tree.build(l, 0);
        (, bytes32[] memory p1) = Tree.build(l, 1);
        Content memory c = _content(1);
        c.book = root;
        c.bookCount = 1; // counts are not checked against the tree either
        _publish(c);
        assertTrue(ps.verifyLoan(T, DAY, "salt", "record-A", p0));
        assertTrue(ps.verifyLoan(T, DAY, "salt", "record-B", p1));
    }

    /// F6: a day far in the future can be sealed today.
    function test_Finding_FutureDayAccepted() public {
        _publishAs(pub, T, 29991231, _content(1));
        assertEq(ps.sealCount(T, 29991231), 1);
    }

    function test_Confirm_UnconfirmedCorrectionReplacesVerifiedData() public {
    bytes32 saltA = keccak256("loan-A");
    bytes32 recordA = keccak256("record-A");

    // Publish the original record.
    Content memory a = _content(1);
    a.book = ps.leaf(T, DAY, saltA, recordA);
    a.bookCount = 1;

    _publish(a);

    // Institution confirms original publication.
    _confirm(0);

    bytes32[] memory proof = new bytes32[](0);

    assertTrue(
        ps.verifyLoan(T, DAY, saltA, recordA, proof),
        "Original record should verify"
    );

    // Publish a correction, but DO NOT confirm it.
    bytes32 saltB = keccak256("loan-B");
    bytes32 recordB = keccak256("record-B");

    Content memory b = _content(2);
    b.book = ps.leaf(T, DAY, saltB, recordB);
    b.bookCount = 1;

    _publish(b);

    // Latest seal is now unconfirmed.
    assertEq(
        ps.seal(T, DAY).confirmedBy,
        address(0),
        "Correction should remain unconfirmed"
    );

    // Latest verification accepts the unconfirmed correction.
    assertTrue(
        ps.verifyLoan(T, DAY, saltB, recordB, proof),
        "Unconfirmed correction is accepted"
    );

    // Original record is no longer accepted by latest verification.
    assertFalse(
        ps.verifyLoan(T, DAY, saltA, recordA, proof),
        "Original record should no longer be latest"
    );

    // Historical verification still accepts the original record.
    assertTrue(
        ps.verifyLoanAt(T, DAY, 0, saltA, recordA, proof),
        "Historical original record should remain valid"
    );
}

function test_Publish_StaleRetryRestoresOldData() public {
    Content memory original = _content(1);
    Content memory correction = _content(2);

    // First publication: A
    _publish(original);

    assertEq(
        ps.seal(T, DAY).bookRoot,
        original.book
    );

    // Correction: B
    _publish(correction);

    assertEq(
        ps.seal(T, DAY).bookRoot,
        correction.book
    );

    // Stale retry: A again
    _publish(original);

    // Old data has become the latest publication.
    assertEq(
        ps.seal(T, DAY).bookRoot,
        original.book,
        "Stale retry restored old data"
    );

    assertEq(
        ps.sealCount(T, DAY),
        3,
        "All three publications should exist"
    );

    // The latest sequence should be 2.
    assertEq(
        ps.seal(T, DAY).seq,
        2
    );
}




function test_Admin_OldPublisherLosesAccessAfterRotation() public {
    address newPublisher = makeAddr("newPublisher");

    // Only the owner can rotate the publisher.
    vm.prank(owner);
    ps.setTenant(T, newPublisher, inst);

    // Previous publisher must no longer be authorized.
    vm.prank(pub);
    vm.expectRevert(
        abi.encodeWithSelector(
            IPortfolioSeal.NotPublisher.selector,
            T
        )
    );
    ps.publish(
        T,
        DAY,
        _content(1).book,
        _content(1).receipts,
        _content(1).figures,
        _content(1).code,
        10,
        2
    );

    // New publisher can publish successfully.
    _publishAs(newPublisher, T, DAY, _content(1));

    assertEq(ps.sealCount(T, DAY), 1);
}



function test_Admin_OldOwnerCannotConfigureTenantAfterTransfer() public {
    address newOwner = makeAddr("newOwner");
    bytes32 anotherTenant = keccak256("anotherTenant");

    vm.prank(owner);
    ps.transferOwnership(newOwner);

    vm.prank(newOwner);
    ps.acceptOwnership();

    vm.prank(owner);
    vm.expectRevert(
        abi.encodeWithSelector(
            Ownable.OwnableUnauthorizedAccount.selector,
            owner
        )
    );
    ps.setTenant(anotherTenant, pub, inst);
}

function test_Admin_PublisherCannotConfigureTenant() public {
    bytes32 anotherTenant = keccak256("anotherTenant");

    vm.prank(pub);
    vm.expectRevert(
        abi.encodeWithSelector(
            Ownable.OwnableUnauthorizedAccount.selector,
            pub
        )
    );
    ps.setTenant(anotherTenant, pub, inst);
}

function test_Admin_InstitutionCannotConfigureTenant() public {
    bytes32 anotherTenant = keccak256("anotherTenant");

    vm.prank(inst);
    vm.expectRevert(
        abi.encodeWithSelector(
            Ownable.OwnableUnauthorizedAccount.selector,
            inst
        )
    );
    ps.setTenant(anotherTenant, pub, inst);
}


}

// =====================================================================================
// Stateless fuzz tests
// =====================================================================================
/// forge-config: default.fuzz.runs = 2000
contract PortfolioSealFuzzTest is Base {
    /// @dev Independent table-based oracle for the calendar check.
    function _oracle(uint32 day) internal pure returns (bool) {
        uint256 y = day / 10000;
        uint256 m = (day % 10000) / 100;
        uint256 d = day % 100;
        if (y < 2000 || y >= 3000 || m == 0 || m >= 13 || d == 0) return false;
        uint8[12] memory len = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
        uint256 max = len[m - 1];
        bool leap = y % 400 == 0 || (y % 4 == 0 && y % 100 != 0);
        if (m == 2 && leap) max = 29;
        return d <= max;
    }

    function _checkDay(uint32 day) internal {
        Content memory c = _content(1);
        vm.prank(pub);
        try ps.publish(T, day, c.book, c.receipts, c.figures, c.code, c.bookCount, c.receiptCount) {
            assertTrue(_oracle(day), "accepted invalid day");
        } catch (bytes memory err) {
            assertFalse(_oracle(day), "rejected valid day");
            assertEq(err, abi.encodeWithSelector(IPortfolioSeal.BadDay.selector, day));
        }
    }

    function testFuzz_Day_Raw(uint32 day) public {
        _checkDay(day);
    }

    function testFuzz_Day_Structured(uint256 y, uint256 m, uint256 d) public {
        y = bound(y, 1999, 3000);
        m = bound(m, 0, 13);
        d = bound(d, 0, 32);
        _checkDay(uint32(y * 10000 + m * 100 + d));
    }

    function testFuzz_Publish_AnyInput(Content memory c) public {
        bytes4 want;
        if (c.book == 0 || c.bookCount == 0) want = IPortfolioSeal.EmptyBook.selector;
        else if ((c.receipts == 0) != (c.receiptCount == 0)) want = IPortfolioSeal.BadReceipts.selector;
        else if (c.figures == 0 || c.code == 0) want = IPortfolioSeal.ZeroValue.selector;

        if (want != 0) {
            vm.expectRevert(want);
            _publish(c);
        } else {
            _publish(c);
            assertEq(ps.sealHash(T, DAY, 0), _hashOf(c));
        }
    }

    function testFuzz_Publish_OnlyPublisher(address who) public {
        vm.assume(who != pub);
        vm.expectRevert(abi.encodeWithSelector(IPortfolioSeal.NotPublisher.selector, T));
        _publishAs(who, T, DAY, _content(1));
    }

    function testFuzz_SetTenant_OnlyOwner(address who, bytes32 t, address p, address i) public {
        vm.assume(who != owner);
        vm.prank(who);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, who));
        ps.setTenant(t, p, i);
    }

    function testFuzz_Confirm_OnlyInstitution(address who) public {
        vm.assume(who != inst);
        _publish(_content(1));
        vm.prank(who);
        vm.expectRevert(abi.encodeWithSelector(IPortfolioSeal.NotInstitution.selector, T));
        ps.confirm(T, DAY, 0, _hashOf(_content(1)));
    }

    function testFuzz_Confirm_WrongHash(bytes32 h) public {
        _publish(_content(1));
        vm.assume(h != _hashOf(_content(1)));
        vm.prank(inst);
        vm.expectRevert(abi.encodeWithSelector(IPortfolioSeal.WrongSealHash.selector, T, DAY, uint32(0)));
        ps.confirm(T, DAY, 0, h);
    }

    function testFuzz_Confirm_WrongSeq(uint32 seq) public {
        _publish(_content(1));
        vm.assume(seq != 0);
        vm.prank(inst);
        vm.expectRevert(abi.encodeWithSelector(IPortfolioSeal.NotLatestSeal.selector, T, DAY, uint32(0)));
        ps.confirm(T, DAY, seq, _hashOf(_content(1)));
    }

    function testFuzz_SealAt_OutOfRange(uint32 seq) public {
        _publish(_content(1));
        vm.assume(seq != 0);
        vm.expectRevert(abi.encodeWithSelector(IPortfolioSeal.NoSeal.selector, T, DAY));
        ps.sealAt(T, DAY, seq);
        assertFalse(ps.verifyLoanAt(T, DAY, seq, "s", "r", new bytes32[](0)));
        assertFalse(ps.verifyReceiptAt(T, DAY, seq, "s", "r", new bytes32[](0)));
    }

    function _leaves(bytes32 seed, uint256 n) internal view returns (bytes32[] memory l) {
        l = new bytes32[](n);
        for (uint256 i; i < n; ++i) {
            l[i] = ps.leaf(T, DAY, keccak256(abi.encode(seed, "a", i)), keccak256(abi.encode(seed, "b", i)));
        }
    }

    function testFuzz_Merkle_Loan(bytes32 seed, uint256 n, uint256 idx, bytes32 noise) public {
        n = bound(n, 1, 64);
        idx = bound(idx, 0, n - 1);
        (bytes32 root, bytes32[] memory p) = Tree.build(_leaves(seed, n), idx);
        Content memory c = _content(1);
        c.book = root;
        _publish(c);

        bytes32 a = keccak256(abi.encode(seed, "a", idx));
        bytes32 b = keccak256(abi.encode(seed, "b", idx));
        assertTrue(ps.verifyLoan(T, DAY, a, b, p));
        assertTrue(ps.verifyLoanAt(T, DAY, 0, a, b, p));

        vm.assume(noise != 0);
        assertFalse(ps.verifyLoan(T, DAY, a ^ noise, b, p));
        assertFalse(ps.verifyLoan(T, DAY, a, b ^ noise, p));
        assertFalse(ps.verifyLoan(T ^ noise, DAY, a, b, p));
        assertFalse(ps.verifyLoan(T, DAY + 1, a, b, p));
        if (p.length != 0) {
            p[0] ^= noise;
            assertFalse(ps.verifyLoan(T, DAY, a, b, p));
        }
    }

    function testFuzz_Merkle_Receipt(bytes32 seed, uint256 n, uint256 idx) public {
        n = bound(n, 1, 64);
        idx = bound(idx, 0, n - 1);
        (bytes32 root, bytes32[] memory p) = Tree.build(_leaves(seed, n), idx);
        Content memory c = _content(1);
        c.receipts = root;
        _publish(c);

        bytes32 a = keccak256(abi.encode(seed, "a", idx));
        bytes32 b = keccak256(abi.encode(seed, "b", idx));
        assertTrue(ps.verifyReceipt(T, DAY, a, b, p));
        assertTrue(ps.verifyReceiptAt(T, DAY, 0, a, b, p));
        assertFalse(ps.verifyLoan(T, DAY, a, b, p)); // not in the book root
    }

    function testFuzz_OldProofSurvivesCorrection(bytes32 salt, bytes32 rec) public {
        Content memory c = _content(1);
        c.book = ps.leaf(T, DAY, salt, rec);
        _publish(c);
        _publish(_content(2));
        bytes32[] memory p = new bytes32[](0);
        assertFalse(ps.verifyLoan(T, DAY, salt, rec, p));
        assertTrue(ps.verifyLoanAt(T, DAY, 0, salt, rec, p));
        assertFalse(ps.verifyLoanAt(T, DAY, 1, salt, rec, p));
    }
}

// =====================================================================================
// Invariant handler
// =====================================================================================
contract Handler is Test {
    PortfolioSeal internal immutable ps;
    address public immutable owner;

    struct Ghost {
        bytes32 hash;
        uint256 variant;
        uint64 publishedAt;
        address confirmedBy;
        uint64 confirmedAt;
    }

    mapping(bytes32 => mapping(uint32 => Ghost[])) internal _ghost;
    mapping(bytes32 => address) public ghostPublisher;
    mapping(bytes32 => address) public ghostInstitution;

    uint256 public violations;
    uint256 public published;
    uint256 public confirmed;
    uint256 internal nowTs = 1_800_000_000;

    constructor(PortfolioSeal ps_, address owner_) {
        ps = ps_;
        owner = owner_;
    }

    // ---- domain (small on purpose, so that calls collide) ----

    function tenantAt(uint256 i) public pure returns (bytes32) {
        return keccak256(abi.encode("tenant", i % 3));
    }

    function dayAt(uint256 i) public pure returns (uint32) {
        uint32[4] memory d = [uint32(20240229), 20261222, 20261231, 29991231];
        return d[i % 4];
    }

    function actorAt(uint256 i) public pure returns (address) {
        return address(uint160(0xA000 + (i % 5)));
    }

    function ghostCount(bytes32 t, uint32 d) external view returns (uint256) {
        return _ghost[t][d].length;
    }

    function ghostAt(bytes32 t, uint32 d, uint256 i) external view returns (Ghost memory) {
        return _ghost[t][d][i];
    }

    /// @dev Single-leaf book: root == leaf, so the empty proof verifies.
    function contentOf(bytes32 t, uint32 d, uint256 v) public view returns (Base.Content memory c) {
        c.book = ps.leaf(t, d, bytes32(v), bytes32(v));
        c.figures = keccak256(abi.encode("fig", v));
        c.code = keccak256(abi.encode("code", v));
        c.bookCount = 1;
        if (v != 0) {
            c.receipts = ps.leaf(t, d, bytes32(v + 100), bytes32(v));
            c.receiptCount = 1;
        }
    }

    function _hashOf(Base.Content memory c) internal pure returns (bytes32) {
        return keccak256(abi.encode(c.book, c.receipts, c.figures, c.code, c.bookCount, c.receiptCount));
    }

    function _send(address who, bytes32 t, uint32 d, Base.Content memory c) internal returns (bool, bytes memory) {
        bytes memory data = abi.encodeCall(
            ps.publish, (t, d, c.book, c.receipts, c.figures, c.code, c.bookCount, c.receiptCount)
        );
        vm.prank(who);
        return address(ps).call(data);
    }

    function _check(bool ok) internal {
        if (!ok) violations++;
    }

    // ---- actions ----

    function warp(uint256 dt) external {
        nowTs += bound(dt, 1, 3 days);
        vm.warp(nowTs);
    }

    function setTenant(uint256 ti, uint256 pi, uint256 ii, bool noInst) external {
        vm.warp(nowTs);
        bytes32 t = tenantAt(ti);
        address p = actorAt(pi);
        address i = noInst ? address(0) : actorAt(ii);
        vm.prank(owner);
        ps.setTenant(t, p, i);
        ghostPublisher[t] = p;
        ghostInstitution[t] = i;
    }

    function publish(uint256 ti, uint256 di, uint256 vi) external {
        vm.warp(nowTs);
        _publish(tenantAt(ti), dayAt(di), vi % 3);
    }

    function _publish(bytes32 t, uint32 d, uint256 v) internal {
        address p = ghostPublisher[t];
        if (p == address(0)) return;
        uint256 n = _ghost[t][d].length;
        bool dup = n != 0 && _ghost[t][d][n - 1].variant == v;
        Base.Content memory c = contentOf(t, d, v);

        (bool ok, bytes memory ret) = _send(p, t, d, c);
        if (ok) {
            _check(!dup && abi.decode(ret, (uint32)) == n);
            _ghost[t][d].push(Ghost(_hashOf(c), v, uint64(nowTs), address(0), 0));
            published++;
        } else {
            _check(dup && bytes4(ret) == IPortfolioSeal.AlreadySealed.selector);
        }
    }

    function confirm(uint256 ti, uint256 di) external {
        vm.warp(nowTs);
        bytes32 t = tenantAt(ti);
        uint32 d = dayAt(di);
        address who = ghostInstitution[t];
        uint256 n = _ghost[t][d].length;
        if (who == address(0) || n == 0) return;
        Ghost storage g = _ghost[t][d][n - 1];
        bool already = g.confirmedBy != address(0);

        vm.prank(who);
        try ps.confirm(t, d, uint32(n - 1), g.hash) {
            _check(!already);
            g.confirmedBy = who;
            g.confirmedAt = uint64(nowTs);
            confirmed++;
        } catch (bytes memory err) {
            _check(already && bytes4(err) == IPortfolioSeal.AlreadyConfirmed.selector);
        }
    }

    /// @dev Stale sequence or wrong hash from the real institution must always fail.
    function badConfirm(uint256 ti, uint256 di, uint32 seq, bytes32 h) external {
        vm.warp(nowTs);
        bytes32 t = tenantAt(ti);
        uint32 d = dayAt(di);
        address who = ghostInstitution[t];
        uint256 n = _ghost[t][d].length;
        if (who == address(0) || n == 0) return;
        if (seq == n - 1 && h == _ghost[t][d][n - 1].hash) return;
        vm.prank(who);
        try ps.confirm(t, d, seq, h) {
            violations++;
        } catch {}
    }

    function intruder(address who, uint256 ti, uint256 di, uint256 vi) external {
        vm.warp(nowTs);
        bytes32 t = tenantAt(ti);
        uint32 d = dayAt(di);
        Base.Content memory c = contentOf(t, d, vi % 3);

        if (who != ghostPublisher[t]) {
            (bool ok,) = _send(who, t, d, c);
            _check(!ok);
        }
        if (who != ghostInstitution[t]) {
            vm.prank(who);
            try ps.confirm(t, d, 0, c.book) {
                violations++;
            } catch {}
        }
        if (who != owner) {
            vm.prank(who);
            try ps.setTenant(t, who, who) {
                violations++;
            } catch {}
        }
    }
}

// =====================================================================================
// Invariants
// =====================================================================================
/// forge-config: default.invariant.runs = 256
/// forge-config: default.invariant.depth = 100
/// forge-config: default.invariant.fail-on-revert = true
contract PortfolioSealInvariantTest is Test {
    PortfolioSeal internal ps;
    Handler internal h;
    address internal owner = makeAddr("owner");

    function setUp() public {
        vm.warp(1_800_000_000);
        ps = new PortfolioSeal(owner);
        h = new Handler(ps, owner);
        for (uint256 i; i < 3; ++i) {
            h.setTenant(i, i, i + 1, false);
        }
        targetContract(address(h));
    }

    /// Every call had exactly the expected outcome (auth, dedup, confirm rules).
    function invariant_NoUnexpectedOutcome() public view {
        assertEq(h.violations(), 0);
    }

    /// Append-only: history matches the ghost model field by field, and seq == index.
    function invariant_HistoryIsImmutable() public view {
        for (uint256 i; i < 3; ++i) {
            for (uint256 j; j < 4; ++j) {
                _checkDay(h.tenantAt(i), h.dayAt(j));
            }
        }
    }

    function _checkDay(bytes32 t, uint32 d) internal view {
        uint256 n = ps.sealCount(t, d);
        assertEq(n, h.ghostCount(t, d), "count");
        bytes32 prev;
        uint64 prevTs;
        for (uint256 k; k < n; ++k) {
            IPortfolioSeal.Seal memory s = ps.sealAt(t, d, uint32(k));
            Handler.Ghost memory g = h.ghostAt(t, d, k);
            assertEq(s.seq, k, "seq");
            assertEq(ps.sealHash(t, d, uint32(k)), g.hash, "content");
            assertEq(s.publishedAt, g.publishedAt, "publishedAt");
            assertEq(s.confirmedBy, g.confirmedBy, "confirmedBy");
            assertEq(s.confirmedAt, g.confirmedAt, "confirmedAt");
            assertTrue(g.hash != prev, "identical neighbours");
            assertGe(s.publishedAt, prevTs, "time order");
            assertEq(s.confirmedBy == address(0), s.confirmedAt == 0, "confirm pair");
            if (s.confirmedAt != 0) assertGe(s.confirmedAt, s.publishedAt, "confirm time");
            assertTrue(s.bookRoot != 0 && s.bookCount != 0, "empty book");
            assertEq(s.receiptsRoot == 0, s.receiptCount == 0, "receipts");
            assertTrue(
                ps.verifyLoanAt(t, d, uint32(k), bytes32(g.variant), bytes32(g.variant), new bytes32[](0)),
                "old proof broke"
            );
            prev = g.hash;
            prevTs = s.publishedAt;
        }
        if (n != 0) {
            assertEq(keccak256(abi.encode(ps.seal(t, d))), keccak256(abi.encode(ps.sealAt(t, d, uint32(n - 1)))));
            uint256 v = h.ghostAt(t, d, n - 1).variant;
            assertTrue(ps.verifyLoan(t, d, bytes32(v), bytes32(v), new bytes32[](0)), "latest proof");
        }
    }

    function invariant_KeysAndOwner() public view {
        assertEq(ps.owner(), owner);
        for (uint256 i; i < 3; ++i) {
            bytes32 t = h.tenantAt(i);
            assertEq(ps.publisherOf(t), h.ghostPublisher(t));
            assertEq(ps.institutionOf(t), h.ghostInstitution(t));
        }
    }

    /// The contract has no payable entry point.
    function invariant_HoldsNoEther() public view {
        assertEq(address(ps).balance, 0);
    }
}
