// SPDX-License-Identifier: MIT
pragma solidity 0.8.27;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {PortfolioSeal} from "../src/attest/PortfolioSeal.sol";
import {IPortfolioSeal} from "../src/attest/IPortfolioSeal.sol";
import {Base, Tree} from "./PortfolioSeal.t.sol";

/// @dev A contract the owner is tricked into calling. Fails if auth ever used tx.origin.
contract PhishingAttacker {
    function attack(PortfolioSeal ps, bytes32 t) external {
        ps.setTenant(t, address(this), address(this));
    }
}

contract PortfolioSealSecurityTest is Base {
    bytes32 internal constant T2 = keccak256("tenant-b");

    function _expectNotOwner(address who) internal {
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, who));
    }

    // ---------------- ownership ----------------

    function testFuzz_Own_StrangerCannotTransfer(address who, address to) public {
        vm.assume(who != owner);
        _expectNotOwner(who);
        vm.prank(who);
        ps.transferOwnership(to);
        assertEq(ps.owner(), owner);
        assertEq(ps.pendingOwner(), address(0));
    }

    function testFuzz_Own_OnlyPendingOwnerCanAccept(address who) public {
        address next = makeAddr("next");
        vm.assume(who != next);
        vm.prank(owner);
        ps.transferOwnership(next);
        _expectNotOwner(who);
        vm.prank(who);
        ps.acceptOwnership();
        assertEq(ps.owner(), owner);
    }

    function test_Own_PendingOwnerHasNoPowerYet() public {
        address next = makeAddr("next");
        vm.prank(owner);
        ps.transferOwnership(next);
        _expectNotOwner(next);
        vm.prank(next);
        ps.setTenant(T, next, next);
    }

    function test_Own_CancelledOrReplacedTransferCannotBeAccepted() public {
        address first = makeAddr("first");
        address second = makeAddr("second");
        vm.startPrank(owner);
        ps.transferOwnership(first);
        ps.transferOwnership(second); // replaces first
        vm.stopPrank();
        _expectNotOwner(first);
        vm.prank(first);
        ps.acceptOwnership();

        vm.prank(owner);
        ps.transferOwnership(address(0)); // cancels
        _expectNotOwner(second);
        vm.prank(second);
        ps.acceptOwnership();
        assertEq(ps.owner(), owner);
    }

    function testFuzz_Own_NobodyCanRenounce(address who) public {
        vm.prank(who);
        vm.expectRevert(PortfolioSeal.RenounceDisabled.selector);
        ps.renounceOwnership();
        assertEq(ps.owner(), owner);
    }

    function test_Own_PhishedOwnerCannotBeUsed() public {
        PhishingAttacker bad = new PhishingAttacker();
        _expectNotOwner(address(bad));
        vm.prank(owner, owner); // msg.sender and tx.origin
        bad.attack(ps, T);
        assertEq(ps.publisherOf(T), pub);
    }

    function test_Own_TransferKeepsTenantsAndSeals() public {
        _publish(_content(1));
        address next = makeAddr("next");
        vm.prank(owner);
        ps.transferOwnership(next);
        vm.prank(next);
        ps.acceptOwnership();
        assertEq(ps.publisherOf(T), pub);
        assertEq(ps.institutionOf(T), inst);
        assertEq(ps.sealHash(T, DAY, 0), _hashOf(_content(1)));
    }

    function test_Own_OwnerHasNoDirectWriteRole() public {
        vm.expectRevert(abi.encodeWithSelector(IPortfolioSeal.NotPublisher.selector, T));
        _publishAs(owner, T, DAY, _content(1));
        _publish(_content(1));
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(IPortfolioSeal.NotInstitution.selector, T));
        ps.confirm(T, DAY, 0, _hashOf(_content(1)));
    }

    // ---------------- key rotation ----------------

    function test_Key_OldKeysLoseAccessImmediately() public {
        _publish(_content(1));
        address newPub = makeAddr("newPub");
        address newInst = makeAddr("newInst");
        vm.prank(owner);
        ps.setTenant(T, newPub, newInst);

        vm.expectRevert(abi.encodeWithSelector(IPortfolioSeal.NotPublisher.selector, T));
        _publish(_content(2));
        vm.prank(inst);
        vm.expectRevert(abi.encodeWithSelector(IPortfolioSeal.NotInstitution.selector, T));
        ps.confirm(T, DAY, 0, _hashOf(_content(1)));

        assertEq(_publishAs(newPub, T, DAY, _content(2)), 1);
    }

    // ---------------- tenant isolation and replay ----------------

    function test_Iso_PublisherCannotWriteOtherTenant() public {
        address pub2 = makeAddr("pub2");
        vm.prank(owner);
        ps.setTenant(T2, pub2, address(0));
        vm.expectRevert(abi.encodeWithSelector(IPortfolioSeal.NotPublisher.selector, T2));
        _publishAs(pub, T2, DAY, _content(1));
        _publishAs(pub2, T2, DAY, _content(1));
        assertEq(ps.sealCount(T, DAY), 0);
    }

    function test_Replay_ProofDoesNotCarryToOtherDayOrTenant() public {
        vm.prank(owner);
        ps.setTenant(T2, pub, inst);
        Content memory c = _content(1);
        c.book = ps.leaf(T, DAY, "salt", "rec");
        _publish(c);
        _publishAs(pub, T, DAY + 1, c); // same root copied elsewhere
        _publishAs(pub, T2, DAY, c);
        bytes32[] memory p = new bytes32[](0);
        assertTrue(ps.verifyLoan(T, DAY, "salt", "rec", p));
        assertFalse(ps.verifyLoan(T, DAY + 1, "salt", "rec", p));
        assertFalse(ps.verifyLoan(T2, DAY, "salt", "rec", p));
    }

    // ---------------- proof forgery ----------------

    function test_Merkle_ForgeryAttemptsFail() public {
        bytes32[] memory l = new bytes32[](4);
        for (uint256 i; i < 4; ++i) {
            l[i] = ps.leaf(T, DAY, bytes32(i), bytes32(i));
        }
        (bytes32 root, bytes32[] memory p) = Tree.build(l, 0);
        Content memory c = _content(1);
        c.book = root;
        _publish(c);

        // internal node passed off as a leaf (second preimage)
        bytes32[] memory up = new bytes32[](1);
        up[0] = p[1];
        (bytes32 a, bytes32 b) = l[0] < l[1] ? (l[0], l[1]) : (l[1], l[0]);
        assertFalse(ps.verifyLoan(T, DAY, a, b, up));

        // truncated and extended proofs
        bytes32[] memory short = new bytes32[](1);
        short[0] = p[0];
        assertFalse(ps.verifyLoan(T, DAY, 0, 0, short));
        bytes32[] memory long = new bytes32[](3);
        (long[0], long[1], long[2]) = (p[0], p[1], root);
        assertFalse(ps.verifyLoan(T, DAY, 0, 0, long));
    }

    // ---------------- ether and unknown calls ----------------

    function test_Eth_AndUnknownSelectorsRejected() public {
        vm.deal(address(this), 3 ether);
        (bool ok,) = address(ps).call{value: 1 ether}("");
        assertFalse(ok);
        (ok,) = address(ps).call{value: 1 ether}(abi.encodeCall(ps.publisherOf, (T)));
        assertFalse(ok);
        (ok,) = address(ps).call(abi.encodeWithSignature("upgradeTo(address)", address(this)));
        assertFalse(ok);
        assertEq(address(ps).balance, 0);
    }

    // ---------------- gas growth (denial of service) ----------------

    function test_Gas_PublishDoesNotGrowWithHistory() public {
        _publish(_content(1));
        _publish(_content(2));
        uint256 g = gasleft();
        _publish(_content(3));
        uint256 early = g - gasleft();
        for (uint256 i = 4; i < 200; ++i) {
            _publish(_content(i));
        }
        g = gasleft();
        _publish(_content(200));
        assertApproxEqRel(g - gasleft(), early, 0.1e18);
    }
}