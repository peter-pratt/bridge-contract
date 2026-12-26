// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import { Test } from "forge-std/Test.sol";
import { DeployTestnetGovernance } from "../script/DeployTestnetGovernance.s.sol";
import { DeployTestnet } from "../script/DeployTestnet.s.sol";
import { WrappedBDX } from "../src/WrappedBDX.sol";
import { TimelockController } from "@openzeppelin/contracts/governance/TimelockController.sol";
import { ERC1967Proxy } from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

/// A minimal stand-in for a Safe: just enough of the interface for _looksLikeSafe to probe.
contract MockSafe {
    uint256 private immutable _threshold;
    address[] private _owners;

    constructor(uint256 threshold, address[] memory owners_) {
        _threshold = threshold;
        for (uint256 i = 0; i < owners_.length; i++) {
            _owners.push(owners_[i]);
        }
    }

    function getThreshold() external view returns (uint256) {
        return _threshold;
    }

    function getOwners() external view returns (address[] memory) {
        return _owners;
    }
}

/// Has code, but doesn't implement getThreshold()/getOwners() at all.
contract PlainContract { }

contract DeployTestnetGovernanceTest is Test {
    DeployTestnetGovernance internal script;
    address internal deployer;

    function setUp() public {
        script = new DeployTestnetGovernance();
        // Not called under vm.startBroadcast() here, so internal calls inside deploy()
        // (new TimelockController, grantRole, renounceRole) are sent by the script
        // contract itself -- the same convention test/DeployTestnet.t.sol uses.
        deployer = address(script);
    }

    function _safeParams(uint256 minDelay)
        internal
        returns (DeployTestnetGovernance.Params memory)
    {
        address[] memory owners = new address[](3);
        owners[0] = address(0xA1);
        owners[1] = address(0xA2);
        owners[2] = address(0xA3);
        MockSafe proposer = new MockSafe(2, owners);

        address[] memory guardianOwners = new address[](3);
        guardianOwners[0] = address(0xB1);
        guardianOwners[1] = address(0xB2);
        guardianOwners[2] = address(0xB3);
        MockSafe guardian = new MockSafe(2, guardianOwners);

        return DeployTestnetGovernance.Params({
            minDelay: minDelay, proposer: address(proposer), guardian: address(guardian)
        });
    }

    function test_RefusesWrongChainId() public {
        vm.chainId(56);
        vm.expectRevert(abi.encodeWithSelector(DeployTestnetGovernance.WrongChain.selector, 56, 97));
        script.run();
    }

    function test_RefusesShortMinDelayByDefault() public {
        vm.expectRevert(
            abi.encodeWithSelector(
                DeployTestnetGovernance.MinDelayTooShort.selector, 1 hours, script.MIN_DELAY_FLOOR()
            )
        );
        script.checkMinDelay(1 hours, false);
    }

    function test_AllowsShortMinDelayWhenFlagged() public view {
        script.checkMinDelay(1 hours, true);
    }

    function test_RefusesGuardianAsProposer() public {
        DeployTestnetGovernance.Params memory p = _safeParams(2 days);
        p.guardian = p.proposer;
        vm.expectRevert(DeployTestnetGovernance.GuardianIsProposer.selector);
        script.deploy(p, deployer);
    }

    function test_RefusesEoaProposer() public {
        DeployTestnetGovernance.Params memory p = _safeParams(2 days);
        address eoaProposer = address(0xEE01);
        p.proposer = eoaProposer;
        vm.expectRevert(
            abi.encodeWithSelector(
                DeployTestnetGovernance.ProposerIsNotAContract.selector, eoaProposer
            )
        );
        script.deploy(p, deployer);
    }

    function test_RefusesEoaGuardian() public {
        DeployTestnetGovernance.Params memory p = _safeParams(2 days);
        address eoaGuardian = address(0xEE02);
        p.guardian = eoaGuardian;
        vm.expectRevert(
            abi.encodeWithSelector(
                DeployTestnetGovernance.GuardianIsNotAContract.selector, eoaGuardian
            )
        );
        script.deploy(p, deployer);
    }

    function test_RefusesNonSafeContract() public {
        DeployTestnetGovernance.Params memory p = _safeParams(2 days);
        address notASafe = address(new PlainContract());
        p.proposer = notASafe;
        vm.expectRevert(
            abi.encodeWithSelector(DeployTestnetGovernance.ProposerIsNotASafe.selector, notASafe)
        );
        script.deploy(p, deployer);
    }

    function test_RefusesZeroThresholdSafe() public {
        DeployTestnetGovernance.Params memory p = _safeParams(2 days);
        address[] memory owners = new address[](1);
        owners[0] = address(0xC1);
        address zeroThresholdSafe = address(new MockSafe(0, owners));
        p.proposer = zeroThresholdSafe;
        vm.expectRevert(
            abi.encodeWithSelector(
                DeployTestnetGovernance.ProposerIsNotASafe.selector, zeroThresholdSafe
            )
        );
        script.deploy(p, deployer);
    }

    function test_DeploysAndAssignsRolesCorrectly() public {
        DeployTestnetGovernance.Params memory p = _safeParams(2 days);
        TimelockController timelock = script.deploy(p, deployer);

        script.assertGovernance(timelock, p, deployer);

        assertTrue(timelock.hasRole(timelock.PROPOSER_ROLE(), p.proposer));
        assertTrue(timelock.hasRole(timelock.CANCELLER_ROLE(), p.guardian));
        assertTrue(timelock.hasRole(timelock.EXECUTOR_ROLE(), address(0)));
        assertFalse(timelock.hasRole(timelock.DEFAULT_ADMIN_ROLE(), deployer));
        assertTrue(timelock.hasRole(timelock.DEFAULT_ADMIN_ROLE(), address(timelock)));
        assertEq(timelock.getMinDelay(), 2 days);
    }

    /// The property the whole script exists for: once admin-sensitive actions go through
    /// the timelock, the guardian -- not just the proposer -- can stop one before it executes.
    function test_GuardianCanCancelAScheduledOperation() public {
        DeployTestnetGovernance.Params memory p = _safeParams(2 days);
        TimelockController timelock = script.deploy(p, deployer);

        address target = address(0xBEEF);
        bytes memory data = "";
        bytes32 salt = bytes32(uint256(1));
        bytes32 id = timelock.hashOperation(target, 0, data, bytes32(0), salt);

        vm.prank(p.proposer);
        timelock.schedule(target, 0, data, bytes32(0), salt, p.minDelay);
        assertTrue(timelock.isOperationPending(id));

        vm.prank(p.guardian);
        timelock.cancel(id);
        assertFalse(timelock.isOperationPending(id));
    }

    /// A stranger -- not the proposer Safe, not the guardian -- holds neither role and must
    /// not be able to schedule an admin operation through the timelock.
    function test_StrangerCannotScheduleAnOperation() public {
        DeployTestnetGovernance.Params memory p = _safeParams(2 days);
        TimelockController timelock = script.deploy(p, deployer);

        address stranger = address(0xBADD);
        bytes32 proposerRole = timelock.PROPOSER_ROLE(); // read before arming the prank below
        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(
                bytes4(keccak256("AccessControlUnauthorizedAccount(address,bytes32)")),
                stranger,
                proposerRole
            )
        );
        timelock.schedule(address(0xBEEF), 0, "", bytes32(0), bytes32(uint256(3)), p.minDelay);
    }

    /// Proves the integration claim: DeployTestnet.s.sol needs no changes at all to accept
    /// this timelock as ADMIN -- its existing transferAdmin/acceptAdmin two-step already
    /// covers it, and DeployTestnet.check() (unmodified) passes both before and after the
    /// timelock accepts.
    function test_TimelockCanBecomeDeployTestnetAdminWithNoScriptChanges() public {
        DeployTestnetGovernance.Params memory gp = _safeParams(2 days);
        TimelockController timelock = script.deploy(gp, deployer);

        (DeployTestnet deployScript, DeployTestnet.Params memory p, address proxy, address impl) =
            _deployWrappedBDXWithTimelockAdmin(timelock, gp.guardian);
        address wbdxDeployer = address(deployScript);

        WrappedBDX w = WrappedBDX(proxy);
        assertEq(w.admin(), wbdxDeployer);
        assertEq(w.pendingAdmin(), address(timelock));

        _acceptAdminThroughTimelock(timelock, gp, proxy);

        deployScript.check(proxy, impl, wbdxDeployer, p); // accepted state
        assertEq(w.admin(), address(timelock));
        assertEq(w.pendingAdmin(), address(0));
    }

    function _deployWrappedBDXWithTimelockAdmin(TimelockController timelock, address guardian)
        internal
        returns (
            DeployTestnet deployScript,
            DeployTestnet.Params memory p,
            address proxy,
            address impl
        )
    {
        deployScript = new DeployTestnet();
        address wbdxDeployer = address(deployScript);
        p = DeployTestnet.Params({
            admin: address(timelock),
            guardian: guardian, // same guardian Safe, as documented
            initialSigner: address(0xD1),
            windowMintCap: 1_000e9,
            perTxMax: 100e9,
            bondBackingCapLimit: 10_000e9,
            epochSeconds: 1 days,
            rotateTimelock: 1 hours,
            takeoverDelay: 1 hours,
            redemptionFee: 10,
            minRedeemAmount: 1e9
        });

        (WrappedBDX implC, ERC1967Proxy proxyC) = deployScript.deploy(p, wbdxDeployer);
        impl = address(implC);
        proxy = address(proxyC);
        deployScript.check(proxy, impl, wbdxDeployer, p); // nominated state
    }

    /// The timelock accepts admin through its normal schedule -> wait -> execute path.
    function _acceptAdminThroughTimelock(
        TimelockController timelock,
        DeployTestnetGovernance.Params memory gp,
        address proxy
    ) internal {
        bytes memory acceptCall = abi.encodeCall(WrappedBDX(proxy).acceptAdmin, ());
        bytes32 salt = bytes32(uint256(2));
        bytes32 id = timelock.hashOperation(proxy, 0, acceptCall, bytes32(0), salt);

        vm.prank(gp.proposer);
        timelock.schedule(proxy, 0, acceptCall, bytes32(0), salt, gp.minDelay);

        vm.warp(block.timestamp + gp.minDelay);
        timelock.execute(proxy, 0, acceptCall, bytes32(0), salt);
        assertTrue(timelock.isOperationDone(id));
    }
}
