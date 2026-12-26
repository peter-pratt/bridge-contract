// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import { Test } from "forge-std/Test.sol";
import { WrappedBDX } from "../src/WrappedBDX.sol";
import { DeployWithTimelock } from "../script/DeployWithTimelock.s.sol";
import { ERC1967Proxy } from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import { TimelockController } from "@openzeppelin/contracts/governance/TimelockController.sol";

/// The production deployment, run as the script runs it. The guardian holds pause and
/// rotation veto from the first block and can cancel any scheduled admin operation, so
/// moving mint authority outside a rotation (addSigner, breakGlassSetSigner, an upgrade)
/// gets the same public delay and veto a rotation gets from its challenge window.
contract DeployWithTimelockTest is Test {
    DeployWithTimelock internal script;
    TimelockController internal timelock;
    WrappedBDX internal w;

    address internal multisig = address(0x6115);
    address internal guardian = address(0x6A4D);
    address internal committee = address(0xC0FFEE);
    uint256 internal constant COIN = 1e9;
    uint256 internal constant MIN_DELAY = 2 days;

    function _params() internal view returns (DeployWithTimelock.Params memory) {
        return DeployWithTimelock.Params({
            minDelay: MIN_DELAY,
            proposer: multisig,
            guardian: guardian,
            initialSigner: committee,
            windowMintCap: 1_000_000 * COIN,
            perTxMax: 100_000 * COIN,
            bondBackingCapLimit: 2_000_000 * COIN,
            epochSeconds: 1 days,
            rotateTimelock: 2 days
        });
    }

    function setUp() public {
        script = new DeployWithTimelock();
        (TimelockController t,, ERC1967Proxy proxy) = script.deploy(_params(), address(script));
        timelock = t;
        w = WrappedBDX(address(proxy));
        vm.warp(10 days + 5);
    }

    function test_GuardianHoldsPauseAndVetoFromTheFirstBlock() public {
        assertEq(w.guardian(), guardian);
        assertEq(w.admin(), address(timelock));
        vm.prank(guardian);
        w.pause();
        assertTrue(w.paused());
    }

    function test_TheDeployerKeepsNoRoleOnTheTimelock() public view {
        assertFalse(timelock.hasRole(timelock.DEFAULT_ADMIN_ROLE(), address(script)));
        assertTrue(
            timelock.hasRole(timelock.DEFAULT_ADMIN_ROLE(), address(timelock)), "self-administered"
        );
        assertTrue(timelock.hasRole(timelock.CANCELLER_ROLE(), guardian));
        assertTrue(timelock.hasRole(timelock.PROPOSER_ROLE(), multisig));
        assertFalse(
            timelock.hasRole(timelock.PROPOSER_ROLE(), guardian), "the guardian cannot schedule"
        );
    }

    /// A compromised multisig schedules a new mint authority. The guardian cancels it
    /// inside the delay, and it can never be executed.
    function test_GuardianCancelsAScheduledAddSigner() public {
        address attacker = address(0xBAD);
        bytes memory data = abi.encodeCall(WrappedBDX.addSigner, (attacker));
        bytes32 id = timelock.hashOperation(address(w), 0, data, bytes32(0), bytes32(0));
        vm.prank(multisig);
        timelock.schedule(address(w), 0, data, bytes32(0), bytes32(0), MIN_DELAY);

        vm.prank(guardian);
        timelock.cancel(id);

        vm.warp(block.timestamp + MIN_DELAY);
        vm.expectRevert();
        timelock.execute(address(w), 0, data, bytes32(0), bytes32(0));
        assertFalse(w.isSigner(attacker));
    }

    /// The same for the other ways to move mint authority without a rotation.
    function test_GuardianCancelsBreakGlassAndUpgrade() public {
        bytes memory breakGlass =
            abi.encodeCall(WrappedBDX.breakGlassSetSigner, (address(0xBAD), 2));
        bytes memory upgrade = abi.encodeCall(w.upgradeToAndCall, (address(new WrappedBDX()), ""));
        bytes[] memory ops = new bytes[](2);
        ops[0] = breakGlass;
        ops[1] = upgrade;
        for (uint256 i = 0; i < ops.length; i++) {
            bytes32 salt = bytes32(i + 1);
            bytes32 id = timelock.hashOperation(address(w), 0, ops[i], bytes32(0), salt);
            vm.prank(multisig);
            timelock.schedule(address(w), 0, ops[i], bytes32(0), salt, MIN_DELAY);
            vm.prank(guardian);
            timelock.cancel(id);
            assertFalse(timelock.isOperation(id), "a cancelled operation is gone");
        }
        assertEq(w.currentSigner(), committee);
    }

    /// Only the guardian and the proposer may cancel; anyone else cannot.
    function test_AStrangerCannotCancel() public {
        bytes memory data = abi.encodeCall(WrappedBDX.pause, ());
        bytes32 id = timelock.hashOperation(address(w), 0, data, bytes32(0), bytes32(0));
        vm.prank(multisig);
        timelock.schedule(address(w), 0, data, bytes32(0), bytes32(0), MIN_DELAY);
        vm.prank(address(0xB0B));
        vm.expectRevert();
        timelock.cancel(id);
    }

    function test_MinDelayBelowTheFloorIsRefusedUnlessATestNetworkAllowsIt() public {
        uint256 floor = script.MIN_DELAY_FLOOR();
        vm.expectRevert(
            abi.encodeWithSelector(DeployWithTimelock.MinDelayTooShort.selector, 1 hours, floor)
        );
        script.checkMinDelay(1 hours, false);
        script.checkMinDelay(1 hours, true); // ALLOW_SHORT_MIN_DELAY=true on a test network
        script.checkMinDelay(2 days, false);
    }

    function test_TheGuardianMustNotBeTheProposer() public {
        DeployWithTimelock.Params memory p = _params();
        p.guardian = multisig;
        DeployWithTimelock s = new DeployWithTimelock();
        vm.expectRevert(DeployWithTimelock.GuardianIsProposer.selector);
        s.deploy(p, address(s));
    }

    // =================================================================================
    // S-3: this production script deploys only on BSC mainnet (56); every other chain
    // is refused by run() before any env var or deployment logic runs.
    // =================================================================================

    function _setRunEnv() internal {
        vm.setEnv("MIN_DELAY", vm.toString(MIN_DELAY));
        vm.setEnv("PROPOSER", vm.toString(multisig));
        vm.setEnv("GUARDIAN", vm.toString(guardian));
        vm.setEnv("INITIAL_SIGNER", vm.toString(committee));
        vm.setEnv("WINDOW_MINT_CAP", vm.toString(1_000_000 * COIN));
        vm.setEnv("PER_TX_MAX", vm.toString(100_000 * COIN));
        vm.setEnv("BOND_BACKING_CAP_LIMIT", vm.toString(2_000_000 * COIN));
        vm.setEnv("EPOCH_SECONDS", vm.toString(uint256(1 days)));
        vm.setEnv("ROTATE_TIMELOCK", vm.toString(uint256(2 days)));
    }

    function test_ChainId56_isAccepted() public {
        _setRunEnv();
        vm.chainId(56);
        DeployWithTimelock s = new DeployWithTimelock();
        s.run(); // does not revert: the chain gate passes and the full deploy completes
    }

    function test_ChainId97_isRejected() public {
        vm.chainId(97);
        DeployWithTimelock s = new DeployWithTimelock();
        vm.expectRevert(abi.encodeWithSelector(DeployWithTimelock.WrongChain.selector, 97, 56));
        s.run();
    }

    function test_ChainId31337_isRejected() public {
        vm.chainId(31337);
        DeployWithTimelock s = new DeployWithTimelock();
        vm.expectRevert(abi.encodeWithSelector(DeployWithTimelock.WrongChain.selector, 31337, 56));
        s.run();
    }

    function test_AnyOtherUnsupportedChainId_isRejected() public {
        vm.chainId(11155111); // Sepolia, arbitrary unsupported chain
        DeployWithTimelock s = new DeployWithTimelock();
        vm.expectRevert(
            abi.encodeWithSelector(DeployWithTimelock.WrongChain.selector, 11155111, 56)
        );
        s.run();
    }
}
