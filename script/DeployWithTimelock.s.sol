// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import { Script, console2 } from "forge-std/Script.sol";
import { WrappedBDX } from "../src/WrappedBDX.sol";
import { ERC1967Proxy } from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import { TimelockController } from "@openzeppelin/contracts/governance/TimelockController.sol";

/// Production deploy (Phase G.2): the wBDX `admin` is an OpenZeppelin `TimelockController`,
/// never an EOA and never a committee signer. The timelock's **proposer** is the governance
/// multisig (a Safe, passed as `PROPOSER`); executors are open (address(0)) so anyone can
/// execute an operation once its delay has elapsed — the delay, not the executor, is the
/// safety property. This makes every admin action (pause, addSigner/removeSigner, setCaps
/// with the bond-before-caps guard, UUPS upgrade) subject to a public, timelocked review
/// window (S8/S11).
///
///   MIN_DELAY, PROPOSER (governance multisig), GUARDIAN (guardian multisig), INITIAL_SIGNER,
///   WINDOW_MINT_CAP, PER_TX_MAX, BOND_BACKING_CAP_LIMIT, EPOCH_SECONDS, ROTATE_TIMELOCK
///   (all via env)
///
/// The guardian is set in `initialize`, so pause and rotation veto work from the first
/// block, and it is granted the timelock's CANCELLER_ROLE. Every admin action, including
/// the ones that move mint authority without a rotation (`addSigner`,
/// `breakGlassSetSigner`, an upgrade), then waits MIN_DELAY in public with the guardian
/// able to cancel it, the same protection a rotation gets from its challenge window and
/// `vetoRotation`. Without that, only the proposer multisig could cancel, so a
/// compromised multisig could not be stopped by anyone.
///
/// MIN_DELAY is the window anyone has to notice a malicious operation and the guardian to
/// cancel it, so it is refused below MIN_DELAY_FLOOR (2 days). A test network may go lower
/// with ALLOW_SHORT_MIN_DELAY=true.
///
/// After deploying, schedule the redemption configuration through the timelock before the
/// bridge goes live.
contract DeployWithTimelock is Script {
    uint256 public constant MIN_DELAY_FLOOR = 2 days;
    /// This script deploys the production (mainnet) timelock + admin wiring; it targets
    /// BSC mainnet only, with no override, unlike the testnet scripts' EXPECTED_CHAIN_ID.
    uint256 public constant BSC_MAINNET = 56;

    struct Params {
        uint256 minDelay;
        address proposer; // governance multisig
        address guardian; // guardian multisig: a different key from the proposer
        address initialSigner;
        uint256 windowMintCap;
        uint256 perTxMax;
        uint256 bondBackingCapLimit;
        uint256 epochSeconds;
        uint256 rotateTimelock;
    }

    error MinDelayTooShort(uint256 minDelay, uint256 floor);
    error GuardianIsProposer();
    error DeployerKeptTimelockAdmin();
    error WrongChain(uint256 chainId, uint256 expected);

    /// Refuse a MIN_DELAY below the floor unless a test network says it may go lower.
    function checkMinDelay(uint256 minDelay, bool allowShort) public pure {
        if (minDelay < MIN_DELAY_FLOOR && !allowShort) {
            revert MinDelayTooShort(minDelay, MIN_DELAY_FLOOR);
        }
    }

    function run() external {
        if (block.chainid != BSC_MAINNET) revert WrongChain(block.chainid, BSC_MAINNET);
        Params memory p = Params({
            minDelay: vm.envUint("MIN_DELAY"),
            proposer: vm.envAddress("PROPOSER"),
            guardian: vm.envAddress("GUARDIAN"),
            initialSigner: vm.envAddress("INITIAL_SIGNER"),
            windowMintCap: vm.envUint("WINDOW_MINT_CAP"),
            perTxMax: vm.envUint("PER_TX_MAX"),
            bondBackingCapLimit: vm.envUint("BOND_BACKING_CAP_LIMIT"),
            epochSeconds: vm.envUint("EPOCH_SECONDS"),
            rotateTimelock: vm.envUint("ROTATE_TIMELOCK")
        });
        checkMinDelay(p.minDelay, vm.envOr("ALLOW_SHORT_MIN_DELAY", false));

        vm.startBroadcast();
        (, address deployer,) = vm.readCallers();
        (TimelockController timelock, WrappedBDX impl, ERC1967Proxy proxy) = deploy(p, deployer);
        vm.stopBroadcast();

        console2.log("TimelockController :", address(timelock));
        console2.log("WrappedBDX impl    :", address(impl));
        console2.log("WrappedBDX proxy   :", address(proxy));
    }

    /// The deployment itself, callable from a test. `deployer` is the account making these
    /// calls: it is the timelock's admin only for as long as it takes to grant the guardian
    /// the canceller role, and renounces it before returning.
    function deploy(Params memory p, address deployer)
        public
        returns (TimelockController timelock, WrappedBDX impl, ERC1967Proxy proxy)
    {
        if (p.guardian == p.proposer) revert GuardianIsProposer();

        // Timelock: the multisig proposes; execution is permissionless (address(0)).
        address[] memory proposers = new address[](1);
        proposers[0] = p.proposer;
        address[] memory executors = new address[](1);
        executors[0] = address(0); // open executor: anyone may execute after the delay
        timelock = new TimelockController(p.minDelay, proposers, executors, deployer);
        // The guardian may cancel any scheduled operation. Then the deployer gives up the
        // admin role, leaving the timelock administered only by itself: no lingering key.
        timelock.grantRole(timelock.CANCELLER_ROLE(), p.guardian);
        timelock.renounceRole(timelock.DEFAULT_ADMIN_ROLE(), deployer);
        if (timelock.hasRole(timelock.DEFAULT_ADMIN_ROLE(), deployer)) {
            revert DeployerKeptTimelockAdmin();
        }

        impl = new WrappedBDX();
        bytes memory init = abi.encodeCall(
            WrappedBDX.initialize,
            (
                address(timelock), // admin = the timelock
                p.initialSigner,
                p.windowMintCap,
                p.perTxMax,
                p.bondBackingCapLimit,
                p.epochSeconds,
                p.rotateTimelock,
                p.guardian
            )
        );
        proxy = new ERC1967Proxy(address(impl), init);
    }
}
