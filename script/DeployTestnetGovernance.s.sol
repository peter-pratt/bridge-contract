// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import { Script, console2 } from "forge-std/Script.sol";
import { TimelockController } from "@openzeppelin/contracts/governance/TimelockController.sol";

/// Optional governance pre-step for script/DeployTestnet.s.sol (G3-2): deploys a
/// TimelockController an operator may then pass as ADMIN to deploy-testnet.sh, so every
/// WrappedBDX admin action on BSC testnet gets the same public delay + guardian-cancel
/// protection DeployWithTimelock.s.sol gives the mainnet deploy. DeployTestnet.s.sol itself
/// is untouched by this: its ADMIN parameter already accepts any address via the existing
/// transferAdmin/acceptAdmin two-step, including a timelock's.
///
/// Optional, not forced: ADMIN may instead stay a plain Safe (or the deployer) with no
/// timelock at all, exactly as deploy-testnet.sh already supports. Trade-off: a timelock
/// means every admin action (addSigner, breakGlassSetSigner, an upgrade, even a later
/// transferAdmin) must wait MIN_DELAY in public, cancellable by GUARDIAN, before it takes
/// effect -- strong protection, but real latency for routine testnet operations. A plain
/// Safe ADMIN executes the moment its own threshold is met, with no public review window
/// beyond that. Pick per how closely this testnet deploy needs to rehearse mainnet's
/// governance model versus how much friction the team can take during testing.
///
/// GUARDIAN here must be the same address given as GUARDIAN to DeployTestnet.s.sol: that
/// one key then both pauses/vetoes directly (WrappedBDX.guardian) and cancels any scheduled
/// admin operation (this timelock's CANCELLER_ROLE) -- the same design DeployWithTimelock.s.sol
/// uses for the mainnet deploy.
///
/// Env:
///   PROPOSER              governance Safe that schedules admin operations
///   GUARDIAN               guardian Safe; must differ from PROPOSER, and must be the same
///                           value later given to DeployTestnet.s.sol's own GUARDIAN
///   MIN_DELAY               seconds; refused below 2 days unless ALLOW_SHORT_MIN_DELAY=true
///   ALLOW_SHORT_MIN_DELAY   optional, default false -- only for a test network
///   EXPECTED_CHAIN_ID       97 unless set, same convention as DeployTestnet.s.sol
///
///   forge script script/DeployTestnetGovernance.s.sol --rpc-url $RPC --broadcast --sig 'run()'
contract DeployTestnetGovernance is Script {
    uint256 public constant BSC_TESTNET = 97;
    uint256 public constant MIN_DELAY_FLOOR = 2 days;

    struct Params {
        uint256 minDelay;
        address proposer; // governance Safe
        address guardian; // guardian Safe: a different key from the proposer
    }

    error WrongChain(uint256 chainId, uint256 expected);
    error MinDelayTooShort(uint256 minDelay, uint256 floor);
    error GuardianIsProposer();
    error ProposerIsNotAContract(address proposer);
    error GuardianIsNotAContract(address guardian);
    error ProposerIsNotASafe(address proposer);
    error GuardianIsNotASafe(address guardian);
    error DeployerKeptTimelockAdmin();

    function params() public view returns (Params memory p) {
        p = Params({
            minDelay: vm.envUint("MIN_DELAY"),
            proposer: vm.envAddress("PROPOSER"),
            guardian: vm.envAddress("GUARDIAN")
        });
    }

    /// Refuse a MIN_DELAY below the floor unless a test network says it may go lower --
    /// same check, same floor, as DeployWithTimelock.s.sol's checkMinDelay.
    function checkMinDelay(uint256 minDelay, bool allowShort) public pure {
        if (minDelay < MIN_DELAY_FLOOR && !allowShort) {
            revert MinDelayTooShort(minDelay, MIN_DELAY_FLOOR);
        }
    }

    function run() external {
        uint256 expectedChain = vm.envOr("EXPECTED_CHAIN_ID", BSC_TESTNET);
        if (block.chainid != expectedChain) revert WrongChain(block.chainid, expectedChain);

        Params memory p = params();
        checkMinDelay(p.minDelay, vm.envOr("ALLOW_SHORT_MIN_DELAY", false));

        vm.startBroadcast();
        (, address deployer,) = vm.readCallers();
        TimelockController timelock = deploy(p, deployer);
        vm.stopBroadcast();

        assertGovernance(timelock, p, deployer);

        console2.log("TimelockController:", address(timelock));
        console2.log("Pass this address as ADMIN to script/deploy-testnet.sh");
    }

    /// Validates the configured governance, then deploys the timelock. Callable directly
    /// from a test, same convention as DeployTestnet.deploy().
    function deploy(Params memory p, address deployer)
        public
        returns (TimelockController timelock)
    {
        if (p.guardian == p.proposer) {
            revert GuardianIsProposer();
        }
        if (p.proposer.code.length == 0) revert ProposerIsNotAContract(p.proposer);
        if (p.guardian.code.length == 0) revert GuardianIsNotAContract(p.guardian);
        if (!_looksLikeSafe(p.proposer)) revert ProposerIsNotASafe(p.proposer);
        if (!_looksLikeSafe(p.guardian)) revert GuardianIsNotASafe(p.guardian);

        address[] memory proposers = new address[](1);
        proposers[0] = p.proposer;
        address[] memory executors = new address[](1);
        executors[0] = address(0); // open executor: anyone may execute after the delay

        timelock = new TimelockController(p.minDelay, proposers, executors, deployer);
        timelock.grantRole(timelock.CANCELLER_ROLE(), p.guardian);
        timelock.renounceRole(timelock.DEFAULT_ADMIN_ROLE(), deployer);
        if (timelock.hasRole(timelock.DEFAULT_ADMIN_ROLE(), deployer)) {
            revert DeployerKeptTimelockAdmin();
        }
    }

    /// Re-reads every role back from the chain; reverts naming the first difference.
    function assertGovernance(TimelockController timelock, Params memory p, address deployer)
        public
        view
    {
        require(timelock.hasRole(timelock.PROPOSER_ROLE(), p.proposer), "proposer role missing");
        require(
            !timelock.hasRole(timelock.PROPOSER_ROLE(), p.guardian),
            "guardian must not hold proposer role"
        );
        require(
            timelock.hasRole(timelock.CANCELLER_ROLE(), p.guardian),
            "guardian canceller role missing"
        );
        require(
            timelock.hasRole(timelock.EXECUTOR_ROLE(), address(0)), "open executor role missing"
        );
        require(
            timelock.hasRole(timelock.DEFAULT_ADMIN_ROLE(), address(timelock)),
            "timelock must administer itself"
        );
        require(
            !timelock.hasRole(timelock.DEFAULT_ADMIN_ROLE(), deployer),
            "deployer retained default admin role"
        );
        require(timelock.getMinDelay() == p.minDelay, "min delay mismatch");
    }

    /// Probes ISafeLike.getThreshold()/getOwners() and checks a sane quorum. A contract
    /// that doesn't implement this, reverts, or returns a nonsensical quorum fails cleanly
    /// via try/catch rather than reverting the whole deploy with a decode panic.
    function _looksLikeSafe(address account) internal view returns (bool) {
        try ISafeLike(account).getThreshold() returns (uint256 threshold) {
            if (threshold == 0) return false;
            try ISafeLike(account).getOwners() returns (address[] memory owners) {
                return owners.length >= threshold;
            } catch {
                return false;
            }
        } catch {
            return false;
        }
    }
}

interface ISafeLike {
    function getThreshold() external view returns (uint256);
    function getOwners() external view returns (address[] memory);
}
