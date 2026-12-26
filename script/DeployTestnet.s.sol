// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import { Script, console2 } from "forge-std/Script.sol";
import { WrappedBDX } from "../src/WrappedBDX.sol";
import { ERC1967Proxy } from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

/// The wBDX deploy for the public Beldex testnet's chain, BSC testnet (97). Use it through
/// script/deploy-testnet.sh, which computes the proxy address first (`plan`), runs this, and
/// prints the pins.
///
/// Beldex pins the proxy address in its source (cryptonote_config.h, BridgeChain::
/// wbdx_contract), so the proxy is deployed at an address computed in advance: the
/// implementation at the deployer's next nonce, the proxy at the one after. Pass that
/// address as EXPECTED_PROXY and the script refuses to send anything if the deployer's
/// nonce has moved since, instead of deploying where no pin points.
///
/// One broadcast, nothing left half-configured:
///   1. the implementation, then the proxy, initialized with the deployer as admin;
///   2. setMinRedeemAmount, configureBeldexNetwork(1), configureRedemptionFee and
///      setStandbyTakeoverDelay (redemption is refused until the network and fee are set);
///   3. transferAdmin(ADMIN) when ADMIN is not the deployer: ADMIN then calls acceptAdmin.
/// Then every role and setting is read back from the chain (`check`) and the run fails on
/// any difference. `check` can be run again later against the deployed proxy.
///
/// Env (no defaults: these are decision 6, and a guessed value would be deployed for good):
///   INITIAL_SIGNER          Pevm address of the first attested committee key
///   GUARDIAN                pause and rotation veto; a separate key from the admin and deployer
///   ADMIN                   final admin (a multisig); the deployer if it is the deployer
///   WINDOW_MINT_CAP PER_TX_MAX BOND_BACKING_CAP_LIMIT EPOCH_SECONDS ROTATE_TIMELOCK
///   TAKEOVER_DELAY REDEMPTION_FEE MIN_REDEEM_AMOUNT
///   EXPECTED_PROXY          the address `plan` printed (required)
///   EXPECTED_CHAIN_ID       97 unless set (a local anvil started with --chain-id 97 works)
///
/// The mainnet deploy (chain 56) is DeployWithTimelock.s.sol, with a TimelockController as
/// admin. Deploy.s.sol is for local chains only.
contract DeployTestnet is Script {
    uint8 public constant BELDEX_TESTNET = 1;
    uint256 public constant BSC_TESTNET = 97;
    /// keccak256("eip1967.proxy.implementation") - 1
    bytes32 internal constant IMPLEMENTATION_SLOT =
        0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    struct Params {
        address admin;
        address guardian;
        address initialSigner;
        uint256 windowMintCap;
        uint256 perTxMax;
        uint256 bondBackingCapLimit;
        uint256 epochSeconds;
        uint256 rotateTimelock;
        uint256 takeoverDelay;
        uint256 redemptionFee;
        uint256 minRedeemAmount;
    }

    error WrongChain(uint256 chainId, uint256 expected);
    error ProxyAddressMoved(address expected, address wouldDeployAt);
    error GuardianNotSeparate();
    error SignerNotSeparate();
    error Mismatch(string what);

    function params() public view returns (Params memory p) {
        p = Params({
            admin: vm.envAddress("ADMIN"),
            guardian: vm.envAddress("GUARDIAN"),
            initialSigner: vm.envAddress("INITIAL_SIGNER"),
            windowMintCap: vm.envUint("WINDOW_MINT_CAP"),
            perTxMax: vm.envUint("PER_TX_MAX"),
            bondBackingCapLimit: vm.envUint("BOND_BACKING_CAP_LIMIT"),
            epochSeconds: vm.envUint("EPOCH_SECONDS"),
            rotateTimelock: vm.envUint("ROTATE_TIMELOCK"),
            takeoverDelay: vm.envUint("TAKEOVER_DELAY"),
            redemptionFee: vm.envUint("REDEMPTION_FEE"),
            minRedeemAmount: vm.envUint("MIN_REDEEM_AMOUNT")
        });
    }

    /// Where the deployer's next two creations land: the implementation, then the proxy.
    function predict(address deployer, uint64 nonce)
        public
        pure
        returns (address impl, address proxy)
    {
        impl = vm.computeCreateAddress(deployer, nonce);
        proxy = vm.computeCreateAddress(deployer, nonce + 1);
    }

    function run() external {
        Params memory p = params();
        uint256 expectedChain = vm.envOr("EXPECTED_CHAIN_ID", BSC_TESTNET);
        if (block.chainid != expectedChain) revert WrongChain(block.chainid, expectedChain);
        address expectedProxy = vm.envAddress("EXPECTED_PROXY");

        vm.startBroadcast();
        (, address deployer,) = vm.readCallers();
        (, address predicted) = predict(deployer, vm.getNonce(deployer));
        if (predicted != expectedProxy) revert ProxyAddressMoved(expectedProxy, predicted);
        (WrappedBDX impl, ERC1967Proxy proxy) = deploy(p, deployer);
        vm.stopBroadcast();

        check(address(proxy), address(impl), deployer, p);

        console2.log("WrappedBDX proxy   :", address(proxy));
        console2.log("WrappedBDX impl    :", address(impl));
        console2.log("impl code hash     :", vm.toString(address(impl).codehash));
        console2.log("deployer (admin)   :", deployer);
        if (p.admin != deployer) {
            console2.log("pending admin      :", p.admin, "(must call acceptAdmin)");
        }
        console2.log("all checks passed");
    }

    /// The deployment itself, callable from a test. `deployer` is the account sending these
    /// calls; it is the admin until ADMIN accepts.
    function deploy(Params memory p, address deployer)
        public
        returns (WrappedBDX impl, ERC1967Proxy proxy)
    {
        // The contract refuses some of these too; refusing before the first transaction means
        // a bad setting never leaves a deployed but unusable proxy behind.
        if (p.guardian == deployer || p.guardian == p.admin || p.guardian == p.initialSigner) {
            revert GuardianNotSeparate();
        }
        if (p.initialSigner == deployer || p.initialSigner == p.admin) revert SignerNotSeparate();

        impl = new WrappedBDX();
        bytes memory init = abi.encodeCall(
            WrappedBDX.initialize,
            (
                deployer,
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
        WrappedBDX w = WrappedBDX(address(proxy));
        w.setMinRedeemAmount(p.minRedeemAmount);
        w.configureBeldexNetwork(BELDEX_TESTNET);
        w.configureRedemptionFee(p.redemptionFee);
        w.setStandbyTakeoverDelay(p.takeoverDelay);
        if (p.admin != deployer) w.transferAdmin(p.admin);
    }

    /// Read every role and setting back from the chain; revert naming the first difference.
    function check(address proxy, address impl, address deployer, Params memory p) public view {
        WrappedBDX w = WrappedBDX(proxy);
        _eq(
            address(uint160(uint256(vm.load(proxy, IMPLEMENTATION_SLOT)))),
            impl,
            "implementation slot"
        );
        if (impl.code.length == 0) revert Mismatch("implementation has no code");

        // Roles. The admin is the deployer with ADMIN nominated, or ADMIN once it has accepted.
        bool nominated = w.admin() == deployer
            && w.pendingAdmin() == (p.admin == deployer ? address(0) : p.admin);
        bool accepted = w.admin() == p.admin && w.pendingAdmin() == address(0);
        if (!nominated && !accepted) revert Mismatch("admin / pendingAdmin");
        _eq(w.guardian(), p.guardian, "guardian");
        _eq(w.currentSigner(), p.initialSigner, "currentSigner");
        _eq(w.pendingSigner(), address(0), "pendingSigner");
        _eq(w.standbySigner(), address(0), "standbySigner");
        if (w.isSigner(p.initialSigner) || w.isSigner(deployer) || w.isSigner(p.admin)) {
            revert Mismatch("break-glass signer set is not empty");
        }
        if (w.keyEpoch() != 1) revert Mismatch("keyEpoch");
        // Separation: no key holds two powers.
        if (p.guardian == deployer || p.guardian == p.admin || p.guardian == p.initialSigner) {
            revert GuardianNotSeparate();
        }
        if (p.initialSigner == deployer || p.initialSigner == p.admin) revert SignerNotSeparate();

        // Settings.
        _eq(w.windowMintCap(), p.windowMintCap, "windowMintCap");
        _eq(w.perTxMax(), p.perTxMax, "perTxMax");
        _eq(w.bondBackingCapLimit(), p.bondBackingCapLimit, "bondBackingCapLimit");
        _eq(w.epochSeconds(), p.epochSeconds, "epochSeconds");
        _eq(w.rotateTimelock(), p.rotateTimelock, "rotateTimelock");
        _eq(w.standbyTakeoverDelayOrDefault(), p.takeoverDelay, "standbyTakeoverDelay");
        if (!w.beldexNetworkConfigured() || w.beldexNetwork() != BELDEX_TESTNET) {
            revert Mismatch("beldexNetwork");
        }
        _eq(w.redemptionFee(), p.redemptionFee, "redemptionFee");
        _eq(w.minRedeemAmount(), p.minRedeemAmount, "minRedeemAmount");

        // A fresh contract: nothing minted, not paused, no rotation or takeover running.
        if (w.paused()) revert Mismatch("paused");
        _eq(w.totalSupply(), 0, "totalSupply");
        _eq(w.pendingActivateAt(), 0, "pendingActivateAt");
        _eq(w.takeoverStartedAt(), 0, "takeoverStartedAt");
        _eq(w.rotationNonce(), 0, "rotationNonce");
    }

    /// Check an already deployed proxy again, e.g. after ADMIN accepted: the same env, plus
    /// DEPLOYER (the account that deployed it).
    ///   forge script script/DeployTestnet.s.sol --rpc-url $RPC --sig 'verify(address)' <proxy>
    function verify(address proxy) external view {
        uint256 expectedChain = vm.envOr("EXPECTED_CHAIN_ID", BSC_TESTNET);
        if (block.chainid != expectedChain) revert WrongChain(block.chainid, expectedChain);
        address impl = address(uint160(uint256(vm.load(proxy, IMPLEMENTATION_SLOT))));
        check(proxy, impl, vm.envAddress("DEPLOYER"), params());
        console2.log("all checks passed for", proxy);
        console2.log("impl code hash     :", vm.toString(impl.codehash));
    }

    function _eq(address got, address want, string memory what) internal pure {
        if (got != want) revert Mismatch(what);
    }

    function _eq(uint256 got, uint256 want, string memory what) internal pure {
        if (got != want) revert Mismatch(what);
    }
}
