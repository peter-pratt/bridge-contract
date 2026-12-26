// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import { Test } from "forge-std/Test.sol";
import { WrappedBDX } from "../src/WrappedBDX.sol";
import { DeployTestnet } from "../script/DeployTestnet.s.sol";
import { ERC1967Proxy } from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

/// G3-2: the BSC testnet deploy, run as the script runs it. The proxy lands where it was
/// computed in advance (Beldex pins that address), every setting the bridge needs is in place
/// in the same run, and the read-back check catches any difference.
contract DeployTestnetTest is Test {
    DeployTestnet internal script;
    address internal multisig = address(0x6115);
    address internal guardian = address(0x6A4D);
    address internal committee = address(0xC0FFEE);
    uint256 internal constant COIN = 1e9;

    function _params() internal view returns (DeployTestnet.Params memory) {
        return DeployTestnet.Params({
            admin: multisig,
            guardian: guardian,
            initialSigner: committee,
            windowMintCap: 10_000 * COIN,
            perTxMax: 1_000 * COIN,
            bondBackingCapLimit: 100_000 * COIN,
            epochSeconds: 1 days,
            rotateTimelock: 600,
            takeoverDelay: 1 hours,
            redemptionFee: COIN / 10,
            minRedeemAmount: COIN / 1000
        });
    }

    function setUp() public {
        script = new DeployTestnet();
    }

    function _deploy(DeployTestnet.Params memory p) internal returns (WrappedBDX, address impl) {
        (WrappedBDX i, ERC1967Proxy proxy) = script.deploy(p, address(script));
        return (WrappedBDX(address(proxy)), address(i));
    }

    function test_TheProxyLandsWhereItWasComputed() public {
        (address impl, address proxy) =
            script.predict(address(script), vm.getNonce(address(script)));
        (WrappedBDX w, address i) = _deploy(_params());
        assertEq(address(w), proxy, "the pinned proxy address");
        assertEq(i, impl);
    }

    function test_EverySettingIsInPlaceAndChecked() public {
        DeployTestnet.Params memory p = _params();
        (WrappedBDX w, address impl) = _deploy(p);
        script.check(address(w), impl, address(script), p);

        // Redemption opens only with the network and fee set; both are.
        assertTrue(w.beldexNetworkConfigured());
        assertEq(w.beldexNetwork(), 1, "Beldex testnet");
        assertEq(w.redemptionFee(), p.redemptionFee);
        assertEq(w.minRedeemAmount(), p.minRedeemAmount);
        assertEq(w.standbyTakeoverDelayOrDefault(), p.takeoverDelay);
        assertEq(w.rotateTimelock(), p.rotateTimelock);
        assertEq(w.guardian(), guardian);
        assertEq(w.currentSigner(), committee);
        assertEq(w.keyEpoch(), 1);

        // The multisig is nominated; until it accepts, the deployer is the admin.
        assertEq(w.admin(), address(script));
        assertEq(w.pendingAdmin(), multisig);
    }

    function test_TheCheckStillPassesOnceTheMultisigAccepts() public {
        DeployTestnet.Params memory p = _params();
        (WrappedBDX w, address impl) = _deploy(p);
        vm.prank(multisig);
        w.acceptAdmin();
        assertEq(w.admin(), multisig);
        script.check(address(w), impl, address(script), p);
    }

    function test_TheDeployerMayStayAdmin() public {
        DeployTestnet.Params memory p = _params();
        p.admin = address(script);
        (WrappedBDX w, address impl) = _deploy(p);
        assertEq(w.pendingAdmin(), address(0));
        script.check(address(w), impl, address(script), p);
    }

    function test_TheCheckNamesADifference() public {
        DeployTestnet.Params memory p = _params();
        (WrappedBDX w, address impl) = _deploy(p);

        p.perTxMax = 2_000 * COIN;
        vm.expectRevert(abi.encodeWithSelector(DeployTestnet.Mismatch.selector, "perTxMax"));
        script.check(address(w), impl, address(script), p);

        p = _params();
        p.guardian = address(0xBAD);
        vm.expectRevert(abi.encodeWithSelector(DeployTestnet.Mismatch.selector, "guardian"));
        script.check(address(w), impl, address(script), p);

        p = _params();
        vm.expectRevert(
            abi.encodeWithSelector(DeployTestnet.Mismatch.selector, "implementation slot")
        );
        script.check(address(w), address(0x1234), address(script), p);

        // A later pause shows up too.
        vm.prank(guardian);
        w.pause();
        vm.expectRevert(abi.encodeWithSelector(DeployTestnet.Mismatch.selector, "paused"));
        script.check(address(w), impl, address(script), _params());
    }

    function test_NoKeyHoldsTwoPowers() public {
        DeployTestnet.Params memory p = _params();
        uint64 nonceBefore = vm.getNonce(address(script));

        p.guardian = address(script); // the deployer
        vm.expectRevert(DeployTestnet.GuardianNotSeparate.selector);
        script.deploy(p, address(script));

        p = _params();
        p.guardian = multisig; // the admin
        vm.expectRevert(DeployTestnet.GuardianNotSeparate.selector);
        script.deploy(p, address(script));

        p = _params();
        p.guardian = committee; // the mint key
        vm.expectRevert(DeployTestnet.GuardianNotSeparate.selector);
        script.deploy(p, address(script));

        p = _params();
        p.initialSigner = multisig; // the admin could mint
        vm.expectRevert(DeployTestnet.SignerNotSeparate.selector);
        script.deploy(p, address(script));

        // Refused before the first creation, so the precomputed proxy address still holds.
        assertEq(vm.getNonce(address(script)), nonceBefore);
    }
}
