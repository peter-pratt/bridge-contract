// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import { Test } from "forge-std/Test.sol";
import { WrappedBDX } from "../src/WrappedBDX.sol";
import { ERC1967Proxy } from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {
    UUPSUpgradeable
} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

/// A trivial V2 to prove UUPS upgrades are admin-gated (adds one function).
contract WrappedBDXV2 is WrappedBDX {
    function version() external pure returns (uint256) {
        return 2;
    }
}

contract WrappedBDXTest is Test {
    WrappedBDX internal w;

    address internal admin = address(0xA11CE);
    address internal alice = address(0xB0B);
    address internal relayer = address(0xF00D);

    // Committee Pevm key (a normal secp256k1 key here; in production it is the
    // CGGMP21 group key's address). vm.sign lets us produce the committee signature.
    uint256 internal committeePk = 0xC0FFEE;
    address internal committee;

    uint256 internal constant COIN = 1e9; // 9 decimals
    uint256 internal constant WINDOW_CAP = 1_000_000 * COIN;
    uint256 internal constant PER_TX_MAX = 100_000 * COIN;
    uint256 internal constant BOND_LIMIT = 2_000_000 * COIN; // covers two full windows (§7-bis)
    uint256 internal constant EPOCH_SECONDS = 1 days;
    uint256 internal constant ROTATE_TIMELOCK = 2 days;
    uint256 internal constant REDEMPTION_FEE = 25_000_000; // 0.025 BDX

    // Beldex addresses over one key pair. MAINNET_STD is a real address from the beldex
    // repo's tests; the rest re-encode its keys under each network's prefixes.
    string internal constant MAINNET_STD =
        "bxda4NxJymoYHRNRh7FjmDCZ912cFsKH7QjJprjNRyXY5Wh2unz1aKq1PPnxKyQBMu5ForNfRkioDGNSi7mqwpnr1KYXQRHfK";
    string internal constant MAINNET_SUB =
        "8ALpqR18pLz2GCHiifYeXn4KPNFrUStKNeDG88YR9vhwikAFP6NWqN9ECZS5SgmQG8KsmwYPdDtjCf66Lfu8QYnG7riArTk";
    string internal constant MAINNET_INT =
        "4KDMWrAnqC62GCHiifYeXn4KPNFrUStKNeDG88YR9vhwikAFP6NWqN9ECZS5SgmQG8KsmwYPdDtjCf66Lfu8QYnGB35NLYUCx291tBDssG";
    string internal constant TESTNET_STD =
        "A14DzJ1ZWHg2GCHiifYeXn4KPNFrUStKNeDG88YR9vhwikAFP6NWqN9ECZS5SgmQG8KsmwYPdDtjCf66Lfu8QYnG7mgzt8m";
    string internal constant TESTNET_SUB =
        "Bg4x8NCVaxr2GCHiifYeXn4KPNFrUStKNeDG88YR9vhwikAFP6NWqN9ECZS5SgmQG8KsmwYPdDtjCf66Lfu8QYnG7musC1D";
    string internal constant TESTNET_INT =
        "AAku16q47ZC2GCHiifYeXn4KPNFrUStKNeDG88YR9vhwikAFP6NWqN9ECZS5SgmQG8KsmwYPdDtjCf66Lfu8QYnGB35NLYUCx291pdC5n9";
    string internal constant DEVNET_STD =
        "59iiatGFsXg2GCHiifYeXn4KPNFrUStKNeDG88YR9vhwikAFP6NWqN9ECZS5SgmQG8KsmwYPdDtjCf66Lfu8QYnG7mrXNR6";
    string internal constant DEVNET_SUB =
        "7A8nka6BAjt2GCHiifYeXn4KPNFrUStKNeDG88YR9vhwikAFP6NWqN9ECZS5SgmQG8KsmwYPdDtjCf66Lfu8QYnG7spZPzS";
    string internal constant DEVNET_INT =
        "5KRPbh5kUoC2GCHiifYeXn4KPNFrUStKNeDG88YR9vhwikAFP6NWqN9ECZS5SgmQG8KsmwYPdDtjCf66Lfu8QYnGB35NLYUCx291rgBZXZ";

    function setUp() public {
        committee = vm.addr(committeePk);
        WrappedBDX impl = new WrappedBDX();
        bytes memory init = abi.encodeCall(
            WrappedBDX.initialize,
            (
                admin,
                committee,
                WINDOW_CAP,
                PER_TX_MAX,
                BOND_LIMIT,
                EPOCH_SECONDS,
                ROTATE_TIMELOCK,
                address(0x9A4D)
            )
        );
        w = WrappedBDX(address(new ERC1967Proxy(address(impl), init)));
        uint8 mainnet = w.BELDEX_MAINNET();
        vm.startPrank(admin);
        w.configureBeldexNetwork(mainnet);
        w.configureRedemptionFee(REDEMPTION_FEE);
        vm.stopPrank();
        vm.warp(10 * EPOCH_SECONDS + 123); // land mid-window, deterministic
    }

    // ---- signing helpers -----------------------------------------------------------
    function _mintDigest(address to, uint256 amount, bytes32 txid) internal view returns (bytes32) {
        return keccak256(
            abi.encode(w.MINT_TAG(), block.chainid, address(w), to, amount, txid, uint32(0))
        );
    }

    function _sign(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v); // r‖s‖v, the 65-byte layout ECDSA.recover wants
    }

    function _mintSig(uint256 pk, address to, uint256 amount, bytes32 txid)
        internal
        view
        returns (bytes memory)
    {
        return _sign(pk, _mintDigest(to, amount, txid));
    }

    /// H-2: digest/signature for a specific gateway output of a Beldex tx.
    function _mintDigestAt(address to, uint256 amount, bytes32 txid, uint32 outIdx)
        internal
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(w.MINT_TAG(), block.chainid, address(w), to, amount, txid, outIdx)
        );
    }

    function _mintSigAt(uint256 pk, address to, uint256 amount, bytes32 txid, uint32 outIdx)
        internal
        view
        returns (bytes memory)
    {
        return _sign(pk, _mintDigestAt(to, amount, txid, outIdx));
    }

    function _rotateDigest(uint64 newEpoch, address newSigner) internal view returns (bytes32) {
        return keccak256(
            abi.encode(
                w.ROTATE_TAG(),
                block.chainid,
                address(w),
                newEpoch,
                newSigner,
                w.rotationNonce() + 1,
                type(uint256).max
            )
        );
    }

    function _activateDigest(uint64 pendingEpoch, address pendingSigner)
        internal
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(w.ACTIVATE_TAG(), block.chainid, address(w), pendingEpoch, pendingSigner)
        );
    }

    /// The incoming committee's proof-of-possession over the activation digest.
    function _activateSig(uint256 pendingPk, uint64 pendingEpoch, address pendingSigner)
        internal
        view
        returns (bytes memory)
    {
        return _sign(pendingPk, _activateDigest(pendingEpoch, pendingSigner));
    }

    // =================================================================================
    // Tag value: keccak256 of the domain string, byte-for-byte equal to the signer's
    // hardcoded `watch.rs::MINT_TAG`.
    // =================================================================================
    function test_MintTag_isKeccakOfDomainString() public view {
        assertEq(w.MINT_TAG(), keccak256("BELDEX_BRIDGE_MINT_V1"));
        assertEq(w.ROTATE_TAG(), keccak256("BELDEX_BRIDGE_ROTATE_V1"));
        // Cross-check against the exact 32 bytes the Rust signer hardcodes (watch.rs::MINT_TAG).
        assertEq(
            w.MINT_TAG(),
            bytes32(0x2add0af7a298cb197030ba893d16279820a53d9214b4d3131733a2486b3366d4)
        );
        assertEq(w.decimals(), 9);
    }

    // =================================================================================
    // Mint (H.2)
    // =================================================================================
    function test_Mint_validCommitteeSig_mintsOnce() public {
        bytes32 txid = keccak256("dep-1");
        uint256 amt = 1_000 * COIN;
        bytes memory sig = _mintSig(committeePk, alice, amt, txid);

        vm.prank(relayer); // permissionless relay
        w.mint(alice, amt, txid, 0, sig);

        assertEq(w.balanceOf(alice), amt);
        assertEq(w.windowMinted(), amt);
        // H-2: the replay guard is keyed on (beldexTxid, outputIndex), not the bare txid.
        assertTrue(w.processedDeposits(keccak256(abi.encode(txid, uint32(0)))));
        assertFalse(w.processedDeposits(txid), "raw txid is no longer the key");
    }

    /// H-2 REGRESSION: a Beldex tx may pay the gateway up to 15 times (consensus:
    /// GATEWAY_TX_MAX_OUTPUTS). Every output must mint independently.
    function test_Mint_everyOutputOfOneBeldexTxMintsIndependently() public {
        bytes32 txid = keccak256("one-tx-many-outputs");
        for (uint32 i = 0; i < 15; i++) {
            address who = address(uint160(0x5000 + i));
            uint256 amt = (i + 1) * COIN;
            bytes memory sig = _mintSigAt(committeePk, who, amt, txid, i);
            w.mint(who, amt, txid, i, sig);
            assertEq(w.balanceOf(who), amt, "each output mints");
        }
    }

    /// H-2: each output is still single-use. Replaying one output reverts, and it does
    /// not block the others.
    function test_Mint_perOutputReplayStillReverts() public {
        bytes32 txid = keccak256("per-output-replay");
        bytes memory s0 = _mintSigAt(committeePk, alice, 1 * COIN, txid, 0);
        w.mint(alice, 1 * COIN, txid, 0, s0);

        vm.expectRevert(WrappedBDX.Replay.selector);
        w.mint(alice, 1 * COIN, txid, 0, s0);

        // A different output of the same tx is unaffected.
        w.mint(alice, 2 * COIN, txid, 1, _mintSigAt(committeePk, alice, 2 * COIN, txid, 1));
        assertEq(w.balanceOf(alice), 3 * COIN);
    }

    /// H-2: outputIndex is bound into the digest — a signature for output 0 cannot be
    /// re-used to mint output 1.
    function test_Mint_signatureIsBoundToItsOutputIndex() public {
        bytes32 txid = keccak256("index-binding");
        bytes memory sigFor0 = _mintSigAt(committeePk, alice, 1 * COIN, txid, 0);
        vm.expectRevert(WrappedBDX.BadSigner.selector);
        w.mint(alice, 1 * COIN, txid, 1, sigFor0);
    }

    /// H-2 UPGRADE SAFETY: a deposit recorded under the pre-upgrade raw-txid key must
    /// stay closed, or the upgrade would re-open every historical deposit for a second
    /// mint. Simulated by writing the legacy key directly into storage.
    function test_Mint_legacyRawTxidKeyStillBlocks() public {
        bytes32 txid = keccak256("pre-upgrade-deposit");
        // slot 6 = processedDeposits; legacy entries were keyed on the raw txid.
        vm.store(address(w), keccak256(abi.encode(txid, uint256(6))), bytes32(uint256(1)));
        assertTrue(w.processedDeposits(txid), "legacy entry present");

        bytes memory sig = _mintSigAt(committeePk, alice, 1 * COIN, txid, 0);
        vm.expectRevert(WrappedBDX.Replay.selector);
        w.mint(alice, 1 * COIN, txid, 0, sig);
    }

    function test_Mint_replayReverts() public {
        bytes32 txid = keccak256("dep-replay");
        uint256 amt = 1_000 * COIN;
        bytes memory sig = _mintSig(committeePk, alice, amt, txid);
        w.mint(alice, amt, txid, 0, sig);

        vm.expectRevert(WrappedBDX.Replay.selector);
        w.mint(alice, amt, txid, 0, sig);
    }

    function test_Mint_nonSignerReverts() public {
        uint256 roguePk = 0xBADBAD;
        bytes32 txid = keccak256("dep-rogue");
        bytes memory sig = _mintSig(roguePk, alice, 1 * COIN, txid);
        vm.expectRevert(WrappedBDX.BadSigner.selector);
        w.mint(alice, 1 * COIN, txid, 0, sig);
    }

    function test_Mint_adminCannotMint() public {
        // The admin holds no committee key; a "mint" it could author is just a non-signer
        // signature. Prove the admin address cannot conjure a valid mint.
        uint256 adminPk = 0xA11CE; // arbitrary; not the committee key
        bytes32 txid = keccak256("dep-admin");
        bytes memory sig = _mintSig(adminPk, alice, 1 * COIN, txid);
        vm.prank(admin);
        vm.expectRevert(WrappedBDX.BadSigner.selector);
        w.mint(alice, 1 * COIN, txid, 0, sig);
    }

    function test_Mint_wrongChain_reverts() public {
        bytes32 txid = keccak256("dep-chain");
        uint256 amt = 1 * COIN;
        bytes memory sig = _mintSig(committeePk, alice, amt, txid); // signed under current chainid

        vm.chainId(block.chainid + 1); // domain separation: a different chain's digest differs
        vm.expectRevert(WrappedBDX.BadSigner.selector);
        w.mint(alice, amt, txid, 0, sig);
    }

    function test_Mint_wrongContract_reverts() public {
        // Deploy a second instance; a signature bound to `w` must not mint on `w2`.
        WrappedBDX impl = new WrappedBDX();
        bytes memory init = abi.encodeCall(
            WrappedBDX.initialize,
            (
                admin,
                committee,
                WINDOW_CAP,
                PER_TX_MAX,
                BOND_LIMIT,
                EPOCH_SECONDS,
                ROTATE_TIMELOCK,
                address(0x9A4D)
            )
        );
        WrappedBDX w2 = WrappedBDX(address(new ERC1967Proxy(address(impl), init)));

        bytes32 txid = keccak256("dep-addr");
        uint256 amt = 1 * COIN;
        bytes memory sigForW = _mintSig(committeePk, alice, amt, txid); // bound to address(w)

        vm.expectRevert(WrappedBDX.BadSigner.selector);
        w2.mint(alice, amt, txid, 0, sigForW);
    }

    function test_Mint_perTxCap_reverts() public {
        bytes32 txid = keccak256("dep-pertx");
        uint256 amt = PER_TX_MAX + 1;
        bytes memory sig = _mintSig(committeePk, alice, amt, txid);
        vm.expectRevert(WrappedBDX.PerTxCap.selector);
        w.mint(alice, amt, txid, 0, sig);
    }

    // =================================================================================
    // Fixed calendar window (§7-bis, β=1): cap holds within a window; resets on boundary;
    // no rolling-window 2× burst.
    // =================================================================================
    function test_Mint_windowCap_holdsThenResetsOnCalendarBoundary() public {
        // Fill the window to exactly the cap using perTxMax-sized mints.
        uint256 n = WINDOW_CAP / PER_TX_MAX; // 10
        for (uint256 i = 0; i < n; i++) {
            bytes32 txid = keccak256(abi.encode("fill", i));
            w.mint(alice, PER_TX_MAX, txid, 0, _mintSig(committeePk, alice, PER_TX_MAX, txid));
        }
        assertEq(w.windowMinted(), WINDOW_CAP);

        // One more in the SAME window exceeds the cap → revert (no rolling burst).
        bytes32 over = keccak256("over");
        // Sig computed BEFORE expectRevert: _mintSig staticcalls MINT_TAG() through
        // the proxy, and an inline call would consume the expectRevert.
        bytes memory overSig = _mintSig(committeePk, alice, 1 * COIN, over);
        vm.expectRevert(WrappedBDX.WindowCap.selector);
        w.mint(alice, 1 * COIN, over, 0, overSig);

        // A few seconds later — still the same calendar window — still capped.
        vm.warp(block.timestamp + 5);
        vm.expectRevert(WrappedBDX.WindowCap.selector);
        w.mint(alice, 1 * COIN, over, 0, overSig);

        // Cross the calendar boundary → the window resets; minting resumes.
        uint256 nextBoundary = (block.timestamp / EPOCH_SECONDS + 1) * EPOCH_SECONDS;
        vm.warp(nextBoundary);
        bytes32 fresh = keccak256("fresh-window");
        w.mint(alice, PER_TX_MAX, fresh, 0, _mintSig(committeePk, alice, PER_TX_MAX, fresh));
        assertEq(w.windowMinted(), PER_TX_MAX);
    }

    // =================================================================================
    // Redeem (H.3) — emits the exact event the E.2 watcher decodes.
    // =================================================================================
    event RedeemToNative(address indexed from, uint256 amount, bytes beldexAddress);
    event Rotated(address indexed newSigner, uint64 newKeyEpoch);
    event BreakGlassSignerSet(address indexed newSigner, uint64 newKeyEpoch);

    function test_Redeem_burnsAndEmits() public {
        bytes32 txid = keccak256("dep-redeem");
        uint256 amt = 5_000 * COIN;
        w.mint(alice, amt, txid, 0, _mintSig(committeePk, alice, amt, txid));

        string memory bdxAddr = MAINNET_STD;
        vm.expectEmit(true, false, false, true, address(w));
        emit RedeemToNative(alice, 2_000 * COIN, bytes(bdxAddr));
        vm.prank(alice);
        w.redeemToNative(2_000 * COIN, bdxAddr);

        assertEq(w.balanceOf(alice), amt - 2_000 * COIN);
        assertEq(w.totalSupply(), amt - 2_000 * COIN);
    }

    function test_Redeem_perTxMax_reverts() public {
        // A per-tx cap below the native release maximum, so it is the one that binds.
        uint256 cap = 10_000 * COIN;
        vm.prank(admin);
        w.setCaps(WINDOW_CAP, cap);
        // Fund alice past the cap with two cap-respecting mints (a single cap+1 mint is
        // itself rejected by the mint-side per-tx cap).
        bytes32 t1 = keccak256("dep-redeem2a");
        w.mint(alice, cap, t1, 0, _mintSig(committeePk, alice, cap, t1));
        bytes32 t2 = keccak256("dep-redeem2b");
        w.mint(alice, 2 * COIN, t2, 0, _mintSig(committeePk, alice, 2 * COIN, t2));
        vm.prank(alice);
        vm.expectRevert(WrappedBDX.PerTxCap.selector);
        w.redeemToNative(cap + 1, MAINNET_STD);
    }

    function test_Redeem_aboveTheNativeReleaseMaxRevertsWithoutBurning() public {
        // perTxMax (100,000 BDX) is above the native maximum, so the native bound binds.
        uint256 max = w.NATIVE_RELEASE_MAX();
        assertEq(max, 50_000 * COIN);
        bytes32 t1 = keccak256("dep-native-max");
        w.mint(alice, max + 1, t1, 0, _mintSig(committeePk, alice, max + 1, t1));

        vm.prank(alice);
        vm.expectRevert(WrappedBDX.AboveNativeReleaseMax.selector);
        w.redeemToNative(max + 1, MAINNET_STD);
        assertEq(w.balanceOf(alice), max + 1, "nothing burned");

        // Exactly the native maximum is a withdrawal consensus accepts.
        vm.prank(alice);
        w.redeemToNative(max, MAINNET_STD);
        assertEq(w.balanceOf(alice), 1);
    }

    function test_Redeem_mustPayMoreThanTheFee() public {
        bytes32 t1 = keccak256("dep-fee");
        w.mint(alice, 1 * COIN, t1, 0, _mintSig(committeePk, alice, 1 * COIN, t1));

        // At or below the fee the release would pay the recipient nothing.
        uint256[2] memory unpaid = [REDEMPTION_FEE, REDEMPTION_FEE - 1];
        for (uint256 i = 0; i < unpaid.length; ++i) {
            vm.prank(alice);
            vm.expectRevert(WrappedBDX.BelowMinRedeem.selector);
            w.redeemToNative(unpaid[i], MAINNET_STD);
        }
        assertEq(w.balanceOf(alice), 1 * COIN, "nothing burned");

        vm.prank(alice);
        w.redeemToNative(REDEMPTION_FEE + 1, MAINNET_STD);
        assertEq(w.balanceOf(alice), 1 * COIN - REDEMPTION_FEE - 1);
    }

    function test_RedemptionFee_isAdminOnlyOneShotAndBounded() public {
        WrappedBDX impl = new WrappedBDX();
        bytes memory init = abi.encodeCall(
            WrappedBDX.initialize,
            (
                admin,
                committee,
                WINDOW_CAP,
                PER_TX_MAX,
                BOND_LIMIT,
                EPOCH_SECONDS,
                ROTATE_TIMELOCK,
                address(0x9A4D)
            )
        );
        WrappedBDX fresh = WrappedBDX(address(new ERC1967Proxy(address(impl), init)));
        uint256 max = fresh.NATIVE_RELEASE_MAX();
        bytes32 txid = keccak256("dep-fee-gate");
        fresh.mint(
            alice,
            5 * COIN,
            txid,
            0,
            _sign(
                committeePk,
                keccak256(
                    abi.encode(
                        fresh.MINT_TAG(),
                        block.chainid,
                        address(fresh),
                        alice,
                        5 * COIN,
                        txid,
                        uint32(0)
                    )
                )
            )
        );
        vm.prank(admin);
        fresh.configureBeldexNetwork(0);

        // Network set, fee not: still refused.
        vm.prank(alice);
        vm.expectRevert(WrappedBDX.RedemptionNotConfigured.selector);
        fresh.redeemToNative(1 * COIN, MAINNET_STD);

        vm.prank(address(0xBAD));
        vm.expectRevert(WrappedBDX.NotAdmin.selector);
        fresh.configureRedemptionFee(REDEMPTION_FEE);
        vm.startPrank(admin);
        vm.expectRevert(WrappedBDX.BadFee.selector);
        fresh.configureRedemptionFee(0);
        vm.expectRevert(WrappedBDX.BadFee.selector);
        fresh.configureRedemptionFee(max);
        fresh.configureRedemptionFee(REDEMPTION_FEE);
        // Once only: signers price pending burns with it.
        vm.expectRevert(WrappedBDX.AlreadyConfigured.selector);
        fresh.configureRedemptionFee(REDEMPTION_FEE + 1);
        vm.stopPrank();
        assertEq(fresh.redemptionFee(), REDEMPTION_FEE);

        vm.prank(alice);
        fresh.redeemToNative(1 * COIN, MAINNET_STD);
        assertEq(fresh.balanceOf(alice), 4 * COIN);
    }

    function test_Redeem_emptyAddress_reverts() public {
        bytes32 txid = keccak256("dep-redeem3");
        w.mint(alice, 10 * COIN, txid, 0, _mintSig(committeePk, alice, 10 * COIN, txid));
        vm.prank(alice);
        vm.expectRevert(WrappedBDX.BadRedeemAddress.selector);
        w.redeemToNative(1 * COIN, "");
    }

    // =================================================================================
    // Redemption address — refused before the burn unless a release could pay it.
    // =================================================================================

    function _proxyOn(uint8 network) internal returns (WrappedBDX p) {
        WrappedBDX impl = new WrappedBDX();
        bytes memory init = abi.encodeCall(
            WrappedBDX.initialize,
            (
                admin,
                committee,
                WINDOW_CAP,
                PER_TX_MAX,
                BOND_LIMIT,
                EPOCH_SECONDS,
                ROTATE_TIMELOCK,
                address(0x9A4D)
            )
        );
        p = WrappedBDX(address(new ERC1967Proxy(address(impl), init)));
        vm.startPrank(admin);
        p.configureBeldexNetwork(network);
        p.configureRedemptionFee(REDEMPTION_FEE);
        vm.stopPrank();
    }

    /// Byte `i` of `s` replaced by `c`.
    function _with(string memory s, uint256 i, bytes1 c) internal pure returns (string memory) {
        bytes memory b = bytes(s);
        b[i] = c;
        return string(b);
    }

    function test_RedeemAddress_acceptsOnlyStandardAddressesOfItsNetwork() public {
        WrappedBDX main = w;
        WrappedBDX test = _proxyOn(1);
        WrappedBDX dev = _proxyOn(2);
        assertTrue(main.isRedeemableAddress(bytes(MAINNET_STD)));
        assertTrue(test.isRedeemableAddress(bytes(TESTNET_STD)));
        assertTrue(dev.isRedeemableAddress(bytes(DEVNET_STD)));

        // The release builder pays standard addresses only.
        string[6] memory unsupported =
            [MAINNET_SUB, MAINNET_INT, TESTNET_SUB, TESTNET_INT, DEVNET_SUB, DEVNET_INT];
        for (uint256 i = 0; i < unsupported.length; ++i) {
            bytes memory a = bytes(unsupported[i]);
            assertFalse(main.isRedeemableAddress(a));
            assertFalse(test.isRedeemableAddress(a));
            assertFalse(dev.isRedeemableAddress(a));
        }
        // Another network's standard address.
        assertFalse(main.isRedeemableAddress(bytes(TESTNET_STD)));
        assertFalse(main.isRedeemableAddress(bytes(DEVNET_STD)));
        assertFalse(test.isRedeemableAddress(bytes(MAINNET_STD)));
        assertFalse(test.isRedeemableAddress(bytes(DEVNET_STD)));
        assertFalse(dev.isRedeemableAddress(bytes(MAINNET_STD)));
        assertFalse(dev.isRedeemableAddress(bytes(TESTNET_STD)));
    }

    function test_RedeemAddress_rejectsMalformedEncodings() public view {
        bytes memory good = bytes(MAINNET_STD);
        assertTrue(w.isRedeemableAddress(good));

        // A one-character typo breaks the checksum.
        assertFalse(
            w.isRedeemableAddress(
                bytes(_with(MAINNET_STD, 40, good[40] == "a" ? bytes1("b") : bytes1("a")))
            )
        );
        assertFalse(
            w.isRedeemableAddress(
                bytes(_with(MAINNET_STD, 96, good[96] == "a" ? bytes1("b") : bytes1("a")))
            )
        );
        // Characters outside base58.
        assertFalse(w.isRedeemableAddress(bytes(_with(MAINNET_STD, 10, "0"))));
        assertFalse(w.isRedeemableAddress(bytes(_with(MAINNET_STD, 10, "O"))));
        assertFalse(w.isRedeemableAddress(bytes(_with(MAINNET_STD, 10, "I"))));
        assertFalse(w.isRedeemableAddress(bytes(_with(MAINNET_STD, 10, "l"))));
        // A full block whose value does not fit 8 bytes (58^11 - 1 > 2^64).
        assertFalse(w.isRedeemableAddress(bytes(string.concat("zzzzzzzzzzz", MAINNET_STD))));
        // Lengths that are not a canonical encoding, or not an address.
        assertFalse(w.isRedeemableAddress(bytes("")));
        assertFalse(w.isRedeemableAddress(bytes("bxABC")));
        assertFalse(w.isRedeemableAddress(bytes(string.concat(MAINNET_STD, "1"))));
        bytes memory short = new bytes(good.length - 1);
        for (uint256 i = 0; i < short.length; ++i) {
            short[i] = good[i];
        }
        assertFalse(w.isRedeemableAddress(short));
    }

    function test_Redeem_badAddressRevertsWithoutBurningOrEmitting() public {
        bytes32 txid = keccak256("dep-bad-addr");
        w.mint(alice, 10 * COIN, txid, 0, _mintSig(committeePk, alice, 10 * COIN, txid));
        uint256 supply = w.totalSupply();

        string[4] memory bad = [MAINNET_SUB, MAINNET_INT, TESTNET_STD, "bxSomeAddress"];
        for (uint256 i = 0; i < bad.length; ++i) {
            vm.recordLogs();
            vm.prank(alice);
            vm.expectRevert(WrappedBDX.BadRedeemAddress.selector);
            w.redeemToNative(1 * COIN, bad[i]);
            assertEq(vm.getRecordedLogs().length, 0);
        }
        assertEq(w.balanceOf(alice), 10 * COIN, "nothing burned");
        assertEq(w.totalSupply(), supply);
    }

    function test_Redeem_refusedUntilTheNetworkIsConfigured() public {
        WrappedBDX impl = new WrappedBDX();
        bytes memory init = abi.encodeCall(
            WrappedBDX.initialize,
            (
                admin,
                committee,
                WINDOW_CAP,
                PER_TX_MAX,
                BOND_LIMIT,
                EPOCH_SECONDS,
                ROTATE_TIMELOCK,
                address(0x9A4D)
            )
        );
        WrappedBDX fresh = WrappedBDX(address(new ERC1967Proxy(address(impl), init)));
        bytes32 txid = keccak256("dep-unconfigured");
        bytes memory sig = _sign(
            committeePk,
            keccak256(
                abi.encode(
                    fresh.MINT_TAG(),
                    block.chainid,
                    address(fresh),
                    alice,
                    5 * COIN,
                    txid,
                    uint32(0)
                )
            )
        );
        fresh.mint(alice, 5 * COIN, txid, 0, sig);

        // An unconfigured proxy would otherwise check against the zero value, mainnet.
        vm.prank(alice);
        vm.expectRevert(WrappedBDX.RedemptionNotConfigured.selector);
        fresh.redeemToNative(1 * COIN, MAINNET_STD);

        vm.prank(address(0xBAD));
        vm.expectRevert(WrappedBDX.NotAdmin.selector);
        fresh.configureBeldexNetwork(0);
        vm.prank(admin);
        vm.expectRevert(WrappedBDX.BadNetwork.selector);
        fresh.configureBeldexNetwork(3);

        vm.startPrank(admin);
        fresh.configureBeldexNetwork(0);
        fresh.configureRedemptionFee(REDEMPTION_FEE);
        vm.stopPrank();
        vm.prank(alice);
        fresh.redeemToNative(1 * COIN, MAINNET_STD);
        assertEq(fresh.balanceOf(alice), 4 * COIN);

        // Once only: a later change would strand pending burns' addresses.
        vm.prank(admin);
        vm.expectRevert(WrappedBDX.AlreadyConfigured.selector);
        fresh.configureBeldexNetwork(1);
    }

    // =================================================================================
    // Pause (H.4) — blocks mint but the admin can still rotate signers.
    // =================================================================================
    /// M-4: pause is a real emergency stop — it freezes the mint AUTHORITY as well as
    /// mint activity. The permissionless rotation path is gated; the admin break-glass
    /// path is not, so a compromised/dead signer is still replaceable while paused.
    function test_Pause_blocksMintAndRotation_butNotBreakGlass() public {
        vm.prank(admin);
        w.pause();

        bytes32 txid = keccak256("dep-paused");
        bytes memory sig = _mintSig(committeePk, alice, 1 * COIN, txid);
        vm.expectRevert(); // PausableUpgradeable: EnforcedPause
        w.mint(alice, 1 * COIN, txid, 0, sig);

        // Staging a rotation is now blocked while paused.
        address newSigner = vm.addr(0xD00D);
        bytes memory rot = _sign(committeePk, _rotateDigest(2, newSigner));
        uint64 _n = w.rotationNonce() + 1;
        vm.expectRevert(); // EnforcedPause
        w.rotateSigner(newSigner, 2, _n, type(uint256).max, rot);
        assertEq(w.pendingSigner(), address(0), "no rotation staged while paused");

        // The deliberate escape hatch still works: admin can repoint the signer.
        vm.prank(admin);
        w.breakGlassSetSigner(newSigner, 2);
        assertEq(w.currentSigner(), newSigner);
        assertTrue(w.paused(), "still paused");
    }

    /// M-4: an already-staged rotation cannot be *activated* while paused either —
    /// otherwise pausing on suspicion of compromise would not stop the cutover.
    function test_Pause_blocksActivation_ofAnAlreadyStagedRotation() public {
        (uint256 newPk, address newSigner) = _newSignerPair();
        w.rotateSigner(
            newSigner,
            2,
            w.rotationNonce() + 1,
            type(uint256).max,
            _sign(committeePk, _rotateDigest(2, newSigner))
        );
        vm.warp(w.pendingActivateAt());

        vm.prank(admin);
        w.pause();

        bytes memory act = _activateSig(newPk, 2, newSigner);
        vm.expectRevert(); // EnforcedPause
        w.activateRotation(act);
        assertEq(w.currentSigner(), committee, "cutover blocked by pause");

        // ...and proceeds normally once unpaused.
        vm.prank(admin);
        w.unpause();
        w.activateRotation(_activateSig(newPk, 2, newSigner));
        assertEq(w.currentSigner(), newSigner);
    }

    // =================================================================================
    // Guardian — pause and veto without the admin's timelock delay, nothing else.
    // =================================================================================
    address internal guardianAddr = address(0x6A4D);

    function _setGuardian() internal {
        vm.prank(admin);
        w.setGuardian(guardianAddr);
    }

    function test_Guardian_isAdminSetAndNeverTheAdminOrSigner() public {
        vm.expectRevert(WrappedBDX.NotAdmin.selector);
        w.setGuardian(guardianAddr);

        vm.startPrank(admin);
        vm.expectRevert(WrappedBDX.BadGuardian.selector);
        w.setGuardian(admin);
        vm.expectRevert(WrappedBDX.BadGuardian.selector);
        w.setGuardian(committee);

        vm.expectEmit(true, true, false, false, address(w));
        emit WrappedBDX.GuardianSet(address(0x9A4D), guardianAddr);
        w.setGuardian(guardianAddr);
        vm.stopPrank();
        assertEq(w.guardian(), guardianAddr);
    }

    function test_Guardian_pausesAtOnce_butOnlyAdminResumes() public {
        _setGuardian();
        vm.prank(guardianAddr);
        w.pause();
        assertTrue(w.paused());

        bytes32 txid = keccak256("dep-guardian-paused");
        bytes memory sig = _mintSig(committeePk, alice, 1 * COIN, txid);
        vm.expectRevert(); // EnforcedPause
        w.mint(alice, 1 * COIN, txid, 0, sig);

        vm.prank(guardianAddr);
        vm.expectRevert(WrappedBDX.NotAdmin.selector);
        w.unpause();

        vm.prank(admin);
        w.unpause();
        assertFalse(w.paused());
    }

    function test_Guardian_vetoesRotation_butOnlyAdminClearsTheVeto() public {
        _setGuardian();
        (, address newSigner) = _newSignerPair();
        w.rotateSigner(
            newSigner,
            2,
            w.rotationNonce() + 1,
            type(uint256).max,
            _sign(committeePk, _rotateDigest(2, newSigner))
        );

        vm.prank(guardianAddr);
        w.vetoRotation();
        assertEq(w.pendingActivateAt(), 0, "guardian veto cancels the rotation");

        vm.prank(guardianAddr);
        vm.expectRevert(WrappedBDX.NotAdmin.selector);
        w.clearVetoedProposal(newSigner, 2);
    }

    function test_Guardian_hasNoOtherAdminPower() public {
        _setGuardian();
        address v2 = address(new WrappedBDXV2());
        vm.startPrank(guardianAddr);
        vm.expectRevert(WrappedBDX.NotAdmin.selector);
        w.setCaps(1, 1);
        vm.expectRevert(WrappedBDX.NotAdmin.selector);
        w.setBondBackingCapLimit(1);
        vm.expectRevert(WrappedBDX.NotAdmin.selector);
        w.addSigner(guardianAddr);
        vm.expectRevert(WrappedBDX.NotAdmin.selector);
        w.breakGlassSetSigner(guardianAddr, 2);
        vm.expectRevert(WrappedBDX.NotAdmin.selector);
        w.setGuardian(address(0));
        vm.expectRevert(WrappedBDX.NotAdmin.selector);
        w.upgradeToAndCall(v2, "");
        vm.stopPrank();
    }

    function test_Guardian_removedGuardianCannotPause() public {
        _setGuardian();
        vm.prank(admin);
        w.setGuardian(address(0));
        assertEq(w.guardian(), address(0));

        vm.prank(guardianAddr);
        vm.expectRevert(WrappedBDX.NotGuardianOrAdmin.selector);
        w.pause();
        vm.prank(admin);
        w.pause(); // the admin keeps both powers with no guardian
        assertTrue(w.paused());
    }

    // =================================================================================
    // Admin & caps (H.4) — bond-before-caps guard.
    // =================================================================================
    // =================================================================================
    // Amount hygiene
    // =================================================================================

    /// `mint` refuses a zero amount, matching `redeemToNative`. A zero-value deposit
    /// would otherwise consume its replay slot while moving nothing.
    function test_Mint_zeroAmountReverts() public {
        bytes32 txid = keccak256("zero-mint");
        bytes memory sig = _sign(committeePk, _mintDigestAt(alice, 0, txid, 0));
        vm.expectRevert(WrappedBDX.ZeroAmount.selector);
        w.mint(alice, 0, txid, 0, sig);
    }

    /// The redemption floor is checked BEFORE the burn. If it were enforced off-chain
    /// instead, a refused release would leave the user with neither the wBDX nor the BDX.
    function test_Redeem_belowMinimumRevertsWithoutBurning() public {
        bytes32 txid = keccak256("dust-src");
        w.mint(
            alice, 10 * COIN, txid, 0, _sign(committeePk, _mintDigestAt(alice, 10 * COIN, txid, 0))
        );

        vm.prank(admin);
        w.setMinRedeemAmount(1 * COIN);

        uint256 before = w.balanceOf(alice);
        vm.prank(alice);
        vm.expectRevert(WrappedBDX.BelowMinRedeem.selector);
        w.redeemToNative(1, MAINNET_STD);
        assertEq(w.balanceOf(alice), before, "dust redeem must not burn");

        // At or above the floor it still works.
        vm.prank(alice);
        w.redeemToNative(1 * COIN, MAINNET_STD);
        assertEq(w.balanceOf(alice), before - 1 * COIN);
    }

    function test_SetMinRedeemAmount_isAdminOnly() public {
        vm.prank(address(0xBAD));
        vm.expectRevert(WrappedBDX.NotAdmin.selector);
        w.setMinRedeemAmount(1 * COIN);
    }

    /// A per-transaction allowance above the window budget is unreachable and hides the
    /// real limit from anyone reading the caps.
    function test_SetCaps_perTxAboveWindowReverts() public {
        vm.prank(admin);
        vm.expectRevert(WrappedBDX.InvalidCaps.selector);
        w.setCaps(100 * COIN, 101 * COIN);
    }

    function test_SetCaps_aboveBondBacking_reverts() public {
        vm.prank(admin);
        vm.expectRevert(WrappedBDX.CapAboveBondBacking.selector);
        w.setCaps(BOND_LIMIT + 1, PER_TX_MAX);
    }

    function test_SetCaps_requiresBondRaisedFirst() public {
        uint256 higher = WINDOW_CAP + 500_000 * COIN;
        // Cannot jump the cap first.
        vm.prank(admin);
        vm.expectRevert(WrappedBDX.CapAboveBondBacking.selector);
        w.setCaps(higher, PER_TX_MAX);

        // Raise the bond backing to cover two windows, THEN the cap succeeds.
        vm.prank(admin);
        w.setBondBackingCapLimit(2 * higher);
        vm.prank(admin);
        w.setCaps(higher, PER_TX_MAX);
        assertEq(w.windowMintCap(), higher);
    }

    // ---- collateral: the backing covers two full windows -----------------------------
    function test_SetCaps_capMayUseAtMostHalfTheBacking() public {
        vm.startPrank(admin);
        vm.expectRevert(WrappedBDX.CapAboveBondBacking.selector);
        w.setCaps(BOND_LIMIT / 2 + 1, PER_TX_MAX);
        w.setCaps(BOND_LIMIT / 2, PER_TX_MAX); // exactly half is fine
        vm.stopPrank();
        assertEq(w.windowMintCap(), BOND_LIMIT / 2);
    }

    /// A compromised key can fill the window just before its boundary and the next just
    /// after: two full caps, which is exactly what the backing must cover.
    function test_WindowBoundaryBurst_isCoveredByTheBacking() public {
        vm.prank(admin);
        w.setCaps(BOND_LIMIT / 2, BOND_LIMIT / 2);

        uint256 boundary = (block.timestamp / EPOCH_SECONDS + 1) * EPOCH_SECONDS;
        vm.warp(boundary - 1);
        bytes32 t1 = keccak256("burst-1");
        w.mint(alice, BOND_LIMIT / 2, t1, 0, _mintSig(committeePk, alice, BOND_LIMIT / 2, t1));
        vm.warp(boundary);
        bytes32 t2 = keccak256("burst-2");
        w.mint(alice, BOND_LIMIT / 2, t2, 0, _mintSig(committeePk, alice, BOND_LIMIT / 2, t2));

        assertEq(w.totalSupply(), BOND_LIMIT, "two windows in two seconds, and no more");
    }

    function test_SetBondBacking_cannotDropBelowTheCapsExposure() public {
        vm.startPrank(admin);
        vm.expectRevert(WrappedBDX.BackingBelowExposure.selector);
        w.setBondBackingCapLimit(2 * WINDOW_CAP - 1);
        w.setBondBackingCapLimit(2 * WINDOW_CAP); // exactly two windows is fine

        // Lowering works in the right order: caps first, then the backing.
        w.setCaps(WINDOW_CAP / 2, PER_TX_MAX);
        w.setBondBackingCapLimit(WINDOW_CAP);
        vm.stopPrank();
        assertEq(w.bondBackingCapLimit(), WINDOW_CAP);
    }

    function test_SetCaps_refusesZero() public {
        vm.startPrank(admin);
        vm.expectRevert(WrappedBDX.InvalidCaps.selector);
        w.setCaps(0, 0);
        vm.expectRevert(WrappedBDX.InvalidCaps.selector);
        w.setCaps(WINDOW_CAP, 0);
        vm.stopPrank();
    }

    function test_Initialize_refusesUncollateralizedOrZeroConfig() public {
        WrappedBDX impl = new WrappedBDX();
        bytes[5] memory bad = [
            // cap above half the backing
            abi.encodeCall(
                WrappedBDX.initialize,
                (
                    admin,
                    committee,
                    WINDOW_CAP,
                    PER_TX_MAX,
                    2 * WINDOW_CAP - 1,
                    EPOCH_SECONDS,
                    ROTATE_TIMELOCK,
                    address(0x9A4D)
                )
            ),
            // zero window cap
            abi.encodeCall(
                WrappedBDX.initialize,
                (
                    admin,
                    committee,
                    0,
                    0,
                    BOND_LIMIT,
                    EPOCH_SECONDS,
                    ROTATE_TIMELOCK,
                    address(0x9A4D)
                )
            ),
            // zero per-tx max
            abi.encodeCall(
                WrappedBDX.initialize,
                (
                    admin,
                    committee,
                    WINDOW_CAP,
                    0,
                    BOND_LIMIT,
                    EPOCH_SECONDS,
                    ROTATE_TIMELOCK,
                    address(0x9A4D)
                )
            ),
            // zero window length
            abi.encodeCall(
                WrappedBDX.initialize,
                (
                    admin,
                    committee,
                    WINDOW_CAP,
                    PER_TX_MAX,
                    BOND_LIMIT,
                    0,
                    ROTATE_TIMELOCK,
                    address(0x9A4D)
                )
            ),
            // zero challenge window
            abi.encodeCall(
                WrappedBDX.initialize,
                (
                    admin,
                    committee,
                    WINDOW_CAP,
                    PER_TX_MAX,
                    BOND_LIMIT,
                    EPOCH_SECONDS,
                    0,
                    address(0x9A4D)
                )
            )
        ];
        bytes4[5] memory why = [
            WrappedBDX.CapAboveBondBacking.selector,
            WrappedBDX.InvalidCaps.selector,
            WrappedBDX.InvalidCaps.selector,
            WrappedBDX.InvalidConfiguration.selector,
            WrappedBDX.InvalidConfiguration.selector
        ];
        for (uint256 i = 0; i < bad.length; ++i) {
            vm.expectRevert(why[i]);
            new ERC1967Proxy(address(impl), bad[i]);
        }
    }

    /// G1-3: the bridge exists only on BSC mainnet (56), BSC testnet (97) and local Anvil
    /// (31337); initialize must succeed on each.
    function test_Initialize_succeedsOnSupportedChains() public {
        uint256[3] memory chains = [uint256(56), uint256(97), uint256(31337)];
        for (uint256 i = 0; i < chains.length; ++i) {
            vm.chainId(chains[i]);
            WrappedBDX impl = new WrappedBDX();
            bytes memory init = abi.encodeCall(
                WrappedBDX.initialize,
                (
                    admin,
                    committee,
                    WINDOW_CAP,
                    PER_TX_MAX,
                    BOND_LIMIT,
                    EPOCH_SECONDS,
                    ROTATE_TIMELOCK,
                    address(0x9A4D)
                )
            );
            WrappedBDX w2 = WrappedBDX(address(new ERC1967Proxy(address(impl), init)));
            assertEq(w2.admin(), admin);
            assertEq(w2.currentSigner(), committee);
        }
    }

    /// G1-3: every other chain ID must be rejected, including Ethereum mainnet (1),
    /// Goerli (5), Sepolia (11155111) and an Anvil started with a different chain ID.
    function test_Initialize_refusesUnsupportedChains() public {
        uint256[4] memory chains = [uint256(1), uint256(5), uint256(11155111), uint256(31338)];
        for (uint256 i = 0; i < chains.length; ++i) {
            vm.chainId(chains[i]);
            WrappedBDX impl = new WrappedBDX();
            bytes memory init = abi.encodeCall(
                WrappedBDX.initialize,
                (
                    admin,
                    committee,
                    WINDOW_CAP,
                    PER_TX_MAX,
                    BOND_LIMIT,
                    EPOCH_SECONDS,
                    ROTATE_TIMELOCK,
                    address(0x9A4D)
                )
            );
            vm.expectRevert(abi.encodeWithSelector(WrappedBDX.UnsupportedChain.selector, chains[i]));
            new ERC1967Proxy(address(impl), init);
        }
    }

    function test_AdminFns_onlyAdmin() public {
        vm.expectRevert(WrappedBDX.NotGuardianOrAdmin.selector);
        w.pause();
        vm.expectRevert(WrappedBDX.NotAdmin.selector);
        w.setCaps(1, 1);
        vm.expectRevert(WrappedBDX.NotAdmin.selector);
        w.addSigner(alice);
    }

    function test_BreakGlassSigner_letsAdminNameMintAuthority() public {
        address bg = vm.addr(0xBEEF);
        vm.prank(admin);
        w.addSigner(bg);

        bytes32 txid = keccak256("dep-bg");
        uint256 amt = 3 * COIN;
        w.mint(alice, amt, txid, 0, _mintSig(0xBEEF, alice, amt, txid));
        assertEq(w.balanceOf(alice), amt);
    }

    // =================================================================================
    // UUPS upgrade (H.4) — admin-only.
    // =================================================================================
    function test_Upgrade_onlyAdmin() public {
        WrappedBDXV2 v2 = new WrappedBDXV2();

        // Non-admin cannot upgrade.
        vm.prank(alice);
        vm.expectRevert(WrappedBDX.NotAdmin.selector);
        UUPSUpgradeable(address(w)).upgradeToAndCall(address(v2), "");

        // Admin can.
        vm.prank(admin);
        UUPSUpgradeable(address(w)).upgradeToAndCall(address(v2), "");
        assertEq(WrappedBDXV2(address(w)).version(), 2);
        // State survives the upgrade.
        assertEq(w.currentSigner(), committee);
    }

    // =================================================================================
    // Rotation (H.6)
    // =================================================================================
    function _newSignerPair() internal pure returns (uint256 pk, address addr) {
        pk = 0x5165A;
        addr = vm.addr(pk);
    }

    function test_Rotation_proposeThenActivateAfterTimelock() public {
        (uint256 newPk, address newSigner) = _newSignerPair();
        bytes memory rot = _sign(committeePk, _rotateDigest(2, newSigner));

        uint64 _n = w.rotationNonce() + 1;
        vm.prank(relayer);
        w.rotateSigner(newSigner, 2, _n, type(uint256).max, rot);
        assertEq(w.pendingSigner(), newSigner);

        // Before the window elapses, activation reverts (state check fires before the sig).
        bytes memory act = _activateSig(newPk, 2, newSigner);
        vm.expectRevert(WrappedBDX.RotationNotReady.selector);
        w.activateRotation(act);

        // Old key still mints during the challenge window.
        bytes32 t1 = keccak256("pre-activate");
        w.mint(alice, 1 * COIN, t1, 0, _mintSig(committeePk, alice, 1 * COIN, t1));

        // After the window, anyone relays the incoming committee's liveness proof.
        vm.warp(w.pendingActivateAt());
        vm.prank(relayer);
        w.activateRotation(_activateSig(newPk, 2, newSigner));
        assertEq(w.currentSigner(), newSigner);
        assertEq(w.keyEpoch(), 2);

        // New key mints; old key is now rejected (clean cutover).
        bytes32 t2 = keccak256("post-new");
        w.mint(alice, 1 * COIN, t2, 0, _mintSig(newPk, alice, 1 * COIN, t2));
        bytes32 t3 = keccak256("post-old");
        bytes memory oldSig = _mintSig(committeePk, alice, 1 * COIN, t3);
        vm.expectRevert(WrappedBDX.BadSigner.selector);
        w.mint(alice, 1 * COIN, t3, 0, oldSig);
    }

    function test_Rotation_staleEpoch_reverts() public {
        (, address newSigner) = _newSignerPair();
        // keyEpoch is 1; proposing epoch 1 (equal) must revert.
        bytes memory rot = _sign(committeePk, _rotateDigest(1, newSigner));
        uint64 _n = w.rotationNonce() + 1;
        vm.expectRevert(WrappedBDX.StaleEpoch.selector);
        w.rotateSigner(newSigner, 1, _n, type(uint256).max, rot);
    }

    function test_Rotation_wrongContractDigest_reverts() public {
        (, address newSigner) = _newSignerPair();
        // Sign a rotate digest bound to a DIFFERENT contract address.
        bytes32 foreign = keccak256(
            abi.encode(
                w.ROTATE_TAG(),
                block.chainid,
                address(0xDEAD),
                uint64(2),
                newSigner,
                w.rotationNonce() + 1,
                type(uint256).max
            )
        );
        bytes memory rot = _sign(committeePk, foreign);
        uint64 _n = w.rotationNonce() + 1;
        vm.expectRevert(WrappedBDX.BadSigner.selector);
        w.rotateSigner(newSigner, 2, _n, type(uint256).max, rot);
    }

    function test_Rotation_notByCurrentSigner_reverts() public {
        (, address newSigner) = _newSignerPair();
        // Signed by a non-committee key.
        bytes memory rot = _sign(0xBADBAD, _rotateDigest(2, newSigner));
        uint64 _n = w.rotationNonce() + 1;
        vm.expectRevert(WrappedBDX.BadSigner.selector);
        w.rotateSigner(newSigner, 2, _n, type(uint256).max, rot);
    }

    function test_Rotation_vetoedCannotActivate() public {
        (uint256 newPk, address newSigner) = _newSignerPair();
        bytes memory rot = _sign(committeePk, _rotateDigest(2, newSigner));
        w.rotateSigner(newSigner, 2, w.rotationNonce() + 1, type(uint256).max, rot);

        vm.prank(admin);
        w.vetoRotation();

        // H-3: the veto now CANCELS the rotation outright rather than flagging it, so
        // there is no longer a pending rotation to activate at all.
        assertEq(w.pendingSigner(), address(0), "veto cancels the pending rotation");
        assertEq(w.pendingActivateAt(), 0);

        vm.warp(block.timestamp + 3 days);
        bytes memory act = _activateSig(newPk, 2, newSigner);
        vm.expectRevert(WrappedBDX.RotationNotReady.selector);
        w.activateRotation(act);
        assertEq(w.currentSigner(), committee); // unchanged
    }

    /// H-3 REGRESSION: the original bypass. An arbitrary address replays the outgoing
    /// committee's still-valid rotate signature to wash out a veto, then replays the
    /// equally unexpiring activation proof. Both must now fail.
    function test_Rotation_vetoedProposalCannotBeRevivedByReplay() public {
        (uint256 newPk, address newSigner) = _newSignerPair();
        bytes memory rotSig = _sign(committeePk, _rotateDigest(2, newSigner));
        bytes memory actSig = _activateSig(newPk, 2, newSigner);

        w.rotateSigner(newSigner, 2, w.rotationNonce() + 1, type(uint256).max, rotSig);
        vm.prank(admin);
        w.vetoRotation();
        assertTrue(w.vetoedProposals(keccak256(abi.encode(newSigner, uint64(2)))));

        // Months later, a stranger replays the original signature.
        vm.warp(block.timestamp + 90 days);
        vm.prank(address(0xBAD));
        uint64 _n = w.rotationNonce() + 1;
        vm.expectRevert(WrappedBDX.RotationIsVetoed.selector);
        w.rotateSigner(newSigner, 2, _n, type(uint256).max, rotSig);

        // Nothing was staged, so the stale activation proof has nothing to activate.
        vm.prank(address(0xBAD));
        vm.expectRevert(WrappedBDX.RotationNotReady.selector);
        w.activateRotation(actSig);

        assertEq(w.currentSigner(), committee, "veto held");
        assertEq(w.keyEpoch(), 1);
    }

    /// H-3: a veto blocks only the rejected (signer, epoch). Governance can still hand
    /// off to a different successor, so the bridge is not bricked by a veto.
    function test_Rotation_vetoBlocksOnlyTheRejectedProposal() public {
        (, address rejected) = _newSignerPair();
        w.rotateSigner(
            rejected,
            2,
            w.rotationNonce() + 1,
            type(uint256).max,
            _sign(committeePk, _rotateDigest(2, rejected))
        );
        vm.prank(admin);
        w.vetoRotation();

        // A different successor at the same epoch is fine.
        uint256 goodPk = 0xC0D0;
        address good = vm.addr(goodPk);
        w.rotateSigner(
            good,
            2,
            w.rotationNonce() + 1,
            type(uint256).max,
            _sign(committeePk, _rotateDigest(2, good))
        );
        vm.warp(w.pendingActivateAt());
        w.activateRotation(_activateSig(goodPk, 2, good));
        assertEq(w.currentSigner(), good);
    }

    /// H-3: a veto raised in error can be cleared by the admin, and only the admin.
    function test_Rotation_clearVetoedProposal_isAdminOnly() public {
        (uint256 newPk, address newSigner) = _newSignerPair();
        w.rotateSigner(
            newSigner,
            2,
            w.rotationNonce() + 1,
            type(uint256).max,
            _sign(committeePk, _rotateDigest(2, newSigner))
        );
        vm.prank(admin);
        w.vetoRotation();

        vm.expectRevert(WrappedBDX.NotAdmin.selector);
        w.clearVetoedProposal(newSigner, 2);

        vm.prank(admin);
        w.clearVetoedProposal(newSigner, 2);

        w.rotateSigner(
            newSigner,
            2,
            w.rotationNonce() + 1,
            type(uint256).max,
            _sign(committeePk, _rotateDigest(2, newSigner))
        );
        vm.warp(w.pendingActivateAt());
        w.activateRotation(_activateSig(newPk, 2, newSigner));
        assertEq(w.currentSigner(), newSigner);
    }

    // =================================================================================
    // Rotation authorization is single-use and time-bounded
    // =================================================================================

    // ---- every new key: next epoch, one staged hand-off, never governance -------------
    function test_Rotation_epochMustBeExactlyNext() public {
        (, address newSigner) = _newSignerPair();
        uint64 n = w.rotationNonce() + 1;
        bytes memory skip = _sign(committeePk, _rotateDigest(3, newSigner));
        vm.expectRevert(WrappedBDX.EpochNotNext.selector);
        w.rotateSigner(newSigner, 3, n, type(uint256).max, skip);

        vm.prank(admin);
        vm.expectRevert(WrappedBDX.EpochNotNext.selector);
        w.breakGlassSetSigner(newSigner, 3);

        // The next epoch is accepted.
        w.rotateSigner(
            newSigner, 2, n, type(uint256).max, _sign(committeePk, _rotateDigest(2, newSigner))
        );
        assertEq(w.pendingKeyEpoch(), 2);
    }

    function test_Rotation_stagedHandoffIsNeverReplaced() public {
        (, address first) = _newSignerPair();
        address second = vm.addr(0x5EC0);
        w.rotateSigner(
            first,
            2,
            w.rotationNonce() + 1,
            type(uint256).max,
            _sign(committeePk, _rotateDigest(2, first))
        );
        uint256 activateAt = w.pendingActivateAt();

        // A fresh, validly signed proposal for another signer cannot swap it out or
        // restart its window.
        uint64 n = w.rotationNonce() + 1;
        bytes memory swap = _sign(committeePk, _rotateDigest(2, second));
        vm.warp(activateAt - 1);
        vm.expectRevert(WrappedBDX.RotationAlreadyPending.selector);
        w.rotateSigner(second, 2, n, type(uint256).max, swap);
        assertEq(w.pendingSigner(), first);
        assertEq(w.pendingActivateAt(), activateAt);

        // Once the stuck one is vetoed, the replacement can be staged.
        vm.prank(admin);
        w.vetoRotation();
        w.rotateSigner(second, 2, n, type(uint256).max, swap);
        assertEq(w.pendingSigner(), second);
    }

    function test_Rotation_signerIsNeverTheAdminOrGuardian() public {
        address guardianAddr = address(0x6A4D);
        vm.prank(admin);
        w.setGuardian(guardianAddr);
        uint64 n = w.rotationNonce() + 1;

        bytes memory toAdmin = _sign(committeePk, _rotateDigest(2, admin));
        vm.expectRevert(WrappedBDX.BadSignerAddress.selector);
        w.rotateSigner(admin, 2, n, type(uint256).max, toAdmin);

        bytes memory toGuardian = _sign(committeePk, _rotateDigest(2, guardianAddr));
        vm.expectRevert(WrappedBDX.BadSignerAddress.selector);
        w.rotateSigner(guardianAddr, 2, n, type(uint256).max, toGuardian);

        vm.startPrank(admin);
        vm.expectRevert(WrappedBDX.BadSignerAddress.selector);
        w.breakGlassSetSigner(admin, 2);
        vm.expectRevert(WrappedBDX.BadSignerAddress.selector);
        w.breakGlassSetSigner(guardianAddr, 2);
        vm.stopPrank();
    }

    function test_Admin_isNeverHandedToAMintKey() public {
        (, address newSigner) = _newSignerPair();
        w.rotateSigner(
            newSigner,
            2,
            w.rotationNonce() + 1,
            type(uint256).max,
            _sign(committeePk, _rotateDigest(2, newSigner))
        );
        vm.startPrank(admin);
        vm.expectRevert(WrappedBDX.AdminIsSigner.selector);
        w.transferAdmin(committee);
        vm.expectRevert(WrappedBDX.AdminIsSigner.selector);
        w.transferAdmin(newSigner);
        // ...nor can the incoming key be made guardian.
        vm.expectRevert(WrappedBDX.BadGuardian.selector);
        w.setGuardian(newSigner);
        vm.stopPrank();
    }

    function test_Initialize_refusesTheAdminAsSigner() public {
        WrappedBDX impl = new WrappedBDX();
        bytes memory init = abi.encodeCall(
            WrappedBDX.initialize,
            (
                admin,
                admin,
                WINDOW_CAP,
                PER_TX_MAX,
                BOND_LIMIT,
                EPOCH_SECONDS,
                ROTATE_TIMELOCK,
                address(0x9A4D)
            )
        );
        vm.expectRevert(WrappedBDX.BadSignerAddress.selector);
        new ERC1967Proxy(address(impl), init);
    }

    /// A relayed proposal cannot be replayed to restart the challenge window. Without a
    /// single-use nonce anyone could re-send the public calldata before each deadline and
    /// stall the hand-off forever.
    function test_Rotation_replayCannotStallTheChallengeWindow() public {
        (, address newSigner) = _newSignerPair();
        uint64 n = w.rotationNonce() + 1;
        bytes memory rot = _sign(committeePk, _rotateDigest(2, newSigner));

        w.rotateSigner(newSigner, 2, n, type(uint256).max, rot);
        uint256 deadlineAfterFirst = w.pendingActivateAt();

        // The identical, publicly visible calldata is now inert: nothing replaces a staged
        // rotation, and the spent nonce keeps it inert after the rotation is resolved.
        vm.warp(deadlineAfterFirst - 1);
        vm.expectRevert(WrappedBDX.RotationAlreadyPending.selector);
        w.rotateSigner(newSigner, 2, n, type(uint256).max, rot);

        // The window therefore still closes on schedule.
        assertEq(w.pendingActivateAt(), deadlineAfterFirst, "window was not restarted");
    }

    /// An authorization that was signed but never relayed must not stay valid forever.
    function test_Rotation_expiredAuthorizationReverts() public {
        (, address newSigner) = _newSignerPair();
        uint64 n = w.rotationNonce() + 1;
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 d = keccak256(
            abi.encode(w.ROTATE_TAG(), block.chainid, address(w), uint64(2), newSigner, n, deadline)
        );
        bytes memory rot = _sign(committeePk, d);

        vm.warp(deadline + 1);
        vm.expectRevert(WrappedBDX.RotationAuthorizationExpired.selector);
        w.rotateSigner(newSigner, 2, n, deadline, rot);
    }

    /// The nonce must be exactly the next one; a gap or a stale value is refused.
    function test_Rotation_nonceMustBeExactlyNext() public {
        (, address newSigner) = _newSignerPair();
        bytes32 d = keccak256(
            abi.encode(
                w.ROTATE_TAG(),
                block.chainid,
                address(w),
                uint64(2),
                newSigner,
                uint64(5),
                type(uint256).max
            )
        );
        bytes memory rot = _sign(committeePk, d);
        vm.expectRevert(WrappedBDX.BadRotationNonce.selector);
        w.rotateSigner(newSigner, 2, 5, type(uint256).max, rot);
    }

    // =================================================================================
    // Two-step admin transfer
    // =================================================================================

    function test_Admin_transferRequiresAcceptance() public {
        address newAdmin = address(0xA11CE);

        vm.prank(admin);
        w.transferAdmin(newAdmin);

        // Not yet in force: the old admin still governs.
        assertEq(w.admin(), admin, "admin changed before acceptance");
        assertEq(w.pendingAdmin(), newAdmin);

        vm.prank(newAdmin);
        w.acceptAdmin();
        assertEq(w.admin(), newAdmin, "acceptance did not complete the transfer");
        assertEq(w.pendingAdmin(), address(0), "nomination not cleared");
    }

    /// A mistyped destination cannot strand governance: nobody else can accept, and the
    /// current admin keeps every power until someone does.
    function test_Admin_mistypedNomineeCannotStrandGovernance() public {
        address typo = address(0xDEADBEEF);
        vm.prank(admin);
        w.transferAdmin(typo);

        vm.prank(address(0xBAD));
        vm.expectRevert(WrappedBDX.NotPendingAdmin.selector);
        w.acceptAdmin();

        // The real admin can still act, and can re-nominate correctly.
        vm.prank(admin);
        w.pause();
        assertTrue(w.paused());

        vm.prank(admin);
        w.transferAdmin(address(0xA11CE));
        assertEq(w.pendingAdmin(), address(0xA11CE), "re-nomination failed");
    }

    // =================================================================================
    // S-1: admin and guardian can never become the same address
    // =================================================================================

    /// The current admin cannot nominate the current guardian as the new admin.
    function test_Admin_cannotNominateTheGuardian() public {
        address theGuardian = w.guardian();
        vm.prank(admin);
        vm.expectRevert(WrappedBDX.AdminIsGuardian.selector);
        w.transferAdmin(theGuardian);
    }

    /// Even a nominee that was NOT the guardian at nomination time cannot accept once it
    /// becomes the guardian in the meantime: the invariant is enforced again at the moment
    /// admin actually moves, not only when proposed. Governance is not stranded by this —
    /// the real admin can still re-nominate someone else.
    function test_Guardian_cannotAcceptAnInvalidAdminTransfer() public {
        address nominee = address(0xB44D);
        vm.prank(admin);
        w.transferAdmin(nominee);

        vm.prank(admin);
        w.setGuardian(nominee); // the nominee becomes the guardian while the transfer is pending

        vm.prank(nominee);
        vm.expectRevert(WrappedBDX.AdminIsGuardian.selector);
        w.acceptAdmin();
        assertEq(w.admin(), admin, "admin did not move");

        address other = address(0xC55D);
        vm.prank(admin);
        w.transferAdmin(other);
        vm.prank(other);
        w.acceptAdmin();
        assertEq(w.admin(), other);
        assertTrue(w.admin() != w.guardian(), "admin and guardian diverge after a valid transfer");
    }

    /// A valid admin transfer, to a nominee that is not the guardian, is unaffected.
    function test_Admin_validTransferStillSucceeds() public {
        address newAdmin = address(0xA11CE);
        assertTrue(newAdmin != w.guardian());
        vm.prank(admin);
        w.transferAdmin(newAdmin);
        vm.prank(newAdmin);
        w.acceptAdmin();
        assertEq(w.admin(), newAdmin);
        assertTrue(w.admin() != w.guardian());
    }

    /// Guardian updates are unaffected by the fix: setGuardian still accepts any address
    /// other than the admin, the current signer or the pending signer.
    function test_Guardian_updateStillWorksAfterTheAdminGuardianFix() public {
        address newGuardian = address(0xD66D);
        vm.prank(admin);
        w.setGuardian(newGuardian);
        assertEq(w.guardian(), newGuardian);
        assertTrue(w.admin() != w.guardian());
    }

    // =================================================================================
    // S-2: isCurrentMintAuthority reports live mint authority; isSigner stays membership
    // =================================================================================

    /// The current committee signer is reported as currently able to mint.
    function test_IsCurrentMintAuthority_currentSigner() public view {
        assertTrue(w.isCurrentMintAuthority(committee));
    }

    /// A newly added break-glass signer is correctly reported as currently authorized,
    /// and can actually mint — the view matches the real check.
    function test_IsCurrentMintAuthority_newlyAuthorizedSigner() public {
        (uint256 recoveryPk, address recovery) = _newSignerPair();
        vm.prank(admin);
        w.addSigner(recovery);
        assertTrue(w.isCurrentMintAuthority(recovery));
        assertTrue(w.isSigner(recovery));

        bytes32 txid = keccak256("s2-new-signer");
        w.mint(alice, 1 * COIN, txid, 0, _sign(recoveryPk, _mintDigestAt(alice, 1 * COIN, txid, 0)));
        assertEq(w.balanceOf(alice), 1 * COIN);
    }

    /// Once a rotation moves the epoch on, a signer added for the old epoch is no longer
    /// reported as currently authorized — even though isSigner() still shows membership
    /// true, since a rotation does not clear that flag (only removeSigner does). This is
    /// the exact gap isCurrentMintAuthority closes, and mint() itself agrees: the same
    /// address can no longer mint.
    function test_IsCurrentMintAuthority_oldEpochSignerIsNotCurrentlyAuthorized() public {
        (uint256 recoveryPk, address recovery) = _newSignerPair();
        vm.prank(admin);
        w.addSigner(recovery);
        assertTrue(w.isCurrentMintAuthority(recovery));

        address successor = vm.addr(0xACE55);
        vm.prank(admin);
        w.breakGlassSetSigner(successor, 2);

        assertFalse(
            w.isCurrentMintAuthority(recovery), "epoch moved on; no longer current authority"
        );
        assertTrue(w.isSigner(recovery), "isSigner is membership and is unaffected by a rotation");

        bytes32 txid = keccak256("s2-lapsed-signer");
        bytes memory sig = _sign(recoveryPk, _mintDigestAt(alice, 1 * COIN, txid, 0));
        vm.expectRevert(WrappedBDX.BadSigner.selector);
        w.mint(alice, 1 * COIN, txid, 0, sig);
    }

    /// A removed signer is reported as not currently authorized, and isSigner() (membership)
    /// correctly drops to false too, since removeSigner clears both together.
    function test_IsCurrentMintAuthority_removedSigner() public {
        (, address recovery) = _newSignerPair();
        vm.prank(admin);
        w.addSigner(recovery);
        assertTrue(w.isCurrentMintAuthority(recovery));

        vm.prank(admin);
        w.removeSigner(recovery);
        assertFalse(w.isCurrentMintAuthority(recovery));
        assertFalse(w.isSigner(recovery));
    }

    // =================================================================================
    // Break-glass signers lapse at the next rotation
    // =================================================================================

    /// A recovery key is authorized for the epoch it was added in, and no longer.
    function test_BreakGlassSigner_lapsesOnTheNextRotation() public {
        (uint256 recoveryPk, address recovery) = _newSignerPair();
        vm.prank(admin);
        w.addSigner(recovery);
        assertEq(w.signerEpoch(recovery), w.keyEpoch());

        // Works while the epoch it was authorized for is live.
        bytes32 t1 = keccak256("lapse-1");
        w.mint(alice, 1 * COIN, t1, 0, _sign(recoveryPk, _mintDigestAt(alice, 1 * COIN, t1, 0)));

        // Governance moves the key on to a DIFFERENT signer.
        address successor = vm.addr(0xACE55);
        vm.prank(admin);
        w.breakGlassSetSigner(successor, 2);

        // The recovery key is now inert, without anyone having to remember to remove it.
        bytes32 t2 = keccak256("lapse-2");
        bytes memory sig = _sign(recoveryPk, _mintDigestAt(alice, 1 * COIN, t2, 0));
        vm.expectRevert(WrappedBDX.BadSigner.selector);
        w.mint(alice, 1 * COIN, t2, 0, sig);
    }

    function test_Rotation_breakGlassWhenNoHandoff() public {
        address bgSigner = vm.addr(0xC0DE);
        vm.prank(admin);
        w.breakGlassSetSigner(bgSigner, 2);
        assertEq(w.currentSigner(), bgSigner);
        assertEq(w.keyEpoch(), 2);
    }

    /// H.6.3: a break-glass must emit `Rotated` (in addition to `BreakGlassSignerSet`) so
    /// the L1 bond-release gate is satisfied uniformly — governance moving the key on-chain
    /// releases honest departers' bonds even when a refusing minority blocked a hand-off.
    function test_Rotation_breakGlass_emitsRotatedForBondGate() public {
        address bgSigner = vm.addr(0xC0DE);
        vm.expectEmit(true, false, false, true, address(w));
        emit Rotated(bgSigner, 2);
        vm.expectEmit(true, false, false, true, address(w));
        emit BreakGlassSignerSet(bgSigner, 2);
        vm.prank(admin);
        w.breakGlassSetSigner(bgSigner, 2);
        assertEq(w.currentSigner(), bgSigner);
        assertEq(w.keyEpoch(), 2);
    }

    function test_Rotation_breakGlass_onlyAdmin_andMonotonic() public {
        address bgSigner = vm.addr(0xC0DE);
        vm.expectRevert(WrappedBDX.NotAdmin.selector);
        w.breakGlassSetSigner(bgSigner, 5);

        vm.prank(admin);
        vm.expectRevert(WrappedBDX.StaleEpoch.selector);
        w.breakGlassSetSigner(bgSigner, 1); // equal to current keyEpoch
    }
}
