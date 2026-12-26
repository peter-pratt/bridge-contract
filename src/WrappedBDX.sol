// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {
    ERC20Upgradeable
} from "@openzeppelin/contracts-upgradeable/token/ERC20/ERC20Upgradeable.sol";
import {
    PausableUpgradeable
} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {
    UUPSUpgradeable
} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import { Initializable } from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import { ECDSA } from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

/// @title WrappedBDX (wBDX) — the EVM side of the Beldex Sovereign Bridge (Phase H).
///
/// A signer-gated, domain-separated, replay-guarded, fixed-window-capped ERC-20 whose
/// **mint authority is the `Pevm` masternode-committee key** (secp256k1 / CGGMP21),
/// verified by `ecrecover`. Deliberately **not** `Ownable`: the party that authorizes
/// mints (the committee **signer**) is separate from the party that manages the signer
/// set and pause (the timelocked **admin**). The admin can stop the bleeding and rotate
/// signers, but can never mint — it cannot steal. A separate **guardian** can pause and
/// veto a rotation without waiting out the admin's timelock delay, and can do nothing else.
///
/// ## Byte-exact agreement with the off-chain signer (load-bearing)
/// The mint digest is `keccak256(abi.encode(MINT_TAG, block.chainid, address(this), to,
/// amount, beldexTxid, outputIndex))`. Every field, order, and the tag value match the
/// Rust signer's `watch.rs::MintEvent::mint_preimage` exactly — otherwise `ecrecover`
/// fails. `outputIndex` is in the signed bytes and not only the replay key: without it
/// one signature would authorize any output of the same transaction.
///
/// **`MINT_TAG = keccak256("BELDEX_BRIDGE_MINT_V1")`** — the signer hardcodes the same
/// precomputed hash (`watch.rs::MINT_TAG`) and guards it with a keccak drift test. The
/// keccak form (vs. a raw right-padded string literal) is the conventional domain-
/// separation approach and is not limited to 32-character tags.
///
/// ## Redeem
/// `redeemToNative` burns wBDX and emits `RedeemToNative(address,uint256,bytes)` — the
/// exact event the E.2 EVM watcher (`evm_watcher.rs`) decodes: `from` indexed, and
/// `abi.encode(amount, beldexAddress)` in the data. The *release* cap that mirrors the
/// mint cap lives on the L1 gateway in consensus (Phase A.3), since releases move locked
/// BDX, not wBDX; the contract bounds a burn only by `perTxMax` for UX.
///
/// ## Decimals
/// 9 decimals to match Beldex `COIN = 10^9`, so 1 wBDX unit == 1 atomic BDX — no
/// 10^9<->10^18 rescaling anywhere in the mint/redeem path.
contract WrappedBDX is Initializable, ERC20Upgradeable, PausableUpgradeable, UUPSUpgradeable {
    // --- Domain-separation tags (keccak256 of the domain string) ---------------------
    /// @dev Must equal the signer's `watch.rs::MINT_TAG` (= keccak256 of the string).
    bytes32 public constant MINT_TAG = keccak256("BELDEX_BRIDGE_MINT_V1");
    /// @dev Rotation hand-off tag; the signer's future rotate-signing must mirror this
    ///      (same keccak convention as MINT_TAG).
    bytes32 public constant ROTATE_TAG = keccak256("BELDEX_BRIDGE_ROTATE_V1");
    /// @dev Activation liveness tag; the **incoming** committee signs this to prove it can
    ///      produce a signature under the new key before the old key is retired (H.6.2b).
    bytes32 public constant ACTIVATE_TAG = keccak256("BELDEX_BRIDGE_ACTIVATE_V1");
    /// @dev Standby failover: the live key names its standby (STANDBY), the standby begins
    ///      a takeover (TAKEOVER_BEGIN), the live key can cancel it (TAKEOVER_CANCEL), and
    ///      after the delay the standby completes it (TAKEOVER_COMPLETE).
    bytes32 public constant STANDBY_TAG = keccak256("BELDEX_BRIDGE_STANDBY_V1");
    bytes32 public constant TAKEOVER_BEGIN_TAG = keccak256("BELDEX_BRIDGE_TAKEOVER_BEGIN_V1");
    bytes32 public constant TAKEOVER_CANCEL_TAG = keccak256("BELDEX_BRIDGE_TAKEOVER_CANCEL_V1");
    bytes32 public constant TAKEOVER_COMPLETE_TAG = keccak256("BELDEX_BRIDGE_TAKEOVER_COMPLETE_V1");
    /// @notice Default wait between a takeover's begin and its completion, and its bounds.
    uint256 public constant DEFAULT_STANDBY_TAKEOVER_DELAY = 1 hours;
    uint256 public constant MIN_STANDBY_TAKEOVER_DELAY = 1 minutes;
    uint256 public constant MAX_STANDBY_TAKEOVER_DELAY = 7 days;

    uint8 private constant DECIMALS = 9;

    /// @notice Beldex networks a redemption address can belong to (`beldexNetwork`).
    uint8 public constant BELDEX_MAINNET = 0;
    uint8 public constant BELDEX_TESTNET = 1;
    uint8 public constant BELDEX_DEVNET = 2;

    /// @notice The most one release may debit from the gateway, fee included: beldexd's
    ///         `GATEWAY_RELEASE_PER_TX_MAX`. Consensus refuses a larger withdrawal, so a
    ///         larger burn could never be paid out.
    uint256 public constant NATIVE_RELEASE_MAX = 50_000 * 1e9;

    // --- Committee mint authority ----------------------------------------------------
    /// @notice The active `Pevm` committee key that authorizes mints and signs rotations.
    address public currentSigner;
    /// @notice Monotonic key generation; a rotation may only move it forward (anti-rollback).
    uint64 public keyEpoch;
    /// @notice Admin-managed break-glass signer set (Phase K recovery only, never normal
    ///         churn). Informational: `signerEpoch` is what `mint` actually checks, since
    ///         membership alone is not enough once recovery keys expire by epoch. This
    ///         flag is membership, not current authority, and a rotation does not clear
    ///         it — use `isCurrentMintAuthority` for whether `signer_` can mint right now.
    mapping(address => bool) public isSigner;

    // --- Rotation challenge window (H.6) ---------------------------------------------
    address public pendingSigner;
    uint64 public pendingKeyEpoch;
    uint256 public pendingActivateAt;
    bool public rotationVetoed;
    /// @notice Challenge-window duration between a valid rotate proposal and activation.
    uint256 public rotateTimelock;

    // --- Replay guard + fixed-calendar-window mint cap (H.2, §7-bis β=1) -------------
    mapping(bytes32 => bool) public processedDeposits;
    /// @notice Calendar window length in seconds (fixed; window resets on the boundary).
    uint256 public epochSeconds;
    uint256 public windowId;
    uint256 public windowMinted;
    uint256 public windowMintCap;
    uint256 public perTxMax;

    // --- Bond-before-caps guard (§7-bis) ---------------------------------------------
    /// @notice Governance-set ceiling reflecting the on-chain `BRIDGE_BOND` backing.
    ///         A compromised mint key can fill one calendar window just before its
    ///         boundary and the next just after, so the most it can mint before anyone
    ///         reacts is two full windows. The backing must cover that: `windowMintCap`
    ///         may be at most half of it, and caps can never be raised before the bond is
    ///         (the whitepaper's hard ordering rule).
    uint256 public bondBackingCapLimit;

    // --- Admin (a TimelockController + multisig in production) ------------------------
    address public admin;
    /// @notice Rotation authorizations consumed so far. A proposal must carry
    ///         `rotationNonce + 1`, and the nonce is spent once the signature verifies,
    ///         so an authorization is single-use. Packs into `admin`'s spare bytes.
    uint64 public rotationNonce;

    /// @notice Rotation proposals governance has rejected, keyed by
    ///         `keccak256(abi.encode(newSigner, newKeyEpoch))`. The nonce makes a
    ///         *replay* impossible; this makes a *re-signing* of the same rejected
    ///         identity impossible too, until an admin clears it.
    mapping(bytes32 => bool) public vetoedProposals;

    /// @notice Nominated admin, pending its own acceptance. A transfer only completes
    ///         when this address calls `acceptAdmin`, so a mistyped destination cannot
    ///         strand governance.
    address public pendingAdmin;

    /// @notice Key epoch each break-glass signer was authorized for. A signer is only
    ///         accepted while this equals the live `keyEpoch`, so recovery keys lapse
    ///         automatically at the next rotation instead of lasting forever.
    mapping(address => uint64) public signerEpoch;

    /// @notice Smallest redeemable amount. Enforced here rather than in the off-chain
    ///         release policy because the burn is irreversible: declining a dust release
    ///         after the fact would destroy the tokens and pay nothing. 0 disables it.
    uint256 public minRedeemAmount;

    /// @notice The Beldex network this deployment pays out on. A redemption address must
    ///         be a standard address of this network. Set once by `configureBeldexNetwork`;
    ///         redemption is refused until then, so no proxy burns against a default.
    uint8 public beldexNetwork;
    bool public beldexNetworkConfigured;

    /// @notice The native fee every release pays out of the burned amount; the user
    ///         receives `amount - redemptionFee`. Signers read it from here and build and
    ///         verify releases with exactly this fee, so a burn the contract accepts is one
    ///         they will pay. Set once by `configureRedemptionFee`; 0 means not yet set.
    uint256 public redemptionFee;

    /// @notice Fast emergency authority: may `pause` and `vetoRotation`, nothing else. The
    ///         admin is a timelock, so its own pause and veto only land after the timelock
    ///         delay, which can outlast a rotation's challenge window and lets a
    ///         compromised signer keep minting meanwhile. Undoing either (`unpause`,
    ///         `clearVetoedProposal`) stays with the admin, so a compromised guardian can
    ///         only stall the bridge, never move value or a key. Set by `setGuardian`;
    ///         address(0) means none, leaving both actions to the admin alone.
    address public guardian;

    // --- Standby failover ------------------------------------------------------------
    /// @notice A key, generated by a different committee, that may take over minting if the
    ///         live key goes silent: if 7 of 20 holders vanish at once the live key can sign
    ///         nothing, not even its own rotation. Named by the live key itself
    ///         (`setStandby`); cleared whenever the key changes, since it was named for the
    ///         key it replaces.
    address public standbySigner;
    /// @notice Takeovers begun so far. A begin or cancel signature is bound to it, so
    ///         neither can be replayed against a later takeover.
    uint64 public takeoverNonce;
    /// @notice When the running takeover began (0 = none). A live key cancels it with
    ///         `cancelStandbyTakeover`; one that cannot sign lets it complete after the delay.
    uint256 public takeoverStartedAt;
    /// @notice The wait before a begun takeover may complete; 0 means the default.
    uint256 public standbyTakeoverDelay;
    /// @notice Keys that can never be named standby: every standby once named, and every
    ///         mint key once replaced. Their holders may have left the bridge (a member's
    ///         bond unlocks two hand-overs after it asks to leave); a standby named again
    ///         after that would give a share of a live failover key to people with no bond.
    mapping(address => bool) public retiredKey;
    /// @notice No takeover may begin before this time. Set one delay ahead whenever a
    ///         takeover is cancelled, vetoed or ended by a pause, so a standby cannot
    ///         begin again at once and make the live key sign a cancel every block.
    uint256 public takeoverCooldownUntil;

    // --- Events ----------------------------------------------------------------------
    event Minted(
        address indexed to, uint256 amount, bytes32 indexed beldexTxid, uint32 outputIndex
    );
    event RedeemToNative(address indexed from, uint256 amount, bytes beldexAddress);
    event RotationProposed(address indexed newSigner, uint64 newKeyEpoch, uint256 activateAt);
    event Rotated(address indexed newSigner, uint64 newKeyEpoch);
    event StandbySet(address indexed standby, uint64 forKeyEpoch);
    event StandbyTakeoverStarted(address indexed standby, uint64 takeoverNonce, uint256 readyAt);
    event StandbyTakeoverCancelled(uint64 takeoverNonce, address by);
    /// @notice A rotation that was pending when the key was replaced by other means (a
    ///         standby takeover or break-glass). It can never activate; propose it again
    ///         under the new key if it is still wanted.
    event PendingRotationDropped(address pendingSigner, uint64 pendingKeyEpoch);
    event StandbyTakeoverCompleted(address indexed newSigner, uint64 newKeyEpoch);
    event StandbyTakeoverDelaySet(uint256 delay);
    event RotationVetoed(address indexed pendingSigner, uint64 pendingKeyEpoch);
    event VetoedProposalCleared(address indexed signer, uint64 keyEpoch);
    event BreakGlassSignerSet(address indexed newSigner, uint64 newKeyEpoch);
    event SignerAdded(address indexed signer);
    event SignerRemoved(address indexed signer);
    event CapsSet(uint256 windowMintCap, uint256 perTxMax);
    event MinRedeemAmountSet(uint256 minRedeemAmount);
    event BeldexNetworkConfigured(uint8 network);
    event RedemptionFeeConfigured(uint256 fee);
    event BondBackingCapLimitSet(uint256 bondBackingCapLimit);
    event AdminTransferStarted(address indexed currentAdmin, address indexed pendingAdmin);
    event AdminTransferred(address indexed previousAdmin, address indexed newAdmin);
    event GuardianSet(address indexed previousGuardian, address indexed newGuardian);
    event Paused_(address indexed by);
    event Unpaused_(address indexed by);

    error NotAdmin();
    error NotGuardianOrAdmin();
    error BadGuardian();
    error ZeroAddress();
    error BadSigner();
    error Replay();
    error PerTxCap();
    error WindowCap();
    error StaleEpoch();
    error EpochNotNext();
    error RotationAlreadyPending();
    error BadSignerAddress();
    error AdminIsSigner();
    error NoPendingRotation();
    error RotationNotReady();
    error RotationIsVetoed();
    error BadRotationNonce();
    error RotationAuthorizationExpired();
    error NotPendingAdmin();
    error InvalidCaps();
    error BelowMinRedeem();
    error IncomingNotReady();
    error NoStandby();
    error TakeoverAlreadyRunning();
    error NoTakeoverRunning();
    error TakeoverNotReady(uint256 readyAt);
    error BadTakeoverDelay();
    error StandbyKeyRetired();
    error TakeoverCoolingDown(uint256 until);
    error CapAboveBondBacking();
    error BackingBelowExposure();
    error InvalidConfiguration();
    error BadRedeemAddress();
    error RedemptionNotConfigured();
    error BadNetwork();
    error AlreadyConfigured();
    error AboveNativeReleaseMax();
    error BadFee();
    error ZeroAmount();
    error UnsupportedChain(uint256 chainId);
    error AdminIsGuardian();

    modifier onlyAdmin() {
        if (msg.sender != admin) revert NotAdmin();
        _;
    }

    modifier onlyGuardianOrAdmin() {
        if (msg.sender != admin && (guardian == address(0) || msg.sender != guardian)) {
            revert NotGuardianOrAdmin();
        }
        _;
    }

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    /// @param admin_               Timelocked governance admin (signer-set / pause / upgrade).
    /// @param initialSigner        Genesis `Pevm` committee mint key.
    /// @param windowMintCap_       Per-window mint cap (must be <= bondBackingCapLimit_ / 2).
    /// @param perTxMax_            Per-transaction max (mint and redeem).
    /// @param bondBackingCapLimit_ Ceiling reflecting the L1 bond backing (bond-before-caps).
    /// @param epochSeconds_        Fixed calendar-window length (e.g. 86400 for daily).
    /// @param rotateTimelock_      H.6 rotation challenge-window duration.
    /// @param guardian_            Pause and rotation-veto authority from the first block.
    ///        Set here rather than by a later timelocked `setGuardian`: until it lands, a
    ///        pause or a veto waits the timelock's delay, which can outlast a rotation's
    ///        challenge window. In the timelock deployment the guardian is also the
    ///        timelock's canceller, so it can stop any scheduled admin operation too.
    function initialize(
        address admin_,
        address initialSigner,
        uint256 windowMintCap_,
        uint256 perTxMax_,
        uint256 bondBackingCapLimit_,
        uint256 epochSeconds_,
        uint256 rotateTimelock_,
        address guardian_
    ) external initializer {
        // G1-3: the bridge exists only on BSC mainnet (56), BSC testnet (97) and local
        // Anvil (31337) -- never on an unrelated chain, however this is deployed.
        if (block.chainid != 56 && block.chainid != 97 && block.chainid != 31337) {
            revert UnsupportedChain(block.chainid);
        }
        if (admin_ == address(0) || initialSigner == address(0) || guardian_ == address(0)) {
            revert ZeroAddress();
        }
        if (initialSigner == admin_) revert BadSignerAddress();
        if (guardian_ == admin_ || guardian_ == initialSigner) revert BadGuardian();
        // A zero window would divide by zero on every mint, and a zero challenge window
        // would let a rotation activate in the block it is proposed, before anyone can veto.
        if (epochSeconds_ == 0 || rotateTimelock_ == 0) revert InvalidConfiguration();
        _checkCaps(windowMintCap_, perTxMax_, bondBackingCapLimit_);

        __ERC20_init("Wrapped BDX", "wBDX");
        __Pausable_init();
        // NOTE: OZ upgradeable v5 removed __UUPSUpgradeable_init() -- UUPSUpgradeable
        // is stateless there; inheriting + overriding _authorizeUpgrade is sufficient.

        admin = admin_;
        currentSigner = initialSigner;
        keyEpoch = 1;
        windowMintCap = windowMintCap_;
        perTxMax = perTxMax_;
        bondBackingCapLimit = bondBackingCapLimit_;
        epochSeconds = epochSeconds_;
        rotateTimelock = rotateTimelock_;
        windowId = block.timestamp / epochSeconds_;

        guardian = guardian_;

        emit AdminTransferred(address(0), admin_);
        emit GuardianSet(address(0), guardian_);
        emit Rotated(initialSigner, 1);
        emit CapsSet(windowMintCap_, perTxMax_);
        emit BondBackingCapLimitSet(bondBackingCapLimit_);
    }

    function decimals() public pure override returns (uint8) {
        return DECIMALS;
    }

    // =================================================================================
    // Mint (H.2) — committee-signed, domain-separated, replay-guarded, window-capped
    // =================================================================================
    /// @notice Mint `amount` wBDX to `to` against a Beldex deposit, authorized by a
    ///         committee `Pevm` signature over the domain-separated digest.
    ///
    ///         A Beldex tx may pay the gateway up to `GATEWAY_TX_MAX_OUTPUTS` times, each
    ///         output its own deposit, so the unit of value is the OUTPUT. `outputIndex`
    ///         is deliberately not range-checked against that constant: it can move in a
    ///         hard fork, and bounding it would prevent nothing a compromised signer could
    ///         not already do.
    /// @param outputIndex Gateway output within `beldexTxid` (0 for a single-output deposit).
    /// @param sig 65-byte secp256k1 signature (r‖s‖v) from the committee key.
    function mint(
        address to,
        uint256 amount,
        bytes32 beldexTxid,
        uint32 outputIndex,
        bytes calldata sig
    ) external whenNotPaused {
        if (amount == 0) revert ZeroAmount();
        bytes32 digest = keccak256(
            abi.encode(MINT_TAG, block.chainid, address(this), to, amount, beldexTxid, outputIndex)
        );
        address recovered = ECDSA.recover(digest, sig);
        if (recovered != currentSigner && signerEpoch[recovered] != keyEpoch) revert BadSigner();

        // LEGACY KEY (upgrade safety). Deposits minted before this upgrade were recorded
        // under the raw txid. Checking only the new composite key would leave every one of
        // them unmarked and therefore mintable a second time. This check keeps them closed.
        // It is conservative: a pre-upgrade tx stays fully blocked, including outputs that
        // were already stranded. Removable once no pre-upgrade deposit can still arrive.
        if (processedDeposits[beldexTxid]) revert Replay();

        bytes32 depositId = keccak256(abi.encode(beldexTxid, outputIndex));
        if (processedDeposits[depositId]) revert Replay();

        // FIXED calendar window (β=1): reset on the boundary, never a rolling window,
        // so no back-to-back 2× burst across a window edge (§7-bis).
        uint256 w = block.timestamp / epochSeconds;
        if (w != windowId) {
            windowId = w;
            windowMinted = 0;
        }
        if (amount > perTxMax) revert PerTxCap();
        if (windowMinted + amount > windowMintCap) revert WindowCap();

        processedDeposits[depositId] = true;
        windowMinted += amount;
        _mint(to, amount);
        emit Minted(to, amount, beldexTxid, outputIndex);
    }

    /// @notice Whether `signer_` could sign a valid mint right now: the exact condition
    ///         `mint` itself checks. `isSigner` is membership in the admin-managed
    ///         break-glass set and is never cleared by a rotation, so it alone does not
    ///         tell you whether a given address can currently mint — this does.
    function isCurrentMintAuthority(address signer_) public view returns (bool) {
        return signer_ == currentSigner || signerEpoch[signer_] == keyEpoch;
    }

    // =================================================================================
    // Redeem (H.3) — burn wBDX, emit the watcher-decoded RedeemToNative
    // =================================================================================
    /// @notice Burn `amount` wBDX and request a native BDX release to `beldexAddress`.
    ///         The L1 gateway (Phase A.3) enforces the release cap in consensus; here we
    ///         bound by `perTxMax` and check the address fully. Emits the exact event the
    ///         E.2 watcher decodes.
    function redeemToNative(uint256 amount, string calldata beldexAddress) external whenNotPaused {
        if (!beldexNetworkConfigured || redemptionFee == 0) revert RedemptionNotConfigured();
        if (amount == 0) revert ZeroAmount();
        // Checked before `_burn`: a release refused later would leave the user with
        // neither the wBDX nor the BDX. A burn at or below the fee would pay nothing, and
        // one above the native maximum is a withdrawal consensus refuses.
        if (amount < minRedeemAmount || amount <= redemptionFee) revert BelowMinRedeem();
        if (amount > NATIVE_RELEASE_MAX) revert AboveNativeReleaseMax();
        if (amount > perTxMax) revert PerTxCap();
        bytes memory addr = bytes(beldexAddress);
        // Same reason: the burn cannot be undone, so an address no release could ever pay
        // must be refused here, not discovered off-chain after the tokens are gone.
        if (!isRedeemableAddress(addr)) revert BadRedeemAddress();

        _burn(msg.sender, amount);
        emit RedeemToNative(msg.sender, amount, addr);
    }

    /// @notice Whether a release could pay `beldexAddress`: a standard address of this
    ///         deployment's Beldex network, canonically base58-encoded, checksum intact.
    ///
    ///         Standard only, because that is all the release builder pays: the daemon
    ///         refuses a subaddress outright and opens outputs against the standard keys.
    ///         An integrated address would decode but its payment id would be dropped.
    ///         The spend and view keys are not checked as curve points; no EVM precompile
    ///         does ed25519 decompression.
    function isRedeemableAddress(bytes memory beldexAddress) public view returns (bool) {
        (bool ok, bytes memory raw) = _decodeCryptoNoteBase58(beldexAddress);
        if (!ok) return false;

        // varint(prefix) || spend(32) || view(32) || keccak checksum(4). Mainnet's 209
        // takes two varint bytes (d1 01); testnet's 53 and devnet's 24 take one.
        bool prefixOk;
        if (beldexNetwork == BELDEX_MAINNET) {
            prefixOk = raw.length == 70 && uint8(raw[0]) == 0xd1 && uint8(raw[1]) == 0x01;
        } else if (beldexNetwork == BELDEX_TESTNET) {
            prefixOk = raw.length == 69 && uint8(raw[0]) == 53;
        } else if (beldexNetwork == BELDEX_DEVNET) {
            prefixOk = raw.length == 69 && uint8(raw[0]) == 24;
        }
        if (!prefixOk) return false;

        uint256 body = raw.length - 4;
        bytes memory payload = new bytes(body);
        for (uint256 i = 0; i < body; ++i) {
            payload[i] = raw[i];
        }
        bytes32 checksum = keccak256(payload);
        for (uint256 i = 0; i < 4; ++i) {
            if (raw[body + i] != checksum[i]) return false;
        }
        return true;
    }

    /// @dev CryptoNote base58: each 8-byte block encodes to exactly 11 characters, and the
    ///      final short block to a fixed size per length. Any other remainder, a character
    ///      outside the alphabet, or a block value too large for its size is rejected, so
    ///      every byte string has at most one accepted encoding.
    function _decodeCryptoNoteBase58(bytes memory encoded)
        internal
        pure
        returns (bool ok, bytes memory decoded)
    {
        uint256 fullBlocks = encoded.length / 11;
        uint256 rem = encoded.length % 11;
        uint256 lastSize;
        if (rem == 0) lastSize = 0;
        else if (rem == 2) lastSize = 1;
        else if (rem == 3) lastSize = 2;
        else if (rem == 5) lastSize = 3;
        else if (rem == 6) lastSize = 4;
        else if (rem == 7) lastSize = 5;
        else if (rem == 9) lastSize = 6;
        else if (rem == 10) lastSize = 7;
        else return (false, decoded);

        decoded = new bytes(fullBlocks * 8 + lastSize);
        for (uint256 b = 0; b < fullBlocks; ++b) {
            if (!_decodeBase58Block(encoded, b * 11, 11, decoded, b * 8, 8)) {
                return (false, decoded);
            }
        }
        if (
            rem != 0
                && !_decodeBase58Block(
                    encoded, fullBlocks * 11, rem, decoded, fullBlocks * 8, lastSize
                )
        ) {
            return (false, decoded);
        }
        return (true, decoded);
    }

    function _decodeBase58Block(
        bytes memory encoded,
        uint256 inAt,
        uint256 inLen,
        bytes memory decoded,
        uint256 outAt,
        uint256 outLen
    ) internal pure returns (bool) {
        uint256 value;
        for (uint256 i = 0; i < inLen; ++i) {
            (bool valid, uint8 digit) = _base58Digit(uint8(encoded[inAt + i]));
            if (!valid) return false;
            value = value * 58 + digit;
        }
        // At most 11 digits, so `value` < 58^11 and cannot overflow; it must still fit in
        // `outLen` bytes (2^64 for a full block).
        if (value >> (outLen * 8) != 0) return false;
        for (uint256 i = outLen; i > 0; --i) {
            // Truncation is the point: take the low byte, then shift it out.
            // forge-lint: disable-next-line(unsafe-typecast)
            decoded[outAt + i - 1] = bytes1(uint8(value));
            value >>= 8;
        }
        return true;
    }

    function _base58Digit(uint8 c) internal pure returns (bool, uint8) {
        if (c >= 0x31 && c <= 0x39) return (true, c - 0x31); // 1-9
        if (c >= 0x41 && c <= 0x48) return (true, c - 0x38); // A-H
        if (c >= 0x4a && c <= 0x4e) return (true, c - 0x39); // J-N
        if (c >= 0x50 && c <= 0x5a) return (true, c - 0x3a); // P-Z
        if (c >= 0x61 && c <= 0x6b) return (true, c - 0x40); // a-k
        if (c >= 0x6d && c <= 0x7a) return (true, c - 0x41); // m-z
        return (false, 0);
    }

    // =================================================================================
    // Signer rotation (H.6) — self-authorizing committee hand-off
    // =================================================================================
    /// @notice Propose a new committee signer, authorized by the **outgoing** signer.
    ///         Permissionless relay: anyone may submit the outgoing committee's signature.
    ///         Enters a challenge window rather than switching immediately (H.6.2).
    /// @param nonce    Must equal `rotationNonce + 1`. Spent once the signature verifies,
    ///                  making every authorization single-use.
    /// @param deadline  Last timestamp at which this authorization may be relayed.
    function rotateSigner(
        address newSigner,
        uint64 newKeyEpoch,
        uint64 nonce,
        uint256 deadline,
        bytes calldata outgoingSig
    ) external whenNotPaused {
        _checkNextKey(newSigner, newKeyEpoch);
        // A staged hand-off is never replaced. Overwriting it would restart the challenge
        // window (so the outgoing key could stall its own retirement indefinitely) or swap
        // the incoming signer after watchers checked it. A rotation that cannot activate
        // is cancelled with `vetoRotation` first.
        if (pendingActivateAt != 0) revert RotationAlreadyPending();
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp > deadline) revert RotationAuthorizationExpired();
        // Single-use: a relayed proposal cannot be replayed, so it can neither revive a
        // vetoed hand-off nor restart the challenge window to stall a live one.
        if (nonce != rotationNonce + 1) revert BadRotationNonce();
        // A proposal governance rejected can never be staged again, even if the committee
        // re-signs that same identity under a fresh nonce.
        if (vetoedProposals[_proposalId(newSigner, newKeyEpoch)]) revert RotationIsVetoed();

        bytes32 digest = keccak256(
            abi.encode(
                ROTATE_TAG, block.chainid, address(this), newKeyEpoch, newSigner, nonce, deadline
            )
        );
        if (ECDSA.recover(digest, outgoingSig) != currentSigner) revert BadSigner();

        rotationNonce = nonce;
        pendingSigner = newSigner;
        pendingKeyEpoch = newKeyEpoch;
        pendingActivateAt = block.timestamp + rotateTimelock;
        // The live key just signed, so it is not silent: a takeover running against it ends,
        // as a cancel would end it. Otherwise the standby (named by this outgoing key) could
        // complete first and discard the successor consensus chose. The L1 gateway orders
        // them the same way: any owner-signed update cancels a running takeover there.
        if (takeoverStartedAt != 0) _endTakeover();
        // Safe to clear now: `vetoedProposals` is the binding guard, and a rejected
        // (signer, epoch) already reverted above. This flag is only observability, and
        // must be reset or the first veto would block every later rotation forever.
        rotationVetoed = false;
        emit RotationProposed(newSigner, newKeyEpoch, pendingActivateAt);
    }

    /// @dev Rules every new mint key obeys, whichever path installs it.
    ///
    ///      The epoch moves by exactly one. Beldex consensus counts hand-overs by key epoch
    ///      (a departing bridge seat's bond waits for two past the epoch it left at), so a
    ///      jump would let one hand-over count as several and release a bond while the
    ///      seat's share of the live key still signs.
    ///
    ///      The key is never the admin or the guardian. Mint authority and governance stay
    ///      separate — that separation is why the admin cannot mint — and a signer that is
    ///      also the guardian could veto its own replacement.
    function _checkNextKey(address newSigner, uint64 newKeyEpoch) internal view {
        if (newSigner == address(0)) revert ZeroAddress();
        if (newKeyEpoch <= keyEpoch) revert StaleEpoch();
        if (newKeyEpoch != keyEpoch + 1) revert EpochNotNext();
        if (newSigner == admin || newSigner == guardian) revert BadSignerAddress();
    }

    /// @dev Identity of a rotation proposal, for the veto ledger.
    function _proposalId(address signer_, uint64 epoch_) internal pure returns (bytes32) {
        return keccak256(abi.encode(signer_, epoch_));
    }

    /// @notice Activate a proposed rotation after its challenge window, if not vetoed.
    ///         Permissionless. Clean cutover: old-key mints are valid until this runs,
    ///         and rejected after.
    ///
    ///         `incomingSig` proves the successor can already sign under the new key
    ///         (H.6.2b). Without it the cutover could retire the old key while the new one
    ///         cannot yet sign, leaving no usable mint authority; if the successor never
    ///         proves liveness, activation stalls and `breakGlassSetSigner` is the
    ///         fallback. The gate is on WHO SIGNED, not `msg.sender`: the successor is a
    ///         threshold key held across the mesh, not an account that can send a tx.
    /// @param incomingSig 65-byte secp256k1 signature (r‖s‖v) by the pending key.
    function activateRotation(bytes calldata incomingSig) external whenNotPaused {
        if (pendingActivateAt == 0 || block.timestamp < pendingActivateAt) {
            revert RotationNotReady();
        }
        // Unreachable in the current design - `vetoRotation` clears `pendingActivateAt`,
        // so the check above fires first. Kept as a cheap invariant guard.
        if (rotationVetoed) revert RotationIsVetoed();

        bytes32 digest = keccak256(
            abi.encode(ACTIVATE_TAG, block.chainid, address(this), pendingKeyEpoch, pendingSigner)
        );
        if (ECDSA.recover(digest, incomingSig) != pendingSigner) revert IncomingNotReady();

        retiredKey[currentSigner] = true;
        currentSigner = pendingSigner;
        keyEpoch = pendingKeyEpoch;
        _clearStandby();
        emit Rotated(currentSigner, keyEpoch);

        delete pendingSigner;
        delete pendingKeyEpoch;
        delete pendingActivateAt;
    }

    /// @notice Veto a pending rotation (freeze trigger). In production this is driven by
    ///         the Beldex watchers detecting that `pendingSigner` != the DKG address the
    ///         consensus-selected committee actually generated (H.6.2c). Modeled here as
    ///         an admin (freeze-authority) action.
    ///
    ///         Decisive: records the rejected proposal permanently and cancels the pending
    ///         rotation outright, rather than raising a flag a later proposal could clear.
    ///         The guardian may veto too, since the admin's timelock delay can outlast the
    ///         challenge window; only the admin can clear a veto.
    function vetoRotation() external onlyGuardianOrAdmin {
        if (pendingActivateAt == 0) revert NoPendingRotation();

        address rejectedSigner = pendingSigner;
        uint64 rejectedEpoch = pendingKeyEpoch;
        vetoedProposals[_proposalId(rejectedSigner, rejectedEpoch)] = true;

        delete pendingSigner;
        delete pendingKeyEpoch;
        delete pendingActivateAt;
        rotationVetoed = true; // retained for observability; no longer load-bearing

        emit RotationVetoed(rejectedSigner, rejectedEpoch);
    }

    /// @notice Un-reject a proposal vetoed in error, so it can be staged again.
    ///         Deliberately admin-only and explicit — the veto is otherwise permanent.
    function clearVetoedProposal(address signer_, uint64 epoch_) external onlyAdmin {
        delete vetoedProposals[_proposalId(signer_, epoch_)];
        emit VetoedProposalCleared(signer_, epoch_);
    }

    /// @notice Break-glass (H.6.2d / H.6.3): admin sets the signer directly when no valid
    ///         hand-off lands (mass exit / refusal). The deliberate fallback, not the
    ///         default path. Still cannot mint — only names the mint authority.
    ///
    ///         Emits `Rotated` **in addition to** `BreakGlassSignerSet`: a break-glass is
    ///         functionally a signer rotation (it advances `keyEpoch`), so the L1
    ///         bond-release gate (H.6.3) treats "the key moved past your epoch" uniformly,
    ///         however it moved. This prevents a refusing minority from freezing honest
    ///         departers' bonds — governance moving the key on-chain releases them too.
    ///         `BreakGlassSignerSet` is retained so the *provenance* (governance override
    ///         vs. self-authorized hand-off) stays visible on-chain for audit/telemetry.
    function breakGlassSetSigner(address newSigner, uint64 newKeyEpoch) external onlyAdmin {
        _checkNextKey(newSigner, newKeyEpoch);
        retiredKey[currentSigner] = true;
        currentSigner = newSigner;
        keyEpoch = newKeyEpoch;
        _dropPendingRotation();
        delete pendingSigner;
        delete pendingKeyEpoch;
        delete pendingActivateAt;
        rotationVetoed = false;
        _clearStandby();
        emit Rotated(newSigner, newKeyEpoch);
        emit BreakGlassSignerSet(newSigner, newKeyEpoch);
    }

    // =================================================================================
    // Admin (H.4) — pause, break-glass signer set, caps, upgrade. All admin-only.
    // =================================================================================
    /// @notice Emergency stop. The guardian can pause at once; resuming is admin-only.
    ///         A pause also ends any running standby takeover: a takeover cannot complete
    ///         while paused, but its clock would keep running and it could complete the
    ///         moment the contract is unpaused.
    function pause() external onlyGuardianOrAdmin {
        _pause();
        emit Paused_(msg.sender);
        if (takeoverStartedAt != 0) _endTakeover();
    }

    function unpause() external onlyAdmin {
        _unpause();
        emit Unpaused_(msg.sender);
    }

    /// @notice Break-glass signer-set additions (overlap-never-gap, S11). Not the normal
    ///         churn path (that is `rotateSigner`).
    function addSigner(address signer) external onlyAdmin {
        if (signer == address(0)) revert ZeroAddress();
        isSigner[signer] = true;
        // Authorized for the CURRENT epoch only; the next rotation lapses it.
        signerEpoch[signer] = keyEpoch;
        emit SignerAdded(signer);
    }

    function removeSigner(address signer) external onlyAdmin {
        isSigner[signer] = false;
        delete signerEpoch[signer];
        emit SignerRemoved(signer);
    }

    /// @notice Raise/lower the bond-backing ceiling. Governance sets this to mirror the
    ///         actual on-chain `BRIDGE_BOND`; `setCaps` cannot exceed it — encoding the
    ///         "raise the bond before the caps" rule on-chain (§7-bis).
    ///         Lowering it below what the current window cap exposes is refused: lower the
    ///         caps first, then the backing.
    function setBondBackingCapLimit(uint256 newLimit) external onlyAdmin {
        if (windowMintCap > newLimit / 2) revert BackingBelowExposure();
        bondBackingCapLimit = newLimit;
        emit BondBackingCapLimitSet(newLimit);
    }

    /// @notice Set the per-window and per-tx caps. Refuses a window cap above half the
    ///         current bond backing — so a cap raise not preceded by a bond raise reverts.
    function setCaps(uint256 newWindowMintCap, uint256 newPerTxMax) external onlyAdmin {
        _checkCaps(newWindowMintCap, newPerTxMax, bondBackingCapLimit);
        windowMintCap = newWindowMintCap;
        perTxMax = newPerTxMax;
        emit CapsSet(newWindowMintCap, newPerTxMax);
    }

    /// @dev The cap rules `initialize` and `setCaps` share. A zero cap is refused rather
    ///      than read as "minting off": that is what `pause` is for, and a zero window cap
    ///      with a nonzero per-tx max describes nothing. A per-tx allowance above the window
    ///      budget is unreachable and hides the real limit from anyone reading the caps.
    function _checkCaps(uint256 windowCap, uint256 txMax, uint256 backing) internal pure {
        if (windowCap == 0 || txMax == 0 || txMax > windowCap) revert InvalidCaps();
        if (windowCap > backing / 2) revert CapAboveBondBacking();
    }

    /// @notice Nominate a new admin. The transfer only completes when `newAdmin` calls
    ///         `acceptAdmin`, so a mistyped or uncontrolled destination cannot strand
    ///         governance (pause, veto, break-glass and upgrade authority).
    /// @notice Name the Beldex network redemption addresses must belong to. Once only: a
    ///         later change would make pending burns' addresses unpayable. Redemption is
    ///         refused until this is set.
    function configureBeldexNetwork(uint8 network) external onlyAdmin {
        if (beldexNetworkConfigured) revert AlreadyConfigured();
        if (network > BELDEX_DEVNET) revert BadNetwork();
        beldexNetwork = network;
        beldexNetworkConfigured = true;
        emit BeldexNetworkConfigured(network);
    }

    /// @notice Set the native fee releases pay. Once only: signers price every pending
    ///         burn with it, so changing it under them needs a coordinated upgrade, not a
    ///         setter. Redemption is refused until this is set.
    function configureRedemptionFee(uint256 fee) external onlyAdmin {
        if (redemptionFee != 0) revert AlreadyConfigured();
        if (fee == 0 || fee >= NATIVE_RELEASE_MAX) revert BadFee();
        redemptionFee = fee;
        emit RedemptionFeeConfigured(fee);
    }

    /// @notice Set the redemption floor. 0 disables it.
    function setMinRedeemAmount(uint256 newMin) external onlyAdmin {
        minRedeemAmount = newMin;
        emit MinRedeemAmountSet(newMin);
    }

    /// @notice Nominate a new admin. The transfer only completes when `newAdmin` calls
    ///         `acceptAdmin`, so a mistyped or uncontrolled destination cannot strand
    ///         governance (pause, veto, break-glass and upgrade authority).
    function transferAdmin(address newAdmin) external onlyAdmin {
        if (newAdmin == address(0)) revert ZeroAddress();
        // Governance never passes to a mint key: the admin could then mint.
        if (newAdmin == currentSigner || newAdmin == pendingSigner) revert AdminIsSigner();
        // Nor to the guardian: the guardian's whole point is pausing/vetoing *without*
        // the admin's timelock delay, which collapses the moment the two are one key.
        if (newAdmin == guardian) revert AdminIsGuardian();
        pendingAdmin = newAdmin;
        emit AdminTransferStarted(admin, newAdmin);
    }

    /// @notice Complete a transfer nominated by the current admin.
    function acceptAdmin() external {
        if (msg.sender != pendingAdmin) revert NotPendingAdmin();
        // Re-checked here, not only at nomination: setGuardian is admin-only and
        // independent of a pending transfer, so the guardian can change while one is in
        // flight. The invariant must hold at the moment admin actually moves.
        if (pendingAdmin == guardian) revert AdminIsGuardian();
        emit AdminTransferred(admin, pendingAdmin);
        admin = pendingAdmin;
        delete pendingAdmin;
    }

    /// @notice Name the guardian, or remove it with address(0). Neither the admin nor the
    ///         live or incoming mint key may hold it: the admin already has both powers,
    ///         and a signer that could veto could block its own replacement.
    function setGuardian(address newGuardian) external onlyAdmin {
        if (
            newGuardian != address(0)
                && (newGuardian == admin
                    || newGuardian == currentSigner
                    || newGuardian == pendingSigner)
        ) {
            revert BadGuardian();
        }
        emit GuardianSet(guardian, newGuardian);
        guardian = newGuardian;
    }

    // =================================================================================
    // Standby failover — a second, pre-generated key that takes over if the live one
    // goes silent. The live key names it; the standby begins a takeover; a live key (or
    // the guardian) cancels; after the delay the standby completes it. A key that can
    // still sign proves it is alive by cancelling, so only a silent key is replaced.
    // =================================================================================

    /// @notice The live key names (or replaces) its standby. Single-use and expiring, like
    ///         a rotation authorization, and it cancels any takeover running: a key that
    ///         can sign this is alive.
<<<<<<< HEAD
    function setStandby(
        address newStandby,
        uint64 nonce,
        uint256 deadline,
        bytes calldata currentSig
    ) external whenNotPaused {
=======
    function setStandby(address newStandby, uint64 nonce, uint256 deadline, bytes calldata currentSig)
        external
        whenNotPaused
     {
>>>>>>> 70e9f4f (Update bridge contract changes)
        if (newStandby == address(0)) revert ZeroAddress();
        if (
            newStandby == currentSigner || newStandby == pendingSigner || newStandby == admin
                || newStandby == guardian || isSigner[newStandby]
        ) {
            revert BadSignerAddress();
        }
        if (retiredKey[newStandby]) revert StandbyKeyRetired();
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp > deadline) revert RotationAuthorizationExpired();
        if (nonce != rotationNonce + 1) revert BadRotationNonce();
        bytes32 digest = keccak256(
            abi.encode(
                STANDBY_TAG, block.chainid, address(this), keyEpoch, newStandby, nonce, deadline
            )
        );
        if (ECDSA.recover(digest, currentSig) != currentSigner) revert BadSigner();
        rotationNonce = nonce;
        retiredKey[newStandby] = true;
        standbySigner = newStandby;
        if (takeoverStartedAt != 0) _endTakeover();
        emit StandbySet(newStandby, keyEpoch);
    }

    /// @notice The standby starts the clock. Anyone may relay its signature.
    function beginStandbyTakeover(bytes calldata standbySig) external whenNotPaused {
        address standby = standbySigner;
        if (standby == address(0)) revert NoStandby();
        if (takeoverStartedAt != 0) revert TakeoverAlreadyRunning();
        // A staged rotation is the live key handing over, not a silent key: its successor
        // activates it, and activation drops this standby. A takeover may begin only once it
        // has activated or been vetoed, so it can never race an honest hand-off.
        if (pendingActivateAt != 0) revert RotationAlreadyPending();
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp < takeoverCooldownUntil) {
            revert TakeoverCoolingDown(takeoverCooldownUntil);
        }
        bytes32 digest = keccak256(
            abi.encode(
                TAKEOVER_BEGIN_TAG,
                block.chainid,
                address(this),
                keyEpoch,
                standby,
                takeoverNonce + 1
            )
        );
        if (ECDSA.recover(digest, standbySig) != standby) revert BadSigner();
        takeoverNonce += 1;
        takeoverStartedAt = block.timestamp;
        emit StandbyTakeoverStarted(
            standby, takeoverNonce, block.timestamp + standbyTakeoverDelayOrDefault()
        );
    }

    /// @notice The live key cancels a running takeover: it can sign, so it is not silent.
    function cancelStandbyTakeover(bytes calldata currentSig) external {
        if (takeoverStartedAt == 0) revert NoTakeoverRunning();
        bytes32 digest = keccak256(
            abi.encode(TAKEOVER_CANCEL_TAG, block.chainid, address(this), keyEpoch, takeoverNonce)
        );
        if (ECDSA.recover(digest, currentSig) != currentSigner) revert BadSigner();
        _endTakeover();
    }

    /// @notice The guardian (or admin) cancels a takeover it judges unwarranted.
    function vetoStandbyTakeover() external onlyGuardianOrAdmin {
        if (takeoverStartedAt == 0) revert NoTakeoverRunning();
        _endTakeover();
    }

    /// @notice After the delay, the standby becomes the mint key at the next key epoch. Its
    ///         signature proves it holds the key, as `activateRotation` does for a rotation.
    function completeStandbyTakeover(bytes calldata standbySig) external whenNotPaused {
        uint256 started = takeoverStartedAt;
        if (started == 0) revert NoTakeoverRunning();
        uint256 readyAt = started + standbyTakeoverDelayOrDefault();
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp < readyAt) revert TakeoverNotReady(readyAt);
        address standby = standbySigner;
        uint64 nextEpoch = keyEpoch + 1;
        bytes32 digest = keccak256(
            abi.encode(TAKEOVER_COMPLETE_TAG, block.chainid, address(this), nextEpoch, standby)
        );
        if (ECDSA.recover(digest, standbySig) != standby) revert IncomingNotReady();
        retiredKey[currentSigner] = true;
        currentSigner = standby;
        keyEpoch = nextEpoch;
        // No rotation can be pending here (a takeover cannot begin during one, and staging
        // one ends the takeover); kept so the invariant holds whatever changes around it.
        _dropPendingRotation();
        delete pendingSigner;
        delete pendingKeyEpoch;
        delete pendingActivateAt;
        rotationVetoed = false;
        _clearStandby();
        emit Rotated(standby, nextEpoch);
        emit StandbyTakeoverCompleted(standby, nextEpoch);
    }

    /// @notice Set the takeover delay (governance). A live key needs this long to notice
    ///         and cancel; it is also how long minting stops when the live key is lost.
    function setStandbyTakeoverDelay(uint256 delay) external onlyAdmin {
        if (delay < MIN_STANDBY_TAKEOVER_DELAY || delay > MAX_STANDBY_TAKEOVER_DELAY) {
            revert BadTakeoverDelay();
        }
        standbyTakeoverDelay = delay;
        emit StandbyTakeoverDelaySet(delay);
    }

    function standbyTakeoverDelayOrDefault() public view returns (uint256) {
        uint256 d = standbyTakeoverDelay;
        return d == 0 ? DEFAULT_STANDBY_TAKEOVER_DELAY : d;
    }

    /// @dev Announce a pending rotation the caller is about to delete.
    function _dropPendingRotation() internal {
        if (pendingSigner != address(0)) {
            emit PendingRotationDropped(pendingSigner, pendingKeyEpoch);
        }
    }

    /// @dev A takeover ended before completing: by the live key, the guardian or a pause.
    ///      The next one waits a full delay, so cancels cannot be forced back to back.
    function _endTakeover() internal {
        takeoverStartedAt = 0;
        takeoverCooldownUntil = block.timestamp + standbyTakeoverDelayOrDefault();
        emit StandbyTakeoverCancelled(takeoverNonce, msg.sender);
    }

    /// @dev A standby belongs to the key that named it; any key change clears it.
    function _clearStandby() internal {
        delete standbySigner;
        delete takeoverStartedAt;
    }

    /// @dev UUPS upgrade authority: admin (a TimelockController) only.
    function _authorizeUpgrade(address) internal override onlyAdmin { }

    /// @dev Storage gap for future upgrades (this contract's own vars only; OZ v5 bases
    ///      use ERC-7201 namespaced storage and need no gap). Reduced 40 -> 33 -> 30: every
    ///      new variable was appended, `rotationNonce` packed into `admin`'s spare bytes,
    ///      `beldexNetwork` with its flag into one slot, and `standbySigner` with
    ///      `takeoverNonce`, so every pre-existing slot keeps its index. 30 -> 29 for
    ///      `retiredKey`, 29 -> 28 for `takeoverCooldownUntil`.
    uint256[28] private __gap;
}
