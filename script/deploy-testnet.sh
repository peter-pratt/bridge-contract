#!/usr/bin/env bash
#
# wBDX on BSC testnet (chain 97) for the public Beldex testnet: compute the pins first, then
# deploy exactly there, then check every role.
#
#   ./script/deploy-testnet.sh plan                    # the proxy address to pin, before anything is sent
#   ./script/deploy-testnet.sh gateway-id < secret.hex # the reserve gateway's id to pin
#   ./script/deploy-testnet.sh deploy <forge signing args, e.g. --account deployer>
#   ./script/deploy-testnet.sh verify <proxy>          # check again later, e.g. after acceptAdmin
#
# Beldex pins both identities in cryptonote_config.h (G1-2): the proxy as
# BridgeChain{97,...}.wbdx_contract (40 lowercase hex, no 0x) and the gateway id as
# bridge_gateway_pin(TESTNET) (64 lowercase hex). A daemon refuses to start once the bridge fork
# is scheduled without them, so compute them with `plan` and `gateway-id`, put them in the
# Beldex release, and only then `deploy`: the deploy refuses to send anything if the deployer's
# nonce has moved and the proxy would land elsewhere. Keep the deployer account unused between
# `plan` and `deploy`.
#
# Env:
#   RPC          BSC testnet RPC endpoint (plan, deploy, verify)
#   DEPLOYER     the deploying account's address (plan, verify)
#   EXPECTED_PROXY  the address `plan` printed (deploy)
#   ADMIN GUARDIAN INITIAL_SIGNER WINDOW_MINT_CAP PER_TX_MAX BOND_BACKING_CAP_LIMIT
#   EPOCH_SECONDS ROTATE_TIMELOCK TAKEOVER_DELAY REDEMPTION_FEE MIN_REDEEM_AMOUNT
#                (deploy, verify) -- decision 6; no defaults, see DeployTestnet.s.sol
#   EXPECTED_CHAIN_ID  97 unless set; a local `anvil --chain-id 97` rehearses the real run
#   OUT          file to append WBDX=, EVM_START_BLOCK=, PER_TX_MAX=, WINDOW_MINT_CAP=,
#                RELEASE_FEE=, WBDX_IMPLEMENTATION= and WBDX_IMPLEMENTATION_CODEHASH= to,
#                for the signers' chain config (deploy; optional)
#
# The signing key never passes through this script: the arguments after `deploy` go to forge
# as they are (--account <keystore name>, --ledger, ...).
set -euo pipefail
export PATH="$HOME/.foundry/bin:$PATH"
cd "$(dirname "${BASH_SOURCE[0]}")/.."

EXPECTED_CHAIN_ID="${EXPECTED_CHAIN_ID:-97}"
export EXPECTED_CHAIN_ID
lc() { echo "$1" | tr '[:upper:]' '[:lower:]'; }
die() { echo "ERROR: $*" >&2; exit 1; }

chain_check() {
  : "${RPC:?set RPC to the BSC testnet RPC endpoint}"
  local id
  id=$(cast chain-id --rpc-url "$RPC") || die "cannot reach $RPC"
  [ "$id" = "$EXPECTED_CHAIN_ID" ] || die "$RPC is chain $id, not $EXPECTED_CHAIN_ID"
}

mode="${1:-}"
[ $# -gt 0 ] && shift
case "$mode" in
  plan)
    chain_check
    : "${DEPLOYER:?set DEPLOYER to the address of the deploying account}"
    nonce=$(cast nonce "$DEPLOYER" --rpc-url "$RPC")
    impl=$(cast compute-address "$DEPLOYER" --nonce "$nonce" | awk '{print $NF}')
    next=$((nonce + 1))
    proxy=$(cast compute-address "$DEPLOYER" --nonce "$next" | awk '{print $NF}')
    echo "chain                 : $EXPECTED_CHAIN_ID"
    echo "deployer              : $DEPLOYER (nonce $nonce)"
    echo "implementation will be: $impl"
    echo "proxy will be         : $proxy"
    echo
    echo "EXPECTED_PROXY=$proxy"
    echo "Beldex pin (cryptonote_config.h, BridgeChain{97, TESTNET, \"bsc-testnet\", ...}.wbdx_contract):"
    echo "  \"$(lc "${proxy#0x}")\""
    echo "Send nothing from $DEPLOYER until the deploy, or the proxy moves."
    ;;

  gateway-id)
    # The gateway id is the secret's public key (secret x ed25519 base point, no hashing or
    # clamping: crypto::secret_key_to_public_key). The secret is read from stdin, never argv.
    python3 -I -c '
import sys
s = sys.stdin.read().strip().lower()
if s.startswith("0x"): s = s[2:]
if len(s) != 64 or any(c not in "0123456789abcdef" for c in s): sys.exit("ERROR: expected the 64-hex gateway secret on stdin")
p = 2**255 - 19; l = 2**252 + 27742317777372353535851937790883648493
d = -121665 * pow(121666, p - 2, p) % p
k = int.from_bytes(bytes.fromhex(s), "little")
if k >= l or k == 0: sys.exit("ERROR: the secret is zero or not a reduced scalar (beldex refuses it as a key)")
def add(P, Q):
    (x1, y1, z1, t1), (x2, y2, z2, t2) = P, Q
    a = (y1 - x1) * (y2 - x2) % p; b = (y1 + x1) * (y2 + x2) % p
    c = 2 * d * t1 * t2 % p; e = 2 * z1 * z2 % p
    E, F, G, H = b - a, e - c, e + c, b + a
    return (E * F % p, G * H % p, F * G % p, E * H % p)
gy = 4 * pow(5, p - 2, p) % p
gx2 = (gy * gy - 1) * pow(d * gy * gy + 1, p - 2, p) % p
gx = pow(gx2, (p + 3) // 8, p)
if (gx * gx - gx2) % p: gx = gx * pow(2, (p - 1) // 4, p) % p
if gx & 1: gx = p - gx
R, Q = (0, 1, 1, 0), (gx, gy, 1, gx * gy % p)
while k:
    if k & 1: R = add(R, Q)
    Q = add(Q, Q); k >>= 1
zi = pow(R[2], p - 2, p); x = R[0] * zi % p; y = R[1] * zi % p
print((y | (x & 1) << 255).to_bytes(32, "little").hex())
' | { read -r id; echo "gateway id: $id"
      echo "Beldex pin (cryptonote_config.h, bridge_gateway_pin(TESTNET)): \"$id\""; }
    ;;

  deploy)
    chain_check
    : "${EXPECTED_PROXY:?run plan first and set EXPECTED_PROXY to the proxy address it printed}"
    [ $# -gt 0 ] || die "pass forge's signing arguments, e.g.: deploy --account <keystore name>"
    start=$(cast block-number --rpc-url "$RPC")
    log=$(forge script script/DeployTestnet.s.sol --rpc-url "$RPC" --broadcast --slow "$@" 2>&1) || {
      echo "$log" >&2; die "the deploy failed (see above); if it says ProxyAddressMoved, run plan again"; }
    echo "$log" | sed -n '/== Logs ==/,/^$/p'
    proxy=$(echo "$log" | sed -nE 's/.*WrappedBDX proxy *: *(0x[0-9a-fA-F]{40}).*/\1/p' | tail -1)
    impl=$(echo "$log" | sed -nE 's/.*WrappedBDX impl *: *(0x[0-9a-fA-F]{40}).*/\1/p' | tail -1)
    [ -n "$proxy" ] && [ -n "$impl" ] || die "no addresses in the forge output"
    [ "$(lc "$proxy")" = "$(lc "$EXPECTED_PROXY")" ] || die "the proxy is at $proxy, not $EXPECTED_PROXY"
    # Read the code hash from the chain, not from the simulation.
    codehash=$(cast keccak "$(cast code "$impl" --rpc-url "$RPC")")
    echo "on-chain impl code hash: $codehash"
    echo "deployed from block    : $start"
    if [ -n "${OUT:-}" ]; then
      { echo "WBDX=$proxy"; echo "EVM_START_BLOCK=$start"
        echo "PER_TX_MAX=$PER_TX_MAX"; echo "WINDOW_MINT_CAP=$WINDOW_MINT_CAP"
        echo "RELEASE_FEE=$REDEMPTION_FEE"
        echo "WBDX_IMPLEMENTATION=$impl"; echo "WBDX_IMPLEMENTATION_CODEHASH=$codehash"; } >> "$OUT"
      echo "appended the signers' chain values to $OUT"
    fi
    [ "$(lc "$ADMIN")" = "$(lc "$(cast call "$proxy" 'admin()(address)' --rpc-url "$RPC")")" ] ||
      echo "NEXT: $ADMIN must call acceptAdmin() on $proxy to become the admin"
    ;;

  verify)
    chain_check
    [ $# -eq 1 ] || die "usage: verify <proxy address>"
    : "${DEPLOYER:?set DEPLOYER to the account that deployed it}"
    forge script script/DeployTestnet.s.sol --rpc-url "$RPC" --sig 'verify(address)' "$1" 2>&1 |
      sed -n '/== Logs ==/,/^$/p;/Error\|revert/p'
    ;;

  *)
    sed -n '2,32p' "$0" | sed 's/^# \{0,1\}//'
    exit 1
    ;;
esac
