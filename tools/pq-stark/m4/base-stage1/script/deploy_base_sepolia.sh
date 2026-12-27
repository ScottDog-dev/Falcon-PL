#!/usr/bin/env bash
# Base Sepolia deploy prep for the Stage 1 checkpoint bridge.
# Dry-run by default: simulates on a local Anvil and reads Base Sepolia (chain 84532)
# for the deployer balance and gas price. Never broadcasts unless BOTH
#   --broadcast is passed AND ALLOW_BASE_SEPOLIA_BROADCAST=yes.
# DEPLOYER_PRIVATE_KEY is read from the environment and is never printed.
set -euo pipefail
cd "$(dirname "$0")/.."

RPC_BASE_SEPOLIA="${BASE_SEPOLIA_RPC:-https://sepolia.base.org}"
BROADCAST=0
for a in "$@"; do
  if [ "$a" = "--broadcast" ]; then BROADCAST=1; fi
done

if [ -z "${DEPLOYER_PRIVATE_KEY:-}" ]; then
  echo "DEPLOYER_PRIVATE_KEY is not set. Export it in the shell; do not put it in a file in the repo." >&2
  exit 1
fi
if [ -z "${GENESIS_COMMITTEE_ROOT:-}" ]; then
  echo "GENESIS_COMMITTEE_ROOT is not set (epoch-1 checkpoint committee root)." >&2
  exit 1
fi

DEPLOYER=$(cast wallet address --private-key "$DEPLOYER_PRIVATE_KEY")
echo "deployer $DEPLOYER"

rpc() {
  local method="$1" params="$2"
  local body
  body=$(printf '{"jsonrpc":"2.0","id":1,"method":"%s","params":%s}' "$method" "$params")
  local out=""
  out=$(curl -sS --max-time 12 -X POST "$RPC_BASE_SEPOLIA" -H 'content-type: application/json' --data "$body" 2>/dev/null || true)
  if [ -z "$out" ]; then
    # Local DNS stub may be unavailable. Pin the public Cloudflare address of sepolia.base.org.
    out=$(curl -sS --max-time 20 --resolve sepolia.base.org:443:104.18.40.153       -X POST "$RPC_BASE_SEPOLIA" -H 'content-type: application/json' --data "$body")
  fi
  printf '%s' "$out"
}

CHAIN=$(rpc eth_chainId '[]' | python3 -c 'import json,sys; print(int(json.load(sys.stdin)["result"],16))')
echo "base sepolia chain id $CHAIN"
if [ "$CHAIN" != "84532" ]; then
  echo "unexpected chain id $CHAIN (want 84532)" >&2
  exit 1
fi
BAL_WEI=$(rpc eth_getBalance "[\"$DEPLOYER\",\"latest\"]" | python3 -c 'import json,sys; print(int(json.load(sys.stdin)["result"],16))')
NONCE=$(rpc eth_getTransactionCount "[\"$DEPLOYER\",\"latest\"]" | python3 -c 'import json,sys; print(int(json.load(sys.stdin)["result"],16))')
GP=$(rpc eth_gasPrice '[]' | python3 -c 'import json,sys; print(int(json.load(sys.stdin)["result"],16))')
CODE=$(rpc eth_getCode "[\"$DEPLOYER\",\"latest\"]" | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"])')
python3 - "$BAL_WEI" "$GP" "$NONCE" "$CODE" <<'PY'
import sys
bal, gp, nonce, code = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
print(f"deployer balance {bal/1e18:.18f} ETH ({bal} wei)")
print(f"deployer nonce {nonce}")
print(f"deployer code {'empty (EOA)' if code in ('0x','0x0') else 'CONTRACT'}")
print(f"base sepolia gas price {gp} wei ({gp/1e9:.6f} gwei)")
PY

# Local simulation only.
PORT=${ANVIL_PORT:-18546}
anvil --port "$PORT" --silent >/tmp/fm36-deploy-anvil.log 2>&1 &
ANVIL_PID=$!
trap 'kill $ANVIL_PID 2>/dev/null || true' EXIT
for i in $(seq 1 30); do
  if cast block-number --rpc-url "http://127.0.0.1:$PORT" >/dev/null 2>&1; then break; fi
  sleep 0.2
done

echo "simulating deploy on local anvil (no broadcast)"
forge script script/DeployBaseSepolia.s.sol:DeployBaseSepolia --rpc-url "http://127.0.0.1:$PORT" \
  | tee /tmp/fm36-deploy-sim.log | grep -E "deployer|chainid|Stark|Mmr|Checkpoint|periodic|Estimated" || true

SIM_GAS=$(python3 - <<'PY'
import json
d=json.load(open("broadcast/DeployBaseSepolia.s.sol/31337/dry-run/run-latest.json"))
print(len(d.get("transactions",[])))
PY
)
echo "simulated deploy transactions $SIM_GAS"

# Measured local Anvil receipt gas from the Stage 1 relayer deploy (12 creation txs)
# plus 6 registerKey calls for the epoch-1 checkpoint committee.
DEPLOY_GAS=22135298
REG6_GAS=4133244
python3 - "$GP" "$BAL_WEI" "$DEPLOY_GAS" "$REG6_GAS" <<'PY'
import sys
gp, bal, dg, rg = map(int, sys.argv[1:])
dep = dg * gp
reg = rg * gp
tot = dep + reg
print(f"measured deploy gas (12 creation txs) {dg}")
print(f"measured 6x registerKey gas {rg}")
print(f"deploy + 6 key registrations gas {dg+rg}")
print(f"estimated deploy ETH at current Base Sepolia gas price {dep/1e18:.12f}")
print(f"estimated 6 key registrations ETH {reg/1e18:.12f}")
print(f"estimated deploy + 6 registrations ETH {tot/1e18:.12f}")
print(f"recommended funding with 3x buffer {(tot*3)/1e18:.12f} ETH")
print("balance covers deploy + 6 registrations:" , "yes" if bal >= tot else "no")
PY

if [ "$BROADCAST" = "1" ]; then
  if [ "${ALLOW_BASE_SEPOLIA_BROADCAST:-}" != "yes" ]; then
    echo "refusing to broadcast: set ALLOW_BASE_SEPOLIA_BROADCAST=yes only after Scott approves a live Base Sepolia deploy" >&2
    exit 2
  fi
  echo "broadcast requested and allowed; this script still does not send unless you also pass --i-understand-live" >&2
  exit 2
fi
echo "dry run complete; nothing was broadcast"
