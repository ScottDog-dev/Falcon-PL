#!/usr/bin/env bash
# Generate the Bitcoin-side BitVM2 v3 Groth16 proof for one withdrawal.
# Works before and after Falcon's switch to sha256-direct-v1. Submits nothing.
#
#   fpl-operator-bitcoin-proof.sh --note-id N --pegout-txid DISPLAY --out DIR [--saved-input FILE]
# Env: FPL_OP_FALCON_CTL, FPL_OP_FALCON_RPC, FPL_V3_ZKEY, FPL_V3_VK_JSON,
#      FPL_OP_BIN_DIR, optional FPL_ATTEST, FPL_SETUP, SNARKJS,
#      optional FPL_OP_PROOF_DIR (the deployment's FPL_PROOF_DIR; its vk.bin must match).
# Writes a separate DIR/{vk.bin,proof.bin,public.bin,binding_commit.hex,bitcoin-input.json}.
set -euo pipefail
BIN=${FPL_OP_BIN_DIR:-$(cd "$(dirname "$0")" && pwd)}
A=${FPL_ATTEST:-$BIN/falcon-pl-bitvm2-attest}
S=${FPL_SETUP:-$BIN/falcon-pl-bitvm2-setup}
X=${SNARKJS:-npx snarkjs}
note=; pegout=; out=; saved=
while [[ $# -gt 0 ]]; do
  [[ $# -ge 2 ]] || { echo "missing value for $1" >&2; exit 2; }
  case "$1" in
    --note-id) note=$2 ;;
    --pegout-txid) pegout=$2 ;;
    --out) out=$2 ;;
    --saved-input) saved=$2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift 2
done
[[ -n "$note" && -n "$pegout" && -n "$out" ]] || {
  echo "usage: fpl-operator-bitcoin-proof.sh --note-id N --pegout-txid DISPLAY --out DIR [--saved-input FILE]" >&2; exit 2;
}
: "${FPL_V3_ZKEY:?FPL_V3_ZKEY is required (Bitcoin BitVM2 v3 proving key)}"
: "${FPL_V3_VK_JSON:?FPL_V3_VK_JSON is required (Bitcoin BitVM2 v3 verification key)}"
if [[ -e "$out" ]]; then
  [[ -d "$out" && -z "$(ls -A "$out")" ]] || { echo "output directory $out already exists and is not empty" >&2; exit 1; }
fi
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
mkdir -p "$W/proof"
if [[ -n "$saved" ]]; then
  cp "$saved" "$W/input.json"
else
  : "${FPL_OP_FALCON_CTL:?FPL_OP_FALCON_CTL is required without --saved-input}"
  : "${FPL_OP_FALCON_RPC:?FPL_OP_FALCON_RPC is required without --saved-input}"
  "$FPL_OP_FALCON_CTL" --addr "$FPL_OP_FALCON_RPC" status > "$W/status.json"
  $A bitcoin-input --status "$W/status.json" --note-id "$note" --pegout-txid "$pegout" --out "$W/input.json" >/dev/null
fi
python3 - "$W/input.json" "$note" "$pegout" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
if d.get("purpose") != "bitcoin-dispute-v3":
    sys.exit("not a Bitcoin dispute input")
if d.get("note_id") != sys.argv[2] or str(d.get("pegout_txid_display", "")).lower() != sys.argv[3].lower():
    sys.exit("Bitcoin dispute input is for a different withdrawal or peg-out")
PY
$S v3-wtns --input "$W/input.json" --out "$W/w.wtns" --binding-out "$W/proof/binding_commit.hex" >/dev/null
$X groth16 prove "$FPL_V3_ZKEY" "$W/w.wtns" "$W/proof-snark.json" "$W/public.json"
$S vk-import --vk "$FPL_V3_VK_JSON" --out-bin "$W/proof/vk.bin" >/dev/null
$S proof-import --vk "$FPL_V3_VK_JSON" --proof "$W/proof-snark.json" --public "$W/public.json" \
  --out-bin "$W/proof/proof.bin" --public-bin "$W/proof/public.bin" > "$W/import.json"
python3 - "$W" "${FPL_OP_PROOF_DIR:-}" <<'PY'
import json, os, sys
w, deployment = sys.argv[1:]
d = json.load(open(os.path.join(w, "input.json")))
imp = json.load(open(os.path.join(w, "import.json")))
if imp.get("verifies") is not True:
    sys.exit("Bitcoin Groth16 proof does not verify")
binding = bytes.fromhex(open(os.path.join(w, "proof", "binding_commit.hex")).read().strip())
if binding.hex() != d.get("binding_commit_hex"):
    sys.exit("Bitcoin binding commitment differs from the ledger statement")
import hashlib
h = bytearray(hashlib.sha256(b"FPL3" + bytes.fromhex(d["pegout_txid_display"]) + binding).digest())
h[0] &= 0x1f
if [x.lower() for x in imp.get("public_be", [])] != [h.hex()]:
    sys.exit("Bitcoin proof public input is not bound to this peg-out")
if deployment:
    vk = open(os.path.join(deployment, "vk.bin"), "rb").read()
    if vk != open(os.path.join(w, "proof", "vk.bin"), "rb").read():
        sys.exit("Bitcoin verification key differs from the deployment key")
PY
cp "$W/input.json" "$W/proof/bitcoin-input.json"
mkdir -p "$out"
cp "$W"/proof/* "$out"/
cat "$W/proof/binding_commit.hex"; echo
