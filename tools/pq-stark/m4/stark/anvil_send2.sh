#!/bin/bash
# usage: anvil_send.sh label file1[,file2...]   (files relative to forge/)
F=/workspace/pqw4/forge; cd $F
PORT=8551
~/.foundry/bin/anvil --port $PORT --gas-limit 2000000000 --code-size-limit 100000 --silent > /workspace/pqw4/anvil.log 2>&1 &
APID=$!; sleep 2
KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
STARK_FILES=$2 ~/.foundry/bin/forge script script/SendW2.s.sol:SendW2 --rpc-url http://127.0.0.1:$PORT --private-key $KEY --broadcast --slow --skip-simulation --gas-limit 1000000000 > /workspace/pqw4/send-$1.log 2>&1
echo "forge exit $?"
python3 - "$1" <<'PY'
import json,sys
d=json.load(open('broadcast/SendW2.s.sol/31337/run-latest.json'))
rows=[]
for t,r in zip(d['transactions'],d['receipts']):
    inp=t['transaction'].get('input') or t['transaction'].get('data')
    rows.append((t.get('function') or t['transactionType'], int(r['gasUsed'],16), (len(inp)-2)//2, int(r['status'],16)))
v=[x for x in rows if x[0] and ('verifyTx' in x[0] or 'submitChunk' in x[0])]
print(sys.argv[1], 'verify txs:', [(x[0].split('(')[0],x[1],x[2],x[3]) for x in v])
print(sys.argv[1], 'SUM gas', sum(x[1] for x in v), 'calldata', sum(x[2] for x in v), 'ntx', len(v), 'max_tx_gas', max(x[1] for x in v), 'all_status_ok', all(x[3]==1 for x in v))
print(sys.argv[1], 'deploy txs:', [(x[0],x[1]) for x in rows if x not in v])
PY
kill $APID; wait $APID 2>/dev/null; echo "anvil $APID stopped"
