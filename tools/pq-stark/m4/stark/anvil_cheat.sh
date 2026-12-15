#!/bin/bash
# usage: anvil_cheat.sh label proofs/file.json   -> prints one line: label | first rejected step | revert reason | txs ok/failed
F=/workspace/pqw4/forge; cd $F; PORT=8553
rm -f broadcast/SendW2.s.sol/31337/run-latest.json
~/.foundry/bin/anvil --port $PORT --gas-limit 2000000000 --silent > /workspace/pqw4/anvil_c.log 2>&1 &
APID=$!; sleep 2
KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
TRY=true STARK_FILES=$2 ~/.foundry/bin/forge script script/SendW2.s.sol:SendW2 --rpc-url http://127.0.0.1:$PORT --private-key $KEY --broadcast --slow --skip-simulation --gas-limit 1000000000 --disable-code-size-limit > /workspace/pqw4/send-c-$1.log 2>&1
python3 - "$1" $PORT <<'PY'
import json,sys,urllib.request
lab,port=sys.argv[1],sys.argv[2]
def rpc(m,p):
    r=urllib.request.Request('http://127.0.0.1:%s'%port,json.dumps({'jsonrpc':'2.0','id':1,'method':m,'params':p}).encode(),{'Content-Type':'application/json'})
    return json.loads(urllib.request.urlopen(r,timeout=120).read())
SEL={'verifyTx':None}
n=int(rpc('eth_blockNumber',[])['result'],16); out=[]
for b in range(1,n+1):
    blk=rpc('eth_getBlockByNumber',[hex(b),True])['result']
    for t in blk['transactions']:
        rc=rpc('eth_getTransactionReceipt',[t['hash']])['result']
        out.append((b,t,rc))
ok=sum(1 for _,_,r in out if r['status']=='0x1'); bad=[(b,t,r) for b,t,r in out if r['status']!='0x1']
def name(t):
    d=t.get('input','0x')[:10]; return d
res=[]
for b,t,r in bad:
    reason='?'
    try:
        e=rpc('eth_call',[{'from':t['from'],'to':t['to'],'data':t['input'],'gas':hex(16000000)},hex(b-1)])
        data=e.get('error',{}).get('data') or ''
        if isinstance(data,str) and data.startswith('0x08c379a0'):
            L=int(data[10+64:10+128],16); reason=bytes.fromhex(data[10+128:10+128+2*L]).decode()
        else: reason=(e.get('error',{}).get('message') or 'revert')[:60]
    except Exception as ex: reason='replay failed'
    res.append((name(t),int(r['gasUsed'],16),reason,len(t['input'])//2-1))
print(lab,'| txs ok',ok,'failed',len(bad),'|',res)
PY
kill $APID; wait $APID 2>/dev/null
