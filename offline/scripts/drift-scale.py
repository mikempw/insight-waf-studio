exec(open('scripts/scale.py').read().split('for mode,args in')[0])
def one(q):
 p=subprocess.run([bin,'review','-'],input=json.dumps(q).encode(),capture_output=True,preexec_fn=restrict)
 return json.loads(p.stdout)
base=''.join('ltm node /Common/n%d { address 10.0.%d.%d connection-limit 1000 }\nltm pool /Common/p%d { members { /Common/n%d:8080 { } } monitor /Common/http }\nltm virtual /Common/v%d { destination /Common/10.1.%d.%d:443 ip-protocol tcp pool /Common/p%d profiles { /Common/tcp { } } }\n'%(i,i//250,i%250+1,i,i,i,i//250,i%250+1,i) for i in range(10000))
tx='modify ltm node n9999 connection-limit 900'
p=one(dict(operation='package',base=base,mode='transaction',change=tx))
assert 'package' in p,p['status']
for op,live,ok in [('preflight',base,True),('preflight',base.replace('/Common/p9999 profiles','/Common/p9998 profiles'),False),('postchange',base.replace('n9999 { address 10.0.39.250 connection-limit 1000','n9999 { address 10.0.39.250 connection-limit 900'),True)]:
 q=dict(operation=op,base=base,current=live,pin=p['pin'],package=p['package'])
 r=one(q);print(op,r['status'],r.get('conflict_count'),r.get('rollback_verified'),flush=True)
 assert r['rollback_verified']==ok
