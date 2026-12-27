# Attended Proxmox helper. Only the enrolled VM's tap devices are affected.
# The SSH channel owns the lifetime of the guard and both test endpoints.
import contextlib, hashlib, ipaddress, json, os, re, select, signal, subprocess, sys, time

def require(condition):
    if not condition:
        raise RuntimeError('Unconfirmed topology')

def run(*args):
    p = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.DEVNULL, timeout=15, check=True)
    return p.stdout.decode().strip()

def master(port):
    return os.path.basename(os.readlink('/sys/class/net/'+port+'/master'))

def permitted_request(x):
    require(type(x) is dict and set(x)=={'id','slot','mac','src','port','dst','config','point'})
    require(type(x['id']) is int and 100 <= x['id'] <= 999999)
    require(type(x['slot']) is int and x['slot'] in (1,2))
    require(type(x['port']) is int and 1024 <= x['port'] <= 65535)
    for field in ['src','dst']:
        require(str(ipaddress.IPv4Address(x[field]))==x[field])
    require(x['src'] != x['dst'] and re.fullmatch('(?:[0-9a-f]{2}:){5}[0-9a-f]{2}',x['mac']))
    require(all(re.fullmatch('[a-f0-9]{64}',x[k]) for k in ['point','config']))

def validate_host(x):
    vm=str(x['id'])
    config=run('qm','config',vm,'--current')+'\n'
    require(hashlib.sha256(config.encode()).hexdigest()==x['config'])
    require(run('qm','status',vm)=='status: running')
    require(not re.search('^[+-]',run('qm','pending',vm),re.M))
    fields=dict(l.split(': ',1) for l in config.splitlines() if ': ' in l)
    require(fields['name']=='F5BIGIP'+str(x['slot']))
    require(fields['net0'].lower().startswith('virtio='+x['mac']+','))
    n=5 if x['slot']==1 else 3
    require(sorted(k for k in fields if re.fullmatch('net[0-9]+',k))==['net'+str(i) for i in range(n)])
    require(all('bridge=vmbr0' in fields['net'+str(i)].split(',') for i in range(n)))
    vol=run('pvesm','path',fields['virtio0'].split(',')[0])
    require(vol.startswith('/dev/zvol/') and vol.endswith('/vm-'+vm+'-disk-0'))
    point=vol[len('/dev/zvol/'):]+'@studio94service'
    require(hashlib.sha256(run('zfs','get','-Hpo','value','guid',point).encode()).hexdigest()==x['point'])
    return ['tap'+vm+'i'+str(i) for i in range(n)]

def quarantine(stack,port,x):
    require('clsact' not in run('tc','qdisc','show','dev',port))
    run('tc','qdisc','add','dev',port,'clsact')
    stack.callback(run,'tc','qdisc','del','dev',port,'clsact')
    # Frames to the guest. Permit only ARP and the already pinned SSH transport.
    cmd=['tc','filter','add','dev',port,'egress']
    run(*cmd,'protocol','arp','pref','10','matchall','action','pass')
    run(*cmd,'protocol','ip','pref','20','flower','ip_proto','tcp','src_ip',x['src'],
        'dst_ip',x['dst'],'src_port',str(x['port']),'dst_port','22','action','pass')
    run(*cmd,'protocol','all','pref','30','matchall','action','drop')
    return filters(port)

def filters(port):
    data=run('tc','-j','filter','show','dev',port,'egress')
    rules=json.loads(data)
    require({r['pref'] for r in rules}=={10,20,30})
    return data

def isolate(stack,port,bridge,side):
    require(master(port)=='vmbr0')
    run('ip','link','add',bridge,'type','bridge')
    stack.callback(run,'ip','link','del',bridge)
    run('ip','link','set',bridge,'up')
    run('ip','link','set',port,'nomaster')
    stack.callback(run,'ip','link','set',port,'master','vmbr0')
    run('ip','link','set',port,'master',bridge)
    if not side:
        return
    ns='st94'+side
    peer='st94v'+side
    run('ip','netns','add',ns)
    stack.callback(run,'ip','netns','del',ns)
    run('ip','link','add',peer,'type','veth','peer','name','eth0','netns',ns)
    stack.callback(run,'ip','link','del',peer)
    run('ip','link','set',peer,'master',bridge)
    run('ip','link','set',peer,'up')
    run('ip','-n',ns,'link','set','lo','up')
    run('ip','-n',ns,'link','set','eth0','up')
    for addr in (['198.18.77.2'] if side=='client' else ['198.18.78.4','198.18.78.5']):
        run('ip','-n',ns,'addr','add',addr+'/29','dev','eth0')

backend="""
import http.server,threading
class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Length','1')
        self.end_headers()
        self.wfile.write(self.server.label)
    def log_message(self,*args):
        pass
servers=[]
for addr,label in [('198.18.78.4',b'A'),('198.18.78.5',b'B')]:
    s=http.server.ThreadingHTTPServer((addr,8443),Origin)
    s.label=label
    threading.Thread(target=s.serve_forever,daemon=True).start()
    servers.append(s)
threading.Event().wait()
"""

def stop(proc):
    proc.terminate()
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=3)

def protect(x):
    permitted_request(x)
    ports=validate_host(x)
    require(all(master(p)=='vmbr0' for p in ports))
    require(not any(os.path.exists('/run/netns/st94'+s) for s in ['client','backend']))
    before=run('tc','qdisc','show','dev',ports[0])
    with contextlib.ExitStack() as stack:
        saved=quarantine(stack,ports[0],x)
        for i,p in enumerate(ports[1:],1):
            isolate(stack,p,'st94br'+str(i),{1:'client',2:'backend'}.get(i))
        server=subprocess.Popen(['ip','netns','exec','st94backend','python3','-c',backend],
                                stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        stack.callback(stop,server)
        time.sleep(0.6)
        until=time.monotonic()+540
        while True:
            require(server.poll() is None and master(ports[0])=='vmbr0')
            require(filters(ports[0])==saved)
            for i,p in enumerate(ports[1:],1):
                bridge='st94br'+str(i)
                require(master(p)==bridge)
                expected={p}
                if i<=2:
                    expected.add('st94v'+('client' if i==1 else 'backend'))
                require(set(os.listdir('/sys/class/net/'+bridge+'/brif'))==expected)
            print('ISOLATED',flush=True)
            ready,_,_=select.select([sys.stdin],[],[],max(0,until-time.monotonic()))
            require(ready)
            cmd=sys.stdin.readline()
            if cmd=='release\n':
                break
            require(cmd=='confirm\n')
    require(validate_host(x)==ports and all(master(p)=='vmbr0' for p in ports))
    require(run('tc','qdisc','show','dev',ports[0])==before)
    require(not any(os.path.exists('/run/netns/st94'+s) for s in ['client','backend']))
    print('RESTORED',flush=True)

if __name__=='__main__':
    def interrupt(*_):
        raise InterruptedError()
    for sig in (signal.SIGHUP,signal.SIGTERM):
        signal.signal(sig,interrupt)
    protect(json.loads(sys.stdin.readline(1024)))
