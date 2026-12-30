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

def permitted_request(x,copy=False,*,module=False):
    require(type(copy) is bool and type(module) is bool and (copy or not module))
    fields={'id','slot','mac','src','port','dst','config','point'}
    if copy:
        fields.update(('disposableCopy','stage'))
    if module:
        fields.update(('modules','target'))
    require(type(x) is dict and set(x)==fields)
    if copy:
        require(x['disposableCopy'] is True and x['stage'] in ('provision','guard') and (module or x['slot']==2))
    require(type(x['id']) is int and 100 <= x['id'] <= 999999)
    require(type(x['slot']) is int and x['slot'] in (1,2))
    require(type(x['port']) is int and 1024 <= x['port'] <= 65535)
    for field in ['src','dst']:
        require(str(ipaddress.IPv4Address(x[field]))==x[field])
    require(x['src'] != x['dst'] and re.fullmatch('(?:[0-9a-f]{2}:){5}[0-9a-f]{2}',x['mac']))
    require(all(re.fullmatch('[a-f0-9]{64}',x[k]) for k in ['point','config']))
    if module:
        require(x['modules'] in ('asm,ltm','apm,ltm','afm,asm,avr,gtm,ltm','apm,asm,ltm','cgnat,ltm','fps,ltm','gtm,lc,ltm'))
        require(x['target']==hashlib.sha256(x['dst'].encode()).hexdigest())

def validate_host(x,copy=False,*,module=False):
    require(type(copy) is bool and type(module) is bool and (copy or not module))
    vm=str(x['id'])
    # Every handoff still reads all guards. Overlap independent read-only
    # queries for this one VM. Never cache an answer across handoffs.
    def reads(*commands):
        if not module:
            return [run(*command) for command in commands]
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=3) as pool:
            jobs=[pool.submit(run,*command) for command in commands]
            return [job.result() for job in jobs]
    raw,status,pending=reads(('qm','config',vm,'--current'),('qm','status',vm),('qm','pending',vm))
    config=raw+'\n'
    require(hashlib.sha256(config.encode()).hexdigest()==x['config'])
    require(status=='status: running')
    require(not re.search('^[+-]',pending,re.M))
    fields=dict(l.split(': ',1) for l in config.splitlines() if ': ' in l)
    require(fields['name']=='F5BIGIP'+str(x['slot']))
    require(fields['net0'].lower().startswith('virtio='+x['mac']+','))
    n=5 if x['slot']==1 else 3
    require(sorted(k for k in fields if re.fullmatch('net[0-9]+',k))==['net'+str(i) for i in range(n)])
    require(all('bridge=vmbr0' in fields['net'+str(i)].split(',') for i in range(n)))
    drive=fields['virtio0'].split(',')[0]
    if module:
        require(re.fullmatch(r'[a-zA-Z0-9_.-]+:vm-'+vm+'-disk-1069',drive))
        vol,source_path=reads(('pvesm','path',drive),('pvesm','path',drive.rsplit('-',1)[0]+'-0'))
    else:
        vol=run('pvesm','path',drive)
    require(vol.startswith('/dev/zvol/'))
    if copy:
        # Neither copy mode may select a disk or snapshot supplied in a
        # request. Keep the secondary-only WAF path separate from lab runs.
        require(module or (x['slot']==2 and fields['name']=='F5BIGIP2'))
        suffix='1069' if module else '9497'
        snapshot='studio106lab' if module else 'studio10waf'
        require(len(fields)==sum(': ' in line for line in config.splitlines()))
        require(re.fullmatch(r'[a-zA-Z0-9_.-]+:vm-'+vm+'-disk-'+suffix,drive))
        require(vol.endswith('/vm-'+vm+'-disk-'+suffix))
        if module:
            require(sum(value.split(',')[0]==drive for value in fields.values())==1)
        source=drive.rsplit('-',1)[0]+'-0'
        require(fields.get('unused1')==source)
        require(sum(value.split(',')[0]==source for value in fields.values())==1)
        original=source_path if module else run('pvesm','path',source)
        require(original==vol.rsplit('-',1)[0]+'-0')
        dataset=original[len('/dev/zvol/'):]
        point=dataset+'@'+snapshot
        require(run('zfs','get','-Hpo','value','origin',vol[len('/dev/zvol/'):])==point)
        require(run('zfs','get','-Hpo','value','written@'+snapshot,dataset)=='0')
    else:
        require(vol.endswith('/vm-'+vm+'-disk-0'))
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
    # The namespace is disposable but BIG-IP can retain neighbor entries
    # across successive tests. Reuse a locally administered address only
    # inside each isolated point-to-point test segment.
    address={'client':'02:00:00:94:01:02','backend':'02:00:00:94:02:04'}[side]
    run('ip','-n',ns,'link','set','eth0','address',address)
    run('ip','-n',ns,'link','set','eth0','up')
    for addr in (['198.18.77.2'] if side=='client' else ['198.18.78.4','198.18.78.5']):
        run('ip','-n',ns,'addr','add',addr+'/29','dev','eth0')

backend="""
import http.server,threading,time,os,queue
# The client and the origin use separate SSH channels. The controller may
# block while collecting the 16 samples. Never block an origin handler on
# its stderr channel. Only optional numeric trace events may be dropped.
traces=queue.Queue(maxsize=128)
def drain():
    while True:
        sample,elapsed,phase=traces.get()
        try:
            # Single short write with no shared Python stream buffer.
            os.write(2,('ST94ORIGIN %d %d %s\\n'%(sample,elapsed,phase)).encode('ascii'))
        except OSError:
            pass
        finally:
            traces.task_done()

def trace(sample,start,phase):
    elapsed=int(time.monotonic()*1000000)-start
    if 0<=elapsed<1000000000:
        try:
            traces.put_nowait((sample,elapsed,phase))
        except queue.Full:
            pass

class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        sample=self.headers.get('X-Studio-Sample','')
        start=self.headers.get('X-Studio-Start','')
        timed=(len(sample)<=2 and sample.isascii() and sample.isdecimal() and 1<=int(sample)<=16
               and len(start)<=18 and start.isascii() and start.isdecimal())
        if timed:
            trace(int(sample),int(start),'received')
        self.send_response(200)
        self.send_header('Content-Length','1')
        self.end_headers()
        self.wfile.write(self.server.label)
        if timed:
            trace(int(sample),int(start),'sent')
    def log_message(self,*args):
        pass
threading.Thread(target=drain,daemon=True).start()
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

def protect(x,copy=False,*,module=False):
    permitted_request(x,copy,module=module)
    ports=validate_host(x,copy,module=module)
    require(all(master(p)=='vmbr0' for p in ports))
    require(not any(os.path.exists('/run/netns/st94'+s) for s in ['client','backend']))
    before=run('tc','qdisc','show','dev',ports[0])
    with contextlib.ExitStack() as stack:
        saved=quarantine(stack,ports[0],x)
        for i,p in enumerate(ports[1:],1):
            isolate(stack,p,'st94br'+str(i),{1:'client',2:'backend'}.get(i))
        server=subprocess.Popen(['ip','netns','exec','st94backend','python3','-c',backend],
                                stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=sys.stderr)
        stack.callback(stop,server)
        time.sleep(0.6)
        until=time.monotonic()+(920 if module and x['stage']=='guard' else 540)
        while True:
            if copy:
                require(validate_host(x,True,module=module)==ports)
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
    require(validate_host(x,copy,module=module)==ports and all(master(p)=='vmbr0' for p in ports))
    require(run('tc','qdisc','show','dev',ports[0])==before)
    require(not any(os.path.exists('/run/netns/st94'+s) for s in ['client','backend']))
    print('RESTORED',flush=True)

if __name__=='__main__':
    def interrupt(*_):
        raise InterruptedError()
    for sig in (signal.SIGHUP,signal.SIGTERM):
        signal.signal(sig,interrupt)
    args=sys.argv[1:]
    require(args in ([],['disposable-copy'],['module-copy']))
    protect(json.loads(sys.stdin.readline(1024)),bool(args),module=args==['module-copy'])
