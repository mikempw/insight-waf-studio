// One persistent socket and 120 independently opened sockets. Never
// reconnect a failed persistent socket and never retry a missing response.
export const trafficProgram=`import http.client,time,threading
def get(reuse=False,c=None):
 if not c: c=http.client.HTTPConnection("198.18.77.3",80,timeout=0.45)
 try:
  c.request('GET','/',headers={'Connection':'keep-alive' if reuse else 'close'})
  r=c.getresponse()
  b=r.read(8)
  return b.decode() if r.status==200 and b in [b'A',b'B'] else 'X'
 except (OSError,http.client.HTTPException):
  return 'X'
 finally:
  if not reuse:c.close()
c=http.client.HTTPConnection("198.18.77.3",80,timeout=1.0)
assert get(True,c)=='B'
sock=c.sock
assert sock and get(True,c)=='B' and c.sock is sock
print('BOUND')
keep=[]
def track():
 for i in range(122):
  if c.sock is not sock: break
  keep.append(get(True,c))
  if c.sock is not sock or keep[-1]!='B': break
  time.sleep(0.2)
t=threading.Thread(target=track)
t.start()
new=[]
for i in range(120):
 new.append(get())
 time.sleep(0.2)
t.join()
print(''.join(new),''.join(keep),int(c.sock is sock))`;

export function transition(line){
 const match=/^([ABX]{120}) ([ABX]{1,122}) ([01])$/.exec(line);
 if(!match||line!==match[0])throw Error('Invalid traffic measurement');
 const [,fresh,existing,same]=match;
 const newFailures=[...fresh].filter(x=>x!=='B').length;
 const established=existing==='B'.repeat(122)&&same==='1';
 return {fresh,existing,same,newFailures,established,
  uninterrupted:newFailures===0&&established};
}
