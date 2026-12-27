// One persistent socket and 120 independently opened sockets. Never
// reconnect a failed persistent socket and never retry a missing response.
export const trafficProgram=`import http.client,time,threading,json
faults=[]
started=time.monotonic()
def fault(reuse,kind):
 faults.append(['existing' if reuse else 'fresh',kind,int((time.monotonic()-started)*1000)])
 return 'X'
def get(reuse=False,c=None):
 if not c: c=http.client.HTTPConnection("198.18.77.3",80,timeout=0.45)
 try:
  c.request('GET','/',headers={'Connection':'keep-alive' if reuse else 'close'})
  r=c.getresponse()
  b=r.read(8)
  return b.decode() if r.status==200 and b in [b'A',b'B'] else fault(reuse,'unexpected_response')
 except TimeoutError:
  return fault(reuse,'timeout')
 except (OSError,http.client.HTTPException):
  return fault(reuse,'connection_error')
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
print(''.join(new),''.join(keep),int(c.sock is sock))
print(json.dumps(faults))`;


// Additional independent socket for automatic takeover. A long timeout can
// distinguish a client deadline from a confirmed reset. Never replace the
// primary one-second observations or reconnect this socket.
export const patientProgram=`import http.client,time
c=http.client.HTTPConnection('198.18.77.3',80,timeout=32)
sock=None
count=0
delay=0
try:
 for i in range(115):
  if sock and c.sock is not sock: raise RuntimeError()
  a=time.monotonic()
  c.request('GET','/',headers={'Connection':'keep-alive'})
  r=c.getresponse()
  if r.status!=200 or r.read(8)!=b'B' or c.sock is None: raise RuntimeError()
  if sock is None:
   sock=c.sock
   print("BOUND")
  if c.sock is not sock: raise RuntimeError()
  delay=max(delay,int(1000*(time.monotonic()-a)))
  count+=1
  time.sleep(0.2)
 print('survived',count,delay)
except Exception as err:
 print(type(err).__name__,count,delay)
finally:c.close()`;

export {transition,assessPairedRun} from '../lib/rc94-results.mjs';
