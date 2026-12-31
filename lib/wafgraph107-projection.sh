# Positive readback for a new isolated split trial. No policy content,
# arbitrary expressions, caller-supplied selectors or output from the VE.
service_projection(){
 local cmd marker
 cmd='list ltm profile server-ssl /Common/qa_guard_tls defaults-from; list ltm policy /Common/qa_enforce; list ltm node /Common/qa_a address; list ltm node /Common/qa_b address; list ltm pool /Common/qa_pool; list ltm pool /Common/qa_pool load-balancing-mode; list ltm virtual /Common/qa_service'
 marker=$(
  set -o pipefail
  timeout -k 2 35 tmsh -q -c "$cmd" </dev/null 2>&1 | timeout -k 2 40 python3 -I -S -B -c '
import re,sys
def shape():
 vocab=set("ltm profile server-ssl qa_guard_tls { defaults-from serverssl } policy qa_enforce controls asm requires http rules qa_default actions 0 enable qa_guard strategy first-match node qa_a address 192.0.2.81 qa_b 192.0.2.82 pool qa_pool members qa_a:8443 qa_b:8443 monitor https load-balancing-mode round-robin virtual qa_service destination 198.51.100.91:80 ip-protocol tcp profiles websecurity context serverside persist cookie default yes policies source-address-translation type automap qa_a:pcsync-https qa_b:pcsync-https 198.51.100.91:http ordinal 1 session monitor-enabled monitor-disabled state up down unchecked checking all Syntax Error unexpected argument property unknown command invalid was not found invalid-property request http-request asm-enabled asm-disabled asm-auto-policy asm-policy is-internal internal external creation-time last-modified-time last-modified status published legacy draft description vs-index mask 255.255.255.255 translate-address translate-port enabled source 0.0.0.0/0 partition Common policies cmp-enabled rate-class rate-limit rate-limit-mode rate-limit-dst rate-limit-src related-rules reject rules security-nat-policy serverssl-use-sni service-down-immediate-action service-policy snat snatpool ASM_qa_guard ASM_qa_enforce ASM_qa_service asm ASM asm-policy bot-defense webacceleration web-security oneconnect httpcompression http2 asm-auto-policy protocol-inspection security-log-profiles security-nat-policy profile-associations disabled none tcp-wan-optimized tcp-lan-optimized classification analytics request-log stream fix dns statistics default persist local-traffic policies".split())
 def safe(t):
  if t.startswith("/Common/"): t=t[8:]
  if t in vocab: return t
  if t.startswith(chr(34)) and t.endswith(chr(34)) and t.strip(chr(34)).replace("/Common/","") in vocab: return "Q"+t.strip(chr(34)).replace("/Common/","")
  if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}:[0-9]{2}:[0-9]{2}:[0-9]{2}",t): return "DATE"
  if re.fullmatch(r"[0-9]+",t): return "NUMBER"
  return "X"
 return " ".join(safe(t) for t in raw.decode("ascii","replace").split()[:320])
def need(ok):
 if not ok:
  print("GRAPH_CHECK",sys._getframe(1).f_lineno,sys._getframe(2).f_lineno if sys._getframe(1).f_back else 0,shape())
  sys.exit(1)
raw=sys.stdin.buffer.read(65537)
need(len(raw)<=65536 and re.fullmatch(br"[A-Za-z0-9./:_{} \t\n-]+\n",raw))
tokens=raw.decode("ascii").split()
need(len(tokens)<2048)
def take():
 need(tokens)
 return tokens.pop(0)
def name(word):
 if word.startswith("/Common/"): word=word[8:]
 elif word.startswith("Common/"): word=word[7:]
 need("/" not in word and word not in ["{","}"])
 return word
def block(depth=0):
 need(depth<8 and take()=="{")
 fields={}
 while tokens and tokens[0]!="}":
  key=take()
  need(key not in fields and key!="{" and tokens)
  if tokens[0]=="{": value=block(depth+1)
  elif key in ("asm","http","enable","request") or tokens[0]=="}": value=True
  else: value=take()
  fields[key]=value
 need(take()=="}")
 return fields
def obj(header,identity):
 for part in header.split(): need(take()==part)
 need(name(take())==identity)
 return block()
def refs(mapping):
 need(type(mapping) is dict)
 reduced={name(k):v for k,v in mapping.items()}
 need(len(reduced)==len(mapping))
 return reduced
def keys(mapping,*fields):
 need(type(mapping) is dict and set(mapping)==set(fields))
def ref(mapping,key,target):
 need(name(mapping[key])==target)
profile=obj("ltm profile server-ssl","qa_guard_tls")
keys(profile,"defaults-from")
ref(profile,"defaults-from","serverssl")
policy=obj("ltm policy","qa_enforce")
if "last-modified" in policy:
 need(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}:[0-9]{2}:[0-9]{2}:[0-9]{2}",policy.pop("last-modified")))
need(policy.pop("status","published")=="published")
keys(policy,"controls","requires","rules","strategy")
need(policy["controls"]=={"asm":True} and policy["requires"]=={"http":True})
ref(policy,"strategy","first-match")
keys(policy["rules"],"qa_default")
rule=policy["rules"]["qa_default"]
need(rule.pop("ordinal","1") in ("0","1"))
keys(rule,"actions")
keys(rule["actions"],"0")
action=rule["actions"]["0"]
need(action.pop("request",True) is True)
keys(action,"asm","enable","policy")
need(action["asm"] is True and action["enable"] is True)
ref(action,"policy","qa_guard")
nodes={"qa_a":"192.0.2.81","qa_b":"192.0.2.82"}
for node in ("qa_a","qa_b"):
 need(obj("ltm node",node)=={"address":nodes[node]})
pool=obj("ltm pool","qa_pool")
need(pool.pop("load-balancing-mode","round-robin")=="round-robin")
keys(pool,"members","monitor")
need(obj("ltm pool","qa_pool")=={"load-balancing-mode":"round-robin"})
ref(pool,"monitor","https")
members=refs(pool["members"])
need(len(members)==2)
for key,member in members.items():
 node,port=key.split(":")
 need(port in ("8443","pcsync-https") and node in nodes)
 # Dynamic state is not a traffic result. Reject forced or user-disabled members.
 need(member.pop("session","monitor-enabled") in ("monitor-enabled","monitor-disabled"))
 need(member.pop("state","unchecked") in ("up","down","unchecked","checking"))
 need(member=={"address":nodes.pop(node)})
need(not nodes)
vip=obj("ltm virtual","qa_service")
for key in ("creation-time","last-modified-time"):
 if key in vip: need(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}:[0-9]{2}:[0-9]{2}:[0-9]{2}",vip.pop(key)))
if "vs-index" in vip: need(re.fullmatch(r"[1-9][0-9]{0,9}",vip.pop("vs-index")))
need(vip.pop("mask","255.255.255.255")=="255.255.255.255")
need(vip.pop("source","0.0.0.0/0")=="0.0.0.0/0")
for key in ("translate-address","translate-port"): need(vip.pop(key,"enabled")=="enabled")
need(vip.pop("serverssl-use-sni","disabled")=="disabled")
need(vip.pop("security-nat-policy","none")=="none")
keys(vip,"destination","ip-protocol","pool","profiles","persist","policies","source-address-translation")
need(name(vip["destination"]) in ("198.51.100.91:http","198.51.100.91:80"))
need(vip["ip-protocol"]=="tcp" and vip["source-address-translation"]=={"type":"automap"})
ref(vip,"pool","qa_pool")
need(refs(vip["persist"])=={"cookie":{"default":"yes"}})
need(refs(vip["policies"])=={"qa_enforce":{}})
profiles=refs(vip["profiles"])
need(profiles.pop("qa_guard_tls")=={"context":"serverside"})
need(profiles.pop("ASM_qa_guard",{})=={})
keys(profiles,"tcp","http","websecurity")
need(all(v in ({},{"context":"all"}) for v in profiles.values()))
need(not tokens)
print("GRAPH_OK")
' 2>/dev/null
 ) || {
  if [[ $marker =~ ^GRAPH_CHECK[[:space:]][0-9]{1,3}[[:space:]][0-9]{1,3}[[:space:]][A-Za-z0-9._:/{}[:space:]-]*$ ]];then echo "$marker";fi
  return 1
 }
 [[ $marker = GRAPH_OK ]]
}
