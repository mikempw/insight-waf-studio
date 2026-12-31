# Fixed isolated-copy trial. The proposal comes from the controller binary,
# never a policy supplied by the operator. Only on-box reads of installed
# vendor metadata are used. Do not follow response links or request secrets.
sig_help(){
 local text
 helper=$(PATH=/usr/bin:/bin:/usr/local/bin command -v restcurl) || { echo 'HOLD CATALOG_HELPER';return 1; }
 case "$helper" in /usr/bin/restcurl|/bin/restcurl|/usr/local/bin/restcurl) :;; *) return 1;; esac
 text=$(PAGER=cat timeout -k 1 10 tmsh -q help asm policy 2>/dev/null) || return 1
 # This TMOS help describes load policy NAME file PATH. The json-file
 # keyword in the same help belongs to save, never to load.
 python3 -I -S -B -c '
import re,sys
text=" ".join(re.sub(r"\x1b\[[0-9;]*m","",sys.stdin.read(131072)).lower().split())
if not re.search(r"(?:^| )load (?:asm )?policy\b(?:(?!\bsave\b).){0,550}(?: |\[)file (?:\[filename\]|/)",text):
 sys.exit(1)
print("SUPPORTED")
' <<<"$text" | grep -Fx SUPPORTED >/dev/null
}
sig_inventory(){
 local view=$1 marker
 [[ $view = before || $view = after ]] || return 1
 marker=$(timeout -k 2 145 python3 -I -S -B -c '
import json,re,subprocess,sys
helper=sys.argv[2]
if helper not in ("/usr/bin/restcurl","/bin/restcurl","/usr/local/bin/restcurl"): sys.exit(1)
def need(ok):
 if not ok:
  print("CATALOG_CHECK",sys._getframe(1).f_lineno,sys._getframe(2).f_lineno if sys._getframe(1).f_back else 0)
  sys.exit(1)
def unique(pairs):
 out={}
 for k,v in pairs:
  need(k not in out)
  out[k]=v
 return out
def page_at(path):
 # Fixed local read helper only. Never use credentials, links or paths from JSON.
 data=subprocess.check_output([helper,"-X","GET",path],timeout=12,stderr=subprocess.DEVNULL)
 need(0<len(data)<=4194304)
 page=json.loads(data.decode("utf-8"),object_pairs_hook=unique)
 need(type(page) is dict and not page.get("error"))
 return page
def one(path):
 page=page_at(path)
 need(not page.get("nextLink"))
 need(type(page.get("totalItems")) is int and page["totalItems"]==1)
 rows=page["items"]
 need(type(rows) is list and len(rows)==1 and type(rows[0]) is dict)
 return rows[0]
def resource(row):
 key=row["id"]
 need(type(key) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,160}",key))
 return key
catalog=one("/tm/asm/signatures?$filter=signatureId%20eq%20200000001&$top=2&$select=id,signatureId,revision,isUserDefined")
vendor=resource(catalog)
need(str(catalog["signatureId"])=="200000001" and catalog["isUserDefined"] is False)
rev=str(catalog["revision"])
need(re.fullmatch(r"[1-9][0-9]{0,14}",rev))
if sys.argv[1]=="after":
 row=one("/tm/asm/policies?$top=2")
 key=resource(row)
 need(row["name"]=="qa_guard" and row["partition"]=="Common" and row.get("fullPath","/Common/qa_guard")=="/Common/qa_guard")
 need(row["enforcementMode"]=="blocking")
 for label in ("virtualServers","manualVirtualServers"):
  need(row.get(label,[])==[])
 # This VE does not reliably filter policy rules by the numeric vendor ID.
 # Enumerate the fixed local collection. Never follow a returned URL.
 found=[]
 options=[]
 seen=set()
 total=None
 for n in range(80):
  page=page_at("/tm/asm/policies/"+key+"/signatures?$top=1000&$skip="+str(len(seen)))
  count=page.get("totalItems")
  need(type(count) is int and 0<count<=80000)
  if total is None: total=count
  rows=page.get("items")
  need(total==count and type(rows) is list and 0<len(rows)<=1000)
  for item in rows:
   need(type(item) is dict)
   ref=item.get("signatureReference",{})
   need(type(ref) is dict)
   m=re.fullmatch(r"(?:https://localhost)?/mgmt/tm/asm/signatures/([a-zA-Z0-9_-]{1,160})(?:\?ver=[0-9.]+)?",ref.get("link",""))
   need(m and m.group(1) not in seen)
   seen.add(m.group(1))
   if m.group(1)==vendor: found.append(item)
   if len(options)<4:
    options.append((m.group(1),item))
  need(len(seen)<=total and bool(page.get("nextLink"))==(len(seen)<total))
  if len(seen)==total: break
 if len(seen)==total and not found:
  for rid,sample in options:
   candidate=page_at("/tm/asm/signatures/"+rid+"?$select=id,signatureId,isUserDefined,revision")
   code=str(candidate.get("signatureId"))
   if candidate.get("id")==rid and candidate.get("isUserDefined") is False and re.fullmatch(r"2[0-9]{8}",code):
    def tri(k):
     if not k in sample: return "M"
     if sample[k] is True or sample[k]=="true":return "T"
     if sample[k] is False or sample[k]=="false":return "F"
     return "X"
    print("VENDOR_OPTION",code,"".join(tri(k) for k in ("enabled","performStaging","inPolicy","alarm","block","signatureId")))
    sys.exit(1)
  print("CATALOG_CHECK",300,len(options))
  sys.exit(1)
 need(len(seen)==total and len(found)==1)
 rule=found[0]
 need(rule.get("inPolicy") is True or rule.get("inPolicy")=="true")
 need(rule["performStaging"] is False and rule.get("enabled") is True)
 if "revision" in rule: need(str(rule["revision"])==rev)
 joins=0
 for label in ("signatureId","signatureReference","signature"):
  if label not in rule: continue
  v=rule[label]
  if label=="signatureId": need(str(v)=="200000001")
  if label=="signatureReference":
   m=re.fullmatch(r"(?:https://localhost)?/mgmt/tm/asm/signatures/([a-zA-Z0-9_-]{1,160})(?:\?ver=[0-9.]+)?",v["link"])
   need(m and m.group(1)==vendor)
  if label=="signature":
   need("signatureId" in v or "id" in v)
   if "id" in v: need(v["id"]==vendor)
   if "signatureId" in v: need(str(v["signatureId"])=="200000001")
  joins+=1
 need(joins>0)
print("VENDOR",rev)
' "$view" "$helper" </dev/null 2>/dev/null) || {
  if [[ $marker =~ ^VENDOR_OPTION[[:space:]]2[0-9]{8}[[:space:]][MTFX]{6}$ || $marker =~ ^CATALOG_CHECK[[:space:]][0-9]{1,3}[[:space:]][0-9]{1,3}$ ]];then echo "$marker";fi
  return 1
 }
 [[ $marker =~ ^VENDOR\ [1-9][0-9]{0,14}$ ]] || return 1
 if [[ $view = before ]];then vendor_marker=$marker;fi
 [[ $vendor_marker = "$marker" ]]
}
sig_finish(){
 local rc=$?
 trap - EXIT
 trap '' HUP INT TERM
 if [[ $loaded = yes ]];then reverse_once || rc=97;fi
 if [[ $loaded != no ]] || ! baseline;then rc=98;fi
 rm -f -- "$tmp" && [[ ! -e "$tmp" && ! -L "$tmp" ]] || rc=99
 exit "$rc"
}
loaded=no
stable=no
reconciled=no
tmp=$(mktemp /var/tmp/studio-guard.XXXXXXXX.json) || exit 78
trap sig_finish EXIT
trap 'exit 96' HUP INT TERM
printf '%s' "$payload" | base64 -d >"$tmp" && fixed_file && nominal && baseline || exit 80
sig_help || { echo 'HOLD JSON_LOAD';exit 81; }
sig_inventory before && baseline || { echo 'HOLD VENDOR';exit 82; }
echo "$vendor_marker"
approved IMPORT && baseline && nominal && fixed_file || exit 83
loaded=yes
response=$(tmsh -q load asm policy /Common/qa_guard file "$tmp" 2>&1) ||
 { echo 'HOLD IMPORT';exit 84; }
[[ ! "${response,,}" =~ warning|error|invalid:|denied|fail: ]] || { echo 'HOLD IMPORT';exit 85; }
sleep 19 && stable_post && check_inverse && nominal || { echo 'HOLD INVERSE';exit 86; }
readback enabled >/dev/null && retained || { echo 'HOLD MODE';exit 87; }
check_export enabled || {
 issue=$?
 effective=0
 if retained && sig_inventory after && retained;then effective=1;fi
 echo "HOLD EXPORT $issue $effective"
 exit 87
}
retained || exit 87
sig_inventory after && retained || { echo 'HOLD EFFECTIVE';exit 88; }
echo 'SIGNATURE MATCHED'
echo 'INVERSE CLEAN'
approved REMOVE && retained && nominal && readback enabled >/dev/null && check_export enabled >/dev/null &&
 sig_inventory after && retained || exit 89
reverse_once && [[ $reconciled = no ]] || exit 90
echo 'RESTORED no'
