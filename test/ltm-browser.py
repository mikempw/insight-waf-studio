"""Run the bundled WASM worker in Chrome against recorded VE outcomes, without device access."""
import json
import os
import subprocess
from pathlib import Path

from playwright.sync_api import sync_playwright

root = Path(__file__).resolve().parents[1]
assets = {
    "/": ("text/html", "<title>Offline LTM qualification</title>"),
    "/worker.js": ("application/javascript", (root / "public/offline-worker.js").read_text()),
    "/repairs.mjs": ("application/javascript", (root / "test/ltm-repair-inputs.mjs").read_text()),
    "/rc29.mjs": ("application/javascript", (root / "test/rc29-inputs.mjs").read_text()),
    "/combinations.mjs": ("application/javascript", (root / "test/rc29-combinations.mjs").read_text()),
    "/listeners.mjs": ("application/javascript", (root / "test/rc29-listeners.mjs").read_text()),
    "/pools.mjs": ("application/javascript", (root / "test/rc29-pools.mjs").read_text()),
    "/associations.mjs": ("application/javascript", (root / "test/rc29-associations.mjs").read_text()),
    "/access.mjs": ("application/javascript", (root / "test/rc29-access.mjs").read_text()),
    "/network.mjs": ("application/javascript", (root / "test/rc29-topology.mjs").read_text()),
    "/cases.mjs": ("application/javascript", (root / "test/ltm-inputs.mjs").read_text()),
}
records = [row for name in ["verdicts", "variants", "web", "corrected"]
           for row in json.loads((root / f"test/ltm-{name}.json").read_text())["rows"]]


dns = json.loads(subprocess.check_output([
    "node", "--input-type=module", "-e",
    "import {expandedCases} from './test/rc30-campaigns.mjs';import {dnsFixtures,selectCases} from './test/ve-corpus.mjs';console.log(JSON.stringify([...dnsFixtures(),...selectCases('virtual-https'),...selectCases('virtual-options'),...selectCases('virtual-modes'),...expandedCases()]))"
], cwd=root))
for name in ["results", "network", "pools", "listeners", "plain", "bound", "access", "dns", "dns-ltm", "waf", "waf-dns"]:
    records.extend(json.loads((root / f"test/rc29-{name}.json").read_text())["rows"])


for name in ["https", "options", "modes"]:
    records.extend(json.loads((root / f"test/rc30-{name}.json").read_text())["rows"])

start = len(records)
suites = json.loads(subprocess.check_output([
    "node", "--input-type=module", "-e",
    "import {campaigns} from './test/rc30-campaigns.mjs';console.log(JSON.stringify(campaigns.map(([suite])=>suite)))"
], cwd=root))
for suite in suites:
    records.extend(json.loads((root / f"test/{suite}.json").read_text())["rows"])
campaign_length = len(records) - start


def serve(route):
    asset = assets.get(route.request.url.removeprefix("http://localhost"))
    if asset is None:
        return route.abort()
    mime, body = asset
    route.fulfill(content_type=mime, body=body)


with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=os.environ["BROWSER"])
    page = browser.new_page()
    page.route("**/*", serve)
    page.goto("http://localhost/")
    summary = page.evaluate("""async ([rows,dns,campaignLength]) => {
      const {buildInputs}=await import('/cases.mjs');
      const {serviceCases,variantCases,webCases}=buildInputs(s=>s);
      const {buildRepairs}=await import('/repairs.mjs');
      const {repairCases}=buildRepairs({serviceCases,variantCases,webCases},s=>s);
      const {buildRC29}=await import('/rc29.mjs');
      const {buildNetwork}=await import('/network.mjs');
      const {rc29Cases}=buildRC29(serviceCases,s=>s);
      const {networkCases}=buildNetwork(s=>s);
      const {buildPools}=await import('/pools.mjs');
      const {poolCases}=buildPools(serviceCases,s=>s);
      const {buildListeners}=await import('/listeners.mjs');
      const {listenerCases}=buildListeners(serviceCases,s=>s);
      const {buildCombinations}=await import('/combinations.mjs');
      const plain=buildCombinations(serviceCases,s=>s);
      const {buildAssociations}=await import('/associations.mjs');
      const bound=buildAssociations(plain,s=>s);
      const {buildAccess}=await import('/access.mjs');
      const access=buildAccess(repairCases,s=>s);
      const all=[...serviceCases,...variantCases,...webCases,...repairCases,...rc29Cases,...networkCases,...poolCases,...listenerCases,...plain.cases,...bound.cases,...access.cases,...dns];
      if(all.length!==rows.length)throw Error('Incomplete inventory');
      const worker=new Worker('/worker.js');
      const counts={services:{PASS:0,REVIEW:0,FAIL:0},modes:{PASS:0,REVIEW:0,FAIL:0},options:{PASS:0,REVIEW:0,FAIL:0},rc30:{PASS:0,REVIEW:0,FAIL:0},rc29:{PASS:0,REVIEW:0,FAIL:0},original:{PASS:0,REVIEW:0,FAIL:0},corrected:{PASS:0,REVIEW:0,FAIL:0}};
      try{
        for(const [i,{text,module}] of all.entries()){
          const row=rows[i];
          const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(text));
          const hex=Array.from(new Uint8Array(bytes),x=>x.toString(16).padStart(2,'0')).join('');
          if(module!==row.module||hex!==row.sha256)throw Error('Input mismatch '+module);
          const r=await new Promise((resolve,reject)=>{
            const timer=setTimeout(()=>reject(Error('Timeout '+module)),10000);
            worker.onmessage=e=>{clearTimeout(timer);resolve(e.data)};
            worker.onerror=reject;
            worker.postMessage({mode:1,strict:true,network:'',target:'17.5.1.6',change:text,
              base:'#TMSH-VERSION: 17.5.1.6\\nsys global-settings { hostname lab.example.invalid }\\n'});
          });
          const corrected=module.startsWith('repair/');
          const group=i>=all.length-campaignLength?counts.services:module.startsWith('modes/')?counts.modes:module.startsWith('option/')?counts.options:module.startsWith('virtual/https/')?counts.rc30:i>=serviceCases.length+variantCases.length+webCases.length+repairCases.length?counts.rc29:corrected?counts.corrected:counts.original;
          if(row.status==='ACCEPTED'&&r.status==='FAIL')throw Error('Unexpected failure '+module);
          if(corrected&&(row.status!=='ACCEPTED'||r.status==='FAIL'))throw Error('Unresolved correction '+module);
          if(!Object.hasOwn(group,r.status)||r.native_verified!==false||
            (row.status!=='ACCEPTED'&&[r.status,r.forward_status].includes('PASS'))||
            (r.status==='PASS'&&r.rollback_gate?.verified!==true))throw Error('Unsafe result '+module);
          group[r.status]++;
        }
        return counts;
      }finally{worker.terminate()}
    }""", [records, dns, campaign_length])
    print("Browser offline outcomes", summary)
    browser.close()
