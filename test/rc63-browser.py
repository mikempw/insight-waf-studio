"""Replay the fixed service transactions in the shipped worker with network access blocked."""
import json
import os
from pathlib import Path
import subprocess
from playwright.sync_api import sync_playwright

root = Path(__file__).resolve().parents[1]
fixtures = json.loads(subprocess.check_output(["node", "--input-type=module", "-e", """
import {inverses} from './test/rc70-inverse.mjs';
import {services} from './test/rc63-services.mjs';
import {dualUndo} from './test/rc29-network.mjs';
console.log(JSON.stringify({rows:services().concat(inverses()),cleanup:dualUndo.join('\\n')+'\\n'}))
"""], cwd=root))

def route(r):
    if r.request.url == "http://localhost/":
        r.fulfill(content_type="text/html", body="<title>Offline service trials</title>")
    elif r.request.url == "http://localhost/worker.js":
        r.fulfill(content_type="application/javascript", body=(root / "public/offline-worker.js").read_bytes())
    else:
        r.abort()

with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=os.environ["BROWSER"])
    page = browser.new_page()
    page.route("**/*", route)
    page.goto("http://localhost/")
    print(page.evaluate(r"""async ({rows,cleanup})=>{
      const worker=new Worker('/worker.js');
      let reviewed=0,empty=0;
      try{
        for(const {id,stage,commands} of rows){
          const r=await new Promise((resolve,reject)=>{
            const timer=setTimeout(()=>reject(Error('worker timeout')),10000);
            worker.onerror=reject;
            worker.onmessage=e=>{clearTimeout(timer);resolve(e.data)};
            worker.postMessage({mode:7,strict:true,target:'17.5.1.6',network:'',
              base:'#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname lab.example.invalid }\n',change:commands.join('\n')});
          });
          if(r.status!=='PASS'||r.native_verified!==false||r.staged_count!==commands.length)
            throw Error(id+'/'+stage+' transaction failed or wrong staging count');
          if(stage.endsWith('-cleanup')){
            if(r.changes.length||r.change_report.decision!=='NO_CHANGE'||r.rollback_gate.verified)
              throw Error(id+'/'+stage+' cleanup misclassified');
            empty++;
          }else{
            if(!r.rollback_gate.verified||r.generated_rollback.script!==cleanup||
             !r.generated_rollback.matches_baseline||r.change_report.decision!=='REVIEW')
              throw Error(id+'/'+stage+' recovery mismatch');
            reviewed++;
          }
        }
        if(reviewed!==20||empty!==20)throw Error('Incomplete replay');
        return {reviewed,empty,nativeVerified:false};
      }finally{worker.terminate()}
    }""", fixtures))
    browser.close()
