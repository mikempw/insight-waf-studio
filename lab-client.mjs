import metadata from './package.json' with {type:'json'};
import {spawn} from 'node:child_process';
import {createInterface} from 'node:readline';
import {check} from './public/policy.mjs';
import {trustedLab} from './trusted.mjs';
const version='2025-11-25';
function connect(env){
  const child=spawn(process.execPath,[...process.execArgv,'lab-mcp.mjs'],{
    stdio:['pipe','pipe','ignore'],env:{PATH:'/usr/bin:/bin',HOME:env.HOME,BIND:'127.0.0.1',
      STUDIO_VERIFY_VE:'yes',VE_HOST:env.VE_HOST,VE_USER:env.VE_USER,VE_KEY:env.VE_KEY,VE_PINS:env.VE_PINS}
  });
  let next=0,pending,ended=false;
  function close(){
    if(ended)return;
    ended=true;child.stdin.end();
    if(pending){clearTimeout(pending.timer);pending.reject(Error('Lab MCP session closed. Verify device state before retrying.'));pending=null}
  }
  child.once('exit',close);child.once('error',close);child.stdin.on('error',close);
  createInterface({input:child.stdout}).on('line',line=>{
    try{
      const data=JSON.parse(line);
      if(!pending||data.jsonrpc!=='2.0'||data.id!==pending.id||!data.result)throw Error();
      clearTimeout(pending.timer);pending.resolve(data.result);pending=null;
    }catch{close()}
  });
  function request(method,params={}){
    check(!ended&&!pending,'Lab session unavailable.');
    const id=++next;
    return new Promise((resolve,reject)=>{
      pending={id,resolve,reject,timer:setTimeout(close,220000)};
      child.stdin.write(JSON.stringify({jsonrpc:'2.0',id,method,params})+'\n');
    });
  }
  return {close,async call(name,args){
    if(next===0){
      const init=await request('initialize',{protocolVersion:version,clientInfo:{name:'studio',version:metadata.version},capabilities:{}});
      check(init.protocolVersion===version&&init.capabilities.tools,'Unsupported lab protocol.');
      child.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');
      const {tools}=await request('tools/list');
      check(tools.some(t=>t.name===name),'Lab capability unavailable.');
    }
    const result=await request('tools/call',{name,arguments:args});
    const raw=result.content[0].text;
    if(result.isError)throw Error(raw);
    return JSON.parse(raw);
  }};
}
export function labClient(env,valid){
  const host=trustedLab(env,valid).host;
  let session=null,locked=false;
  function discard(owner){
    if(session?.owner===owner){clearTimeout(session.timer);session.pipe.close();session=null}
  }
  return {host,discard,async action(op,body,owner){
    check(host&&valid(owner),'Use the WSL lab launcher and sign in.');
    check(!locked,'Another lab check is in progress.');
    check(op==='inspect'||op==='compare'&&session?.owner===owner,'Inspect this lab first.');
    locked=true;
    try{
      if(op==='inspect'){
        if(session)discard(session.owner);
        session={owner,pipe:connect(env)};
      }
      clearTimeout(session.timer);
      const r=await session.pipe.call(op==='inspect'?'bigip_lab_inspect':'bigip_lab_validate_transaction',body);
      check(valid(owner)&&session?.owner===owner,'Session expired. Inspect the VE before proceeding.');
      if(op==='inspect')session.timer=setTimeout(()=>discard(owner),600000).unref();
      else discard(owner);
      return r;
    }catch(e){discard(owner);throw e}
    finally{locked=false}
  }};
}
