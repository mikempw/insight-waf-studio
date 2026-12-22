import {readFileSync} from 'node:fs';
import {createHash,randomBytes,timingSafeEqual} from 'node:crypto';
import {check} from './public/policy.mjs';

const roles=['admin','operator','analyst','auditor'];
const publicActions=['session','logout','state'];
const analyze=['save','replay','plan','work-plan','bigip/devices','bigip/probe','bigip/connect','bigip/disconnect','bigip/coverage','bigip/compatibility','bigip/list','bigip/export'];
const operate=['rehearsal/inbox','stage','work-stage',...['status','review','test','guided-status','guided-review','guided-start','guided-stop','guided-run','guided-purge','guided-cancel','guided-emergency','guided-recover'].map(k=>'sandbox/'+k)];
const admin=['rehearsal/approve','rehearsal/reject','verify/inspect','verify/compare','bigip/history','bigip/checkpoint','bigip/update-preview','bigip/update-inactive','bigip/create-preview','bigip/create-inactive','cve/mappings','cve/feed','cve/scan','setup/status','bigip/forget','sandbox/ve-preview','sandbox/ve-apply','sandbox/ve-status'];
const known=new Set([...publicActions,...analyze,...operate,...admin,'cve/status','audit/report']);
export function operation(path){
  const key=path.startsWith('/api/')?path.slice(5):'';
  return known.has(key)?key:'unknown';
}
export function allowed(role,op,body){
  if(!roles.includes(role)||!known.has(op))return false;
  if(op==='cve/status')return true;
  if(publicActions.includes(op)||role==='admin')return true;
  if(op==='audit/report')return role==='auditor';
  if(role==='auditor')return false;
  if(['bigip/connect','bigip/probe'].includes(op)&&!body?.id)return false;
  return analyze.includes(op)||role==='operator'&&operate.includes(op);
}
export function readSecret(path){
  check(typeof path==='string'&&path.startsWith('/'),'Use an absolute secret file path.');
  const v=readFileSync(path,'utf8').trim();
  check(/^[!-~]{32,512}$/.test(v),'Secret files require 32–512 printable non-space characters.');
  return v;
}
const digest=v=>createHash('sha256').update(v).digest();
const equal=(a,b)=>typeof a==='string'&&timingSafeEqual(digest(a),digest(b));
const cookieName='__Host-studio';
export function accessControl(env){
  for(const name of ['STUDIO_AUTH_FILE','TOKEN_FILE','AUDIT_KEY_FILE']){
    check(env[name]===undefined||!!env[name].trim(),'Empty authentication or audit secret path.');
  }
  const cfg=env.STUDIO_AUTH_FILE?JSON.parse(readFileSync(env.STUDIO_AUTH_FILE,'utf8')):null;
  const mode=cfg?cfg.mode:'lab',enterprise=!!cfg;
  check(!env.STUDIO_AUTH_FILE||cfg&&['proxy','named'].includes(mode),'Invalid enterprise authentication mode.');
  const origin=enterprise?new URL(cfg.origin):null;
  const accounts=new Map();
  let lab;
  if(enterprise){
    check(origin.protocol==='https:'&&origin.origin===cfg.origin,'Use an exact public HTTPS origin.');
    check(cfg.accounts&&typeof cfg.accounts==='object'&&!Array.isArray(cfg.accounts),'Configure authorized users.');
    for(const [user,entry] of Object.entries(cfg.accounts)){
      check(/^[a-zA-Z0-9][a-zA-Z0-9@._-]{0,126}$/.test(user)&&roles.includes(entry?.role),'Invalid user or role.');
      check(mode==='named'||!entry.tokenFile,'Proxy authentication excludes individual tokens.');
      accounts.set(user,{user,role:entry.role,file:entry.tokenFile});
    }
    check(accounts.size>0&&accounts.size<=256&&[...accounts.values()].some(a=>a.role==='admin'),'Configure up to 256 accounts and at least one admin.');
  }else{
    lab=env.TOKEN_FILE?readFileSync(env.TOKEN_FILE,'utf8').trim():randomBytes(24).toString('hex');
    check(lab.length>=32&&/^\S+$/.test(lab),'Invalid operator token');
  }
  function credentials(){
    if(!enterprise)return [];
    const values=mode==='proxy'?[readSecret(cfg.proxySecretFile)]:[...accounts.values()].map(entry=>readSecret(entry.file));
    const all=[...values,readSecret(env.AUDIT_KEY_FILE)];
    if(env.REPLAY_CONTROLLER)all.push(readSecret(env.REPLAY_TOKEN_FILE));
    check(new Set(all).size===all.length,'Use separate user, proxy, controller and audit secrets.');
    return values;
  }
  credentials();
  function proxy(req){
    const user=req.headers['x-studio-user'];
    if(!equal(req.headers['x-studio-proxy-secret'],readSecret(cfg.proxySecretFile)))return;
    return accounts.get(user);
  }
  function identify(req){
    if(mode==='proxy')return proxy(req);
    const value=req.headers.authorization;
    if(!enterprise)return equal(value,'Bearer '+lab)?{user:'local',role:'admin'}:null;
    let found,i=0;
    const tokens=credentials();
    for(const a of accounts.values()){
      const token=tokens[i++];
      if(equal(value,'Bearer '+token))found={...a,binding:digest(token)};
    }
    return found;
  }
  function bound(req,session){
    if(!enterprise)return true;
    if(mode==='proxy'&&proxy(req)?.user!==session.user)return false;
    if(mode==='named'&&!timingSafeEqual(digest(readSecret(session.file)),session.binding))return false;
    const cookies=(req.headers.cookie||'').split(';').map(v=>v.trim()).filter(v=>v.startsWith(cookieName+'='));
    return cookies.length===1&&equal(cookies[0],cookieName+'='+session.cookie);
  }
  function setCookie(res,session,minutes){
    if(!enterprise)return;
    if(session)session.cookie=randomBytes(32).toString('hex');
    res.setHeader('Set-Cookie',cookieName+'='+(session?.cookie||'')+'; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age='+(session?minutes*60:0));
  }
  return {mode,enterprise,origin,identify,bound,setCookie,temporary:!enterprise&&!env.TOKEN_FILE?lab:null};
}
