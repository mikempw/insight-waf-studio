// This module is used on both sides of the HTTP boundary.
export const templates = {
  POLICY_TEMPLATE_RAPID_DEPLOYMENT: 'Rapid Deployment',
  POLICY_TEMPLATE_FUNDAMENTAL: 'Fundamental',
  POLICY_TEMPLATE_COMPREHENSIVE: 'Comprehensive'
};
export const protections = {
  VIOL_ATTACK_SIGNATURE: 'Attack signatures',
  VIOL_HTTP_PROTOCOL: 'HTTP protocol compliance',
  VIOL_EVASION: 'Evasion techniques',
  VIOL_METHOD: 'Illegal method',
  VIOL_URL: 'Illegal URL',
  VIOL_JSON_FORMAT: 'JSON format',
  VIOL_JSON_MALFORMED: 'Malformed JSON',
  VIOL_JSON_SCHEMA: 'JSON schema validation'
};
export const methods = ['GET','POST','HEAD','OPTIONS','PUT','PATCH','DELETE'];
export const flags = ['learn','alarm','block'];
export function check(ok, message) {
  if (!ok) throw new Error(message);
}
export function defaults() {
  return {
    name:'customer-portal', template:Object.keys(templates)[0], mode:'transparent',
    methods:['GET','POST'], paths:[],
    violations:Object.keys(protections).map(name=>({name,learn:true,alarm:true,block:true}))
  };
}
function keys(o, allowed) {
  check(o && typeof o === 'object' && !Array.isArray(o) &&
        Object.keys(o).every(k=>allowed.includes(k)), 'Unsupported fields. Import only the Studio policy subset.');
}
export function validateBasics(d){
  check(typeof d.name==='string' && /^[a-zA-Z][a-zA-Z0-9_-]{0,47}$/.test(d.name),
    'Use 1–48 letters, digits, dashes or underscores. Begin with a letter.');
  check(typeof d.template==='string' && Object.hasOwn(templates,d.template),'Select a supported template.');
  check(['transparent','blocking'].includes(d.mode),'Invalid enforcement mode.');
  check(Array.isArray(d.methods) && d.methods.every(m=>methods.includes(m)) &&
    ['GET','POST'].every(m=>d.methods.includes(m)) && new Set(d.methods).size===d.methods.length,
    'Select unique supported methods including GET and POST.');
}
export function compile(d) {
  keys(d,Object.keys(defaults()));
  validateBasics(d);
  check(Array.isArray(d.paths) && d.paths.length<=100 && new Set(d.paths).size===d.paths.length &&
    d.paths.every(p=>typeof p==='string' && /^\/[A-Za-z0-9_./~-]{0,159}$/.test(p) &&
      !p.includes('//') && !p.split('/').some(x=>x==='.'||x==='..')),
    'Enter up to 100 unique literal HTTPS paths beginning with /. Omit queries and wildcards.');
  // Accept immutable six-row revisions created by Studio 0.9.
  check(Array.isArray(d.violations) && [6,8].includes(d.violations.length),'Expected six legacy or eight current violation rows.');
  const names=Object.keys(protections).slice(0,d.violations.length);
  const violations=names.map(name=>{
    const row=d.violations.find(v=>v?.name===name);
    keys(row,['name',...flags]);
    check(flags.every(f=>typeof row[f]==='boolean'),'Expected Boolean values for '+name);
    return {name,learn:row.learn,alarm:row.alarm,block:row.block};
  });
  const policy={name:d.name,template:{name:d.template},enforcementMode:d.mode,
    methods:methods.filter(m=>d.methods.includes(m)).map(name=>({name})),
    'blocking-settings':{violations}};
  if(d.paths.length) policy.urls=[...d.paths].sort().map(name=>({name,protocol:'https',type:'explicit'}));
  return {policy};
}
export function fromJSON(doc) {
  keys(doc,['policy']);
  const p=doc.policy;
  keys(p,['name','template','enforcementMode','methods','blocking-settings','urls']);
  keys(p.template,['name']);
  keys(p['blocking-settings'],['violations']);
  check(Array.isArray(p.methods) && (p.urls===undefined || Array.isArray(p.urls)),'Invalid method or URL list.');
  const d={name:p.name,template:p.template.name,mode:p.enforcementMode,
    methods:p.methods.map(m=>{keys(m,['name']);return m.name}),
    paths:(p.urls??[]).map(u=>{
      keys(u,['name','type','protocol']);
      check(u.type==='explicit' && u.protocol==='https','Only explicit HTTPS URLs are supported.');
      return u.name;
    }),violations:p['blocking-settings'].violations};
  compile(d);
  return d;
}
export function proposal(doc,snapshots) {
  const entries=Object.entries(snapshots??{});
  check(entries.length===1 && /^\/mgmt\/tm\/asm\/policies\/[\w-]+$/.test(entries[0][0]) &&
    typeof entries[0][1]==='string' && /^[0-9a-f]{64}$/.test(entries[0][1]),
    'Paste one policy path and its SHA-256 hash from Replay.');
  const [[path,expected_hash]]=entries;
  return {operations:[{op:'patch',path,expected_hash,body:{enforcementMode:doc.policy.enforcementMode}}],
    required_tags:['critical','security'],required_context:['request_http']};
}
