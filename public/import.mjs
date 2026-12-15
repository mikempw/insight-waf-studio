import {check,flags} from './policy.mjs';

// Store offsets into the original string. Never regenerate the whole export from
// a partial model or round-trip unrelated numbers through floating point.
function jsonFields(raw,add) {
  const text=raw.replace(/^\uFEFF/,'');
  let root;
  try { root=JSON.parse(text) } catch { throw Error('Malformed JSON export.') }
  const p=root?.policy??root;
  check(typeof p?.name==='string' && (p.enforcementMode || p.template || p['blocking-settings']),
    'Expected a BIG-IP policy with a name and policy settings.');
  const token=/\s*("(?:\\[\s\S]|[^"\\])*"|[{}\[\],:]|[^\s{}\[\],:"]+)/y;
  let pos=raw.length-text.length;
  function next(){
    token.lastIndex=pos;
    const m=token.exec(raw);
    check(m,'Invalid token');
    pos=token.lastIndex;
    return m[1];
  }
  function walk(obj,path,first){
    check(path.length<120,'JSON is too deeply nested.');
    if(first==='{'||first==='['){
      const close=first==='{'?'}':']';
      const seen=new Set();
      let t=next(),i=0;
      if(t===close)return;
      for(;;){
        let key=i++;
        if(first==='{'){
          key=JSON.parse(t);
          check(!seen.has(key),'Duplicate JSON key.');
          seen.add(key);
          next(); t=next();
        }
        walk(obj[key],[...path,key],t);
        if(next()===close)break;
        t=next();
      }
      return;
    }
    const a=root===p?path:path.slice(1);
    if(root!==p && path[0]!=='policy')return;
    const k=a.at(-1);
    const field=(label,type)=>add(label,type,obj,pos-first.length,pos,JSON.stringify);
    if(a.length===1 && typeof obj==='string'){
      if(k==='name' && !p.fullPath)field('Policy name','name');
      if(k==='description')field('Description','text');
      if(k==='enforcementMode')field('Enforcement mode','mode');
    }
    if(typeof obj!=='boolean')return;
    if(a.length===4 && a[0]==='blocking-settings' && a[1]==='violations' &&
       Number.isInteger(a[2]) && flags.includes(k)){
      const v=p[a[0]][a[1]][a[2]];
      field((v.name||'Violation')+' ['+(a[2]+1)+'] · '+k,'bool');
    }
    if(a.length===3 && Number.isInteger(a[1]) &&
       ['signatures','signature-sets','urls','filetypes','cookies','parameters'].includes(a[0]) &&
       ['enabled','performStaging','isAllowed','alarm','block','learn'].includes(k)){
      const row=p[a[0]][a[1]];
      field(a[0]+' ['+(a[1]+1)+'] '+(row.signatureId??row.name??'')+' · '+k,'bool');
    }
  }
  walk(root,[],next());
  return p.name;
}
function xmlFields(raw,add){
  check(!/<!DOCTYPE|<!ENTITY|<\?xml-stylesheet/i.test(raw),'DTD, entities and external stylesheets are unsupported.');
  const enc=/^\s*<\?xml\s[^?]*encoding\s*=\s*["']([^"']+)/i.exec(raw);
  check(!enc || /^utf-?8$/i.test(enc[1]),'Use a UTF-8 export.');
  const doc=new DOMParser().parseFromString(raw.replace(/^\uFEFF/,''),'application/xml');
  const root=doc.documentElement;
  check(!doc.querySelector('parsererror') && root.localName==='policy','Expected well-formed BIG-IP policy XML.');
  const name=root.getAttribute('name');
  check(name,'Expected a policy name attribute.');
  const nodes=doc.getElementsByTagName('*');
  const tags=/<!--[\s\S]*?-->|<!\[CDATA\[[\s\S]*?\]\]>|<\?[\s\S]*?\?>|<\/?[^<>"']*(?:(?:"[^"]*"|'[^']*')[^<>"']*)*>/g;
  const stack=[];
  let i=0,tag,violation=0;
  const norm=n=>n.localName.replaceAll('_','-');
  while((tag=tags.exec(raw))){
    const s=tag[0];
    if(s.startsWith('<!')||s.startsWith('<?'))continue;
    if(!s.startsWith('</')){
      const node=nodes[i++];
      check(node && node.nodeName===s.slice(1).split(/[\s/>]/,1)[0],'Ambiguous XML structure.');
      if(node===root){
        const attrs=/\s+([^\s=]+)\s*=\s*(["'])(.*?)\2/gs;
        for(const m of s.matchAll(attrs)) if(m[1]==='name'){
          const end=tag.index+m.index+m[0].length-1;
          add('Policy name','name',name,end-m[3].length,end,v=>v);
        }
      }
      if(norm(node)==='violation')violation++;
      check(stack.length<120 && i<=400000,'XML is too deeply nested or too complex.');
      if(!s.endsWith('/>'))stack.push({node,start:tags.lastIndex});
      continue;
    }
    const {node,start}=stack.pop();
    if(node.namespaceURI!==root.namespaceURI || node.childElementCount)continue;
    const path=[...stack.map(x=>norm(x.node)),norm(node)].join('/');
    const body=raw.slice(start,tag.index);
    if(body.includes('<') || (body.includes('&') && path!=='policy/description'))continue;
    const v=body.trim(),a=start+body.indexOf(v),b=a+v.length;
    if(/^policy\/(blocking\/)?(enforcement-mode|enforcementMode)$/.test(path))
      add('Enforcement mode','mode',v,a,b,x=>x);
    if(path==='policy/description')
      add('Description','text',node.textContent.trim(),a,b,x=>x.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;'));
    if(/^policy\/blocking\/(violations\/)?violation\/(learn|alarm|block)$/.test(path) && /^(true|false|0|1)$/.test(v)){
      const parent=node.parentElement;
      const label=(parent.getAttribute('id')||parent.getAttribute('name')||'Violation')+' ['+violation+'] · '+norm(node);
      add(label,'bool',v==='true'||v==='1',a,b,x=>v.length===1?String(Number(x)):String(x));
    }
  }
  check(i===nodes.length && !stack.length,'Incomplete XML.');
  return name;
}
export function ingest(raw,allowSourceOnly=false){
  check(raw.length<=16777216 && !raw.includes('\0'),'Use a readable UTF-8 JSON or XML export up to 16 MiB. Binary PLC is unsupported.');
  const format=raw.trimStart().startsWith('<')?'xml':'json';
  const fields=[];
  const name=(format==='xml'?xmlFields:jsonFields)(raw,(label,type,value,start,end,encode)=>{
    if(type==='mode') check(['transparent','blocking'].includes(value),'Unknown enforcement mode.');
    fields.push({label,type,value,original:value,start,end,encode});
  });
  check(allowSourceOnly||fields.some(f=>f.type!=='name'),'No supported security or description fields found.');
  check(fields.filter(f=>f.type==='mode').length<=1,'Ambiguous enforcement mode.');
  fields.sort((a,b)=>a.start-b.start);
  function output(){
    const parts=[];
    let last=0;
    for(const f of fields){
      if(f.value===f.original)continue;
      if(f.type==='name')check(/^[A-Za-z][A-Za-z0-9_-]{0,62}$/.test(f.value),'Enter a simple policy name of 1–63 characters.');
      if(f.type==='text')check(f.value.length<=1024 && !/[\x00-\x1f]/.test(f.value),'Use a single line of up to 1024 characters.');
      if(f.type==='mode')check(['transparent','blocking'].includes(f.value),'Invalid mode.');
      if(f.type==='bool')check(typeof f.value==='boolean','Invalid flag.');
      check(last<=f.start,'Overlapping edits.');
      parts.push(raw.slice(last,f.start),f.encode(f.value));
      last=f.end;
    }
    return parts.join('')+raw.slice(last);
  }
  return {name,format,fields,output};
}
