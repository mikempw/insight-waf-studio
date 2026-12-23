// Run from a customer-controlled checkout. No network operation is implicit.
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {mkdtempSync,readFileSync,rmSync,realpathSync} from 'node:fs';
import {devNull,tmpdir} from 'node:os';
import {join,resolve,relative,isAbsolute,sep} from 'node:path';
import {pathToFileURL} from 'node:url';
import {openReview} from './git-review.mjs';
import {gitSettings} from './public/change-wizard.mjs';

export function reviewLink({url,provider,branch},head){
 const root=url.replace(/\.git$/,'');
 const a=encodeURIComponent(branch),b=encodeURIComponent(head);
 switch(provider){
  case 'GitHub':case 'GitHub Enterprise':return root+'/compare/'+a+'...'+b+'?expand=1';
  case 'GitLab':return root+'/-/merge_requests/new?merge_request[source_branch]='+b+'&merge_request[target_branch]='+a;
  case 'Azure DevOps':return root+'/pullrequestcreate?sourceRef='+b+'&targetRef='+a;
  case 'Bitbucket':return root+'/pull-requests/new?source='+b+'&dest='+a;
  default:return null;
 }
}
const objectId=value=>typeof value==='string'&&/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(value);
function artifact(digest,approval,rollbackReference){
 return JSON.stringify({schema:'studio/receipt-v1',digest,approval,rollbackReference,deploymentEnabled:false},null,2)+'\n';
}
export function receipt(action,raw,cwd=process.cwd(),expected,expectedHead){
 // V8 syntax errors can include excerpts of plans and repository contents.
 let input;
 try{input=JSON.parse(raw)}catch{throw Error('Invalid Studio plan JSON.')}
 if(input.schema!=='studio/change-plan-v2'||!input.repository||input.rollbackRequired!==true)throw Error('Expected a Studio v2 plan with Git settings.');
 const {provider,url,branch,directory,approval,authentication}=input.repository;
 const settings=gitSettings(provider,url,branch,directory,approval,authentication);
 if(!settings||settings.url!==url||!['inspect','history','commit','verify','publish','review'].includes(action))throw Error('Use a supported operation and canonical Git settings.');
 const digest=createHash('sha256').update(raw).digest('hex');
 const head='studio/'+digest.slice(0,20),file=directory+'/receipt.json';
 const {STUDIO_REVIEW_TOKEN, ...gitEnv}=process.env;
 // A hook or CI environment can redirect refs or leave receipt objects in
 // a temporary store. Discover the repository from the checkout itself.
 const routing=['GIT_DIR','GIT_WORK_TREE','GIT_COMMON_DIR','GIT_NAMESPACE',
   'GIT_OBJECT_DIRECTORY','GIT_ALTERNATE_OBJECT_DIRECTORIES','GIT_QUARANTINE_PATH'];
 if(Object.keys(gitEnv).some(key=>routing.includes(key.toUpperCase())))
   throw Error('Use the intended checkout without inherited Git repository overrides.');
 gitEnv.GIT_NO_REPLACE_OBJECTS='1';
 // Legacy grafts still rewrite parents with replacement objects disabled.
 // Use stored ancestry and the checkout's own shallow boundary for every read.
 gitEnv.GIT_GRAFT_FILE=devNull;
 delete gitEnv.GIT_SHALLOW_FILE;
 gitEnv.GIT_LITERAL_PATHSPECS='1';
 gitEnv.GIT_NO_LAZY_FETCH='1';
 gitEnv.GIT_TERMINAL_PROMPT='0';
 // Suppress raw Git diagnostics. Remote errors may include credentials or checkout names.
 const run=(args,options={})=>{
   try{return execFileSync('git',['-c','http.followRedirects=false','-c','push.recurseSubmodules=no',...args],
    {cwd,env:gitEnv,encoding:'utf8',stdio:['pipe','pipe','pipe'],timeout:90000,...options}).trimEnd()}
   catch{throw Error('Git command failed. Check the checkout and inspect remote state before retrying.')}
 };
 if(run(['rev-parse','--show-prefix'])!==''||run(['rev-parse','--is-inside-work-tree'])!=='true')
   throw Error('Run from the checkout root.');
 if(run(['remote','get-url','--all','origin'])!==settings.url||run(['remote','get-url','--push','--all','origin'])!==settings.url)
   throw Error('Origin must match the configured HTTPS repository for fetch and push.');
 const ref='refs/heads/'+head,tracking='refs/remotes/origin/'+branch;
 const resolveCommit=name=>{
   const row=run(['for-each-ref','--format=%(refname) %(objecttype) %(objectname) %(symref)',name]);
   const parts=row.split(' ');
   if(parts.length!==3||parts[0]!==name||parts[1]!=='commit'||!objectId(parts[2]))throw Error('Expected an exact direct commit ref.');
   return parts[2];
 };
 const base=resolveCommit(tracking);
 // Follow the protected branch's integration history. A path-limited log
 // without --first-parent can hide a merge that landed on a different base.
 const history=run(['log','-20','--first-parent','--format=%H',base,'--',file]).split('\n').filter(Boolean);
 const info={base,history,head,review:reviewLink(settings,head),digest};
 if(action==='inspect')return info;
 if(expected!==base)throw Error('Base changed. Fetch and inspect again.');
 const onlyReceipt=(before,after)=>run(['diff-tree','--ignore-submodules=none','--no-renames',
  '--no-commit-id','--name-only','-r','-z',before,after,'--'])===file+'\0';
 const readRecord=id=>{
   const entry=run(['ls-tree',id,'--',file]);
   if(!entry.startsWith('100644 blob ')||!entry.endsWith('\t'+file))throw Error('Missing or unsafe receipt path.');
   const blob=entry.split(' ')[2].split('\t')[0];
   if(!objectId(blob)||Number(run(['cat-file','-s',blob]))>512)throw Error('Unexpected receipt size.');
   const contents=run(['cat-file','blob',blob]);
   let record;
   try{record=JSON.parse(contents)}catch{throw Error('Unexpected receipt content.')}
   if(!/^[0-9a-f]{64}$/.test(record?.digest)||typeof record.digest!=='string'||
      !['One reviewer','Two reviewers'].includes(record.approval)||!objectId(record.rollbackReference)||
      run(['hash-object','--stdin'],{input:artifact(record.digest,record.approval,record.rollbackReference)})!==blob)
      throw Error('Unexpected receipt content.');
   const parents=run(['show','-s','--format=%P',id]).split(' ');
   if(parents[0]!==record.rollbackReference||parents.length>2)
     throw Error('Receipt rollback reference differs from the integration base.');
   run(['cat-file','-e',record.rollbackReference+'^{commit}']);
   if(!onlyReceipt(record.rollbackReference,id))throw Error('Unexpected branch content.');
   if(parents.length===2){
     const review=parents[1];
     if(run(['show','-s','--format=%P',review])!==record.rollbackReference||
        run(['rev-parse',review+'^{tree}'])!==run(['rev-parse',id+'^{tree}']))
       throw Error('Merge does not preserve the reviewed receipt and base.');
     return {id:review,integrationCommit:id,...record};
   }
   return {id,...record};
 };
 // Every operation after inspection checks the same 20 most recent changes.
 // A receipt may predate unrelated commits, so check its integration parent.
 if(run(['rev-parse','--is-shallow-repository'])!=='false')throw Error('Fetch complete history before checking rollback references.');
 const receipts=history.map(readRecord);
 if(resolveCommit(tracking)!==base)throw Error('Base changed. Fetch and inspect again.');
 if(action==='history')return {...info,receipts,deploymentEnabled:false};
 const data=artifact(digest,approval,base);
 if(action!=='commit'){
   const id=resolveCommit(ref);
   if(!objectId(expectedHead)||expectedHead!==id)throw Error('Review branch changed. Require the exact receipt commit ID.');
   const record=readRecord(id);
   if(record.digest!==digest||record.approval!==approval||record.rollbackReference!==base||
      run(['show','-s','--format=%P%n%B',id])!==base+'\nRecord Studio review digest '+digest)
     throw Error('Unexpected branch content.');
   const verifyLocal=()=>{
     if(resolveCommit(tracking)!==base||resolveCommit(ref)!==id)
       throw Error('Local review refs changed. Inspect the checkout before retrying.');
   };
   verifyLocal();
   if(action==='verify')return {...info,id,rollbackReference:base,deploymentEnabled:false};
   const remote=run(['ls-remote','--refs','origin','refs/heads/'+branch]);
   if(remote!==base+'\trefs/heads/'+branch)throw Error('Remote changed. Fetch and review again.');
   const verifyRemote=()=>{
     const refs=run(['ls-remote','--refs','origin','refs/heads/'+branch,ref]).split('\n');
     verifyLocal();
     if(refs.length!==2||!refs.includes(remote)||!refs.includes(id+'\t'+ref))
       throw Error('Remote review refs changed or unconfirmed. Inspect the provider before retrying.');
   };
   if(action==='review'){
     verifyRemote();
     return openReview(settings,{...info,id}).then(result=>{verifyRemote();return result});
   }
   if(run(['ls-remote','--refs','origin',ref]))throw Error('Receipt branch already exists. Inspect the provider before retrying.');
   // A successful Git exit also covers an unchanged branch. Require a new ref,
   // including when another publisher wins the race after the precheck.
   verifyLocal();
   const pushed=run(['push','--porcelain','--no-follow-tags','--force-with-lease='+ref+':','origin',id+':'+ref]);
   if(!pushed.split('\n').some(line=>line.startsWith('*\t'+id+':'+ref+'\t')))
     throw Error('New branch creation unconfirmed. Inspect the provider before retrying.');
   verifyRemote();
   return {...info,id};
 }
 const temp=mkdtempSync(join(tmpdir(),'studio-git-'));
 try{
   const env={...gitEnv,GIT_INDEX_FILE:join(temp,'index')};
   const blob=run(['hash-object','-w','--stdin'],{input:data});
   run(['read-tree',base],{env});
   run(['update-index','--add','--cacheinfo','100644',blob,file],{env});
   const tree=run(['write-tree'],{env});
   if(tree===run(['rev-parse',base+':']))throw Error('No receipt change.');
   if(!onlyReceipt(base,tree))
     throw Error('Receipt must be the only changed path.');
   const id=run(['commit-tree',tree,'-p',base,'-m','Record Studio review digest '+digest]);
   // Verify the base and create the new branch in one local ref transaction.
   run(['update-ref','--no-deref','--stdin'],{input:'verify '+tracking+' '+base+'\ncreate '+ref+' '+id+'\n'});
   return {...info,id};
 }finally{rmSync(temp,{recursive:true,force:true})}
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
 const [action,file,base,id]=process.argv.slice(2);
 try{
   const source=realpathSync(file);
   const path=relative(realpathSync(process.cwd()),source);
   if(!isAbsolute(path)&&path!=='..'&&!path.startsWith('..'+sep))throw Error('Keep the plan outside the checkout.');
   console.log(JSON.stringify(await receipt(action,readFileSync(source),process.cwd(),base,id),null,2));
 }
 catch(e){console.error(action==='review'?'Review not confirmed. Inspect the remote branch and provider before retrying.':e instanceof SyntaxError||e.code?'Git operation failed. Check plan, local checkout and credentials.':e.message);process.exitCode=1}
}
