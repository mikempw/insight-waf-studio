// Run from a customer-controlled checkout. No network operation is implicit.
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {mkdtempSync,readFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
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
export function receipt(action,raw,cwd=process.cwd(),expected){
 const input=JSON.parse(raw);
 if(input.schema!=='studio/change-plan-v2'||!input.repository||input.rollbackRequired!==true)throw Error('Expected a Studio v2 plan with Git settings.');
 const {provider,url,branch,directory,approval,authentication}=input.repository;
 const settings=gitSettings(provider,url,branch,directory,approval,authentication);
 if(!settings||!['inspect','commit','publish','review'].includes(action))throw Error('Use inspect, commit, publish or review with a configured plan.');
 const digest=createHash('sha256').update(raw).digest('hex');
 const head='studio/'+digest.slice(0,20),file=directory+'/receipt.json';
 const {STUDIO_REVIEW_TOKEN, ...gitEnv}=process.env;
 const run=(args,options={})=>execFileSync('git',args,{cwd,env:gitEnv,encoding:'utf8',stdio:['pipe','pipe','pipe'],...options}).trim();
 if(run(['remote','get-url','origin'])!==settings.url||run(['remote','get-url','--push','--all','origin'])!==settings.url)
   throw Error('Origin must match the configured HTTPS repository for fetch and push.');
 const base=run(['rev-parse','--verify','refs/remotes/origin/'+branch+'^{commit}']);
 const history=run(['log','-20','--format=%H',base,'--',file]).split('\n').filter(Boolean);
 const info={base,history,head,review:reviewLink(settings,head),digest};
 if(action==='inspect')return info;
 if(expected!==base)throw Error('Base changed. Fetch and inspect again.');
 const temp=mkdtempSync(join(tmpdir(),'studio-git-'));
 try{
   const env={...gitEnv,GIT_INDEX_FILE:join(temp,'index')};
   const data=JSON.stringify({schema:'studio/receipt-v1',digest,approval,rollbackReference:base,deploymentEnabled:false},null,2)+'\n';
   const blob=run(['hash-object','-w','--stdin'],{input:data});
   run(['read-tree',base],{env});
   run(['update-index','--add','--cacheinfo','100644',blob,file],{env});
   const tree=run(['write-tree'],{env});
   if(tree===run(['rev-parse',base+':']))throw Error('No receipt change.');
   const ref='refs/heads/'+head;
   if(action==='commit'){
     const id=run(['commit-tree',tree,'-p',base,'-m','Record Studio review digest '+digest]);
     run(['update-ref',ref,id,'']);
     return {...info,id};
   }
   const id=run(['rev-parse','--verify',ref]);
   if(run(['show','-s','--format=%T %P%n%B',id])!==tree+' '+base+'\nRecord Studio review digest '+digest)throw Error('Unexpected branch content.');
   const remote=run(['ls-remote','--refs','origin','refs/heads/'+branch]);
   if(remote!==base+'\trefs/heads/'+branch)throw Error('Remote changed. Fetch and review again.');
   if(action==='review'){
     if(run(['ls-remote','--refs','origin',ref])!==id+'\t'+ref)throw Error('Publish the exact reviewed branch first.');
     return openReview(settings,info);
   }
   run(['push','--no-follow-tags','--force-with-lease='+ref+':','origin',id+':'+ref]);
   return {...info,id};
 }finally{rmSync(temp,{recursive:true,force:true})}
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
 const [action,file,base]=process.argv.slice(2);
 try{console.log(JSON.stringify(await receipt(action,readFileSync(file),process.cwd(),base),null,2))}
 catch(e){console.error(action==='review'?'Review not confirmed. Inspect the remote branch and provider before retrying.':e instanceof SyntaxError||e.code?'Git operation failed. Check plan, local checkout and credentials.':e.message);process.exitCode=1}
}
