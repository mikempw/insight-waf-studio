// Opt-in API operation. Require a separately pinned API origin for every token.
export function requestFor({provider,url,branch},head,digest){
 const u=new URL(url);
 const parts=u.pathname.replace(/\.git$/,'').slice(1).split('/');
 if(u.protocol!=='https:'||u.username||u.password||u.search||u.hash||
   !parts.every(x=>/^[a-zA-Z0-9_][\w.-]*$/.test(x))||!/^studio\/[a-f0-9]{20}$/.test(head)||
   !/^[a-f0-9]{64}$/.test(digest)||head!=='studio/'+digest.slice(0,20))throw Error('Invalid review coordinates.');
 const title='Review Studio plan '+digest.slice(0,20);
 const description='Plan SHA-256 '+digest+'. Review receipt only. Deployment disabled.';
 const repo=parts.join('/');
 if(provider==='GitHub'&&u.host==='github.com'&&parts.length===2||
    provider==='GitHub Enterprise'&&parts.length===2){
   const prefix=provider==='GitHub'?'https://api.github.com':u.origin+'/api/v3';
   return {api:prefix+'/repos/'+repo+'/pulls',body:{title,head,base:branch,body:description},id:'number'};
 }
 if(provider==='GitLab'&&parts.length>=2){
   return {api:u.origin+'/api/v4/projects/'+encodeURIComponent(repo)+'/merge_requests',
     body:{title,description,source_branch:head,target_branch:branch},id:'iid'};
 }
 if(provider==='Azure DevOps'&&u.host==='dev.azure.com'&&parts.length===4&&parts[2]==='_git'){
   const [org,project,,name]=parts;
   return {api:u.origin+'/'+org+'/'+project+'/_apis/git/repositories/'+name+'/pullrequests?api-version=7.1',
     body:{title,description,sourceRefName:'refs/heads/'+head,targetRefName:'refs/heads/'+branch},id:'pullRequestId'};
 }
 if(provider==='Bitbucket'&&u.host==='bitbucket.org'&&parts.length===2){
   return {api:'https://api.bitbucket.org/2.0/repositories/'+repo+'/pullrequests',
     body:{title,description,source:{branch:{name:head}},destination:{branch:{name:branch}}},id:'id'};
 }
 throw Error('No supported review API for this URL. Use the published branch.');
}
export async function openReview(settings,{head,digest,base,id:commit},env=process.env,send=fetch){
 const full=x=>typeof x==='string'&&/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(x);
 if(!full(base)||!full(commit)||base.length!==commit.length||base===commit)
   throw Error('Expected exact base and receipt commit IDs.');
 const {api,body,id}=requestFor(settings,head,digest);
 if(new URL(api).origin!==env.STUDIO_REVIEW_API_ORIGIN||!env.STUDIO_REVIEW_TOKEN||
    !/^[!-~]+$/.test(env.STUDIO_REVIEW_TOKEN))throw Error('A pinned API origin and external bearer credential are required.');
 const response=await send(api,{method:'POST',redirect:'error',signal:AbortSignal.timeout(15000),
   headers:{Authorization:'Bearer '+env.STUDIO_REVIEW_TOKEN,'Content-Type':'application/json'},body:JSON.stringify(body)});
 if(response.status!==201)throw Error('Review creation unconfirmed. Inspect the provider before retrying.');
 const record=await response.json();
 if(!Number.isSafeInteger(record[id])||record[id]<1)throw Error('Unexpected review response. Inspect the provider before retrying.');
   const mismatch=()=>{throw Error('Provider review refs changed or unconfirmed. Inspect the provider before retrying.')};
   // Some providers return these details asynchronously. Never ignore a
   // contradictory lifecycle, repository or diff identity when present.
   const repo=new URL(settings.url).pathname.slice(1).replace(/\.git$/,'').toLowerCase();
   const state=(field,expected)=>!Object.hasOwn(record,field)||record[field]===expected;
   const sameRepo=(side,key='repo')=>!Object.hasOwn(side,key)||
     typeof side[key]?.full_name==='string'&&side[key].full_name.toLowerCase()===repo;
   switch(settings.provider){
    case 'GitHub':case 'GitHub Enterprise':
     if(record.head?.ref!==head||record.head?.sha!==commit||
        record.base?.ref!==settings.branch||record.base?.sha!==base||!state('state','open')||
        !sameRepo(record.head)||!sameRepo(record.base))mismatch();
     break;
    case 'GitLab':
     if(record.source_branch!==head||record.target_branch!==settings.branch||record.sha!==commit||
        !state('state','opened')||record.source_project_id!==record.target_project_id||
        (record.diff_refs!=null&&(record.diff_refs.head_sha!==commit||
         record.diff_refs.base_sha!==base||record.diff_refs.start_sha!==base)))mismatch();
     break;
    case 'Azure DevOps':
     if(record.sourceRefName!=='refs/heads/'+head||record.targetRefName!=='refs/heads/'+settings.branch||
        record.lastMergeSourceCommit?.commitId!==commit||record.lastMergeTargetCommit?.commitId!==base||!state('status','active'))mismatch();
     break;
    case 'Bitbucket':
     if(record.source?.branch?.name!==head||record.destination?.branch?.name!==settings.branch||
        record.source?.commit?.hash!==commit||record.destination?.commit?.hash!==base||!state('state','OPEN')||
        !sameRepo(record.source,'repository')||!sameRepo(record.destination,'repository'))mismatch();
     break;
    default:mismatch();
   }
 return {provider:settings.provider,reviewId:record[id],head,digest,base,id:commit,deploymentEnabled:false};
}
