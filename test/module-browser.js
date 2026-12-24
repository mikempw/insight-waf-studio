// Executed in the loopback Playwright page. Exercise every catalog entry and
// a module discovered only through provisioning. No appliance requests.
async () => {
 const {catalog,contract}=await import('/change-wizard.mjs');
 const dialog=document.getElementById('changeFlow');
 const all=s=>[...dialog.querySelectorAll(s)];
 function press(label){
   const b=all('button').find(b=>b.textContent===label);
   if(!b||b.disabled)throw Error('Missing '+label+' on '+dialog.innerText.slice(0,120));
   b.click();
 }
 function fill(input,value){
   input.value=value;
   input.dispatchEvent(new Event('input',{bubbles:true}));
 }
 const values={
   'Virtual server pool':['/Common/v','/Common/p'],
   'Pool monitor':['/Common/p','/Common/tcp'],
   'Node connection limit':['/Common/n','10'],
   'Client SSL profile':['/Common/qa_tls','/Common/clientssl'],
   'Server SSL profile':['/Common/qa_tls','/Common/serverssl'],
   'VLAN':['/Common/qa_vlan','1500'],
   'Certificate reference':['/Common/qa_ssl_file','/Common/default.crt'],
   'TLS profile':['/Common/test','/Common/clientssl'],
   'Route domain':['/Common/qa_rd','82'],
   'Static route':['/Common/qa_route','203.0.113.0/24','198.51.100.1'],
   'Interface':['/Common/qa_edge','1.1'],
   'Create node':['/Common/n','192.0.2.7'],
   'Create pool':['/Common/p','/Common/n','8080'],
   'Self IP':['/Common/qa_local','/Common/qa_isolated','198.18.77.1/29'],
   'Create tagged VLAN':['/Common/qa_client','301'],
   'Create virtual server':['/Common/v','/Common/p','198.51.100.20','80'],
   'Create TLS virtual server':['/Common/v','/Common/p','198.51.100.20','/Common/clientssl','443']
 };
 const {taskEvidence}=await import('/task-evidence.mjs');
 const extraPractice=new Set(['ltm/Pool monitor','ltm/Create pool','ltm/Create virtual server']);
 let held=0,modeled=0,handoffs=0,covered=0,matched=0;
 for(const [key,,...tasks] of [...catalog,['dos','Discovered','Configuration change']]){
   for(const task of tasks){
     document.getElementById('allModules').click();
     if(key==='dos'){
       fill(all('textarea')[0],'sys provision dos { level none }');
       press('Read inventory');
     }
     const button=all('.moduleGrid button').find(b=>b.querySelector('b').textContent.split(' ')[0]===key.toUpperCase());
     if(!button)throw Error('Missing '+key);
     button.click();
     fill(all('#flowContent select')[0],task);
     if(key==='asm'&&task==='WAF policy'&&!all('button').some(b=>b.textContent==='Add to change plan')){
       if(!all('button').some(b=>b.textContent==='Create a policy'))throw Error('Missing WAF handoff');
       handoffs++;press('Back');continue;
     }
     const panel=dialog.querySelector('details.planVerify');
     const expected=!!taskEvidence(key,task)||extraPractice.has(key+'/'+task);
     if(!!panel!==expected)throw Error('Declaration panel mismatch for '+key+' '+task);
     if(panel){
       covered++;
       const input=panel.querySelector('textarea'),report=panel.querySelector('[role=status]');
       if(input.value){
         panel.open=true;
         const check=[...panel.querySelectorAll('button')].find(b=>b.textContent==='Check declaration offline');
         if(!check)throw Error('Missing declaration check for '+key+' '+task);
         check.click();
         for(let i=0;i<300&&check.disabled;i++)await new Promise(resolve=>setTimeout(resolve,20));
         if(!report.textContent.includes('MCPD accepted')||report.textContent.includes('Declaration blocked'))throw Error(key+' '+task+' '+report.textContent.slice(0,175));
         matched++;
         if(matched===1){
           fill(input,input.value.replace('qa_','changed_'));
           if(report.textContent)throw Error('Stale evidence');
           check.click();
           for(let i=0;i<300&&check.disabled;i++)await new Promise(resolve=>setTimeout(resolve,20));
           if(!report.textContent.includes('No appliance result'))throw Error('Edited draft inherited lab evidence');
         }
       }
     }
     const fields=values[task]||['/Common/test','Planned change'];
     all('#flowContent input').forEach((input,i)=>fill(input,fields[i]));
     if(key==='ltm'&&task==='Create virtual server'){
       const switchTask=t=>fill(all('#flowContent select')[0],t);
       const expectFields=expected=>{
         if(JSON.stringify(all('#flowContent input').map(i=>i.value))!==JSON.stringify(expected))
           throw Error('Switching tasks lost or mixed field values');
       };
       switchTask('TLS profile');
       expectFields(['','/Common/clientssl']);
       fill(all('#flowContent input')[0],'/Common/alternate');
       press('Back');press('Resume unfinished edit');
       switchTask(task);expectFields(fields);
       switchTask('TLS profile');expectFields(['/Common/alternate','/Common/clientssl']);
       switchTask(task);expectFields(fields);
     }
     for(const label of ['Add to change plan','Continue to dry run','Choose targets','Repository','Review plan'])press(label);
     const enabled=all('button').some(b=>b.textContent==='Verify offline'&&!b.disabled);
     if(all('#planFile[type=file]').length!==Number(enabled)||
       all('button').some(b=>b.textContent==='Review rollback'||b.textContent==='Open verifier'))
       throw Error('Incorrect verification controls for '+key+' '+task);
     const plan=JSON.parse(all('details pre')[0].textContent);
     if(key==='ltm'&&task==='Create virtual server'&&
       (plan.changes[0].value!==fields[1]||JSON.stringify(plan).includes('/Common/alternate')))
       throw Error('An alternate task draft leaked into the plan');
     if(enabled!==!!values[task]||enabled!==!!contract(key,task).modelTargets.length||
       plan.changes[0].task!==task||plan.changes[0].module!==key||plan.deploymentEnabled||
       !plan.rollbackRequired||plan.status!==(enabled?'UNVERIFIED':'BLOCKED'))throw Error(key+' '+task);
     if(enabled){
       modeled++;
       // Run the actual file-free worker. Several valid commands still
       // require dependencies or risk review in the temporary model.
       press('Verify offline');
       const error=document.getElementById('flowError');
       for(let i=0;i<500&&!dialog.querySelector('#ruleReport')&&!error.textContent;i++)
         await new Promise(resolve=>setTimeout(resolve,20));
       const title=dialog.querySelector('#ruleReport h3')?.textContent;
       const expectedTitle=['Virtual server pool','Pool monitor','Create virtual server','Create TLS virtual server'].includes(task)
         ?'Modeled risk blocks this change'
         :task==='Create tagged VLAN'?'Separate rollback required'
         :task==='Static route'?'Offline check needs attention'
         :['TLS profile','Create pool'].includes(task)?'Offline rules passed \u00b7 Review required'
         :'Offline rules passed';
       if(title!==expectedTitle)throw Error(key+' '+task+' verification: '+(title||error.textContent||'no result'));
     }else held++;
     press('Clear plan');
   }
 }
 if(covered!==67+extraPractice.size||matched!==32)throw Error('Evidence panel counts '+covered+' '+matched);
 return {held,modeled,handoffs};
}
