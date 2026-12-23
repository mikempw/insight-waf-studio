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
   'Interface':['/Common/qa_edge','1.1'],
   'Create node':['/Common/n','192.0.2.7'],
   'Create pool':['/Common/p','/Common/n','8080'],
   'Self IP':['/Common/qa_local','/Common/qa_isolated','198.18.77.1/29'],
   'Create tagged VLAN':['/Common/qa_client','301'],
   'Create virtual server':['/Common/v','/Common/p','198.51.100.20','80'],
   'Create TLS virtual server':['/Common/v','/Common/p','198.51.100.20','/Common/clientssl','443']
 };
 let held=0,modeled=0,handoffs=0;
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
     const fields=values[task]||['/Common/test','Planned change'];
     all('#flowContent input').forEach((input,i)=>fill(input,fields[i]));
     for(const label of ['Add to change plan','Continue to dry run','Choose targets','Repository','Review plan'])press(label);
     const enabled=all('button').some(b=>b.textContent==='Verify offline'&&!b.disabled);
     if(all('#planFile[type=file]').length!==Number(enabled)||
       all('button').some(b=>b.textContent==='Review rollback'||b.textContent==='Open verifier'))
       throw Error('Incorrect verification controls for '+key+' '+task);
     const plan=JSON.parse(all('details pre')[0].textContent);
     if(enabled!==!!values[task]||enabled!==!!contract(key,task).modelTargets.length||
       plan.changes[0].task!==task||plan.changes[0].module!==key||plan.deploymentEnabled||
       !plan.rollbackRequired||plan.status!==(enabled?'UNVERIFIED':'BLOCKED'))throw Error(key+' '+task);
     if(enabled)modeled++;else held++;
     press('Clear plan');
   }
 }
 return {held,modeled,handoffs};
}
