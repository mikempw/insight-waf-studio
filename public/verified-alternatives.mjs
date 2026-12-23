// Exact synthetic RC86 ASM/LTM merge receipts in capture order. The second
// column identifies the historical qualification row, which can have a
// different provisioning context. Never infer evidence for an edited draft.
import {boundMergeRecovery} from './rollback-evidence.mjs';
const receipts=[
 ["baa1d978785c39efedf95ecea9828760a1de7d5262af2f6471a121e636f7317a","ltm-corrected #5"],
 ["38bafc6ea89850669dab82c45cc27b77b4bec5506b54b648a596b1b5db62ba94","ltm-verdicts #46"],
 ["6681f21e13f67412c94bd88d54b9d121a4fbba58933a5207938c78507825c212","ltm-verdicts #47"],
 ["b47257a1290cdad2f839e89fe7ed1385ac9846379c759f82dfa955f241a5bf89","ltm-verdicts #103"],
 ["76c486e72aa86c6d22df92ada58d8f45fe07a5443081f6639c250275a6987cd0","ltm-verdicts #104"],
 ["1c0677aeadc2d73ce39aec4d68b50151f3115b07834aedb0eb407774f6ecf0bd","rc29-pools #2"],
 ["0a0026e749ea42a0bcee3c255bb8c4a4473a842e1d8819fcf6cace47ec41133a","rc29-pools #3"],
 ["611d0028b6a47f0e3efb79a2dc81c552a43b7383ee5be0e5d188de1a37c7f23f","rc29-pools #4"],
 ["1e5980442e2d18f92fbfa89e43cee93df874523c03a50a0dff1f13e058f810d9","rc29-pools #5"],
 ["e11822ef9cd02ffedb32450414f6420b0d08ccb6188ff699e3a32c810eb587a8","rc29-pools #6"],
 ["271d6a29a03ac135edbcbb4681e8ad5617cdb3b7e08888f694293bd6f4aeb04c","rc29-pools #7"],
 ["64b2244ff08b044c1a8907d17f8f8438e2b8cab2a9a4500cf4fb4970a509e377","rc29-pools #8"],
 ["626229c1ca014b293e6dda92bd69fe66fa53f2d77e3d510e04facb1ccbc9b384","rc29-pools #9"],
 ["6a76e1dd033861cfddff13080294475045ceb5d0f816da97d26fd5726b64ba18","rc29-pools #10"],
 ["f801b8623e85934ab76aafd4fb8fec1c4a71a409606846f548c2d577d5239015","rc29-listeners #29"],
 ["3d3304a03666fe24b4e647cc5d39cbef1054a9c479b9e7b19d00754d5a0301a8","rc29-listeners #30"],
 ["d1bbb9a9e7bf1de0df19ec40aeffabc09de387877627bb64e0f59d6656525cd2","rc29-listeners #31"],
 ["759855680b384356f9d2539df816c924e54601d243e0b06f5cfc285dd0b3911c","rc29-listeners #32"],
 ["fbb13e37af496637c0a55278d81b7d57a6fd3e3418b6a8813e2541e2ad518827","rc29-listeners #33"],
 ["ec1651f30469aab4a609499731be93c07be271628007903fb062f3b131c297ec","rc29-listeners #34"],
 ["f9af4f24c52b9f2e5af5f251bef688d969c1e181475e7956bfcf4d4ec8d50293","rc29-listeners #35"],
 ["65a0c82986acb63d5409ac9b147fb6601a3862bb094bf901d7fd80ea4b44eaef","rc29-listeners #36"],
 ["5e138a9f3196eb5a2a54de96c2b84c151e04594cdcc1948d6c69673ba8e44c90","rc29-listeners #37"],
 ["f9bbe1676bb833a01844fc85c2677127258c79b6fc3e8ccdea8c6cbb1c831083","rc29-listeners #38"],
 ["98e174cce5e6025032af3fc299962991bccc9651c645442c9d9f4596123278a2","rc29-listeners #44"],
 ["fbe9be4c4dee9420480c2c36ae1734019911970fc640daba8543024ebe74eb1e","rc29-listeners #45"],
 ["4bc5bb6871892677dae42fd557ad50f396855032590f48a824a8a1dadbf9d8c3","rc29-listeners #46"],
 ["813e72794d1f4ecf2e6d4e858ed50e8c0fa0c329fd1438e1b7f92af290036c1e","rc29-listeners #47"],
 ["829f2934eda5cf1f21b3fd738cbc37f83060f90a8e29396d345efca8363f0508","rc29-listeners #48"],
 ["d77032ab8f46837cf781f6a79fc4b504d833c406c241bd72d5d7d593c02a5ec6","rc29-listeners #49"],
 ["be2a5a94cb0aa5fe824be42ff035306477752f2709be84479b6bfb3324fbf915","rc29-listeners #50"],
 ["b0c208f546265efd7b10b4a4440b8b1a1cbd8c2906f7b9d44c192149a1a5b679","rc29-listeners #51"],
 ["90fb6c8c7f804748217d4cdba1e6ed49b17706776461e2111619a2da125943db","rc29-listeners #52"],
 ["6bedcf8bf45c15237c502ea5582156c8fd6ff8108688a275b600c66a5934e6ae","rc29-listeners #53"],
 ["ee5f4efdb84aacf9d43fe6e7ed6e8470447ddd8eff5f02efec2690c250634698","ltm-corrected #32"],
 ["ea12068fb085a52c0966d40c3506f14fadfcc6ea8d8290f09cf375a26eae13eb","ltm-web #3"],
 ["b56d0eb7450dfa7e3388f4ed910688a0ddefc0ba572d2d18ab2201afafa919c4","ltm-web #42"],
 ["68062284e2d097e89dd228de1130c97752bbbac7f7be63ba6aae19ade467afc7","rc30-asm-services #1"],
 ["c7220a795b50e2890ec8aee3c72bdd74088f20848a0e3e4e5fef87b3be02697f","rc30-asm-services #2"],
 ["d1b9d8baa4c41ef315ed20185a23f6c1044756d0ba64822c9b1f840afb9d3950","rc30-asm-services #3"],
 ["84a8b227a2083a31af33c194ffe3a3fd8811a230244597a784cc7c873dc60ec5","rc30-asm-services #4"],
 ["fbbae31665b1128fa294311ca863418eaf25222c7ab7b4c84b2668c9b3655808","rc30-asm-services #6"],
 ["686cf468f7dce5d21ec6e675e2f47ef43be555929844d076bfec93a1319a72f1","rc30-asm-retests #0"],
 ["d9e3821cf564912ae11e3141b95d4a0e1b092f60f0c680e4fc33d0082b32379b","rc30-asm-services #13"],
 ["4b085f3e72fa93718d2500c2679d5e77032e0c8839ffcbbeaaefaf777384f4ed","rc30-asm-retests #1"],
 ["55398a9535203d3f1e906c2c8979186d264b18d1c92568f069590e907a4a5999","rc30-asm-services #21"],
 ["caeace9eeabaa0dbe702d8998008cadec0137bc91105c22c85797d57a332d930","rc30-asm-services #22"],
 ["8d31a8413e5d41a640cf611e93c64946901e206a44677bd3e1672bc6d62087e3","rc30-asm-services #23"],
 ["9db1bae8c486e4620a8f1f8de907b20f878c1b7123631a93e4dc6c86db8b9e13","rc30-asm-services #24"],
 ["7052be94d501ef73b4309d6ae6990f38c1903e94feb14205d477ca077ee1eb54","rc30-asm-services #26"],
 ["d1bc001e13506e42d8c788752433113ba6e5983dcaa2a6f18777ec269936dd8e","rc30-asm-services #27"],
 ["6c54cede4f366615021787b7bb21fd327f3ecfb6b01665bf8514486b1cb18676","rc30-asm-services #28"],
 ["c838a34e6839cec934e53acba35600e8c50f9bc08b47c3ad2219780b96e9418d","rc30-asm-services #29"],
 ["03390fa1eb3bf2dad3f50774a1932e86e2ab088e0067db3a0c688d7a771f9a1d","rc30-asm-services #31"],
 ["a38f9e7cba60d689398ecb84609ef0dc8281690c67419f683be2de1e64cd9679","rc30-asm-services #32"],
 ["6137785cc2d41a08adaecdc4d57926637911b63feda6235d5b5ee2af14eca637","rc30-asm-services #33"],
 ["c1b040d3f6a7628ddeaa2a42f72b889e6eeb505ce6dccedbeb148927d7131ff1","rc30-asm-services #34"],
 ["05371ecdab1ca82d82708f92eb0f46732f4539f9358578c2bdac63a75e2a9d28","rc30-asm-services #36"],
 ["783f55638104c727f5cb5d92a0292144dee134c8992e7605b5cb1e8207884e28","rc30-asm-services #37"],
 ["21181b178a75244d192920504e33da6e72ded4abaffeaf3d64de9d09d189f83e","rc30-asm-services #38"],
 ["ef45a42bc5f6211d417f9c803daf30b815f74f7eb51771976eb4bb04428f7f5d","rc30-asm-services #39"],
 ["d1ba0090c24a8d48db170d46ad5a8e2f740fd6d2f56ae08ba626aa794b68ec2b","rc30-asm-services #41"],
 ["b6873fdf681026a007db5a71be86abee4b0da1c76853b43f22616dd3f8b94c04","rc30-asm-services #42"],
 ["22691dc4f6c9b46804bc10243b2576e86ccdf6ff1612ed093f12e33cde2b08ff","rc30-asm-services #43"],
 ["33d8584ea87ee72e61da4430833dfe3c8d329577e11d691c95b39c15b0faf340","rc30-asm-services #44"],
 ["d2aa100cfee5e9d047eaaaf8d3dadfedacdccc56c61a35ba081f061fae6b6a2d","rc30-asm-services #46"],
 ["60fccb1687e47a50daab83a95bf16086c473ac7b3fa742cc616d978d4e699491","rc30-asm-services #47"],
 ["5a6e4553e0de233fcc5f114341b13c259eec3a60222e7d89e71b028217974adc","rc30-asm-services #48"],
 ["b392bd1f487a316024531188731c4415be859931d00c7b1ee13675e34384a1c8","rc30-asm-services #49"]
];
const baseline='sys global-settings { hostname lab.example.invalid }\n';
const version='17.5.1.6';
async function sha(text){
 const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(text));
 return Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('');
}
function lookup(rows,index){
 const reference=receipts[index][1];
 const matches=rows.filter(r=>r.sources[0][1]===reference&&r.version===version&&r.build==='0.0.25'&&
   r.modules===(index>=37?'asm,gtm,ltm':'asm,ltm')&&r.status==='ACCEPTED');
 return matches.length===1?matches[0]:null;
}

// These fixtures only create objects. Their inverse must remove exactly the
// same objects once each. Existing-object edits require a different baseline.
function coversCreates(tx,commands){
 const changes=tx?.changes;
 return Array.isArray(changes)&&changes.length===commands.size&&
  new Set(changes.map(c=>c?.object)).size===commands.size&&
  changes.every(c=>c?.action==='create'&&commands.has('delete '+c.object));
}

// All reviewed controls create a single listener backed by the same two
// configured addresses. These are declaration checks with no request sample.
// Do not offer the control if the worker's impact or rollback reports disagree.
function serviceMatches(tx,candidate){
 const r=tx.change_report,impact=tx.virtual_impact;
 const listener=impact?.servers?.[0],pool=r.pools?.[0],undo=r.rollback;
 const destination=candidate.match(/ destination (\/Common\/198\.51\.100\.91:(?:80|443)) /)?.[1];
 return r.status==='PASS'&&r.forward_status==='PASS'&&r.strict===true&&r.target===version&&
  r.coverage_gaps===0&&r.finding_count===0&&r.factors?.length===1&&r.factors[0]?.code==='UNTESTED'&&
  r.impact?.untested_virtuals===1&&r.impact.virtual_count===1&&r.impact.virtuals?.[0]===listener?.object&&
  r.traffic?.flow===null&&r.traffic.suite===null&&r.traffic.rollback_matches===null&&
  impact?.count===1&&impact.truncated===false&&impact.servers?.length===1&&
  listener?.action==='create'&&listener.object==='ltm virtual /Common/qa_service'&&
  !!destination&&listener.after?.destination===destination&&listener.after.pool==='/Common/qa_pool'&&
  r.pools?.length===1&&pool?.pool===listener.after.pool&&pool.after?.addresses===2&&
  pool.after.disabled===0&&pool.after.unresolved===0&&undo?.generated==='PASS'&&
  undo.manual==='NOT_REQUESTED'&&undo.gate?.source==='generated'&&undo.gate.required===true&&
  undo.gate.status==='VERIFIED'&&undo.gate.verified===true;
}

function behaviorCheck(findings,candidate){
 if(findings.includes('MONITOR_ZERO'))
   return 'Take a test member offline and restore it. Measure the time to detect failure and recovery with the new monitor timing.';
 if(findings.includes('POOL_PRIORITY_CAPACITY'))
   return 'Test with both members healthy, then one unavailable. Check the active priority group and restore the failed member.';
 if(findings.includes('RATE_MASK_SCOPE'))
   return candidate.includes('rate-limit-src-mask')?
    'Send traffic from two source addresses to the same destination. Compare per-source counters and throttling.':
    'Measure throttling on this single destination. Verify per-destination grouping separately on a sandbox listener covering multiple addresses.';
 if(candidate.includes('blocking-mode disabled'))
   return 'Blocking stays disabled. Compare inspection events for allowed and violating requests. Do not rely on this change to reject traffic.';
 if(candidate.includes('blocking-mode enabled'))
   return 'Blocking is enabled. Confirm a valid request still succeeds and a request violating a blocking rule is rejected.';
 return 'Confirm the effective blocking mode first. Compare an allowed request and a policy violation with the expected enforcement and logging.';
}

export async function verifiedAlternative(text,result,verify){
 if(!globalThis.crypto?.subtle||result?.mode!=='merge'||result.strict!==true||
    result.native_verified!==false||result.target_version!==version||result.status!=='REVIEW'||
    result.forward_status!=='REVIEW'||!Array.isArray(result.findings)||result.finding_count!==result.findings.length||
    result.change_report?.decision!=='BLOCK'||result.change_report.sha256?.network!==null||
    result.change_report.sha256.rollback!==null||result.manual_rollback?.status!=='NOT_REQUESTED'||
    result.generated_rollback?.status!=='NOT_RUN'||result.rollback_gate?.source!=='generated'||
    result.rollback_gate.status!=='BLOCKED'||result.rollback_gate.verified!==false||result.rollback_gate.required!==true)return null;
 const hashes=result.change_report?.sha256;
 const source=receipts.findIndex(([hash])=>hash===hashes?.proposal);
 if(source<0||await sha(text)!==hashes.proposal||await sha(baseline)!==hashes.baseline)return null;
 const {default:{rows}}=await import('./qualification-data.mjs');
 const held=lookup(rows,source);
 if(held?.reviewAction!=='alternative'||held.verdict!=='REVIEW'||held.rollback!==0||
    held.findings.length!==result.findings?.length||!held.findings.every(code=>result.findings.some(f=>f?.code===code&&f.level==='REVIEW')))return null;
 const {before,after,reference,reason,undo}=held.correction;
 const destination=receipts.findIndex(([,ref])=>ref===reference);
 if(destination<0||destination===source||!before||!after||text.split(before).length!==2)return null;
 const control=lookup(rows,destination);
 if(control?.verdict!=='PASS'||control.rollback!==1||control.modules!==held.modules)return null;
 if(typeof undo!=='string'||!undo.endsWith('\n'))return null;
 const commands=new Set(undo.slice(0,-1).split('\n'));
 if(commands.size!==undo.split('\n').length-1||!coversCreates(result,commands))return null;
 const candidate=text.replace(before,()=>after);
 if(await sha(candidate)!==receipts[destination][0])return null;
 const check=await verify(candidate);
 if(check?.target_version!==version||check.change_report?.decision!=='REVIEW'||check.findings?.length!==0||
    check.finding_count!==0||check.change_report.sha256?.network!==null||
    check.manual_rollback?.status!=='NOT_REQUESTED'||check.generated_rollback?.command_count!==commands.size||
    !coversCreates(check,commands)||!serviceMatches(check,candidate)||!await boundMergeRecovery(check,baseline,candidate)||
    check.generated_rollback.script!==undo)return null;
 return {source,destination,before,after,reason,candidate,undo,objectCount:commands.size,
   behavior:'No traffic was tested by this merge. '+behaviorCheck(held.findings,candidate)};
}

// Shared lines keep the 47 read-only synthetic examples byte-identical
// to their RC86 inputs without duplicating the common service setup.
const lines=[
 "ltm monitor https /Common/qa_health { defaults-from /Common/https interval 0 timeout 16 }",
 "ltm node /Common/qa_a { address 192.0.2.81 }",
 "ltm node /Common/qa_b { address 192.0.2.82 }",
 "ltm pool /Common/qa_pool { members { /Common/qa_a:8443 { address 192.0.2.81 } /Common/qa_b:8443 { address 192.0.2.82 } } monitor /Common/qa_health load-balancing-mode round-robin }",
 "ltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }",
 "ltm monitor https /Common/qa_health { defaults-from /Common/https interval 5 timeout 0 }",
 "ltm pool /Common/qa_pool { min-active-members 3 members { /Common/qa_a:8443 { address 192.0.2.81 } /Common/qa_b:8443 { address 192.0.2.82 } } monitor /Common/https load-balancing-mode round-robin }",
 "ltm pool /Common/qa_pool { members { /Common/qa_a:8443 { priority-group 10 address 192.0.2.81 } /Common/qa_b:8443 { priority-group 5 address 192.0.2.82 } } min-active-members 3 monitor /Common/https load-balancing-mode round-robin }",
 "ltm pool /Common/qa_pool { members { /Common/qa_a:8443 { priority-group 10 address 192.0.2.81 } /Common/qa_b:8443 { priority-group 5 address 192.0.2.82 } } min-active-members 255 monitor /Common/https load-balancing-mode round-robin }",
 "ltm pool /Common/qa_pool { members { /Common/qa_a:8443 { priority-group 10 address 192.0.2.81 } /Common/qa_b:8443 { priority-group 5 address 192.0.2.82 } } min-active-members 256 monitor /Common/https load-balancing-mode round-robin }",
 "ltm pool /Common/qa_pool { members { /Common/qa_a:8443 { priority-group 10 address 192.0.2.81 } /Common/qa_b:8443 { priority-group 5 address 192.0.2.82 } } min-active-members 65535 monitor /Common/https load-balancing-mode round-robin }",
 "ltm pool /Common/qa_pool { members { /Common/qa_a:8443 { priority-group 10 address 192.0.2.81 } /Common/qa_b:8443 { priority-group 5 address 192.0.2.82 } } min-active-members 65536 monitor /Common/https load-balancing-mode round-robin }",
 "ltm pool /Common/qa_pool { members { /Common/qa_a:8443 { priority-group 10 address 192.0.2.81 } /Common/qa_b:8443 { priority-group 5 address 192.0.2.82 } } min-active-members 2147483647 monitor /Common/https load-balancing-mode round-robin }",
 "ltm pool /Common/qa_pool { members { /Common/qa_a:8443 { priority-group 10 address 192.0.2.81 } /Common/qa_b:8443 { priority-group 5 address 192.0.2.82 } } min-active-members 2147483648 monitor /Common/https load-balancing-mode round-robin }",
 "ltm pool /Common/qa_pool { members { /Common/qa_a:8443 { priority-group 10 address 192.0.2.81 } /Common/qa_b:8443 { priority-group 5 address 192.0.2.82 } } min-active-members 4294967295 monitor /Common/https load-balancing-mode round-robin }",
 "ltm pool /Common/qa_pool { members { /Common/qa_a:8443 { address 192.0.2.81 } /Common/qa_b:8443 { address 192.0.2.82 } } monitor /Common/https load-balancing-mode round-robin }",
 "ltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp rate-limit 100 rate-limit-mode object-source-destination rate-limit-src-mask 33 pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }",
 "ltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp rate-limit 100 rate-limit-mode object-source-destination rate-limit-src-mask 64 pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }",
 "ltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp rate-limit 100 rate-limit-mode object-source-destination rate-limit-src-mask 128 pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }",
 "ltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp rate-limit 100 rate-limit-mode object-source-destination rate-limit-src-mask 129 pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }",
 "ltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp rate-limit 100 rate-limit-mode object-source-destination rate-limit-src-mask 255 pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }",
 "ltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp rate-limit 100 rate-limit-mode object-source-destination rate-limit-src-mask 256 pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }",
 "ltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp rate-limit 100 rate-limit-mode object-source-destination rate-limit-src-mask 65535 pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }",
 "ltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp rate-limit 100 rate-limit-mode object-source-destination rate-limit-src-mask 65536 pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }",
 "ltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp rate-limit 100 rate-limit-mode object-source-destination rate-limit-src-mask 4294967295 pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }",
 "ltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp rate-limit 100 rate-limit-mode object-source-destination rate-limit-dst-mask 33 pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }",
 "ltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp rate-limit 100 rate-limit-mode object-source-destination rate-limit-dst-mask 64 pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }",
 "ltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp rate-limit 100 rate-limit-mode object-source-destination rate-limit-dst-mask 128 pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }",
 "ltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp rate-limit 100 rate-limit-mode object-source-destination rate-limit-dst-mask 129 pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }",
 "ltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp rate-limit 100 rate-limit-mode object-source-destination rate-limit-dst-mask 255 pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }",
 "ltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp rate-limit 100 rate-limit-mode object-source-destination rate-limit-dst-mask 256 pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }",
 "ltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp rate-limit 100 rate-limit-mode object-source-destination rate-limit-dst-mask 65535 pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }",
 "ltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp rate-limit 100 rate-limit-mode object-source-destination rate-limit-dst-mask 65536 pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }",
 "ltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp rate-limit 100 rate-limit-mode object-source-destination rate-limit-dst-mask 4294967295 pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }",
 "asm policy /Common/qa_waf { inactive }",
 "ltm policy /Common/qa_bind { controls { asm } requires { http } rules { qa_default { actions { 0 { asm enable policy /Common/qa_waf } } } } strategy /Common/first-match }",
 "ltm rule /Common/qa_rule {",
 "    when HTTP_REQUEST { return }",
 "}",
 "ltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp pool /Common/qa_pool profiles { /Common/websecurity { } /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } policies { /Common/qa_bind { } } rules { /Common/qa_rule } }",
 "asm policy /Common/qa_waf { active }",
 "ltm policy /Common/qa_bind { controls { asm } requires { http } rules { qa_default { actions { 0 { asm disable } } } } strategy /Common/first-match }",
 "asm policy /Common/qa_guard { inactive policy-type security blocking-mode enabled policy-builder enabled encoding utf-8 }",
 "ltm policy /Common/qa_enforce { controls { asm } requires { http } rules { qa_default { actions { 0 { asm enable policy /Common/qa_guard } } } } strategy /Common/first-match }",
 "ltm virtual /Common/qa_service { destination /Common/198.51.100.91:80 ip-protocol tcp pool /Common/qa_pool profiles { /Common/websecurity { } /Common/tcp { } /Common/http { } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } policies { /Common/qa_enforce { } } source-address-translation { type automap } }",
 "ltm virtual /Common/qa_service { destination /Common/198.51.100.91:80 ip-protocol tcp pool /Common/qa_pool profiles { /Common/websecurity { } /Common/tcp { } /Common/http { } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } policies { /Common/qa_enforce { } } security-log-profiles { \"/Common/Log illegal requests\" } source-address-translation { type automap } }",
 "ltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp pool /Common/qa_pool profiles { /Common/websecurity { } /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } policies { /Common/qa_enforce { } } source-address-translation { type automap } }",
 "ltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp pool /Common/qa_pool profiles { /Common/websecurity { } /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } policies { /Common/qa_enforce { } } security-log-profiles { \"/Common/Log illegal requests\" } source-address-translation { type automap } }",
 "asm policy /Common/qa_guard { inactive policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }",
 "asm policy /Common/qa_guard { inactive policy-type security blocking-mode disabled policy-builder enabled encoding utf-8 }",
 "asm policy /Common/qa_guard { inactive policy-type security blocking-mode disabled policy-builder disabled encoding utf-8 }"
];
const examples=[
 [1,"ltm/Pool monitor","Zero monitor interval",[0,1,2,3,4]],
 [2,"ltm/Pool monitor","Zero monitor timeout",[5,1,2,3,4]],
 [4,"ltm/Create pool","Two members · minimum active 3",[1,2,6,4]],
 [6,"ltm/Create pool","Priority groups · minimum active 3",[1,2,7,4]],
 [7,"ltm/Create pool","Priority groups · minimum active 255",[1,2,8,4]],
 [8,"ltm/Create pool","Priority groups · minimum active 256",[1,2,9,4]],
 [9,"ltm/Create pool","Priority groups · minimum active 65535",[1,2,10,4]],
 [10,"ltm/Create pool","Priority groups · minimum active 65536",[1,2,11,4]],
 [11,"ltm/Create pool","Priority groups · minimum active 2147483647",[1,2,12,4]],
 [12,"ltm/Create pool","Priority groups · minimum active 2147483648",[1,2,13,4]],
 [13,"ltm/Create pool","Priority groups · minimum active 4294967295",[1,2,14,4]],
 [15,"ltm/Create virtual server","Source rate limit mask /33",[1,2,15,16]],
 [16,"ltm/Create virtual server","Source rate limit mask /64",[1,2,15,17]],
 [17,"ltm/Create virtual server","Source rate limit mask /128",[1,2,15,18]],
 [18,"ltm/Create virtual server","Source rate limit mask /129",[1,2,15,19]],
 [19,"ltm/Create virtual server","Source rate limit mask /255",[1,2,15,20]],
 [20,"ltm/Create virtual server","Source rate limit mask /256",[1,2,15,21]],
 [21,"ltm/Create virtual server","Source rate limit mask /65535",[1,2,15,22]],
 [22,"ltm/Create virtual server","Source rate limit mask /65536",[1,2,15,23]],
 [23,"ltm/Create virtual server","Source rate limit mask /4294967295",[1,2,15,24]],
 [25,"ltm/Create virtual server","Destination rate limit mask /33",[1,2,15,25]],
 [26,"ltm/Create virtual server","Destination rate limit mask /64",[1,2,15,26]],
 [27,"ltm/Create virtual server","Destination rate limit mask /128",[1,2,15,27]],
 [28,"ltm/Create virtual server","Destination rate limit mask /129",[1,2,15,28]],
 [29,"ltm/Create virtual server","Destination rate limit mask /255",[1,2,15,29]],
 [30,"ltm/Create virtual server","Destination rate limit mask /256",[1,2,15,30]],
 [31,"ltm/Create virtual server","Destination rate limit mask /65535",[1,2,15,31]],
 [32,"ltm/Create virtual server","Destination rate limit mask /65536",[1,2,15,32]],
 [33,"ltm/Create virtual server","Destination rate limit mask /4294967295",[1,2,15,33]],
 [35,"asm/Policy attachment","Inactive policy with iRule",[34,35,36,37,38,1,2,15,39]],
 [36,"asm/Policy attachment","Web security disabled by rule",[40,41,36,37,38,1,2,15,39]],
 [53,"asm/Policy attachment","HTTP · blocking enabled · builder enabled · no logging",[42,43,1,2,15,44]],
 [54,"asm/Policy attachment","HTTP · blocking enabled · builder enabled · logging",[42,43,1,2,15,45]],
 [55,"asm/Policy attachment","HTTPS · blocking enabled · builder enabled · no logging",[42,43,1,2,15,46]],
 [56,"asm/Policy attachment","HTTPS · blocking enabled · builder enabled · logging",[42,43,1,2,15,47]],
 [57,"asm/Policy attachment","HTTP · blocking enabled · builder disabled · no logging",[48,43,1,2,15,44]],
 [58,"asm/Policy attachment","HTTP · blocking enabled · builder disabled · logging",[48,43,1,2,15,45]],
 [59,"asm/Policy attachment","HTTPS · blocking enabled · builder disabled · no logging",[48,43,1,2,15,46]],
 [60,"asm/Policy attachment","HTTPS · blocking enabled · builder disabled · logging",[48,43,1,2,15,47]],
 [61,"asm/Policy attachment","HTTP · blocking disabled · builder enabled · no logging",[49,43,1,2,15,44]],
 [62,"asm/Policy attachment","HTTP · blocking disabled · builder enabled · logging",[49,43,1,2,15,45]],
 [63,"asm/Policy attachment","HTTPS · blocking disabled · builder enabled · no logging",[49,43,1,2,15,46]],
 [64,"asm/Policy attachment","HTTPS · blocking disabled · builder enabled · logging",[49,43,1,2,15,47]],
 [65,"asm/Policy attachment","HTTP · blocking disabled · builder disabled · no logging",[50,43,1,2,15,44]],
 [66,"asm/Policy attachment","HTTP · blocking disabled · builder disabled · logging",[50,43,1,2,15,45]],
 [67,"asm/Policy attachment","HTTPS · blocking disabled · builder disabled · no logging",[50,43,1,2,15,46]],
 [68,"asm/Policy attachment","HTTPS · blocking disabled · builder disabled · logging",[50,43,1,2,15,47]]
];
export function warningExamples(key){
 return examples.filter(([,task])=>task===key).map(([index,,label,parts])=>({
   index,label,text:parts.map(i=>lines[i]).join('\n')+'\n'
 }));
}
