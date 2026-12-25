// Fixed merge declarations only. Look up both sides in the validated
// catalogues, never construct an edited text and transfer a receipt to it.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readReceipt} from '../scripts/rc91-review-baseline.mjs';
import {cookieprofileCases} from './rc91-cookieprofile-cases.mjs';
import {cookiemoreCases} from './rc91-cookiemore-cases.mjs';
import {cookielimitsCases} from './rc91-cookielimits-cases.mjs';
import {sourcemoreCases} from './rc91-sourcemore-cases.mjs';
import {affinityCases} from './rc91-affinity-cases.mjs';
import {dualCases} from './rc91-dual-cases.mjs';

const digest=s=>createHash('sha256').update(s).digest('hex');
function catalogue(part,rows){
 const receipt=readReceipt(part);
 assert.deepEqual([receipt.part,receipt.version,receipt.build,receipt.validationOnly,receipt.unchanged,
  receipt.deploymentEnabled,receipt.rollbackVerified],[part,'17.5.1.6','0.0.25',true,true,false,false]);
 assert.deepEqual(receipt.profiles.map(p=>p.modules),['asm,ltm','apm,ltm']);
 assert.equal(receipt.inputs,digest(JSON.stringify(rows.map(r=>digest(r.text)))));
 const [left,right]=receipt.reports;
 assert.equal(receipt.reports.length,2);
 assert.equal(rows.length,left.length);
 assert.deepEqual(left,right);
 return rows.map(({module,index,text},i)=>{
  assert.ok(index===i&&module.startsWith(part+'/'));
  const [exit,status]=left[i];
  assert.equal(exit,status==='ACCEPTED'?0:1);
  return {part,index,text,status,id:module.slice(part.length+1)};
 });
}

function cookie(group,key){
 const here=group+'-extra-';
 const other='cookieprofile/'+group+'-';
 const different=' This comparison uses ShopRoute, different object names and addresses, and backend port 8080 instead of 8082.';
 // Other fixed listeners demonstrate a positive flag without turning
 // off security settings or silently losing the mirroring request.
 return {
  'offset-invalid':[here+'offset','Replace the negative offset with 2 and keep length 16. Confirm that this slice identifies the intended cookie data.'],
  'length-invalid':[here+'offset','Keep offset 2 and compare a length of 16. The requested length exceeds the supported range. Check the resulting affinity key.'],
  'hash-no-name':[here+'hash','Set cookie-name to the name supplied by the application. This hash example reads Service_Route.'],
  'passive-none':[here+'passive','Replace none with an application cookie name. Confirm that the server supplies Service_Route before relying on passive persistence.'],
  'hash-implicit-parent':[here+'hash','Specify a cookie name for hashing. The example also sets the parent to /Common/cookie. Check inherited settings and the application name Service_Route.'],
  'passive-implicit-parent':[here+'passive','Name the cookie the server supplies for passive persistence. The example uses Service_Route and explicitly inherits /Common/cookie.'],
  'mirror-insert':[other+'hash-mirror','This example keeps mirroring enabled by switching from insert to hash. It requires an existing cookie and changes how persistence works. Check application support and peer behavior.'+different],
  over:[here+'large','Compare 65535 with the rejected length 66000. This is a boundary example. Choose a length that fits the actual cookie.'],
  'bad-method':[here+'insert','Select a supported method. Insert configures BIG-IP to issue a cookie. Confirm whether the application needs another method.'],
  'bad-http':[other+'httponly','Use httponly enabled in place of httponly yes. Check that the application does not require script access to this cookie.'+different],
  'bad-secure':[other+'secure','Use secure enabled in place of secure yes.'+(group==='http'?
   ' A browser normally needs HTTPS to return a Secure cookie. This example still uses clear HTTP.':
   ' Confirm the client uses HTTPS before relying on the Secure cookie.')+different],
  duplicate:[here+'insert','Specify the method once. This example keeps insert and omits rewrite. If the server sets the cookie, check whether rewrite was intended.']
 }[key];
}

const limits={
 'hash-offset-65537':['hash-offset-65535','Compare the accepted offset 65535 with 65537. Select a realistic offset within the cookie value.'],
 'hash-length-65537':['hash-length-65535','Compare the accepted length 65535 with 65537. Check how much of the actual cookie should participate in hashing.'],
 'invalid-name':['mirror','Keep mirror enabled and specify a cookie name instead of none. Verify the application supplies PathRoute and check mirrored state separately.'],
 slash:['dash','Use a cookie name without a slash. This example uses route-item. Coordinate any name change with the application.'],
 colon:['dash','Use a cookie name without a colon. This example uses route-item. Update the application to use the same name.'],
 leading:['cookieprofile/https-hash-slice','Write the length as 8 without leading zeroes. This example also specifies offset 1, uses ShopRoute instead of PathRoute and has different object names. Confirm the intended slice.']
};

const source={
 octet:['prefix29','Replace the invalid mask octet 300 with a valid contiguous mask. The example groups clients by 255.255.255.248 (/29).'],
 name:['prefix29','Replace custom with a dotted IPv4 mask. Check whether a /29 grouping is appropriate for these clients.'],
 width:['prefix29','Express /29 as 255.255.255.248. The example keeps the 300-second timeout.'],
 negative:['short','Use a positive timeout. This example uses 7 seconds for the same /29 mask. Check expiry under normal request intervals.'],
 'invalid-timeout':['prefix29','Replace unavailable with a usable timeout. The example uses 300 seconds for the same /29 mask.'],
 'cookie-bad':['cookie','Use a valid mask for source-address fallback. This example uses 255.255.255.248 and preserves the primary cookie profile.'],
 split:['prefix29','Use a contiguous mask. The /29 example changes which clients may share a persistence key. Check the intended grouping.'],
 zero:['prefix29','Choose a positive timeout instead of 0. This example keeps /29 and uses 300 seconds. Confirm the desired lifetime.'],
 oversize:['prefix29','The timeout exceeds the supported range. This example uses 300 seconds. Check expiry and persistence capacity.']
};

const affinity={
 'normal-same':['source','Keep source address as the primary only. Do not repeat the same persistence type as fallback.'],
 'normal-fallback':['source','A fallback needs a primary. The example promotes source address to primary and leaves no fallback.'],
 'normal-reverse':['normal-cookie-source','Use cookie as primary and source address as fallback. This reverses the requested order and changes the key used first.'],
 'normal-absent':['source','Resolve the missing persistence profile. This example uses the built-in source address profile. Confirm the intended key before substituting it.'],
 'normal-two':['normal-cookie-source','Choose one default. This example uses cookie as primary and moves source address to fallback. Check clients without cookies.'],
 'fast-source':['source','Keep source-address persistence by replacing FastHTTP with TCP and HTTP. Check the resulting connection handling.'],
 'fast-source-no':['source','The example replaces FastHTTP with TCP and HTTP and explicitly makes source address the default. Confirm both changes.'],
 'fast-cookie-source':['fast-cookie','Keep FastHTTP and cookie persistence. This comparison omits the source-address fallback. Check clients that cannot return a cookie.'],
 'fast-same':['source','Use source address once as the primary. This example replaces FastHTTP with TCP and HTTP and removes the duplicate fallback.'],
 'fast-fallback':['source','A fallback alone cannot provide the primary. The example promotes source address to primary and replaces FastHTTP with TCP and HTTP.'],
 'fast-reverse':['normal-cookie-source','The comparison uses TCP and HTTP instead of FastHTTP and prioritizes cookie over source address. Review both connection handling and the changed persistence order.'],
 'fast-absent':['fast-cookie','Check the missing profile name and partition. The example keeps FastHTTP and uses built-in cookie persistence. Verify client cookie support.'],
 'fast-two':['fast-cookie','Select one default. This example keeps FastHTTP and cookie persistence and omits the source-address attachment. Check clients without cookies.'],
 'tcp-cookie':['normal-cookie','Add HTTP processing to TCP for the cookie profile. Use this comparison only for clients that speak HTTP.'],
 'tcp-cookie-source':['normal-cookie-source','Add HTTP processing to TCP for cookie persistence. The example retains source-address fallback and assumes HTTP traffic.'],
 'tcp-same':['tcp-source','Use source address once as primary. The example removes the duplicate source-address fallback.'],
 'tcp-fallback':['tcp-source','Configure a primary profile. This example uses source address as primary instead of fallback.'],
 'tcp-reverse':['tcp-source','Keep source address as primary and omit cookie fallback. The TCP-only listener has no HTTP cookie processing.'],
 'tcp-absent':['tcp-source','Check the missing profile name and partition. The comparison uses built-in source address persistence on TCP. Verify the intended client grouping.'],
 'tcp-two':['tcp-source','Choose one default. This TCP-only comparison keeps source address and omits cookie persistence, which requires HTTP processing.'],
 'fast-tcp':['fast','Keep FastHTTP and remove the extra TCP profile from this context. Check connection handling.'],
 'fast-http':['fast','Use FastHTTP alone. Removing the additional HTTP profile changes which HTTP features are available.'],
 'fast-udp':['fast','FastHTTP here uses TCP. This comparison changes the transport and cannot serve UDP clients.'],
 'udp-cookie':['udp-source','UDP has no HTTP cookie processing here. The example uses source address instead, which changes the persistence key.'],
 'udp-fast':['fast','Keep FastHTTP by switching to TCP and omitting the UDP profile. This example cannot serve UDP clients.'],
 'fast-client':['fast','Use one FastHTTP profile with context all. This adds server-side scope to the client-only attachment.'],
 'fast-server':['fast','Use one FastHTTP profile with context all. This adds client-side scope to the server-only attachment.'],
 'fast-split':['fast','Attach FastHTTP once with context all instead of separate client-side and server-side entries.']
};

function dual(family,key){
 const six=family==='six',host=six?'/128':'/32',prefix=six?'/64':'/29',last=six?'/127':'/31';
 const network=six?'2001:db8:77::':'198.18.77.0';
 const client=six?'2001:db8:77::4':'198.18.77.4';
 const backup=six?'2001:db8:78::5':'198.18.78.5';
 return {
  'domain-bits':['domain-net','Clear the host bits and keep route domain 0. Confirm the intended client network '+network+'%0'+prefix+'.'],
  'domain-bare':['domain-host','Keep route domain 0 and add '+host+' to match only '+client+'. Verify whether a single client was intended.'],
  wide:['','The requested prefix exceeds the address width. Compare '+network+prefix+' and confirm the exact allowed source range.'],
  'zero-bits':['source-host','The source has nonzero bits with /0. This example restricts the match to '+client+host+'. Check the required client scope.'],
  'last-bits':['last-pair','Align the two-address prefix to '+client+last+'. Both addresses will fall within this match.'],
  'source-bits':['','Use the network address '+network+prefix+' for the prefix. Confirm whether the whole subnet or just one client should match.'],
  'host-bare':['source-host','Specify '+client+host+' to match a single source address.'],
  'network-bare':['','Specify the source prefix explicitly. The example matches '+network+prefix+'. Check the permitted range.'],
  'source-other':['source-host','The source and virtual address use different address families. This comparison matches only '+client+host+'. Confirm the intended client family and scope.'],
  'network-bits':['host-mask','Use a host mask for the configured virtual address. A network listener needs an aligned destination and a separate scope review.'],
  'duplicate-node':['','Give the standby node a distinct address and use the same address on its pool member. Verify that '+backup+' identifies the intended backend.'],
  'bad-profile':['','Match the TCP and HTTP profiles to ip-protocol tcp. This changes the transport and cannot serve UDP clients.'],
  'unknown-monitor':['','Resolve the missing monitor. The example uses /Common/http. Check that the service on port 8443 supports this monitor and confirm its health separately.']
 }[key];
}

function choice({part,id}){
 const [group,,...suffix]=id.split('-');
 const key=suffix.join('-');
 const local=(prefix,[name,advice])=>[name.includes('/')?name:part+'/'+prefix+name,advice];
 switch(part){
  case 'cookiemore':return local('',cookie(group,key));
  case 'cookielimits':return local('https-limits-',limits[key]);
  case 'sourcemore':return local(group+'-more-',source[key]);
  case 'affinity':return local('',affinity[id]);
  case 'dual':{
   const [name,advice]=dual(group,id.slice(group.length+1));
   return local('',[name?group+'-'+name:group,advice]);
  }
  default:throw Error('Unknown profile comparison');
 }
}

export async function profileMappings(){
 const controls=[...catalogue('cookiemore',cookiemoreCases()),...catalogue('cookielimits',cookielimitsCases()),
  ...catalogue('sourcemore',sourcemoreCases()),...catalogue('affinity',affinityCases()),...catalogue('dual',dualCases())];
 const examples=new Map([...controls,...catalogue('cookieprofile',cookieprofileCases())]
  .map(row=>[row.part+'/'+row.id,row]));
 const records=[];
 for(const row of controls){
  if(row.status==='ACCEPTED')continue;
  const {part,index,text:change}=row;
  assert.ok(['MCPD_REJECTED','SYNTAX_REJECTED','INPUT_REJECTED'].includes(row.status));
  const [target,advice]=choice(row),example=examples.get(target);
  assert.equal(example?.status,'ACCEPTED',target);
  const {text}=example;
  assert.ok(change!==text&&advice.trim());
  // Compare the same listener family in every pair. Cross-catalogue
  // cookie examples keep HTTP vs HTTPS but use their own named services.
  if(part!==example.part)assert.equal(example.id.split('-')[0],row.id.split('-')[0]);
  else if(part==='affinity')assert.equal(change.split(' ip-protocol ')[0],text.split(' ip-protocol ')[0]);
  else if(part==='dual')assert.equal(example.id.split('-')[0],row.id.split('-')[0]);
  else assert.equal(change.slice(change.indexOf('\n')),text.slice(text.indexOf('\n')));
  records.push(Object.freeze({part,index,change,text,advice}));
 }
 assert.equal(records.length,101);
 assert.equal(new Set(records.map(r=>r.change)).size,records.length);
 return Object.freeze(records);
}
