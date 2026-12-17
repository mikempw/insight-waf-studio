// Redacted response from the controller's nonmutating readiness endpoint.
const checks={rules:true,ha:true,load:true,policy:true,parity:true,network:true,isolation:true,
  privacy:true,controller:true,capacity:true,recovery:true,review:true};
module.exports=()=>({ok:true,software:{version:'17.1.0',build:'1'},topology:{mode:'standalone'},checks:{...checks},fingerprint:'f'.repeat(64),source:[20,38],sandbox:[12,40],cpu:65,memory:75,
  estimate:{safe:true,peak:100,rps:89,connections:false,kbps:2097,cap:4,mbps:10,records:47,seconds:25,sample:1,limit:25}});
