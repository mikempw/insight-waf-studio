// Insight BIG-IP Studio RC.88 standalone offline edition. Requires Node 24.
import {createServer} from 'node:http';
import {gunzipSync} from 'node:zlib';
import {createHash} from 'node:crypto';

const expected='__EXPECTED__';
const packed='__ASSETS__';
if(Number(process.versions.node.split('.')[0])<24)throw Error('Use Node.js 24 or later');
const payload=gunzipSync(Buffer.from(packed,'base64'),{maxOutputLength:32*1024*1024});
if(createHash('sha256').update(payload).digest('hex')!==expected)throw Error('Offline assets failed integrity check');
const assets=new Map(JSON.parse(payload));
const port=Number(process.argv[2]??8081);
if(process.argv.length>3||!Number.isInteger(port)||port<1024||port>65535)throw Error('Choose a local port from 1024 to 65535');
const hosts=new Set(['localhost:'+port,'127.0.0.1:'+port]);
const server=createServer({maxHeaderSize:8192,requestTimeout:10000,headersTimeout:5000},(req,res)=>{
 const deny=code=>{res.writeHead(code,{'Connection':'close','Cache-Control':'no-store'});res.end()};
 const host=req.headers.host;
 if(!hosts.has(host)||(req.headers.origin!==undefined&&req.headers.origin!=='http://'+host))return deny(403);
 if(req.method!=='GET'||req.headers['transfer-encoding']||Number(req.headers['content-length']??0)!==0)return deny(405);
 const data=assets.get(req.url);
 if(!data)return deny(404);
 const worker=req.url==='/offline-worker.js'||req.url==='/rc88-native-worker.js';
 const mime=req.url==='/'?'text/html':req.url.endsWith('.css')?'text/css':'text/javascript';
 res.writeHead(200,{
  'Content-Type':mime+'; charset=utf-8','X-Content-Type-Options':'nosniff','Cache-Control':'no-store',
  'Cross-Origin-Resource-Policy':'same-origin','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer',
  'Permissions-Policy':'camera=(), microphone=(), geolocation=(), payment=()',
  'Content-Security-Policy':"default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; connect-src 'none'; "+
   (worker?"script-src 'wasm-unsafe-eval'":"script-src 'self'; style-src 'self'; img-src 'self'; worker-src 'self'")
 });
 res.end(data);
});
server.listen(port,'127.0.0.1',()=>console.log('Studio Offline available at http://127.0.0.1:'+port+'/'));
