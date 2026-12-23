// One request per connection. The controller verifies the signed response.
// No key material, shell commands, or dynamically selected executables.
import {connect} from 'node:net';
import {readFileSync} from 'node:fs';
const bytes=readFileSync(0);
if(bytes.length>32768)process.exit(1);
const socket=connect(process.argv[2]);
const chunks=[];
let total=0;
socket.setTimeout(3500,()=>process.exit(1));
socket.on('error',()=>process.exit(1));
socket.on('connect',()=>socket.write(Buffer.concat([bytes,Buffer.from('\n')])));
socket.on('data',part=>{
 total+=part.length;
 if(total>32768)process.exit(1);
 chunks.push(part);
});
socket.on('end',()=>process.stdout.write(Buffer.concat(chunks)));
