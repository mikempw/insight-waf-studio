// One owner per child. The trusted VE credentials never cross stdio.
import {StdioServerTransport} from '@modelcontextprotocol/sdk/server/stdio.js';
import {actions} from './lib/action-tools.mjs';
import {toolServer} from './lib/studio-mcp.mjs';
import {trustedLab} from './trusted.mjs';
const lab=trustedLab(process.env,()=>!process.stdin.destroyed);
const inspect=actions.get('verify/inspect'),compare=actions.get('verify/compare');
const server=toolServer('studio-lab',[inspect,compare],
 (name,args)=>lab.action(name===inspect.definition.name?'inspect':'compare',args,'local'),
 e=>e.code?'Local lab operation failed. Inspect the VE.':e.message);
process.stdin.once('end',()=>lab.discard('local'));
await server.connect(new StdioServerTransport(process.stdin,process.stdout,{maxBufferSize:131072}));
