import test from 'node:test';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

test('isolated provider peer authentication, framing and deadlines',{skip:process.platform!=='linux'},()=>{
 execFileSync('/usr/bin/python3',['-I','-S','-B',fileURLToPath(new URL('rc76-peer.py',import.meta.url))],{
  timeout:5000,stdio:'pipe'
 });
});
