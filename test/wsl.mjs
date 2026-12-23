// Validate the effective service without starting a daemon or touching a lab.
import {execFileSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
process.env.REPLAY_CONTROLLER='https://controller.example.test';
function studio(...overlays){
  const [command,...prefix]=process.env.COMPOSE_BIN?[process.env.COMPOSE_BIN]:['docker','compose'];
  const files=['compose.yaml',...overlays].flatMap(f=>['-f',f]);
  return JSON.parse(execFileSync(command,[...prefix,...files,'config','--format','json'])).services.studio;
}
for(const overlays of [[],['compose.restricted.yaml'],['compose.sandbox.yaml']]){
  const base=studio(...overlays);
  assert(!base.network_mode);
  assert.equal(base.ports[0].host_ip,'127.0.0.1');
  assert.equal(base.image,'insight-waf-studio:'+JSON.parse(readFileSync('package.json','utf8')).version);
  const host=studio(...overlays,'compose.wsl-host.yaml');
  const {ports,networks,...expected}=base;
  expected.environment.BIND='127.0.0.1';
  expected.network_mode='host';
  assert.deepEqual(host,expected);
}
console.log('WSL override retains Studio configuration, data and security settings. Host mode is loopback-only with no published ports.');
