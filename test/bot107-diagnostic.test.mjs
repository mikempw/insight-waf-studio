// The diagnostic runs only against in-memory listings in these tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {botDiagnosticProgram,parseBotDiagnostic} from './bot107-diagnostic.mjs';

const sha=s=>createHash('sha256').update(s).digest('hex');
const ref={disposableCopy:true,name:'F5BIGIP2',modules:'apm,asm,ltm',boot:sha('boot'),target:sha('test'),
 running:sha('empty'),point:sha('point'),config:sha('config'),saved:sha('saved')};
const plan={format:2,change:'create security bot-defense profile /Common/qa_bot api-access-strict-mitigation disabled',
 undo:'delete security bot-defense profile /Common/qa_bot',boot:ref.boot,untouched:sha('active fixture'),
 original:'17.5.1.6 0.0.25 nominal Standalone '+[sha('active fixture'),sha('ltm'),sha('net')].join(' ')};
const source=readFileSync(new URL('bot107-diagnostic.py',import.meta.url),'utf8').replaceAll('\r\n','\n');

test('only a pre-commit bot run on the active, exact disposable profile can build the diagnostic',()=>{
 const script=botDiagnosticProgram(ref,plan);
 assert.match(script,/exec timeout -k 1 145 python3 -I -B -S -c/);
 assert.equal(script.slice(script.indexOf("-c '")+4,script.lastIndexOf("' ")).replaceAll("'\\''","'"),source);
 const guard=readFileSync(new URL('../lib/protection107.sh',import.meta.url),'utf8');
 assert.ok(guard.includes(source.match(/pin = '([0-9a-f]{64})'/)[1]));
 for(const patch of [{disposableCopy:false},{modules:'asm,ltm'},{name:'other'},
  {running:plan.untouched},{boot:sha('other')},{target:'fake'}])assert.throws(()=>botDiagnosticProgram({...ref,...patch},plan));
 for(const patch of [{format:1},{change:plan.change+'; list'},{undo:'other'},{changed:plan.original},
  {original:plan.original+'\n'},{untouched:ref.running},{boot:sha('other')}])assert.throws(()=>botDiagnosticProgram(ref,{...plan,...patch}));
 assert.throws(()=>botDiagnosticProgram(ref,plan,'other'));
});

test('only a fixed, bounded projection can leave the guest',()=>{
 const line='BOT107 PINNED RAW_DIFF PEERS_DIFF ASM_MORE SYS_EDIT';
 assert.deepEqual(parseBotDiagnostic(line),{profile:'PINNED',rawChanged:true,normalizedChanged:true,
  changes:['ASM_MORE','SYS_EDIT'],diagnosticOnly:true,productionApproved:false,deploymentEnabled:false});
 for(const invalid of [line+'\n',line+' '+ref.boot,line+' PRIVATE_MORE',line+' SYS_LESS',
  line.replace('ASM_MORE SYS_EDIT','SYS_EDIT ASM_MORE'),line.replace('RAW_DIFF','RAW_SAME'),
  'BOT107 VARIANT RAW_SAME PEERS_SAME','BOT107 PINNED RAW_DIFF PEERS_DIFF',
  'BOT107 ABSENT RAW_SAME PEERS_SAME NET_EDIT',line+' ORDER',null,'A'.repeat(321)])
  assert.throws(()=>parseBotDiagnostic(invalid),{message:'BOT_DIAGNOSTIC_UNCONFIRMED'});
});

test('compare once against the service preimage and disclose only namespaces even for unindented embedded content',()=>{
 // Execute the actual projector. Replace the two read functions so neither
 // local boot state nor a real command can be accessed.
 const python=String.raw`import io,sys,contextlib
ns={'__name__':'test'}
exec(compile(${JSON.stringify(source)},'bot107','exec'),ns)
ns['subprocess']=None
ns['os']=type('FakeOS',(),{'environ':{}})
sha=ns['digest']
boot=sha(b'boot')
header=ns['target']
page=[b'<p>REDACTED-HTML</p>']*24+[b'    opaque REDACTED-VALUE']*57
profile=b'\n'.join([header]+page+[b'}',b''])
ns['pin']=sha(profile)
service=b''.join(key+b' {\n}\n' for key in ns['fixture'][:-1])
virtual=ns['fixture'][-1]+b' {\n    last-modified-time 2026-01-01:01:02:03\n}\n'
other=b'sys global-settings {\n    hostname REDACTED-NAME\n}\n'
base=service+virtual+other
stable=ns['stable'](base[:-1].split(b'\n'))
image=ns['lines_hash'](stable)
def trial(after,before=base,identity=image,verb='COMPARE\n',different=False):
    reads=iter((before,after))
    epochs=iter((boot,boot,boot,sha(b'other') if different else boot))
    ns['same_boot']=lambda expected:ns['require'](next(epochs)==expected)
    ns['read_inventory']=lambda:next(reads)
    sys.stdin=io.StringIO(verb)
    with contextlib.redirect_stdout(io.StringIO()) as out:
        ns['main'](boot,identity)
    lines=out.getvalue().splitlines()
    assert len(lines)==2 and lines[0]=='READY' and next(reads,None) is None
    print(lines[1])
trial(base+profile)
trial(base)
trial(base.replace(b':01:02:03',b':03:02:01')+profile)
trial(base+profile+b'security bot-defense asm-profile Common/REDACTED-NAME { }\n')
trial(base.replace(b'REDACTED-NAME',b'REDACTED-OTHER')+profile)
trial(virtual+other+profile)
trial(base+profile.replace(b'REDACTED-HTML',b'REDACTED-VARIANT'))
trial(other+service+virtual+profile)
for patch in [dict(before=other,identity=sha(other)),dict(before=base+profile),
              dict(identity=sha(b'old')),dict(verb='LIST\n'),dict(different=True)]:
    try: trial(base+profile,**patch)
    except ValueError: pass
    else: raise AssertionError('unexpected observation')
`;
 const result=spawnSync(process.platform==='win32'?'python':'python3',['-I','-B','-S','-'],{
  input:python,encoding:'utf8',timeout:5000,maxBuffer:4096
 });
 assert.equal(result.status,0,result.stderr);
 assert.equal(result.stderr,'');
 assert.doesNotMatch(result.stdout,/REDACTED|Common|qa_|[a-f0-9]{64}/);
 const lines=result.stdout.trimEnd().split(/\r?\n/);
 assert.deepEqual(lines,[
  'BOT107 PINNED RAW_SAME PEERS_SAME','BOT107 ABSENT RAW_SAME PEERS_SAME',
  'BOT107 PINNED RAW_DIFF PEERS_SAME','BOT107 PINNED RAW_DIFF PEERS_DIFF BOT_MORE',
  'BOT107 PINNED RAW_DIFF PEERS_DIFF SYS_EDIT','BOT107 PINNED RAW_DIFF PEERS_DIFF NET_LESS NODE_LESS POOL_LESS',
  'BOT107 VARIANT RAW_DIFF PEERS_DIFF BOT_MORE','BOT107 PINNED RAW_DIFF PEERS_DIFF ORDER'
 ]);
 for(const line of lines)assert.equal(parseBotDiagnostic(line).diagnosticOnly,true);
});
