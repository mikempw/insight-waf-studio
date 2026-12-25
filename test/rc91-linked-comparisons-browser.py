"""Check the separate profile comparisons in local Chrome and offline WASM."""
import json
import os
import subprocess
from http.server import ThreadingHTTPServer
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

TEST = Path(__file__).resolve().parent
Assets = run_path(str(TEST / 'rc88-generator-browser.py'))['Assets']


def profile_mappings():
    # Generate expected texts from the pinned test catalogues, independently
    # of the browser-side lookup and its bundled data.
    script = """
        import {profileMappings} from './test/rc91-profile-mappings.mjs';
        process.stdout.write(JSON.stringify(await profileMappings()));
    """
    run = subprocess.run(['node', '--input-type=module', '-e', script], cwd=TEST.parent,
                         capture_output=True, check=True, encoding='utf-8')
    return json.loads(run.stdout)


def exercise(browser, origin, width):
    origin = origin.rstrip('/')
    page = browser.new_page(viewport={'width': width, 'height': 880}, service_workers='block')
    page.set_default_timeout(12000)
    errors = []
    page.on('pageerror', lambda error: errors.append(str(error)))
    page.on('download', lambda _: errors.append('Unexpected download'))

    def local_only(route):
        if route.request.method == 'GET' and route.request.url.startswith(origin+'/'):
            return route.continue_()
        errors.append('Unexpected network request')
        route.abort()

    page.route('**/*', local_only)
    page.goto(origin+'/')
    at = page.locator
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    at('#vFormat').select_option('merge')
    profile = 'asm,ltm' if width == 320 else 'apm,ltm'
    other = 'apm,ltm' if profile == 'asm,ltm' else 'asm,ltm'
    at('#vLabBaseline > summary').click()
    at('#vLabProfile').select_option(profile)
    at('#vUseLab').click()

    samples = page.evaluate("""async ([profile,other,rows])=>{
        const {serviceComparison}=await import('./rc91-service-comparison.mjs');
        const {matrixLookup}=await import('./rc88-full-lookup.mjs');
        const {modeledBaseline}=await import('./merge-generator.mjs');
        const digest=async text=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',
            new TextEncoder().encode(text))),v=>v.toString(16).padStart(2,'0')).join('');
        const base=modeledBaseline(profile);
        const scope={modules:profile,baselineSha256:await digest(base),version:'17.5.1.6',build:'0.0.25'};
        const selected=['cookiemore/19','cookiemore/50','cookielimits/13','sourcemore/18',
            'affinity/7','dual/32'];
        const counts={},samples={};
        async function verify({part,index,change,text,advice}){
            const key=part+'/'+index;
            const sha256=await digest(text);
            const source=matrixLookup({...scope,proposalSha256:await digest(change)});
            const target=matrixLookup({...scope,proposalSha256:sha256});
            const match=await serviceComparison(base,change,profile);
            if(!source?.exact||source.strict!=='FAIL'||source.eligible||
               !['INPUT_REJECTED','MCPD_REJECTED','SYNTAX_REJECTED'].includes(source.native))
                throw Error('Missing exact refusal '+key);
            if(!target?.exact||target.native!=='ACCEPTED'||target.eligible||target.strict!=='PASS'||
               match?.linked!==true||!Object.isFrozen(match)||match.sha256!==sha256||match.strict!==target.strict||
               match.advice!==advice||match.text!==text||match.eligible!==false||
               match.rollbackVerified!==false||match.deploymentEnabled!==false||match.nativeVerified!==false)
                throw Error('Unexpected comparison '+key+' on '+profile);
            counts[part]=(counts[part]||0)+1;
            if(!selected.includes(key))return;
            for(const args of [[base,change+' ',profile],[base,change,other],[base+' ',change,profile]]){
                if(await serviceComparison(...args))throw Error('Unbound comparison '+key);
            }
            samples[key]={change,text,advice,code:source.codes[0]||null,source:source.native};
        }
        for(let i=0;i<rows.length;i+=12)await Promise.all(rows.slice(i,i+12).map(verify));
        return {counts,samples};
    }""", [profile, other, profile_mappings()])
    assert samples['counts'] == {'cookiemore': 24, 'cookielimits': 6, 'sourcemore': 17, 'affinity': 28, 'dual': 26}
    cases = samples['samples']
    assert len(cases) == 6
    assert 'mirror enabled' in cases['cookiemore/19']['text']
    assert 'secure enabled' in cases['cookiemore/50']['text']
    editor, items = at('#vMerge'), at('#vItems')
    title = items.get_by_text('Separate lab comparison', exact=True)
    summary = items.get_by_text('Compare a lab alternative', exact=True)
    action = items.get_by_role('button', name='Check alternative offline', exact=True)

    def unchanged(case):
        expect(editor).to_have_value(case['change'])
        expect(at('#vLabProfile')).to_have_value(profile)
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vTx')).to_have_text('FAIL')
        expect(at('#vBack')).to_have_text('Blocked')
        expect(at('#vRisk')).to_have_text('BLOCK')
        expect(at('#vScript')).to_be_empty()
        refusal = {'MCPD_REJECTED': 'Rejected by MCPD', 'SYNTAX_REJECTED': 'Syntax rejected',
                   'INPUT_REJECTED': 'Input rejected'}[case['source']]
        if case['code']:
            refusal += ' (' + case['code'] + ')'
        expect(items).to_contain_text(refusal)
        for control in ('#vSaveUndo', '#vDownloadConf', '#vSend'):
            expect(at(control)).to_be_disabled()

    for key, case in sorted(cases.items()):
        editor.fill(case['change'])
        expect(items).to_be_empty()
        at('#vRun').click()
        expect(at('#vReview')).to_be_visible()
        unchanged(case)
        expect(title).to_be_visible()
        expect(items).to_contain_text(case['advice'])
        expect(summary).to_have_count(1)
        summary.click()
        panel = summary.locator('..')
        assert panel.locator('pre').text_content() == case['text']
        result = panel.locator('p').last
        if key == 'cookiemore/50':
            editor.evaluate("e=>e.value+=' '")
            action.click()
            expect(result).to_contain_text('The review changed')
            expect(result).not_to_contain_text('Alternative only')
            editor.evaluate('e=>e.value=e.value.slice(0,-1)')
        action.click()
        expect(result).to_contain_text('Alternative only · Accepted by the lab VE')
        expect(result).to_contain_text('with '+profile.upper())
        expect(result).to_contain_text('No live check or deployment approval.')
        expect(result).to_contain_text('The inverse restored the modeled baseline.')
        expect(result).to_contain_text('The original proposal is unchanged.')
        assert panel.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
        unchanged(case)
        at('[data-v=vConfig]').click()

    for draft, hint in [
        ('apm aaa ldap /Common/rc91_ldap { address 192.0.2.22 }', 'Keep credentials out of drafts'),
        ('ilx workspace /Common/qa_lx { }', 'workspace import support'),
        ('security firewall rule-list /Common/qa_rules { rules { qa_allow { action accept ip-protocol tcp source { address-lists { /Common/qa_missing } } } } }', 'Do not remove the source restriction'),
    ]:
        editor.fill(draft+'\n')
        at('#vRun').click()
        expect(items).to_contain_text('No validated replacement')
        expect(items).to_contain_text(hint)
        expect(at('#vTx')).to_have_text('FAIL')
        expect(at('#vSend')).to_be_disabled()
        expect(summary).to_have_count(0)
        expect(action).to_have_count(0)
        at('[data-v=vConfig]').click()

    at('#vLabProfile').select_option(other)
    expect(items).to_be_empty()
    expect(at('#vPendingMerge')).to_be_visible()
    at('#vKeepMerge').click()
    expect(at('#vLabProfile')).to_have_value(profile)
    editor.fill(cases['affinity/7']['change']+' ')
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(items).to_contain_text('Appliance outcome unknown')
    for control in (title, summary, action):
        expect(control).to_have_count(0)
    expect(at('#vSend')).to_be_disabled()
    assert not errors, errors
    page.close()
    print(width, profile, '101 exact mappings, six alternative checks and stale controls passed', flush=True)


if __name__ == '__main__':
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as pw:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = pw.chromium.launch(executable_path=os.environ['BROWSER'])
            for width in (320, 1280):
                exercise(browser, f'http://127.0.0.1:{server.server_port}', width)
            browser.close()
        finally:
            server.shutdown()
