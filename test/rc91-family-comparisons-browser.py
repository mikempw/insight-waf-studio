"""Pasted two- and three-family refusals compare independent declarations offline."""
import os
from http.server import ThreadingHTTPServer
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

TEST = Path(__file__).resolve().parent
Assets = run_path(str(TEST / 'rc88-generator-browser.py'))['Assets']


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

    # Derive the mapping independently from both builders. Some identical
    # pasted controls came from different selectors with distinct targets.
    examples = page.evaluate("""async ([profile,other])=>{
        const {buildPair}=await import('./rc91-pair-builder.mjs');
        const {pairs}=await import('./rc91-pair-templates.mjs');
        const {buildTriple,tripleOptions}=await import('./rc91-triple-builder.mjs');
        const {serviceComparison,familyComparisons}=await import('./rc91-service-comparison.mjs');
        const {matrixLookup}=await import('./rc88-full-lookup.mjs');
        const {modeledBaseline}=await import('./merge-generator.mjs');
        const digest=async text=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',
            new TextEncoder().encode(text))),v=>v.toString(16).padStart(2,'0')).join('');
        const base=modeledBaseline(profile);
        const scope={modules:profile,baselineSha256:await digest(base),version:'17.5.1.6',build:'0.0.25'};
        const byText=new Map(),samples={};
        function add(id,original,target){
            const {proposal,correction}=original;
            if(!correction||target.proposal!==correction.proposal||proposal===target.proposal)
                throw Error('Unexpected template '+id);
            if(!byText.has(proposal))byText.set(proposal,new Map());
            byText.get(proposal).set(target.proposal,{id,kind:correction.kind});
        }
        for(const [key] of pairs){
            const [first,second]=key.split('+'),args={profile,first,second};
            add(key,buildPair({...args,variant:'controls'}),buildPair(args));
        }
        for(const {index} of tripleOptions()){
            add('#'+index,buildTriple({profile,index,variant:'control'}),buildTriple({profile,index}));
        }
        const selected=['ltm+asm','ltm+apm','asm+sys','#1','#2','#8','#280','asm+pem','#246'];
        let single=0,ambiguous=0;
        async function verify([text,targets]){
            const source=matrixLookup({...scope,proposalSha256:await digest(text)});
            if(!source?.exact||source.strict!=='FAIL'||source.eligible||
               !['MCPD_REJECTED','SYNTAX_REJECTED'].includes(source.native))
                throw Error('Missing recorded refusal '+targets.values().next().value.id);
            const one=await serviceComparison(base,text,profile);
            let matches;
            if(targets.size===2){
                if(one!==null)throw Error('Unexpected default choice');
                matches=await familyComparisons(base,text,profile);
                if(!Object.isFrozen(matches)||matches.length!==2)throw Error('Ambiguous control lost a target');
                ambiguous++;
            }else{
                matches=[one];
                single++;
            }
            for(const [target,{id,kind}] of targets){
                const match=matches.find(m=>m?.text===target);
                const sha256=await digest(target);
                const record=matrixLookup({...scope,proposalSha256:sha256});
                if(!record?.exact||record.native!=='ACCEPTED'||record.eligible||!match||!match.advice||
                    match.sha256!==sha256||match.strict!==record.strict||!['REVIEW','PASS'].includes(record.strict)||
                    !Object.isFrozen(match)||match.family!==true||match.kind!==kind||match.nativeVerified!==false||
                    match.eligible!==false||match.rollbackVerified!==false||match.deploymentEnabled!==false)
                    throw Error('Incorrect comparison '+id+' on '+profile);
                if(selected.includes(id))samples[id]={text,target,kind,strict:match.strict,
                    advice:match.advice,code:source.codes[0]||null};
            }
        }
        const entries=Array.from(byText);
        for(let i=0;i<entries.length;i+=16)await Promise.all(entries.slice(i,i+16).map(verify));
        if(single!==963||ambiguous!==3)throw Error('Unexpected mappings '+single+'/'+ambiguous);
        for(const id of ['ltm+asm','asm+pem','#280']){
            const {text}=samples[id];
            for(const args of [[base,text+' ',profile],[base,text,other],[base+' ',text,profile]]){
                if(await serviceComparison(...args)||(await familyComparisons(...args)).length)
                    throw Error('Unbound comparison '+id);
            }
        }
        return samples;
    }""", [profile, other])
    assert examples['#8']['strict'] == ('PASS' if profile == 'asm,ltm' else 'REVIEW')
    assert examples['ltm+apm']['strict'] == ('REVIEW' if profile == 'asm,ltm' else 'PASS')
    assert examples['asm+pem']['text'] == examples['#246']['text']
    assert examples['asm+pem']['target'] != examples['#246']['target']
    editor, items = at('#vMerge'), at('#vItems')
    standard = 'Compare a lab alternative'
    removed = 'Compare without the extra TLS profile'
    retained = 'Compare with the TLS profile retained'

    def summary(label):
        return items.get_by_text(label, exact=True)

    def blocked(sample):
        expect(at('#vLabProfile')).to_have_value(profile)
        expect(editor).to_have_value(sample['text'])
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vTx')).to_have_text('FAIL')
        expect(at('#vBack')).to_have_text('Blocked')
        expect(at('#vRisk')).to_have_text('BLOCK')
        expect(at('#vScript')).to_be_empty()
        code = sample['code']
        expect(items).to_contain_text('Rejected by MCPD ('+code+')' if code else 'Syntax rejected')
        for control in ('#vSaveUndo', '#vDownloadConf', '#vSend'):
            expect(at(control)).to_be_disabled()

    def verify(sample):
        editor.fill(sample['text'])
        expect(items).to_be_empty()
        at('#vRun').click()
        expect(at('#vReview')).to_be_visible()
        blocked(sample)

    def compare(sample, label, stale=False):
        header = summary(label)
        expect(header).to_have_count(1)
        header.click()
        panel = header.locator('..')
        assert panel.locator('pre').text_content() == sample['target']
        expect(items).to_contain_text(sample['advice'])
        if sample['kind'] == 'remove':
            assert sample['target']+'ltm profile client-ssl /Common/rc91_ssl { defaults-from /Common/rc91_missing }\n' == sample['text']
        action = panel.get_by_role('button', name='Check alternative offline', exact=True)
        result = panel.locator('p').last
        if stale:
            editor.evaluate("e=>e.value+=' '")
            action.click()
            expect(result).to_contain_text('The review changed')
            expect(result).not_to_contain_text('Alternative only')
            editor.evaluate('e=>e.value=e.value.slice(0,-1)')
        action.click()
        expect(result).to_contain_text('Alternative only · Accepted by the lab VE')
        expect(result).to_contain_text('with '+profile.upper())
        expect(result).to_contain_text('No live check or deployment approval.')
        expect(result).to_contain_text('The inverse restored the modeled baseline.' if sample['strict'] == 'PASS'
                                       else 'Rollback still needs verification.')
        expect(result).to_contain_text('The original proposal is unchanged.')
        assert panel.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
        blocked(sample)

    for key in ('ltm+asm', 'ltm+apm', 'asm+sys', '#1', '#2', '#8', '#280'):
        sample = examples[key]
        verify(sample)
        compare(sample, standard, stale=key == 'ltm+asm')
        if key in ('ltm+apm', '#2'):
            assert sample['kind'] == 'example'
            expect(items).to_contain_text('Different configuration example')
            expect(items).to_contain_text('omits LDAP' if key == 'ltm+apm' else 'empty group')
        if sample['kind'] == 'remove':
            expect(items).to_contain_text('Remove the extra declaration')
        at('[data-v=vConfig]').click()

    verify(examples['asm+pem'])
    expect(items).to_contain_text('Two lab examples match this draft')
    expect(summary(standard)).to_have_count(0)
    for label in (removed, retained):
        expect(summary(label)).to_be_visible()
        assert not summary(label).locator('..').evaluate('el=>el.open')
    compare(examples['asm+pem'], removed)
    assert not summary(retained).locator('..').evaluate('el=>el.open')
    compare(examples['#246'], retained)
    at('[data-v=vConfig]').click()
    at('#vLabProfile').select_option(other)
    expect(items).to_be_empty()
    expect(at('#vPendingMerge')).to_be_visible()
    at('#vKeepMerge').click()
    expect(at('#vLabProfile')).to_have_value(profile)
    editor.fill(examples['asm+pem']['text']+' ')
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(items).to_contain_text('Appliance outcome unknown')
    for label in (standard, removed, retained):
        expect(summary(label)).to_have_count(0)
    expect(at('#vSend')).to_be_disabled()
    assert not errors, errors
    page.close()
    print(width, profile, '963 single controls, three ambiguous controls, nine comparisons and stale guards passed', flush=True)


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
