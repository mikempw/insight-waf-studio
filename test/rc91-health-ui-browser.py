"""Exercise pool health examples and the local WASM trace. No device or controller calls."""
import hashlib
import json
import os
from http.server import ThreadingHTTPServer
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

fixtures = run_path(str(Path(__file__).with_name('rc91-matrix-browser.py')))
Assets, replace_draft = fixtures['Assets'], fixtures['replace_draft']


def exercise(browser, origin, width):
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    page.set_default_timeout(8000)
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))

    def local_only(route):
        request = route.request
        if request.method == 'GET' and request.url.startswith(origin.rstrip('/') + '/') and '?' not in request.url:
            return route.continue_()
        errors.append('Unexpected request')
        route.abort()

    # Inject a single inconsistent field after a real WASM response.
    page.add_init_script("""window.Worker=class extends Worker {
        postMessage(request) {
            if(request.flow && window.healthFault){
                const done=this.onmessage, fault=window.healthFault;
                window.healthFault=null;
                this.onmessage=event=>{
                    const h=event.data.flow.after.health;
                    if(fault==='health')h.health_verified=true;
                    if(fault==='count')h.tolerated_failures++;
                    if(fault==='member')h.failover.active_members[0]='/Common/wrong:1234';
                    done(event);
                };
            }
            super.postMessage(request);
        }
    };""")
    page.route('**/*',local_only)
    page.goto(origin)
    at = page.locator
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    editor, config, items = at('#vMerge'), at('[data-v=vConfig]'), at('#vItems')
    group, choice = at('#vHealthGroup'), at('#vHealthCase')
    builder, generate = at('#vHealthBuilder'), at('#vHealthGenerate')
    diagram, review = at('#vHealthMap'), at('#vHealthReview')
    after, checks = at('#vFlowAfter'), at('#vFlowAfter .flowHealth')
    p = 0 if width == 1280 else 1
    profile = ['asm,ltm','apm,ltm'][p]
    at('#vFormat').select_option('merge')
    at('#vHealthBuilder > summary').click()
    expect(choice).to_have_value('builtin-standard')
    expect(at('#vHealthProfile')).to_have_value('asm,ltm')
    at('#vHealthProfile').select_option(profile)
    builder.get_by_text('Preview configuration', exact=True).click()
    rows = page.evaluate("async () => (await import('./rc91-health-examples.mjs')).healthExamples()")
    texts = {row['id']:row['text'] for row in rows}
    rendered = builder.evaluate("""el=>{
        const group=el.querySelector('#vHealthGroup'),choice=el.querySelector('#vHealthCase'),list=[];
        for(const family of group.options){
            group.value=family.value;
            group.dispatchEvent(new Event('change'));
            for(const option of choice.options){
                choice.value=option.value;
                choice.dispatchEvent(new Event('change'));
                list.push([choice.value,el.querySelector('#vHealthPreview').textContent,
                  el.querySelector('#vHealthMap').innerText,el.scrollWidth<=el.clientWidth+1,
                  el.querySelector('#vHealthStandard').hidden]);
            }
        }
        return list;
    }""")
    assert len(rendered)==len(texts)==91
    for name, text, info, fits, standard in rendered:
        assert fits and text==texts[name], (name,width)
        assert 'No probes are sent' in info and 'undefined' not in info
        assert 'Minimum active members · 1' in info
        assert ('Custom monitors' in info) == (not name.startswith('builtin-'))
        assert ('Member A · ' in info) == ('-member' in name)
        assert ('Node A · ' in info) == ('-node' in name)
        assert standard == name.endswith('-standard')
        if name in ['builtin-majority','builtin-all']:
            assert 'plain HTTP' in info
    print(width,'passed 91 pool monitor previews',flush=True)

    def pending():
        expect(at('#vPendingMerge')).to_be_visible()
        expect(items).to_be_empty()
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vSaveUndo')).to_be_disabled()

    def verdict():
        return [at('#'+key).inner_text() for key in ['vTx','vState','vBack','vRisk']]+[
            at('#vSend').is_disabled(),at('#vSaveUndo').is_disabled(),at('#vDownloadConf').is_disabled()]

    def shown(name):
        expect(at('#vReview')).to_be_visible()
        expect(review).to_be_visible()
        expect(editor).to_have_value(texts[name])
        assert review.locator('section').text_content()==diagram.text_content()
        assert review.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
        expect(at('#vSend')).to_be_disabled()

    def trace():
        prior=verdict()
        at('#vFlow > summary').click()
        expect(at('#vFlowSource')).to_have_value('192.0.2.8')
        expect(at('#vFlowDestination')).to_have_value('198.51.100.95')
        expect(at('#vFlowPort')).to_have_value('80')
        at('#vFlowRun').click()
        expect(after).to_be_visible()
        expect(at('#vFlowRun')).to_be_enabled()
        assert at('#vFlow').evaluate('el=>el.scrollWidth<=el.clientWidth+1')
        assert verdict()==prior

    group.select_option('builtin')
    expect(choice).to_have_value('builtin-standard')
    expect(builder).to_contain_text('No matching example')
    choice.select_option('builtin-member-missing')
    at('#vHealthStandard').click()
    expect(choice).to_have_value('builtin-member')
    choice.select_option('builtin-bare')
    at('#vHealthStandard').click()
    expect(choice).to_have_value('builtin-any')
    at('#vHealthStandard').click()
    expect(choice).to_have_value('builtin-standard')
    expect(editor).to_have_value('')
    pending()
    generate.click()
    shown('builtin-standard')
    config.click()
    choice.select_option('builtin-any')
    group.select_option('chain')
    expect(choice).to_have_value('chain-any')
    replace_draft(page,generate,False)
    expect(editor).to_have_value(texts['builtin-standard'])
    pending()
    at('#vRun').click()
    expect(at('#vReview')).to_be_hidden()
    replace_draft(page,generate,True)
    shown('chain-any')
    config.click()
    editor.fill(texts['chain-any'].replace('192.0.2.51','192.0.2.41'))
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(review).to_have_count(0)
    expect(items).not_to_contain_text('Accepted by the lab VE')
    at('#vFlow > summary').click()
    expect(at('#vFlowDestination')).to_have_value('198.51.100.91')
    config.click()
    editor.fill(texts['chain-any'])
    at('#vFile').set_input_files({'name':'local.conf','mimeType':'text/plain','buffer':
        b'#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname local.example.invalid }\n'})
    expect(at('#vBaseline')).to_contain_text('local.conf')
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(review).to_have_count(0)
    expect(items).not_to_contain_text('Recorded appliance result')
    assert not errors,errors

    record=json.loads(Path(__file__).with_name('rc91-ve-matrix-health.json').read_bytes())
    assert record['validationOnly'] and record['unchanged'] and not record['rollbackVerified']
    hashes=[hashlib.sha256(r['text'].encode()).hexdigest() for r in rows]
    assert record['inputs']==hashlib.sha256(json.dumps(hashes,separators=(',',':')).encode()).hexdigest()
    accepted=corrections=0
    for row,obs in zip(rows,record['reports'][p],strict=True):
        name=row['id']
        key=name.split('-',1)[1]
        config.click()
        if row['group']!=group.input_value():
            group.select_option(row['group'])
        choice.select_option(name)
        pending()
        replace_draft(page,generate,True)
        shown(name)
        if obs[1]=='ACCEPTED':
            accepted+=1
            expect(items).to_contain_text('Accepted by the lab VE')
            expect(items).to_contain_text('No live check or deployment approval')
            if key in ('short','mixed'):
                expect(at('#vTx')).to_have_text('PASS')
                expect(at('#vBack')).to_have_text('Verified')
                expect(at('#vRisk')).to_have_text('BLOCK')
                expect(at('#vState')).to_have_text('Change blocked')
                expect(items).to_contain_text('Use explicit /Common paths and distinct monitor names')
                expect(at('#vSaveUndo')).to_be_disabled()
                expect(at('#vDownloadConf')).to_be_disabled()
            trace()
            expect(checks).to_be_visible()
            expect(checks).to_contain_text('No live health')
            if key in ('none','omit'):
                expect(checks).to_contain_text('Pool checks disabled' if key=='none' else 'Pool monitor omitted')
                expect(checks).not_to_contain_text('Required per member')
            elif key in ('member','member-none','member-min','repeat','repeated-list','repeated-majority','short','mixed','default'):
                expect(checks).to_contain_text('Monitor rule unresolved')
                expect(checks).not_to_contain_text('Then eligible')
            else:
                req={'single':'1 of 1','one':'1 of 1','any':'1 of 2','majority':'2 of 3','all':'3 of 3'}.get(key,'2 of 2')
                expect(checks).to_contain_text('Required per member · '+req)
                expect(checks).to_contain_text('Checks that can fail per member · '+('1' if key in ('any','majority') else '0'))
                expect(checks).to_contain_text('Hypothetical loss of group 10')
                expect(checks).to_contain_text('Unavailable · /Common/health91_a:8080, /Common/health91_b:8080')
                expect(checks).to_contain_text('Then eligible · /Common/health91_c:8080')
                expect(after).to_contain_text('2 eligible if healthy')
                expect(after).to_contain_text('Standby')
            if name=='builtin-standard':
                prior=verdict()
                for fault in ('health','count','member'):
                    page.evaluate('key=>window.healthFault=key',fault)
                    at('#vFlowRun').click()
                    if fault=='member':
                        expect(checks).to_contain_text('Group outage unavailable')
                        expect(checks).not_to_contain_text('Then eligible')
                        expect(checks).not_to_contain_text('wrong:1234')
                    else:
                        expect(at('#vFlowStatus')).to_contain_text('Could not confirm')
                        expect(at('#vFlowResult')).to_be_empty()
                    assert verdict()==prior
            continue
        assert obs[1] in ('INPUT_REJECTED','SYNTAX_REJECTED','MCPD_REJECTED'), (name,obs)
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vSaveUndo')).to_be_disabled()
        if obs[1]=='MCPD_REJECTED':
            expect(items).to_contain_text(obs[2])
        prior=verdict()
        items.get_by_text('Compare a lab alternative',exact=True).click()
        direct={'bare':'any','conjunction':'any','either':'any','missing-list':'any',
                'zero':'any','negative':'any','excess':'every','member-missing':'member'}
        target=row['group']+'-'+direct[key] if key in direct else row['repair']
        assert items.locator('details pre').text_content()==texts[target],name
        action=items.get_by_role('button',name='Check alternative offline')
        if not corrections:
            editor.evaluate("e=>e.value+=' '")
            action.click()
            expect(items).to_contain_text('The review changed')
            editor.evaluate('e=>e.value=e.value.slice(0,-1)')
        action.click()
        expect(items).to_contain_text('The original proposal is unchanged.')
        expect(editor).to_have_value(texts[name])
        assert verdict()==prior
        if key=='missing':
            trace()
            expect(after).to_contain_text('The lab VE rejected this exact proposal')
            expect(checks).to_have_count(0)
        corrections+=1
    assert accepted and corrections and not errors,errors
    config.click()
    at('#vFormat').select_option('tmsh')
    at('#vEditBuilder > summary').click()
    at('#vEditMode').select_option('edit')
    panel=at('#vEditHealth')
    for case,change,final in [
            ('monitor-wrong','1 of 1 · /Common/tcp','/Common/https'),
            ('monitor-reverse','1 of 1 · /Common/tcp','/Common/http'),
            ('quorum-all-wrong','2 of 2 · /Common/http, /Common/tcp','/Common/tcp'),
            ('quorum-minimum-restore','1 of 2 · /Common/http, /Common/tcp','/Common/http')]:
        at('#vEditGroup').select_option(case.split('-')[0])
        at('#vEditCase').select_option(case)
        replace_draft(page,at('#vEditGenerate'),True)
        expect(panel).to_be_visible()
        expect(items).to_contain_text('No recorded VE result applies')
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vSend')).to_be_disabled()
        assert panel.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
        labels=panel.locator('li > span').all_inner_texts()
        assert labels==['1 of 1 · /Common/http',change,'1 of 1 · '+final],(case,labels)
        if case.endswith('wrong'):
            expect(panel).to_contain_text('did not restore the original HTTP monitor')
            expect(at('#vState')).to_have_text('Change blocked')
            expect(at('#vBack')).to_have_text('Blocked')
        else:
            expect(panel).not_to_contain_text('did not restore')
            expect(at('#vBack')).to_have_text('Model only')
        config.click()
    at('#vBatch').fill('modify ltm pool /Common/qa_origin monitor /Common/https')
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(panel).to_have_count(0)
    assert not errors,errors
    page.close()
    print(width,'passed',accepted,'accepted controls,',corrections,'comparisons and health traces',flush=True)


if __name__=='__main__':
    with ThreadingHTTPServer(('127.0.0.1',0),Assets) as server,sync_playwright() as pw:
        Thread(target=server.serve_forever,daemon=True).start()
        try:
            browser=pw.chromium.launch(executable_path=os.environ['BROWSER'])
            for size in (320,1280):
                exercise(browser,f'http://127.0.0.1:{server.server_port}/',size)
            browser.close()
        finally:
            server.shutdown()
