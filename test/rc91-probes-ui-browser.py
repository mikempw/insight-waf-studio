"""Check monitor settings against recorded validations, using the local worker only."""
import hashlib
import json
from http.server import ThreadingHTTPServer
import os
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
        req = route.request
        if req.method == 'GET' and req.url.startswith(origin.rstrip('/') + '/') and '?' not in req.url:
            return route.continue_()
        errors.append('Unexpected request')
        route.abort()

    page.route('**/*', local_only)
    page.goto(origin)
    at = page.locator
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    editor, config, items = at('#vMerge'), at('[data-v=vConfig]'), at('#vItems')
    focus, profile = at('#vHealthFocus'), at('#vHealthProfile')
    group, choice = at('#vHealthGroup'), at('#vHealthCase')
    builder, generate = at('#vHealthBuilder'), at('#vHealthGenerate')
    preview, diagram, review = at('#vHealthPreview'), at('#vHealthMap'), at('#vHealthReview')
    after, checks = at('#vFlowAfter'), at('#vFlowAfter .flowHealth')
    p = 0 if width == 1280 else 1
    modules = ['asm,ltm','apm,ltm'][p]
    at('#vFormat').select_option('merge')
    at('#vHealthBuilder > summary').click()
    expect(focus).to_have_value('rules')
    expect(choice).to_have_value('builtin-standard')
    profile.select_option(modules)
    focus.select_option('settings')
    expect(choice).to_have_value('http-standard')
    expect(profile).to_have_value(modules)
    builder.get_by_text('Preview configuration', exact=True).click()
    rows = page.evaluate("async () => (await import('./rc91-probes-examples.mjs')).probesExamples()")
    texts = {row['id']:row['text'] for row in rows}
    rendered = builder.evaluate("""el=>{
        const group=el.querySelector('#vHealthGroup'), choice=el.querySelector('#vHealthCase'), list=[];
        for(const protocol of group.options){
            group.value=protocol.value;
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
    assert len(rendered)==len(texts)==108 and {r[0] for r in rendered}==set(texts)
    for name, text, info, fits, standard in rendered:
        protocol, key = name.split('-',1)
        assert fits and text==texts[name],(width,name)
        assert 'No probe ran' in info and 'undefined' not in info
        assert 'configuration validation only' in info
        assert protocol.upper()+' monitor · /Common/health91_probe' in info
        assert ('Server SSL profile attached' in info)==(protocol=='https')
        assert 'Member port · '+('8443' if protocol=='https' else '8080') in info
        assert standard==(key=='standard')
        if key in ('exchange','send','reverse-pattern','reverse-delay','child-reverse'):
            assert ('Send · "ping"' if protocol=='tcp' else 'Send · "GET /ready HTTP/1.0\\r\\n\\r\\n"') in info
        if key=='empty':
            assert 'Send · ""' in info
        if key.startswith('child'):
            assert 'Parent · /Common/health91_parent' in info and ' (parent)' in info
        if key=='child-interval':
            assert 'Interval · 20 s' in info and 'Timeout · 16 s (parent)' in info
        if key=='child-timeout':
            assert 'Timeout · 3 s' in info and 'Interval · 5 s (parent)' in info
        declaration=next(line for line in text.splitlines() if line.startswith('ltm monitor '+protocol+' /Common/health91_probe '))
        for field,label in [('destination','Destination'),('transparent','Transparent'),('reverse','Reverse'),
                            ('up-interval','Up interval'),('time-until-up','Time until up'),('manual-resume','Manual resume')]:
            if ' '+field+' ' in declaration:
                assert label+' · '+declaration.split(' '+field+' ')[1].split(' ')[0] in info,name
        if key in ('fixed','transparent-fixed'):
            assert 'Destination · 192.0.2.61:' in info
    # The preview must reproduce the exact alternative shown later in
    # review, with no edits, file import, worker request or device call.
    alternatives=builder.evaluate("""(el,rows)=>{
        const select=(part,value)=>{
            const control=el.querySelector('#vHealth'+part);
            control.value=value;
            control.dispatchEvent(new Event('change'));
        };
        const replies={};
        for(const {id,group,repair} of rows){
            if(!repair)continue;
            select('Group',group);
            select('Case',id);
            el.querySelector('#vHealthStandard').click();
            replies[id]=el.querySelector('#vHealthPreview').textContent;
        }
        select('Case','tcp-child-reverse');
        return replies;
    }""",rows)
    assert len(alternatives)==105
    for name,other in alternatives.items():
        assert other!=texts[name] and other in texts.values(),name
        assert 'ltm monitor '+name.split('-')[0]+' /Common/health91_probe ' in other
    expect(editor).to_have_value('')
    expect(items).to_be_empty()
    print(width,'passed 108 settings previews',flush=True)

    def pending():
        expect(items).to_be_empty()
        expect(at('#vPendingMerge')).to_be_visible()
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vSaveUndo')).to_be_disabled()

    def verdict():
        return [at('#'+key).inner_text() for key in ['vTx','vState','vBack','vRisk']]+[
            at('#vSend').is_disabled(),at('#vSaveUndo').is_disabled(),at('#vDownloadConf').is_disabled()]

    def shown(name):
        expect(review).to_be_visible()
        expect(editor).to_have_value(texts[name])
        assert review.locator('section').text_content()==diagram.text_content()
        assert review.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
        expect(at('#vSend')).to_be_disabled()

    group.select_option('http')
    expect(choice).to_have_value('http-child-reverse')
    choice.select_option('http-exchange')
    group.select_option('https')
    expect(choice).to_have_value('https-exchange')
    group.select_option('tcp')
    expect(choice).to_have_value('tcp-exchange')
    expect(diagram).to_contain_text('Send · "ping"')
    choice.select_option('tcp-bad-port')
    at('#vHealthStandard').click()
    expect(choice).to_have_value('tcp-port')
    expect(editor).to_have_value('')
    pending()
    generate.click()
    shown('tcp-port')
    config.click()
    focus.select_option('rules')
    expect(choice).to_have_value('builtin-standard')
    pending()
    replace_draft(page,generate,False)
    expect(editor).to_have_value(texts['tcp-port'])
    focus.select_option('settings')
    expect(profile).to_have_value(modules)
    expect(choice).to_have_value('tcp-port')
    group.select_option('http')
    choice.select_option('http-standard')
    replace_draft(page,generate,True)
    shown('http-standard')
    config.click()
    editor.fill(texts['http-standard'].replace('interval 5 timeout 16','interval 6 timeout 19'))
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(review).to_have_count(0)
    expect(items).not_to_contain_text('Accepted by the lab VE')
    at('#vFlow > summary').click()
    expect(at('#vFlowDestination')).to_have_value('198.51.100.91')
    assert not errors,errors

    record=json.loads(Path(__file__).with_name('rc91-ve-matrix-probes.json').read_bytes())
    assert record['validationOnly'] and record['unchanged'] and not record['rollbackVerified']
    hashes=[hashlib.sha256(r['text'].encode()).hexdigest() for r in rows]
    assert record['inputs']==hashlib.sha256(json.dumps(hashes,separators=(',',':')).encode()).hexdigest()
    assert record['profiles'][p]['modules']==modules
    accepted=corrections=warnings=0
    labels={'ACCEPTED':'Accepted by the lab VE','MCPD_REJECTED':'Rejected by MCPD','MONITOR_WARNING':'Monitor timing warning',
            'INPUT_REJECTED':'Input rejected','SYNTAX_REJECTED':'Syntax rejected'}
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
        expect(items).to_contain_text(labels[obs[1]])
        expect(items).to_contain_text('No live check or deployment approval')
        prior=verdict()
        if obs[1]=='ACCEPTED':
            if key in ('zero','timeout-zero'):
                expect(at('#vTx')).to_have_text('PASS')
                expect(at('#vBack')).to_have_text('Verified')
                expect(at('#vState')).to_have_text('Change blocked')
                expect(at('#vRisk')).to_have_text('BLOCK')
            accepted+=1
            at('#vFlow > summary').click()
            expect(at('#vFlowSource')).to_have_value('192.0.2.8')
            expect(at('#vFlowDestination')).to_have_value('198.51.100.95')
            expect(at('#vFlowPort')).to_have_value('80')
            at('#vFlowRun').click()
            expect(checks).to_be_visible()
            expect(checks).to_contain_text('No live health')
            expect(after).to_contain_text('/Common/health91_a:'+('8443' if row['group']=='https' else '8080'))
            if key in ('standard','fast','inherit','child'):
                expect(checks).to_contain_text('Required per member · 1 of 1')
                expect(checks).to_contain_text('Hypothetical loss of group 10')
                if key=='inherit':
                    expect(checks).not_to_contain_text('Check every')
                elif key=='fast':
                    expect(checks).to_contain_text('Check every 1 second · Timeout after 4 seconds')
                else:
                    timing='Check every 5 seconds · Timeout after 16 seconds'
                    name_and_source='/Common/health91_probe'+(' (inherited)' if key=='child' else '')
                    expect(checks).to_contain_text(name_and_source+' · '+timing)
            else:
                expect(checks).to_contain_text('Monitor rule unresolved')
                expect(checks).not_to_contain_text('Then eligible')
                expect(checks).not_to_contain_text('Check every')
        else:
            expect(at('#vState')).to_have_text('Change blocked')
            expect(at('#vSaveUndo')).to_be_disabled()
            if obs[1]=='MONITOR_WARNING':
                expect(items).to_contain_text('Monitor timing comparison')
                expect(items).not_to_contain_text('Rejected by MCPD')
                expect(items).not_to_contain_text('Accepted by the lab VE')
                expect(review.locator('.siteWarning')).to_be_visible()
                warnings+=1
            if obs[1]=='MCPD_REJECTED':
                expect(items).to_contain_text(obs[2])
            items.get_by_text('Compare a lab alternative',exact=True).click()
            alternative=items.locator('details pre').text_content()
            assert alternative==alternatives[name],name
            assert 'ltm monitor '+row['group']+' /Common/health91_probe ' in alternative
            action=items.get_by_role('button',name='Check alternative offline')
            if not corrections:
                editor.evaluate("e=>e.value+=' '")
                action.click()
                expect(items).to_contain_text('The review changed')
                editor.evaluate('e=>e.value=e.value.slice(0,-1)')
            action.click()
            expect(items).to_contain_text('The original proposal is unchanged.')
            expect(editor).to_have_value(texts[name])
            if key=='negative':
                at('#vFlow > summary').click()
                at('#vFlowRun').click()
                expect(after).to_contain_text('The lab VE rejected this exact proposal')
                expect(checks).to_have_count(0)
            elif obs[1]=='MONITOR_WARNING':
                at('#vFlow > summary').click()
                at('#vFlowRun').click()
                expect(checks).to_contain_text('Monitor rule unresolved')
                expect(checks).not_to_contain_text('Then eligible')
                expect(checks).not_to_contain_text('Check every')
            corrections+=1
        assert verdict()==prior,name
    assert (accepted,corrections,warnings)==(72,36,12) and not errors,errors
    page.close()
    print(width,'passed',accepted,'accepted traces and',corrections,'paired alternatives including',warnings,'warnings',flush=True)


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
