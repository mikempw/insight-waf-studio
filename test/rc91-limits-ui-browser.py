"""Exercise the configured connection-handling examples and local trace in Chrome."""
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

    # A contradictory response must not turn into live admission evidence.
    page.add_init_script("""window.Worker=class extends Worker {
        postMessage(message) {
            if(message.flow && window.limitFault){
                const fault=window.limitFault,deliver=this.onmessage;
                window.limitFault=null;
                this.onmessage=event=>{
                    const fields=event.data.flow.after.limits;
                    if(fault==='traffic')fields.traffic_verified=true;
                    if(fault==='negative')fields.queue_time_limit=-1;
                    if(fault==='virtual')fields.virtual_connection_limit=4294967296;
                    if(fault==='retries')fields.reselect_tries=65536;
                    if(fault==='immediate')fields.service_down_immediate_action='reselect';
                    deliver(event);
                };
            }
            super.postMessage(message);
        }
    };""")
    page.route('**/*',local_only)
    page.goto(origin)
    at = page.locator
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    editor, config, items = at('#vMerge'), at('[data-v=vConfig]'), at('#vItems')
    focus, profile = at('#vHealthFocus'), at('#vHealthProfile')
    group, choice = at('#vHealthGroup'), at('#vHealthCase')
    builder, generate = at('#vHealthBuilder'), at('#vHealthGenerate')
    diagram, review = at('#vHealthMap'), at('#vHealthReview')
    after, limits = at('#vFlowAfter'), at('#vFlowAfter .flowLimits')
    p = 0 if width == 1280 else 1
    modules = ['asm,ltm','apm,ltm'][p]
    at('#vFormat').select_option('merge')
    at('#vHealthBuilder > summary').click()
    expect(focus).to_have_value('rules')
    expect(choice).to_have_value('builtin-standard')
    profile.select_option(modules)
    focus.select_option('limits')
    expect(choice).to_have_value('queue-standard')
    expect(profile).to_have_value(modules)
    expect(generate).to_have_text('Verify pool offline')
    builder.get_by_text('Preview configuration',exact=True).click()
    rows = page.evaluate("async () => (await import('./rc91-limits-examples.mjs')).limitsExamples()")
    texts = {r['id']:r['text'] for r in rows}
    rendered = builder.evaluate("""el=>{
        const group=el.querySelector('#vHealthGroup'),choice=el.querySelector('#vHealthCase'),list=[];
        const reset=el.querySelector('#vHealthStandard'),preview=el.querySelector('#vHealthPreview');
        for(const family of group.options){
            group.value=family.value;
            group.dispatchEvent(new Event('change'));
            for(const name of Array.from(choice.options,option=>option.value)){
                choice.value=name;
                choice.dispatchEvent(new Event('change'));
                const snapshot=[name,preview.textContent,el.querySelector('#vHealthMap').innerText,
                  el.scrollWidth<=el.clientWidth+1];
                if(!reset.hidden){
                    reset.click();
                    snapshot.push(preview.textContent);
                }else snapshot.push(null);
                list.push(snapshot);
            }
        }
        return list;
    }""")
    assert len(rendered)==len(texts)==97 and {r[0] for r in rendered}==set(texts)
    labels={'queue-on-connection-limit':'Queue on limit','queue-depth-limit':'Depth limit',
            'queue-time-limit':'Time limit','slow-ramp-time':'Slow ramp','reselect-tries':'Reselection attempts',
            'service-down-action':'Pool action','service-down-immediate-action':'Virtual server immediate action'}
    alternatives = {}
    for name,text,info,fits,alternative in rendered:
        assert text==texts[name] and fits,(name,width)
        assert 'configuration validation only' in info and 'not tested under load' in info
        assert 'undefined' not in info and 'Monitor · /Common/http' in info
        assert 'Connection limit per member · '+('Not explicit' if name=='queue-none' else '20') in info
        for key,label in labels.items():
            if ' '+key+' ' in text:
                value=text.split(' '+key+' ')[1].split(' ')[0]
                assert label+' · '+value in info,(name,label,value)
        if name in ('queue-toggle','queue-none','queue-depth-only','queue-time-only'):
            assert 'Not explicit' in info
        if name.endswith('-standard'):
            assert alternative is None
        else:
            assert alternative!=text and alternative in texts.values(),name
            alternatives[name]=alternative
    assert len(alternatives)==94
    expect(editor).to_have_value('')
    expect(items).to_be_empty()
    print(width,'passed 97 pool previews and 94 alternatives',flush=True)

    def pending():
        expect(items).to_be_empty()
        expect(at('#vPendingMerge')).to_be_visible()
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vSaveUndo')).to_be_disabled()

    def verdict():
        return [at('#'+key).inner_text() for key in ('vTx','vState','vBack','vRisk')]+[
            at('#vSend').is_disabled(),at('#vSaveUndo').is_disabled(),at('#vDownloadConf').is_disabled()]

    def shown(name):
        expect(review).to_be_visible()
        expect(review).to_contain_text('Configured connection handling')
        expect(editor).to_have_value(texts[name])
        assert review.locator('section').text_content()==diagram.text_content()
        assert review.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
        expect(at('#vSend')).to_be_disabled()

    def trace():
        at('#vFlow > summary').click()
        expect(at('#vFlowSource')).to_have_value('192.0.2.8')
        expect(at('#vFlowDestination')).to_have_value('198.51.100.95')
        expect(at('#vFlowPort')).to_have_value('80')
        at('#vFlowRun').click()
        expect(after).to_be_visible()
        assert at('#vFlow').evaluate('el=>el.scrollWidth<=el.clientWidth+1')

    group.select_option('ramp')
    choice.select_option('ramp-retry-65536')
    expect(diagram.locator('.siteWarning')).to_be_visible()
    at('#vHealthStandard').click()
    expect(choice).to_have_value('ramp-standard')
    pending()
    generate.click()
    shown('ramp-standard')
    config.click()
    choice.select_option('ramp-disabled')
    focus.select_option('settings')
    expect(choice).to_have_value('http-standard')
    group.select_option('tcp')
    choice.select_option('tcp-manual')
    focus.select_option('rules')
    expect(choice).to_have_value('builtin-standard')
    pending()
    replace_draft(page,generate,False)
    expect(editor).to_have_value(texts['ramp-standard'])
    focus.select_option('settings')
    expect(choice).to_have_value('tcp-manual')
    focus.select_option('limits')
    expect(choice).to_have_value('ramp-disabled')
    expect(profile).to_have_value(modules)
    replace_draft(page,generate,True)
    shown('ramp-disabled')
    config.click()
    editor.fill(texts['ramp-disabled'].replace('connection-limit 20','connection-limit 21'))
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(review).to_have_count(0)
    expect(items).not_to_contain_text('Accepted by the lab VE')
    at('#vFlow > summary').click()
    expect(at('#vFlowDestination')).to_have_value('198.51.100.91')
    assert not errors,errors

    record=json.loads(Path(__file__).with_name('rc91-ve-matrix-limits.json').read_bytes())
    assert record['validationOnly'] and record['unchanged'] and not record['rollbackVerified']
    hashes=[hashlib.sha256(row['text'].encode()).hexdigest() for row in rows]
    assert record['inputs']==hashlib.sha256(json.dumps(hashes,separators=(',',':')).encode()).hexdigest()
    assert record['profiles'][p]['modules']==modules
    outcomes={'ACCEPTED':'Accepted by the lab VE','MCPD_REJECTED':'Rejected by MCPD',
              'INPUT_REJECTED':'Input rejected','SYNTAX_REJECTED':'Syntax rejected'}
    trace_fields={**labels,'queue-depth-limit':'Queue depth','queue-time-limit':'Queue time',
                  'service-down-immediate-action':'Virtual server action'}
    accepted=corrections=0
    for row,obs in zip(rows,record['reports'][p],strict=True):
        name=row['id']
        config.click()
        if row['group']!=group.input_value():
            group.select_option(row['group'])
        choice.select_option(name)
        pending()
        replace_draft(page,generate,True)
        shown(name)
        expect(items).to_contain_text(outcomes[obs[1]])
        expect(items).to_contain_text('No live check or deployment approval')
        prior=verdict()
        if obs[1]=='ACCEPTED':
            accepted+=1
            trace()
            expect(limits).to_contain_text('Connection limits and recovery')
            expect(limits).to_contain_text('No live counters')
            expect(limits).not_to_contain_text('Virtual server limit ·')
            values=limits.locator('p').all_text_contents()
            for field,label in trace_fields.items():
                if ' '+field+' ' in row['text']:
                    expected=row['text'].split(' '+field+' ')[1].split(' ')[0]
                    assert label+' · '+expected in values,(name,label,expected,values)
                else:
                    assert not any(v.startswith(label+' · ') for v in values),(name,label,values)
            for member in ('a','b','c'):
                entry='/Common/health91_'+member+':8080 · Member limit 20 · Node limit not set'
                assert (entry in values)==(name!='queue-none'),(name,entry,values)
            expect(after).to_contain_text('/Common/health91_a:8080')
            if name=='queue-standard':
                for fault in ('traffic','negative','virtual','retries','immediate'):
                    page.evaluate('key=>window.limitFault=key',fault)
                    at('#vFlowRun').click()
                    expect(at('#vFlowStatus')).to_contain_text('Could not confirm this request')
                    expect(at('#vFlowResult')).to_be_empty()
                    expect(at('#vSend')).to_be_disabled()
        else:
            expect(at('#vState')).to_have_text('Change blocked')
            expect(at('#vSaveUndo')).to_be_disabled()
            if obs[1]=='MCPD_REJECTED':
                expect(items).to_contain_text(obs[2])
            expect(items).to_contain_text('Configuration acceptance alone cannot verify rollback or traffic behavior')
            if name=='queue-none':
                expect(items).to_contain_text('0107006b')
                expect(items).to_contain_text('one positive member or node limit')
                expect(items).to_contain_text('virtual server limit alone was insufficient')
                expect(items).to_contain_text('Node limits have separate scope')
            items.get_by_text('Compare a lab alternative',exact=True).click()
            assert items.locator('details pre').text_content()==alternatives[name],name
            action=items.get_by_role('button',name='Check alternative offline')
            if not corrections:
                editor.evaluate("e=>e.value+=' '")
                action.click()
                expect(items).to_contain_text('The review changed')
                editor.evaluate('e=>e.value=e.value.slice(0,-1)')
            action.click()
            expect(items).to_contain_text('The original proposal is unchanged.')
            expect(editor).to_have_value(texts[name])
            if not corrections:
                trace()
                expect(after).to_contain_text('The lab VE rejected this exact proposal')
                expect(limits).to_have_count(0)
            corrections+=1
        assert verdict()==prior,name
    assert (accepted,corrections)==(67,30) and not errors,errors
    # These additional listener, node and member controls have no selector. A pasted
    # declaration must compare against its own receipt and retain the original draft.
    ceilings=page.evaluate("""async () => Object.fromEntries((await import('./rc91-ceilings-examples.mjs'))
        .ceilingsExamples().map(r=>[r.id,r.text]))""")
    for case in ('first','first-node','inherited','listener','none','zero','node-zero','empty'):
        text=ceilings['enabled-'+case]
        config.click()
        editor.fill(text)
        expect(items).to_be_empty()
        at('#vRun').click()
        expect(at('#vReview')).to_be_visible()
        expect(review).to_have_count(0)
        expect(at('#vSend')).to_be_disabled()
        compare=items.get_by_text('Compare a lab alternative',exact=True)
        if case in ('first','first-node','inherited'):
            expect(items).to_contain_text('Accepted by the lab VE')
            expect(compare).to_have_count(0)
            continue
        expect(items).to_contain_text('0107006b')
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vSaveUndo')).to_be_disabled()
        before=verdict()
        compare.click()
        expect(items).to_contain_text('positive connection limit on a member or its node')
        alt=items.locator('details pre').text_content()
        assert alt==ceilings['disabled-'+case]==text.replace('queue-on-connection-limit enabled',
                                                             'queue-on-connection-limit disabled')
        items.get_by_role('button',name='Check alternative offline').click()
        expect(items).to_contain_text('The original proposal is unchanged.')
        expect(editor).to_have_value(text)
        assert before==verdict(),case
    assert not errors,errors
    page.close()
    print(width,'passed',accepted,'accepted pool traces,',corrections,'comparisons and 8 pasted controls',flush=True)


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
