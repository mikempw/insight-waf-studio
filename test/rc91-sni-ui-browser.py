"""Check the TLS profile walkthrough against local, recorded VE outcomes only."""
import hashlib
from http.server import ThreadingHTTPServer
import json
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

    # Inconsistent fields on real worker messages must never imply a TLS result.
    page.add_init_script("""window.Worker=class extends Worker {
        postMessage(message) {
            if(message.flow && window.sniFault){
                const fault=window.sniFault,deliver=this.onmessage;
                window.sniFault=null;
                this.onmessage=event=>{
                    const flow=event.data.flow, info=flow.after.sni;
                    if(fault==='sni')flow.request.sni='api.example.invalid';
                    if(fault==='match')info.client_name_match='/Common/wrong';
                    if(fault==='default')info.client_default='/Common/wrong';
                    if(fault==='verified')info.tls_verified=true;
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
    builder, generate, preview = at('#vSniBuilder'), at('#vSniGenerate'), at('#vSniPreview')
    profile, group, choice = at('#vSniProfile'), at('#vSniGroup'), at('#vSniCase')
    diagram, review = at('#vSniMap'), at('#vSniReview')
    alternate=at('#vSniAlternative')
    p = 0 if width == 1280 else 1
    modules = ['asm,ltm','apm,ltm'][p]
    at('#vFormat').select_option('merge')
    at('#vSniBuilder > summary').click()
    expect(choice).to_have_value('client-standard')
    expect(profile).to_have_value('asm,ltm')
    for field,label in [(profile,'Modeled profile'),(group,'Vary TLS profiles on'),(choice,'Profile configuration')]:
        expect(field).to_have_accessible_name(label)
    profile.select_option(modules)
    builder.get_by_text('Preview configuration',exact=True).click()
    suites = page.evaluate("""async () => {
        const main=await import('./rc91-sni-examples.mjs'),stack=await import('./rc91-tlsstack-examples.mjs');
        return {sni:main.sniExamples(),tlsstack:stack.tlsstackExamples(),tlsfix:stack.tlsfixExamples()};
    }""")
    rows = [row for suite in suites.values() for row in suite]
    texts = {r['id']:r['text'] for r in rows}
    rendered = builder.evaluate("""el=>{
        const group=el.querySelector('#vSniGroup'),choice=el.querySelector('#vSniCase'),list=[];
        const reset=el.querySelector('#vSniAlternative'),preview=el.querySelector('#vSniPreview');
        for(const family of group.options){
            group.value=family.value;
            group.dispatchEvent(new Event('change'));
            for(const id of Array.from(choice.options,option=>option.value)){
                choice.value=id;
                choice.dispatchEvent(new Event('change'));
                const snapshot=[id,preview.textContent,el.querySelector('#vSniMap').innerText,
                  el.scrollWidth<=el.clientWidth+1];
                if(!reset.hidden){
                    reset.click();
                    snapshot.push(preview.textContent);
                    if(group.value!==family.value){
                        group.value=family.value;
                        group.dispatchEvent(new Event('change'));
                    }
                }else snapshot.push(null);
                list.push(snapshot);
            }
        }
        return list;
    }""")
    assert len(rendered)==len(texts)==192 and {r[0] for r in rendered}==set(texts)
    alternatives = {}
    for name,text,info,fits,alternative in rendered:
        assert text==texts[name] and fits,(name,width)
        assert 'cannot prove a TLS handshake' in info and 'undefined' not in info
        stack='/Common/tls91_vip ' in text
        suffix='181' if stack else '184'
        assert '198.51.100.'+suffix+':443' in info
        if name.endswith('-pool'):
            assert 'Missing pool' in info and '192.0.2.181:8443' not in info
        else:
            assert '192.0.2.'+suffix+':8443' in info
        assert ('Ambiguous · Context' in info)==name.endswith('-collision')
        assert ('APM policy ·' in info)==('apm profile access ' in text)
        assert ('WAF policy ·' in info)==('asm policy ' in text)
        for source in ('modern','standard'):
            assert (source.title()+' logout · Deny ending only' in info)==('source '+source+' type logout' in text)
        assert ('Compare the standard logout setup' in info)==('source modern type logout' in text)
        assert ('Missing · Context' in info)==name.endswith('-missing')
        assert ('Detached' in info)==name.endswith('-detached')
        assert ('No server TLS profile' in info)==name.startswith('client-')
        assert ('Server · sni91_server_a' in info)==(not stack and not name.startswith('client-'))
        assert ('Client · sni91_client_a' in info)==(not stack and not name.startswith('server-'))
        if name.endswith('-standard'):
            for value in ('shop.example.invalid','api.example.invalid','SNI default · true','SNI default · false'):
                assert value in info,(value,name)
        if alternative:
            assert alternative!=text and alternative in texts.values(),name
            alternatives[name]=alternative
    expect(editor).to_have_value('')
    expect(items).to_be_empty()
    print(width,'passed 192 TLS profile previews',flush=True)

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
        expect(editor).to_have_value(texts[name])
        assert review.locator('section').text_content()==diagram.text_content()
        assert review.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
        expect(at('#vSend')).to_be_disabled()

    group.select_option('client')
    choice.select_option('client-standard')
    pending()
    generate.click()
    shown('client-standard')
    config.click()
    choice.select_option('client-missing')
    group.select_option('bridge')
    expect(choice).to_have_value('bridge-missing')
    pending()
    expect(preview).to_have_text(texts['bridge-missing'])
    if 'bridge-missing' in alternatives:
        alternate.click()
        expect(editor).to_have_value(texts['client-standard'])
        expect(preview).to_have_text(alternatives['bridge-missing'])
        expect(builder.get_by_role('status')).to_contain_text('Only the preview changed')
        pending()
        choice.select_option('bridge-missing')
    replace_draft(page,generate,False)
    expect(editor).to_have_value(texts['client-standard'])
    pending()
    choice.select_option('bridge-standard')
    expect(profile).to_have_value(modules)
    replace_draft(page,generate,True)
    shown('bridge-standard')
    config.click()
    editor.fill(texts['bridge-standard'].replace('api.example.invalid','custom.example.invalid'))
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(review).to_have_count(0)
    expect(items).not_to_contain_text('Accepted by the lab VE')
    at('#vFlow > summary').click()
    expect(at('#vFlowDestination')).to_have_value('198.51.100.91')
    assert not errors, errors

    observations={}
    for suite,examples in suites.items():
        record=json.loads(Path(__file__).with_name('rc91-ve-matrix-'+suite+'.json').read_bytes())
        hashes=[hashlib.sha256(row['text'].encode()).hexdigest() for row in examples]
        assert record['inputs']==hashlib.sha256(json.dumps(hashes,separators=(',',':')).encode()).hexdigest()
        assert record['validationOnly'] and record['unchanged'] and not record['rollbackVerified']
        assert record['profiles'][p]['modules']==modules
        observations.update({row['id']:obs for row,obs in zip(examples,record['reports'][p],strict=True)})

    sni,hostname=at('#vFlowSni'),at('#vFlowHostname')
    after,card=at('#vFlowAfter'),at('#vFlowAfter .flowSni')
    status,result,run=at('#vFlowStatus'),at('#vFlowResult'),at('#vFlowRun')
    expect(sni).to_have_value('')

    def trace(name):
        at('#vFlow > summary').click()
        expect(at('#vFlowSource')).to_have_value('192.0.2.8')
        expect(at('#vFlowDestination')).to_have_value(
            '198.51.100.181' if '/Common/tls91_vip ' in texts[name] else '198.51.100.184')
        expect(at('#vFlowPort')).to_have_value('443')
        expect(sni).to_have_accessible_name('TLS server name (SNI)')
        expect(sni).to_have_value('shop.example.invalid')
        expect(hostname).to_have_value('shop.example.invalid')
        run.click()
        expect(after).to_be_visible()
        assert at('#vFlow').evaluate('el=>el.scrollWidth<=el.clientWidth+1'),(name,width)

    def check_name_change():
        expect(card).to_contain_text('Literal name match · /Common/sni91_client_a')
        sni.fill('API.example.invalid')
        expect(result).to_be_empty()
        expect(hostname).to_have_value('shop.example.invalid')
        run.click()
        expect(card).to_contain_text('Literal name match · /Common/sni91_client_b')
        hostname.fill('api.example.invalid')
        sni.fill('unrelated.example.invalid')
        expect(result).to_be_empty()
        run.click()
        expect(card).to_contain_text('Requested name · unrelated.example.invalid')
        expect(card).not_to_contain_text('Literal name match')
        sni.fill('')
        run.click()
        expect(card).to_contain_text('No TLS server name supplied')
        expect(card).not_to_contain_text('Literal name match')
        for invalid in ('192.0.2.22','*.example.invalid','https://host.invalid','shop.example.invalid:443'):
            sni.fill(invalid)
            run.click()
            expect(status).to_contain_text('DNS name')
            expect(result).to_be_empty()
        at('#vFlowProtocol').select_option('udp')
        expect(sni).to_be_disabled()
        at('#vFlowProtocol').select_option('tcp')
        sni.fill('shop.example.invalid')
        for fault in ('sni','match','default','verified'):
            page.evaluate('value=>window.sniFault=value',fault)
            run.click()
            expect(status).to_contain_text('Could not confirm this request')
            expect(result).to_be_empty()

    accepted=refused=0
    outcomes={'ACCEPTED':'Accepted by the lab VE','MCPD_REJECTED':'Rejected by MCPD',
              'INPUT_REJECTED':'Input rejected','SYNTAX_REJECTED':'Syntax rejected'}
    for row in rows:
        name=row['id']
        obs=observations[name]
        config.click()
        if row['group']!=group.input_value():
            group.select_option(row['group'])
        choice.select_option(name)
        pending()
        replace_draft(page,generate,True)
        shown(name)
        expect(items).to_contain_text(outcomes[obs[1]])
        expect(items).to_contain_text('No live check or deployment approval')
        before=verdict()
        if obs[1]=='ACCEPTED':
            accepted+=1
            if name.startswith('classic-'):
                expect(at('#vState')).to_have_text('Change blocked')
                expect(at('#vSaveUndo')).to_be_disabled()
                if modules == 'apm,ltm':
                    expect(at('#vTx')).to_have_text('PASS')
                    expect(at('#vBack')).to_have_text('Verified')
                    expect(at('#vRisk')).to_have_text('BLOCK')
                    expect(items).to_contain_text('The only configured access ending is Deny')
                else:
                    expect(at('#vTx')).to_have_text('REVIEW')
                    expect(at('#vBack')).to_have_text('Blocked')
            if name.startswith('waf-'):
                if modules == 'asm,ltm':
                    expect(at('#vReverse')).to_contain_text('restored the modeled configuration')
                    expect(at('#vScript')).to_contain_text('delete asm policy /Common/tls91_guard')
                    expect(at('#vRisk')).to_have_text('REVIEW')
                else:
                    expect(at('#vReverse')).to_contain_text('No verified reverse batch')
                    expect(at('#vSaveUndo')).to_be_disabled()
            trace(name)
            expect(card).to_contain_text('TLS profile names (SNI)')
            expect(card).to_contain_text('No handshake was performed.')
            expect(card).to_contain_text('Requested name · shop.example.invalid')
            if name=='client-standard':
                check_name_change()
            if name=='server-standard':
                expect(card).not_to_contain_text('Literal name match')
            if name=='bridge-standard':
                expect(card).to_contain_text('Client SSL')
                expect(card).to_contain_text('Server SSL')
            if name.endswith(('-same','-case','-wildcard','-duplicate','-collision')):
                expect(card).not_to_contain_text('Literal name match')
        else:
            expect(at('#vState')).to_have_text('Change blocked')
            expect(at('#vSaveUndo')).to_be_disabled()
            if obs[1]=='MCPD_REJECTED':
                expect(items).to_contain_text(obs[2])
            items.get_by_text('Compare a lab alternative',exact=True).click()
            assert items.locator('details pre').text_content()==alternatives[name],name
            action=items.get_by_role('button',name='Check alternative offline')
            if not refused:
                editor.evaluate("e=>e.value+=' '")
                action.click()
                expect(items).to_contain_text('The review changed')
                editor.evaluate('e=>e.value=e.value.slice(0,-1)')
            action.click()
            expect(items).to_contain_text('The original proposal is unchanged.')
            expect(editor).to_have_value(texts[name])
            if not refused:
                trace(name)
                expect(after).to_contain_text('The lab VE rejected this exact proposal')
                expect(card).to_have_count(0)
            refused+=1
        assert before==verdict(),name
    assert (accepted,refused)==(72,120) and not errors,errors
    page.close()
    print(width,'passed',accepted,'accepted SNI traces and',refused,'corrections',flush=True)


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
