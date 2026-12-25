"""Exercise the offline HTTP/2 profile walk-through and exact recorded comparisons."""
import hashlib
from http.server import ThreadingHTTPServer
import json
import os
import re
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

fixtures=run_path(str(Path(__file__).with_name('rc91-matrix-browser.py')))
Assets, replace_draft=fixtures['Assets'], fixtures['replace_draft']


def exercise(browser,origin,width):
    page=browser.new_page(viewport={'width':width,'height':850},service_workers='block')
    page.set_default_timeout(8000)
    errors=[]
    page.on('pageerror',lambda e:errors.append(str(e)))

    def local_only(route):
        req=route.request
        if req.method=='GET' and req.url.startswith(origin.rstrip('/')+'/') and '?' not in req.url:
            return route.continue_()
        errors.append('Unexpected request')
        route.abort()

    # Inconsistent worker responses cannot turn declarations into protocol or traffic proof.
    page.add_init_script("""window.Worker=class extends Worker {
        postMessage(message){
            if(message.flow && window.httpFault){
                const key=window.httpFault,deliver=this.onmessage;
                window.httpFault=null;
                this.onmessage=event=>{
                    const stack=event.data.flow.after.http_stack;
                    if(key==='client')stack.client.http2='invalid';
                    else if(key==='server')stack.server.transport={};
                    else if(key==='router')stack.server.router='/Common/wrong';
                    else if(key==='unsupported')stack.http_mrf_routing=true;
                    else if(key==='omitted')stack.http_mrf_routing=false;
                    else if(key==='oneconnect')stack.client.oneconnect='/Common/oneconnect';
                    else if(key==='mismatch')stack.server.http=null;
                    else if(key==='http_mrf_routing')stack[key]='enabled';
                    else if(key==='client_renegotiation')stack[key]='maybe';
                    else stack[key]=true;
                    deliver(event);
                };
            }
            super.postMessage(message);
        }
    };""")
    page.route('**/*',local_only)
    page.goto(origin)
    at=page.locator
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    editor,config,items=at('#vMerge'),at('[data-v=vConfig]'),at('#vItems')
    builder,generate,preview=at('#vH2Builder'),at('#vH2Generate'),at('#vH2Preview')
    profile,group,choice=at('#vH2Profile'),at('#vH2Group'),at('#vH2Case')
    diagram,review=at('#vH2Map'),at('#vH2Review')
    alternate=at('#vH2Alternative')
    p=0 if width==1280 else 1
    modules=['asm,ltm','apm,ltm'][p]
    at('#vFormat').select_option('merge')
    at('#vH2Builder > summary').click()
    expect(choice).to_have_value('terminating-standard')
    expect(profile).to_have_value('asm,ltm')
    for field,label in [(profile,'Modeled profile'),(group,'TLS connections'),(choice,'HTTP configuration')]:
        expect(field).to_have_accessible_name(label)
    profile.select_option(modules)
    builder.get_by_text('Preview configuration',exact=True).click()
    suites=page.evaluate("""async () => ({
        h2:(await import('./rc91-h2-examples.mjs')).h2Examples(),
        h2router:(await import('./rc91-h2router-examples.mjs')).h2routerExamples()
    })""")
    rows=[row for suite in suites.values() for row in suite]
    texts={r['id']:r['text'] for r in rows}
    rendered=builder.evaluate("""el=>{
        const group=el.querySelector('#vH2Group'),choice=el.querySelector('#vH2Case'),list=[];
        const reset=el.querySelector('#vH2Alternative'),preview=el.querySelector('#vH2Preview');
        for(const family of group.options){
            group.value=family.value;
            group.dispatchEvent(new Event('change'));
            for(const id of Array.from(choice.options,option=>option.value)){
                choice.value=id;
                choice.dispatchEvent(new Event('change'));
                const snapshot=[id,preview.textContent,el.querySelector('#vH2Map').innerText,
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
    assert len(rendered)==len(texts) and {r[0] for r in rendered}==set(texts)
    alternatives={}
    for name,text,info,fits,alternative in rendered:
        assert text==texts[name] and fits,(name,width)
        assert 'undefined' not in info
        assert ('rejected the http-mrf-routing syntax' in info)==(' http-mrf-routing ' in text)
        assert ('(requested only)' in info)==(' http-mrf-routing ' in text)
        assert 'No protocol negotiation, connection reuse or traffic was tested.' in info
        assert '198.51.100.185:443' in info and '192.0.2.185:8443' in info
        tls={'clear':'Neither side','terminating':'Client only','origin':'Server only','bridge':'Client and server'}
        assert 'TLS profiles · '+tls[name.split('-')[0]] in info
        for field,label in [('http-mrf-routing','HTTP message routing'),('serverssl-use-sni','Server-side SNI')]:
            value=text.split(' '+field+' ')[1].split(' ')[0] if ' '+field+' ' in text else 'not explicit'
            if field=='http-mrf-routing' and '/Common/httprouter {' in text:
                value='router profile · '+text.split('/Common/httprouter { context ')[1].split(' ')[0]
            assert label+' · '+value in info,(name,label)
        for feature in ('http','http2','oneconnect','clientssl','serverssl','websecurity','httprouter','h2r_http'):
            path='/Common/'+feature
            shown_path=bool(re.search(r'^'+re.escape(path)+r'(?: · |$)',info,re.MULTILINE))
            assert (path+' { ' in text.split(' profiles { ')[1])==shown_path,(name,path,info)
        if name.endswith('-parent'):
            assert 'TLS renegotiation · disabled' in info and 'Parent · /Common/h2lab_parent' in info
        if alternative:
            assert alternative!=text and alternative in texts.values(),name
            alternatives[name]=alternative
    assert len(rows)==178
    assert len(alternatives)==130
    expect(editor).to_have_value('')
    expect(items).to_be_empty()
    print(width,'passed 178 HTTP profile previews',flush=True)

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

    group.select_option('terminating')
    choice.select_option('terminating-standard')
    pending()
    generate.click()
    shown('terminating-standard')
    config.click()
    choice.select_option('terminating-nohttp')
    group.select_option('bridge')
    expect(choice).to_have_value('bridge-nohttp')
    pending()
    expect(preview).to_have_text(texts['bridge-nohttp'])
    if 'bridge-nohttp' in alternatives:
        alternate.click()
        expect(editor).to_have_value(texts['terminating-standard'])
        expect(preview).to_have_text(alternatives['bridge-nohttp'])
        pending()
        group.select_option('bridge')
        choice.select_option('bridge-nohttp')
    replace_draft(page,generate,False)
    expect(editor).to_have_value(texts['terminating-standard'])
    pending()
    choice.select_option('bridge-parent')
    expect(profile).to_have_value(modules)
    replace_draft(page,generate,True)
    shown('bridge-parent')
    config.click()
    group.select_option('origin')
    expect(choice).to_have_value('origin-standard')
    expect(builder.get_by_role('status')).to_contain_text('unavailable')
    pending()
    replace_draft(page,generate,True)
    shown('origin-standard')

    def paste(proposal):
        config.click()
        editor.fill(proposal)
        expect(items).to_be_empty()
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vSaveUndo')).to_be_disabled()
        at('#vRun').click()
        expect(at('#vReview')).to_be_visible()
        expect(editor).to_have_value(proposal)

    # A changed attachment may match a different fixed row. Unknown contexts and
    # renamed services cannot retain the picker diagram or its endpoint defaults.
    paste(texts['origin-standard'].replace('context clientside','context serverside'))
    expect(review).to_contain_text('HTTP/2 on the server side')
    expect(editor).to_have_value(texts['origin-server'])
    paste(texts['bridge-routercustomboth'])
    expect(review).to_contain_text('Custom HTTP profile')
    expect(review).to_contain_text('router profile · all')
    for proposal in [texts['origin-server'].replace('context serverside','context unknown',1),
                     texts['bridge-standard'].replace('h2lab_','custom_'),
                     texts['bridge-routercustomboth'].replace('h2r_','edited_')]:
        paste(proposal)
        expect(review).to_have_count(0)
        expect(items).not_to_contain_text('Accepted by the lab VE')
        expect(items.get_by_text('Compare a lab alternative',exact=True)).to_have_count(0)
        at('#vFlow > summary').click()
        expect(at('#vFlowDestination')).to_have_value('198.51.100.91')
    assert not errors,errors

    observations=[]
    for suite,examples in suites.items():
        record=json.loads(Path(__file__).with_name('rc91-ve-matrix-'+suite+'.json').read_bytes())
        hashes=[hashlib.sha256(row['text'].encode()).hexdigest() for row in examples]
        assert record['inputs']==hashlib.sha256(json.dumps(hashes,separators=(',',':')).encode()).hexdigest()
        assert record['validationOnly'] and record['unchanged'] and not record['rollbackVerified']
        assert record['profiles'][p]['modules']==modules
        observations.extend(record['reports'][p])
    after,card=at('#vFlowAfter'),at('#vFlowAfter .flowHttpStack')
    status,result,run=at('#vFlowStatus'),at('#vFlowResult'),at('#vFlowRun')

    def trace():
        at('#vFlow > summary').click()
        expect(at('#vFlowSource')).to_have_value('192.0.2.8')
        expect(at('#vFlowDestination')).to_have_value('198.51.100.185')
        expect(at('#vFlowPort')).to_have_value('443')
        expect(at('#vFlowHostname')).to_have_value('shop.example.invalid')
        run.click()
        expect(after).to_be_visible()
        assert at('#vFlow').evaluate('el=>el.scrollWidth<=el.clientWidth+1')

    def check_connections(row):
        text=row['text']
        vip=text.split(' profiles { ')[1]
        labels={'tcp':'Transport','udp':'Transport','fastL4':'Transport',
                'http':'HTTP','http2':'HTTP/2','oneconnect':'OneConnect',
                'h2r_http':'HTTP','h2r_client':'TLS','httprouter':'Router',
                'clientssl':'TLS','h2lab_client':'TLS','serverssl':'TLS'}
        attachments=re.findall(r'/Common/(\w+) \{ (?:context (\w+) )?\}',vip)
        expect(card).to_contain_text('HTTP and transport profiles')
        expect(card).to_contain_text('No protocol negotiation or traffic was tested.')
        if row['id'].endswith('-standard'):
            expect(card).to_contain_text('Configured profile attachments')
        if row['id'].endswith('-implicit'):
            expect(card).to_contain_text('Review profile attachments')
            expect(card).not_to_contain_text('HTTP/2 · /Common/http2')
        if row['id'].endswith('-sni'):
            expect(card).to_contain_text('Review profile attachments')
        if 'Configured profile attachments' not in card.inner_text():
            expect(card).to_contain_text('Review profile attachments')
            return
        sides=card.locator('ul.flowRules')
        expect(sides).to_have_count(2)
        for i,side in enumerate(['clientside','serverside']):
            expected=[labels[path]+' · /Common/'+path for path,context in attachments
                      if path in labels and context in ('','all',side)]
            actual=sides.nth(i).locator('li').all_text_contents()
            assert sorted(expected)==sorted(actual),(row['id'],expected,actual)
        mrf='router on both sides' if ('httprouter','all') in attachments else 'unconfirmed'
        expect(card).to_contain_text('HTTP message routing · '+mrf)
        if row['group'] in ('terminating','bridge'):
            renegotiation=re.search(r' renegotiation (\w+)',text)
            expect(card).to_contain_text('Client TLS renegotiation · '+(renegotiation[1] if renegotiation else 'unspecified'))

    accepted=refused=0
    outcomes={'ACCEPTED':'Accepted by the lab VE','MCPD_REJECTED':'Rejected by MCPD',
              'INPUT_REJECTED':'Input rejected','SYNTAX_REJECTED':'Syntax rejected'}
    for row,obs in zip(rows,observations,strict=True):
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
        before=verdict()
        if obs[1]=='ACCEPTED':
            accepted+=1
            assert name not in alternatives,name
            trace()
            if not any('/Common/'+profile+' {' in row['text'] for profile in ('http2','oneconnect','httprouter')):
                expect(card).to_have_count(0)
            else:
                check_connections(row)
            if name=='terminating-standard':
                for fault in ('traffic_verified','tls_verified','native_verified','client','server','router',
                              'unsupported','omitted','oneconnect','mismatch',
                              'http_mrf_routing','client_renegotiation'):
                    page.evaluate('value=>window.httpFault=value',fault)
                    run.click()
                    expect(status).to_contain_text('Could not confirm this request')
                    expect(result).to_be_empty()
        else:
            expect(at('#vState')).to_have_text('Change blocked')
            expect(at('#vSaveUndo')).to_be_disabled()
            if obs[1]=='MCPD_REJECTED':
                expect(items).to_contain_text(obs[2])
            if obs[1]=='SYNTAX_REJECTED':
                expect(review).to_contain_text('Both lab VEs rejected the http-mrf-routing syntax')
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
                trace()
                expect(after).to_contain_text('The lab VE rejected this exact proposal')
                expect(card).to_have_count(0)
            refused+=1
        assert before==verdict(),name
    assert (accepted,refused)==(48,130) and not errors,errors
    page.close()
    print(width,'passed',accepted,'accepted HTTP checks and',refused,'corrections',flush=True)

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
