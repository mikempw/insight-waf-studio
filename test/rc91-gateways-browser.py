"""Exercise the configured gateway paths, mock no device APIs, and allow only same-origin asset GETs."""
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
        errors.append('Unexpected network request')
        route.abort()

    # Reject unbound or impossible results, while keeping the independently modeled request.
    page.add_init_script("""window.Worker = class extends Worker {
        postMessage(request) {
            if(request.flow && window.gatewayFault){
                const deliver=this.onmessage, patch=window.gatewayFault;
                window.gatewayFault=null;
                this.onmessage=event=>{
                    const routes=event.data.flow.after.egress;
                    if(patch.reverse)routes.members.reverse();
                    else if(patch.invalid)Object.assign(routes.members[0],patch.invalid);
                    else Object.assign(routes,patch);
                    deliver(event);
                };
            }
            super.postMessage(request);
        }
    };""")
    page.route('**/*', local_only)
    page.goto(origin)
    at = page.locator
    config, editor, items = at('[data-v=vConfig]'), at('#vMerge'), at('#vItems')
    group, choice = at('#vGatewayGroup'), at('#vGatewayCase')
    builder, generate = at('#vGatewayBuilder'), at('#vGatewayGenerate')
    diagram, preview = at('#vGatewayMap'), at('#vGatewayPreview')
    review, after, target = at('#vGatewayReview'), at('#vFlowAfter'), at('#vFlowGatewayTarget')
    paths = after.locator('.flowEgress')
    p = 0 if width == 1280 else 1
    profile = ['asm,ltm','apm,ltm'][p]
    at('#vFormat').select_option('merge')
    at('#vGatewayBuilder > summary').click()
    expect(at('#vGatewayProfile')).to_have_value('asm,ltm')
    at('#vGatewayProfile').select_option(profile)
    expect(choice).to_have_value('http-standard')
    builder.get_by_text('Preview configuration', exact=True).click()
    rows = page.evaluate("async () => (await import('./rc91-gateways-examples.mjs')).gatewaysExamples()")
    texts = {r['id']:r['text'] for r in rows}
    rendered = builder.evaluate("""el=>{
        const group=el.querySelector('#vGatewayGroup'), choice=el.querySelector('#vGatewayCase'), list=[];
        for(const scope of group.options){
            group.value=scope.value;
            group.dispatchEvent(new Event('change'));
            for(const option of choice.options){
                choice.value=option.value;
                choice.dispatchEvent(new Event('change'));
                list.push([choice.value,el.querySelector('#vGatewayPreview').textContent,
                  el.querySelector('#vGatewayMap').innerText,el.scrollWidth<=el.clientWidth+1,
                  el.querySelector('#vGatewayStandard').hidden]);
            }
        }
        return list;
    }""")
    assert len(rendered)==len(texts)==72
    for name, text, summary, fits, standard in rendered:
        assert fits and text==texts[name], (name,width)
        scope, key=name.split('-',1)
        assert standard==(key=='standard')
        assert 'Backend connectivity remains untested' in summary and 'allow-service none' in summary
        assert ('None in this merge' in summary)==(key in ('connected','no-route'))
        assert ('gw91_secondary' in summary)==(key in ('specific','specific-front','tie','split'))
        assert ('Listener SNAT · automap' in summary)==(key not in ('none','implicit','snat'))
        assert ('Exclude gw91_outside' in summary)==(key=='excluded')
        assert ('192.0.2.91:443' in summary)==(scope=='https')

    def pending():
        expect(at('#vPendingMerge')).to_be_visible()
        expect(items).to_be_empty()
        expect(review).to_have_count(0)
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vSend')).to_be_disabled()

    def select(name):
        config.click()
        family = name.split('-')[0]
        if family != group.input_value():
            variant = choice.input_value().split('-',1)[1]
            group.select_option(family)
            other = family+'-'+variant
            expect(choice).to_have_value(other)
        choice.select_option(name)
        pending()
        assert preview.text_content() == texts[name]

    def shown(name):
        expect(at('#vReview')).to_be_visible()
        expect(review).to_be_visible()
        expect(editor).to_have_value(texts[name])
        expect(at('#vSend')).to_be_disabled()
        expect(items).to_contain_text('Device deployment disabled.')
        if at('#vState').inner_text()=='Change blocked':
            expect(at('#vSaveUndo')).to_be_disabled()
            expect(at('#vDownloadConf')).to_be_disabled()
        else:
            expect(at('#vBack')).to_have_text('Verified')
            expect(at('#vReverse')).to_contain_text('restored the modeled configuration')
            if at('#vTx').inner_text()=='PASS':
                expect(at('#vDownloadConf')).to_be_enabled()
                expect(at('#vSaveUndo')).to_be_enabled()
        assert diagram.text_content() == review.locator('section').text_content()
        assert review.evaluate('el=>el.scrollWidth<=el.clientWidth+1')

    def verify(name):
        select(name)
        replace_draft(page, generate, True)
        shown(name)

    def open_trace():
        at('#vFlow > summary').click()
        expect(target).to_have_value('outside')
        expect(at('#vFlowSource')).to_have_value('192.0.2.9')
        expect(at('#vFlowDestination')).to_have_value('192.0.2.91')
        expect(at('#vFlowVlan')).to_have_value('/Common/gw91_outside')

    def gates():
        return [at('#'+name).inner_text() for name in ('vState','vTx','vRisk','vBack')]+[
            at('#'+name).is_disabled() for name in ('vSaveUndo','vDownloadConf','vSend')]

    def probe(kind, expected=None, rejected=False):
        original=gates()
        if target.input_value()!=kind:
            target.select_option(kind)
            expect(at('#vFlowResult')).to_be_empty()
        at('#vGatewayProbe').click()
        expect(at('#vFlowVlan')).to_have_value('/Common/gw91_'+kind)
        expect(after).to_be_visible()
        if rejected:
            expect(after).to_contain_text('The lab VE rejected this exact proposal')
            expect(paths).to_have_count(0)
        elif not expected:
            expect(after).to_contain_text('No matching virtual server')
            expect(paths).to_have_count(0)
        else:
            expect(paths).to_contain_text('Routes to pool members')
            expect(paths).to_contain_text('Missing export data does not prove traffic failure')
            expect(paths).to_contain_text('Reachability and return traffic remain untested')
            expect(paths.locator('li')).to_have_count(2)
            for i,term in enumerate(expected):
                expect(paths.locator('li').nth(i)).to_contain_text(term)
        assert gates()==original
        expect(at('#vSend')).to_be_disabled()
        assert at('#vFlow').evaluate('el=>el.scrollWidth<=el.clientWidth+1'),width

    select('http-monitor')
    at('#vGatewayStandard').click()
    pending()
    expect(choice).to_have_value('http-standard')
    expect(editor).to_have_value('')
    generate.click()
    shown('http-standard')
    open_trace()
    expect(at('#vFlowHostname')).to_have_value('shop.example.invalid')
    select('https-standard')
    replace_draft(page, generate, False)
    pending()
    expect(editor).to_have_value(texts['http-standard'])
    at('#vRun').click()
    expect(at('#vReview')).to_be_hidden()
    replace_draft(page, generate, True)
    shown('https-standard')
    open_trace()
    expect(at('#vFlowPort')).to_have_value('443')
    config.click()
    editor.fill(texts['https-standard'].replace('gw 198.51.100.2','gw 198.51.100.9'))
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(review).to_have_count(0)
    expect(items).not_to_contain_text('Accepted by the lab VE')
    expect(items).to_contain_text('Routing checks before deployment')
    expect(items).to_contain_text('Both member addresses match the server-side route')
    at('#vFlow > summary').click()
    expect(target).to_have_count(0)
    expect(at('#vFlowDestination')).to_have_value('198.51.100.91')
    # Remove the route and rename the service so there is no receipt to borrow.
    config.click()
    editor.fill(texts['https-no-route'].replace('gw91_', 'trialnet_'))
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(review).to_have_count(0)
    expect(items).not_to_contain_text('Accepted by the lab VE')
    expect(items).to_contain_text('Routing checks before deployment')
    expect(items).to_contain_text('Neither member has a matching route in this inventory')
    expect(items).to_contain_text('Traffic and return paths are unverified.')
    expect(items).not_to_contain_text('Both member addresses match the server-side route')
    expect(at('#vSend')).to_be_disabled()
    # An ordinary strict pass must have no gateway-specific notice.
    config.click()
    editor.fill('ltm node /Common/trial_only { address 192.0.2.21 }\n')
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(at('#vTx')).to_have_text('PASS')
    expect(items).not_to_contain_text('Routing checks before deployment')
    expect(items).not_to_contain_text('Neither member has a matching route')
    config.click()
    editor.fill(texts['https-standard'])
    # Even byte-identical inventory uploaded by a customer lacks lab provisioning provenance.
    imported = page.evaluate("async p=>(await import('./merge-generator.mjs')).modeledBaseline(p)",profile)
    at('#vFile').set_input_files({'name':'local.conf','mimeType':'text/plain','buffer':imported.encode()})
    expect(at('#vBaseline')).to_contain_text('local.conf')
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(review).to_have_count(0)
    expect(items).not_to_contain_text('Recorded appliance result')
    expect(items).not_to_contain_text('Accepted by the lab VE')
    at('#vFlow > summary').click()
    expect(target).to_have_count(0)

    record = json.loads(Path(__file__).with_name('rc91-ve-matrix-gateways.json').read_bytes())
    assert record['validationOnly'] and record['unchanged'] and not record['rollbackVerified']
    hashes = [hashlib.sha256(r['text'].encode()).hexdigest() for r in rows]
    assert record['inputs'] == hashlib.sha256(json.dumps(hashes,separators=(',', ':')).encode()).hexdigest()
    accepted = corrections = 0
    via, direct, absent, ingress='Static route','Directly connected','No matching route in export','Path uses ingress VLAN'
    samples={'standard':[via,via],'split':[via,via],'specific':[via,via],'front':[ingress,ingress],
             'specific-front':[via,ingress],'connected':[direct,direct],'mixed':[direct,via],
             'no-route':[absent,absent],'lower':[via,absent],'upper':[absent,via],
             'network':['Next hop unresolved']*2,'broadcast':['Next hop unresolved']*2,
             'back-client':[ingress,ingress],'no-http':[via,via],
             'none':[via,via],'implicit':[via,via]}
    for row, obs in zip(rows,record['reports'][p],strict=True):
        name, key, scope = row['id'],row['key'],row['group']
        verify(name)
        expect(review.locator('.siteWarning')).to_have_count(0 if key=='standard' else 1)
        if obs[1]=='ACCEPTED':
            accepted+=1
            expect(items).to_contain_text('Accepted by the lab VE')
            if key in samples:
                open_trace()
                probe('outside',samples[key])
                if key in ('none','implicit'):
                    expect(paths).to_contain_text('SNAT · No listener translation')
                    expect(paths).to_contain_text('Review required')
                else:
                    expect(paths).to_contain_text('SNAT · Automap')
                if any(v not in (direct,via) for v in samples[key]):
                    expect(paths).to_contain_text('Review required')
                if key=='no-http':
                    expect(at('#vFlowHostname')).to_have_value('')
                    expect(at('#vFlowUri')).to_have_value('')
                if key in ('network','broadcast'):
                    expect(review.locator('.siteWarning')).to_contain_text('Configuration acceptance cannot establish a usable next hop')
                if key in ('split','specific'):
                    expect(paths.locator('li').nth(1)).to_contain_text('Next hop · 198.51.100.3')
                if key=='standard':
                    expect(paths).to_contain_text('Configured paths')
                    expect(paths).to_contain_text('Next hop · 198.51.100.2')
                    expect(paths).to_contain_text('Self IP · /Common/gw91_back')
                    expect(paths).to_contain_text('VLAN · /Common/gw91_inside')
                    probe('inside')
                if name=='http-standard':
                    target.select_option('outside')
                    before=gates()
                    for patch in [{'native_verified':True},{'traffic_verified':True},{'reachability_verified':True},
                                  {'members':[]},{'snat':'NONE'},{'status':'INVALID'},{'reverse':True},
                                  {'invalid':{'gateway':'198.51.100.999'}},{'invalid':{'prefix':33}},
                                  {'invalid':{'self_ip':None}}]:
                        page.evaluate('patch=>window.gatewayFault=patch',patch)
                        at('#vGatewayProbe').click()
                        expect(paths).to_contain_text('Route comparison unavailable')
                        expect(paths.locator('li')).to_have_count(0)
                    assert gates()==before
                    probe('outside',samples[key])
            elif key in ('ingress','excluded'):
                open_trace()
                probe('outside')
                probe('inside',[ingress,ingress])
            continue
        assert obs[1] in ('SYNTAX_REJECTED','MCPD_REJECTED','INPUT_REJECTED'), (name,obs)
        expect(at('#vState')).to_have_text('Change blocked')
        if obs[1]=='MCPD_REJECTED':
            expect(items).to_contain_text(obs[2])
        items.get_by_text('Compare a lab alternative', exact=True).click()
        replacement=items.locator('details pre').text_content()
        assert any(r['group']==scope and r['text']==replacement and r['id']!=name for r in rows)
        action = items.get_by_role('button', name='Check alternative offline')
        if not corrections:
            editor.evaluate("e=>e.value+=' '")
            action.click()
            expect(items).to_contain_text('The review changed')
            editor.evaluate('e=>e.value=e.value.slice(0,-1)')
        action.click()
        expect(items).to_contain_text('The original proposal is unchanged.')
        expect(editor).to_have_value(texts[name])
        expect(at('#vState')).to_have_text('Change blocked')
        if not corrections or key=='monitor':
            open_trace()
            probe('outside',rejected=True)
        corrections += 1
    assert (accepted,corrections)==(36,36) and not errors, (accepted,corrections,errors)
    page.close()
    print(width,'passed 72 examples,',accepted,'accepted,',corrections,'comparisons, routed member paths',flush=True)


if __name__ == '__main__':
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as pw:
        Thread(target=server.serve_forever,daemon=True).start()
        try:
            browser=pw.chromium.launch(executable_path=os.environ['BROWSER'])
            for size in (320,1280):
                exercise(browser, f'http://127.0.0.1:{server.server_port}/', size)
            browser.close()
        finally:
            server.shutdown()
