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


def exercise(browser, origin, width, *, ipv6=False):
    part='vsix' if ipv6 else 'gateways'
    prefix='vsix91_' if ipv6 else 'gw91_'
    gateway='2001:db8:92::' if ipv6 else '198.51.100.'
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
    family=at('#vGatewayFamily')
    expect(family).to_have_value('ipv4')
    if ipv6:
        choice.select_option('http-broadcast')
        family.select_option('ipv6')
        expect(choice).to_have_value('http-standard')
        expect(builder).to_contain_text('No matching address-family example')
        choice.select_option('http-override')
        family.select_option('ipv4')
        expect(choice).to_have_value('http-standard')
        choice.select_option('http-specific')
        family.select_option('ipv6')
        expect(choice).to_have_value('http-specific')
    rows = page.evaluate("async name => (await import('./rc91-'+name+'-examples.mjs'))[name+'Examples']()",part)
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
    assert len(rendered)==len(texts)==(96 if ipv6 else 72)
    for name, text, summary, fits, standard in rendered:
        assert fits and text==texts[name], (name,width)
        scope, key=name.split('-',1)
        assert standard==(key=='standard')
        assert 'Backend connectivity remains untested' in summary and 'allow-service none' in summary
        assert ('None in this merge' in summary)==(key in ('connected','no-route'))
        assert (prefix+'secondary' in summary)==(key in ('specific','specific-front','tie','split','override','host-client','tie-alias'))
        assert ('Listener SNAT · automap' in summary)==(key not in ('none','implicit','snat'))
        assert ('Exclude '+prefix+'outside' in summary)==(key=='excluded')
        if ipv6:
            assert ('[2001:db8:91::90]:443' in summary)==(scope=='https')
            assert ']:8080' in summary and '/25' not in summary
            if key=='expanded':
                assert '2001:0DB8:0093:0:0:0:0:0/64' in summary
        else:
            assert ('192.0.2.91:443' in summary)==(scope=='https')

    def pending():
        expect(at('#vPendingMerge')).to_be_visible()
        expect(items).to_be_empty()
        expect(review).to_have_count(0)
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vSend')).to_be_disabled()

    def select(name):
        config.click()
        protocol = name.split('-')[0]
        if protocol != group.input_value():
            variant = choice.input_value().split('-',1)[1]
            group.select_option(protocol)
            other = protocol+'-'+variant
            expect(choice).to_have_value(other)
        choice.select_option(name)
        pending()
        assert preview.text_content() == texts[name]

    def shown(name):
        expect(at('#vReview')).to_be_visible()
        expect(review).to_be_visible()
        expect(editor).to_have_value(texts[name])
        expect(at('#vSend')).to_be_disabled()
        expect(items).to_contain_text('This check makes no changes.')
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
        expect(at('#vFlowSource')).to_have_value('2001:db8:91::11' if ipv6 else '192.0.2.9')
        expect(at('#vFlowDestination')).to_have_value('2001:db8:91::90' if ipv6 else '192.0.2.91')
        expect(at('#vFlowVlan')).to_have_value('/Common/'+prefix+'outside')

    def gates():
        return [at('#'+name).inner_text() for name in ('vState','vTx','vRisk','vBack')]+[
            at('#'+name).is_disabled() for name in ('vSaveUndo','vDownloadConf','vSend')]

    def probe(kind, expected=None, rejected=False):
        original=gates()
        if target.input_value()!=kind:
            target.select_option(kind)
            expect(at('#vFlowResult')).to_be_empty()
        at('#vGatewayProbe').click()
        expect(at('#vFlowVlan')).to_have_value('/Common/'+prefix+kind)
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
    if ipv6:
        config.click()
        family.select_option('ipv4')
        pending()
        expect(preview).to_contain_text('gw91_vip')
        expect(editor).to_have_value(texts['http-standard'])
        family.select_option('ipv6')
        pending()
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
    editor.fill(texts['https-standard'].replace('gw '+gateway+'2','gw '+gateway+'9'))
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
    editor.fill(texts['https-no-route'].replace(prefix, 'trialnet_'))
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

    record = json.loads(Path(__file__).with_name('rc91-ve-matrix-'+part+'.json').read_bytes())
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
    if ipv6:
        samples.update({'host':[via,absent],'override':[via,via],'host-client':[via,ingress],
                        'expanded':[via,via],'subnet':['Next hop unresolved']*2})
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
                if key in ('network','broadcast','subnet'):
                    expect(review.locator('.siteWarning')).to_contain_text('Configuration acceptance cannot establish a usable next hop')
                    expect(items).to_contain_text('The IPv6 gateway has all interface bits clear' if ipv6 else
                                                  'The server-side gateway is a network or broadcast address')
                    expect(at('#vTx')).to_have_text('PASS')
                    expect(at('#vBack')).to_have_text('Verified')
                    expect(at('#vState')).to_have_text('Change blocked')
                    expect(at('#vRisk')).to_have_text('BLOCK')
                    expect(at('#vSaveUndo')).to_be_disabled()
                if key in ('split','specific','override'):
                    expect(paths.locator('li').nth(1)).to_contain_text('Next hop · '+gateway+'3')
                if ipv6 and key in ('override','host-client'):
                    expect(paths.locator('li').nth(1)).to_contain_text('Prefix length · /128')
                    expect(paths.locator('li').first).to_contain_text('Prefix length · /64')
                if key=='standard':
                    expect(paths).to_contain_text('Configured paths')
                    expect(paths).to_contain_text('Next hop · '+gateway+'2')
                    expect(paths).to_contain_text('Self IP · /Common/'+prefix+'back')
                    expect(paths).to_contain_text('VLAN · /Common/'+prefix+'inside')
                    if ipv6:
                        expect(after).to_contain_text('[2001:db8:93::11]:8080')
                        expect(after).to_contain_text('[2001:db8:93:0:8000::11]:8080')
                    probe('inside')
                if name=='http-standard':
                    target.select_option('outside')
                    before=gates()
                    for patch in [{'native_verified':True},{'traffic_verified':True},{'reachability_verified':True},
                                  {'members':[]},{'snat':'NONE'},{'status':'INVALID'},{'reverse':True},
                                  {'invalid':{'gateway':'198.51.100.999'}},{'invalid':{'prefix':129 if ipv6 else 33}},
                                  {'invalid':{'gateway':'198.51.100.2' if ipv6 else '2001:db8:92::2'}},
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
        if ipv6 and key=='prefix':
            assert obs[1]=='SYNTAX_REJECTED'
            expect(items).to_contain_text('Syntax rejected')
            expect(items).not_to_contain_text('Rejected by MCPD')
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
    expected=(42,54) if ipv6 else (36,36)
    assert (accepted,corrections)==expected and not errors, (accepted,corrections,errors)
    page.close()
    print(width,part,'passed',len(rows),'examples,',accepted,'accepted,',corrections,'comparisons, routed member paths',flush=True)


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
