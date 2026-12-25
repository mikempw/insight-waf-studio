"""Exercise the combined DNS, HTTPS and WAF service, mock no device APIs, and allow only same-origin asset GETs."""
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
            if(request.flow && window.publicationFault){
                const deliver=this.onmessage, patch=window.publicationFault;
                window.publicationFault=null;
                this.onmessage=event=>{
                    Object.assign(event.data.flow.after.publication,patch);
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
    group, choice = at('#vDnswafGroup'), at('#vDnswafCase')
    builder, generate = at('#vDnswafBuilder'), at('#vDnswafGenerate')
    diagram, preview = at('#vDnswafMap'), at('#vDnswafPreview')
    review, after, target = at('#vDnswafReview'), at('#vFlowAfter'), at('#vFlowDnswafTarget')
    dns, waf = after.locator('.flowDns'), after.locator('.flowWaf')
    p = 0 if width == 1280 else 1
    profile = ['asm,ltm','apm,ltm'][p]
    at('#vFormat').select_option('merge')
    at('#vDnswafBuilder > summary').click()
    expect(at('#vDnswafProfile')).to_have_value('asm,ltm')
    at('#vDnswafProfile').select_option(profile)
    expect(choice).to_have_value('combined-standard')
    builder.get_by_text('Preview configuration', exact=True).click()
    rows = page.evaluate("async () => (await import('./rc91-dnswaf-examples.mjs')).dnswafExamples()")
    texts = {r['id']:r['text'] for r in rows}
    rendered = builder.evaluate("""el=>{
        const group=el.querySelector('#vDnswafGroup'), choice=el.querySelector('#vDnswafCase'), list=[];
        for(const scope of group.options){
            group.value=scope.value;
            group.dispatchEvent(new Event('change'));
            for(const option of choice.options){
                choice.value=option.value;
                choice.dispatchEvent(new Event('change'));
                list.push([choice.value,el.querySelector('#vDnswafPreview').textContent,
                  el.querySelector('#vDnswafMap').innerText,el.scrollWidth<=el.clientWidth+1,
                  el.querySelector('#vDnswafStandard').hidden]);
            }
        }
        return list;
    }""")
    publication = after.locator('.flowPublication')
    assert len(rendered) == len(texts) == 96
    for name, text, summary, fits, standard in rendered:
        assert fits and text == texts[name], (name,width)
        scope, key = name.split('-',1)
        assert standard == (key == 'standard')
        assert 'GTM is absent' in summary
        assert ('ASM is also absent' in summary) == (p == 1)
        assert 'No DNS response' in summary and 'Only the east web service has a local example.' in summary
        assert ('Separate WAF and routing' in summary) == (scope == 'separate')
        assert ('Host equals' in summary) == (scope == 'host')
        assert ('other.example.invalid' in summary) == (key == 'different-host')
        assert ('Client SSL · clientside' in summary) == (key not in ('no-tls','bad-tls'))
        assert ('8443' in summary) == (key == 'mismatch-port')
        assert ('5353' in summary) == (key == 'query-shift')
        assert ('unresolved service' in summary) == (key in ('missing-server','missing-virtual','wrong-member'))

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
        expect(at('#vBack')).to_have_text('Blocked')
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vDownloadConf')).to_be_disabled()
        assert diagram.text_content() == review.locator('section').text_content()
        assert review.evaluate('el=>el.scrollWidth<=el.clientWidth+1')

    def verify(name):
        select(name)
        replace_draft(page, generate, True)
        shown(name)

    def open_trace():
        at('#vFlow > summary').click()
        expect(target).to_have_value('shop')
        expect(at('#vFlowSource')).to_have_value('192.0.2.8')
        expect(at('#vFlowDestination')).to_have_value('198.51.100.97')
        expect(at('#vFlowHostname')).to_have_value('shop.example.invalid')

    def probe(kind, scope, label=None, rejected=False):
        if target.input_value()!=kind:
            target.select_option(kind)
            expect(at('#vFlowResult')).to_be_empty()
        at('#vDnswafProbe').click()
        query=kind in ('udp','tcp')
        expect(at('#vFlowSource')).to_have_value('192.0.2.53' if query else '192.0.2.8')
        expect(at('#vFlowProtocol')).to_have_value('udp' if kind=='udp' else 'tcp')
        expect(at('#vFlowDestination')).to_have_value('203.0.113.53' if query else '198.51.100.97')
        expect(at('#vFlowHostname')).to_have_value('' if query else ('other' if kind=='host' else 'shop')+'.example.invalid')
        expect(at('#vFlowUri')).to_have_value('' if query else '/other' if kind=='path' else '/shop/cart')
        expect(after).to_be_visible()
        if rejected:
            expect(after).to_contain_text('The lab VE rejected this exact proposal')
            expect(after.locator('.flowPublication,.flowWaf,.flowDns')).to_have_count(0)
        elif query:
            expect(dns).to_contain_text('Configured DNS listener · '+kind.upper())
            expect(dns).to_contain_text('No DNS query was sent')
            expect(after.locator('.flowPublication,.flowWaf')).to_have_count(0)
        else:
            pool = 'main' if kind==('host' if scope=='host' else 'path') else 'shop'
            expect(waf).to_contain_text('ASM policy · /Common/waf91_guard')
            expect(waf).to_contain_text('Candidate pool · /Common/waf91_'+pool)
            expect(waf).to_contain_text('No WAF enforcement')
            expect(dns).to_have_count(0)
            if label:
                expect(publication).to_contain_text(label)
                expect(publication).to_contain_text('No DNS response or health check was tested.')
        expect(at('#vBack')).to_have_text('Blocked')
        expect(at('#vSend')).to_be_disabled()
        assert at('#vFlow').evaluate('el=>el.scrollWidth<=el.clientWidth+1'), width

    select('combined-missing-server')
    at('#vDnswafStandard').click()
    pending()
    expect(choice).to_have_value('combined-standard')
    expect(editor).to_have_value('')
    generate.click()
    shown('combined-standard')
    open_trace()
    for kind in ('shop','path','host','udp','tcp'):
        probe(kind,'combined')
    select('host-standard')
    replace_draft(page, generate, False)
    pending()
    expect(editor).to_have_value(texts['combined-standard'])
    at('#vRun').click()
    expect(at('#vReview')).to_be_hidden()
    replace_draft(page, generate, True)
    shown('host-standard')
    open_trace()
    probe('host','host')
    config.click()
    editor.fill(texts['host-standard'].replace('shop.example.invalid','editor.example.invalid'))
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(review).to_have_count(0)
    expect(items).not_to_contain_text('Accepted by the lab VE')
    at('#vFlow > summary').click()
    expect(target).to_have_count(0)
    expect(at('#vFlowDestination')).to_have_value('198.51.100.91')
    config.click()
    editor.fill(texts['host-standard'])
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

    record = json.loads(Path(__file__).with_name('rc91-ve-matrix-dnswaf.json').read_bytes())
    assert record['validationOnly'] and record['unchanged'] and not record['rollbackVerified']
    hashes = [hashlib.sha256(r['text'].encode()).hexdigest() for r in rows]
    assert record['inputs'] == hashlib.sha256(json.dumps(hashes,separators=(',', ':')).encode()).hexdigest()
    accepted = 0
    corrections = 0
    matched = 'Configured GTM service matches this listener'
    unlisted = 'Hostname absent from the Wide IP list'
    for row, obs in zip(rows,record['reports'][p],strict=True):
        name, key, scope = row['id'],row['key'],row['group']
        verify(name)
        if obs[1] == 'ACCEPTED':
            accepted += 1
            expect(items).to_contain_text('Accepted by the lab VE')
            if key=='standard':
                open_trace()
                for kind in ('shop','path','host','udp','tcp'):
                    probe(kind,scope,unlisted if kind=='host' else matched)
                if scope=='combined':
                    for patch in [{'native_verified':True},{'response_verified':True},{'traffic_verified':True},
                                  {'endpoint':'198.51.100.97:444'},{'wide_ip':'/Common/other.example.invalid'}]:
                        page.evaluate('patch=>window.publicationFault=patch',patch)
                        probe('shop',scope,'Publication comparison unavailable')
                        expect(publication).not_to_contain_text('GTM member')
                    probe('shop',scope,matched)
                    expect(publication).to_contain_text('Configured endpoint · 198.51.100.97:443')
            elif key=='different-host':
                open_trace()
                probe('shop',scope,unlisted)
                probe('host',scope,matched)
            elif key in ('mismatch-address','mismatch-port'):
                open_trace()
                probe('shop',scope,'Configured GTM service port differs' if key=='mismatch-port' else
                      'Listener address absent from the A pool')
            elif key in ('draft','inactive','transparent','no-tls'):
                warning = {'draft':'The LTM policy is a draft', 'inactive':'The ASM policy is inactive',
                           'transparent':'Blocking is disabled', 'no-tls':'No client SSL profile is attached'}
                expect(review.locator('.siteWarning')).to_contain_text(warning[key])
                open_trace()
                at('#vDnswafProbe').click()
                expect(waf).to_contain_text('No WAF enforcement')
                if key in ('draft','inactive'):
                    expect(waf).to_contain_text('WAF selection unresolved')
                    expect(waf).not_to_contain_text('Candidate pool')
                elif key=='transparent':
                    expect(waf).to_contain_text('Configured blocking mode · disabled')
                else:
                    expect(waf).not_to_contain_text('assumes successful TLS termination')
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
        if not corrections or key=='missing-guard':
            open_trace()
            probe('shop',scope,rejected=True)
        corrections += 1
    assert (accepted,corrections)==(39,57) and not errors, (accepted,corrections,errors)
    page.close()
    print(width,'passed 96 examples,',accepted,'accepted,',corrections,'comparisons, DNS and WAF paths',flush=True)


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
