"""Exercise the static iRule route, mock no device APIs, and allow only same-origin asset GETs."""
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
            if(request.flow && window.ruleFault){
                const deliver=this.onmessage, patch=window.ruleFault;
                window.ruleFault=null;
                this.onmessage=event=>{
                    Object.assign(event.data.flow.after.irule,patch);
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
    group, choice = at('#vIrouteGroup'), at('#vIrouteCase')
    builder, generate = at('#vIrouteBuilder'), at('#vIrouteGenerate')
    diagram, preview = at('#vIrouteMap'), at('#vIroutePreview')
    review, after, target = at('#vIrouteReview'), at('#vFlowAfter'), at('#vFlowIrouteTarget')
    rule = after.locator('.flowIrule')
    p = 0 if width == 1280 else 1
    profile = ['asm,ltm','apm,ltm'][p]
    at('#vFormat').select_option('merge')
    at('#vIrouteBuilder > summary').click()
    expect(at('#vIrouteProfile')).to_have_value('asm,ltm')
    at('#vIrouteProfile').select_option(profile)
    expect(choice).to_have_value('path-standard')
    builder.get_by_text('Preview configuration', exact=True).click()
    rows = page.evaluate("async () => (await import('./rc91-iroutes-examples.mjs')).iroutesExamples()")
    texts = {r['id']:r['text'] for r in rows}
    rendered = builder.evaluate("""el=>{
        const group=el.querySelector('#vIrouteGroup'), choice=el.querySelector('#vIrouteCase'), list=[];
        for(const scope of group.options){
            group.value=scope.value;
            group.dispatchEvent(new Event('change'));
            for(const option of choice.options){
                choice.value=option.value;
                choice.dispatchEvent(new Event('change'));
                list.push([choice.value,el.querySelector('#vIroutePreview').textContent,
                  el.querySelector('#vIrouteMap').innerText,el.scrollWidth<=el.clientWidth+1,
                  el.querySelector('#vIrouteStandard').hidden]);
            }
        }
        return list;
    }""")
    assert len(rendered)==len(texts)==96
    for name, text, summary, fits, standard in rendered:
        assert fits and text==texts[name], (name,width)
        scope, key=name.split('-',1)
        assert standard==(key=='standard')
        assert 'Static references only' in summary and 'does not compile or execute Tcl' in summary
        assert ('CLIENT_ACCEPTED' in summary)==(scope=='client')
        assert ('Host equals' in summary)==(scope=='host')
        assert ('Path starts with' in summary)==(scope=='path')
        assert ('Client SSL · clientside' in summary)==(key in ('https','tls-no-http'))
        assert ('Listener default · None' in summary)==(key=='no-default')
        assert ('Attachment · Detached' in summary)==key.startswith('detached')
        assert ('192.0.2.83:8080' in summary)==(key=='member')
        assert ('Rule action · ir91_absent' in summary)==(key in ('missing-pool','detached-pool'))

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

    def modeled_inverse(name):
        family, key = name.split('-', 1)
        return (key in ('standard','https','explicit-http','same-pool') or
                family=='client' and key in ('no-http','tls-no-http') or
                family in ('client','request') and key=='no-default')

    def risk_held(name):
        return (name.endswith(('-detached', '-detached-tcp', '-fast-http', '-duplicate')) or
                name in ('client-udp','client-fast','path-no-default','host-no-default'))

    def shown(name):
        expect(at('#vReview')).to_be_visible()
        expect(review).to_be_visible()
        expect(editor).to_have_value(texts[name])
        modeled = modeled_inverse(name)
        held = risk_held(name)
        expect(at('#vBack')).to_have_text('Verified' if modeled or held else 'Blocked')
        if held:
            expect(at('#vTx')).to_have_text('PASS')
            expect(at('#vState')).to_have_text('Change blocked')
            expect(at('#vRisk')).to_have_text('BLOCK')
            code = 'DUPLICATE_REF' if name.endswith('-duplicate') else 'FASTL4_CONFLICT' if name.endswith('-fast-http') else 'IRULE_'
            expect(items).to_contain_text(code)
            expect(at('#vReverse')).to_contain_text('modeled configuration')
        expect(at('#vSend')).to_be_disabled()
        if modeled:
            expect(at('#vSaveUndo')).to_be_enabled()
            expect(at('#vDownloadConf')).to_be_enabled()
            expect(at('#vTx')).to_have_text('PASS')
            expect(at('#vReverse')).to_contain_text('modeled configuration')
            script = at('#vScript').text_content().splitlines()
            assert len(script)==6 and script[:2]==['delete ltm virtual /Common/ir91_vip','delete ltm rule /Common/ir91_choose']
        else:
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
        expect(at('#vFlowDestination')).to_have_value('198.51.100.98')

    def probe(kind, scope, rejected=False, unresolved=False):
        if target.input_value()!=kind:
            target.select_option(kind)
            expect(at('#vFlowResult')).to_be_empty()
        at('#vIrouteProbe').click()
        if target.locator('option').count()>1:
            expect(at('#vFlowProtocol')).to_have_value('tcp')
            expect(at('#vFlowHostname')).to_have_value(('other' if kind=='host' else 'shop')+'.example.invalid')
            expect(at('#vFlowUri')).to_have_value('/other' if kind=='path' else '/shop/cart')
        else:
            expect(at('#vFlowHostname')).to_have_value('')
            expect(at('#vFlowUri')).to_have_value('')
        expect(after).to_be_visible()
        if rejected:
            expect(after).to_contain_text('The lab VE rejected this exact proposal')
            expect(rule).to_have_count(0)
            expect(after).not_to_contain_text('ir91_')
        elif unresolved:
            expect(rule).to_contain_text('iRule routing unresolved')
            expect(after).not_to_contain_text('Candidate pool')
        else:
            missed=kind==scope and kind in ('host','path')
            pool='main' if missed else 'shop'
            heading='Unconditional iRule pool action' if scope in ('client','request') else (
                'iRule condition missed' if missed else 'iRule condition matched')
            expect(rule).to_contain_text(heading)
            expect(rule).to_contain_text('CLIENT_ACCEPTED' if scope=='client' else 'HTTP_REQUEST')
            expect(rule).to_contain_text('Candidate pool · /Common/ir91_'+pool)
            expect(rule).to_contain_text('Studio did not compile or execute Tcl')
            expect(after).to_contain_text('ir91_'+pool+'_node:8080')
        expect(at('#vBack')).to_have_text('Verified' if modeled_inverse(choice.input_value()) or risk_held(choice.input_value()) else 'Blocked')
        expect(at('#vSend')).to_be_disabled()
        assert at('#vFlow').evaluate('el=>el.scrollWidth<=el.clientWidth+1'),width

    select('path-missing-pool')
    at('#vIrouteStandard').click()
    pending()
    expect(choice).to_have_value('path-standard')
    expect(editor).to_have_value('')
    generate.click()
    shown('path-standard')
    open_trace()
    expect(at('#vFlowHostname')).to_have_value('shop.example.invalid')
    select('host-standard')
    replace_draft(page, generate, False)
    pending()
    expect(editor).to_have_value(texts['path-standard'])
    at('#vRun').click()
    expect(at('#vReview')).to_be_hidden()
    replace_draft(page, generate, True)
    shown('host-standard')
    open_trace()
    expect(at('#vFlowUri')).to_have_value('/shop/cart')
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

    record = json.loads(Path(__file__).with_name('rc91-ve-matrix-iroutes.json').read_bytes())
    assert record['validationOnly'] and record['unchanged'] and not record['rollbackVerified']
    hashes = [hashlib.sha256(r['text'].encode()).hexdigest() for r in rows]
    assert record['inputs'] == hashlib.sha256(json.dumps(hashes,separators=(',', ':')).encode()).hexdigest()
    accepted = 0
    corrections = 0
    modeled = 0
    for row, obs in zip(rows,record['reports'][p],strict=True):
        name, key, scope = row['id'],row['key'],row['group']
        verify(name)
        expect(review.locator('.siteWarning')).to_have_count(0 if key=='standard' else 1)
        if obs[1]=='ACCEPTED':
            accepted+=1
            modeled+=int(modeled_inverse(name))
            expect(items).to_contain_text('Accepted by the lab VE')
            if key in ('standard','https'):
                open_trace()
                for kind in ('shop','path','host'):
                    probe(kind,scope)
                if key=='https':
                    expect(rule).to_contain_text('No handshake was tested')
                if name=='path-standard':
                    at('#vFlowUri').fill('/outside?next=/shop/hidden')
                    expect(at('#vFlowResult')).to_be_empty()
                    at('#vFlowRun').click()
                    expect(rule).to_contain_text('Candidate pool · /Common/ir91_main')
                    expect(after).not_to_contain_text('hidden')
                    at('#vFlowUri').fill('/shop//ambiguous')
                    at('#vFlowRun').click()
                    expect(rule).to_contain_text('iRule routing unresolved')
                    expect(after).not_to_contain_text('Candidate pool')
                    target.select_option('shop')
                    for patch in [{'native_verified':True},{'compiled':True},{'executed':True},{'traffic_verified':True},
                                  {'candidate_pool':'/Common/ir91_main'},{'matched':False},{'event':'UNKNOWN'}]:
                        page.evaluate('patch=>window.ruleFault=patch',patch)
                        at('#vIrouteProbe').click()
                        expect(at('#vFlowStatus')).to_contain_text('Could not confirm this request')
                        expect(at('#vFlowResult')).to_be_empty()
                    probe('shop',scope)
                if name=='host-standard':
                    at('#vFlowHostname').fill('SHOP.EXAMPLE.INVALID')
                    at('#vFlowRun').click()
                    expect(rule).to_contain_text('Candidate pool · /Common/ir91_main')
                    probe('shop',scope)
            elif key=='detached':
                open_trace()
                at('#vIrouteProbe').click()
                expect(after).to_contain_text('/Common/ir91_main')
                expect(rule).to_have_count(0)
            elif key=='no-default' and scope in ('path','host'):
                open_trace()
                probe(scope,scope,unresolved=True)
            elif key in ('duplicate','fast','fast-http','client-http','server-http'):
                if key in ('duplicate','fast','fast-http'):
                    expect(review.locator('.siteWarning')).to_contain_text('unresolved')
                open_trace()
                probe('shop',scope,unresolved=True)
            elif key=='udp':
                open_trace()
                expect(at('#vFlowProtocol')).to_have_value('udp')
                expect(at('#vFlowHostname')).to_have_value('')
                expect(at('#vFlowUri')).to_be_disabled()
                expect(target.locator('option')).to_have_count(1)
                probe('shop',scope,unresolved=True)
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
        if not corrections or key=='missing-pool':
            open_trace()
            probe('shop',scope,rejected=True)
        corrections += 1
    assert (accepted,corrections,modeled)==(40,56,20) and not errors, (accepted,corrections,modeled,errors)
    page.close()
    print(width,'passed 96 examples,',accepted,'accepted,',corrections,'comparisons, static iRule paths',flush=True)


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
