"""Compare HTTP profile settings without generating HTTP messages or accepting headers."""
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import sync_playwright, expect

matrix = run_path(str(Path(__file__).with_name('rc91-matrix-browser.py')))
Assets, replace_draft = matrix['Assets'], matrix['replace_draft']


def previews(page):
    at = page.locator
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    at('#vFormat').select_option('merge')
    at('#vH2Builder > summary').click()
    expect(at('#vH2Case')).to_have_value('terminating-standard')
    at('#vHttpOptionsBuilder > summary').click()
    expect(at('#vH2Drafts')).to_be_hidden()
    expect(at('#vHttpOptionsCase')).to_have_value('http-configured')
    at('#vHttpOptionsBuilder').get_by_text('Preview HTTP declaration', exact=True).click()
    rows = page.evaluate("""async ()=>{
        const {httpoptionsExamples}=await import('./rc91-httpoptions-examples.mjs');
        const {httpchainsExamples}=await import('./rc91-httpchains-examples.mjs');
        const {httpproxyExamples}=await import('./rc91-httpproxy-examples.mjs');
        const rows=[...httpoptionsExamples(),...httpchainsExamples(),...httpproxyExamples()];
        const expected=new Map(rows.map(r=>[r.id,r.text]));
        const read=id=>document.getElementById('vHttpOptions'+id);
        const set=(id,value)=>{const el=read(id);el.value=value;el.dispatchEvent(new Event('change'))};
        if(read('Group').options.length!==5)throw Error('Unexpected service');
        for(const group of read('Group').options){
            set('Group',group.value);
            const basic=group.value==='http'||group.value==='https';
            if(basic!==read('Mode').disabled)throw Error('Unexpected persistence control');
            for(const mode of basic?[null]:['plain','cookie']){
              if(mode)set('Mode',mode);
              const labels=[...read('Case').options].map(o=>o.text);
              if(labels.length!==new Set(labels).size)throw Error('Ambiguous HTTP selector');
              for(const row of read('Case').options){
                set('Case',row.value);
                const text=read('Preview').textContent,guide=read('Map').textContent;
                if(expected.get(row.value)!==text||!expected.delete(row.value))throw Error(row.value);
                if(guide.includes('client SSL')!==(group.value!=='http'))throw Error(row.value);
                if(guide.includes('with cookie persistence')!==(mode==='cookie'))throw Error(row.value);
                if(guide.includes('DNS resolver')!==row.value.includes('-explicit'))throw Error(row.value);
                if(guide.includes('Response chunking')!==text.includes(' response-chunking '))throw Error(row.value);
                if(guide.includes('Request chunking')!==text.includes(' request-chunking '))throw Error(row.value);
                if(read('Builder').scrollWidth>read('Builder').clientWidth+1)throw Error(row.value);
              }
            }
        }
        if(expected.size)throw Error('Unreachable examples '+expected.size);
        return rows;
    }""")
    assert len(rows) == 210
    return rows


def exercise(browser, origin, width):
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    page.set_default_timeout(9000)
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))

    def local_only(route):
        request = route.request
        if request.method == 'GET' and request.url.startswith(origin.rstrip('/') + '/') and '?' not in request.url:
            return route.continue_()
        errors.append('Unexpected network request')
        route.abort()

    # Refuse fabricated verification, TLS and header claims in worker output.
    page.add_init_script("""window.Worker=class extends Worker{
        postMessage(message){
            if(message.flow){
                if(Object.keys(JSON.parse(message.flow)).some(k=>/header|xff/i.test(k)))throw Error('Unexpected request fields');
                if(window.tamper){
                    const receive=this.onmessage, fault=window.tamper;
                    window.tamper=null;
                    this.onmessage=event=>{
                        const c=event.data.flow.after.http_options;
                        if(fault==='tls')c.client_ssl=!c.client_ssl;
                        else c.headers_verified=true;
                        receive(event);
                    };
                }
            }
            super.postMessage(message);
        }
    };""")
    page.route('**/*', local_only)
    page.goto(origin)
    at = page.locator
    config, editor, items = at('[data-v=vConfig]'), at('#vMerge'), at('#vItems')
    group, case, generate = [at('#vHttpOptions'+s) for s in ('Group','Case','Generate')]
    output, after = at('#vFlowResult'), at('#vFlowAfter')
    card, run = after.locator('.flowHttpOptions'), at('#vFlowRun')
    rows = previews(page)
    examples = {row['id']:row['text'] for row in rows}
    profile = 'asm,ltm' if width == 1280 else 'apm,ltm'
    at('#vHttpOptionsProfile').select_option(profile)
    editor.fill('ltm node /Common/customer { address 192.0.2.61 }')
    verdicts = {}
    for suite, subset in [('httpoptions',rows[:96]), ('httpchains',rows[96:180]), ('httpproxy',rows[180:])]:
        receipt = json.loads(Path(__file__).with_name(f'rc91-ve-matrix-{suite}.json').read_bytes())
        assert receipt['validationOnly'] and receipt['unchanged'] and not receipt['rollbackVerified']
        for row, a, b in zip(subset, *receipt['reports'], strict=True):
            assert a[1] == b[1]
            verdicts[row['id']] = a[1]

    def load(name, cancel=False):
        config.click()
        service, mode = name.split('-')[:2]
        group.select_option(service)
        if service not in ('http','https'):
            at('#vHttpOptionsMode').select_option(mode)
        case.select_option(name)
        expect(items).to_be_empty()
        if cancel:
            before = editor.input_value()
            replace_draft(page, generate, False)
            expect(editor).to_have_value(before)
        replace_draft(page, generate, True)
        expect(at('#vReview')).to_be_visible()
        expect(editor).to_have_value(examples[name])
        expect(at('#vSend')).to_be_disabled()
        labels = {'ACCEPTED':'Accepted by the lab VE', 'MCPD_REJECTED':'Rejected by MCPD',
                  'SYNTAX_REJECTED':'Syntax rejected', 'INPUT_REJECTED':'Input rejected'}
        expect(items).to_contain_text(labels[verdicts[name]])
        at('#vFlow > summary').click()
        expect(at('#vFlowDestination')).to_have_value('198.51.100.99')
        expect(at('#vFlowPort')).to_have_value('80' if service == 'http' else '443')
        expect(at('#vFlowHostname')).to_have_value('shop.example.invalid')
        expect(at('#vFlowSecond')).to_have_count(0)
        expect(at('#vFlow input[id*=Header]')).to_have_count(0)

    def snapshot():
        return [at(k).text_content() for k in ('#vState','#vTx','#vBack','#vRisk')]+[
            at('#vSaveUndo').is_disabled(),at('#vDownloadConf').is_disabled(),editor.input_value()]

    def trace(setting):
        before = snapshot()
        run.click()
        expect(card).to_contain_text('No headers, redirects, body framing or traffic were verified.')
        expect(card).to_contain_text(setting)
        expect(at('#vSend')).to_be_disabled()
        assert before == snapshot()
        assert at('#vFlow').evaluate('node=>node.scrollWidth<=node.clientWidth+1')

    load('http-configured', cancel=True)
    trace('Redirect rewriting · matching')
    expect(card).to_contain_text('No client SSL attached')
    expect(card).to_contain_text('Insert X-Forwarded-For · enabled')
    expect(card).to_contain_text('Accept X-Forwarded-For · disabled')
    expect(card).to_contain_text('Proxy type · reverse')
    expect(card).to_contain_text('OneConnect transformations · enabled')
    expect(card).to_contain_text('Request chunking · rechunk')
    expect(card).to_contain_text('Response chunking · rechunk')
    for fault in ('tls','verified'):
        page.evaluate('fault=>window.tamper=fault', fault)
        run.click()
        expect(at('#vFlowStatus')).to_contain_text('Could not confirm')
        expect(output).to_be_empty()
    at('#vFlowPort').fill('8000')
    expect(output).to_be_empty()
    run.click()
    expect(after).to_contain_text('No matching virtual server')
    expect(card).to_have_count(0)
    load('https-forward')
    trace('Accept X-Forwarded-For · enabled')
    expect(card).to_contain_text('Check which proxies')
    expect(card).to_contain_text('Client SSL attached')
    expect(card).not_to_contain_text('Proxy type')
    for name in ('http-default','https-unattached'):
        load(name)
        run.click()
        expect(after).to_contain_text('/Common/stick91_service')
        expect(card).to_have_count(0)
    load('https-reuse')
    trace('OneConnect transformations · enabled')
    load('http-transparent')
    expect(at('#vRisk')).to_have_text('BLOCK')
    expect(at('#vBack')).to_have_text('Verified')
    expect(at('#vSaveUndo')).to_be_disabled()
    trace('HTTP settings unresolved')
    expect(card).not_to_contain_text('Proxy type ·')
    load('http-response-chunking-unchunk')
    trace('Response chunking · unchunk')
    load('waf-plain-configured')
    if width == 1280:
        expect(at('#vReverse')).to_contain_text('restored the modeled configuration')
        expect(at('#vScript')).to_contain_text('delete ltm profile http /Common/stick91_front')
        expect(at('#vScript')).to_contain_text('delete asm policy /Common/stick91_guard')
        expect(at('#vRisk')).to_have_text('REVIEW')
    else:
        expect(at('#vReverse')).to_contain_text('No verified reverse batch')
        expect(at('#vSaveUndo')).to_be_disabled()
    trace('Proxy type · reverse')
    load('access-cookie-forward')
    expect(at('#vState')).to_have_text('Change blocked')
    expect(at('#vBack')).to_have_text('Verified' if width != 1280 else 'Blocked')
    expect(items).to_contain_text('ACCESS_PROFILE_REVIEW')
    expect(at('#vSaveUndo')).to_be_disabled()
    expect(at('#vDownloadConf')).to_be_disabled()
    trace('Accept X-Forwarded-For · enabled')
    load('combined-cookie-configured')
    trace('Redirect rewriting · matching')
    def resolver_modeled(name):
        return name.startswith(('http-', 'https-', 'waf-' if profile == 'asm,ltm' else 'access-'))

    for name in ('http-proxy-type-explicit-linked', 'http-explicit-linked',
                 'https-proxy-type-explicit-linked', 'https-explicit-linked',
                 'waf-plain-explicit-linked', 'waf-cookie-explicit-linked',
                 'access-plain-explicit-linked', 'access-cookie-explicit-linked',
                 'combined-plain-explicit-linked', 'combined-cookie-explicit-linked'):
        load(name)
        modeled = resolver_modeled(name)
        expect(at('#vHttpOptionsMap')).to_contain_text('empty DNS resolver')
        expect(at('#vHttpOptionsMap')).to_contain_text('Keep shared resolvers in place')
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vRisk')).to_have_text('BLOCK')
        expect(at('#vTx')).to_have_text('PASS' if modeled else 'REVIEW')
        expect(at('#vBack')).to_have_text('Verified' if modeled else 'Blocked')
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vDownloadConf')).to_be_disabled()
        if modeled:
            expect(items).to_contain_text('HTTP_OPTIONS_PROXY')
            if name.startswith('access-'):
                expect(items).to_contain_text('access policy has no configured decision path')
            if name.startswith('waf-'):
                expect(items).to_contain_text('WAF enforcement')
            steps = at('#vScript').text_content().splitlines()
            assert len(steps) == (6 if name.startswith(('http-', 'https-')) else 8)
            if name.startswith('waf-'):
                assert steps.index('delete ltm policy /Common/stick91_enforce') < steps.index('delete asm policy /Common/stick91_guard')
            if name.startswith('access-'):
                assert steps.index('delete apm profile access /Common/stick91_access') < steps.index('delete apm policy access-policy /Common/stick91_ap')
            assert steps.index('delete ltm virtual /Common/stick91_service') < \
                steps.index('delete ltm profile http /Common/stick91_front') < \
                steps.index('delete net dns-resolver /Common/stick91_resolver')
        else:
            expect(at('#vScript')).to_be_empty()
        trace('HTTP settings unresolved')
        expect(card).not_to_contain_text('Proxy type ·')
    for name, alternative in [('http-missing','insert-xforwarded-for-enabled'),
                              ('https-redirect-rewrite-invalid','redirect-rewrite-none'),
                              ('http-response-chunking-selective','response-chunking-rechunk'),
                              ('combined-cookie-wrong','cookie-insert-xforwarded-for-enabled'),
                              ('combined-cookie-transparent','cookie-configured'),
                              ('waf-plain-response-chunking-selective','plain-default'),
                              ('http-proxy-type-explicit','proxy-type-explicit-linked'),
                              ('https-explicit-absent','explicit-linked'),
                              ('combined-cookie-explicit-unused','cookie-explicit-linked'),
                              ('waf-cookie-explicit-absent','cookie-explicit-linked'),
                              ('access-plain-explicit','plain-explicit-linked')]:
        load(name)
        run.click()
        expect(after).to_contain_text('rejected this exact proposal')
        expect(card).to_have_count(0)
        items.get_by_text('Compare a lab alternative', exact=True).click()
        if alternative.endswith('-linked'):
            expect(items).to_contain_text('empty resolver')
        assert items.locator('details pre').text_content() == examples[name.split('-')[0]+'-'+alternative]
        before = snapshot()
        items.get_by_role('button', name='Check alternative offline').click()
        expect(items).to_contain_text('The original proposal is unchanged.')
        if alternative.endswith('-linked'):
            detail = items.locator('details').filter(has=page.get_by_role('button', name='Check alternative offline'))
            if resolver_modeled(name):
                expect(detail).to_contain_text('The inverse restored the modeled baseline.')
                expect(detail).to_contain_text('Deployment remains blocked.')
            else:
                expect(detail).to_contain_text('Rollback still needs verification.')
            expect(at('#vSaveUndo')).to_be_disabled()
            expect(at('#vDownloadConf')).to_be_disabled()
        assert before == snapshot()
        expect(at('#vSend')).to_be_disabled()

    config.click()
    edited = examples['http-configured'].replace('stick91_', 'local_')
    editor.fill(edited)
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(items).not_to_contain_text('Accepted by the lab VE')
    at('#vFlow > summary').click()
    expect(at('#vFlowDestination')).to_have_value('198.51.100.91')
    at('#vFlowDestination').fill('198.51.100.99')
    at('#vFlowPort').fill('80')
    trace('Proxy type · reverse')
    expect(card).to_contain_text('/Common/local_front')
    config.click()
    group.select_option('http')
    case.select_option('http-forward')
    expect(items).to_be_empty()
    at('#vHttpOptionsBuilder > summary').click()
    expect(at('#vH2Drafts')).to_be_visible()
    expect(at('#vH2Case')).to_have_value('terminating-standard')
    assert not errors, errors
    page.close()
    print(width, 'passed HTTP settings, 210 previews, request traces and comparison checks', flush=True)


if __name__ == '__main__':
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as pw:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = pw.chromium.launch(executable_path=os.environ['BROWSER'])
            for size in (320, 1280):
                exercise(browser, f'http://127.0.0.1:{server.server_port}/', size)
            browser.close()
        finally:
            server.shutdown()
