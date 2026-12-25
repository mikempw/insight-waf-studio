"""Exercise method-sensitive HTTP routing and WAF selection using local files only."""
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
from runpy import run_path
from threading import Thread
from playwright.sync_api import sync_playwright, expect

matrix = run_path(str(Path(__file__).with_name('rc91-matrix-browser.py')))
Assets, replace_draft = matrix['Assets'], matrix['replace_draft']
MARKER = 'privateMethodQuery'


def previews(page):
    at = page.locator
    at('#vFormat').select_option('merge')
    at('#vRoutingBuilder > summary').click()
    at('#vMethodsBuilder > summary').click()
    expect(at('#vMethodsCase')).to_have_value('http-post')
    expect(at('#vMethodsFallback')).to_be_hidden()
    at('#vMethodsDrafts details > summary').click()
    rows = page.evaluate("""async ()=>{
        const {methodsExamples}=await import('./rc91-methods-examples.mjs');
        const {methodguardExamples}=await import('./rc91-methodguard-examples.mjs');
        const catalogs={methods:methodsExamples(), methodguard:methodguardExamples()};
        const expected=new Map(Object.values(catalogs).flat().map(r=>[r.id,r.text]));
        const read=id=>document.getElementById('vMethods'+id);
        const set=(key,value)=>{const node=read(key);node.value=value;node.dispatchEvent(new Event('change'))};
        for(const group of read('Group').options){
            set('Group',group.value);
            const armed=['waf','secure'].includes(group.value);
            if(read('Fallback').parentElement.hidden===armed)throw Error(group.value);
            for(const kind of armed?['guard','disable','plain']:['plain']){
                set('Fallback',kind);
                for(const row of read('Case').options){
                    set('Case',row.value);
                    const src=read('Preview').textContent;
                    if(expected.get(row.value)!==src||!expected.delete(row.value))throw Error(row.value);
                    if(read('Map').textContent.includes('explicitly disables')!==(kind==='disable'))throw Error(row.value);
                    if(read('Builder').scrollWidth>read('Builder').clientWidth+1)throw Error(row.value);
                }
            }
        }
        if(expected.size)throw Error('Unreachable examples '+expected.size);
        return catalogs;
    }""")
    assert sum(len(r) for r in rows.values()) == 152
    return rows


def exercise(browser, origin, width):
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    page.set_default_timeout(10000)
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))
    page.on('console', lambda msg: errors.append('Unexpected query in console') if MARKER in msg.text else None)

    def local_only(route):
        request = route.request
        if request.method == 'GET' and request.url.startswith(origin.rstrip('/') + '/') and '?' not in request.url:
            return route.continue_()
        errors.append('Unexpected network request')
        route.abort()

    page.add_init_script("""window.Worker=class extends Worker{
        postMessage(message){
            if(message.flow && window.changeEcho){
                const receive=this.onmessage;
                window.changeEcho=false;
                this.onmessage=event=>{
                    event.data.flow.request.method='DELETE';
                    receive(event);
                };
            }
            super.postMessage(message);
        }
    };""")
    page.route('**/*', local_only)
    page.goto(origin)
    at = page.locator
    config, editor, items = at('[data-v=vConfig]'), at('#vMerge'), at('#vItems')
    group, fallback, case, generate = [at('#vMethods'+s) for s in ('Group', 'Fallback', 'Case', 'Generate')]
    method, hostname, uri = at('#vFlowMethod'), at('#vFlowHostname'), at('#vFlowUri')
    output, after = at('#vFlowResult'), at('#vFlowAfter')
    waf, rules = after.locator('.flowWaf'), after.locator('.flowRules')
    catalogs = previews(page)
    at('#vMethodsProfile').select_option('apm,ltm' if width == 320 else 'asm,ltm')
    examples = {row['id']: row['text'] for rows in catalogs.values() for row in rows}
    editor.fill('ltm node /Common/customer { address 192.0.2.61 }')
    verdicts = {}
    for part, cases in catalogs.items():
        receipt = json.loads(Path(__file__).with_name('rc91-ve-matrix-'+part+'.json').read_bytes())
        assert receipt['validationOnly'] and receipt['unchanged'] and not receipt['rollbackVerified']
        for row, a, b in zip(cases, *receipt['reports'], strict=True):
            assert a[1] == b[1]
            verdicts[row['id']] = a[1]

    def load(name, cancel=False):
        config.click()
        family, key = name.split('-', 1)
        group.select_option(family)
        if family in ('waf', 'secure'):
            mode = key.split('-')[0]
            fallback.select_option(mode if mode in ('guard', 'disable') else 'plain')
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
        labels = {'ACCEPTED': 'Accepted by the lab VE', 'MCPD_REJECTED': 'Rejected by MCPD',
                  'SYNTAX_REJECTED': 'Syntax rejected', 'INPUT_REJECTED': 'Input rejected'}
        expect(items).to_contain_text(labels[verdicts[name]])
        held = name.endswith(('-lower', '-first')) or '-disable-' in name
        if verdicts[name] == 'ACCEPTED':
            needs_asm = family in ('waf', 'secure') and width == 320
            expect(at('#vTx')).to_have_text('REVIEW' if held and needs_asm else 'PASS')
            if held or needs_asm:
                expect(at('#vSaveUndo')).to_be_disabled()
                expect(at('#vDownloadConf')).to_be_disabled()
                expect(at('#vState')).to_have_text('Change blocked')
                if needs_asm and not held:
                    expect(at('#vBack')).to_have_text('Verified')
                    expect(at('#vRisk')).to_have_text('BLOCK')
                    expect(items).to_contain_text('ASM_PROVISIONING')
                    expect(items).to_contain_text('A separate TMSH list check for ASM policies')
                elif not needs_asm:
                    expect(at('#vReverse')).to_contain_text('restored the modeled configuration')
                    expect(items).to_contain_text('POLICY_METHOD_CASE' if name.endswith('-lower') else
                                                  'POLICY_SHADOW' if name.endswith('-first') else 'ASM_DISABLED')
            else:
                expect(at('#vSaveUndo')).to_be_enabled()
        else:
            expect(at('#vTx')).to_have_text('FAIL')
        at('#vFlow > summary').click()
        expect(method).to_have_value('GET' if key.endswith('get') else 'QATEST' if key.endswith('custom') else 'POST')
        expect(hostname).to_have_value('shop.example.invalid')
        expect(uri).to_have_value('/shop/cart')
        expect(at('#vFlowDestination')).to_have_value('198.51.100.99')
        expect(at('#vFlowPort')).to_have_value('443' if family in ('https', 'secure') else '80')

    def trace(verb, pool=None, policy=None):
        state = [at(key).text_content() for key in ('#vState', '#vRisk', '#vTx', '#vBack')]
        if verb in ('POST', 'GET', ''):
            at('#vMethodsTrace'+(verb or 'Omit')).click()
        else:
            method.select_option(verb)
            expect(output).to_be_empty()
            at('#vFlowRun').click()
        expect(method).to_have_value(verb)
        expect(after).to_be_visible()
        expect(at('#vSend')).to_be_disabled()
        expect(items).not_to_contain_text(MARKER)
        if policy:
            expect(waf).to_contain_text(policy)
            expect(waf).to_contain_text('No WAF enforcement')
            expect(after).not_to_contain_text('Configured members')
            if pool:
                expect(waf).to_contain_text('Candidate pool · /Common/method91_'+pool)
            else:
                expect(waf).not_to_contain_text('Candidate pool')
        elif pool:
            expect(after).to_contain_text('Pool · /Common/method91_'+pool)
            expect(rules).to_contain_text('HTTP method')
        else:
            expect(after).to_contain_text('Policy routing unresolved')
            expect(after).not_to_contain_text('Pool · /Common/')
        assert state == [at(key).text_content() for key in ('#vState', '#vRisk', '#vTx', '#vBack')]
        assert at('#vFlow').evaluate('node=>node.scrollWidth<=node.clientWidth+1')

    load('http-post', cancel=True)
    trace('POST', 'shop')
    trace('GET', 'main')
    trace('')
    page.evaluate('window.changeEcho=true')
    at('#vMethodsTracePOST').click()
    expect(at('#vFlowStatus')).to_contain_text('Could not confirm')
    expect(output).to_be_empty()
    at('#vFlowProtocol').select_option('udp')
    expect(method).to_be_disabled()
    expect(at('#vMethodsProbes')).to_be_hidden()
    at('#vFlowProtocol').select_option('tcp')
    expect(method).to_be_enabled()
    load('https-several')
    for verb in ('POST', 'PUT', 'PATCH'):
        trace(verb, 'shop')
    for verb in ('HEAD', 'OPTIONS', 'DELETE'):
        trace(verb, 'main')
    load('http-both')
    uri.fill('/shop/cart?probe='+MARKER)
    trace('POST', 'shop')
    hostname.fill('other.example.invalid')
    trace('POST', 'main')
    hostname.fill('shop.example.invalid')
    uri.fill('/other')
    trace('POST', 'main')
    load('http-custom')
    trace('QATEST', 'shop')
    expect(at('#vMethodCaution')).to_be_visible()
    trace('REPORT', 'main')
    trace('GET', 'main')
    expect(at('#vMethodCaution')).to_be_hidden()
    load('https-lower')
    trace('POST')
    load('secure-guard-first')
    trace('POST', 'main', 'WAF policy selected')
    expect(waf).to_contain_text('rule otherwise')
    load('http-sensitive')
    trace('POST', 'main')
    load('http-insensitive')
    trace('POST', 'shop')
    load('waf-guard-post')
    trace('POST', 'shop', 'WAF policy selected')
    trace('GET', 'main', 'WAF policy selected')
    expect(waf).to_contain_text('rule otherwise')
    trace('', policy='WAF selection unresolved')
    load('secure-disable-post')
    expect(items).to_contain_text('explicitly disables WAF inspection')
    trace('POST', 'shop', 'WAF policy selected')
    expect(waf).to_contain_text('No TLS handshake was tested')
    trace('GET', 'main', 'Rule disables WAF')
    refused = [name for name, verdict in verdicts.items() if verdict != 'ACCEPTED']
    assert refused
    for name in refused:
        load(name)
        expect(at('#vState')).to_have_text('Change blocked')
        if name.startswith(('waf-', 'secure-')) and '-guard-' not in name:
            expect(items).to_contain_text('Enable the same WAF policy on the unconditional fallback')
        items.get_by_text('Compare a lab alternative', exact=True).click()
        items.get_by_role('button', name='Check alternative offline').click()
        expect(items).to_contain_text('The original proposal is unchanged.')
        expect(editor).to_have_value(examples[name])
        at('#vMethodsTracePOST').click()
        expect(at('#vFlowStatus')).to_have_text('Proposed path unavailable')
        expect(after).not_to_contain_text('/Common/method91_')
        expect(waf).to_have_count(0)
        expect(at('#vSaveUndo')).to_be_disabled()
    config.click()
    editor.fill(examples['http-post'].replace('method91_', 'alternate_'))
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(items).not_to_contain_text('Accepted by the lab VE')
    expect(items).not_to_contain_text('Compare a lab alternative')
    at('#vFlow > summary').click()
    expect(method).to_have_value('')
    expect(at('#vMethodsProbes')).to_have_count(0)
    config.click()
    at('#vFile').set_input_files({
        'name': 'bigip.conf', 'mimeType': 'text/plain',
        'buffer': b'#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname customer.example.invalid }\n'
    })
    expect(at('#vBaseline')).to_contain_text('bigip.conf')
    editor.fill(examples['http-post'])
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(items).not_to_contain_text('Accepted by the lab VE')
    at('#vFlow > summary').click()
    expect(method).to_have_value('')
    expect(at('#vMethodsProbes')).to_have_count(0)
    assert not errors, errors
    page.close()
    print(width, 'passed 152 method previews, routing, WAF and', len(refused), 'paired alternatives', flush=True)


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
